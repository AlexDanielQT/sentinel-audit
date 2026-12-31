import ctypes
import os
import re
import stat
from collections.abc import Collection, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import cache
from typing import Literal, Protocol

from .models import ReasonCode

MAX_PROCFS_BYTES = 64
MAX_IPV4_INTERFACES = 1024
_PROC_SUPER_MAGIC = 0x9FA0
_IPV4_CONF = "/proc/sys/net/ipv4/conf"
_IPV4_RESERVED = frozenset({"all", "default"})
IPv4ConfFlag = Literal["accept_redirects", "accept_source_route"]


@dataclass(frozen=True)
class FileMetadata:
    mode: int
    owner_uid: int


class EvidenceUnavailable(Exception):
    def __init__(self, reason: ReasonCode) -> None:
        if reason not in {
            ReasonCode.PERMISSION_DENIED,
            ReasonCode.EVIDENCE_MISSING,
            ReasonCode.INVALID_VALUE,
            ReasonCode.EVIDENCE_IO_ERROR,
            ReasonCode.UNSTABLE_EVIDENCE,
        }:
            raise ValueError("Invalid evidence failure reason.")
        self.reason = reason
        super().__init__(reason.value)


class EvidenceReader(Protocol):
    def read_metadata(self, path: str) -> FileMetadata: ...

    def read_procfs_int(self, path: str, *, allowed_values: Collection[int]) -> int: ...

    def list_ipv4_interfaces(self) -> frozenset[str]:
        """Return a nonempty inventory of visible IPv4 interfaces."""
        ...

    def read_ipv4_flag(self, interface: str, flag: IPv4ConfFlag) -> int:
        """Read a validated binary flag for 'all' or a current interface."""
        ...


def _validate_path(path: str) -> str:
    if not path.startswith("/") or any(
        part in {"", ".", ".."} or not part.isprintable()
        for part in path[1:].split("/")
    ):
        raise ValueError("Evidence paths must be canonical absolute paths.")
    return path


def is_valid_ipv4_interface(name: str) -> bool:
    return (
        bool(name)
        and name not in {".", "..", "default"}
        and "/" not in name
        and ":" not in name
        and " " not in name
        and name.isprintable()
        and len(os.fsencode(name)) <= 15
    )


@contextmanager
def _parent_directory(path: str) -> Iterator[tuple[int, str]]:
    *parents, name = path[1:].split("/")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open("/", flags)
    try:
        for component in parents:
            parent = directory
            directory = os.open(component, flags, dir_fd=parent)
            os.close(parent)
        yield directory, name
    finally:
        os.close(directory)


@contextmanager
def _normalize_read_errors() -> Iterator[None]:
    try:
        yield
    except PermissionError:
        raise EvidenceUnavailable(ReasonCode.PERMISSION_DENIED) from None
    except FileNotFoundError:
        raise EvidenceUnavailable(ReasonCode.EVIDENCE_MISSING) from None
    except OSError:
        raise EvidenceUnavailable(ReasonCode.EVIDENCE_IO_ERROR) from None


@cache
def _libc() -> ctypes.CDLL:
    return ctypes.CDLL(None, use_errno=True)


def _require_procfs(fd: int) -> None:
    # Linux x86-64 statfs starts with f_type, a native long. Reserve aligned
    # space for the entire structure and inspect only that first field.
    filesystem = (ctypes.c_long * 32)()
    if _libc().fstatfs(fd, filesystem) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    if filesystem[0] != _PROC_SUPER_MAGIC:
        raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)


@contextmanager
def _open_fd(path: str, flags: int, *, dir_fd: int | None = None) -> Iterator[int]:
    fd = os.open(path, flags, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _proc_descriptors(flags: int) -> Iterator[int]:
    with _open_fd("/proc", flags) as proc:
        _require_procfs(proc)
        with _open_fd("self/fd", flags, dir_fd=proc) as descriptors:
            _require_procfs(descriptors)
            yield descriptors


@contextmanager
def _procfs_file(parent: int, name: str) -> Iterator[int]:
    path_flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    with _open_fd(name, path_flags, dir_fd=parent) as entry:
        info = os.fstat(entry)
        if not stat.S_ISREG(info.st_mode):
            raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
        _require_procfs(entry)

        # Reopen the pinned inode through the kernel's descriptor link. Opening
        # the original path again would allow a replacement after validation.
        with _proc_descriptors(path_flags | os.O_DIRECTORY) as descriptors:
            read_flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
            with _open_fd(str(entry), read_flags, dir_fd=descriptors) as fd:
                if not os.path.samestat(info, os.fstat(fd)):
                    raise EvidenceUnavailable(ReasonCode.UNSTABLE_EVIDENCE)
                yield fd


class LocalEvidenceReader:
    def __init__(
        self,
        *,
        metadata_paths: Iterable[str] = (),
        procfs_paths: Iterable[str] = (),
    ) -> None:
        self._metadata_paths = frozenset(map(_validate_path, metadata_paths))
        self._procfs_paths = frozenset(map(_validate_path, procfs_paths))
        if any(not path.startswith("/proc/sys/") for path in self._procfs_paths):
            raise ValueError("Procfs evidence paths must be under /proc/sys/.")

    def read_metadata(self, path: str) -> FileMetadata:
        if path not in self._metadata_paths:
            raise ValueError("Metadata path was not allowlisted.")
        with _normalize_read_errors(), _parent_directory(path) as (directory, name):
            info = os.lstat(name, dir_fd=directory)
        return FileMetadata(mode=info.st_mode, owner_uid=info.st_uid)

    def read_procfs_int(self, path: str, *, allowed_values: Collection[int]) -> int:
        if path not in self._procfs_paths:
            raise ValueError("Procfs path was not allowlisted.")
        return self._read_procfs_int(path, allowed_values=allowed_values)

    def list_ipv4_interfaces(self) -> frozenset[str]:
        interfaces: set[str] = set()
        with _normalize_read_errors(), _parent_directory(_IPV4_CONF) as (parent, name):
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            directory = os.open(name, flags, dir_fd=parent)
            try:
                _require_procfs(directory)
                with os.scandir(directory) as entries:
                    for index, entry in enumerate(entries):
                        if index >= MAX_IPV4_INTERFACES + len(_IPV4_RESERVED):
                            raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
                        if entry.name in _IPV4_RESERVED:
                            continue
                        if (
                            len(interfaces) >= MAX_IPV4_INTERFACES
                            or not is_valid_ipv4_interface(entry.name)
                            or not entry.is_dir(follow_symlinks=False)
                        ):
                            raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
                        interfaces.add(entry.name)
            finally:
                os.close(directory)
        if not interfaces:
            raise EvidenceUnavailable(ReasonCode.EVIDENCE_MISSING)
        return frozenset(interfaces)

    def read_ipv4_flag(self, interface: str, flag: IPv4ConfFlag) -> int:
        if not is_valid_ipv4_interface(interface) or flag not in {
            "accept_redirects",
            "accept_source_route",
        }:
            raise ValueError("IPv4 interface or flag was not allowed.")
        return self._read_procfs_int(
            f"{_IPV4_CONF}/{interface}/{flag}", allowed_values={0, 1}
        )

    def _read_procfs_int(self, path: str, *, allowed_values: Collection[int]) -> int:
        with (
            _normalize_read_errors(),
            _parent_directory(path) as (directory, name),
            _procfs_file(directory, name) as fd,
        ):
            data = bytearray()
            while len(data) <= MAX_PROCFS_BYTES:
                chunk = os.read(fd, MAX_PROCFS_BYTES + 1 - len(data))
                if not chunk:
                    break
                data.extend(chunk)

        if len(data) > MAX_PROCFS_BYTES or not re.fullmatch(
            rb"[+-]?[0-9]+", data.strip()
        ):
            raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
        value = int(data)
        if value not in allowed_values:
            raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
        return value
