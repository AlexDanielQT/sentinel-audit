from __future__ import annotations

import ctypes
import errno
import os
import stat
from collections.abc import Iterator
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, call

import pytest

from sentinel_audit.checks import BUILTIN_CHECKS, PROCFS_PATHS
from sentinel_audit.core import evidence
from sentinel_audit.core.evidence import (
    MAX_PROCFS_BYTES,
    EvidenceUnavailable,
    FileMetadata,
    IPv4ConfFlag,
    LocalEvidenceReader,
)
from sentinel_audit.core.models import CheckStatus, ReasonCode
from sentinel_audit.core.registry import CheckRegistry
from sentinel_audit.core.runner import AuditRunner

METADATA_PATH = "/fixture/metadata"
PROCFS_PATH = "/proc/sys/fixture_flag"


@pytest.fixture
def os_fixture(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    fake = SimpleNamespace(
        open=Mock(side_effect=iter(range(10, 17))),
        close=Mock(),
        lstat=Mock(
            return_value=SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=42)
        ),
        fstat=Mock(
            return_value=SimpleNamespace(
                st_mode=stat.S_IFREG | 0o444, st_dev=1, st_ino=2
            )
        ),
        read=Mock(side_effect=[b"1\n", b""]),
        path=os.path,
        O_RDONLY=os.O_RDONLY,
        O_PATH=os.O_PATH,
        O_DIRECTORY=os.O_DIRECTORY,
        O_NOFOLLOW=os.O_NOFOLLOW,
        O_CLOEXEC=os.O_CLOEXEC,
        O_NONBLOCK=os.O_NONBLOCK,
        require_procfs=Mock(),
    )
    monkeypatch.setattr(evidence, "os", fake)
    monkeypatch.setattr(evidence, "_require_procfs", fake.require_procfs)
    return fake


@pytest.fixture
def reader() -> LocalEvidenceReader:
    return LocalEvidenceReader(
        metadata_paths=[METADATA_PATH], procfs_paths=[PROCFS_PATH]
    )


def test_unlisted_paths_are_rejected_before_access(
    reader: LocalEvidenceReader, os_fixture: SimpleNamespace
) -> None:
    with pytest.raises(ValueError, match="allowlisted"):
        reader.read_metadata("/fixture/other")
    with pytest.raises(ValueError, match="allowlisted"):
        reader.read_procfs_int("/proc/sys/other", allowed_values={0, 1})
    os_fixture.open.assert_not_called()


@pytest.mark.parametrize(
    "path", ["/proc/other", "/proc/sys/../other", "/proc/sys//flag", "proc/sys/flag"]
)
def test_procfs_allowlist_requires_canonical_paths_below_sys(path: str) -> None:
    with pytest.raises(ValueError):
        LocalEvidenceReader(procfs_paths=[path])


def test_metadata_uses_lstat_and_only_opens_parent_directories(
    reader: LocalEvidenceReader, os_fixture: SimpleNamespace
) -> None:
    assert reader.read_metadata(METADATA_PATH) == FileMetadata(stat.S_IFLNK | 0o777, 42)
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    assert os_fixture.open.call_args_list == [
        call("/", flags),
        call("fixture", flags, dir_fd=10),
    ]
    os_fixture.lstat.assert_called_once_with("metadata", dir_fd=11)
    os_fixture.read.assert_not_called()
    assert os_fixture.close.call_args_list == [call(10), call(11)]


def test_procfs_int_reads_bounded_chunks_and_closes_descriptors(
    reader: LocalEvidenceReader, os_fixture: SimpleNamespace
) -> None:
    assert reader.read_procfs_int(PROCFS_PATH, allowed_values={0, 1}) == 1
    path_flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    directory_flags = path_flags | os.O_DIRECTORY
    read_flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
    assert os_fixture.open.call_args_list == [
        call("/", directory_flags),
        call("proc", directory_flags, dir_fd=10),
        call("sys", directory_flags, dir_fd=11),
        call("fixture_flag", path_flags, dir_fd=12),
        call("/proc", directory_flags, dir_fd=None),
        call("self/fd", directory_flags, dir_fd=14),
        call("13", read_flags, dir_fd=15),
    ]
    assert os_fixture.require_procfs.call_args_list == [call(13), call(14), call(15)]
    assert os_fixture.fstat.call_args_list == [call(13), call(16)]
    assert os_fixture.read.call_args_list == [
        call(16, MAX_PROCFS_BYTES + 1),
        call(16, MAX_PROCFS_BYTES - 1),
    ]
    assert os_fixture.close.call_args_list == [
        call(fd) for fd in (10, 11, 16, 15, 14, 13, 12)
    ]


def test_exact_procfs_byte_limit_requires_eof(
    reader: LocalEvidenceReader, os_fixture: SimpleNamespace
) -> None:
    os_fixture.read.side_effect = [b"1" + b" " * (MAX_PROCFS_BYTES - 1), b""]
    assert reader.read_procfs_int(PROCFS_PATH, allowed_values={1}) == 1
    assert os_fixture.read.call_args_list[-1] == call(16, 1)


@pytest.mark.parametrize(
    "chunks",
    [
        (b"",),
        (b"two", b""),
        (b"1 0", b""),
        (b"2\n", b""),
        (b"0" * (MAX_PROCFS_BYTES + 1),),
    ],
)
def test_procfs_rejects_invalid_or_oversize_values(
    chunks: tuple[bytes, ...], reader: LocalEvidenceReader, os_fixture: SimpleNamespace
) -> None:
    os_fixture.read.side_effect = iter(chunks)
    with pytest.raises(EvidenceUnavailable) as error:
        reader.read_procfs_int(PROCFS_PATH, allowed_values={0, 1})
    assert error.value.reason == ReasonCode.INVALID_VALUE
    assert os_fixture.read.call_count == len(chunks)


@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        (PermissionError("synthetic diagnostic"), ReasonCode.PERMISSION_DENIED),
        (FileNotFoundError("synthetic diagnostic"), ReasonCode.EVIDENCE_MISSING),
        (OSError(errno.EIO, "synthetic diagnostic"), ReasonCode.EVIDENCE_IO_ERROR),
    ],
)
def test_io_errors_are_safe_unavailable_reasons(
    failure: OSError,
    reason: ReasonCode,
    reader: LocalEvidenceReader,
    os_fixture: SimpleNamespace,
) -> None:
    os_fixture.read.side_effect = failure
    with pytest.raises(EvidenceUnavailable) as error:
        reader.read_procfs_int(PROCFS_PATH, allowed_values={0, 1})
    assert error.value.reason == reason
    assert "synthetic diagnostic" not in str(error.value)
    assert os_fixture.close.call_args_list[-5:] == [
        call(fd) for fd in (16, 15, 14, 13, 12)
    ]


@pytest.mark.parametrize(
    "file_type", [stat.S_IFIFO, stat.S_IFLNK, stat.S_IFDIR, stat.S_IFCHR, stat.S_IFBLK]
)
def test_procfs_does_not_read_non_regular_files(
    reader: LocalEvidenceReader, os_fixture: SimpleNamespace, file_type: int
) -> None:
    os_fixture.fstat.return_value = SimpleNamespace(st_mode=file_type)
    with pytest.raises(EvidenceUnavailable) as error:
        reader.read_procfs_int(PROCFS_PATH, allowed_values={0, 1})
    assert error.value.reason == ReasonCode.INVALID_VALUE
    path_flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    assert os_fixture.open.call_args_list[-1] == call(
        "fixture_flag", path_flags, dir_fd=12
    )
    assert os_fixture.open.call_count == 4
    assert os_fixture.close.call_args_list[-2:] == [call(13), call(12)]
    os_fixture.read.assert_not_called()


def test_procfs_rejects_symlink_open(
    reader: LocalEvidenceReader, os_fixture: SimpleNamespace
) -> None:
    def opens() -> Iterator[int]:
        yield from (10, 11, 12)
        raise OSError(errno.ELOOP, "synthetic symlink")

    os_fixture.open.side_effect = opens()
    with pytest.raises(EvidenceUnavailable) as error:
        reader.read_procfs_int(PROCFS_PATH, allowed_values={0, 1})
    assert error.value.reason == ReasonCode.EVIDENCE_IO_ERROR
    os_fixture.read.assert_not_called()
    assert os_fixture.close.call_args_list == [call(10), call(11), call(12)]


def test_symlink_in_parent_path_prevents_leaf_access(
    reader: LocalEvidenceReader, os_fixture: SimpleNamespace
) -> None:
    os_fixture.open.side_effect = [10, 11, NotADirectoryError(errno.ENOTDIR, "fixture")]
    with pytest.raises(EvidenceUnavailable) as error:
        reader.read_procfs_int(PROCFS_PATH, allowed_values={0, 1})
    assert error.value.reason == ReasonCode.EVIDENCE_IO_ERROR
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    assert os_fixture.open.call_args_list[-1] == call("sys", flags, dir_fd=11)
    assert os_fixture.close.call_args_list == [call(10), call(11)]
    os_fixture.fstat.assert_not_called()
    os_fixture.read.assert_not_called()


def test_parent_close_failure_closes_the_new_descriptor_once(
    reader: LocalEvidenceReader, os_fixture: SimpleNamespace
) -> None:
    os_fixture.close.side_effect = [OSError(errno.EIO, "fixture"), None]
    with pytest.raises(EvidenceUnavailable) as error:
        reader.read_metadata(METADATA_PATH)
    assert error.value.reason == ReasonCode.EVIDENCE_IO_ERROR
    assert os_fixture.close.call_args_list == [call(10), call(11)]
    os_fixture.lstat.assert_not_called()


def test_procfs_verification_accepts_linux_filesystem_magic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fstatfs(fd: int, filesystem: ctypes.Array[ctypes.c_long]) -> int:
        assert fd == 42
        filesystem[0] = 0x9FA0
        return 0

    monkeypatch.setattr(evidence, "_libc", lambda: SimpleNamespace(fstatfs=fstatfs))
    evidence._require_procfs(42)


def test_procfs_verification_failure_keeps_the_kernel_errno() -> None:
    with pytest.raises(OSError) as error:
        evidence._require_procfs(-1)
    assert error.value.errno == errno.EBADF


@pytest.mark.parametrize("symlink", [False, True])
def test_procfs_reader_rejects_real_foreign_entries_in_repository(
    reader: LocalEvidenceReader, monkeypatch: pytest.MonkeyPatch, symlink: bool
) -> None:
    with TemporaryDirectory(prefix=".evidence-test-", dir=Path.cwd()) as directory:
        fixture = Path(directory) / "fixture_flag"
        if symlink:
            target = fixture.with_name("target")
            target.write_bytes(b"1\n")
            fixture.symlink_to(target.name)
        else:
            fixture.write_bytes(b"1\n")
        fd = os.open(directory, os.O_PATH | os.O_DIRECTORY)
        try:
            monkeypatch.setattr(
                evidence,
                "_parent_directory",
                Mock(return_value=nullcontext((fd, fixture.name))),
            )
            descriptors = Mock(side_effect=AssertionError("Unexpected content open."))
            monkeypatch.setattr(evidence, "_proc_descriptors", descriptors)
            with pytest.raises(EvidenceUnavailable) as error:
                reader.read_procfs_int(PROCFS_PATH, allowed_values={0, 1})
            assert error.value.reason == ReasonCode.INVALID_VALUE
            descriptors.assert_not_called()
        finally:
            os.close(fd)


def test_procfs_reader_rejects_foreign_descriptor_directory(
    reader: LocalEvidenceReader, os_fixture: SimpleNamespace
) -> None:
    os_fixture.require_procfs.side_effect = [
        None,
        None,
        EvidenceUnavailable(ReasonCode.INVALID_VALUE),
    ]
    with pytest.raises(EvidenceUnavailable) as error:
        reader.read_procfs_int(PROCFS_PATH, allowed_values={0, 1})
    assert error.value.reason == ReasonCode.INVALID_VALUE
    assert os_fixture.open.call_count == 6
    assert os_fixture.close.call_args_list[-4:] == [call(fd) for fd in (15, 14, 13, 12)]
    os_fixture.read.assert_not_called()


def test_procfs_reader_rejects_a_different_inode_after_reopen(
    reader: LocalEvidenceReader, os_fixture: SimpleNamespace
) -> None:
    entry = os_fixture.fstat.return_value
    os_fixture.fstat.side_effect = [
        entry,
        SimpleNamespace(st_mode=entry.st_mode, st_dev=entry.st_dev, st_ino=3),
    ]
    with pytest.raises(EvidenceUnavailable) as error:
        reader.read_procfs_int(PROCFS_PATH, allowed_values={0, 1})
    assert error.value.reason == ReasonCode.UNSTABLE_EVIDENCE
    assert os_fixture.close.call_args_list[-5:] == [
        call(fd) for fd in (16, 15, 14, 13, 12)
    ]
    os_fixture.read.assert_not_called()


def test_procfs_partial_read_is_discarded_and_other_checks_continue(
    os_fixture: SimpleNamespace,
) -> None:
    os_fixture.open.side_effect = iter(range(10, 26))
    os_fixture.read.side_effect = [
        b"0",
        PermissionError("synthetic diagnostic"),
        b"1",
        b"",
    ]
    reader = LocalEvidenceReader(procfs_paths=PROCFS_PATHS)
    report = AuditRunner(CheckRegistry(BUILTIN_CHECKS), reader).run(
        ["KR-001", "KR-002"]
    )
    unavailable, passed = report.results
    assert (unavailable.status, unavailable.reason, unavailable.evidence) == (
        CheckStatus.UNAVAILABLE,
        ReasonCode.PERMISSION_DENIED,
        (),
    )
    assert (passed.status, passed.reason) == (CheckStatus.PASS, ReasonCode.POLICY_MET)
    assert sorted(closed.args[0] for closed in os_fixture.close.call_args_list) == list(
        range(10, 26)
    )
    assert "synthetic diagnostic" not in report.model_dump_json()


def _interface_entry(name: str, *, directory: bool = True) -> SimpleNamespace:
    return SimpleNamespace(name=name, is_dir=Mock(return_value=directory))


@pytest.fixture
def ipv4_os(os_fixture: SimpleNamespace) -> SimpleNamespace:
    os_fixture.open.side_effect = iter(range(10, 21))
    os_fixture.scandir = Mock()
    os_fixture.fsencode = os.fsencode
    return os_fixture


def test_ipv4_inventory_returns_only_interface_directories(
    reader: LocalEvidenceReader, ipv4_os: SimpleNamespace
) -> None:
    all_entry, default_entry, loopback, interface = (
        _interface_entry(name) for name in ("all", "default", "lo", "fixture.10")
    )
    ipv4_os.scandir.return_value = nullcontext(
        iter([all_entry, default_entry, loopback, interface])
    )

    assert reader.list_ipv4_interfaces() == frozenset({"lo", "fixture.10"})
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    assert ipv4_os.open.call_args_list[-1] == call("conf", flags, dir_fd=14)
    ipv4_os.require_procfs.assert_called_once_with(15)
    ipv4_os.scandir.assert_called_once_with(15)
    assert ipv4_os.close.call_args_list[-2:] == [call(15), call(14)]
    all_entry.is_dir.assert_not_called()
    default_entry.is_dir.assert_not_called()
    loopback.is_dir.assert_called_once_with(follow_symlinks=False)
    interface.is_dir.assert_called_once_with(follow_symlinks=False)
    ipv4_os.read.assert_not_called()


@pytest.mark.parametrize(
    ("names", "directory", "reason"),
    [
        (("all", "default"), True, ReasonCode.EVIDENCE_MISSING),
        (("lo", "../fixture"), True, ReasonCode.INVALID_VALUE),
        (("lo", "fixture\x1b"), True, ReasonCode.INVALID_VALUE),
        (("fixture0",), False, ReasonCode.INVALID_VALUE),
    ],
)
def test_ipv4_inventory_rejects_missing_or_invalid_entries(
    reader: LocalEvidenceReader,
    ipv4_os: SimpleNamespace,
    names: tuple[str, ...],
    directory: bool,
    reason: ReasonCode,
) -> None:
    ipv4_os.scandir.return_value = nullcontext(
        _interface_entry(name, directory=directory) for name in names
    )
    with pytest.raises(EvidenceUnavailable) as error:
        reader.list_ipv4_interfaces()
    assert error.value.reason == reason
    assert ipv4_os.close.call_args_list[-2:] == [call(15), call(14)]


def test_ipv4_interface_enumeration_stops_at_the_bound(
    reader: LocalEvidenceReader,
    ipv4_os: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(evidence, "MAX_IPV4_INTERFACES", 2)
    consumed = []

    def entries() -> Iterator[SimpleNamespace]:
        for name in ("all", "default", "lo", "fixture0", "fixture1", "fixture2"):
            consumed.append(name)
            yield _interface_entry(name)

    ipv4_os.scandir.return_value = nullcontext(entries())
    with pytest.raises(EvidenceUnavailable) as error:
        reader.list_ipv4_interfaces()
    assert error.value.reason == ReasonCode.INVALID_VALUE
    assert consumed == ["all", "default", "lo", "fixture0", "fixture1"]
    assert ipv4_os.close.call_args_list[-2:] == [call(15), call(14)]


def test_ipv4_inventory_normalizes_denial(
    reader: LocalEvidenceReader, ipv4_os: SimpleNamespace
) -> None:
    ipv4_os.scandir.side_effect = PermissionError("synthetic fixture name")
    with pytest.raises(EvidenceUnavailable) as error:
        reader.list_ipv4_interfaces()
    assert error.value.reason == ReasonCode.PERMISSION_DENIED
    assert "synthetic fixture name" not in str(error.value)
    assert ipv4_os.close.call_args_list[-2:] == [call(15), call(14)]


def test_ipv4_inventory_does_not_enumerate_a_foreign_mount(
    reader: LocalEvidenceReader, ipv4_os: SimpleNamespace
) -> None:
    ipv4_os.require_procfs.side_effect = EvidenceUnavailable(ReasonCode.INVALID_VALUE)
    with pytest.raises(EvidenceUnavailable) as error:
        reader.list_ipv4_interfaces()
    assert error.value.reason == ReasonCode.INVALID_VALUE
    ipv4_os.scandir.assert_not_called()
    assert ipv4_os.close.call_args_list[-2:] == [call(15), call(14)]


@pytest.mark.parametrize(
    ("interface", "flag"),
    [
        ("../fixture", "accept_redirects"),
        ("default", "accept_redirects"),
        ("fixture/other", "accept_redirects"),
        ("fixture:other", "accept_redirects"),
        ("fixture other", "accept_redirects"),
        ("fixture\x00", "accept_redirects"),
        ("é" * 8, "accept_redirects"),
        ("lo", "../ip_forward"),
    ],
)
def test_ipv4_rejects_unapproved_path_components_before_open(
    reader: LocalEvidenceReader, ipv4_os: SimpleNamespace, interface: str, flag: str
) -> None:
    with pytest.raises(ValueError):
        reader.read_ipv4_flag(interface, cast(IPv4ConfFlag, flag))
    ipv4_os.open.assert_not_called()


@pytest.mark.parametrize("interface", ["all", "lo", "fixture0"])
def test_ipv4_reads_only_the_named_allowed_flag(
    reader: LocalEvidenceReader, ipv4_os: SimpleNamespace, interface: str
) -> None:
    assert reader.read_ipv4_flag(interface, "accept_source_route") == 1
    directory = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    assert ipv4_os.open.call_args_list[-5:] == [
        call(interface, directory, dir_fd=15),
        call("accept_source_route", file, dir_fd=16),
        call("/proc", directory, dir_fd=None),
        call("self/fd", directory, dir_fd=18),
        call("17", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=19),
    ]
    assert ipv4_os.read.call_args_list == [
        call(20, MAX_PROCFS_BYTES + 1),
        call(20, MAX_PROCFS_BYTES - 1),
    ]
    assert ipv4_os.close.call_args_list[-5:] == [
        call(fd) for fd in (20, 19, 18, 17, 16)
    ]
