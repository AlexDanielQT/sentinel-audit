"""Render deterministic demonstrations using the built-in policies and synthetic evidence."""

import argparse
import stat
from collections.abc import Collection
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sentinel_audit.checks import BUILTIN_CHECKS
from sentinel_audit.core.evidence import EvidenceUnavailable, FileMetadata, IPv4ConfFlag
from sentinel_audit.core.models import AuditReport, NetworkRole, ReasonCode
from sentinel_audit.core.registry import AuditOptions, CheckRegistry
from sentinel_audit.core.runner import AuditRunner
from sentinel_audit.reporting.renderers import render_html, render_json, render_terminal

_STARTED_AT = datetime(2026, 1, 15, 12, tzinfo=UTC)
_VALUES = {
    "/proc/sys/kernel/randomize_va_space": 2,
    "/proc/sys/kernel/kptr_restrict": 2,
    "/proc/sys/kernel/dmesg_restrict": 0,
    "/proc/sys/fs/protected_hardlinks": 1,
    "/proc/sys/fs/suid_dumpable": 0,
    "/proc/sys/net/ipv4/ip_forward": 0,
}


class SyntheticReader:
    def read_metadata(self, path: str) -> FileMetadata:
        match path:
            case "/etc/passwd":
                return FileMetadata(stat.S_IFREG | 0o644, 1000)
            case "/etc/group":
                raise EvidenceUnavailable(ReasonCode.PERMISSION_DENIED)
            case "/tmp":
                return FileMetadata(stat.S_IFDIR | 0o1777, 0)
            case _:
                raise ValueError(f"Unexpected fixture path: {path}")

    def read_procfs_int(self, path: str, *, allowed_values: Collection[int]) -> int:
        if path == "/proc/sys/fs/protected_symlinks":
            raise EvidenceUnavailable(ReasonCode.EVIDENCE_MISSING)
        value = _VALUES[path]
        if value not in allowed_values:
            raise ValueError(f"Fixture value outside policy domain: {path}")
        return value

    def list_ipv4_interfaces(self) -> frozenset[str]:
        return frozenset({"lo", "fixture0"})

    def read_ipv4_flag(self, interface: str, flag: IPv4ConfFlag) -> int:
        if flag == "accept_redirects":
            if interface == "fixture0":
                raise EvidenceUnavailable(ReasonCode.PERMISSION_DENIED)
            if interface == "all":
                return 1
        return 0


def _save(directory: Path, name: str, report: AuditReport) -> None:
    payload = report.model_dump(round_trip=True)
    payload["started_at"] = _STARTED_AT
    payload["ended_at"] = _STARTED_AT + timedelta(seconds=1)
    report = AuditReport.model_validate(payload)
    with (
        (directory / f"{name}.txt").open("w", encoding="utf-8") as terminal,
        redirect_stdout(terminal),
    ):
        render_terminal(report)
    (directory / f"{name}.json").write_text(
        render_json(report) + "\n", encoding="utf-8"
    )
    (directory / f"{name}.html").write_text(
        render_html(report) + "\n", encoding="utf-8"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir", type=Path, default=Path(__file__).resolve().parent / "reports"
    )
    output = parser.parse_args().output_dir
    output.mkdir(parents=True, exist_ok=True)
    runner = AuditRunner(CheckRegistry(BUILTIN_CHECKS), SyntheticReader())
    _save(
        output,
        "workstation",
        runner.run(options=AuditOptions(NetworkRole.NON_ROUTER, "synthetic")),
    )
    _save(
        output,
        "router",
        runner.run(
            ("NW-001", "NW-002", "NW-003"),
            AuditOptions(NetworkRole.ROUTER, "synthetic"),
        ),
    )


if __name__ == "__main__":
    main()
