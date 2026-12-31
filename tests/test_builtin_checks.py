import stat
from collections.abc import Collection
from unittest.mock import Mock, call

import pytest

from sentinel_audit.checks import BUILTIN_CHECKS, PROCFS_PATHS
from sentinel_audit.core.evidence import (
    EvidenceReader,
    EvidenceUnavailable,
    FileMetadata,
    LocalEvidenceReader,
)
from sentinel_audit.core.models import (
    CheckResult,
    CheckStatus,
    EvidenceCoverage,
    ReasonCode,
    Severity,
)
from sentinel_audit.core.registry import AuditOptions, CheckRegistry, NetworkRole
from sentinel_audit.core.runner import AuditRunner

_SYNTHETIC_INTERFACE = "fixture0"
_INTERFACES = frozenset({"lo", _SYNTHETIC_INTERFACE})
_NON_ROUTER = AuditOptions(NetworkRole.NON_ROUTER)
_ROUTER = AuditOptions(NetworkRole.ROUTER)
_ALL_IDS = (
    "FS-001",
    "FS-002",
    "FS-003",
    "KR-001",
    "KR-002",
    "KR-003",
    "KR-004",
    "KR-005",
    "KR-006",
    "NW-001",
    "NW-002",
    "NW-003",
)


@pytest.fixture
def reader() -> Mock:
    return Mock(spec=EvidenceReader)


def _result(
    reader: EvidenceReader, check_id: str, options: AuditOptions | None = None
) -> CheckResult:
    return (
        AuditRunner(CheckRegistry(BUILTIN_CHECKS), reader)
        .run([check_id], options)
        .results[0]
    )


@pytest.mark.parametrize(
    ("check_id", "mode", "uid", "status", "reason"),
    [
        ("FS-001", stat.S_IFREG | 0o644, 0, CheckStatus.PASS, ReasonCode.POLICY_MET),
        (
            "FS-001",
            stat.S_IFREG | 0o644,
            1,
            CheckStatus.FAIL,
            ReasonCode.POLICY_VIOLATION,
        ),
        (
            "FS-001",
            stat.S_IFLNK | 0o777,
            0,
            CheckStatus.FAIL,
            ReasonCode.POLICY_VIOLATION,
        ),
        (
            "FS-001",
            stat.S_IFDIR | 0o755,
            0,
            CheckStatus.FAIL,
            ReasonCode.POLICY_VIOLATION,
        ),
        ("FS-002", stat.S_IFREG | 0o644, 0, CheckStatus.PASS, ReasonCode.POLICY_MET),
        (
            "FS-002",
            stat.S_IFREG | 0o664,
            0,
            CheckStatus.FAIL,
            ReasonCode.POLICY_VIOLATION,
        ),
        (
            "FS-002",
            stat.S_IFREG | 0o646,
            0,
            CheckStatus.FAIL,
            ReasonCode.POLICY_VIOLATION,
        ),
        (
            "FS-002",
            stat.S_IFLNK | 0o777,
            0,
            CheckStatus.UNAVAILABLE,
            ReasonCode.INVALID_VALUE,
        ),
    ],
)
def test_account_controls(
    reader: Mock,
    check_id: str,
    mode: int,
    uid: int,
    status: CheckStatus,
    reason: ReasonCode,
) -> None:
    reader.read_metadata.side_effect = [
        FileMetadata(stat.S_IFREG | 0o644, 0),
        FileMetadata(mode, uid),
    ]
    result = _result(reader, check_id)
    assert (result.status, result.reason) == (status, reason)
    assert result.failure_severity == Severity.HIGH
    reader.read_metadata.assert_has_calls([call("/etc/passwd"), call("/etc/group")])


@pytest.mark.parametrize(
    ("check_id", "violating_mode"),
    [("FS-001", stat.S_IFLNK | 0o777), ("FS-002", stat.S_IFREG | 0o664)],
)
def test_account_violation_takes_precedence_over_missing_operand(
    reader: Mock, check_id: str, violating_mode: int
) -> None:
    reader.read_metadata.side_effect = [
        EvidenceUnavailable(ReasonCode.PERMISSION_DENIED),
        FileMetadata(violating_mode, 0),
    ]
    result = _result(reader, check_id)
    assert result.status == CheckStatus.FAIL
    assert result.coverage == EvidenceCoverage.PARTIAL
    assert result.coverage_gap == ReasonCode.PERMISSION_DENIED
    assert {fact.name: fact.value for fact in result.evidence} == {
        "evaluated_files": 1,
        "violating_files": 1,
    }


@pytest.mark.parametrize(
    ("mode", "status"),
    [
        (stat.S_IFDIR | 0o1777, CheckStatus.PASS),
        (stat.S_IFDIR | 0o770, CheckStatus.PASS),
        (stat.S_IFDIR | 0o777, CheckStatus.FAIL),
        (stat.S_IFREG | 0o777, CheckStatus.UNAVAILABLE),
        (stat.S_IFLNK | 0o777, CheckStatus.UNAVAILABLE),
    ],
)
def test_shared_temp_directory(reader: Mock, mode: int, status: CheckStatus) -> None:
    reader.read_metadata.return_value = FileMetadata(mode, 0)
    assert _result(reader, "FS-003").status == status
    reader.read_metadata.assert_called_once_with("/tmp")


_INTEGER_POLICIES = (
    ("KR-001", "/proc/sys/kernel/randomize_va_space", {2}, {0, 1}),
    ("KR-002", "/proc/sys/kernel/kptr_restrict", {1, 2}, {0}),
    ("KR-003", "/proc/sys/kernel/dmesg_restrict", {1}, {0}),
    ("KR-004", "/proc/sys/fs/protected_hardlinks", {1}, {0}),
    ("KR-005", "/proc/sys/fs/protected_symlinks", {1}, {0}),
    ("KR-006", "/proc/sys/fs/suid_dumpable", {0}, {1, 2}),
    ("NW-001", "/proc/sys/net/ipv4/ip_forward", {0}, {1}),
)


@pytest.mark.parametrize(("check_id", "path", "passing", "failing"), _INTEGER_POLICIES)
def test_integer_policies(
    monkeypatch: pytest.MonkeyPatch,
    check_id: str,
    path: str,
    passing: set[int],
    failing: set[int],
) -> None:
    reader = LocalEvidenceReader(procfs_paths=PROCFS_PATHS)
    read = Mock()
    monkeypatch.setattr(reader, "_read_procfs_int", read)
    for value in sorted(passing | failing):
        read.return_value = value
        result = _result(reader, check_id, _NON_ROUTER)
        assert result.status == (
            CheckStatus.PASS if value in passing else CheckStatus.FAIL
        )
        assert [(fact.name, fact.value) for fact in result.evidence] == [
            ("value", value)
        ]
    assert read.call_args_list == [
        call(path, allowed_values=passing | failing) for _ in passing | failing
    ]


@pytest.mark.parametrize(("check_id", "path", "passing", "failing"), _INTEGER_POLICIES)
def test_integer_policies_do_not_interpret_unknown_values(
    reader: Mock, check_id: str, path: str, passing: set[int], failing: set[int]
) -> None:
    def read_unknown(requested_path: str, *, allowed_values: Collection[int]) -> int:
        assert requested_path == path
        assert allowed_values == passing | failing
        if 9 not in allowed_values:
            raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
        return 9

    reader.read_procfs_int.side_effect = read_unknown
    result = _result(reader, check_id, _NON_ROUTER)
    assert (result.status, result.reason, result.evidence) == (
        CheckStatus.UNAVAILABLE,
        ReasonCode.INVALID_VALUE,
        (),
    )


@pytest.mark.parametrize("check_id", _ALL_IDS)
@pytest.mark.parametrize(
    "reason", [ReasonCode.PERMISSION_DENIED, ReasonCode.EVIDENCE_MISSING]
)
def test_every_control_handles_missing_or_denied_evidence(
    reader: Mock, check_id: str, reason: ReasonCode
) -> None:
    for method in (
        reader.read_metadata,
        reader.read_procfs_int,
        reader.list_ipv4_interfaces,
        reader.read_ipv4_flag,
    ):
        method.side_effect = EvidenceUnavailable(reason)
    result = _result(reader, check_id, _NON_ROUTER)
    assert (result.status, result.reason) == (CheckStatus.UNAVAILABLE, reason)
    assert result.coverage == EvidenceCoverage.NONE


@pytest.mark.parametrize("check_id", ["NW-001", "NW-002"])
@pytest.mark.parametrize(
    ("options", "status", "reason"),
    [
        (AuditOptions(), CheckStatus.UNAVAILABLE, ReasonCode.ROLE_UNSPECIFIED),
        (_ROUTER, CheckStatus.NOT_APPLICABLE, ReasonCode.ROLE_OUT_OF_SCOPE),
    ],
)
def test_role_based_controls_do_not_collect_out_of_scope_evidence(
    reader: Mock,
    check_id: str,
    options: AuditOptions,
    status: CheckStatus,
    reason: ReasonCode,
) -> None:
    result = _result(reader, check_id, options)
    assert (result.status, result.reason) == (status, reason)
    assert result.coverage == (
        EvidenceCoverage.NOT_APPLICABLE
        if status == CheckStatus.NOT_APPLICABLE
        else EvidenceCoverage.NONE
    )
    assert reader.mock_calls == []


@pytest.mark.parametrize(
    ("check_id", "flag", "options"),
    [
        ("NW-002", "accept_redirects", _NON_ROUTER),
        ("NW-003", "accept_source_route", AuditOptions()),
        ("NW-003", "accept_source_route", _ROUTER),
    ],
)
@pytest.mark.parametrize(
    ("values", "status", "reason"),
    [
        ((0, 0, 0), CheckStatus.PASS, ReasonCode.POLICY_MET),
        ((1, 0, 0), CheckStatus.FAIL, ReasonCode.POLICY_VIOLATION),
        ((0, 1, 0), CheckStatus.FAIL, ReasonCode.POLICY_VIOLATION),
        ((0, 0, 1), CheckStatus.FAIL, ReasonCode.POLICY_VIOLATION),
        (
            (0, EvidenceUnavailable(ReasonCode.PERMISSION_DENIED), 0),
            CheckStatus.UNAVAILABLE,
            ReasonCode.PERMISSION_DENIED,
        ),
        (
            (EvidenceUnavailable(ReasonCode.INVALID_VALUE), 0, 0),
            CheckStatus.UNAVAILABLE,
            ReasonCode.INVALID_VALUE,
        ),
        (
            (0, EvidenceUnavailable(ReasonCode.EVIDENCE_MISSING), 1),
            CheckStatus.FAIL,
            ReasonCode.POLICY_VIOLATION,
        ),
    ],
)
def test_ipv4_aggregates_all_and_each_interface(
    reader: Mock,
    check_id: str,
    flag: str,
    options: AuditOptions,
    values: tuple[int | EvidenceUnavailable, ...],
    status: CheckStatus,
    reason: ReasonCode,
) -> None:
    reader.list_ipv4_interfaces.return_value = _INTERFACES
    reader.read_ipv4_flag.side_effect = values
    result = _result(reader, check_id, options)
    assert (result.status, result.reason) == (status, reason)
    assert reader.mock_calls == [
        call.list_ipv4_interfaces(),
        call.read_ipv4_flag("all", flag),
        call.read_ipv4_flag(_SYNTHETIC_INTERFACE, flag),
        call.read_ipv4_flag("lo", flag),
        call.list_ipv4_interfaces(),
    ]
    assert {fact.name: fact.value for fact in result.evidence} == {
        "evaluated_flags": sum(isinstance(value, int) for value in values),
        "enabled_flags": values.count(1),
    }
    gaps = [value.reason for value in values if isinstance(value, EvidenceUnavailable)]
    assert result.coverage == (
        EvidenceCoverage.PARTIAL if gaps else EvidenceCoverage.COMPLETE
    )
    assert result.coverage_gap == (gaps[0] if gaps else None)
    assert _SYNTHETIC_INTERFACE not in result.model_dump_json()


@pytest.mark.parametrize("check_id", ["NW-002", "NW-003"])
@pytest.mark.parametrize("enabled", [0, 1])
@pytest.mark.parametrize(
    ("latest", "reason"),
    [
        (frozenset({"lo", "fixture1"}), ReasonCode.UNSTABLE_EVIDENCE),
        (
            EvidenceUnavailable(ReasonCode.PERMISSION_DENIED),
            ReasonCode.PERMISSION_DENIED,
        ),
    ],
)
def test_ipv4_inventory_must_stay_available_and_stable_to_pass(
    reader: Mock,
    check_id: str,
    enabled: int,
    latest: frozenset[str] | EvidenceUnavailable,
    reason: ReasonCode,
) -> None:
    reader.list_ipv4_interfaces.side_effect = [_INTERFACES, latest]
    reader.read_ipv4_flag.side_effect = [0, enabled, 0]
    result = _result(reader, check_id, _NON_ROUTER)
    if enabled:
        assert (result.status, result.reason) == (
            CheckStatus.FAIL,
            ReasonCode.POLICY_VIOLATION,
        )
    else:
        assert (result.status, result.reason) == (CheckStatus.UNAVAILABLE, reason)
    assert result.coverage == EvidenceCoverage.PARTIAL
    assert result.coverage_gap == reason


@pytest.mark.parametrize("check_id", ["NW-002", "NW-003"])
def test_ipv4_all_can_confirm_failure_when_inventory_is_unavailable(
    reader: Mock, check_id: str
) -> None:
    reader.list_ipv4_interfaces.side_effect = EvidenceUnavailable(
        ReasonCode.EVIDENCE_MISSING
    )
    reader.read_ipv4_flag.return_value = 1
    result = _result(reader, check_id, _NON_ROUTER)
    assert result.status == CheckStatus.FAIL
    assert result.coverage == EvidenceCoverage.PARTIAL
    assert result.coverage_gap == ReasonCode.EVIDENCE_MISSING
    assert reader.read_ipv4_flag.call_args.args[0] == "all"
    assert reader.read_ipv4_flag.call_count == 1


@pytest.mark.parametrize("check_id", ["NW-002", "NW-003"])
@pytest.mark.parametrize(
    ("inventory", "reason"),
    [
        (frozenset(), ReasonCode.EVIDENCE_MISSING),
        (frozenset({"all"}), ReasonCode.INVALID_VALUE),
        (frozenset({"default"}), ReasonCode.INVALID_VALUE),
        (frozenset({"bad/name"}), ReasonCode.INVALID_VALUE),
        (frozenset(f"eth{i}" for i in range(1025)), ReasonCode.INVALID_VALUE),
    ],
)
def test_ipv4_rejects_an_insufficient_inventory_from_the_reader(
    reader: Mock, check_id: str, inventory: frozenset[str], reason: ReasonCode
) -> None:
    reader.list_ipv4_interfaces.return_value = inventory
    reader.read_ipv4_flag.return_value = 0

    result = _result(reader, check_id, _NON_ROUTER)

    assert (result.status, result.reason, result.coverage) == (
        CheckStatus.UNAVAILABLE,
        reason,
        EvidenceCoverage.PARTIAL,
    )
    assert reader.read_ipv4_flag.call_count == 1


@pytest.mark.parametrize("check_id", ["NW-002", "NW-003"])
@pytest.mark.parametrize("invalid_flag", [False, 0.0, -1, 2])
def test_ipv4_rejects_invalid_flags_from_the_reader(
    reader: Mock, check_id: str, invalid_flag: object
) -> None:
    reader.list_ipv4_interfaces.return_value = _INTERFACES
    reader.read_ipv4_flag.side_effect = [0, invalid_flag, 0]

    result = _result(reader, check_id, _NON_ROUTER)

    assert (result.status, result.reason) == (
        CheckStatus.UNAVAILABLE,
        ReasonCode.INVALID_VALUE,
    )
    assert {fact.name: fact.value for fact in result.evidence} == {
        "evaluated_flags": 2,
        "enabled_flags": 0,
    }


@pytest.mark.parametrize(("check_id", "path", "passing", "failing"), _INTEGER_POLICIES)
def test_integer_policies_reject_values_outside_the_domain_from_the_reader(
    reader: Mock, check_id: str, path: str, passing: set[int], failing: set[int]
) -> None:
    reader.read_procfs_int.return_value = 9

    result = _result(reader, check_id, _NON_ROUTER)

    assert (result.status, result.reason) == (
        CheckStatus.UNAVAILABLE,
        ReasonCode.INVALID_VALUE,
    )
    reader.read_procfs_int.assert_called_once_with(
        path, allowed_values=passing | failing
    )


@pytest.mark.parametrize(
    ("check_id", "metadata"),
    [
        ("FS-001", FileMetadata(stat.S_IFREG | 0o644, False)),
        ("FS-002", FileMetadata(0x10000 | stat.S_IFREG | 0o644, 0)),
        ("FS-003", FileMetadata(stat.S_IFDIR | 0o1777, -1)),
    ],
)
def test_invalid_file_metadata_cannot_pass(
    reader: Mock, check_id: str, metadata: FileMetadata
) -> None:
    reader.read_metadata.return_value = metadata

    result = _result(reader, check_id)

    assert (result.status, result.reason) == (
        CheckStatus.UNAVAILABLE,
        ReasonCode.INVALID_VALUE,
    )


def test_all_builtin_controls_have_specific_policy_guidance() -> None:
    metadata = CheckRegistry(BUILTIN_CHECKS).list_metadata()
    guidance = {check.recommendation for check in metadata}
    assert len(guidance) == len(_ALL_IDS)
    assert None not in guidance
    assert {str(check.category) for check in metadata} == {
        "Filesystem",
        "Kernel",
        "IPv4",
    }
