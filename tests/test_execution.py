import os
import stat
import subprocess
from dataclasses import replace
from typing import cast
from unittest.mock import Mock

import pytest
import typer
from typer.testing import CliRunner

from sentinel_audit.checks import BUILTIN_CHECKS
from sentinel_audit.cli import app, create_app
from sentinel_audit.core.evidence import (
    EvidenceReader,
    EvidenceUnavailable,
    FileMetadata,
)
from sentinel_audit.core.models import (
    CheckMetadata,
    CheckOutcome,
    CheckStatus,
    EvidenceFact,
    ReasonCode,
    Severity,
)
from sentinel_audit.core.registry import AuditOptions, Check, CheckRegistry, NetworkRole
from sentinel_audit.core.runner import AuditRunner


def fixture_check(
    number: int,
    *,
    status: CheckStatus = CheckStatus.PASS,
    reason: ReasonCode = ReasonCode.POLICY_MET,
) -> tuple[Check, Mock]:
    evidence = (
        (EvidenceFact(name="fixture_flag", value=status == CheckStatus.PASS),)
        if status in {CheckStatus.PASS, CheckStatus.FAIL}
        else ()
    )
    callback = Mock(
        return_value=CheckOutcome(status=status, reason=reason, evidence=evidence)
    )
    check = Check(
        metadata=CheckMetadata(
            check_id=f"TEST-{number:03}",
            title=f"Synthetic check {number}",
            failure_severity=Severity.LOW,
        ),
        evaluate=callback,
        evidence_fields=frozenset({"fixture_flag"}),
    )
    return check, callback


def test_registry_rejects_duplicate_registrations() -> None:
    check, _ = fixture_check(1)
    with pytest.raises(ValueError, match="Duplicate check ID"):
        CheckRegistry([check, check])


def test_programmatic_options_reject_unknown_network_roles() -> None:
    with pytest.raises(ValueError):
        AuditOptions(network_role=cast(NetworkRole, "fixture-role"))
    assert AuditOptions(network_role=cast(NetworkRole, "router")).network_role is (
        NetworkRole.ROUTER
    )


def test_runner_isolates_errors_and_preserves_typed_unavailable_evidence() -> None:
    broken, break_check = fixture_check(1)
    unavailable, deny_access = fixture_check(2)
    invalid, return_unsafe_evidence = fixture_check(3)
    passing, return_valid_evidence = fixture_check(4)
    break_check.side_effect = RuntimeError("synthetic internal diagnostic")
    deny_access.side_effect = EvidenceUnavailable(ReasonCode.PERMISSION_DENIED)
    return_unsafe_evidence.return_value = CheckOutcome(
        status=CheckStatus.PASS,
        reason=ReasonCode.POLICY_MET,
        evidence=(EvidenceFact(name="undeclared", value=7),),
    )
    fact = EvidenceFact(name="fixture_flag", value=True)
    return_valid_evidence.return_value = CheckOutcome(
        status=CheckStatus.PASS, reason=ReasonCode.POLICY_MET, evidence=(fact,)
    )

    registry = CheckRegistry([passing, invalid, unavailable, broken])
    reader = Mock(spec=EvidenceReader)
    options = AuditOptions(network_role=NetworkRole.ROUTER)
    ids = ["TEST-004", "TEST-001", "TEST-003", "TEST-002", "TEST-001"]
    report = AuditRunner(registry, reader).run(ids, options)

    assert [
        (result.check_id, result.status, result.reason) for result in report.results
    ] == [
        ("TEST-001", CheckStatus.ERROR, ReasonCode.CHECK_ERROR),
        ("TEST-002", CheckStatus.UNAVAILABLE, ReasonCode.PERMISSION_DENIED),
        ("TEST-003", CheckStatus.ERROR, ReasonCode.CHECK_ERROR),
        ("TEST-004", CheckStatus.PASS, ReasonCode.POLICY_MET),
    ]
    assert report.results[-1].evidence == (fact,)
    assert report.totals[CheckStatus.ERROR] == 2
    assert report.totals[CheckStatus.FAIL] == 0
    assert "synthetic internal diagnostic" not in report.model_dump_json()
    assert "undeclared" not in report.model_dump_json()
    for callback in (
        break_check,
        deny_access,
        return_unsafe_evidence,
        return_valid_evidence,
    ):
        callback.assert_called_once_with(reader, options)


@pytest.mark.parametrize("missing_all", [False, True])
def test_runner_rejects_pass_without_all_declared_evidence(missing_all: bool) -> None:
    check, evaluate = fixture_check(1)
    check = replace(check, evidence_fields=check.evidence_fields | {"second_flag"})
    if missing_all:
        evaluate.return_value = evaluate.return_value.model_copy(
            update={"evidence": ()}
        )
    app = create_app(CheckRegistry([check]), Mock(spec=EvidenceReader))

    result = CliRunner().invoke(app, ["run"])

    assert result.exit_code == 3
    assert "Status: ERROR (CHECK_ERROR)" in result.stdout
    assert "Status: PASS (POLICY_MET)" not in result.stdout


def test_runner_preserves_context_across_independent_audits() -> None:
    check, _ = fixture_check(1)
    runner = AuditRunner(CheckRegistry([check]), Mock(spec=EvidenceReader))
    router = runner.run(options=AuditOptions(NetworkRole.ROUTER, "synthetic"))
    unspecified = runner.run()
    non_router = runner.run(options=AuditOptions(NetworkRole.NON_ROUTER))

    assert router.context.model_dump(mode="json") == {
        "evidence_source": "synthetic",
        "network_role": "router",
    }
    assert unspecified.context.model_dump(mode="json") == {
        "evidence_source": "local",
        "network_role": None,
    }
    assert non_router.context.network_role == NetworkRole.NON_ROUTER
    assert router.context.network_role == NetworkRole.ROUTER


def test_cli_lists_sorted_metadata_without_collecting_evidence() -> None:
    first, first_eval = fixture_check(1)
    last, last_eval = fixture_check(2)
    reader = Mock(spec=EvidenceReader)
    result = CliRunner().invoke(
        create_app(CheckRegistry([last, first]), reader), ["list"]
    )
    assert result.exit_code == 0
    assert result.stdout.splitlines() == [
        "TEST-001  Synthetic check 1",
        "TEST-002  Synthetic check 2",
    ]
    first_eval.assert_not_called()
    last_eval.assert_not_called()
    assert reader.mock_calls == []


@pytest.mark.parametrize(
    "options",
    [
        ["--check", "TEST-001", "--check", "\x1b[31mfixture-unknown"],
        ["--check", ""],
        ["--check"],
        ["--network-role", "\x1b[31mfixture-unknown"],
        ["--network-role", ""],
    ],
)
def test_cli_validates_inputs_before_running_checks(options: list[str]) -> None:
    check, evaluate = fixture_check(1)
    reader = Mock(spec=EvidenceReader)
    result = CliRunner().invoke(
        create_app(CheckRegistry([check]), reader), ["run", *options]
    )
    assert result.exit_code == 2
    assert "fixture-unknown" not in result.output
    assert "\x1b" not in result.output
    evaluate.assert_not_called()
    assert reader.mock_calls == []


def test_cli_runs_only_selected_checks_and_forwards_role() -> None:
    excluded, excluded_eval = fixture_check(1)
    selected, selected_eval = fixture_check(2)
    reader = Mock(spec=EvidenceReader)
    result = CliRunner().invoke(
        create_app(CheckRegistry([excluded, selected]), reader),
        ["run", "--check", "TEST-002", "--network-role", "non-router"],
    )
    assert result.exit_code == 0
    assert "Checks evaluated (1)" in result.stdout
    excluded_eval.assert_not_called()
    selected_eval.assert_called_once_with(reader, AuditOptions(NetworkRole.NON_ROUTER))


@pytest.mark.parametrize(
    ("outcomes", "exit_code"),
    [
        (
            [
                (CheckStatus.PASS, ReasonCode.POLICY_MET),
                (CheckStatus.NOT_APPLICABLE, ReasonCode.ROLE_OUT_OF_SCOPE),
            ],
            0,
        ),
        (
            [
                (CheckStatus.PASS, ReasonCode.POLICY_MET),
                (CheckStatus.UNAVAILABLE, ReasonCode.INVALID_VALUE),
            ],
            2,
        ),
        ([(CheckStatus.NOT_APPLICABLE, ReasonCode.ROLE_OUT_OF_SCOPE)], 2),
        (
            [
                (CheckStatus.FAIL, ReasonCode.POLICY_VIOLATION),
                (CheckStatus.UNAVAILABLE, ReasonCode.INVALID_VALUE),
            ],
            1,
        ),
        (
            [
                (CheckStatus.FAIL, ReasonCode.POLICY_VIOLATION),
                (CheckStatus.ERROR, ReasonCode.CHECK_ERROR),
            ],
            3,
        ),
    ],
)
def test_cli_exit_code_precedence(
    outcomes: list[tuple[CheckStatus, ReasonCode]], exit_code: int
) -> None:
    checks = [
        fixture_check(number, status=status, reason=reason)[0]
        for number, (status, reason) in enumerate(outcomes, start=1)
    ]
    result = CliRunner().invoke(
        create_app(CheckRegistry(checks), Mock(spec=EvidenceReader)), ["run"]
    )
    assert result.exit_code == exit_code


def test_cli_abort_uses_interruption_exit_code(monkeypatch: pytest.MonkeyPatch) -> None:
    registry = CheckRegistry()
    monkeypatch.setattr(registry, "list_metadata", Mock(side_effect=typer.Abort))
    result = CliRunner().invoke(
        create_app(registry, Mock(spec=EvidenceReader)), ["list"]
    )

    assert result.exit_code == 130
    assert result.stdout == ""
    assert result.stderr == "The audit was interrupted.\n"


def test_interrupted_audit_cannot_report_a_confirmed_failure() -> None:
    failing, _ = fixture_check(
        1, status=CheckStatus.FAIL, reason=ReasonCode.POLICY_VIOLATION
    )
    interrupted, evaluate = fixture_check(2)
    evaluate.side_effect = KeyboardInterrupt
    app = create_app(CheckRegistry([failing, interrupted]), Mock(spec=EvidenceReader))
    invoke = CliRunner().invoke

    completed = invoke(app, ["run", "--format", "json", "--check", "TEST-001"])
    aborted = invoke(app, ["run", "--format", "json"])

    assert completed.exit_code == 1
    assert '"status": "FAIL"' in completed.stdout
    assert aborted.exit_code == 130
    assert aborted.stdout == ""
    evaluate.assert_called_once()


def test_cli_handles_an_empty_catalog() -> None:
    empty_app = create_app(CheckRegistry(), Mock(spec=EvidenceReader))
    invoke = CliRunner().invoke
    listing = invoke(empty_app, ["list"])
    audit = invoke(empty_app, ["run"])
    assert listing.exit_code == 0
    assert listing.stdout == "No checks are registered.\n"
    assert audit.exit_code == 2
    assert audit.stderr == "No checks are registered.\n"


def test_default_cli_lists_the_phase_two_catalog() -> None:
    listing = CliRunner().invoke(app, ["list"])
    assert listing.exit_code == 0
    assert [line.split()[0] for line in listing.stdout.splitlines()] == [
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
    ]


def test_full_builtin_catalog_uses_no_subprocesses_or_shell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spawn = Mock(side_effect=AssertionError("Unexpected subprocess."))
    shell = Mock(side_effect=AssertionError("Unexpected shell."))
    monkeypatch.setattr(subprocess, "Popen", spawn)
    monkeypatch.setattr(os, "system", shell)
    reader = Mock(spec=EvidenceReader)
    reader.read_metadata.side_effect = [FileMetadata(stat.S_IFREG | 0o644, 0)] * 4 + [
        FileMetadata(stat.S_IFDIR | 0o1777, 0)
    ]
    reader.read_procfs_int.side_effect = [2, 1, 1, 1, 1, 0, 0]
    reader.list_ipv4_interfaces.return_value = frozenset({"lo"})
    reader.read_ipv4_flag.return_value = 0
    result = CliRunner().invoke(
        create_app(CheckRegistry(BUILTIN_CHECKS), reader),
        ["run", "--network-role", "non-router"],
    )
    assert result.exit_code == 0
    assert result.stdout.count("Status: PASS (POLICY_MET)") == len(BUILTIN_CHECKS)
    spawn.assert_not_called()
    shell.assert_not_called()
