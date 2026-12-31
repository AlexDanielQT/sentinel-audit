from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from sentinel_audit.core.models import (
    AuditReport,
    CheckMetadata,
    CheckOutcome,
    CheckResult,
    CheckStatus,
    EvidenceFact,
    ReasonCode,
    Severity,
)


@pytest.mark.parametrize("check_id", ["test-001", "TEST-1", "TEST-001\n"])
def test_metadata_rejects_invalid_ids(check_id: str) -> None:
    with pytest.raises(ValidationError):
        CheckMetadata(
            check_id=check_id, title="Synthetic check", failure_severity=Severity.LOW
        )


@pytest.mark.parametrize(
    "title", [" ", "Fixture\nTitle", "\x1b[31mFixture", "\u202eFixture"]
)
def test_metadata_rejects_nonprintable_titles(title: str) -> None:
    with pytest.raises(ValidationError):
        CheckMetadata(check_id="TEST-001", title=title, failure_severity=Severity.LOW)


@pytest.mark.parametrize("value", ["1", "synthetic-secret", 1.0, None, {"raw": True}])
def test_evidence_rejects_non_scalar_policy_values(value: object) -> None:
    with pytest.raises(ValidationError):
        EvidenceFact.model_validate({"name": "fixture_flag", "value": value})


def test_outcome_rejects_incompatible_reason_and_status() -> None:
    with pytest.raises(ValidationError):
        CheckOutcome(status=CheckStatus.FAIL, reason=ReasonCode.PERMISSION_DENIED)


def test_outcome_rejects_duplicated_evidence_names() -> None:
    fact = EvidenceFact(name="fixture_flag", value=True)
    with pytest.raises(ValidationError):
        CheckOutcome(
            status=CheckStatus.PASS, reason=ReasonCode.POLICY_MET, evidence=(fact, fact)
        )


def test_outcome_rejects_pass_without_evidence() -> None:
    with pytest.raises(ValidationError, match="PASS requires evidence"):
        CheckOutcome(status=CheckStatus.PASS, reason=ReasonCode.POLICY_MET)


@pytest.mark.parametrize(
    ("status", "reason", "gap", "evidence"),
    [
        (CheckStatus.PASS, ReasonCode.POLICY_MET, ReasonCode.PERMISSION_DENIED, True),
        (
            CheckStatus.FAIL,
            ReasonCode.POLICY_VIOLATION,
            ReasonCode.PERMISSION_DENIED,
            False,
        ),
        (CheckStatus.FAIL, ReasonCode.POLICY_VIOLATION, ReasonCode.CHECK_ERROR, True),
        (
            CheckStatus.FAIL,
            ReasonCode.POLICY_VIOLATION,
            ReasonCode.ROLE_UNSPECIFIED,
            True,
        ),
        (
            CheckStatus.UNAVAILABLE,
            ReasonCode.INVALID_VALUE,
            ReasonCode.PERMISSION_DENIED,
            True,
        ),
    ],
)
def test_partial_coverage_requires_valid_evidence_and_collection_gap(
    status: CheckStatus, reason: ReasonCode, gap: ReasonCode, evidence: bool
) -> None:
    facts = (EvidenceFact(name="fixture_flag", value=True),) if evidence else ()
    with pytest.raises(ValidationError, match="Partial coverage"):
        CheckOutcome(status=status, reason=reason, coverage_gap=gap, evidence=facts)


def test_report_serializes_utc_totals_and_failure_severity() -> None:
    started = datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=-5)))
    result = CheckResult(
        check_id="TEST-001",
        title="Synthetic check",
        failure_severity=Severity.HIGH,
        status=CheckStatus.UNAVAILABLE,
        reason=ReasonCode.PERMISSION_DENIED,
    )
    report = AuditReport(started_at=started, ended_at=started, results=(result,))
    document = report.model_dump(mode="json")
    assert document["schema_version"] == 2
    assert document["policy_version"] == "1"
    assert document["tool_version"]
    assert document["started_at"] == "2026-01-01T05:00:00Z"
    assert document["results"][0]["failure_severity"] == "HIGH"
    assert document["results"][0]["message"] == "Access to evidence was denied."
    assert document["totals"] == {
        "PASS": 0,
        "FAIL": 0,
        "UNAVAILABLE": 1,
        "NOT_APPLICABLE": 0,
        "ERROR": 0,
    }
    assert (
        AuditReport.model_validate_json(report.model_dump_json(round_trip=True))
        == report
    )


def test_report_rejects_naive_timestamps_and_reversed_intervals() -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    with pytest.raises(ValidationError):
        AuditReport(started_at=start.replace(tzinfo=None), ended_at=start, results=())
    with pytest.raises(ValidationError):
        AuditReport(started_at=start, ended_at=start - timedelta(seconds=1), results=())
