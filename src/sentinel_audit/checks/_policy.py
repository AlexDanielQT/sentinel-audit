from collections.abc import Collection

from ..core.evidence import EvidenceUnavailable
from ..core.models import CheckOutcome, CheckStatus, EvidenceFact, ReasonCode


def validate_policy_value(value: int, allowed: Collection[int]) -> int:
    if type(value) is not int or value not in allowed:
        raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
    return value


def policy_outcome(met: bool, evidence: tuple[EvidenceFact, ...]) -> CheckOutcome:
    if met:
        return CheckOutcome(
            status=CheckStatus.PASS, reason=ReasonCode.POLICY_MET, evidence=evidence
        )
    return CheckOutcome(
        status=CheckStatus.FAIL, reason=ReasonCode.POLICY_VIOLATION, evidence=evidence
    )


def aggregate_outcome(
    evaluated: int,
    violations: int,
    unavailable: ReasonCode | None,
    evidence: tuple[EvidenceFact, ...],
) -> CheckOutcome:
    if unavailable is None:
        return policy_outcome(not violations, evidence)
    return CheckOutcome(
        status=CheckStatus.FAIL if violations else CheckStatus.UNAVAILABLE,
        reason=ReasonCode.POLICY_VIOLATION if violations else unavailable,
        evidence=evidence,
        coverage_gap=unavailable if evaluated else None,
    )
