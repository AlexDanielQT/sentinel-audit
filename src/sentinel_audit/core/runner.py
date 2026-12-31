from collections.abc import Iterable
from datetime import UTC, datetime

from .evidence import EvidenceReader, EvidenceUnavailable
from .models import (
    AuditContext,
    AuditReport,
    CheckOutcome,
    CheckResult,
    CheckStatus,
    ReasonCode,
)
from .registry import AuditOptions, Check, CheckRegistry


class AuditRunner:
    def __init__(self, registry: CheckRegistry, reader: EvidenceReader) -> None:
        self._registry = registry
        self._reader = reader

    def run(
        self,
        check_ids: Iterable[str] | None = None,
        options: AuditOptions | None = None,
    ) -> AuditReport:
        checks = self._registry.resolve(check_ids)
        options = options if options is not None else AuditOptions()
        context = AuditContext(
            network_role=options.network_role, evidence_source=options.evidence_source
        )
        started_at = datetime.now(UTC)
        results = tuple(self._run_check(check, options) for check in checks)
        return AuditReport(
            started_at=started_at,
            ended_at=datetime.now(UTC),
            results=results,
            catalog_size=len(self._registry.list_metadata()),
            context=context,
        )

    def _run_check(self, check: Check, options: AuditOptions) -> CheckResult:
        metadata = check.metadata.model_dump()
        try:
            try:
                outcome = check.evaluate(self._reader, options)
            except EvidenceUnavailable as error:
                outcome = CheckOutcome(
                    status=CheckStatus.UNAVAILABLE, reason=error.reason
                )
            names = {fact.name for fact in outcome.evidence}
            if not names.issubset(check.evidence_fields):
                raise ValueError("Check returned undeclared evidence fields.")
            if outcome.status == CheckStatus.PASS and names != check.evidence_fields:
                raise ValueError("Passing check omitted required evidence fields.")
            return CheckResult(
                **metadata,
                status=outcome.status,
                reason=outcome.reason,
                evidence=outcome.evidence,
                coverage_gap=outcome.coverage_gap,
            )
        except Exception:  # noqa: BLE001 - Isolate check faults without exposing diagnostics.
            return CheckResult(
                **metadata, status=CheckStatus.ERROR, reason=ReasonCode.CHECK_ERROR
            )
