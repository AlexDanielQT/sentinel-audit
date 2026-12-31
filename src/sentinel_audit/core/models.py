from datetime import UTC, datetime
from enum import StrEnum
from importlib.metadata import version
from typing import Annotated, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StringConstraints,
    computed_field,
    field_validator,
    model_validator,
)

CheckID = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9]*-[0-9]{3}$")]
EvidenceName = Annotated[
    str, StringConstraints(pattern=r"^[a-z][a-z0-9_]*$", max_length=64)
]


class CheckStatus(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class CheckCategory(StrEnum):
    FILESYSTEM = "Filesystem"
    KERNEL = "Kernel"
    IPV4 = "IPv4"
    OTHER = "Other"


class NetworkRole(StrEnum):
    ROUTER = "router"
    NON_ROUTER = "non-router"


EvidenceSource = Literal["local", "synthetic"]


class EvidenceCoverage(StrEnum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    NONE = "NONE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ReasonCode(StrEnum):
    POLICY_MET = "POLICY_MET"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    EVIDENCE_MISSING = "EVIDENCE_MISSING"
    INVALID_VALUE = "INVALID_VALUE"
    EVIDENCE_IO_ERROR = "EVIDENCE_IO_ERROR"
    UNSTABLE_EVIDENCE = "UNSTABLE_EVIDENCE"
    ROLE_UNSPECIFIED = "ROLE_UNSPECIFIED"
    ROLE_OUT_OF_SCOPE = "ROLE_OUT_OF_SCOPE"
    CHECK_ERROR = "CHECK_ERROR"


_REASONS = {
    ReasonCode.POLICY_MET: (CheckStatus.PASS, "Evidence meets the policy."),
    ReasonCode.POLICY_VIOLATION: (
        CheckStatus.FAIL,
        "Evidence confirms a policy violation.",
    ),
    ReasonCode.PERMISSION_DENIED: (
        CheckStatus.UNAVAILABLE,
        "Access to evidence was denied.",
    ),
    ReasonCode.EVIDENCE_MISSING: (
        CheckStatus.UNAVAILABLE,
        "Required evidence is missing.",
    ),
    ReasonCode.INVALID_VALUE: (
        CheckStatus.UNAVAILABLE,
        "Evidence has an invalid value.",
    ),
    ReasonCode.EVIDENCE_IO_ERROR: (
        CheckStatus.UNAVAILABLE,
        "Evidence could not be read.",
    ),
    ReasonCode.UNSTABLE_EVIDENCE: (
        CheckStatus.UNAVAILABLE,
        "Evidence changed during collection.",
    ),
    ReasonCode.ROLE_UNSPECIFIED: (
        CheckStatus.UNAVAILABLE,
        "A network role is required.",
    ),
    ReasonCode.ROLE_OUT_OF_SCOPE: (
        CheckStatus.NOT_APPLICABLE,
        "The network role is out of scope.",
    ),
    ReasonCode.CHECK_ERROR: (CheckStatus.ERROR, "The check could not complete."),
}


class AuditModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CheckMetadata(AuditModel):
    check_id: CheckID
    title: Annotated[str, StringConstraints(min_length=1, max_length=120)]
    failure_severity: Severity
    category: CheckCategory = CheckCategory.OTHER
    recommendation: (
        Annotated[str, StringConstraints(min_length=1, max_length=400)] | None
    ) = None

    @field_validator("title", "recommendation")
    @classmethod
    def validate_display_text(cls, value: str | None) -> str | None:
        if value is not None and (not value.strip() or not value.isprintable()):
            raise ValueError("Check metadata must contain printable text.")
        return value


class EvidenceFact(AuditModel):
    model_config = ConfigDict(revalidate_instances="always")

    name: EvidenceName
    value: StrictBool | StrictInt


class CheckOutcome(AuditModel):
    status: CheckStatus
    reason: ReasonCode
    evidence: tuple[EvidenceFact, ...] = ()
    coverage_gap: ReasonCode | None = None

    @model_validator(mode="after")
    def validate_outcome(self) -> Self:
        if self.status != _REASONS[self.reason][0]:
            raise ValueError("Reason code does not match the check status.")
        if len({fact.name for fact in self.evidence}) != len(self.evidence):
            raise ValueError("Evidence names must be unique.")
        if self.status == CheckStatus.PASS and not self.evidence:
            raise ValueError("PASS requires evidence.")
        if self.coverage_gap is not None and (
            self.status not in {CheckStatus.FAIL, CheckStatus.UNAVAILABLE}
            or not self.evidence
            or _REASONS[self.coverage_gap][0] != CheckStatus.UNAVAILABLE
            or self.coverage_gap == ReasonCode.ROLE_UNSPECIFIED
            or (
                self.status == CheckStatus.UNAVAILABLE
                and self.coverage_gap != self.reason
            )
        ):
            raise ValueError("Partial coverage requires evidence and a collection gap.")
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def coverage(self) -> EvidenceCoverage:
        if self.coverage_gap is not None:
            return EvidenceCoverage.PARTIAL
        if self.status in {CheckStatus.PASS, CheckStatus.FAIL}:
            return EvidenceCoverage.COMPLETE
        if self.status == CheckStatus.NOT_APPLICABLE:
            return EvidenceCoverage.NOT_APPLICABLE
        return EvidenceCoverage.NONE

    @computed_field  # type: ignore[prop-decorator]
    @property
    def message(self) -> str:
        return _REASONS[self.reason][1]


class CheckResult(CheckMetadata, CheckOutcome):
    pass


class AuditContext(AuditModel):
    evidence_source: EvidenceSource = "local"
    network_role: NetworkRole | None = None


class AuditReport(AuditModel):
    schema_version: Literal[2] = 2
    tool_version: str = Field(default_factory=lambda: version("sentinel-audit"))
    policy_version: Literal["1"] = "1"
    started_at: AwareDatetime
    ended_at: AwareDatetime
    results: tuple[CheckResult, ...]
    catalog_size: int | None = Field(default=None, ge=0)
    context: AuditContext = Field(default_factory=AuditContext)

    @field_validator("started_at", "ended_at")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def validate_report(self) -> Self:
        if self.ended_at < self.started_at:
            raise ValueError("Audit end time precedes its start time.")
        ids = [result.check_id for result in self.results]
        if ids != sorted(set(ids)):
            raise ValueError("Audit results must have unique IDs in ascending order.")
        if self.catalog_size is not None and self.catalog_size < len(ids):
            raise ValueError("The check selection exceeds the catalog size.")
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def totals(self) -> dict[CheckStatus, int]:
        counts = dict.fromkeys(CheckStatus, 0)
        for result in self.results:
            counts[result.status] += 1
        return counts

    @computed_field  # type: ignore[prop-decorator]
    @property
    def selected_count(self) -> int:
        return len(self.results)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def coverage_totals(self) -> dict[EvidenceCoverage, int]:
        counts = dict.fromkeys(EvidenceCoverage, 0)
        for result in self.results:
            counts[result.coverage] += 1
        return counts

    @computed_field  # type: ignore[prop-decorator]
    @property
    def failures_by_severity(self) -> dict[Severity, int]:
        counts = dict.fromkeys(Severity, 0)
        for result in self.results:
            if result.status == CheckStatus.FAIL:
                counts[result.failure_severity] += 1
        return counts
