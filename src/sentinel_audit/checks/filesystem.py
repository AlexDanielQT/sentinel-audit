import stat
from collections.abc import Callable

from ..core.evidence import EvidenceReader, EvidenceUnavailable, FileMetadata
from ..core.models import (
    CheckCategory,
    CheckMetadata,
    CheckOutcome,
    EvidenceFact,
    ReasonCode,
    Severity,
)
from ..core.registry import AuditOptions, Check
from ._policy import aggregate_outcome, policy_outcome

_ACCOUNT_PATHS = ("/etc/passwd", "/etc/group")
_TEMP_PATH = "/tmp"
METADATA_PATHS = (*_ACCOUNT_PATHS, _TEMP_PATH)
_ACCOUNT_FIELDS = frozenset({"evaluated_files", "violating_files"})


def _metadata(reader: EvidenceReader, path: str) -> FileMetadata:
    info = reader.read_metadata(path)
    if (
        type(info.mode) is not int
        or not 0 <= info.mode <= 0o177777
        or type(info.owner_uid) is not int
        or info.owner_uid < 0
    ):
        raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
    return info


def _account_outcome(
    reader: EvidenceReader, meets_policy: Callable[[FileMetadata], bool]
) -> CheckOutcome:
    unavailable: ReasonCode | None = None
    evaluated = violations = 0
    for path in _ACCOUNT_PATHS:
        try:
            met = meets_policy(_metadata(reader, path))
        except EvidenceUnavailable as error:
            unavailable = unavailable or error.reason
        else:
            evaluated += 1
            violations += int(not met)
    return aggregate_outcome(
        evaluated,
        violations,
        unavailable,
        (
            EvidenceFact(name="evaluated_files", value=evaluated),
            EvidenceFact(name="violating_files", value=violations),
        ),
    )


def _root_regular_file(info: FileMetadata) -> bool:
    return stat.S_ISREG(info.mode) and info.owner_uid == 0


def _restricted_writes(info: FileMetadata) -> bool:
    if not stat.S_ISREG(info.mode):
        raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
    return not (info.mode & (stat.S_IWGRP | stat.S_IWOTH))


def _account_ownership(reader: EvidenceReader, _options: AuditOptions) -> CheckOutcome:
    return _account_outcome(reader, _root_regular_file)


def _account_permissions(
    reader: EvidenceReader, _options: AuditOptions
) -> CheckOutcome:
    return _account_outcome(reader, _restricted_writes)


def _temp_sticky_bit(reader: EvidenceReader, _options: AuditOptions) -> CheckOutcome:
    info = _metadata(reader, _TEMP_PATH)
    if not stat.S_ISDIR(info.mode):
        raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
    other_writable = bool(info.mode & stat.S_IWOTH)
    sticky_bit = bool(info.mode & stat.S_ISVTX)
    return policy_outcome(
        not other_writable or sticky_bit,
        (
            EvidenceFact(name="other_writable", value=other_writable),
            EvidenceFact(name="sticky_bit", value=sticky_bit),
        ),
    )


FILESYSTEM_CHECKS = (
    Check(
        CheckMetadata(
            check_id="FS-001",
            title="Root ownership of account metadata",
            failure_severity=Severity.HIGH,
            category=CheckCategory.FILESYSTEM,
            recommendation=(
                "Ensure /etc/passwd and /etc/group are regular files owned by UID 0. "
                "Verify entry types before changing ownership and recover unexpected "
                "entries through your approved account-file recovery procedure."
            ),
        ),
        _account_ownership,
        _ACCOUNT_FIELDS,
    ),
    Check(
        CheckMetadata(
            check_id="FS-002",
            title="Write permissions on account metadata",
            failure_severity=Severity.HIGH,
            category=CheckCategory.FILESYSTEM,
            recommendation=(
                "After confirming /etc/passwd and /etc/group are regular files, "
                "remove group and other write permissions from both."
            ),
        ),
        _account_permissions,
        _ACCOUNT_FIELDS,
    ),
    Check(
        CheckMetadata(
            check_id="FS-003",
            title="Sticky bit on a shared temporary directory",
            failure_severity=Severity.MEDIUM,
            category=CheckCategory.FILESYSTEM,
            recommendation=(
                "Set the sticky bit on /tmp if it must remain writable by others. "
                "Review temporary storage requirements before changing write permissions."
            ),
        ),
        _temp_sticky_bit,
        frozenset({"other_writable", "sticky_bit"}),
    ),
)
