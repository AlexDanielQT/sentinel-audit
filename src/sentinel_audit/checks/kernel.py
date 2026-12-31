from ..core.evidence import EvidenceReader
from ..core.models import (
    CheckCategory,
    CheckMetadata,
    CheckOutcome,
    EvidenceFact,
    Severity,
)
from ..core.registry import AuditOptions, Check
from ._policy import policy_outcome, validate_policy_value


def _kernel_check(
    check_id: str,
    title: str,
    severity: Severity,
    path: str,
    allowed: frozenset[int],
    expected: frozenset[int],
    recommendation: str,
) -> Check:
    def evaluate(reader: EvidenceReader, _options: AuditOptions) -> CheckOutcome:
        value = validate_policy_value(
            reader.read_procfs_int(path, allowed_values=allowed), allowed
        )
        return policy_outcome(
            value in expected, (EvidenceFact(name="value", value=value),)
        )

    return Check(
        CheckMetadata(
            check_id=check_id,
            title=title,
            failure_severity=severity,
            category=CheckCategory.KERNEL,
            recommendation=recommendation,
        ),
        evaluate,
        frozenset({"value"}),
    )


_BINARY = frozenset({0, 1})
_THREE_VALUES = frozenset({0, 1, 2})
_KERNEL_POLICIES = (
    (
        "KR-001",
        "Address-space layout randomization",
        Severity.MEDIUM,
        "/proc/sys/kernel/randomize_va_space",
        _THREE_VALUES,
        frozenset({2}),
        "Set kernel.randomize_va_space to 2 to enable full address-space randomization.",
    ),
    (
        "KR-002",
        "Kernel address visibility",
        Severity.MEDIUM,
        "/proc/sys/kernel/kptr_restrict",
        _THREE_VALUES,
        frozenset({1, 2}),
        "Set kernel.kptr_restrict to 1 or 2 according to your diagnostic access policy.",
    ),
    (
        "KR-003",
        "Kernel log access",
        Severity.MEDIUM,
        "/proc/sys/kernel/dmesg_restrict",
        _BINARY,
        frozenset({1}),
        "Set kernel.dmesg_restrict to 1 and review access for workflows that read the kernel log.",
    ),
    (
        "KR-004",
        "Protected hard links",
        Severity.MEDIUM,
        "/proc/sys/fs/protected_hardlinks",
        _BINARY,
        frozenset({1}),
        "Set fs.protected_hardlinks to 1 to restrict hard-link creation across ownership boundaries.",
    ),
    (
        "KR-005",
        "Protected symbolic links",
        Severity.MEDIUM,
        "/proc/sys/fs/protected_symlinks",
        _BINARY,
        frozenset({1}),
        "Set fs.protected_symlinks to 1 to restrict symlink following in shared writable directories.",
    ),
    (
        "KR-006",
        "Core dumps from privileged processes",
        Severity.HIGH,
        "/proc/sys/fs/suid_dumpable",
        _THREE_VALUES,
        frozenset({0}),
        "Set fs.suid_dumpable to 0. Review privileged-process debugging requirements before applying the change.",
    ),
)

PROCFS_PATHS = tuple(policy[3] for policy in _KERNEL_POLICIES)
KERNEL_CHECKS = tuple(_kernel_check(*policy) for policy in _KERNEL_POLICIES)
