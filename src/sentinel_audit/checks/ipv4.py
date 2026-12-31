from ..core.evidence import (
    MAX_IPV4_INTERFACES,
    EvidenceReader,
    EvidenceUnavailable,
    IPv4ConfFlag,
    is_valid_ipv4_interface,
)
from ..core.models import (
    CheckCategory,
    CheckMetadata,
    CheckOutcome,
    CheckStatus,
    EvidenceFact,
    ReasonCode,
    Severity,
)
from ..core.registry import AuditOptions, Check, NetworkRole
from ._policy import aggregate_outcome, policy_outcome, validate_policy_value

_FORWARDING_PATH = "/proc/sys/net/ipv4/ip_forward"
PROCFS_PATHS = (_FORWARDING_PATH,)
_AGGREGATE_FIELDS = frozenset({"evaluated_flags", "enabled_flags"})
_BINARY = frozenset({0, 1})


def _non_router_scope(options: AuditOptions) -> CheckOutcome | None:
    if options.network_role is None:
        return CheckOutcome(
            status=CheckStatus.UNAVAILABLE, reason=ReasonCode.ROLE_UNSPECIFIED
        )
    if options.network_role == NetworkRole.ROUTER:
        return CheckOutcome(
            status=CheckStatus.NOT_APPLICABLE, reason=ReasonCode.ROLE_OUT_OF_SCOPE
        )
    return None


def _forwarding(reader: EvidenceReader, options: AuditOptions) -> CheckOutcome:
    scope = _non_router_scope(options)
    if scope is not None:
        return scope
    value = validate_policy_value(
        reader.read_procfs_int(_FORWARDING_PATH, allowed_values=_BINARY), _BINARY
    )
    return policy_outcome(value == 0, (EvidenceFact(name="value", value=value),))


def _interface_inventory(reader: EvidenceReader) -> frozenset[str]:
    interfaces = reader.list_ipv4_interfaces()
    if not isinstance(interfaces, frozenset) or len(interfaces) > MAX_IPV4_INTERFACES:
        raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
    if not interfaces:
        raise EvidenceUnavailable(ReasonCode.EVIDENCE_MISSING)
    if any(
        not isinstance(name, str) or name == "all" or not is_valid_ipv4_interface(name)
        for name in interfaces
    ):
        raise EvidenceUnavailable(ReasonCode.INVALID_VALUE)
    return interfaces


def _disabled_flags(reader: EvidenceReader, flag: IPv4ConfFlag) -> CheckOutcome:
    unavailable: ReasonCode | None = None
    try:
        interfaces = _interface_inventory(reader)
    except EvidenceUnavailable as error:
        interfaces = None
        unavailable = error.reason

    evaluated = enabled = 0
    for interface in ("all", *sorted(interfaces or ())):
        try:
            value = validate_policy_value(
                reader.read_ipv4_flag(interface, flag), _BINARY
            )
        except EvidenceUnavailable as error:
            unavailable = unavailable or error.reason
        else:
            evaluated += 1
            enabled += value

    if interfaces is not None:
        try:
            current = _interface_inventory(reader)
        except EvidenceUnavailable as error:
            unavailable = unavailable or error.reason
        else:
            if interfaces != current:
                unavailable = ReasonCode.UNSTABLE_EVIDENCE

    return aggregate_outcome(
        evaluated,
        enabled,
        unavailable,
        (
            EvidenceFact(name="evaluated_flags", value=evaluated),
            EvidenceFact(name="enabled_flags", value=enabled),
        ),
    )


def _redirects(reader: EvidenceReader, options: AuditOptions) -> CheckOutcome:
    scope = _non_router_scope(options)
    if scope is not None:
        return scope
    return _disabled_flags(reader, "accept_redirects")


def _source_route(reader: EvidenceReader, _options: AuditOptions) -> CheckOutcome:
    return _disabled_flags(reader, "accept_source_route")


IPV4_CHECKS = (
    Check(
        CheckMetadata(
            check_id="NW-001",
            title="IPv4 forwarding on a non-router",
            failure_severity=Severity.MEDIUM,
            category=CheckCategory.IPV4,
            recommendation=(
                "On a confirmed non-router, set net.ipv4.ip_forward to 0 in the "
                "audited network namespace. Review workloads that depend on forwarding."
            ),
        ),
        _forwarding,
        frozenset({"value"}),
    ),
    Check(
        CheckMetadata(
            check_id="NW-002",
            title="IPv4 ICMP redirects on a non-router",
            failure_severity=Severity.MEDIUM,
            category=CheckCategory.IPV4,
            recommendation=(
                "On a confirmed non-router, set net.ipv4.conf.all.accept_redirects "
                "and accept_redirects on each current interface, including loopback, to 0."
            ),
        ),
        _redirects,
        _AGGREGATE_FIELDS,
    ),
    Check(
        CheckMetadata(
            check_id="NW-003",
            title="IPv4 source-routed packets",
            failure_severity=Severity.MEDIUM,
            category=CheckCategory.IPV4,
            recommendation=(
                "Set net.ipv4.conf.all.accept_source_route and accept_source_route "
                "on each current interface, including loopback, to 0."
            ),
        ),
        _source_route,
        _AGGREGATE_FIELDS,
    ),
)
