from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .evidence import EvidenceReader
from .models import CheckMetadata, CheckOutcome, EvidenceSource, NetworkRole


@dataclass(frozen=True)
class AuditOptions:
    network_role: NetworkRole | None = None
    evidence_source: EvidenceSource = "local"

    def __post_init__(self) -> None:
        if self.network_role is not None:
            object.__setattr__(self, "network_role", NetworkRole(self.network_role))


@dataclass(frozen=True)
class Check:
    metadata: CheckMetadata
    evaluate: Callable[[EvidenceReader, AuditOptions], CheckOutcome]
    evidence_fields: frozenset[str] = frozenset()


class UnknownCheckError(ValueError):
    pass


class CheckRegistry:
    def __init__(self, checks: Iterable[Check] = ()) -> None:
        by_id: dict[str, Check] = {}
        for check in checks:
            check_id = check.metadata.check_id
            if check_id in by_id:
                raise ValueError(f"Duplicate check ID {check_id}.")
            by_id[check_id] = check
        self._by_id = dict(sorted(by_id.items()))

    def list_metadata(self) -> tuple[CheckMetadata, ...]:
        return tuple(check.metadata for check in self._by_id.values())

    def resolve(self, check_ids: Iterable[str] | None = None) -> tuple[Check, ...]:
        if check_ids is None:
            return tuple(self._by_id.values())
        ids = set(check_ids)
        if not ids.issubset(self._by_id):
            raise UnknownCheckError(
                "Unknown check ID. Use 'sentinel-audit list' to see available checks."
            )
        return tuple(self._by_id[check_id] for check_id in sorted(ids))
