# Report schema 2

Sentinel Audit 0.1.0 exports JSON with integer `schema_version: 2` and
`policy_version: "1"`. The terminal and HTML use the same report data.
The policy version identifies the existing baseline.

## Changes from schema 1

| JSON path | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | Now `2`. |
| `context.evidence_source` | string | `local` for the CLI's local audit or `synthetic` for programmatically labeled fixture runs. |
| `context.network_role` | string or null | Operator-declared `router` or `non-router`, or `null` when omitted. It records the declaration even if only filesystem or kernel controls were selected. |
| `results[].category` | string | `Filesystem`, `Kernel`, or `IPv4` for the built-in catalog. Custom checks with no category use `Other`. |
| `results[].recommendation` | string or null | Corrective guidance for meeting the baseline, populated for every built-in check. Read it alongside the status and applicability. |

Existing fields retain their names and types, including `catalog_size`,
`selected_count`, `started_at`, `ended_at`, `totals`, `coverage_totals`,
`failures_by_severity`, and result-level status, reason, severity, coverage,
coverage gap, message, and evidence. Start and end times are UTC. Result
arrays are ordered by check ID. HTML groups results by category and
preserves ID order within each group.

A passing result must contain typed evidence for every field declared by
the check. Built-in checks validate the observations they use to make that
decision, including every required operand of an aggregate check. Partial
evidence may still prove a failure. A check that attempts to return a
passing outcome with an invalid result contract becomes `ERROR`. Missing
or invalid observations handled by the built-in checks produce a typed
evidence gap.

## Consumer migration

Accept schema version `2` and add the context and per-result fields to
strict consumer schemas. Keep version-specific parsing for saved version
`1` reports. Their network role was never serialized, so recover it only
from a separately recorded operator declaration. Use the serialized
status and reason codes when making automated decisions. The recommendation
is human-readable guidance. See the [reproducible examples](../examples/README.md)
for complete documents.
