# Sentinel Audit architecture

This document describes the first-release architecture. The [development plan](PLAN.md) defines the built-in control catalog and acceptance criteria.

## Package boundaries

| Location under `src/sentinel_audit/` | Responsibility |
| --- | --- |
| `__init__.py`, `cli.py` | Keep the configured `sentinel_audit:main` entry point. Delegate argument parsing to Typer, validate options, invoke the runner, and map run outcomes to exit codes. |
| `core/models.py` | Define Pydantic models for check metadata, results, audit context, and versioned reports. Validate status and reason combinations and evidence field types. |
| `core/evidence.py` | Read allowlisted local metadata and bounded procfs values. Normalize denied access, missing values, malformed values, and other expected I/O failures. Expose an interface that tests can replace with fixtures. |
| `core/registry.py`, `core/runner.py` | Register built-in controls explicitly, reject duplicate IDs, resolve selected controls, run them deterministically, and assemble the report. |
| `checks/` | Group filesystem, kernel, and IPv4 controls. Each check applies its own rule to typed evidence and returns one result. |
| `reporting/`, `templates/` | Render validated reports with Rich, Pydantic JSON serialization, and packaged Jinja2 HTML templates with autoescaping. |

The CLI depends on the runner and renderers. The runner depends on the registry, models, and evidence interface. Controls depend on the models and evidence interface. Renderers depend on the validated report model and cannot initiate collection. The registry is assembled from built-in modules. Runtime plugin discovery and user-supplied commands are outside the first-release scope.

`create_app(registry, reader)` is the composition point for the CLI. The
normal entry point supplies the built-in registry and `LocalEvidenceReader`.
Tests can supply a fixture-backed `EvidenceReader` and exercise the same
runner and report renderers without collecting host evidence. See the
[synthetic examples](../examples/README.md) for outputs from that setup.

## Execution and extension

1. The CLI validates check IDs and the optional operator-declared network role. Listing controls uses registry metadata only.
2. The runner resolves the selection in stable ID order and supplies each check with the local evidence reader and relevant policy options. The runner executes sequentially and records the run in UTC. The resulting report describes observations over that interval, with no guarantee of an atomic system snapshot.
3. Each check evaluates typed evidence against its policy. Expected evidence failures produce an explicit reason. The runner requires every declared evidence field for `PASS`. It converts invalid outcomes and unexpected check exceptions into `ERROR` with a safe diagnostic code and continues with the remaining checks.
4. The runner assembles one validated report. The terminal, JSON, and HTML renderers write to standard output. The operator can save an export with shell redirection. CLI diagnostics go to standard error.

To add a control, assign a stable ID and failure severity, define its applicability and predicates, register it once, and supply fixture tests. Readers may be shared across controls that need the same type of observation. Policy remains in the controls.

## Result contract

Each result contains the stable check ID, title, category, status, failure severity, stable reason code, short operator-readable message, corrective guidance when defined, and structured evidence. The severity enum is `LOW`, `MEDIUM`, and `HIGH`. Failure severity describes the impact of violating the policy and contributes to risk summaries only for `FAIL` results. The enclosing report carries the evidence source and declared network role, schema, tool, and baseline policy versions, audit start and end times in UTC, stable result order, and totals by status. See the [schema 2 field and migration reference](REPORT-SCHEMA.md).

Each result has an evidence coverage classification. `COMPLETE` describes a policy decision based on the expected evidence. `PARTIAL` records usable evidence alongside a typed collection gap. `NONE` describes a check without usable evidence for a decision or a check that encountered an internal error. `NOT_APPLICABLE` describes a check outside scope. An aggregate check can return `FAIL` with `PARTIAL` evidence coverage when a valid operand confirms a violation. The `coverage_gap` retains the collection reason independently of the policy decision.

The JSON report adds `catalog_size`, `selected_count`, `coverage_totals`, and `failures_by_severity` alongside the existing status totals. These describe the built-in selection and its individual results. The coverage counts describe the evidence for selected checks and carry no implication about checks or systems outside the catalog.

| Status | Required basis | Example reason code |
| --- | --- | --- |
| `PASS` | Sufficient valid evidence meets the policy. | `POLICY_MET` |
| `FAIL` | Valid evidence proves a policy violation. | `POLICY_VIOLATION` |
| `UNAVAILABLE` | A decision requires missing, inaccessible, invalid, or unstable evidence or a missing policy input. | `PERMISSION_DENIED`, `EVIDENCE_MISSING`, `INVALID_VALUE`, `UNSTABLE_EVIDENCE`, `ROLE_UNSPECIFIED` |
| `NOT_APPLICABLE` | Evidence or an explicit operator policy selection establishes that the control is outside scope. | `ROLE_OUT_OF_SCOPE` |
| `ERROR` | An unexpected internal fault prevented the check from completing. | `CHECK_ERROR` |

Audit exit codes are `0` when all applicable controls pass and at least one passes, `1` when any control fails and no internal error occurs, `2` for invalid invocation or an audit with no confirmed failure and insufficient evidence for an all-pass outcome, and `3` for an internal execution or rendering error. `ERROR` takes precedence over `FAIL`, which takes precedence over incomplete evidence. An all-`NOT_APPLICABLE` audit exits `2`. The result totals remain available when a report can be rendered. Successful listing exits `0`. A command interrupted by Ctrl+C or aborted by Typer exits `130` independently of any policy results observed so far.

## Collection and reporting boundaries

- Require an authorized local audit. Apply the same collection rules regardless of the caller's identity. The tool performs no privilege escalation, configuration writes, or network activity.
- Limit collection to paths declared by the built-in controls. Inspect account file metadata with `lstat` and never read account file contents. Restrict procfs reads to the expected procfs tree, cap bytes and IPv4 interface enumeration, validate interface path components before use, and parse only expected integer flags. A read error must never become a policy finding by itself.
- Keep evidence fields on an explicit schema allowlist. Report policy facts such as approved numeric flags, boolean predicates, and counts. Exclude raw file contents, interface names, usernames, hostnames, addresses, environment variables, and exception strings. Never collect passwords, tokens, or private keys.
- Treat filesystem and environment data as untrusted. Evidence is limited to typed facts with allowlisted names. Check titles and recommendations are printable registry metadata, and terminal rendering treats them as literal text. Invalid CLI arguments and unexpected exceptions yield fixed diagnostics without including their values. The JSON export uses Pydantic serialization. The HTML export uses a bundled, autoescaped template with a Content Security Policy that blocks external resources and scripts and authorizes the embedded stylesheet by hash.
- The initial checks require no subprocesses. A future authorized collector that needs one must use a fixed executable and validated argument list, `shell=False`, a timeout, bounded output, and safe error mapping. Never accept arbitrary command strings.

## Phase 2 evidence coverage

The controls use common Linux file metadata and current procfs values. They apply the same policy on each distribution without reading distribution identifiers or inferring support from a distro name. Missing paths, including sysctls absent on a given kernel or hidden by a container, yield `EVIDENCE_MISSING` when needed for a decision. Denied access yields `PERMISSION_DENIED`. Malformed flags and values outside the documented policy domains yield `INVALID_VALUE`. Ubuntu 24.04 LTS and Debian 13 remain candidate distributions. All distributions are unvalidated for release support until tested on authorized, disposable targets. Non-Linux environments are outside the tool's scope.

`FS-003` evaluates the directory entry at `/tmp`. A symbolic link at that path leaves the check unavailable. The filesystem controls use mode bits and UID as observed in the current namespaces.

The IPv4 aggregate controls check `all` and each visible interface, including loopback. They exclude the `default` template because it does not describe a current interface. Enumeration is bounded to 1,024 interface directories. An empty, oversized, or invalid inventory provides insufficient evidence for a pass. The checks compare interface names before and after reading the flags to detect changes between observations. Interfaces can change and revert between observations, and sysctl values can change independently. Only counts of evaluated and enabled flags enter the result.

## Verification strategy

Unit tests should inject evidence readers backed by synthetic fixtures and simulate filesystem errors without changing host settings. Model and runner tests should cover invalid results, selection order, status totals, and error isolation. CLI and renderer tests should exercise the normal entry point with controlled evidence and verify exit codes, equivalent statuses, and safe output. On candidate Linux targets, non-root validation should confirm real evidence paths and permission behavior. Results are limited to the process's visible mount, user, and network namespaces.

## Phase 4 security review

Account metadata uses descriptor-relative `lstat`. Directory traversal rejects symbolic links. For sysctl values, the reader pins the final entry with `O_PATH` and verifies its file type and procfs membership before opening it for reading. It reopens the pinned inode through procfs's `/proc/self/fd` and checks the reopened descriptor's identity. The `/proc/self` and descriptor links are resolved through native procfs. The IPv4 inventory also requires a procfs descriptor before enumeration. These checks assume a trusted mount namespace. Filesystem type alone cannot authenticate input against an operator who can rearrange native procfs mounts.

The built-in catalog launches no commands. Each sysctl read accepts at most 64 bytes, with one extra byte to detect overflow. An IPv4 check accepts up to 1,024 interfaces plus the `all` flag and may enumerate the directory twice. These limits bound the amount of collection work. Synchronous Linux filesystem calls have no enforced elapsed-time deadline. If a read fails after returning some bytes, the reader discards the partial value. Other selected controls can still contribute results.

Phase 4 verification uses mocked descriptors and synthetic filesystem entries inside the repository. Release validation on the candidate distributions remains pending.
