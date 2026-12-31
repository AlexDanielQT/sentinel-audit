# Sentinel Audit development plan

## Phase 0 baseline

The repository is on `development` with an unborn HEAD and an untracked scaffold. The `src/sentinel_audit` package follows the src layout. The configured `sentinel-audit` entry point calls a greeting stub. The `core`, `checks`, `reporting`, and `templates` directories contain no implementation beyond package markers where present.

`pyproject.toml` declares Python 3.12+, the uv build backend, Typer, Rich, Pydantic, and Jinja2. The development group declares Pytest, pytest-cov, Ruff, and Mypy. `uv.lock` exists and `.python-version` selects 3.12. The workspace shell reported Linux x86_64, Python 3.15.3 on `PATH`, and uv 0.13.12. The local `.venv` contains launchers and a Python symlink pointing outside the repository at a Python 3.12 installation. Phase 0 inspected the scaffold and metadata without activating the environment or resolving dependencies.

`README.md` is empty. `docs/` had no existing plans. `tests/fixtures/`, `.github/workflows/`, `examples/`, and `reports/` are empty. There are no existing tests or workflows to run. The scaffold has no Linux support matrix or packaged audit implementation to verify.

## Proposed deliverables

The first release should provide a local CLI to list and execute built-in controls, plus terminal, JSON, and HTML output. Each selected control yields a typed result with a policy outcome, failure severity, and redacted evidence or a reason why the evidence could not be evaluated. See [Architecture](ARCHITECTURE.md) for the result contract and execution boundaries.

Implementation order, subject to separate authorization:

1. Define result models, the built-in registry, evidence readers, and the runner. Wire the CLI through the existing entry point.
2. Implement the controls below with synthetic fixtures and test access-denied, malformed, unsupported, and valid inputs.
3. Add terminal, JSON, and HTML renderers, CLI integration tests, usage docs, and GitHub Actions quality checks. Validate the support matrix before claiming platform support.

## Proposed local controls

The expected conditions below are proposed baseline policy. `FAIL` means that valid evidence contradicts the condition. For every row, denied, missing, malformed, or incomplete evidence needed for a decision yields `UNAVAILABLE`. Use `NOT_APPLICABLE` only when positive evidence establishes that the required subsystem or feature is outside the control's scope. Severity describes a confirmed failure's baseline impact.

| ID | Control | Evidence and expected condition | Failure severity |
| --- | --- | --- | --- |
| `FS-001` | Root ownership of account metadata | `lstat` on `/etc/passwd` and `/etc/group`. Both paths must be regular files owned by UID 0. A symlink is a known policy failure. | High |
| `FS-002` | Write permissions on account metadata | Mode bits from `lstat` on regular `/etc/passwd` and `/etc/group` files. Both must disallow group and other writes. A non-regular path leaves this mode check unavailable and is evaluated by `FS-001`. | High |
| `FS-003` | Sticky bit on a shared temporary directory | Metadata for `/tmp`. If it is a directory writable by others, the sticky bit must be set. A directory without other-write permission meets the policy. Evidence that the path resolves to something other than a directory leaves this check unavailable. | Medium |
| `KR-001` | Address-space layout randomization | `/proc/sys/kernel/randomize_va_space` must report `2` (full randomization). | Medium |
| `KR-002` | Kernel address visibility | `/proc/sys/kernel/kptr_restrict` must report `1` or `2`. | Medium |
| `KR-003` | Kernel log access | `/proc/sys/kernel/dmesg_restrict` must report `1`. | Medium |
| `KR-004` | Protected hard links | `/proc/sys/fs/protected_hardlinks` must report `1`. | Medium |
| `KR-005` | Protected symbolic links | `/proc/sys/fs/protected_symlinks` must report `1`. | Medium |
| `KR-006` | Core dumps from privileged processes | `/proc/sys/fs/suid_dumpable` must report `0`. | High |
| `NW-001` | IPv4 forwarding on a non-router | `/proc/sys/net/ipv4/ip_forward` must report `0` under the operator-selected non-router policy. Without a selected role, return `UNAVAILABLE`. A declared router is `NOT_APPLICABLE`. | Medium |
| `NW-002` | IPv4 ICMP redirects on a non-router | Current `accept_redirects` flags under `/proc/sys/net/ipv4/conf/` must be `0` for `all` and every interface, including loopback. Apply the same role rules as `NW-001`. An unstable interface inventory leaves the result unavailable unless a valid enabled flag already confirms failure. | Medium |
| `NW-003` | IPv4 source-routed packets | Current `accept_source_route` flags under `/proc/sys/net/ipv4/conf/` must be `0` for `all` and every interface, including loopback. An unstable interface inventory leaves the result unavailable unless a valid enabled flag already confirms failure. | Medium |

For aggregate conditions, complete evidence is required for `PASS`. One verified violating operand is sufficient for `FAIL`. A result should retain only policy-relevant facts such as a mode classification or counts, with no interface names or account file contents.

## Acceptance criteria

### Phase 0

- Record the repository and environment baseline, including the scaffold, available tooling, and test and CI status.
- Deliver `docs/PLAN.md` and `docs/ARCHITECTURE.md` in English, with a modular architecture, explicit result semantics, 12 local controls, and scope limits.
- Keep changes confined to the two documents. Verify the final workspace against its initial state.

### Proposed first release

- A non-root operator can list and select built-in controls, run an authorized local audit, and read explicit results for the entire selection. Output order is stable for a given selection. Unknown IDs and invalid options fail before collection.
- Each control has fixture-based tests for passing and failing policy conditions and for unavailable evidence. Cover role-based applicability, partial aggregate evidence, invalid input, bounded reads, and a check error that leaves subsequent checks runnable. Tests use synthetic data and leave host settings untouched.
- Each output format agrees on check IDs, statuses, and severities. Tests verify that report content, terminal diagnostics, and HTML escaping prevent disclosure of fixture secrets and injection of markup or terminal control sequences.
- Pytest, Ruff, and Mypy pass in GitHub Actions under the validated Python matrix. Initial validation targets are Python 3.12 and 3.13 on Linux x86_64 with Ubuntu 24.04 LTS and Debian 13 as candidate distributions. Validate each release claim with a non-root run in an authorized disposable Linux environment. Document other environments as unvalidated and describe their possible evidence gaps.
- User documentation explains required authorization, the baseline policy, status and exit-code semantics, supported environments, and the scope of the evidence.

### Phase 5

- Document source installation, usage, scope, limitations, and contribution
  in the [README](../README.md) and [contribution guide](../CONTRIBUTING.md).
  Link the [architecture](ARCHITECTURE.md) to [synthetic output examples](../examples/README.md).
- Configure Pytest, Ruff, and Mypy in GitHub Actions on Ubuntu 24.04 with
  Python 3.12 and 3.13. The workflow uses locked dependencies and read-only
  repository permissions. CI covers automated quality checks. Non-root
  release validation on Ubuntu 24.04 LTS and Debian 13 remains separate.

## Scope and limitations

- The first release covers the visible local Linux environment and its current namespaces. Container evidence describes the container's view. The tool performs no network scanning, remote collection, credential inspection, or automatic remediation.
- The baseline does not cover IPv6 forwarding, package vulnerabilities, firewall policy, ACLs, kernel build settings, or persistence of current sysctl values after restart. Missing procfs values are evidence gaps unless feature absence is established independently.
- Findings describe the evaluated controls and their observation window. Reports make no claim of formal compliance, certification, or comprehensive system security.

## Pending decisions

- Confirm candidate distributions and Python versions after validation on disposable targets.
- Confirm policy defaults, including whether future profiles should cover workloads that intentionally route traffic or permit diagnostic core dumps.
- Obtain explicit approval before starting an implementation phase.
