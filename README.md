# Sentinel Audit

Sentinel Audit is a read-only Linux CLI for checking a defined security
baseline. Administrators often have to inspect account file metadata and live
kernel settings separately, then explain which settings failed a policy and
which could not be verified. Sentinel Audit evaluates 12 local controls and
records the evidence, collection gaps, and corrective guidance in one report.

[Synthetic examples](examples/README.md) ·
[Validation and limitations](docs/RELEASE-READINESS.md) ·
[MIT license](LICENSE)

![Synthetic workstation report with 7 passes, 3 failures and 2 unavailable controls](docs/images/workstation.png)

This synthetic workstation report separates policy failures from missing
evidence. Open the [standalone HTML](examples/reports/workstation.html)
locally to inspect each control.

## Quick start

Install the wheel from the [v0.1.0 release](https://github.com/AlexDanielQT/sentinel-audit/releases/tag/v0.1.0)
in a virtual environment, or work from a checkout as shown below.

Use [uv](https://docs.astral.sh/uv/getting-started/installation/) with Python
3.12 or newer on Linux. Run these commands from a local checkout. Perform
audits only in environments you are authorized to assess.

```sh
uv sync --locked --no-dev
uv run --no-sync sentinel-audit list
uv run --no-sync sentinel-audit run --check FS-001 --check KR-001
```

Run the full catalog and save a standalone report with the actual network
role of the audited environment. The following example assumes a non-router.

```sh
mkdir -p reports
uv run --no-sync sentinel-audit run --network-role non-router --format html > reports/audit.html
uv run --no-sync sentinel-audit run --network-role non-router --format json > reports/audit.json
```

Open the HTML file in a browser. Reports go to standard output and diagnostics
go to standard error, so an audit can save a report and return a nonzero exit
code. Repeat `--check ID` to select controls. Without a selection, the CLI runs
the entire catalog.

Choose `router` or `non-router` for the audited network namespace. If the role
is omitted, `NW-001` and `NW-002` are `UNAVAILABLE`. They are
`NOT_APPLICABLE` for a declared router. `NW-003` applies independently of role.

## What it checks

| Category | Controls |
| --- | --- |
| Filesystem | Ownership and write permissions of account files, plus the sticky bit on shared temporary storage. |
| Kernel | Address-space randomization, kernel pointer and log access, link protections, and privileged core dumps. |
| IPv4 | Forwarding, acceptance of ICMP redirects, and source routing. |

See the [control catalog](docs/PLAN.md#proposed-local-controls) for specific
policy thresholds and applicability.

## Reading results

| Status | Meaning |
| --- | --- |
| `PASS` | Sufficient valid evidence meets the policy. |
| `FAIL` | Valid evidence confirms a policy violation. |
| `UNAVAILABLE` | Evidence or a required policy input is insufficient. |
| `NOT_APPLICABLE` | The declared policy places the control outside scope. |
| `ERROR` | An internal error prevented the check from completing. |

Evidence coverage describes the selected control. `COMPLETE` means the
expected evidence was evaluated, `PARTIAL` records an observation with a
collection gap, `NONE` records no usable evidence, and `NOT_APPLICABLE`
marks a control outside scope. A single verified violation can yield a
`FAIL` with `PARTIAL` coverage. Only confirmed failures contribute to the
severity summary. Review control guidance with the system owner before
applying changes.

In the [synthetic router report](examples/reports/router.html), the declared
role places two IPv4 checks outside scope. Their severity describes the
policy, and neither contributes to the failure count.

![Two IPv4 checks marked NOT_APPLICABLE for a synthetic router](docs/images/router.png)

### Exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | At least one check passed and every applicable check passed, or listing succeeded. |
| `1` | At least one control failed, with no internal error. |
| `2` | Invalid invocation or no confirmed failure and insufficient evidence for an all-pass outcome. |
| `3` | An internal check, audit, or rendering error. |
| `130` | The command was interrupted. |

## Architecture

Typer handles CLI options and exit codes. The runner resolves stable check
IDs from an explicit registry and gives each control an evidence reader
that can be replaced with a synthetic fixture. The local reader collects
allowlisted file metadata and bounded procfs values. Pydantic validates
the outcomes and captures the audit context. Rich, JSON serialization,
and Jinja2 render the same report. The HTML embeds its stylesheet and
permits it through a hash-based Content Security Policy.

[Architecture](docs/ARCHITECTURE.md) ·
[Report schema and migration](docs/REPORT-SCHEMA.md) ·
[Changelog](CHANGELOG.md)

## Scope and support

- Collection runs with the caller's permissions. It performs no privilege
  escalation, network scanning, remote collection, or automatic remediation.
  It reads account file metadata and omits raw contents, credentials, and
  exception text from reports.
- Evidence describes the process's visible mount, user, and network
  namespaces. Reads are sequential, depend on a trusted mount namespace,
  and can block. The report describes a window of observations.
- IPv6, firewall policy, package vulnerabilities, ACLs, and persistence
  of sysctls across restarts are outside the baseline. The tool assesses
  individual controls and makes no formal compliance or certification claim.
- A non-root run on one Omarchy x86-64 installation verified the default
  audit path. This does not establish distribution-wide support. Ubuntu
  24.04 LTS and Debian 13 still need live validation. Other environments
  are unvalidated. Non-Linux platforms are outside scope.

See the [contribution guide](CONTRIBUTING.md) for local quality checks and
fixture requirements.
