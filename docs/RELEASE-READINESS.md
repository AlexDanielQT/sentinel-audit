# Sentinel Audit 0.1.0 validation

## Local checks

The following checks ran on Linux x86-64 using uv 0.13.12 and the locked
dependencies. The [CI workflow](../.github/workflows/ci.yml) runs on Ubuntu
24.04. Check the [Actions history](https://github.com/AlexDanielQT/sentinel-audit/actions/workflows/ci.yml)
for the jobs associated with a specific commit.

| Check | Python 3.12.16 | Python 3.13.18 |
| --- | --- | --- |
| Pytest | 223 passed | 223 passed |
| Statement coverage | 616/626 (98%) | 616/626 (98%) |
| Built-in check modules | 100% | 100% |
| Ruff and Mypy | Passed | Passed |
| Synthetic reports | Six byte-for-byte matches | Six byte-for-byte matches |
| Wheel and source archive | Built | Built |

Both builds produced identical archives across interpreters. Each archive
includes the MIT license and both report templates. For each archive, a
separate Python 3.13 environment received the locked runtime dependencies
and the packaged application. Both installations passed dependency checks,
listed all 12 controls and reproduced all six fixture reports.

Chrome rendered the [synthetic reports](../examples/README.md) and a local
Markdown preview of the README at widths of 360, 768 and 1200 CSS pixels.
Both screenshots loaded without horizontal page overflow. The screenshots
show the workstation summary and the router's first two IPv4 checks.

## Live validation boundaries

A non-root smoke test on one Omarchy x86-64 installation used Python 3.12
and the default catalog. Independent read-only observations checked the
file metadata, kernel settings and applicable IPv4 flags against the CLI
output in memory. Verification also covered the report totals, exit code
and handling of an unspecified network role. No live report is included.

- The operator must supply the network role. Without it, NW-001 and NW-002
  return `UNAVAILABLE`. Their role-specific paths were tested with fixtures.
- A sandbox or container can change the visible mounts and interfaces.
  Run in the intended namespaces. Permission restrictions and missing or
  unstable evidence can limit coverage. Sequential reads can block or
  observe different points in time.
- This run establishes neither general Omarchy support nor validation on
  other architectures. Ubuntu 24.04 LTS and Debian 13 still require separate
  authorized non-root audits. CI uses synthetic evidence.
- The [architecture](ARCHITECTURE.md) and [schema](REPORT-SCHEMA.md)
  describe the evidence boundaries. The baseline does not certify compliance.

## Reproduce the automated checks

From a checkout, select 3.12 or 3.13 for the entire sequence.

```sh
export UV_PYTHON=3.12
uv lock --check
uv sync --locked
uv run --no-sync pytest --cov=sentinel_audit --cov-report=term-missing
uv run --no-sync ruff check src tests examples
uv run --no-sync mypy src examples
sample_dir="$(mktemp -d)"
uv run --no-sync python examples/generate_reports.py --output-dir "$sample_dir"
diff -rq examples/reports "$sample_dir"
uv build
```
