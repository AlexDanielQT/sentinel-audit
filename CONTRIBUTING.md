# Contributing to Sentinel Audit

Read the [control catalog](docs/CONTROLS.md) and [architecture](docs/ARCHITECTURE.md)
before changing the audit catalog, evidence collection, or report schema. Keep
each change within the agreed scope. Review the diff before asking the project
owner to approve a commit or publication. Keep `main` untouched during development.

## Development setup

From the root of a local checkout with uv installed, run:

```sh
uv sync --locked
uv run --no-sync pytest --cov=sentinel_audit --cov-report=term-missing
uv run --no-sync ruff check src tests examples
uv run --no-sync mypy src examples
```

For a Python 3.13 run, add `--python 3.13` to `uv sync` and each `uv run`.
The GitHub Actions workflow configures Pytest, Ruff, and Mypy on Ubuntu
24.04 with Python 3.12 and 3.13. Distribution support also requires a
non-root audit in an authorized disposable environment.

## Adding or changing a control

1. Describe the policy, applicability, and failure severity in the control
   catalog. Choose a stable check ID and register it once with its category
   and corrective guidance.
2. Keep policy evaluation in `checks/`. Use the typed evidence reader with
   allowlisted paths, bounded reads, and explicit handling of evidence gaps.
   Treat an evidence gap as unavailable unless an observed value already
   confirms a violation. Return every declared evidence field for a pass.
   Keep status and failure severity independent.
3. Add automated tests using synthetic evidence and mocked failure paths.
   Cover pass, fail, and unavailable outcomes, plus applicability and partial
   evidence where relevant. Keep host security settings untouched during tests.
4. Use synthetic, reproducible examples in changes and reviews. Keep credentials,
   actual host details, and local audit exports out of patches and issue reports.
