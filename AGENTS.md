# Sentinel Audit

## Objective

Develop a professional, open-source Linux security
assessment tool with a modular and extensible architecture.

## Technical stack

- Python 3.12+
- uv
- Typer and Rich
- Pydantic
- Jinja2
- Pytest
- Ruff
- Mypy
- GitHub Actions

## Development rules

- Follow the src-layout architecture.
- Use type hints and clear module boundaries.
- Keep security checks independent and testable.
- Prefer simple, maintainable implementations.
- Do not introduce unnecessary dependencies.
- Write documentation and code identifiers in English.
- Communicate with the project owner in Spanish.

## Security requirements

- Perform authorized local audits only.
- Operate in read-only mode by default.
- Never modify system security settings automatically.
- Never request root privileges automatically.
- Never collect passwords, tokens or private keys.
- Redact sensitive information from reports.
- Never execute arbitrary shell commands.
- Use subprocess with shell=False and timeouts.
- Handle insufficient permissions explicitly.
- Do not report unverified findings as confirmed.
- Distinguish failed controls from unavailable evidence.

## Quality requirements

- Every security check must include automated tests.
- Use fixtures and mocks for reproducible testing.
- Tests must not modify the host operating system.
- Validate behavior on supported Linux environments.
- Document unsupported distributions and limitations.
- Do not claim formal compliance or certification.
- Separate check status from risk severity.

## Git workflow

- Never commit, push or publish without explicit approval.
- Do not modify the main branch directly.
- Review changes before requesting approval.
- Do not rewrite Git history.
- Keep changes scoped to the authorized phase.

## Agent responsibilities

Codex:
- Architecture implementation.
- Code development.
- Automated tests.
- Bug fixes and refactoring.

Antigravity:
- Independent security review.
- Code quality assessment.
- Architecture review.
- Evidence-based findings.

## Phase execution

Complete only the explicitly authorized phase.

At the end of each phase provide:
1. Implementation summary.
2. Modified files.
3. Test results.
4. Security considerations.
5. Known limitations.
6. Pending decisions.

Do not proceed to the next phase without approval.
