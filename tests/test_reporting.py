import json
import re
from base64 import b64encode
from hashlib import sha256
from unittest.mock import Mock

import pytest
import typer
from typer.testing import CliRunner

from sentinel_audit.cli import create_app
from sentinel_audit.core.evidence import EvidenceReader
from sentinel_audit.core.models import (
    CheckMetadata,
    CheckOutcome,
    CheckStatus,
    EvidenceFact,
    ReasonCode,
    Severity,
)
from sentinel_audit.core.registry import Check, CheckRegistry
from sentinel_audit.reporting.renderers import ReportFormat

_TITLE = '<script>alert("fixture")</script> [bold]A & B[/bold]'
_SECRET = "synthetic-token-value"


def _check(number: int, title: str, severity: Severity, callback: Mock) -> Check:
    return Check(
        CheckMetadata(
            check_id=f"TEST-{number:03}",
            title=title,
            failure_severity=severity,
            recommendation=title,
        ),
        callback,
        frozenset({"fixture_flag"}),
    )


@pytest.fixture
def reporting_app() -> typer.Typer:
    passing = Mock(
        return_value=CheckOutcome(
            status=CheckStatus.PASS,
            reason=ReasonCode.POLICY_MET,
            evidence=(EvidenceFact(name="fixture_flag", value=0),),
        )
    )
    failing = Mock(
        return_value=CheckOutcome(
            status=CheckStatus.FAIL,
            reason=ReasonCode.POLICY_VIOLATION,
            evidence=(EvidenceFact(name="fixture_flag", value=1),),
            coverage_gap=ReasonCode.PERMISSION_DENIED,
        )
    )
    checks = [
        _check(3, "Excluded fixture", Severity.HIGH, passing),
        _check(2, _TITLE, Severity.MEDIUM, failing),
        _check(1, "Passing fixture", Severity.HIGH, passing),
    ]
    return create_app(CheckRegistry(checks), Mock(spec=EvidenceReader))


def test_cli_report_formats_agree_on_results_and_coverage(
    reporting_app: typer.Typer,
) -> None:
    invoke = CliRunner().invoke
    args = [
        "run",
        "--check",
        "TEST-002",
        "--check",
        "TEST-001",
        "--check",
        "TEST-002",
        "--network-role",
        "router",
    ]
    outputs = {
        fmt: invoke(reporting_app, [*args, "--format", fmt.value])
        for fmt in ReportFormat
    }
    for result in outputs.values():
        assert result.exit_code == 1
        assert not result.stderr
        assert "TEST-003" not in result.stdout
        assert result.stdout.index("TEST-001") < result.stdout.index("TEST-002")

    document = json.loads(outputs[ReportFormat.JSON].stdout)
    assert document["selected_count"] == 2
    assert document["context"] == {"evidence_source": "local", "network_role": "router"}
    assert document["catalog_size"] == 3
    assert document["coverage_totals"] == {
        "COMPLETE": 1,
        "PARTIAL": 1,
        "NONE": 0,
        "NOT_APPLICABLE": 0,
    }
    assert document["failures_by_severity"] == {"LOW": 0, "MEDIUM": 1, "HIGH": 0}
    passing, failing = document["results"]
    assert (passing["status"], passing["failure_severity"], passing["coverage"]) == (
        "PASS",
        "HIGH",
        "COMPLETE",
    )
    assert (failing["status"], failing["failure_severity"], failing["coverage"]) == (
        "FAIL",
        "MEDIUM",
        "PARTIAL",
    )
    assert failing["reason"] == "POLICY_VIOLATION"
    assert failing["coverage_gap"] == "PERMISSION_DENIED"
    assert failing["evidence"] == [{"name": "fixture_flag", "value": 1}]
    assert failing["title"] == _TITLE
    assert failing["recommendation"] == _TITLE
    assert failing["category"] == "Other"

    terminal = outputs[ReportFormat.TERMINAL].stdout
    assert "Catalog selection: 2 / 3" in terminal
    assert "Failures by severity: LOW=0, MEDIUM=1, HIGH=0" in terminal
    assert "Status: PASS (POLICY_MET)" in terminal
    assert "Status: FAIL (POLICY_VIOLATION)" in terminal
    assert "Failure severity: MEDIUM" in terminal
    assert "Evidence coverage: PARTIAL (PERMISSION_DENIED)" in terminal
    assert "Evidence: fixture_flag=1" in terminal
    assert "Network role: router" in terminal
    assert "Evidence source: local" in terminal
    assert "Category: Other" in terminal
    assert f"Policy guidance: {_TITLE}" in terminal
    assert _TITLE in terminal
    assert "\x1b" not in terminal

    html = outputs[ReportFormat.HTML].stdout
    assert html.startswith("<!doctype html>")
    style = re.search(r"<style>(.*?)</style>", html, re.DOTALL)
    assert style is not None
    style_hash = b64encode(sha256(style[1].encode()).digest()).decode()
    assert (
        'http-equiv="Content-Security-Policy" '
        f"content=\"default-src 'none'; style-src 'sha256-{style_hash}'; "
        "base-uri 'none'; form-action 'none'\"" in html
    )
    assert '<span class="badge status-pass">PASS</span>' in html
    assert '<span class="badge status-fail">FAIL</span>' in html
    assert "<dt>Failure severity</dt><dd>MEDIUM</dd>" in html
    assert "<dt>Failure severity</dt><dd>HIGH</dd>" in html
    assert "<dt>Evidence coverage</dt><dd>PARTIAL (PERMISSION_DENIED)</dd>" in html
    assert "<li>fixture_flag=1</li>" in html
    assert "<dt>MEDIUM</dt><dd>1</dd>" in html and "<dt>HIGH</dt><dd>0</dd>" in html
    assert "<dt>Declared network role</dt><dd>router</dd>" in html
    assert "<dt>Evidence source</dt><dd>local</dd>" in html
    assert '<h2 id="category-other">Other</h2>' in html
    assert "<script>" not in html
    assert "&lt;script&gt;alert(&#34;fixture&#34;)&lt;/script&gt;" in html
    assert "A &amp; B" in html
    assert "<h4>Policy guidance</h4>" in html
    assert html.count("&lt;script&gt;alert(&#34;fixture&#34;)&lt;/script&gt;") == 2


@pytest.mark.parametrize("fmt", list(ReportFormat))
def test_reports_omit_raw_diagnostics_and_undeclared_evidence(
    fmt: ReportFormat,
) -> None:
    broken = Mock(side_effect=RuntimeError(f"password={_SECRET}\x1b[31m"))
    unexpected = Mock(
        return_value=CheckOutcome(
            status=CheckStatus.PASS,
            reason=ReasonCode.POLICY_MET,
            evidence=(
                EvidenceFact(name="synthetic_private_key", value=987650123456789),
            ),
        )
    )
    # model_copy does not validate updates. The report boundary must still reject them.
    raw_fact = EvidenceFact(name="fixture_flag", value=0).model_copy(
        update={"value": _SECRET}
    )
    raw = Mock(
        return_value=CheckOutcome(
            status=CheckStatus.PASS,
            reason=ReasonCode.POLICY_MET,
            evidence=(EvidenceFact(name="fixture_flag", value=0),),
        ).model_copy(update={"evidence": (raw_fact,)})
    )
    checks = [
        _check(number, "Synthetic check", Severity.HIGH, callback)
        for number, callback in enumerate((broken, unexpected, raw), start=1)
    ]
    app = create_app(CheckRegistry(checks), Mock(spec=EvidenceReader))
    result = CliRunner().invoke(app, ["run", "--format", fmt.value])
    assert result.exit_code == 3
    assert result.stdout.count("CHECK_ERROR") == 3
    for unsafe in (
        _SECRET,
        "password=",
        "synthetic_private_key",
        "987650123456789",
        "\x1b",
    ):
        assert unsafe not in result.output


@pytest.mark.parametrize(
    "args",
    [
        [f"\x1b{_SECRET}"],
        ["run", "--format", f"\x1b{_SECRET}"],
        ["run", f"--{_SECRET}"],
        ["run", f"\x1b{_SECRET}"],
    ],
)
def test_invalid_invocations_never_echo_arguments(args: list[str]) -> None:
    callback = Mock()
    check = _check(1, "Synthetic check", Severity.HIGH, callback)
    app = create_app(CheckRegistry([check]), Mock(spec=EvidenceReader))
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 2
    assert result.stdout == ""
    assert result.stderr == "Invalid invocation. Use --help for usage.\n"
    callback.assert_not_called()


def test_renderer_errors_use_a_safe_diagnostic(
    reporting_app: typer.Typer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "sentinel_audit.cli.render_html", Mock(side_effect=RuntimeError(_SECRET))
    )
    result = CliRunner().invoke(reporting_app, ["run", "--format", "html"])
    assert result.exit_code == 3
    assert result.stdout == ""
    assert result.stderr == "The audit report could not be rendered.\n"


@pytest.mark.parametrize("fmt", ["json", "html"])
def test_empty_catalog_exports_a_report(fmt: str) -> None:
    app = create_app(CheckRegistry(), Mock(spec=EvidenceReader))
    result = CliRunner().invoke(app, ["run", "--format", fmt])
    assert result.exit_code == 2
    assert not result.stderr
    if fmt == "json":
        document = json.loads(result.stdout)
        assert document["catalog_size"] == document["selected_count"] == 0
        assert document["results"] == []
    else:
        assert "No checks selected." in result.stdout
