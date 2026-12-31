from base64 import b64encode
from enum import StrEnum
from hashlib import sha256

from jinja2 import Environment, PackageLoader, select_autoescape
from markupsafe import Markup
from rich.console import Console

from ..core.models import AuditReport


class ReportFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"
    HTML = "html"


def render_terminal(report: AuditReport) -> None:
    console = Console(color_system=None, markup=False, emoji=False, highlight=False)
    console.print(f"Checks evaluated ({report.selected_count})")
    console.print(f"Evidence source: {report.context.evidence_source}")
    console.print(f"Network role: {report.context.network_role or 'Not specified'}")
    console.print(
        f"Tool {report.tool_version} | Policy {report.policy_version} | "
        f"Report schema {report.schema_version}",
        soft_wrap=True,
    )
    console.print(
        f"Audit window (UTC): {report.started_at.isoformat()} to "
        f"{report.ended_at.isoformat()}",
        soft_wrap=True,
    )
    if report.catalog_size is not None:
        console.print(
            f"Catalog selection: {report.selected_count} / {report.catalog_size}"
        )
    for label, counts in (
        ("Status", report.totals),
        ("Evidence coverage", report.coverage_totals),
        ("Failures by severity", report.failures_by_severity),
    ):
        summary = ", ".join(f"{key}={count}" for key, count in counts.items())
        console.print(f"{label}: {summary}", soft_wrap=True)

    for result in report.results:
        console.print(f"\n{result.check_id}  {result.title}", soft_wrap=True)
        console.print(f"  Category: {result.category}", soft_wrap=True)
        console.print(f"  Status: {result.status} ({result.reason})", soft_wrap=True)
        console.print(f"  {result.message}", soft_wrap=True)
        console.print(f"  Failure severity: {result.failure_severity}", soft_wrap=True)
        gap = f" ({result.coverage_gap})" if result.coverage_gap is not None else ""
        console.print(f"  Evidence coverage: {result.coverage}{gap}", soft_wrap=True)
        facts = ", ".join(f"{fact.name}={fact.value}" for fact in result.evidence)
        console.print(f"  Evidence: {facts or 'None'}", soft_wrap=True)
        if result.recommendation is not None:
            console.print(f"  Policy guidance: {result.recommendation}", soft_wrap=True)


def render_json(report: AuditReport) -> str:
    return report.model_dump_json(indent=2, ensure_ascii=True)


def render_html(report: AuditReport) -> str:
    loader = PackageLoader("sentinel_audit", "templates")
    environment = Environment(
        loader=loader,
        lstrip_blocks=True,
        autoescape=select_autoescape(("html",), default=True),
    )
    # Only the packaged stylesheet is trusted as markup. The hash covers its exact text.
    stylesheet, _, _ = loader.get_source(environment, "audit.css")
    style_hash = b64encode(sha256(stylesheet.encode("utf-8")).digest()).decode("ascii")
    template = environment.get_template("audit.html")
    document = report.model_dump(mode="json")
    categories: dict[str, list[dict[str, object]]] = {}
    for result in document["results"]:
        categories.setdefault(result["category"], []).append(result)
    return template.render(
        report=document,
        categories=categories,
        stylesheet=Markup(stylesheet),
        style_hash=style_hash,
    )
