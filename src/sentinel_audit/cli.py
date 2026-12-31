from collections.abc import Sequence
from typing import Annotated, Any

import typer
from typer._click.exceptions import NoArgsIsHelpError, UsageError
from typer.core import TyperGroup

from .checks import BUILTIN_CHECKS, METADATA_PATHS, PROCFS_PATHS
from .core.evidence import EvidenceReader, LocalEvidenceReader
from .core.models import AuditReport, CheckStatus
from .core.registry import AuditOptions, CheckRegistry, NetworkRole, UnknownCheckError
from .core.runner import AuditRunner
from .reporting.renderers import ReportFormat, render_html, render_json, render_terminal


class AuditCommandGroup(TyperGroup):
    def main(
        self,
        args: Sequence[str] | None = None,
        prog_name: str | None = None,
        complete_var: str | None = None,
        standalone_mode: bool = True,
        windows_expand_args: bool = True,
        **extra: Any,
    ) -> Any:
        # Typer's default usage errors can echo untrusted arguments.
        try:
            exit_code = super().main(
                args=args,
                prog_name=prog_name,
                complete_var=complete_var,
                standalone_mode=False,
                windows_expand_args=windows_expand_args,
                **extra,
            )
        except NoArgsIsHelpError as error:
            error.show()
            exit_code = 2
        except UsageError:
            typer.echo("Invalid invocation. Use --help for usage.", err=True)
            exit_code = 2
        except typer.Abort:
            typer.echo("The audit was interrupted.", err=True)
            exit_code = 130
        if standalone_mode:
            raise SystemExit(exit_code)
        return exit_code


def audit_exit_code(report: AuditReport) -> int:
    totals = report.totals
    if totals[CheckStatus.ERROR]:
        return 3
    if totals[CheckStatus.FAIL]:
        return 1
    if totals[CheckStatus.UNAVAILABLE] or not totals[CheckStatus.PASS]:
        return 2
    return 0


def create_app(registry: CheckRegistry, reader: EvidenceReader) -> typer.Typer:
    app = typer.Typer(
        cls=AuditCommandGroup,
        help="Run read-only audits of authorized local Linux environments.",
        no_args_is_help=True,
        add_completion=False,
    )
    runner = AuditRunner(registry, reader)

    @app.command("list")
    def list_checks() -> None:
        """List built-in check IDs and titles."""
        metadata = registry.list_metadata()
        if not metadata:
            typer.echo("No checks are registered.")
        for check in metadata:
            typer.echo(f"{check.check_id}  {check.title}")

    @app.command()
    def run(
        check: Annotated[
            list[str] | None,
            typer.Option(help="Check ID to run. Repeat for multiple checks."),
        ] = None,
        network_role: Annotated[
            str | None,
            typer.Option(help="Declared network role (router or non-router)."),
        ] = None,
        output_format: Annotated[
            ReportFormat,
            typer.Option("--format", help="Report format written to standard output."),
        ] = ReportFormat.TERMINAL,
    ) -> None:
        """Run the selected built-in checks."""
        try:
            role = NetworkRole(network_role) if network_role is not None else None
        except ValueError:
            typer.echo("Invalid network role. Use 'router' or 'non-router'.", err=True)
            raise typer.Exit(2) from None

        try:
            report = runner.run(check or None, AuditOptions(network_role=role))
        except UnknownCheckError as error:
            typer.echo(str(error), err=True)
            raise typer.Exit(2) from None
        except Exception:  # noqa: BLE001 - Keep unexpected audit errors out of CLI output.
            typer.echo("The audit could not complete.", err=True)
            raise typer.Exit(3) from None

        try:
            match output_format:
                case ReportFormat.JSON:
                    typer.echo(render_json(report))
                case ReportFormat.HTML:
                    typer.echo(render_html(report))
                case ReportFormat.TERMINAL:
                    if report.results:
                        render_terminal(report)
                    else:
                        typer.echo("No checks are registered.", err=True)
        except Exception:  # noqa: BLE001 - Keep rendering diagnostics out of CLI output.
            typer.echo("The audit report could not be rendered.", err=True)
            raise typer.Exit(3) from None
        raise typer.Exit(audit_exit_code(report))

    return app


app = create_app(
    CheckRegistry(BUILTIN_CHECKS),
    LocalEvidenceReader(metadata_paths=METADATA_PATHS, procfs_paths=PROCFS_PATHS),
)
