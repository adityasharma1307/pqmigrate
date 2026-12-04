"""The `pqmigrate plan` command."""

from dataclasses import replace
from pathlib import Path

import click

from pqmigrate.ingest import is_cbom, read_cbom
from pqmigrate.plan import build_plan, render_plan_json, render_plan_text
from pqmigrate.scan import resolve_root, scan_report

_SEVERITY = ("info", "low", "medium", "high")  # same order as `scan --fail-on`


@click.command("plan")
@click.argument("path", type=click.Path(path_type=Path))
@click.option("--format", "output_format", type=click.Choice(["text", "json"]), default="text")
@click.option("--exclude", multiple=True, help="Skip matching relative paths. Can be repeated.")
@click.option("--fail-on", type=click.Choice(_SEVERITY), help="Exit 1 at or above this severity.")
@click.option(
    "--allow-skips", is_flag=True, help="Do not fail --fail-on because files were skipped."
)
def plan_command(
    path: Path,
    output_format: str,
    exclude: tuple[str, ...],
    fail_on: str | None,
    allow_skips: bool,
) -> None:
    """Order what PATH needs to migrate into two lanes, with a fix for each item.

    PATH is a directory or file to scan, or a CycloneDX CBOM (.json) from another tool.
    """
    gaps: tuple[tuple[str, str], ...] = ()
    not_shown = 0
    try:
        path = resolve_root(path)
        if is_cbom(path):
            try:
                imported = read_cbom(path)
            except ValueError as error:
                raise click.ClickException(f"Could not read the CBOM: {error}.") from None
            findings, not_shown = imported.findings, imported.not_shown
        else:
            result = scan_report(path, exclude=exclude)
            findings, gaps = result.findings, result.coverage_gaps
    except FileNotFoundError:
        raise click.ClickException("Plan path does not exist.") from None
    except (OSError, ValueError):
        raise click.ClickException(
            "Could not read the plan path or load the bundled rules."
        ) from None
    plan = replace(build_plan(findings, gaps), not_shown=not_shown)
    click.echo(render_plan_json(plan) if output_format == "json" else render_plan_text(plan))
    if fail_on is not None:
        threshold = _SEVERITY.index(fail_on)
        if any(_SEVERITY.index(item.severity) >= threshold for item in findings):
            raise click.exceptions.Exit(1)
        if gaps and not allow_skips:
            click.echo(
                f"{len(gaps)} files could not be scanned; failing because --fail-on is set. "
                "Pass --allow-skips to accept them.",
                err=True,
            )
            raise click.exceptions.Exit(1)
