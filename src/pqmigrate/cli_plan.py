"""The `pqmigrate plan` command."""

from pathlib import Path

import click

from pqmigrate.ingest import ingest_cbom, is_cbom
from pqmigrate.plan import build_plan, render_plan_json, render_plan_text
from pqmigrate.scan import resolve_root, scan_report


@click.command("plan")
@click.argument("path", type=click.Path(path_type=Path))
@click.option("--format", "output_format", type=click.Choice(["text", "json"]), default="text")
@click.option("--exclude", multiple=True, help="Skip matching relative paths. Can be repeated.")
def plan_command(path: Path, output_format: str, exclude: tuple[str, ...]) -> None:
    """Order what PATH needs to migrate into two lanes, with a fix for each item.

    PATH is a directory or file to scan, or a CycloneDX CBOM (.json) from another tool.
    """
    try:
        path = resolve_root(path)
        if is_cbom(path):
            try:
                findings = ingest_cbom(path)
            except ValueError as error:
                raise click.ClickException(f"Could not read the CBOM: {error}.") from None
        else:
            findings = scan_report(path, exclude=exclude).findings
    except FileNotFoundError:
        raise click.ClickException("Plan path does not exist.") from None
    except (OSError, ValueError):
        raise click.ClickException(
            "Could not read the plan path or load the bundled rules."
        ) from None
    plan = build_plan(findings)
    click.echo(render_plan_json(plan) if output_format == "json" else render_plan_text(plan))
