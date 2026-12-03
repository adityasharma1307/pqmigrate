"""Command-line entry point."""

from pathlib import Path

import click

from pqmigrate.report import render_json, render_text
from pqmigrate.scan import scan


@click.group()
def cli() -> None:
    """Find cryptography in source files, keys, and certificates."""


@cli.command("scan")
@click.argument("path", type=click.Path(path_type=Path))
@click.option("--format", "output_format", type=click.Choice(["text", "json"]), default="text")
def scan_command(path: Path, output_format: str) -> None:
    """Scan PATH without executing its contents."""
    try:
        findings = scan(path)
    except FileNotFoundError:
        raise click.ClickException("Scan path does not exist.") from None
    except (OSError, ValueError):
        raise click.ClickException(
            "Could not read the scan path or load the bundled rules."
        ) from None
    click.echo(render_json(findings) if output_format == "json" else render_text(findings))


if __name__ == "__main__":
    cli()
