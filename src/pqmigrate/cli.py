"""Command-line entry point."""

from pathlib import Path

import click

from pqmigrate.report import render_json, render_text
from pqmigrate.scan import resolve_root, scan_report

_SEVERITY = ("info", "low", "medium", "high")


@click.group()
@click.version_option(package_name="pqmigrate")
def cli() -> None:
    """Find cryptography in source files, keys, and certificates."""


@cli.command("scan")
@click.argument("path", type=click.Path(path_type=Path))
@click.option("--format", "output_format", type=click.Choice(["text", "json"]), default="text")
@click.option("--exclude", multiple=True, help="Skip matching relative paths. Can be repeated.")
@click.option("--fail-on", type=click.Choice(_SEVERITY), help="Exit 1 at or above this severity.")
@click.option(
    "--allow-skips", is_flag=True, help="Do not fail --fail-on because files were skipped."
)
@click.option("--verbose", is_flag=True, help="Show every SHA-256 finding in the text report.")
def scan_command(
    path: Path,
    output_format: str,
    exclude: tuple[str, ...],
    fail_on: str | None,
    allow_skips: bool,
    verbose: bool,
) -> None:
    """Scan PATH without executing its contents."""
    try:
        result = scan_report(resolve_root(path), exclude=exclude)
    except FileNotFoundError:
        raise click.ClickException("Scan path does not exist.") from None
    except (OSError, ValueError):
        raise click.ClickException(
            "Could not read the scan path or load the bundled rules."
        ) from None
    click.echo(
        render_json(result) if output_format == "json" else render_text(result, verbose=verbose)
    )
    if fail_on is not None:
        threshold = _SEVERITY.index(fail_on)
        if any(_SEVERITY.index(item.severity) >= threshold for item in result.findings):
            raise click.exceptions.Exit(1)
        if result.coverage_gaps and not allow_skips:
            click.echo(
                f"{len(result.coverage_gaps)} files could not be scanned; failing because "
                "--fail-on is set. Pass --allow-skips to accept them.",
                err=True,
            )
            raise click.exceptions.Exit(1)


from pqmigrate.cli_plan import plan_command  # noqa: E402
from pqmigrate.cli_sign import sign_command, verify_command  # noqa: E402

for _command in (plan_command, sign_command, verify_command):
    cli.add_command(_command)


def main() -> None:
    # Exclusion globs are relative to the scan root, not the shell's working directory.
    cli(windows_expand_args=False)


if __name__ == "__main__":
    main()
