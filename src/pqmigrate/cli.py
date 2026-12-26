"""Command-line entry point."""

from collections import Counter
from dataclasses import replace
from pathlib import Path

import click

from pqmigrate.ingest import read_cbom
from pqmigrate.output import UnsafeOutput, write_report
from pqmigrate.report import render_json, render_text
from pqmigrate.report.cbom import render_cbom
from pqmigrate.report.html import render_html
from pqmigrate.report.sarif import render_sarif
from pqmigrate.scan import resolve_root, scan_report
from pqmigrate.scan.result import reaches

_SEVERITY = ("info", "low", "medium", "high")
_FORMATS = ("text", "json", "cbom", "sarif", "html")


@click.group()
@click.version_option(package_name="pqmigrate")
def cli() -> None:
    """Find cryptography in source files, keys, and certificates.

    `scan` stays offline. Live TLS and SSH checks are opt-in: `pqmigrate audit-network`.
    """


@cli.command("scan")
@click.argument("path", type=click.Path(path_type=Path))
@click.option("--format", "output_format", type=click.Choice(_FORMATS), default="text")
@click.option(
    "--output",
    "-o",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    help="Write the report to this file (UTF-8) instead of standard output.",
)
@click.option("--exclude", multiple=True, help="Skip matching relative paths. Can be repeated.")
@click.option(
    "--ingest",
    "ingest",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Add findings from a CycloneDX 1.4, 1.5 or 1.6 CBOM file.",
)
@click.option("--fail-on", type=click.Choice(_SEVERITY), help="Exit 1 at or above this severity.")
@click.option(
    "--allow-skips", is_flag=True, help="Do not fail --fail-on because files were skipped."
)
@click.option("--verbose", is_flag=True, help="Show every SHA-256 finding in the text report.")
def scan_command(
    path: Path,
    output_format: str,
    output: Path | None,
    exclude: tuple[str, ...],
    ingest: Path | None,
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
    if ingest is not None:
        try:
            imported = read_cbom(ingest)
        except FileNotFoundError:
            raise click.ClickException("The --ingest file does not exist.") from None
        except (OSError, ValueError):
            raise click.ClickException("Could not ingest the CBOM file.") from None
        # A CBOM of the same tree repeats the scan's own findings; keep one of each (same id).
        scanned_ids = {item.id for item in result.findings}
        added = [item for item in imported.findings if item.id not in scanned_ids]
        findings = sorted(
            [*result.findings, *added],
            key=lambda item: (
                item.location.path,
                item.location.line or 0,
                item.rule_id,
                item.id,
            ),
        )
        result = replace(
            result,
            findings=findings,
            ingest_not_shown=imported.not_shown,
            not_shown_severities=dict(
                sorted(
                    (
                        Counter(result.not_shown_severities)
                        + Counter(imported.not_shown_severities)
                    ).items()
                )
            ),
            downgraded_in_tests=result.downgraded_in_tests
            + sum(item.id in imported.downgraded_in_tests for item in added),
        )
    if output_format == "text":
        report = render_text(result, verbose=verbose)
    else:
        renderers = {
            "json": render_json,
            "cbom": render_cbom,
            "sarif": render_sarif,
            "html": render_html,
        }
        report = renderers[output_format](result)
    if output is None:
        click.echo(report)
    else:
        try:
            write_report(output, report + "\n")
        except UnsafeOutput as error:
            raise click.ClickException(
                f"Refusing to write the report: the --output path {error}."
            ) from None
        except OSError:
            raise click.ClickException("Could not write the output file.") from None
    if fail_on is not None:
        # Findings past the listing caps were counted by severity and still count here.
        if reaches(result.findings, result.not_shown_severities, fail_on):
            raise click.exceptions.Exit(1)
        if result.coverage_gaps and not allow_skips:
            click.echo(
                f"{len(result.coverage_gaps)} files could not be scanned; failing because "
                "--fail-on is set. Pass --allow-skips to accept them.",
                err=True,
            )
            raise click.exceptions.Exit(1)


from pqmigrate.cli_network import audit_network_command  # noqa: E402
from pqmigrate.cli_plan import plan_command  # noqa: E402
from pqmigrate.cli_sign import sign_command, verify_command  # noqa: E402

for _command in (plan_command, sign_command, verify_command, audit_network_command):
    cli.add_command(_command)


def main() -> None:
    # Exclusion globs are relative to the scan root, not the shell's working directory.
    cli(windows_expand_args=False)


if __name__ == "__main__":
    main()
