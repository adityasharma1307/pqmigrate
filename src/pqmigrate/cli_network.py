"""The `pqmigrate audit-network` command. Networking is imported only when it runs."""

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
from pqmigrate.scan.result import reaches

_SEVERITY = ("info", "low", "medium", "high")
_FORMATS = ("text", "json", "cbom", "sarif", "html")


@click.command("audit-network")
@click.argument("targets", nargs=-1)
@click.option(
    "--targets-file",
    type=click.Path(dir_okay=False, path_type=Path),
    help="File with one target per line. Blank lines and # comments are ignored.",
)
@click.option(
    "--protocol",
    type=click.Choice(["tls", "ssh"]),
    default="tls",
    help="Protocol for targets that do not name tls://, https:// or ssh://.",
)
@click.option("--format", "output_format", type=click.Choice(_FORMATS), default="text")
@click.option(
    "--output",
    "-o",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    help="Write the report to this file (UTF-8) instead of standard output.",
)
@click.option(
    "--ingest",
    "ingest",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Add findings from a CycloneDX 1.4, 1.5 or 1.6 CBOM file.",
)
@click.option("--timeout", type=float, default=5.0, show_default=True, help="Seconds per endpoint.")
@click.option(
    "--concurrency",
    type=int,
    default=8,
    show_default=True,
    help="How many endpoints to probe at once.",
)
@click.option("--fail-on", type=click.Choice(_SEVERITY), help="Exit 1 at or above this severity.")
@click.option(
    "--allow-skips",
    is_flag=True,
    help="Do not fail --fail-on because endpoints were skipped.",
)
def audit_network_command(
    targets: tuple[str, ...],
    targets_file: Path | None,
    protocol: str,
    output_format: str,
    output: Path | None,
    ingest: Path | None,
    timeout: float,
    concurrency: int,
    fail_on: str | None,
    allow_skips: bool,
) -> None:
    """Audit listed TLS or SSH endpoints. Does not scan ranges or unlisted ports.

    This command is opt-in and uses the network. `pqmigrate scan` stays offline.
    """
    from pqmigrate.network.audit import audit_report
    from pqmigrate.network.targets import TargetError, collect_targets

    try:
        parsed = collect_targets(targets, targets_file, protocol)
    except FileNotFoundError:
        raise click.ClickException("The --targets-file does not exist.") from None
    except (OSError, UnicodeError, TargetError) as error:
        raise click.ClickException(str(error) or "Could not read the targets.") from None
    try:
        result = audit_report(parsed, timeout=timeout, concurrency=concurrency)
    except (OSError, ValueError):
        raise click.ClickException("Could not load the bundled network rules.") from None
    if ingest is not None:
        try:
            imported = read_cbom(ingest)
        except FileNotFoundError:
            raise click.ClickException("The --ingest file does not exist.") from None
        except (OSError, ValueError):
            raise click.ClickException("Could not ingest the CBOM file.") from None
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
        )
    if output_format == "text":
        report = render_text(result)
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
        if reaches(result.findings, result.not_shown_severities, fail_on):
            raise click.exceptions.Exit(1)
        if result.coverage_gaps and not allow_skips:
            click.echo(
                f"{len(result.coverage_gaps)} endpoints could not be audited; failing because "
                "--fail-on is set. Pass --allow-skips to accept them.",
                err=True,
            )
            raise click.exceptions.Exit(1)
