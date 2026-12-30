"""Text and JSON renderers for scanner findings."""

import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict

from pqmigrate.ingest import MAX_INGESTED_FINDINGS
from pqmigrate.model import Finding
from pqmigrate.report._common import safe_text
from pqmigrate.rules import load_rules
from pqmigrate.scan.result import MAX_FINDINGS, MAX_FINDINGS_PER_FILE_RULE, ScanResult

MAX_TEXT_SKIPS = 20
# Paths listed per list (skipped paths, gaps, ignored directories, archives) in the JSON,
# SARIF and CBOM reports; totals are always given. Keeps a CBOM under the ingest size cap.
MAX_LISTED_PATHS = 1_000
_REASONS = {
    "analysis_error": "could not be analysed",
    "changed": "changed during scan",
    "excluded": "excluded",
    "ignored_path": "ignored path",
    "not_regular": "not a regular file",
    "oversized": "over 5 MB",
    "python_complexity": "Python complexity limit",
    "python_size_limit": "over 256 KiB for Python",
    "python_syntax": "invalid Python syntax",
    "source_encoding": "unsupported source encoding",
    "symlink": "symlink or reparse point",
    "token_limit": "over the source token limit",
    "unreadable": "unreadable",
    "dns_error": "DNS lookup failed",
    "connect_error": "connection failed",
    "timeout": "timed out",
    "tls_error": "TLS handshake failed",
    "ssh_error": "SSH handshake failed",
    "protocol_error": "unexpected protocol data",
    "read_limit": "response over the byte cap",
    "invalid_target": "invalid target",
}


def reason_text(reason: str) -> str:
    """Readable skip reason; "analysis_error:<class>" keeps the exception class name."""
    base, _, detail = reason.partition(":")
    text = _REASONS.get(base, base)
    return f"{text} ({detail})" if detail else text


def _clean(value: object) -> object:
    if isinstance(value, str):
        return safe_text(value)
    if isinstance(value, dict):
        return {_clean(key): _clean(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(item) for item in value]
    return value


def dumps_safe(payload: object) -> str:
    """JSON text in which file names that are not valid Unicode (lone surrogates from
    non-UTF-8 names) and control characters appear as \\uXXXX text, so strict parsers accept it."""
    return json.dumps(_clean(payload), indent=2)


def _citations(findings: Sequence[Finding]) -> tuple[str, ...]:
    return tuple(sorted({source_id for item in findings for source_id in item.source_ids}))


def render_json(result: ScanResult) -> str:
    sources = load_rules().sources
    return dumps_safe(
        {
            "summary": {
                "scanned_files": result.scanned_files,
                "skipped": result.skipped,
                "skip_reasons": result.skip_reasons,
                # Present only when the ingest cap dropped findings.
                **(
                    {"ingested_not_shown": result.ingest_not_shown}
                    if result.ingest_not_shown
                    else {}
                ),
                # Present only when the listing caps left findings out.
                **(
                    {"findings_not_shown": result.findings_not_shown}
                    if result.findings_not_shown
                    else {}
                ),
                **(
                    {"not_shown_by_severity": result.not_shown_severities}
                    if result.not_shown_severities
                    else {}
                ),
                # Present only when skipped_paths below is cut at MAX_LISTED_PATHS.
                **(
                    {"skipped_paths_not_listed": len(result.skipped_paths) - MAX_LISTED_PATHS}
                    if len(result.skipped_paths) > MAX_LISTED_PATHS
                    else {}
                ),
                # Present only when static test keys or certificates were lowered to info.
                **(
                    {"downgraded_in_tests": result.downgraded_in_tests}
                    if result.downgraded_in_tests
                    else {}
                ),
            },
            "findings": [asdict(item) for item in result.findings],
            **({"endpoints": list(result.endpoints)} if result.endpoints else {}),
            "skipped_paths": [
                {"path": path, "reason": reason}
                for path, reason in result.skipped_paths[:MAX_LISTED_PATHS]
            ],
            # Not scanned by design; listed so the gap is visible, never a --fail-on failure.
            "coverage_notes": coverage_notes(result),
            "sources": {key: asdict(sources[key]) for key in _citations(result.findings)},
        }
    )


def _finding_lines(item: Finding) -> list[str]:
    location = json.dumps(item.location.path)
    if item.location.line is not None:
        location += f":{item.location.line}"
    details = [item.quantum_status, item.confidence + " confidence"]
    if item.lane is not None:
        details.append(item.lane)
    if item.key_size_bits is not None:
        details.append(f"{item.key_size_bits} bits")
    if item.expires_at is not None:
        details.append(f"expires {item.expires_at}")
    if item.certificate_signature_algorithm is not None:
        details.append(f"issuer signature {item.certificate_signature_algorithm}")
    if item.certificate_role is not None:
        details.append(f"{item.certificate_role} certificate")
    lines = [
        f"{location}: [{item.severity}] {item.algorithm} ({item.family}; "
        f"{'; '.join(details)}) [{item.rule_id}]"
    ]
    if item.fix is not None:
        lines.append(f"  {item.fix}")
    lines.append(f"  Sources: {', '.join(item.source_ids)}")
    return lines


def _group_lines(findings: Sequence[Finding], verbose: bool) -> list[str]:
    lines: list[str] = []
    counts = Counter(
        item.location.path
        for item in findings
        if not verbose and item.algorithm == "SHA-256" and item.severity == "info"
    )
    seen = set()
    for item in findings:
        path = item.location.path
        if path not in counts or item.algorithm != "SHA-256" or item.severity != "info":
            lines.extend(_finding_lines(item))
        elif path not in seen:
            seen.add(path)
            lines.append(
                f"{json.dumps(path)}: [info] SHA-256 ({counts[path]} "
                f"{'use' if counts[path] == 1 else 'uses'}) [{item.rule_id}]"
            )
    return lines


def not_shown_line(count: int) -> str:
    return (
        f"{count:,} more ingested CBOM findings not shown "
        f"(only the first {MAX_INGESTED_FINDINGS:,} are kept)."
    )


def findings_not_shown_line(count: int) -> str:
    return (
        f"{count:,} more findings not shown (at most {MAX_FINDINGS_PER_FILE_RULE} per rule in a "
        f"file and {MAX_FINDINGS:,} per scan are listed, most severe first); they still count "
        "for --fail-on."
    )


def downgraded_text(count: int) -> str:
    return (
        f"{count} static test key{'s' if count != 1 else ''} or certificate"
        f"{'s' if count != 1 else ''} under tests or fixtures lowered to info"
    )


def coverage_notes(result: ScanResult, text=str) -> dict:
    """Ignored directories and archives not unpacked, for machine-readable reports. These are
    disclosure only: they never fail --fail-on, and CBOM ingest never reads them back.
    Each list stops at MAX_LISTED_PATHS; the totals are always given."""
    directories, archives = result.ignored_directories, result.archives
    return {
        "ignored_directories": [text(path) for path in directories[:MAX_LISTED_PATHS]],
        "ignored_directories_total": len(directories),
        "archives_not_unpacked": [text(path) for path in archives[:MAX_LISTED_PATHS]],
        "archives_total": len(archives),
        "fails_fail_on": False,
    }


def coverage_note_line(result: ScanResult) -> str | None:
    """One line on what is never looked at by design: ignored directories and archives."""
    parts = []
    if directories := result.ignored_directories:
        names = ", ".join(sorted({path.rsplit("/", 1)[-1] for path in directories}))
        count = len(directories)
        parts.append(f"{count} ignored director{'ies' if count != 1 else 'y'} ({names})")
    if archives := len(result.archives):
        parts.append(f"{archives} archive{'s' if archives != 1 else ''} not unpacked")
    if not parts:
        return None
    return (
        f"Not looked inside: {' and '.join(parts)}; this does not fail --fail-on "
        "(--format json lists them)."
    )


def coverage_gap_lines(gaps: Sequence[tuple[str, str]]) -> list[str]:
    """Capped text listing of files that were not scanned, shared by scan and plan."""
    if not gaps:
        return []
    lines = ["", "Not scanned, so cryptography here is not reported:"]
    lines.extend(
        f"{json.dumps(path)}: {reason_text(reason)}" for path, reason in gaps[:MAX_TEXT_SKIPS]
    )
    if len(gaps) > MAX_TEXT_SKIPS:
        lines.append(f"(+{len(gaps) - MAX_TEXT_SKIPS} more; --format json lists all)")
    return lines


def render_text(result: ScanResult, *, verbose: bool = False) -> str:
    noun = result.item_noun
    unit = noun if result.scanned_files == 1 else f"{noun}s"
    verb = "Audited" if noun == "endpoint" else "Scanned"
    summary = f"{verb} {result.scanned_files} {unit}, skipped {result.skipped}"
    if result.skipped:
        summary += ": " + ", ".join(
            f"{count} {reason_text(reason)}" for reason, count in result.skip_reasons.items()
        )
    count = len(result.findings)
    findings = f"{count} finding{'s' if count != 1 else ''}"
    if result.downgraded_in_tests:
        findings += f" ({downgraded_text(result.downgraded_in_tests)})"
    lines = [summary + ".", findings + "."]
    if result.findings_not_shown:
        lines.append(findings_not_shown_line(result.findings_not_shown))
    if result.ingest_not_shown:
        lines.append(not_shown_line(result.ingest_not_shown))
    if (note := coverage_note_line(result)) is not None:
        lines.append(note)
    lines.extend(coverage_gap_lines(result.coverage_gaps))
    product = [item for item in result.findings if item.path_kind == "product"]
    checks = [item for item in result.findings if item.path_kind != "product"]
    product_title = "Endpoints" if result.item_noun == "endpoint" else "Product code"
    for title, group in ((product_title, product), ("Tests and fixtures", checks)):
        if group:
            lines.extend(("", title + ":"))
            lines.extend(_group_lines(group, verbose))
    if result.findings:
        lines.append("")
        sources = load_rules().sources
        for key in _citations(result.findings):
            source = sources[key]
            lines.append(f"{key}: {source.title} ({source.published}) {source.url}")
    return "\n".join(lines)
