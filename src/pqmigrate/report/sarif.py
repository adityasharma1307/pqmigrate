"""SARIF 2.1.0 output for code-scanning tools."""

from pqmigrate.model import Finding
from pqmigrate.report import (
    MAX_LISTED_PATHS,
    MAX_TEXT_SKIPS,
    coverage_note_line,
    coverage_notes,
    dumps_safe,
    findings_not_shown_line,
    not_shown_line,
    reason_text,
)
from pqmigrate.report._common import TOOL_NAME, TOOL_URI, path_uri, safe_text, tool_version
from pqmigrate.rules import load_rules
from pqmigrate.scan.result import ScanResult

_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub code scanning ranks results by this property (0.1 to 10.0).
_SECURITY_SEVERITY = {"high": "7.5", "medium": "5.0", "low": "3.0"}


def _rule(item: Finding) -> dict:
    sources = load_rules().sources
    citations = [f"{key}: {sources[key].title} {sources[key].url}" for key in item.source_ids]
    help_lines = [item.fix] if item.fix else []
    help_lines.extend(citations)
    properties: dict = {"tags": ["cryptography", item.family, item.quantum_status]}
    if item.lane is not None:
        properties["tags"].append(item.lane)
    if item.severity in _SECURITY_SEVERITY:
        properties["security-severity"] = _SECURITY_SEVERITY[item.severity]
    return {
        "id": item.rule_id,
        "shortDescription": {"text": f"{item.algorithm} ({item.family})"},
        "help": {"text": "\n".join(help_lines) or item.rule_id},
        "defaultConfiguration": {"level": _LEVEL[item.severity]},
        "properties": properties,
    }


def _message(item: Finding) -> str:
    text = f"{item.algorithm} ({item.family}): {item.quantum_status.replace('_', ' ')}."
    if item.key_size_bits is not None:
        text += f" Key size {item.key_size_bits} bits."
    if item.expires_at is not None:
        text += f" Expires {item.expires_at}."
    if item.fix:
        text += " " + item.fix
    return text


def build_sarif(result: ScanResult) -> dict:
    rules: list[dict] = []
    index: dict[str, int] = {}
    results = []
    for item in result.findings:
        if item.rule_id not in index:
            index[item.rule_id] = len(rules)
            rules.append(_rule(item))
        properties: dict = {
            "quantum_status": item.quantum_status,
            "confidence": item.confidence,
            "evidence_kind": item.evidence_kind,
            "path_kind": item.path_kind,
            "source_ids": list(item.source_ids),
        }
        if item.lane is not None:
            properties["lane"] = item.lane
        if item.certificate_role is not None:
            properties["certificate_role"] = item.certificate_role
        results.append(
            {
                "ruleId": item.rule_id,
                "ruleIndex": index[item.rule_id],
                "level": _LEVEL[item.severity],
                "message": {"text": _message(item)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": path_uri(item.location.path),
                                "uriBaseId": "%SRCROOT%",
                            },
                            # Key and certificate files have no line; point at the file start.
                            "region": {"startLine": item.location.line or 1},
                        }
                    }
                ],
                "partialFingerprints": {"pqmigrateFindingId/v1": item.id},
                "properties": properties,
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": tool_version(),
                        "informationUri": TOOL_URI,
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {
                                "level": "warning",
                                "message": {"text": (f"{safe_text(path)}: {reason_text(reason)}")},
                            }
                            for path, reason in result.coverage_gaps[:MAX_TEXT_SKIPS]
                        ]
                        + [
                            {"level": "note", "message": {"text": note}}
                            for note in (
                                coverage_note_line(result),
                                findings_not_shown_line(result.findings_not_shown)
                                if result.findings_not_shown
                                else None,
                                not_shown_line(result.ingest_not_shown)
                                if result.ingest_not_shown
                                else None,
                            )
                            if note is not None
                        ],
                    }
                ],
                "properties": {
                    "scanned_files": result.scanned_files,
                    "skipped": result.skipped,
                    "skip_reasons": dict(result.skip_reasons),
                    "skipped_paths": [
                        {"path": safe_text(path), "reason": reason}
                        for path, reason in result.skipped_paths[:MAX_LISTED_PATHS]
                    ],
                    "skipped_paths_total": len(result.skipped_paths),
                    "coverage_gaps": [
                        {"path": safe_text(path), "reason": reason}
                        for path, reason in result.coverage_gaps[:MAX_LISTED_PATHS]
                    ],
                    "coverage_gaps_total": len(result.coverage_gaps),
                    "downgraded_in_tests": result.downgraded_in_tests,
                    "findings_not_shown": result.findings_not_shown,
                    "ingested_not_shown": result.ingest_not_shown,
                    "not_shown_by_severity": dict(result.not_shown_severities),
                    "coverage_notes": coverage_notes(result, safe_text),
                },
            }
        ],
    }


def render_sarif(result: ScanResult) -> str:
    return dumps_safe(build_sarif(result))
