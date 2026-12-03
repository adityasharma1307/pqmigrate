"""Scan a directory or a single file as data."""

from pathlib import Path

from pqmigrate.model import Finding
from pqmigrate.rules import load_rules
from pqmigrate.scan.assets import detect_assets
from pqmigrate.scan.source import detect_source
from pqmigrate.scan.walker import walk


def scan(path: Path) -> list[Finding]:
    rules = load_rules()
    findings = []
    for location, data in walk(path):
        findings.extend(detect_assets(data, location, rules))
        findings.extend(detect_source(data, location, rules))
    return sorted(
        findings,
        key=lambda finding: (
            finding.location.path,
            finding.location.line or 0,
            finding.rule_id,
            finding.id,
        ),
    )
