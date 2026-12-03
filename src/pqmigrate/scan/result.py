"""Scan coverage and skip reasons."""

from dataclasses import dataclass

from pqmigrate.model import Finding


class SourceSkipped(Exception):
    """Source analysis stopped for a fixed, reportable reason."""


@dataclass(frozen=True)
class ScanResult:
    findings: list[Finding]
    scanned_files: int
    skip_reasons: dict[str, int]

    @property
    def skipped(self) -> int:
        return sum(self.skip_reasons.values())
