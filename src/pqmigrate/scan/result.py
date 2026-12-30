"""Scan coverage and skip reasons."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from pqmigrate.model import Finding

# Skips chosen by the user or by fixed policy; they do not count as coverage gaps.
POLICY_SKIPS = frozenset({"excluded", "ignored_path", "symlink", "not_regular"})
# A detector raised on one file; the reason is "analysis_error:<exception class>".
ANALYSIS_ERROR = "analysis_error"


ARCHIVE_SUFFIXES = (
    ".zip",
    ".jar",
    ".war",
    ".ear",
    ".aar",
    ".apk",
    ".whl",
    ".egg",
    ".nupkg",
    ".gem",
    ".crate",
    ".tar",
    ".tgz",
    ".gz",
    ".bz2",
    ".xz",
    ".tbz2",
    ".txz",
    ".zst",
    ".7z",
    ".rar",
)


# Findings listed per (file, rule) and per scan; the rest are counted, by severity, and
# still decide --fail-on. The per-scan number is the same as the CBOM ingest cap.
MAX_FINDINGS_PER_FILE_RULE = 50
MAX_FINDINGS = 10_000
SEVERITIES = ("info", "low", "medium", "high")


def reaches(findings: Iterable[Finding], not_shown: Mapping[str, int], level: str) -> bool:
    """Whether any finding, listed or not shown because of a cap, is at or above LEVEL."""
    threshold = SEVERITIES.index(level)
    return any(SEVERITIES.index(item.severity) >= threshold for item in findings) or any(
        count and SEVERITIES.index(severity) >= threshold for severity, count in not_shown.items()
    )


class SourceSkipped(Exception):
    """Source analysis stopped for a fixed, reportable reason."""


@dataclass(frozen=True)
class ScanResult:
    findings: list[Finding]
    scanned_files: int
    skip_reasons: dict[str, int]
    # (relative path, reason) for every skip, in walk order.
    skipped_paths: tuple[tuple[str, str], ...] = ()
    # Archives (zip, jar, wheel, tarball, ...) read as bytes but not unpacked.
    archives: tuple[str, ...] = ()
    # Ingested CBOM findings dropped by the ingest cap (pqmigrate.ingest.MAX_INGESTED_FINDINGS).
    ingest_not_shown: int = 0
    # Static key or certificate findings under a test or fixture path lowered to info.
    downgraded_in_tests: int = 0
    # Scan findings beyond MAX_FINDINGS_PER_FILE_RULE or MAX_FINDINGS that were not listed.
    findings_not_shown: int = 0
    # Severity counts of every finding not listed (scan and ingest caps), for --fail-on.
    not_shown_severities: dict[str, int] = field(default_factory=dict)
    # "file" for the offline scanner; "endpoint" for the opt-in network auditor.
    item_noun: str = "file"
    # Per-endpoint TLS observations for machine-readable audit output. Empty for scan.
    endpoints: tuple[dict[str, object], ...] = ()

    @property
    def not_shown_total(self) -> int:
        return self.findings_not_shown + self.ingest_not_shown

    @property
    def coverage_gaps(self) -> tuple[tuple[str, str], ...]:
        """Skips that may hide cryptography, as opposed to deliberate policy skips."""
        return tuple(item for item in self.skipped_paths if item[1] not in POLICY_SKIPS)

    @property
    def ignored_directories(self) -> tuple[str, ...]:
        """Directories below the root skipped by the fixed ignore list (node_modules, .git)."""
        return tuple(path for path, reason in self.skipped_paths if reason == "ignored_path")

    @property
    def skipped(self) -> int:
        return sum(self.skip_reasons.values())
