"""Scan coverage and skip reasons."""

from dataclasses import dataclass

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
