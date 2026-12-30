"""Scan a directory or a single file as data."""

import heapq
import os
from collections import Counter
from dataclasses import replace
from pathlib import Path

from pqmigrate.model import Finding, PathKind
from pqmigrate.rules import load_rules
from pqmigrate.scan.assets import PartlyUnreadable, detect_assets
from pqmigrate.scan.config import detect_config
from pqmigrate.scan.refine import overflow_severities, refine_source
from pqmigrate.scan.resolve import java_exported_constants
from pqmigrate.scan.result import (
    ANALYSIS_ERROR,
    ARCHIVE_SUFFIXES,
    MAX_FINDINGS,
    MAX_FINDINGS_PER_FILE_RULE,
    SEVERITIES,
    ScanResult,
    SourceSkipped,
)
from pqmigrate.scan.signatures import detect_signatures
from pqmigrate.scan.source import (
    SOURCE_SUFFIXES,
    FindingBudget,
    c_include_scope,
    detect_source,
    source_hints,
)
from pqmigrate.scan.tokens import tokenize
from pqmigrate.scan.walker import walk

_TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs"}
_FIXTURE_DIRS = {"fixture", "fixtures", "__fixtures__", "testdata", "__mocks__"}


def _path_kind(parts: tuple[str, ...]) -> PathKind:
    parent, name = set(parts[:-1]), parts[-1]
    if parent & _FIXTURE_DIRS:
        return "fixture"
    if parent & _TEST_DIRS:
        return "test"
    # File-name conventions (test_x.py, x.spec.ts) mark test code only: a key or
    # certificate file such as deploy/test_server.key outside a test directory is product.
    if "." + name.rpartition(".")[2] not in SOURCE_SUFFIXES:
        return "product"
    if (
        name.startswith("test_")
        or name.endswith(("_test.go", "_test.py", "test.java", "tests.java"))
        or ".test." in name
        or ".spec." in name
    ):
        return "test"
    return "product"


def path_kind_of(relative: str) -> PathKind:
    """Path kind of a path relative to the scan root (used for ingested findings)."""
    return _path_kind(tuple(relative.lower().split("/")))


# Static key or certificate material: a PEM/DER/OpenSSH key or an X.509 certificate,
# including a PEM block or key literal embedded in a source file. API calls are not this.
_TEST_KEY_EVIDENCE = frozenset({"pem_key", "der_key", "openssh_key", "x509_certificate"})


def severity_in_tests(kind: PathKind, evidence_kind: str, severity: str) -> str:
    """Lower only static key or certificate material under a test or fixture path.

    Ordinary API calls keep their bundled severity, so --fail-on still trips on real
    use in tests. Path kind is decided by the caller from the location, never from a
    value in an ingested file.
    """
    if kind != "product" and evidence_kind in _TEST_KEY_EVIDENCE:
        return "info"
    return severity


def in_tests(item: Finding, kind: PathKind) -> Finding:
    """Mark a finding as test or fixture. Only static key or certificate material is
    lowered to info; API calls keep their severity. Algorithm, quantum status and lane
    are unchanged."""
    return replace(
        item, path_kind=kind, severity=severity_in_tests(kind, item.evidence_kind, item.severity)
    )


class _Listed:
    """Keeps at most LIMIT findings, the most severe first (earlier ones on a tie), and
    counts by severity the ones it drops, so memory stays bounded on a hostile tree."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.heap: list[tuple[int, int, Finding]] = []
        self.dropped: Counter[str] = Counter()
        self.order = 0

    def add(self, item: Finding) -> None:
        self.order += 1
        entry = (SEVERITIES.index(item.severity), -self.order, item)
        if len(self.heap) < self.limit:
            heapq.heappush(self.heap, entry)
        elif entry[:2] > self.heap[0][:2]:
            self.dropped[heapq.heapreplace(self.heap, entry)[2].severity] += 1
        else:
            self.dropped[item.severity] += 1

    def drop(self, item: Finding) -> None:
        self.dropped[item.severity] += 1

    @property
    def findings(self) -> list[Finding]:
        return [entry[2] for entry in self.heap]


def resolve_root(path: Path) -> Path:
    """Resolve a user-supplied scan root once, following links in it and its ancestors.

    Links below the root are still refused by the walker. Raises FileNotFoundError when
    the root does not exist and OSError when it cannot be resolved (for example a loop).
    """
    return Path(os.path.realpath(path, strict=True))


def scan_report(path: Path, *, exclude: tuple[str, ...] = ()) -> ScanResult:
    rules = load_rules()
    hints = source_hints(rules)
    counters: Counter[str] = Counter()
    listed = _Listed(MAX_FINDINGS)
    skipped_paths: list[tuple[str, str]] = []
    archives: list[str] = []
    scanned = 0
    downgraded = 0

    def skip(reason: str) -> None:
        counters[reason] += 1

    def skip_path(location: str, reason: str) -> None:
        skipped_paths.append((location, reason))

    c_files: dict[str, bytes] = {}
    java_globals: dict[str, str | None] = {}
    for location, data in walk(path, exclude=exclude):
        suffix = (
            "." + location.rsplit(".", 1)[-1].lower() if "." in location.rsplit("/", 1)[-1] else ""
        )
        if suffix in {".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".hh", ".hxx"}:
            c_files[location] = data
        elif suffix == ".java" and b"\0" not in data:
            try:
                exported = java_exported_constants(tokenize(data.decode("utf-8-sig"), "java"))
            except (UnicodeError, SourceSkipped):
                exported = {}
            for key, value in exported.items():
                previous = java_globals.get(key, value)
                java_globals[key] = value if previous == value else None
    c_scope = c_include_scope(c_files)
    resolved_java = {key: value for key, value in java_globals.items() if value}

    for location, data in walk(path, exclude=exclude, on_skip=skip, on_skip_path=skip_path):
        archive = location.lower().endswith(ARCHIVE_SUFFIXES)
        if archive:
            archives.append(location)
        assets: list[Finding] = []
        source: list[Finding] = []
        failure = None
        for detector in (detect_assets, detect_signatures, detect_config):
            try:
                assets.extend(detector(data, location, rules))
            except PartlyUnreadable as error:
                # A bundle with one bad certificate keeps the others and is still a gap.
                assets.extend(error.findings)
                failure = failure or error
            except Exception as error:  # noqa: BLE001 - one bad file must not end the scan
                failure = failure or error
        budget = FindingBudget(MAX_FINDINGS_PER_FILE_RULE)
        try:
            built = list(
                detect_source(
                    data,
                    location,
                    rules,
                    hints,
                    budget,
                    c_in_scope=location in c_scope,
                    java_globals=resolved_java,
                )
            )
            source = refine_source(built, budget.overflow)
            if budget.overflow:
                # Matches past the per-file, per-rule cap were never built; count them.
                listed.dropped.update(overflow_severities(built, budget.overflow))
        except SourceSkipped as error:
            skip(str(error))
            skip_path(location, str(error))
        except Exception as error:  # noqa: BLE001
            failure = failure or error
        else:
            # An archive is read as bytes but not unpacked, so it is listed as not looked
            # inside rather than counted as scanned.
            if failure is None and not archive:
                scanned += 1
        if failure is not None:
            # Only the exception class is kept: its message can quote file content.
            skip(ANALYSIS_ERROR)
            name = getattr(failure, "error_name", type(failure).__name__)
            skip_path(location, f"{ANALYSIS_ERROR}:{name}")
        if assets or source:
            # Path kind comes from the path below the scan root only: a checkout under
            # /tmp/tests/ or a repository named spec is not test code.
            kind = _path_kind(tuple(location.lower().split("/")))
            per_rule: Counter[str] = Counter()
            for item in sorted(
                (*assets, *source), key=lambda item: (item.location.line or 0, item.rule_id)
            ):
                if kind != "product":
                    marked = in_tests(item, kind)
                    downgraded += marked.severity != item.severity
                    item = marked
                per_rule[item.rule_id] += 1
                if per_rule[item.rule_id] > MAX_FINDINGS_PER_FILE_RULE:
                    listed.drop(item)
                else:
                    listed.add(item)
    findings = listed.findings
    findings.sort(
        key=lambda finding: (
            finding.location.path,
            finding.location.line or 0,
            finding.rule_id,
            finding.id,
        ),
    )
    return ScanResult(
        findings,
        scanned,
        dict(sorted(counters.items())),
        tuple(skipped_paths),
        archives=tuple(archives),
        downgraded_in_tests=downgraded,
        findings_not_shown=sum(listed.dropped.values()),
        not_shown_severities=dict(sorted(listed.dropped.items())),
    )


def scan(path: Path) -> list[Finding]:
    """Return findings for callers that do not need coverage metadata."""
    return scan_report(path).findings
