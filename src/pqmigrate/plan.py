"""Order findings into migration lanes and attach plain-words fixes from rules data."""

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from functools import lru_cache

from pqmigrate.model import Finding, Location
from pqmigrate.report import (
    coverage_gap_lines,
    dumps_safe,
    findings_not_shown_line,
    not_shown_line,
)
from pqmigrate.rules import load_data, load_rules

# Lane 2 is listed first because it is the one that is urgent now.
SECTIONS = ("harvest_now_decrypt_later", "forge_later", "inspect", "low", "progress")
_SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_CONFIDENCE_RANK = {"high": 2, "medium": 1, "low": 0}
MAX_LOCATIONS = 5


@dataclass(frozen=True)
class Fix:
    id: str
    section: str
    replace_with: str
    hybrid: str
    library: str
    source_ids: tuple[str, ...]
    algorithms: tuple[str, ...] = ()
    families: tuple[str, ...] = ()
    hedge: str | None = None

    def matches(self, section: str, finding: Finding) -> bool:
        return (
            self.section == section
            and (not self.algorithms or finding.algorithm in self.algorithms)
            and (not self.families or finding.family in self.families)
        )


@dataclass(frozen=True)
class SectionInfo:
    key: str
    title: str
    urgency: str
    source_ids: tuple[str, ...]


@dataclass(frozen=True)
class PlanItem:
    rule_id: str
    algorithm: str
    family: str
    severity: str
    confidence: str
    quantum_status: str
    count: int
    test_count: int
    locations: tuple[Location, ...]
    fix: Fix
    source_ids: tuple[str, ...]


@dataclass(frozen=True)
class PlanSection:
    info: SectionInfo
    items: tuple[PlanItem, ...]


@dataclass(frozen=True)
class Plan:
    sections: tuple[PlanSection, ...]
    total_findings: int
    # Files that were not scanned (see ScanResult.coverage_gaps), so the plan is partial.
    coverage_gaps: tuple[tuple[str, str], ...] = ()
    # Ingested CBOM findings dropped by the ingest cap.
    not_shown: int = 0
    # Scan findings past the listing caps (see pqmigrate.scan.result.MAX_FINDINGS).
    findings_not_shown: int = 0

    @property
    def source_ids(self) -> tuple[str, ...]:
        found = {key for section in self.sections for key in section.info.source_ids}
        found.update(
            key for section in self.sections for item in section.items for key in item.source_ids
        )
        return tuple(sorted(found))


@lru_cache(maxsize=1)
def load_plan_data() -> tuple[dict[str, SectionInfo], tuple[Fix, ...]]:
    data = load_data("plan.yaml")
    sources = load_rules().sources
    if not isinstance(data, dict):
        raise ValueError("Invalid plan data")
    sections = {}
    for key, row in data["sections"].items():
        info = SectionInfo(key, row["title"], row["urgency"], tuple(row["source_ids"]))
        if key not in SECTIONS or not info.source_ids or not set(info.source_ids) <= sources.keys():
            raise ValueError(f"Invalid plan section: {key}")
        sections[key] = info
    if set(sections) != set(SECTIONS):
        raise ValueError("Plan data must describe every section")
    fixes = []
    for row in data["fixes"]:
        fix = Fix(
            **{
                **row,
                "source_ids": tuple(row["source_ids"]),
                "algorithms": tuple(row.get("algorithms", ())),
                "families": tuple(row.get("families", ())),
            }
        )
        if (
            fix.section not in SECTIONS
            or not fix.source_ids
            or not set(fix.source_ids) <= sources.keys()
        ):
            raise ValueError(f"Invalid plan fix: {fix.id}")
        fixes.append(fix)
    for key in SECTIONS:
        # Every section needs a catch-all so no item is left without a fix.
        if not any(fix.section == key and not fix.algorithms and not fix.families for fix in fixes):
            raise ValueError(f"Plan data has no default fix for section: {key}")
    return sections, tuple(fixes)


def section_of(finding: Finding) -> str:
    if finding.lane is not None:
        return finding.lane
    if finding.quantum_status in {"pq_safe", "hybrid"}:
        return "progress"
    if finding.quantum_status == "weakened_by_grover":
        return "low"
    return "inspect"


def build_plan(findings: Iterable[Finding], coverage_gaps: Iterable[tuple[str, str]] = ()) -> Plan:
    sections, fixes = load_plan_data()
    groups: dict[tuple[str, ...], list[Finding]] = {}
    total = 0
    for finding in findings:
        total += 1
        key = (
            section_of(finding),
            finding.rule_id,
            finding.algorithm,
            finding.family,
            finding.severity,
            finding.confidence,
            finding.quantum_status,
        )
        groups.setdefault(key, []).append(finding)

    by_section: dict[str, list[PlanItem]] = {key: [] for key in SECTIONS}
    for key, members in groups.items():
        section, rule_id, algorithm, family, severity, confidence, status = key
        first = members[0]
        fix = next(fix for fix in fixes if fix.matches(section, first))
        source_ids = tuple(
            dict.fromkeys(
                [*(item for member in members for item in member.source_ids), *fix.source_ids]
            )
        )
        ordered = sorted(
            members,
            key=lambda item: (
                item.path_kind != "product",
                item.location.path,
                item.location.line or 0,
            ),
        )
        by_section[section].append(
            PlanItem(
                rule_id=rule_id,
                algorithm=algorithm,
                family=family,
                severity=severity,
                confidence=confidence,
                quantum_status=status,
                count=len(members),
                test_count=sum(member.path_kind != "product" for member in members),
                locations=tuple(member.location for member in ordered[:MAX_LOCATIONS]),
                fix=fix,
                source_ids=source_ids,
            )
        )
    result = []
    for key in SECTIONS:
        items = sorted(
            by_section[key],
            key=lambda item: (
                -_SEVERITY_RANK[item.severity],
                -_CONFIDENCE_RANK[item.confidence],
                -item.count,
                item.rule_id,
                item.algorithm,
            ),
        )
        if items:
            result.append(PlanSection(sections[key], tuple(items)))
    return Plan(tuple(result), total, tuple(coverage_gaps))


def _where(item: PlanItem) -> str:
    parts = []
    for location in item.locations:
        text = json.dumps(location.path)
        if location.line is not None:
            text += f":{location.line}"
        parts.append(text)
    if item.count > len(item.locations):
        parts.append(f"(+{item.count - len(item.locations)} more)")
    return ", ".join(parts)


def render_plan_text(plan: Plan) -> str:
    groups = sum(len(section.items) for section in plan.sections)
    unit = "finding" if plan.total_findings == 1 else "findings"
    lines = [
        f"Migration plan: {plan.total_findings} {unit} in {groups} "
        f"group{'s' if groups != 1 else ''}."
    ]
    if plan.not_shown:
        lines.append(not_shown_line(plan.not_shown))
    if plan.findings_not_shown:
        lines.append(findings_not_shown_line(plan.findings_not_shown))
    gaps = plan.coverage_gaps
    if not plan.sections:
        if gaps:
            lines.append(
                f"No findings in the files that were scanned, but {len(gaps)} "
                f"file{'s were' if len(gaps) != 1 else ' was'} not scanned, so this is not a "
                "clean result."
            )
        else:
            lines.append(
                "Nothing to migrate was found. The scan is rule-based and can miss things."
            )
        lines.extend(coverage_gap_lines(gaps))
        return "\n".join(lines)
    for section in plan.sections:
        lines.extend(("", section.info.title, f"  {section.info.urgency}"))
        lines.append(f"  Sources: {', '.join(section.info.source_ids)}")
        for number, item in enumerate(section.items, 1):
            places = f"{item.count} place{'s' if item.count != 1 else ''}"
            if item.test_count:
                places += f", {item.test_count} in tests or fixtures"
            lines.extend(
                (
                    "",
                    f"  {number}. [{item.severity}] {item.algorithm} ({item.family}; "
                    f"{item.confidence} confidence; {places}) [{item.rule_id}]",
                    f"     Where: {_where(item)}",
                    f"     Replace with: {item.fix.replace_with}",
                    f"     Hybrid: {item.fix.hybrid}",
                    f"     Library: {item.fix.library}",
                )
            )
            if item.fix.hedge is not None:
                lines.append(f"     Hedge: {item.fix.hedge}")
            lines.append(f"     Sources: {', '.join(item.source_ids)}")
    lines.extend(coverage_gap_lines(gaps))
    lines.append("")
    sources = load_rules().sources
    for key in plan.source_ids:
        source = sources[key]
        lines.append(f"{key}: {source.title} ({source.published}) {source.url}")
    return "\n".join(lines)


def _item_json(item: PlanItem) -> dict[str, object]:
    fix = item.fix
    return {
        "rule_id": item.rule_id,
        "algorithm": item.algorithm,
        "family": item.family,
        "severity": item.severity,
        "confidence": item.confidence,
        "quantum_status": item.quantum_status,
        "count": item.count,
        "test_count": item.test_count,
        "locations": [asdict(location) for location in item.locations],
        "fix": {
            "id": fix.id,
            "replace_with": fix.replace_with,
            "hybrid": fix.hybrid,
            "library": fix.library,
            "hedge": fix.hedge,
        },
        "source_ids": list(item.source_ids),
    }


def render_plan_json(plan: Plan) -> str:
    sources = load_rules().sources
    return dumps_safe(
        {
            "total_findings": plan.total_findings,
            **({"ingested_not_shown": plan.not_shown} if plan.not_shown else {}),
            **({"findings_not_shown": plan.findings_not_shown} if plan.findings_not_shown else {}),
            "skipped_paths": [
                {"path": path, "reason": reason} for path, reason in plan.coverage_gaps
            ],
            "sections": [
                {
                    "key": section.info.key,
                    "title": section.info.title,
                    "urgency": section.info.urgency,
                    "source_ids": list(section.info.source_ids),
                    "items": [_item_json(item) for item in section.items],
                }
                for section in plan.sections
            ],
            "sources": {key: asdict(sources[key]) for key in plan.source_ids},
        }
    )
