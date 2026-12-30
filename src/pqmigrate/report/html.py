"""Single-file HTML report. No scripts, no external resources."""

import html
from collections import Counter
from collections.abc import Iterable, Sequence

from pqmigrate.model import Finding
from pqmigrate.report import (
    MAX_TEXT_SKIPS,
    _citations,
    coverage_note_line,
    downgraded_text,
    findings_not_shown_line,
    not_shown_line,
    reason_text,
)
from pqmigrate.report._common import safe_text, tool_version
from pqmigrate.rules import load_rules
from pqmigrate.scan.result import ScanResult

_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}
_LANES = {
    "harvest_now_decrypt_later": "Harvest now, decrypt later",
    "forge_later": "Forge later",
    None: "No lane",
}
_LANE_NOTE = {
    "harvest_now_decrypt_later": "key exchange and encryption; recorded traffic is at risk now",
    "forge_later": "signatures and certificates; move long-lived trust roots first",
    None: "inventory, symmetric primitives, and post-quantum use",
}
_STYLE = """
body{font:15px/1.45 system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;color:#111}
h1{font-size:1.4rem;margin:0 0 .25rem}h2{font-size:1.1rem;margin:1.8rem 0 .5rem}
.muted{color:#555}.cards{display:flex;flex-wrap:wrap;gap:.75rem;margin:1rem 0}
.card{border:1px solid #ccc;border-radius:6px;padding:.6rem .9rem;min-width:11rem}
.card b{display:block;font-size:1.6rem}.hndl{border-color:#b00020}.forge{border-color:#b26a00}
table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{border-bottom:1px solid #ddd;padding:.3rem .4rem;text-align:left;vertical-align:top}
td.path{font-family:ui-monospace,monospace;word-break:break-all}
.sev-high{color:#b00020;font-weight:600}.sev-medium{color:#b26a00;font-weight:600}
ol li{margin:.35rem 0}
""".strip()


def _text(value: object) -> str:
    return html.escape(safe_text(str(value)), quote=True)


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def _location(item: Finding) -> str:
    if item.location.line is None:
        return _text(item.location.path)
    return f"{_text(item.location.path)}:{item.location.line}"


def _cards(findings: Sequence[Finding], result: ScanResult) -> list[str]:
    lanes = Counter(item.lane for item in findings)
    progress = sum(item.quantum_status in {"pq_safe", "hybrid"} for item in findings)
    product = sum(item.path_kind == "product" for item in findings)
    cards = [
        ("hndl", lanes["harvest_now_decrypt_later"], _LANES["harvest_now_decrypt_later"]),
        ("forge", lanes["forge_later"], _LANES["forge_later"]),
        ("", lanes[None], _LANES[None]),
        ("", progress, "Post-quantum or hybrid uses"),
    ]
    if result.item_noun == "endpoint":
        cards.append(("", len(findings), "Endpoint findings"))
        cards.append(("", result.skipped, "Endpoints skipped"))
    else:
        cards.extend(
            (
                ("", product, "In product code"),
                ("", len(findings) - product, "In tests and fixtures"),
                ("", result.skipped, "Files skipped"),
            )
        )
    return [
        f'<div class="card {css}"><b>{count}</b>{_text(label)}</div>' for css, count, label in cards
    ]


def _top_fixes(findings: Sequence[Finding], limit: int = 5) -> list[str]:
    pool = [item for item in findings if item.path_kind == "product" and item.fix] or [
        item for item in findings if item.fix
    ]
    groups: dict[tuple, list[Finding]] = {}
    for item in pool:
        groups.setdefault((item.severity, item.lane, item.fix), []).append(item)
    ordered = sorted(groups.items(), key=lambda entry: (-_RANK[entry[0][0]], -len(entry[1])))
    lines = []
    for (severity, lane, fix), items in ordered[:limit]:
        algorithms = ", ".join(sorted({item.algorithm for item in items}))
        files = len({item.location.path for item in items})
        lines.append(
            f'<li><span class="sev-{severity}">{severity}</span> '
            f"{_text(_LANES[lane])}: {_text(algorithms)} "
            f'<span class="muted">({_plural(len(items), "finding")} in '
            f"{_plural(files, 'file')})</span><br>"
            f"{_text(fix)}</li>"
        )
    return lines


def _table(findings: Iterable[Finding]) -> list[str]:
    rows = [
        "<table><thead><tr><th>Severity</th><th>Lane</th><th>Algorithm</th>"
        "<th>Location</th><th>Status</th><th>Rule</th></tr></thead><tbody>"
    ]
    ordered = sorted(findings, key=lambda item: -_RANK[item.severity])
    for item in ordered:
        detail = item.quantum_status.replace("_", " ")
        if item.key_size_bits is not None:
            detail += f", {item.key_size_bits} bits"
        if item.expires_at is not None:
            detail += f", expires {item.expires_at}"
        if item.certificate_role is not None:
            detail += f", {item.certificate_role} certificate"
        rows.append(
            f'<tr><td class="sev-{item.severity}">{item.severity}</td>'
            f"<td>{_text(_LANES[item.lane])}</td><td>{_text(item.algorithm)}</td>"
            f'<td class="path">{_location(item)}</td><td>{_text(detail)}</td>'
            f"<td>{_text(item.rule_id)}</td></tr>"
        )
    rows.append("</tbody></table>")
    return rows


def render_html(result: ScanResult) -> str:
    findings = result.findings
    product = [item for item in findings if item.path_kind == "product"]
    checks = [item for item in findings if item.path_kind != "product"]
    noun = result.item_noun
    unit = noun if result.scanned_files == 1 else f"{noun}s"
    verb = "Audited" if noun == "endpoint" else "Scanned"
    parts = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>pqmigrate report</title>",
        f"<style>{_STYLE}</style></head><body>",
        "<h1>pqmigrate report</h1>",
        f'<p class="muted">{verb} {result.scanned_files} {unit}, skipped {result.skipped}. '
        f"{len(findings)} findings. pqmigrate {_text(tool_version())}. Rule-based: it will "
        "miss things.</p>",
        *(
            f"<p><b>{_text(line)}</b></p>"
            for line in (
                findings_not_shown_line(result.findings_not_shown)
                if result.findings_not_shown
                else None,
                not_shown_line(result.ingest_not_shown) if result.ingest_not_shown else None,
                downgraded_text(result.downgraded_in_tests).capitalize() + "."
                if result.downgraded_in_tests
                else None,
            )
            if line is not None
        ),
        '<div class="cards">',
        *_cards(findings, result),
        "</div>",
        "<h2>Lanes</h2><ul>",
        *(
            f"<li><b>{_text(_LANES[lane])}</b>: {count} ({_text(_LANE_NOTE[lane])})</li>"
            for lane, count in (
                (lane, sum(item.lane == lane for item in findings)) for lane in _LANES
            )
        ),
        "</ul>",
    ]
    fixes = _top_fixes(findings)
    if fixes:
        parts.extend(("<h2>Top fixes</h2><ol>", *fixes, "</ol>"))
    heading = "Endpoints" if result.item_noun == "endpoint" else "Product code"
    parts.append(f"<h2>{heading} ({len(product)})</h2>")
    parts.extend(_table(product) if product else ['<p class="muted">No findings.</p>'])
    if result.item_noun != "endpoint":
        parts.append(
            f'<details><summary><h2 style="display:inline">Tests and fixtures ({len(checks)})'
            "</h2></summary>"
        )
        parts.extend(_table(checks) if checks else ['<p class="muted">No findings.</p>'])
        parts.append("</details>")
    skipped_heading = "Skipped endpoints" if result.item_noun == "endpoint" else "Skipped files"
    parts.append(f"<h2>{skipped_heading} ({result.skipped})</h2>")
    if result.skip_reasons:
        parts.append("<table><tbody>")
        parts.extend(
            f"<tr><td>{_text(reason_text(reason))}</td><td>{count}</td></tr>"
            for reason, count in result.skip_reasons.items()
        )
        parts.append("</tbody></table>")
        listed = result.skipped_paths[:MAX_TEXT_SKIPS]
        if listed:
            parts.append(
                "<table><thead><tr><th>Path</th><th>Reason</th><th>Gate</th></tr></thead><tbody>"
            )
            gaps = set(result.coverage_gaps)
            parts.extend(
                "<tr>"
                f'<td class="path">{_text(path)}</td>'
                f"<td>{_text(reason_text(reason))}</td>"
                f"<td>{'coverage gap' if (path, reason) in gaps else 'policy skip'}</td>"
                "</tr>"
                for path, reason in listed
            )
            parts.append("</tbody></table>")
            omitted = len(result.skipped_paths) - len(listed)
            if omitted:
                parts.append(f'<p class="muted">(+{omitted} more; --format json lists all)</p>')
    else:
        parts.append('<p class="muted">None.</p>')
    if (note := coverage_note_line(result)) is not None:
        parts.append("<h2>Not looked inside</h2>")
        parts.append(f"<p>{_text(note)}</p>")
        listed = [*result.ignored_directories, *result.archives]
        parts.append("<ul>")
        parts.extend(f'<li class="path">{_text(path)}</li>' for path in listed[:MAX_TEXT_SKIPS])
        parts.append("</ul>")
        if len(listed) > MAX_TEXT_SKIPS:
            omitted = len(listed) - MAX_TEXT_SKIPS
            parts.append(f'<p class="muted">(+{omitted} more; --format json lists all)</p>')
    cited = _citations(findings)
    if cited:
        sources = load_rules().sources
        parts.append("<h2>Sources</h2><ul>")
        parts.extend(
            f'<li>{_text(key)}: <a href="{_text(sources[key].url)}">'
            f"{_text(sources[key].title)}</a> ({_text(sources[key].published)})</li>"
            for key in cited
        )
        parts.append("</ul>")
    parts.append("</body></html>")
    return "\n".join(parts)
