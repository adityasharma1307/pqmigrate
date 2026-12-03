"""Text and JSON renderers for scanner findings."""

import json
from collections.abc import Sequence
from dataclasses import asdict

from pqmigrate.model import Finding
from pqmigrate.rules import load_rules


def _citations(findings: Sequence[Finding]) -> tuple[str, ...]:
    return tuple(sorted({source_id for item in findings for source_id in item.source_ids}))


def render_json(findings: Sequence[Finding]) -> str:
    sources = load_rules().sources
    return json.dumps(
        {
            "findings": [asdict(item) for item in findings],
            "sources": {key: asdict(sources[key]) for key in _citations(findings)},
        },
        indent=2,
    )


def render_text(findings: Sequence[Finding]) -> str:
    count = len(findings)
    lines = [f"{count} finding{'s' if count != 1 else ''}."]
    for item in findings:
        location = json.dumps(item.location.path, ensure_ascii=False)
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
        lines.append(
            f"{location}: [{item.severity}] {item.algorithm} ({item.family}; "
            f"{'; '.join(details)}) [{item.rule_id}]"
        )
        if item.fix is not None:
            lines.append(f"  {item.fix}")
        lines.append(f"  Sources: {', '.join(item.source_ids)}")
    if findings:
        lines.append("")
        sources = load_rules().sources
        for key in _citations(findings):
            source = sources[key]
            lines.append(f"{key}: {source.title} ({source.published}) {source.url}")
    return "\n".join(lines)
