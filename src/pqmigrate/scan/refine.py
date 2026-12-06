"""Per-file adjustments to source findings that need the whole file's findings."""

import hashlib
from collections import Counter
from collections.abc import Sequence
from dataclasses import replace

from pqmigrate.model import Finding
from pqmigrate.rules import Rule, load_rules

# Matches past the per-file, per-rule cap: only the rule and line are kept (see
# pqmigrate.scan.source.FindingBudget), but they still take part in these adjustments.
Overflow = Sequence[tuple[Rule, int | None]]

# Classical key agreement that is the traditional half of an ML-KEM hybrid
# (for example mlkem768x25519-sha256 or X25519MLKEM768).
_HYBRID_HALVES = frozenset({"X25519", "X448", "ECDH"})


def _derived_id(item: Finding, suffix: str) -> str:
    return hashlib.sha256(f"{item.id}\0{suffix}".encode()).hexdigest()


def _uses_ml_kem(findings: list[Finding], overflow: Overflow = ()) -> bool:
    return any(
        item.family == "kex" and item.quantum_status == "pq_safe" for item in findings
    ) or any(
        rule.family == "kex" and rule.profile.quantum_status == "pq_safe" for rule, _ in overflow
    )


def _signing_lines(findings: list[Finding], overflow: Overflow = ()) -> set[int | None]:
    lines = {item.location.line for item in findings if item.family == "signature"}
    lines.update(line for rule, line in overflow if rule.family == "signature")
    return lines


def hybrid_components(findings: list[Finding], uses_ml_kem: bool | None = None) -> list[Finding]:
    """When a file also uses ML-KEM, its classical key agreement is reported as the
    classical component of a hybrid (info, hybrid), not as a classical-only exchange."""
    if not (_uses_ml_kem(findings) if uses_ml_kem is None else uses_ml_kem):
        return findings
    profile = load_rules().profiles["hybrid-component"]
    result = []
    for item in findings:
        if item.family == "kex" and item.algorithm in _HYBRID_HALVES:
            item = replace(
                item,
                id=_derived_id(item, "hybrid-component"),
                rule_id=f"{item.rule_id}.hybrid-component",
                algorithm=f"{item.algorithm} (with ML-KEM in this file)",
                lane=profile.lane,
                severity=profile.severity,
                quantum_status=profile.quantum_status,
                confidence="medium",
                fix=profile.fix,
                source_ids=profile.source_ids,
            )
        result.append(item)
    return result


def hash_parameters(
    findings: list[Finding], signing_lines: set[int | None] | None = None
) -> list[Finding]:
    """Drop a hash finding on the same line as a signature finding: in
    `ec.ECDSA(hashes.SHA256())` the hash is the signature's parameter, not a separate use."""
    if signing_lines is None:
        signing_lines = _signing_lines(findings)
    return [
        item
        for item in findings
        if not (item.family == "hash" and item.location.line in signing_lines)
    ]


def refine_source(findings: list[Finding], overflow: Overflow = ()) -> list[Finding]:
    return hash_parameters(
        hybrid_components(findings, _uses_ml_kem(findings, overflow)),
        _signing_lines(findings, overflow),
    )


def overflow_severities(findings: list[Finding], overflow: Overflow) -> Counter[str]:
    """Severities of the matches past the cap, after the same adjustments as refine_source
    (so a hash that is a signature's parameter is not counted, and a classical half of an
    ML-KEM hybrid counts at the hybrid severity). `findings` are the built ones, unrefined."""
    counts: Counter[str] = Counter()
    if not overflow:
        return counts
    hybrid = _uses_ml_kem(findings, overflow)
    signing = _signing_lines(findings, overflow)
    profile = load_rules().profiles["hybrid-component"]
    for rule, line in overflow:
        if rule.family == "hash" and line in signing:
            continue
        if hybrid and rule.family == "kex" and rule.algorithm in _HYBRID_HALVES:
            counts[profile.severity] += 1
        else:
            counts[rule.profile.severity] += 1
    return counts
