"""Per-file adjustments to source findings that need the whole file's findings."""

import hashlib
from dataclasses import replace

from pqmigrate.model import Finding
from pqmigrate.rules import load_rules

# Classical key agreement that is the traditional half of an ML-KEM hybrid
# (for example mlkem768x25519-sha256 or X25519MLKEM768).
_HYBRID_HALVES = frozenset({"X25519", "X448", "ECDH"})


def _derived_id(item: Finding, suffix: str) -> str:
    return hashlib.sha256(f"{item.id}\0{suffix}".encode()).hexdigest()


def hybrid_components(findings: list[Finding]) -> list[Finding]:
    """When a file also uses ML-KEM, its classical key agreement is reported as the
    classical component of a hybrid (info, hybrid), not as a classical-only exchange."""
    if not any(item.family == "kex" and item.quantum_status == "pq_safe" for item in findings):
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


def hash_parameters(findings: list[Finding]) -> list[Finding]:
    """Drop a hash finding on the same line as a signature finding: in
    `ec.ECDSA(hashes.SHA256())` the hash is the signature's parameter, not a separate use."""
    signing_lines = {item.location.line for item in findings if item.family == "signature"}
    return [
        item
        for item in findings
        if not (item.family == "hash" and item.location.line in signing_lines)
    ]


def refine_source(findings: list[Finding]) -> list[Finding]:
    return hash_parameters(hybrid_components(findings))
