"""CycloneDX 1.6 cryptography bill of materials (CBOM)."""

from pqmigrate.model import Finding
from pqmigrate.report import MAX_LISTED_PATHS, dumps_safe
from pqmigrate.report._common import TOOL_NAME, safe_text, tool_version
from pqmigrate.scan.result import ScanResult


def _primitive(item: Finding) -> str:
    name = item.algorithm.upper()
    if item.family == "signature":
        return "signature"
    if item.family == "hash":
        return "hash"
    if item.family == "kex":
        return "kem" if "ML-KEM" in name else "key-agree"
    if item.family == "cipher" and name.startswith(("AES", "DES", "3DES", "TDEA")):
        return "block-cipher"
    return "unknown"


def _crypto_properties(item: Finding) -> dict:
    if item.evidence_kind == "signature_file":
        return {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {"type": "signature"},
        }
    if item.family == "cert":
        certificate: dict = {"certificateFormat": "X.509"}
        if item.expires_at is not None:
            certificate["notValidAfter"] = item.expires_at
        return {"assetType": "certificate", "certificateProperties": certificate}
    if item.family == "key":
        material: dict = {"type": "key"}
        if item.key_size_bits is not None:
            material["size"] = item.key_size_bits
        if item.evidence_kind == "der_key":
            material["format"] = "DER"
        return {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material}
    algorithm: dict = {"primitive": _primitive(item)}
    if item.quantum_status == "broken_by_shor":
        # CycloneDX defines level 0 as not quantum-safe.
        algorithm["nistQuantumSecurityLevel"] = 0
    return {"assetType": "algorithm", "algorithmProperties": algorithm}


def _properties(item: Finding) -> list[dict[str, str]]:
    values = {
        "id": item.id,
        "rule_id": item.rule_id,
        "family": item.family,
        "severity": item.severity,
        "quantum_status": item.quantum_status,
        "confidence": item.confidence,
        "evidence_kind": item.evidence_kind,
        "path_kind": item.path_kind,
        "lane": item.lane,
        "fix": item.fix,
        "certificate_signature_algorithm": item.certificate_signature_algorithm,
        "key_size_bits": None if item.key_size_bits is None else str(item.key_size_bits),
        "expires_at": item.expires_at,
        "certificate_role": item.certificate_role,
    }
    properties = [
        {"name": f"pqmigrate:{key}", "value": value}
        for key, value in values.items()
        if value is not None
    ]
    properties.extend({"name": "pqmigrate:source_id", "value": key} for key in item.source_ids)
    return properties


def _component(item: Finding) -> dict:
    occurrence: dict = {"location": safe_text(item.location.path)}
    if item.location.line is not None:
        occurrence["line"] = item.location.line
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"pqmigrate:finding:{item.id}",
        "name": item.algorithm,
        "cryptoProperties": _crypto_properties(item),
        "evidence": {"occurrences": [occurrence]},
        "properties": _properties(item),
    }


def build_cbom(result: ScanResult) -> dict:
    """Return a CycloneDX 1.6 document. Output is deterministic for a given scan."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": TOOL_NAME, "version": tool_version()}
                ]
            },
            "properties": [
                {"name": "pqmigrate:scanned_files", "value": str(result.scanned_files)},
                {"name": "pqmigrate:skipped", "value": str(result.skipped)},
                {"name": "pqmigrate:coverage_gaps", "value": str(len(result.coverage_gaps))},
                *(
                    {"name": f"pqmigrate:skipped:{reason}", "value": str(count)}
                    for reason, count in result.skip_reasons.items()
                ),
                *(
                    {
                        "name": "pqmigrate:skipped-path",
                        "value": f"{safe_text(path)} ({reason})",
                    }
                    for path, reason in result.skipped_paths[:MAX_LISTED_PATHS]
                ),
                {
                    "name": "pqmigrate:skipped_paths_not_listed",
                    "value": str(max(0, len(result.skipped_paths) - MAX_LISTED_PATHS)),
                },
                # Disclosure only: never read back by --ingest.
                {
                    "name": "pqmigrate:downgraded_in_tests",
                    "value": str(result.downgraded_in_tests),
                },
                {"name": "pqmigrate:findings_not_shown", "value": str(result.not_shown_total)},
                *(
                    {"name": f"pqmigrate:not_shown:{severity}", "value": str(count)}
                    for severity, count in result.not_shown_severities.items()
                ),
                # Disclosure only: never read back by --ingest and never a --fail-on failure.
                {
                    "name": "pqmigrate:ignored_directories",
                    "value": str(len(result.ignored_directories)),
                },
                {"name": "pqmigrate:archives_not_unpacked", "value": str(len(result.archives))},
                *(
                    {"name": "pqmigrate:archive-not-unpacked", "value": safe_text(path)}
                    for path in result.archives[:MAX_LISTED_PATHS]
                ),
                {
                    "name": "pqmigrate:archives_not_listed",
                    "value": str(max(0, len(result.archives) - MAX_LISTED_PATHS)),
                },
            ],
        },
        "components": _unique_refs([_component(item) for item in result.findings]),
    }


def _unique_refs(components: list[dict]) -> list[dict]:
    """CycloneDX requires bom-refs to be unique. Findings normally have distinct ids; if a
    caller passes the same finding twice, later copies get a numbered ref."""
    seen: dict[str, int] = {}
    for component in components:
        reference = component["bom-ref"]
        if reference in seen:
            seen[reference] += 1
            component["bom-ref"] = f"{reference}:{seen[reference]}"
        else:
            seen[reference] = 1
    return components


def render_cbom(result: ScanResult) -> str:
    return dumps_safe(build_cbom(result))
