"""Read another tool's CycloneDX CBOM (1.4, 1.5 or 1.6) into findings.

The file is treated as data only: it is parsed with `json`, never evaluated, and every
field is type-checked before use. Key material fields (such as `value` on related
crypto material) are never read. Tested against the shapes produced by CBOMkit and
by pqaudit (PQCWorld/pqaudit); unknown fields are ignored and missing fields tolerated.
"""

import hashlib
import json
import os
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import get_args

from pqmigrate.model import (
    Confidence,
    EvidenceKind,
    Family,
    Finding,
    Lane,
    Location,
    QuantumStatus,
    Severity,
)
from pqmigrate.rules import Profile, Rule, load_data, load_rules

# Measured worst case at this size (8 MB of empty JSON objects): about 2.2 s and 410 MB.
MAX_CBOM_BYTES = 8 * 1024 * 1024
MAX_COMPONENTS = 100_000
MAX_OCCURRENCES = 1_000
# Findings kept from one CBOM; the rest are counted and reported as "N more not shown".
MAX_INGESTED_FINDINGS = 10_000
MAX_NESTING = 32
MAX_NAME_LENGTH = 256
MAX_PATH_LENGTH = 1_024
SUPPORTED_SPEC_VERSIONS = frozenset({"1.4", "1.5", "1.6"})
_HEAD_BYTES = 4_096
_ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ][0-9:.]{2,15}(?:Z|[+-]\d{2}:?\d{2})?)?")
_KEY_SIZE = re.compile(r"(?<![0-9])(1024|2048|3072|4096|7680|8192|15360)(?![0-9])")


_RULE_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
_SOURCE_ID = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")
_ALGORITHM = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ,._+()/-]{0,79}")
_FINDING_ID = re.compile(r"[0-9a-f]{64}")
_MAX_SOURCE_IDS = 16
_ENUMS = {
    "family": frozenset(get_args(Family)),
    "severity": frozenset(get_args(Severity)),
    "quantum_status": frozenset(get_args(QuantumStatus)),
    "confidence": frozenset(get_args(Confidence)),
    "evidence_kind": frozenset(get_args(EvidenceKind)),
}
_OPTIONAL_ENUMS = {"lane": frozenset(get_args(Lane))}


@dataclass(frozen=True)
class _Mapping:
    pattern: re.Pattern[str]
    algorithm: str
    family: Family
    profile: Profile
    primitives: frozenset[str]
    cert: str | None
    key: str | None


@lru_cache(maxsize=1)
def _mappings() -> tuple[tuple[_Mapping, ...], tuple[_Mapping, ...]]:
    data = load_data("ingest.yaml")
    profiles = load_rules().profiles
    if not isinstance(data, dict):
        raise ValueError("Invalid ingest data")

    def build(rows: list[dict]) -> tuple[_Mapping, ...]:
        return tuple(
            _Mapping(
                re.compile(row["pattern"], re.IGNORECASE),
                row["algorithm"],
                row["family"],
                profiles[row["profile"]],
                frozenset(row.get("primitives", ())),
                row.get("cert"),
                row.get("key"),
            )
            for row in rows
        )

    return build(data["algorithms"]), build(data["cipher_suites"])


def _text(value: object, limit: int = MAX_NAME_LENGTH) -> str | None:
    if isinstance(value, str) and value:
        return value[:limit]
    return None


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list:
    return value if isinstance(value, list) else []


def _encoding(data: bytes) -> str:
    """UTF-8 (with or without BOM), UTF-16 or UTF-32, found from a BOM or from the NUL pattern
    of a leading JSON `{`. Anything else is read as UTF-8 and fails there if it is not."""
    for bom, name in (
        (b"\xff\xfe\x00\x00", "utf-32"),
        (b"\x00\x00\xfe\xff", "utf-32"),
        (b"\xef\xbb\xbf", "utf-8-sig"),
        (b"\xff\xfe", "utf-16"),
        (b"\xfe\xff", "utf-16"),
    ):
        if data.startswith(bom):
            return name
    head = data[:4]
    if head[:1] == b"{" and head[1:2] == b"\0":
        return "utf-16-le"
    if head[:1] == b"\0" and head[1:2] == b"{":
        return "utf-16-be"
    return "utf-8"


def _read(path: Path) -> dict:
    with open(path, "rb") as handle:
        if os.fstat(handle.fileno()).st_size > MAX_CBOM_BYTES:
            raise ValueError("CBOM file is larger than 8 MB")
        data = handle.read(MAX_CBOM_BYTES + 1)
    if len(data) > MAX_CBOM_BYTES:
        raise ValueError("CBOM file is larger than 8 MB")
    try:
        document = json.loads(data.decode(_encoding(data)))
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("CBOM file is not valid JSON") from None
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise ValueError("File is not a CycloneDX BOM")
    version = document.get("specVersion")
    if version not in SUPPORTED_SPEC_VERSIONS:
        raise ValueError("Unsupported CycloneDX specVersion; expected 1.4, 1.5 or 1.6")
    return document


def is_cbom(path: Path) -> bool:
    """Cheap check used to route a JSON file to `ingest_cbom` instead of the scanner."""
    if not path.is_file() or path.suffix.lower() != ".json":
        return False
    with open(path, "rb") as handle:
        head = handle.read(_HEAD_BYTES)
    text = head.decode(_encoding(head), errors="ignore")
    return re.search(r'"bomFormat"\s*:\s*"CycloneDX"', text) is not None


def _components(document: dict) -> Iterator[dict]:
    pending = [(item, 0) for item in reversed(_list(document.get("components")))]
    seen = 0
    while pending:
        component, depth = pending.pop()
        if not isinstance(component, dict):
            continue
        seen += 1
        if seen > MAX_COMPONENTS:
            raise ValueError("CBOM has more than 100,000 components")
        yield component
        if depth < MAX_NESTING:
            children = _list(component.get("components"))
            pending.extend((child, depth + 1) for child in reversed(children))


def _crypto(component: dict) -> dict:
    return _dict(component.get("cryptoProperties"))


def _classify(name: str, primitive: str | None, table: tuple[_Mapping, ...]) -> _Mapping | None:
    for mapping in table:
        if mapping.primitives and primitive not in mapping.primitives:
            continue
        if mapping.pattern.search(name):
            return mapping
    return None


def _scan_relative(location: str) -> bool:
    """Whether LOCATION could be a path below a scan root: not absolute, not a drive path,
    and with no `.` or `..` component (on either separator)."""
    if location[0] in "/\\" or location[1:2] == ":":
        return False
    return not any(part in {".", ".."} for part in re.split(r"[/\\]", location))


def _occurrences(component: dict, fallback: str) -> list[tuple[str, int | None]]:
    found = []
    for item in _list(_dict(component.get("evidence")).get("occurrences"))[:MAX_OCCURRENCES]:
        item = _dict(item)
        location = _text(item.get("location"), MAX_PATH_LENGTH)
        if location is None:
            continue
        if not _scan_relative(location):
            # `../../etc/passwd` or `/abs/path` from a file must not look like a real
            # path in SARIF (a uri relative to the checkout), text or HTML.
            location = fallback
        line = item.get("line")
        found.append((location, line if type(line) is int and 0 < line <= MAX_LINE else None))
    # Repeated identical occurrences collapse into one place.
    return list(dict.fromkeys(found)) or [(fallback, None)]


def _key_size(name: str, properties: dict) -> int | None:
    for value in (properties.get("parameterSetIdentifier"), name):
        if isinstance(value, str) and (match := _KEY_SIZE.search(value)):
            return int(match.group(1))
    size = properties.get("size")
    return size if type(size) is int and 0 < size <= 65_536 else None


def _finding(
    rule_id: str,
    algorithm: str,
    family: Family,
    profile: Profile,
    location: tuple[str, int | None],
    index: int,
    *,
    key_size_bits: int | None = None,
    expires_at: str | None = None,
) -> Finding:
    path, line = location
    identity = f"cbom\0{rule_id}\0{path}\0{line}\0{index}".encode("utf-8", "surrogatepass")
    return Finding(
        id=hashlib.sha256(identity).hexdigest(),
        rule_id=rule_id,
        algorithm=algorithm,
        family=family,
        lane=profile.lane,
        severity=profile.severity,
        quantum_status=profile.quantum_status,
        location=Location(path, line),
        confidence="medium",
        evidence_kind="cbom",
        fix=profile.fix,
        source_ids=profile.source_ids,
        key_size_bits=key_size_bits,
        expires_at=expires_at,
    )


def _rule_id(algorithm: str, family: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", algorithm.lower()).strip("-")
    return f"cbom.{slug}.{family}"


_HYBRID_SUFFIX = ".hybrid-component"
_HYBRID_ALGORITHM = " (with ML-KEM in this file)"
# Line numbers past this are not real (scanned files are at most 5 MB) and are dropped.
MAX_LINE = 10_000_000


@lru_cache(maxsize=1)
def _rule_index() -> tuple[dict[str, Rule], frozenset[str]]:
    """Every bundled rule by id, and the ids of signature-file rules (whose findings name a
    parameter set, such as ML-DSA-65, instead of the rule's algorithm)."""
    from pqmigrate.scan.signatures import _tables

    rules = load_rules()
    index: dict[str, Rule] = {}
    for table in rules.code.values():
        for matches in table.values():
            index.update((match.rule.id, match.rule) for match in matches)
    index.update((rule.id, rule) for rule in rules.assets.values())
    index.update((item.rule.id, item.rule) for item in rules.config)
    artefacts = _tables().rules
    index.update((rule.id, rule) for rule in artefacts.values())
    # Loaded here so `scan` without --ingest never imports the network package.
    from pqmigrate.network.rules import load_network_rules

    index.update(load_network_rules())
    return index, frozenset(rule.id for rule in artefacts.values())


def _bundled(rule_id: str, algorithm: str) -> tuple[Rule, Profile, str] | None:
    """The bundled rule and profile behind a pqmigrate rule id, and the algorithm name to
    report. Classification always comes from here, never from the file."""
    from pqmigrate.scan.signatures import _base_algorithm

    index, artefact_ids = _rule_index()
    hybrid = rule_id.endswith(_HYBRID_SUFFIX)
    rule = index.get(rule_id[: -len(_HYBRID_SUFFIX)] if hybrid else rule_id)
    if rule is None:
        return None
    if hybrid:
        return rule, load_rules().profiles["hybrid-component"], rule.algorithm + _HYBRID_ALGORITHM
    if rule.id in artefact_ids and _base_algorithm(algorithm) == rule.algorithm:
        return rule, rule.profile, algorithm
    return rule, rule.profile, rule.algorithm


def _own_finding(component: dict, places: list[tuple[str, int | None]]) -> Finding | None:
    """Rebuild a finding pqmigrate itself wrote, from its `pqmigrate:*` properties.

    The properties are untrusted. The classification (family, severity, quantum status,
    lane, fix and sources) is recomputed from the bundled rule named by `rule_id`, so a
    forged file cannot mark RSA as safe. Only descriptive or derivable values are taken
    from the file, each checked against a strict pattern or enum: id, key size, expiry,
    issuer signature algorithm, confidence, evidence kind and path kind. Returns None
    (so the generic mapping is used) unless the rule is bundled and the required
    properties are present and valid.
    """
    values: dict[str, str] = {}
    for item in _list(component.get("properties"))[:64]:
        item = _dict(item)
        name, value = item.get("name"), _text(item.get("value"), 1_024)
        if not isinstance(name, str) or not name.startswith("pqmigrate:") or value is None:
            continue
        values.setdefault(name[len("pqmigrate:") :], value)
    if "rule_id" not in values or len(places) != 1:
        return None
    for key in ("confidence", "evidence_kind"):
        if values.get(key) not in _ENUMS[key]:
            return None
    algorithm = _text(component.get("name"), 80)
    if not (
        _RULE_ID.fullmatch(values["rule_id"]) and algorithm and _ALGORITHM.fullmatch(algorithm)
    ):
        return None
    bundled = _bundled(values["rule_id"], algorithm)
    if bundled is None:
        return None
    rule, profile, algorithm = bundled
    # Path kind, like severity, is derived (from the location) rather than trusted, so a
    # forged "test" cannot lower a finding to info. A finding the scan placed in tests only
    # because the scan root itself was a tests directory comes back as product.
    from pqmigrate.scan import path_kind_of, severity_in_tests

    kind = path_kind_of(places[0][0])
    size = values.get("key_size_bits", "")
    expires = values.get("expires_at")
    signature = values.get("certificate_signature_algorithm")
    path, line = places[0]
    identity = values.get("id", "")
    if not _FINDING_ID.fullmatch(identity):
        identity = hashlib.sha256(
            f"cbom\0{values['rule_id']}\0{path}\0{line}".encode("utf-8", "surrogatepass")
        ).hexdigest()
    return Finding(
        id=identity,
        rule_id=values["rule_id"],
        algorithm=algorithm,
        family=rule.family,
        lane=profile.lane,
        severity=severity_in_tests(kind, values["evidence_kind"], profile.severity),
        quantum_status=profile.quantum_status,
        location=Location(path, line),
        confidence=values["confidence"],  # type: ignore[arg-type]
        evidence_kind=values["evidence_kind"],  # type: ignore[arg-type]
        fix=profile.fix,
        source_ids=profile.source_ids,
        key_size_bits=(
            int(size) if size.isascii() and size.isdigit() and 0 < int(size) <= 65_536 else None
        ),
        expires_at=expires if expires and _ISO_TIME.fullmatch(expires[:40]) else None,
        certificate_signature_algorithm=(
            signature if signature and _ALGORITHM.fullmatch(signature) else None
        ),
        path_kind=kind,
    )


@dataclass(frozen=True)
class IngestResult:
    findings: list[Finding]
    # Distinct findings beyond MAX_INGESTED_FINDINGS that were dropped.
    not_shown: int = 0
    # Ids of shown findings lowered to info as static test keys or certificates.
    downgraded_in_tests: frozenset[str] = frozenset()
    # Severity counts of the findings dropped by the cap, so --fail-on still sees them.
    not_shown_severities: dict[str, int] = field(default_factory=dict)


def ingest_cbom(path: Path | str) -> list[Finding]:
    """Return findings for the cryptographic assets listed in a CycloneDX CBOM."""
    return read_cbom(path).findings


def read_cbom(path: Path | str) -> IngestResult:
    """Like ingest_cbom, and also count the findings dropped by the MAX_INGESTED_FINDINGS cap.

    Identical findings (same rule and place) from repeated components or occurrences are
    kept once.
    """
    path = Path(path)
    document = _read(path)
    algorithms, suites = _mappings()
    assets = load_rules().assets
    components = list(_components(document))
    by_reference: dict[str, dict] = {}
    for component in components:
        if (reference := _text(component.get("bom-ref"))) is not None:
            by_reference.setdefault(reference, component)

    def resolve(value: object) -> str | None:
        """Turn a bom-ref (or a plain name) into an algorithm name, following one key hop."""
        text = _text(value)
        target = by_reference.get(text) if text else None
        if target is None:
            return text
        material = _dict(_crypto(target).get("relatedCryptoMaterialProperties"))
        linked = by_reference.get(_text(material.get("algorithmRef")) or "")
        return _text((linked or target).get("name")) or text

    findings: list[Finding] = []
    downgraded: set[str] = set()
    kept: set[tuple[object, ...]] = set()
    not_shown = 0
    dropped: Counter[str] = Counter()

    def keep(key: tuple[object, ...], severity: str) -> bool:
        nonlocal not_shown
        if key in kept:
            return False
        kept.add(key)
        if len(findings) >= MAX_INGESTED_FINDINGS:
            not_shown += 1
            dropped[severity] += 1
            return False
        return True

    label = path.name[:MAX_PATH_LENGTH]
    for component in components:
        crypto = _crypto(component)
        asset_type = crypto.get("assetType")
        name = _text(component.get("name")) or ""
        fallback = f"{label}#{_text(component.get('bom-ref')) or name or 'component'}"
        places = _occurrences(component, fallback[:MAX_PATH_LENGTH])
        if (own := _own_finding(component, places)) is not None:
            if keep(("own", own.id, own.rule_id, own.algorithm, own.location), own.severity):
                findings.append(own)
                bundled = _bundled(own.rule_id, own.algorithm)
                if bundled is not None and own.severity != bundled[1].severity:
                    downgraded.add(own.id)
            continue
        new: list[tuple[str, str, Family, Profile, dict]] = []
        if asset_type == "algorithm":
            properties = _dict(crypto.get("algorithmProperties"))
            primitive = _text(properties.get("primitive"))
            variant = _text(properties.get("variant")) or ""
            label_text = f"{name} {variant}".strip()
            mapping = _classify(label_text, primitive, algorithms)
            if mapping is not None:
                extra = {}
                if mapping.algorithm == "RSA":
                    extra["key_size_bits"] = _key_size(label_text, properties)
                new.append(
                    (
                        _rule_id(mapping.algorithm, mapping.family),
                        mapping.algorithm,
                        mapping.family,
                        mapping.profile,
                        extra,
                    )
                )
        elif asset_type == "certificate":
            properties = _dict(crypto.get("certificateProperties"))
            subject = resolve(properties.get("subjectPublicKeyRef")) or resolve(
                properties.get("subjectPublicKeyAlgorithm")
            )
            signature = resolve(properties.get("signatureAlgorithmRef")) or resolve(
                properties.get("signatureAlgorithm")
            )
            mapping = None
            for candidate in (subject, signature):
                if candidate and (mapping := _classify(candidate, None, algorithms)):
                    if mapping.cert is not None:
                        break
                    mapping = None
            base = mapping.cert if mapping is not None else "Unknown"
            rule = assets.get((base, "cert")) or assets[("Unknown", "cert")]
            expiry = _text(properties.get("notValidAfter"), 40)
            extra = {}
            if expiry and _ISO_TIME.fullmatch(expiry):
                extra["expires_at"] = expiry
            new.append(
                (_rule_id(rule.algorithm, "cert"), rule.algorithm, "cert", rule.profile, extra)
            )
        elif asset_type == "related-crypto-material":
            properties = _dict(crypto.get("relatedCryptoMaterialProperties"))
            if properties.get("type") in {"public-key", "private-key"}:
                algorithm = resolve(properties.get("algorithmRef")) or name
                mapping = _classify(algorithm, None, algorithms)
                rule = assets.get((mapping.key, "key")) if mapping and mapping.key else None
                if rule is not None:
                    new.append(
                        (_rule_id(rule.algorithm, "key"), rule.algorithm, "key", rule.profile, {})
                    )
        elif asset_type == "protocol":
            properties = _dict(crypto.get("protocolProperties"))
            seen = set()
            for suite in _list(properties.get("cipherSuites"))[:MAX_OCCURRENCES]:
                suite_name = _text(_dict(suite).get("name"))
                mapping = _classify(suite_name, None, suites) if suite_name else None
                if mapping is not None and mapping.algorithm not in seen:
                    seen.add(mapping.algorithm)
                    new.append(
                        (
                            _rule_id(mapping.algorithm, mapping.family),
                            mapping.algorithm,
                            mapping.family,
                            mapping.profile,
                            {},
                        )
                    )
        for rule_id, algorithm, family, profile, extra in new:
            for place in places:
                if keep(
                    (rule_id, algorithm, place, tuple(sorted(extra.items()))), profile.severity
                ):
                    findings.append(
                        _finding(rule_id, algorithm, family, profile, place, len(findings), **extra)
                    )
    findings.sort(
        key=lambda item: (item.location.path, item.location.line or 0, item.rule_id, item.id)
    )
    return IngestResult(findings, not_shown, frozenset(downgraded), dict(sorted(dropped.items())))
