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
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from pqmigrate.model import Family, Finding, Location
from pqmigrate.rules import Profile, load_data, load_rules

MAX_CBOM_BYTES = 20 * 1024 * 1024
MAX_COMPONENTS = 100_000
MAX_OCCURRENCES = 1_000
MAX_NESTING = 32
MAX_NAME_LENGTH = 256
MAX_PATH_LENGTH = 1_024
SUPPORTED_SPEC_VERSIONS = frozenset({"1.4", "1.5", "1.6"})
_HEAD_BYTES = 4_096
_ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ][0-9:.]{2,15}(?:Z|[+-]\d{2}:?\d{2})?)?")
_KEY_SIZE = re.compile(r"(?<![0-9])(1024|2048|3072|4096|7680|8192|15360)(?![0-9])")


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
            raise ValueError("CBOM file is larger than 20 MB")
        data = handle.read(MAX_CBOM_BYTES + 1)
    if len(data) > MAX_CBOM_BYTES:
        raise ValueError("CBOM file is larger than 20 MB")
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


def _occurrences(component: dict, fallback: str) -> list[tuple[str, int | None]]:
    found = []
    for item in _list(_dict(component.get("evidence")).get("occurrences"))[:MAX_OCCURRENCES]:
        item = _dict(item)
        location = _text(item.get("location"), MAX_PATH_LENGTH)
        if location is None:
            continue
        line = item.get("line")
        found.append((location, line if type(line) is int and line > 0 else None))
    return found or [(fallback, None)]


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


def ingest_cbom(path: Path | str) -> list[Finding]:
    """Return findings for the cryptographic assets listed in a CycloneDX CBOM."""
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
    label = path.name[:MAX_PATH_LENGTH]
    for component in components:
        crypto = _crypto(component)
        asset_type = crypto.get("assetType")
        name = _text(component.get("name")) or ""
        fallback = f"{label}#{_text(component.get('bom-ref')) or name or 'component'}"
        places = _occurrences(component, fallback[:MAX_PATH_LENGTH])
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
                findings.append(
                    _finding(rule_id, algorithm, family, profile, place, len(findings), **extra)
                )
    findings.sort(
        key=lambda item: (item.location.path, item.location.line or 0, item.rule_id, item.id)
    )
    return findings
