"""Report which algorithm signed a release artefact, from signature-file headers only.

Handles detached OpenPGP signatures (binary or armored), OpenSSH `ssh-keygen -Y sign`
signatures, minisign `.minisig` files, cosign `.sig` files and Sigstore bundles. Only the
algorithm identifier is read; signature bytes, key bytes and comments are never emitted.
"""

import base64
import binascii
import json
import re
import struct
import warnings
from collections.abc import Iterator
from dataclasses import dataclass, replace
from functools import lru_cache

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.utils import CryptographyDeprecationWarning

from pqmigrate.model import Confidence, Finding
from pqmigrate.rules import Rule, RuleTable, load_data, load_rules

MAX_HEADER_BYTES = 64 * 1024
MAX_BUNDLE_BYTES = 2 * 1024 * 1024
_SIGSTORE_MEDIA = "application/vnd.dev.sigstore.bundle"
_BUNDLE_SUFFIXES = (".sigstore.json", ".sigstore", ".bundle", ".bundle.json")
_ARMOR_PGP = re.compile(rb"\A\s{0,64}-----BEGIN PGP SIGNATURE-----\r?\n")
_ARMOR_SSH = re.compile(rb"\A\s{0,64}-----BEGIN SSH SIGNATURE-----\r?\n")
_BASE64_LINE = re.compile(rb"[A-Za-z0-9+/=]+")


@dataclass(frozen=True)
class _Tables:
    rules: dict[str, Rule]
    openpgp: dict[int, str]
    ssh: dict[str, str]
    keyids: dict[str, str]


@lru_cache(maxsize=1)
def _tables() -> _Tables:
    rules = load_rules()
    data = load_data("artefacts.yaml")
    if not isinstance(data, dict):
        raise ValueError("Invalid artefact data")
    by_algorithm = {
        row["algorithm"]: Rule(
            row["id"], row["algorithm"], "signature", rules.profiles[row["profile"]]
        )
        for row in data["rules"]
    }
    return _Tables(
        by_algorithm,
        {int(key): value for key, value in data["openpgp"].items()},
        dict(data["ssh"]),
        dict(data["dsse_keyids"]),
    )


def _base_algorithm(name: str) -> str:
    """Collapse a parameter-set name onto the rule table's algorithm names."""
    if "+" in name:
        return "Hybrid"
    for prefix in ("ML-DSA", "SLH-DSA"):
        if name.startswith(prefix):
            return prefix
    return name


def _openpgp(packet: bytes, table: dict[int, str]) -> str | None:
    """Return the signing algorithm of a leading OpenPGP signature packet, or None."""
    if len(packet) < 2 or not packet[0] & 0x80:
        return None
    first = packet[0]
    if first & 0x40:
        tag, length_byte = first & 0x3F, packet[1]
        if length_byte < 192:
            offset = 2
        elif length_byte < 224:
            offset = 3
        elif length_byte == 255:
            offset = 6
        else:
            return None
    else:
        tag, kind = (first >> 2) & 0x0F, first & 0x03
        offset = {0: 2, 1: 3, 2: 5}.get(kind)
        if offset is None:
            return None
    body = packet[offset : offset + 32]
    if tag != 2 or len(body) < 4:
        return None
    version = body[0]
    if version in (4, 5, 6):
        signature_type, algorithm = body[1], body[2]
    elif version == 3 and len(body) >= 17 and body[1] == 5:
        signature_type, algorithm = body[2], body[15]
    else:
        return None
    # Detached signatures over a release file are binary (0x00) or text (0x01).
    if signature_type not in (0x00, 0x01):
        return None
    return table.get(algorithm, "Unknown")


def _armored_body(data: bytes, limit: int) -> bytes | None:
    lines = data[:MAX_HEADER_BYTES].splitlines()[1:]
    # Skip armor headers ("Key: value") up to the first blank line, if present.
    if any(not line.strip() for line in lines[:16]):
        while lines and lines[0].strip():
            lines.pop(0)
    collected = b""
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if line.startswith((b"=", b"-----")) or not _BASE64_LINE.fullmatch(line):
            break
        collected += line
        if len(collected) >= limit:
            break
    collected = collected[: limit - limit % 4]
    try:
        return base64.b64decode(collected + b"=" * (-len(collected) % 4))
    except (binascii.Error, ValueError):
        return None


def _ssh_string(blob: bytes, offset: int) -> tuple[bytes, int] | None:
    if offset + 4 > len(blob):
        return None
    (size,) = struct.unpack_from(">I", blob, offset)
    end = offset + 4 + size
    if end > len(blob):
        return None
    return blob[offset + 4 : end], end


def _ssh_signature(blob: bytes, table: dict[str, str]) -> str | None:
    if not blob.startswith(b"SSHSIG") or len(blob) < 10:
        return None
    public_key = _ssh_string(blob, 10)
    if public_key is None:
        return None
    key_type = _ssh_string(public_key[0], 0)
    if key_type is None:
        return None
    name = key_type[0].decode("ascii", "replace")
    return table.get(name, "Unknown")


def _minisign(data: bytes) -> str | None:
    lines = data[:4096].splitlines()
    if len(lines) < 2 or not lines[0].startswith(b"untrusted comment:"):
        return None
    try:
        raw = base64.b64decode(lines[1].strip(), validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) == 74 and raw[:2] in (b"Ed", b"ED"):
        return "Ed25519"
    return None


def _der_ecdsa(blob: bytes) -> bool:
    """True for a DER SEQUENCE of two INTEGERs sized like an ECDSA signature."""
    if not 8 <= len(blob) <= 140 or blob[0] != 0x30 or blob[1] != len(blob) - 2:
        return False
    offset = 2
    for _ in range(2):
        if offset + 2 > len(blob) or blob[offset] != 0x02:
            return False
        size = blob[offset + 1]
        if not 1 <= size <= 67:
            return False
        offset += 2 + size
    return offset == len(blob)


def _cosign(data: bytes) -> str | None:
    text = data.strip()
    if not 8 <= len(text) <= 256 or not _BASE64_LINE.fullmatch(text):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return "ECDSA" if _der_ecdsa(raw) else None


def _certificate_algorithm(data: bytes, *, pem: bool = False) -> str:
    """Name the subject public-key algorithm of one certificate; never returns key bytes."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            load = x509.load_pem_x509_certificate if pem else x509.load_der_x509_certificate
            key = load(data).public_key()
            kinds = (
                (rsa.RSAPublicKey, "RSA"),
                (ec.EllipticCurvePublicKey, "ECDSA"),
                (ed25519.Ed25519PublicKey, "Ed25519"),
                (ed448.Ed448PublicKey, "Ed448"),
                (dsa.DSAPublicKey, "DSA"),
            )
    except Exception:  # noqa: BLE001 - unsupported key types raise library-specific errors
        return "Unknown"
    return next((name for kind, name in kinds if isinstance(key, kind)), "Unknown")


def _decode(value: object) -> bytes | None:
    if not isinstance(value, str) or len(value) > MAX_BUNDLE_BYTES:
        return None
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None


def _bundle(data: bytes, keyids: dict[str, str]) -> tuple[str, Confidence] | None:
    if len(data) > MAX_BUNDLE_BYTES:
        return None
    try:
        document = json.loads(data.decode("utf-8-sig"))
    except (UnicodeError, ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    media = document.get("mediaType")
    if isinstance(media, str) and media.startswith(_SIGSTORE_MEDIA):
        material = document.get("verificationMaterial")
        material = material if isinstance(material, dict) else {}
        certificate = material.get("certificate")
        chain = material.get("x509CertificateChain")
        raw = None
        if isinstance(certificate, dict):
            raw = _decode(certificate.get("rawBytes"))
        elif isinstance(chain, dict) and isinstance(chain.get("certificates"), list):
            first = chain["certificates"][0] if chain["certificates"] else None
            raw = _decode(first.get("rawBytes")) if isinstance(first, dict) else None
        if raw is not None and (algorithm := _certificate_algorithm(raw)) != "Unknown":
            return algorithm, "high"
        envelope = document.get("dsseEnvelope")
        signatures = envelope.get("signatures") if isinstance(envelope, dict) else None
        if isinstance(signatures, list):
            names = sorted(
                {
                    keyids.get(item.get("keyid"), "Unknown")
                    for item in signatures[:16]
                    if isinstance(item, dict) and isinstance(item.get("keyid"), str)
                }
            )
            if names:
                known = [name for name in names if name != "Unknown"]
                if len(known) > 1:
                    return " + ".join(known), "low"
                return (known[0] if known else "Unknown"), "low"
        return "Unknown", "low"
    # Older cosign `--bundle` output: a base64 PEM certificate beside the signature.
    if isinstance(document.get("base64Signature"), str):
        pem = _decode(document.get("cert"))
        if pem is not None and (algorithm := _certificate_algorithm(pem, pem=True)) != "Unknown":
            return algorithm, "high"
        return "Unknown", "low"
    return None


def _identify(data: bytes, name: str, tables: _Tables) -> tuple[str, Confidence] | None:
    if name.endswith(_BUNDLE_SUFFIXES):
        return _bundle(data, tables.keyids)
    if name.endswith(".minisig"):
        found = _minisign(data)
        return (found, "high") if found else None
    if not name.endswith((".sig", ".asc")):
        return None
    head = data[:MAX_HEADER_BYTES]
    if _ARMOR_PGP.match(head):
        packet = _armored_body(head, 1024)
        found = _openpgp(packet, tables.openpgp) if packet else None
        return (found, "high") if found else None
    if _ARMOR_SSH.match(head):
        blob = _armored_body(head, 16 * 1024)
        found = _ssh_signature(blob, tables.ssh) if blob else None
        return (found, "high") if found else None
    if name.endswith(".sig"):
        if (found := _openpgp(head[:64], tables.openpgp)) is not None:
            return found, "high"
        if (found := _cosign(head)) is not None:
            return found, "medium"
    return None


def detect_signatures(data: bytes, path: str, rules: RuleTable) -> Iterator[Finding]:
    name = path.rsplit("/", 1)[-1].lower()
    if not name.endswith((".sig", ".asc", ".minisig", *_BUNDLE_SUFFIXES)):
        return
    tables = _tables()
    found = _identify(data, name, tables)
    if found is None:
        return
    algorithm, confidence = found
    rule = tables.rules[_base_algorithm(algorithm)]
    finding = rule.finding(path, None, 0, "signature_file", confidence=confidence)
    # Parameter sets and hybrid pairs come from the fixed tables above, never from the file.
    yield finding if algorithm == rule.algorithm else replace(finding, algorithm=algorithm)
