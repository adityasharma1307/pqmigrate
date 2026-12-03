"""Extract key and certificate metadata. Never return parsed objects or key bytes."""

import io
import re
import shlex
import warnings
from collections.abc import Iterator
from datetime import timezone

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import SignatureAlgorithmOID

from pqmigrate.model import EvidenceKind, Finding
from pqmigrate.rules import RuleTable

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
except ImportError:
    mldsa = mlkem = None

_CERT_LABELS = {b"CERTIFICATE", b"X509 CERTIFICATE"}
_PRIVATE_LABELS = {
    b"PRIVATE KEY",
    b"RSA PRIVATE KEY",
    b"EC PRIVATE KEY",
    b"DSA PRIVATE KEY",
    b"OPENSSH PRIVATE KEY",
}
_PUBLIC_LABELS = {b"PUBLIC KEY", b"RSA PUBLIC KEY"}
_LABELS = _CERT_LABELS | _PRIVATE_LABELS | _PUBLIC_LABELS
_MARKER = re.compile(rb"^[ \t]*-----(BEGIN|END) ([A-Z0-9 ]{1,32})-----[ \t]*\r?\n?$")
_SSH_TYPE = re.compile(
    rb"(?:ssh-(?:rsa|dss|ed25519|mldsa44-ed25519)|ecdsa-sha2-nistp(?:256|384|521))"
)
_SSH_HINT = re.compile(rb"(?:ssh-(?:rsa|dss|ed25519|mldsa44-ed25519)|ecdsa-sha2-nistp)")
_SSH_B64 = re.compile(rb"[A-Za-z0-9+/]+={0,2}")
_ASSET_HINT = re.compile(
    rb"-----BEGIN |ssh-(?:rsa|dss|ed25519|mldsa44-ed25519)|ecdsa-sha2-nistp"
)
_DER_PREFIXES = (b"\x30\x81", b"\x30\x82", b"\x30\x83")
_LOAD_ERRORS = (ValueError, TypeError, UnsupportedAlgorithm)
_MAX_SSH_LINE = 16_384

_SIGNATURES = {
    SignatureAlgorithmOID.RSA_WITH_MD5: "RSA-MD5",
    SignatureAlgorithmOID.RSA_WITH_SHA1: "RSA-SHA1",
    SignatureAlgorithmOID.RSA_WITH_SHA224: "RSA-SHA224",
    SignatureAlgorithmOID.RSA_WITH_SHA256: "RSA-SHA256",
    SignatureAlgorithmOID.RSA_WITH_SHA384: "RSA-SHA384",
    SignatureAlgorithmOID.RSA_WITH_SHA512: "RSA-SHA512",
    SignatureAlgorithmOID.RSASSA_PSS: "RSA-PSS",
    SignatureAlgorithmOID.ECDSA_WITH_SHA1: "ECDSA-SHA1",
    SignatureAlgorithmOID.ECDSA_WITH_SHA224: "ECDSA-SHA224",
    SignatureAlgorithmOID.ECDSA_WITH_SHA256: "ECDSA-SHA256",
    SignatureAlgorithmOID.ECDSA_WITH_SHA384: "ECDSA-SHA384",
    SignatureAlgorithmOID.ECDSA_WITH_SHA512: "ECDSA-SHA512",
    SignatureAlgorithmOID.DSA_WITH_SHA1: "DSA-SHA1",
    SignatureAlgorithmOID.DSA_WITH_SHA224: "DSA-SHA224",
    SignatureAlgorithmOID.DSA_WITH_SHA256: "DSA-SHA256",
    SignatureAlgorithmOID.ED25519: "Ed25519",
    SignatureAlgorithmOID.ED448: "Ed448",
}

_KEY_TYPES = (
    (rsa.RSAPublicKey, "RSA"),
    (ec.EllipticCurvePublicKey, "EC"),
)
_FIXED_KEYS = {
    ed25519.Ed25519PublicKey: ("Ed25519", 256),
    ed448.Ed448PublicKey: ("Ed448", 456),
    x25519.X25519PublicKey: ("X25519", 256),
    x448.X448PublicKey: ("X448", 448),
}
for _module, _name, _algorithm, _size in (
    (mldsa, "MLDSA44PublicKey", "ML-DSA", 1312),
    (mldsa, "MLDSA65PublicKey", "ML-DSA", 1952),
    (mldsa, "MLDSA87PublicKey", "ML-DSA", 2592),
    (mldsa, "MLDSA44Ed25519PublicKey", "ML-DSA-44 + Ed25519", 1344),
    (mlkem, "MLKEM512PublicKey", "ML-KEM", 800),
    (mlkem, "MLKEM768PublicKey", "ML-KEM", 1184),
    (mlkem, "MLKEM1024PublicKey", "ML-KEM", 1568),
):
    if (_kind := getattr(_module, _name, None)) is not None:
        _FIXED_KEYS[_kind] = (_algorithm, _size * 8)


def _key_info(key: object) -> tuple[str, int | None]:
    for kind, algorithm in _KEY_TYPES:
        if isinstance(key, kind):
            return algorithm, key.key_size
    for kind, details in _FIXED_KEYS.items():
        if isinstance(key, kind):
            return details
    for module, name, algorithm in ((dsa, "DSAPublicKey", "DSA"), (dh, "DHPublicKey", "DH")):
        if (kind := getattr(module, name, None)) is not None and isinstance(key, kind):
            return algorithm, key.key_size
    return "Unknown", None


def _certificate(
    cert: x509.Certificate, path: str, line: int | None, offset: int, rules: RuleTable
) -> Finding:
    try:
        algorithm, size = _key_info(cert.public_key())
    except _LOAD_ERRORS:
        algorithm, size = "Unknown", None
    rule = rules.assets.get((algorithm, "cert"), rules.assets["Unknown", "cert"])
    expiry = getattr(cert, "not_valid_after_utc", None)
    if expiry is None:
        expiry = cert.not_valid_after.replace(tzinfo=timezone.utc)
    signature = _SIGNATURES.get(cert.signature_algorithm_oid, "Unknown")
    return rule.finding(
        path,
        line,
        offset,
        "x509_certificate",
        key_size_bits=size,
        expires_at=expiry.isoformat(timespec="seconds").replace("+00:00", "Z"),
        certificate_signature_algorithm=signature,
    )


def _key(
    key: object, path: str, line: int, offset: int, evidence: EvidenceKind, rules: RuleTable
) -> Finding | None:
    algorithm, size = _key_info(key)
    rule = rules.assets.get((algorithm, "key"))
    if rule is not None:
        return rule.finding(path, line, offset, evidence, key_size_bits=size)
    return None


def _pem(
    block: bytes, label: bytes, path: str, line: int, offset: int, rules: RuleTable
) -> Finding | None:
    try:
        if label in _CERT_LABELS:
            return _certificate(x509.load_pem_x509_certificate(block), path, line, offset, rules)
        if label == b"OPENSSH PRIVATE KEY":
            key = serialization.load_ssh_private_key(block, password=None).public_key()
            return _key(key, path, line, offset, "openssh_key", rules)
        if label in _PRIVATE_LABELS:
            key = serialization.load_pem_private_key(block, password=None).public_key()
        else:
            key = serialization.load_pem_public_key(block)
        return _key(key, path, line, offset, "pem_key", rules)
    except _LOAD_ERRORS:
        return None


def _ssh(raw: bytes, path: str, line: int, offset: int, rules: RuleTable) -> Finding | None:
    parts = raw.split(maxsplit=2)
    if len(parts) < 2:
        return None
    if not _SSH_TYPE.fullmatch(parts[0]):
        # authorized_keys accepts a comma-delimited option field with quoted spaces.
        fields = shlex.shlex(raw.decode("latin-1"), posix=True)
        fields.whitespace_split = True
        fields.commenters = ""
        try:
            options, kind, blob = (fields.get_token() for _ in range(3))
        except ValueError:
            return None
        if (
            not options
            or not kind
            or not blob
            or "=" not in options
            and not options.startswith(("no-", "restrict", "verify-required", "cert-authority"))
        ):
            return None
        parts = [kind.encode("latin-1"), blob.encode("latin-1")]
    kind, blob = parts[:2]
    if not _SSH_TYPE.fullmatch(kind) or not _SSH_B64.fullmatch(blob):
        return None
    try:
        key = serialization.load_ssh_public_key(kind + b" " + blob)
        return _key(key, path, line, offset, "openssh_key", rules)
    except _LOAD_ERRORS:
        return None


def _detect(data: bytes, path: str, rules: RuleTable) -> list[Finding]:
    # DER certificates are ASN.1 SEQUENCEs. Other binary formats are left alone.
    if data.startswith(_DER_PREFIXES):
        try:
            return [_certificate(x509.load_der_x509_certificate(data), path, None, 0, rules)]
        except _LOAD_ERRORS:
            pass
    if b"\0" in data:
        return []

    findings = []
    start = None
    offset = 0
    for line, raw in enumerate(io.BytesIO(data), 1):
        marker = _MARKER.fullmatch(raw) if b"-----" in raw else None
        finding = None
        if marker is not None:
            tag, label = marker.groups()
            if tag == b"BEGIN":
                start = (label, line, offset) if label in _LABELS else None
            elif start is not None and label == start[0]:
                finding = _pem(
                    data[start[2] : offset + len(raw)], label, path, start[1], start[2], rules
                )
                start = None
        elif start is None and len(raw) <= _MAX_SSH_LINE and _SSH_HINT.search(raw):
            finding = _ssh(raw, path, line, offset, rules)
        if finding is not None:
            findings.append(finding)
        offset += len(raw)
    return findings


def detect_assets(data: bytes, path: str, rules: RuleTable) -> Iterator[Finding]:
    if not data.startswith(_DER_PREFIXES) and (b"\0" in data or not _ASSET_HINT.search(data)):
        return
    with warnings.catch_warnings():
        # The library's warnings are not findings and can include parser details.
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        findings = _detect(data, path, rules)
    yield from findings
