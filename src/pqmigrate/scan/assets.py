"""Extract key and certificate metadata. Never return parsed objects or key bytes."""

import base64
import binascii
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
    b"ENCRYPTED PRIVATE KEY",
}
# Legacy encrypted PEM keys name the algorithm in the label; the body stays unread.
_LEGACY_LABELS = {b"RSA PRIVATE KEY": "RSA", b"EC PRIVATE KEY": "EC", b"DSA PRIVATE KEY": "DSA"}
UNKNOWN_KEY = "unknown, key present"
_ESCAPED_BEGIN = re.compile(rb"-----BEGIN ([A-Z0-9 ]{1,32})-----")
_MAX_ESCAPED_BLOCKS = 64
_MAX_ESCAPED_BLOCK = 65_536
_MAX_ESCAPED_LINE = 262_144
_PUBLIC_LABELS = {b"PUBLIC KEY", b"RSA PUBLIC KEY"}
_LABELS = _CERT_LABELS | _PRIVATE_LABELS | _PUBLIC_LABELS
_MARKER = re.compile(rb"^[ \t]*-----(BEGIN|END) ([A-Z0-9 ]{1,32})-----[ \t]*\r?\n?$")
_SSH_TYPE = re.compile(
    rb"(?:ssh-(?:rsa|dss|ed25519|mldsa44-ed25519)|ecdsa-sha2-nistp(?:256|384|521))"
)
_SSH_HINT = re.compile(rb"(?:ssh-(?:rsa|dss|ed25519|mldsa44-ed25519)|ecdsa-sha2-nistp)")
_SSH_B64 = re.compile(rb"[A-Za-z0-9+/]+={0,2}")
_ASSET_HINT = re.compile(rb"-----BEGIN |ssh-(?:rsa|dss|ed25519|mldsa44-ed25519)|ecdsa-sha2-nistp")
_DER_PREFIXES = (b"\x30\x81", b"\x30\x82", b"\x30\x83")
# EncryptedPrivateKeyInfo algorithm OIDs: PBES2 (1.2.840.113549.1.5.13) and the PKCS#12
# PBE family (1.2.840.113549.1.12.1.x).
_ENCRYPTED_DER_OIDS = (
    b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d",
    b"\x06\x0a\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01",
)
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


class PartlyUnreadable(Exception):
    """Some key or certificate blocks in a file could not be read. The findings from the
    blocks that could are kept; the file is still reported as a coverage gap."""

    def __init__(self, findings: list[Finding], error_name: str) -> None:
        super().__init__(error_name)
        self.findings = findings
        self.error_name = error_name


_BASE64_BODY = re.compile(rb"[A-Za-z0-9+/=]{44,}")
# Whole-file DER that fails to parse is a gap only under a certificate name (not .der,
# which is also used for CRLs, PKCS#7 and parameters).
_CERT_SUFFIXES = (".crt", ".cer")


def _der_payload(block: bytes) -> bool:
    """Whether a PEM block's body is real base64 of a DER SEQUENCE, so a parse failure means
    damaged certificate data (truncated, bad length) rather than a placeholder like MIIB...."""
    lines = block.splitlines()[1:-1]
    body = b"".join(line.strip() for line in lines if b":" not in line)
    if not _BASE64_BODY.fullmatch(body):
        return False
    try:
        decoded = base64.b64decode(body.rstrip(b"=") + b"=" * (-len(body.rstrip(b"=")) % 4))
    except (binascii.Error, ValueError):
        return False
    return decoded[:1] == b"\x30"


class _UnreadableBlock(Exception):
    def __init__(self, error_name: str) -> None:
        super().__init__(error_name)
        self.error_name = error_name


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
    key: object, path: str, line: int | None, offset: int, evidence: EvidenceKind, rules: RuleTable
) -> Finding | None:
    algorithm, size = _key_info(key)
    rule = rules.assets.get((algorithm, "key"))
    if rule is not None:
        return rule.finding(path, line, offset, evidence, key_size_bits=size)
    return None


def _ssh_field(blob: bytes, offset: int) -> tuple[bytes, int] | None:
    if offset + 4 > len(blob):
        return None
    size = int.from_bytes(blob[offset : offset + 4], "big")
    end = offset + 4 + size
    return (blob[offset + 4 : end], end) if end <= len(blob) else None


def _openssh_public(block: bytes) -> object | None:
    """Load the cleartext public key from an openssh-key-v1 block without the private part.

    This avoids private-key validation cost and works for passphrase-protected keys,
    because the public section is never encrypted.
    """
    body = b"".join(
        line.strip() for line in block.splitlines() if line.strip() and b"-----" not in line
    )
    try:
        raw = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        return None
    magic = b"openssh-key-v1\0"
    if not raw.startswith(magic):
        return None
    offset = len(magic)
    for _ in range(3):  # cipher name, KDF name, KDF options
        field = _ssh_field(raw, offset)
        if field is None:
            return None
        offset = field[1]
    if offset + 4 > len(raw) or int.from_bytes(raw[offset : offset + 4], "big") < 1:
        return None
    public = _ssh_field(raw, offset + 4)
    kind = _ssh_field(public[0], 0) if public is not None else None
    if public is None or kind is None:
        return None
    try:
        return serialization.load_ssh_public_key(kind[0] + b" " + base64.b64encode(public[0]))
    except _LOAD_ERRORS:
        return None


def _present(algorithm: str, path: str, line: int, offset: int, rules: RuleTable) -> Finding:
    """A key whose body was not read (encrypted): algorithm from the label, no size."""
    return rules.assets[algorithm, "key"].finding(path, line, offset, "pem_key")


def _escaped(raw: bytes, path: str, line: int, offset: int, rules: RuleTable) -> list[Finding]:
    """PEM blocks written on one line with escaped newlines (JSON, .env, YAML strings)."""
    text = raw.replace(b"\\r", b"").replace(b"\\n", b"\n")
    findings = []
    for count, match in enumerate(_ESCAPED_BEGIN.finditer(text)):
        label = match.group(1)
        if count >= _MAX_ESCAPED_BLOCKS:
            break
        if label not in _LABELS:
            continue
        end_marker = b"-----END " + label + b"-----"
        end = text.find(end_marker, match.end(), match.end() + _MAX_ESCAPED_BLOCK)
        if end < 0:
            continue
        block = text[match.start() : end + len(end_marker)] + b"\n"
        finding = _pem(block, label, path, line, offset + match.start(), rules)
        if finding is not None:
            findings.append(finding)
    return findings


def _is_der(data: bytes) -> bool:
    """A file that may be one DER SEQUENCE: a long-form length (as before), or a short-form
    length (under 128 bytes, such as P-256 or Ed25519 keys) that covers the whole file."""
    if data.startswith(_DER_PREFIXES):
        return True
    return len(data) >= 2 and data[0] == 0x30 and data[1] < 0x80 and data[1] + 2 == len(data)


def _encrypted_der(data: bytes) -> bool:
    """An EncryptedPrivateKeyInfo: SEQUENCE { SEQUENCE { encryption OID, ... }, OCTET STRING }."""
    head = data[2:24]
    return any(2 <= head.find(oid) <= 6 for oid in _ENCRYPTED_DER_OIDS)


def _der(data: bytes, path: str, rules: RuleTable) -> Finding | None:
    """A whole-file DER SubjectPublicKeyInfo or PKCS#8 key; an encrypted PKCS#8 key is
    reported as present, because encryption hides its algorithm."""
    for load in (
        serialization.load_der_public_key,
        lambda raw: serialization.load_der_private_key(
            raw, password=None, unsafe_skip_rsa_key_validation=True
        ).public_key(),
    ):
        try:
            key = load(data)
        except _LOAD_ERRORS:
            continue
        return _key(key, path, None, 0, "der_key", rules)
    if _encrypted_der(data):
        return rules.assets[UNKNOWN_KEY, "key"].finding(path, None, 0, "der_key")
    return None


def _pem(
    block: bytes, label: bytes, path: str, line: int, offset: int, rules: RuleTable
) -> Finding | None:
    try:
        if label in _CERT_LABELS:
            try:
                cert = x509.load_pem_x509_certificate(block)
                return _certificate(cert, path, line, offset, rules)
            except _LOAD_ERRORS as error:
                if _der_payload(block):
                    # Truncated or bad-length certificate data: a gap, not silence (E29).
                    raise _UnreadableBlock(type(error).__name__) from None
                raise
            except Exception as error:  # noqa: BLE001 - only this block is lost (E24)
                raise _UnreadableBlock(type(error).__name__) from None
        if label == b"ENCRYPTED PRIVATE KEY":
            # PKCS#8 encryption hides the key algorithm; report that a key is present.
            return _present(UNKNOWN_KEY, path, line, offset, rules)
        if label in _LEGACY_LABELS and b"Proc-Type: 4,ENCRYPTED" in block:
            return _present(_LEGACY_LABELS[label], path, line, offset, rules)
        if label == b"OPENSSH PRIVATE KEY":
            key = _openssh_public(block)
            return None if key is None else _key(key, path, line, offset, "openssh_key", rules)
        if label in _PRIVATE_LABELS:
            # Only the algorithm and size are read, so skip the slow RSA consistency check.
            key = serialization.load_pem_private_key(
                block, password=None, unsafe_skip_rsa_key_validation=True
            ).public_key()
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
    if _is_der(data):
        try:
            return [_certificate(x509.load_der_x509_certificate(data), path, None, 0, rules)]
        except _LOAD_ERRORS:
            pass
        if (finding := _der(data, path, rules)) is not None:
            return [finding]
        if path.lower().endswith(_CERT_SUFFIXES):
            raise PartlyUnreadable([], "ValueError")
    if b"\0" in data:
        return []

    findings = []
    unreadable: list[str] = []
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
                try:
                    finding = _pem(
                        data[start[2] : offset + len(raw)], label, path, start[1], start[2], rules
                    )
                except _UnreadableBlock as error:
                    unreadable.append(error.error_name)
                start = None
        elif (
            start is None
            and b"-----BEGIN " in raw
            and b"\\n" in raw
            and len(raw) <= _MAX_ESCAPED_LINE
        ):
            findings.extend(_escaped(raw, path, line, offset, rules))
        elif start is None and len(raw) <= _MAX_SSH_LINE and _SSH_HINT.search(raw):
            finding = _ssh(raw, path, line, offset, rules)
        if finding is not None:
            findings.append(finding)
        offset += len(raw)
    if unreadable:
        raise PartlyUnreadable(findings, unreadable[0])
    return findings


def detect_assets(data: bytes, path: str, rules: RuleTable) -> Iterator[Finding]:
    if not _is_der(data) and (b"\0" in data or not _ASSET_HINT.search(data)):
        return
    with warnings.catch_warnings():
        # The library's warnings are not findings and can include parser details.
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        findings = _detect(data, path, rules)
    yield from findings
