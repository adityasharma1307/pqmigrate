"""Turn TLS and SSH observations into standard Finding objects."""

from __future__ import annotations

import re
from dataclasses import replace

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from pqmigrate.model import Finding
from pqmigrate.network.ssh import SshObservation
from pqmigrate.network.tls import TlsObservation
from pqmigrate.rules import load_network_rules, load_rules
from pqmigrate.scan.assets import detect_assets

_SSH_KEX = (
    (re.compile(r"^mlkem768x25519-sha256$", re.I), "network.ssh.kex.mlkem768x25519"),
    (
        re.compile(r"^sntrup761x25519-sha512(@openssh\.com)?$", re.I),
        "network.ssh.kex.sntrup761x25519",
    ),
    (
        re.compile(r"^(curve25519-sha256(@libssh\.org)?|curve448-sha512|ecdh-sha2-\S+)$", re.I),
        "network.ssh.kex.ecdh",
    ),
    (re.compile(r"^diffie-hellman-\S+$", re.I), "network.ssh.kex.dh"),
)
_SSH_HOSTKEY = (
    (re.compile(r"^ssh-mldsa44-ed25519\S*$", re.I), "network.ssh.hostkey.mldsa44-ed25519"),
    (
        re.compile(r"^(ssh-rsa|rsa-sha2-256|rsa-sha2-512)(-cert-v01@openssh\.com)?$", re.I),
        "network.ssh.hostkey.rsa",
    ),
    (re.compile(r"^(sk-)?ecdsa-sha2-\S+$", re.I), "network.ssh.hostkey.ecdsa"),
    (
        re.compile(r"^(sk-)?ssh-ed25519(-cert-v01)?(@openssh\.com)?$", re.I),
        "network.ssh.hostkey.ed25519",
    ),
    (re.compile(r"^ssh-dss(-cert-v01@openssh\.com)?$", re.I), "network.ssh.hostkey.dsa"),
)
_SSH_CIPHER = (
    (re.compile(r"aes", re.I), "network.ssh.cipher.aes"),
    (re.compile(r"chacha20", re.I), "network.ssh.cipher.chacha20"),
    (re.compile(r"3des", re.I), "network.ssh.cipher.3des"),
)
_SSH_MAC = (
    (re.compile(r"hmac-sha2", re.I), "network.ssh.mac.hmac-sha2"),
    (re.compile(r"hmac-sha1", re.I), "network.ssh.mac.hmac-sha1"),
)
_TLS_VERSION = {
    "SSL 3.0": "network.tls.version.ssl3",
    "TLS 1.0": "network.tls.version.1.0",
    "TLS 1.1": "network.tls.version.1.1",
    "TLS 1.2": "network.tls.version.1.2",
    "TLS 1.3": "network.tls.version.1.3",
}
_TLS_KEX = {
    "X25519": "network.tls.kex.x25519",
    "X448": "network.tls.kex.x448",
    "ECDH": "network.tls.kex.ecdh",
    "DH": "network.tls.kex.dh",
    "RSA": "network.tls.kex.rsa",
    "X25519MLKEM768": "network.tls.kex.x25519mlkem768",
    "SecP256r1MLKEM768": "network.tls.kex.secp256r1mlkem768",
    "SecP384r1MLKEM1024": "network.tls.kex.secp384r1mlkem1024",
    "X25519Kyber768Draft00": "network.tls.kex.x25519kyber768",
    "ML-KEM": "network.tls.kex.ml-kem",
}
_CLASSICAL_KEX_RULES = frozenset(
    {
        "network.tls.kex.x25519",
        "network.tls.kex.x448",
        "network.tls.kex.ecdh",
        "network.tls.kex.dh",
        "network.tls.kex.rsa",
    }
)


def _finding(rule_id: str, path: str, position: int, evidence: str, **extra) -> Finding:
    rule = load_network_rules()[rule_id]
    return rule.finding(path, None, position, evidence, **extra)  # type: ignore[arg-type]


def tls_findings(observation: TlsObservation, location: str) -> list[Finding]:
    findings: list[Finding] = []
    version_rule = _TLS_VERSION.get(observation.version)
    if version_rule:
        findings.append(_finding(version_rule, location, 0, "tls_handshake"))
    kex_rule = _TLS_KEX.get(observation.kex or "")
    if observation.hybrid_supported and kex_rule in _CLASSICAL_KEX_RULES:
        findings.append(_finding("network.tls.kex.hybrid-capable", location, 1, "tls_handshake"))
    elif kex_rule:
        findings.append(_finding(kex_rule, location, 1, "tls_handshake"))
    cipher = observation.cipher_suite.upper()
    if "CHACHA20" in cipher:
        findings.append(_finding("network.tls.cipher.chacha20", location, 2, "tls_handshake"))
    elif "AES" in cipher:
        findings.append(_finding("network.tls.cipher.aes", location, 2, "tls_handshake"))
    elif "3DES" in cipher:
        findings.append(_finding("network.tls.cipher.3des", location, 2, "tls_handshake"))
    findings.extend(_certificate_findings(observation.certificates, location))
    return findings


def _certificate_findings(certificates: list[bytes], location: str) -> list[Finding]:
    if not certificates:
        return []
    rules = load_rules()
    findings = []
    parsed = 0
    for der in certificates[:8]:
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError:
            continue
        role = "leaf" if parsed == 0 else "chain"
        parsed += 1
        pem = cert.public_bytes(Encoding.PEM)
        for item in detect_assets(pem, location, rules):
            if len(findings) >= 16:
                return findings
            findings.append(
                replace(
                    item,
                    location=replace(item.location, path=location, line=None),
                    certificate_role=role,
                )
            )
    return findings


def _match(name: str, table: tuple[tuple[re.Pattern[str], str], ...]) -> str | None:
    for pattern, rule_id in table:
        if pattern.search(name):
            return rule_id
    return None


def ssh_findings(observation: SshObservation, location: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    position = 0

    def add(rule_id: str | None) -> None:
        nonlocal position
        if rule_id is None or rule_id in seen:
            return
        seen.add(rule_id)
        findings.append(_finding(rule_id, location, position, "ssh_kexinit"))
        position += 1

    for name in observation.kex_algorithms:
        add(_match(name, _SSH_KEX))
    for name in observation.host_key_algorithms:
        add(_match(name, _SSH_HOSTKEY))
    for name in observation.ciphers:
        add(_match(name, _SSH_CIPHER))
    for name in observation.macs:
        add(_match(name, _SSH_MAC))
    return findings
