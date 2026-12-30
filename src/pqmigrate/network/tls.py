"""Read-only TLS ClientHello / ServerHello probe and certificate fetch.

A pure-Python ClientHello is used so hybrid post-quantum named groups can be
detected on Python 3.10-3.13 even when the local OpenSSL build cannot negotiate
them. Certificates are read from a TLS 1.2 Certificate message or from a second
stdlib `ssl` handshake. No authentication is attempted.
"""

from __future__ import annotations

import os
import select
import ssl
import struct
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtensionOID, NameOID

from pqmigrate.network.io import ProbeError, connect, connect_resolved, deadline_after, remaining
from pqmigrate.network.mlkem import encapsulation_key

_HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
_MAX_HANDSHAKE = 64 * 1024
_MAX_CERTS = 8

# Hybrid groups first so a HelloRetryRequest reveals a PQ preference.
_GROUPS = (
    0x11EC,  # X25519MLKEM768
    0x11EB,  # SecP256r1MLKEM768
    0x11ED,  # SecP384r1MLKEM1024
    0x6399,  # X25519Kyber768Draft00
    0x001D,  # x25519
    0x0017,  # secp256r1
    0x0018,  # secp384r1
    0x0019,  # secp521r1
    0x001E,  # x448
    0x0100,  # ffdhe2048
    0x0101,  # ffdhe3072
)
_CIPHERS = (
    0x1302,
    0x1301,
    0x1303,
    0xC02F,
    0xC030,
    0xC02B,
    0xC02C,
    0xCCA8,
    0xCCA9,
    0xC013,
    0xC014,
    0x009C,
    0x009D,
    0x002F,
    0x0035,
)
_SIGALGS = (
    0x0403,
    0x0503,
    0x0603,
    0x0804,
    0x0805,
    0x0806,
    0x0807,
    0x0808,
    0x0401,
    0x0501,
    0x0601,
    0x0201,
)

NAMED_GROUPS = {
    0x0017: ("ECDH", "secp256r1"),
    0x0018: ("ECDH", "secp384r1"),
    0x0019: ("ECDH", "secp521r1"),
    0x001D: ("X25519", "x25519"),
    0x001E: ("X448", "x448"),
    0x0100: ("DH", "ffdhe2048"),
    0x0101: ("DH", "ffdhe3072"),
    0x0102: ("DH", "ffdhe4096"),
    0x0103: ("DH", "ffdhe6144"),
    0x0104: ("DH", "ffdhe8192"),
    0x11EB: ("SecP256r1MLKEM768", "SecP256r1MLKEM768"),
    0x11EC: ("X25519MLKEM768", "X25519MLKEM768"),
    0x11ED: ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
    0x0200: ("ML-KEM", "MLKEM512"),
    0x0201: ("ML-KEM", "MLKEM768"),
    0x0202: ("ML-KEM", "MLKEM1024"),
    0x6399: ("X25519Kyber768Draft00", "X25519Kyber768Draft00"),
}

CIPHER_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
}

_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}


@dataclass
class TlsObservation:
    version: str
    cipher_suite: str
    cipher_id: int
    named_group: str | None = None
    group_id: int | None = None
    kex: str | None = None
    certificates: list[bytes] = field(default_factory=list)
    hello_retry: bool = False
    hybrid_supported: bool = False
    hostname_match: bool | None = None
    connections: int = 1


def _u16(value: int) -> bytes:
    return struct.pack("!H", value)


def _ext(kind: int, body: bytes) -> bytes:
    return _u16(kind) + _u16(len(body)) + body


def _hybrid_share() -> bytes:
    """X25519MLKEM768 client share: ML-KEM-768 encapsulation key then X25519 (RFC 10024)."""
    classical = (
        X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    return encapsulation_key() + classical


def build_client_hello(server_hostname: str | None, *, hybrid_only: bool = False) -> bytes:
    """Return a TLS record containing a ClientHello that offers hybrid groups.

    The default hello sends an X25519MLKEM768 key share and an X25519 key share so a
    server that prefers the hybrid group can select it without HelloRetryRequest.
    hybrid_only offers only hybrid groups, used to test support after a classical
    negotiation.
    """
    public = X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    hybrid = _hybrid_share()
    groups = (0x11EC, 0x11EB, 0x11ED, 0x6399) if hybrid_only else _GROUPS
    extensions = bytearray()
    if server_hostname:
        host = server_hostname.encode("idna")
        sni = _u16(len(host) + 3) + b"\x00" + _u16(len(host)) + host
        extensions.extend(_ext(0, sni))
    group_bytes = b"".join(_u16(group) for group in groups)
    extensions.extend(_ext(10, _u16(len(group_bytes)) + group_bytes))
    extensions.extend(_ext(11, b"\x01\x00"))
    sig_bytes = b"".join(_u16(item) for item in _SIGALGS)
    extensions.extend(_ext(13, _u16(len(sig_bytes)) + sig_bytes))
    extensions.extend(_ext(43, b"\x04\x03\x04\x03\x03"))
    extensions.extend(_ext(45, b"\x01\x01"))
    share = _u16(0x11EC) + _u16(len(hybrid)) + hybrid
    if not hybrid_only:
        share += _u16(0x001D) + _u16(len(public)) + public
    extensions.extend(_ext(51, _u16(len(share)) + share))
    session = os.urandom(32)
    ciphers = b"".join(_u16(item) for item in _CIPHERS)
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + bytes([len(session)])
        + session
        + _u16(len(ciphers))
        + ciphers
        + b"\x01\x00"
        + _u16(len(extensions))
        + bytes(extensions)
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _u16(len(handshake)) + handshake


def _parse_extensions(data: bytes) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    offset = 0
    while offset + 4 <= len(data):
        kind = int.from_bytes(data[offset : offset + 2], "big")
        size = int.from_bytes(data[offset + 2 : offset + 4], "big")
        end = offset + 4 + size
        if end > len(data):
            raise ProbeError("protocol_error")
        found[kind] = data[offset + 4 : end]
        offset = end
    return found


def parse_server_hello(body: bytes) -> TlsObservation:
    if len(body) < 38:
        raise ProbeError("protocol_error")
    legacy = int.from_bytes(body[0:2], "big")
    random = body[2:34]
    session_len = body[34]
    offset = 35 + session_len
    if offset + 3 > len(body):
        raise ProbeError("protocol_error")
    cipher_id = int.from_bytes(body[offset : offset + 2], "big")
    offset += 3
    extensions: dict[int, bytes] = {}
    if offset + 2 <= len(body):
        ext_len = int.from_bytes(body[offset : offset + 2], "big")
        offset += 2
        if offset + ext_len > len(body):
            raise ProbeError("protocol_error")
        extensions = _parse_extensions(body[offset : offset + ext_len])
    version_code = legacy
    if 43 in extensions and len(extensions[43]) >= 2:
        version_code = int.from_bytes(extensions[43][:2], "big")
    version = _VERSIONS.get(version_code)
    if version is None:
        raise ProbeError("protocol_error")
    observation = TlsObservation(
        version=version,
        cipher_suite=CIPHER_SUITES.get(cipher_id, f"0x{cipher_id:04x}"),
        cipher_id=cipher_id,
        hello_retry=random == _HRR_RANDOM,
    )
    share = extensions.get(51)
    if share:
        if observation.hello_retry and len(share) >= 2:
            observation.group_id = int.from_bytes(share[:2], "big")
        elif len(share) >= 4:
            observation.group_id = int.from_bytes(share[:2], "big")
        if observation.group_id is not None:
            mapped = NAMED_GROUPS.get(observation.group_id)
            if mapped:
                observation.kex, observation.named_group = mapped
            else:
                observation.named_group = f"0x{observation.group_id:04x}"
                observation.kex = observation.named_group
    elif version != "TLS 1.3":
        observation.kex = _kex_from_cipher(observation.cipher_suite)
    return observation


def _kex_from_cipher(name: str) -> str | None:
    upper = name.upper()
    if "ECDHE" in upper or "ECDH_" in upper:
        return "ECDH"
    if "DHE" in upper or "_DH_" in upper:
        return "DH"
    if upper.startswith("TLS_RSA_") or "_RSA_WITH_" in upper:
        return "RSA"
    if "AES" in upper or "CHACHA20" in upper:
        return None
    return None


def parse_server_key_exchange(body: bytes) -> int | None:
    """Return the named curve from a TLS 1.2 ECDHE ServerKeyExchange, if present."""
    if len(body) >= 3 and body[0] == 3:
        return int.from_bytes(body[1:3], "big")
    return None


def parse_certificate_list(body: bytes) -> list[bytes]:
    if len(body) < 3:
        raise ProbeError("protocol_error")
    total = int.from_bytes(body[0:3], "big")
    offset = 3
    end = min(len(body), 3 + total)
    certs = []
    while offset + 3 <= end and len(certs) < _MAX_CERTS:
        size = int.from_bytes(body[offset : offset + 3], "big")
        offset += 3
        if size <= 0 or offset + size > end:
            raise ProbeError("protocol_error")
        certs.append(body[offset : offset + size])
        offset += size
    return certs


def _read_record(sock) -> tuple[int, bytes]:
    header = sock.recv_exact(5)
    length = int.from_bytes(header[3:5], "big")
    if length > 18_432:
        raise ProbeError("protocol_error")
    return header[0], sock.recv_exact(length)


def _handshake_messages(sock) -> list[tuple[int, bytes]]:
    buf = bytearray()
    messages: list[tuple[int, bytes]] = []
    seen = 0
    while seen < _MAX_HANDSHAKE and len(messages) < 16:
        kind, payload = _read_record(sock)
        if kind == 21:
            raise ProbeError("tls_error")
        if kind == 20:
            break
        if kind != 22:
            raise ProbeError("protocol_error")
        buf.extend(payload)
        seen += len(payload)
        while len(buf) >= 4:
            size = int.from_bytes(buf[1:4], "big")
            if size > _MAX_HANDSHAKE:
                raise ProbeError("read_limit")
            if len(buf) < 4 + size:
                break
            messages.append((buf[0], bytes(buf[4 : 4 + size])))
            del buf[: 4 + size]
            kind_done = messages[-1][0]
            if kind_done == 14:
                return messages
            if kind_done == 2:
                hello = parse_server_hello(messages[-1][1])
                if hello.version == "TLS 1.3" or hello.hello_retry:
                    return messages
    if not messages:
        raise ProbeError("protocol_error")
    return messages


_CLASSICAL_KEX = frozenset({"X25519", "X448", "ECDH", "DH", "RSA"})
_HYBRID_KEX = frozenset(
    {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519Kyber768Draft00", "ML-KEM"}
)


def _read_hello(
    host: str, port: int, deadline: float, server_hostname: str | None, *, hybrid_only: bool
) -> tuple[TlsObservation, tuple[int, tuple], list[tuple[int, bytes]]]:
    sock = connect(host, port, deadline)
    peer = (sock.family, sock.sockaddr)
    try:
        sock.sendall(build_client_hello(server_hostname, hybrid_only=hybrid_only))
        messages = _handshake_messages(sock)
    finally:
        sock.close()
    hello = next((body for kind, body in messages if kind == 2), None)
    if hello is None:
        raise ProbeError("tls_error")
    observation = parse_server_hello(hello)
    for kind, body in messages:
        if kind == 11:
            observation.certificates = parse_certificate_list(body)
        elif kind == 12 and observation.group_id is None:
            curve = parse_server_key_exchange(body)
            if curve is not None:
                observation.group_id = curve
                mapped = NAMED_GROUPS.get(curve)
                if mapped:
                    observation.kex, observation.named_group = mapped
    return observation, peer, messages


def probe_tls(host: str, port: int, timeout: float, server_hostname: str | None) -> TlsObservation:
    deadline = deadline_after(timeout)
    observation, peer, _messages = _read_hello(
        host, port, deadline, server_hostname, hybrid_only=False
    )
    observation.connections = 1
    if observation.kex in _HYBRID_KEX:
        observation.hybrid_supported = True
    elif observation.version == "TLS 1.3" and observation.kex in _CLASSICAL_KEX:
        try:
            support, _peer, _msgs = _read_hello(
                host, port, deadline, server_hostname, hybrid_only=True
            )
            observation.connections += 1
            if support.kex in _HYBRID_KEX:
                observation.hybrid_supported = True
        except ProbeError:
            observation.connections += 1
    if not observation.certificates:
        observation.certificates = fetch_certificates(peer, deadline, server_hostname or host)
        observation.connections += 1
    if observation.certificates and server_hostname:
        observation.hostname_match = hostname_matches(observation.certificates[0], server_hostname)
    return observation


def hostname_matches(certificate: bytes, hostname: str) -> bool | None:
    """Whether the leaf certificate names HOSTNAME. Names themselves are not returned."""
    try:
        cert = x509.load_der_x509_certificate(certificate)
    except ValueError:
        return None
    names: list[str] = []
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        names.extend(san.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        names.extend(
            attr.value
            for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if isinstance(attr.value, str)
        )
    host = hostname.rstrip(".").lower()
    for name in names:
        pattern = name.rstrip(".").lower()
        if pattern == host:
            return True
        if (
            pattern.startswith("*.")
            and host.endswith(pattern[1:])
            and host.count(".") == pattern.count(".")
        ):
            return True
    return False


def _handshake(tls: ssl.SSLSocket, deadline: float) -> None:
    # wrap_socket detaches the original socket, so handshake I/O must use tls.
    tls.setblocking(False)
    while True:
        left = remaining(deadline)
        try:
            tls.do_handshake()
            return
        except ssl.SSLWantReadError:
            if not select.select([tls], [], [], left)[0]:
                raise ProbeError("timeout") from None
        except ssl.SSLWantWriteError:
            if not select.select([], [tls], [], left)[1]:
                raise ProbeError("timeout") from None


def fetch_certificates(
    peer: tuple[int, tuple], deadline: float, server_hostname: str
) -> list[bytes]:
    """Complete a verifying-disabled handshake and return DER certificates."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    raw = None
    tls = None
    try:
        family, sockaddr = peer
        raw = connect_resolved(family, sockaddr, deadline)
        tls = context.wrap_socket(
            raw, server_hostname=server_hostname, do_handshake_on_connect=False
        )
        _handshake(tls, deadline)
        tls.settimeout(remaining(deadline))
        chain: list[bytes] = []
        getter = getattr(tls, "get_unverified_chain", None)
        if callable(getter):
            for item in getter() or ():
                der = item if isinstance(item, bytes) else item.public_bytes(Encoding.DER)
                chain.append(der)
                if len(chain) >= _MAX_CERTS:
                    break
        if not chain:
            leaf = tls.getpeercert(True)
            if leaf:
                chain.append(leaf)
        return chain
    except (OSError, ssl.SSLError, TimeoutError, ValueError, ProbeError):
        return []
    finally:
        if tls is not None:
            try:
                tls.close()
            except OSError:
                pass
        elif raw is not None:
            try:
                raw.close()
            except OSError:
                pass
