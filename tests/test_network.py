"""Offline tests for the opt-in network auditor. All servers bind to loopback."""

from __future__ import annotations

import json
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from test_reports import cbom_validator, sarif_validator

from pqmigrate.cli import cli
from pqmigrate.ingest import ingest_cbom
from pqmigrate.network.audit import audit_report
from pqmigrate.network.findings import ssh_findings, tls_findings
from pqmigrate.network.ssh import build_kexinit, parse_kexinit, probe_ssh
from pqmigrate.network.targets import Target, TargetError, collect_targets, parse_target
from pqmigrate.network.tls import (
    build_client_hello,
    parse_server_hello,
    probe_tls,
)
from pqmigrate.plan import build_plan
from pqmigrate.report.cbom import build_cbom
from pqmigrate.report.sarif import build_sarif
from pqmigrate.scan import scan_report

SUBJECT = "network-subject-secret"
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def _u16(value: int) -> bytes:
    return struct.pack("!H", value)


def _server_hello(
    *,
    version: int = 0x0304,
    cipher: int = 0x1302,
    group: int | None = 0x001D,
    retry: bool = False,
    session: bytes = b"\x11" * 32,
) -> bytes:
    random = HRR_RANDOM if retry else b"\x22" * 32
    extensions = bytearray()
    if version >= 0x0304:
        extensions.extend(_u16(43) + _u16(2) + _u16(version))
    if group is not None:
        if retry:
            share = _u16(group)
        else:
            key = b"\x33" * (32 if group in {0x001D, 0x001E} else 64)
            share = _u16(group) + _u16(len(key)) + key
        extensions.extend(_u16(51) + _u16(len(share)) + share)
    body = (
        b"\x03\x03"
        + random
        + bytes([len(session)])
        + session
        + _u16(cipher)
        + b"\x00"
        + _u16(len(extensions))
        + bytes(extensions)
    )
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + _u16(len(handshake)) + handshake


def _write_cert(directory: Path, *, tls12: bool = False) -> tuple[Path, Path, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, SUBJECT)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(3)
        .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2031, 1, 2, tzinfo=timezone.utc))
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / ("tls12.pem" if tls12 else "cert.pem")
    key_path = directory / ("tls12.key" if tls12 else "key.pem")
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path, cert.public_bytes(serialization.Encoding.DER)


class _TcpServer:
    def __init__(self, handler) -> None:
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.handler = handler
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self.stop.is_set():
            try:
                conn, _addr = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                self.handler(conn)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def close(self) -> None:
        self.stop.set()
        self.sock.close()
        self.thread.join(timeout=2)


def _prefer_classical_groups(context: ssl.SSLContext) -> None:
    """Pin X25519 when the local TLS stack can choose groups.

    Newer OpenSSL defaults to X25519MLKEM768, which would make a live loopback
    assertion on classical KEX depend on the runner rather than the probe.
    """
    setter = getattr(context, "set_groups", None)
    if not callable(setter):
        return
    try:
        setter("x25519")
    except TypeError:
        setter(["x25519"])
    except (ValueError, ssl.SSLError, OSError):
        return


def _tls_handler(cert: Path, key: Path, *, tls12: bool = False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    _prefer_classical_groups(context)
    if tls12:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.minimum_version = ssl.TLSVersion.TLSv1_2

    def handle(conn: socket.socket) -> None:
        try:
            tls = context.wrap_socket(conn, server_side=True)
            try:
                tls.recv(1)
            except OSError:
                pass
            tls.close()
        except ssl.SSLError:
            conn.close()

    return handle


def _reply_handler(response: bytes):
    def handle(conn: socket.socket) -> None:
        conn.settimeout(2)
        try:
            conn.recv(4096)
            conn.sendall(response)
        except OSError:
            pass

    return handle


def _ssh_handler(
    kex: tuple[str, ...],
    host_keys: tuple[str, ...],
    ciphers: tuple[str, ...] = ("aes256-gcm@openssh.com",),
    macs: tuple[str, ...] = ("hmac-sha2-256",),
):
    def handle(conn: socket.socket) -> None:
        conn.settimeout(2)
        conn.sendall(b"SSH-2.0-pqmigrate_test\r\n")
        buf = b""
        while b"\n" not in buf:
            chunk = conn.recv(256)
            if not chunk:
                return
            buf += chunk
        conn.sendall(build_kexinit(kex, host_keys, ciphers, macs))

    return handle


class TargetParserTests(unittest.TestCase):
    def test_forms_and_defaults(self):
        self.assertEqual(parse_target("example.com").location, "tls://example.com:443")
        self.assertEqual(parse_target("example.com:8443").port, 8443)
        self.assertEqual(parse_target("tls://example.com:443").protocol, "tls")
        self.assertEqual(parse_target("https://example.com").port, 443)
        self.assertEqual(parse_target("ssh://example.com").location, "ssh://example.com:22")
        self.assertEqual(parse_target("example.com", "ssh").protocol, "ssh")
        self.assertEqual(parse_target("[::1]:8443").host, "::1")

    def test_rejects_ranges_and_wildcards(self):
        for text in (
            "10.0.0.0/24",
            "example.com:1-10",
            "*.example.com",
            "a.com,b.com",
            "example.com:80:90",
        ):
            with self.subTest(text=text), self.assertRaises(TargetError):
                parse_target(text)
        self.assertEqual(parse_target("::1").host, "::1")

    def test_targets_file_ignores_comments(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "targets.txt"
            path.write_text("# lab\n\nexample.com:443\nssh://example.com\n", encoding="utf-8")
            targets = collect_targets((), path, "tls")
        self.assertEqual(
            [item.location for item in targets],
            ["tls://example.com:443", "ssh://example.com:22"],
        )


class ParserFixtureTests(unittest.TestCase):
    def test_client_hello_offers_hybrid_groups(self):
        hello = build_client_hello("example.com")
        self.assertIn(b"\x11\xec", hello)
        self.assertIn(b"\x11\xeb", hello)
        self.assertIn(b"\x63\x99", hello)
        self.assertGreater(len(hello), 1200)

    def test_server_hello_hybrid_and_retry(self):
        hybrid = parse_server_hello(_server_hello(group=0x11EC)[9:])
        self.assertEqual(hybrid.version, "TLS 1.3")
        self.assertEqual(hybrid.kex, "X25519MLKEM768")
        retry = parse_server_hello(_server_hello(group=0x11EC, retry=True)[9:])
        self.assertTrue(retry.hello_retry)
        self.assertEqual(retry.named_group, "X25519MLKEM768")
        classical = parse_server_hello(_server_hello(group=0x001D)[9:])
        self.assertEqual(classical.kex, "X25519")

    def test_tls12_server_hello(self):
        observation = parse_server_hello(
            _server_hello(version=0x0303, cipher=0xC02F, group=None)[9:]
        )
        self.assertEqual(observation.version, "TLS 1.2")
        self.assertEqual(observation.kex, "ECDH")

    def test_ssh_kexinit_fixture(self):
        packet = build_kexinit(
            ("mlkem768x25519-sha256", "curve25519-sha256"),
            ("ssh-ed25519", "rsa-sha2-512"),
            ("aes256-gcm@openssh.com",),
            ("hmac-sha2-256",),
        )
        payload_len = int.from_bytes(packet[:4], "big")
        padding = packet[4]
        payload = packet[5 : 4 + payload_len - padding]
        observation = parse_kexinit(payload)
        findings = ssh_findings(
            observation.__class__(
                "SSH-2.0-test",
                observation.kex_algorithms,
                observation.host_key_algorithms,
                observation.ciphers,
                observation.macs,
            ),
            "ssh://example.com:22",
        )
        ids = {item.rule_id for item in findings}
        self.assertIn("network.ssh.kex.mlkem768x25519", ids)
        self.assertIn("network.ssh.kex.ecdh", ids)
        self.assertIn("network.ssh.hostkey.ed25519", ids)
        hybrid = next(item for item in findings if item.rule_id.endswith("mlkem768x25519"))
        self.assertEqual(hybrid.quantum_status, "hybrid")
        classical = next(item for item in findings if item.rule_id == "network.ssh.kex.ecdh")
        self.assertEqual(classical.lane, "harvest_now_decrypt_later")
        hostkey = next(item for item in findings if item.rule_id == "network.ssh.hostkey.ed25519")
        self.assertEqual(hostkey.lane, "forge_later")


class LoopbackAuditTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.cert, self.key, self.der = _write_cert(self.root)
        self.servers: list[_TcpServer] = []
        self.addCleanup(self._close)

    def _close(self) -> None:
        for server in self.servers:
            server.close()

    def serve(self, handler) -> int:
        server = _TcpServer(handler)
        self.servers.append(server)
        return server.port

    def test_tls13_loopback_reports_classical_kex_and_certificate(self):
        port = self.serve(_tls_handler(self.cert, self.key))
        observation = probe_tls("127.0.0.1", port, 3, None)
        self.assertEqual(observation.version, "TLS 1.3")
        self.assertIn(observation.kex, {"X25519", "X25519MLKEM768", "ECDH"})
        self.assertTrue(observation.certificates)
        result = audit_report([Target("127.0.0.1", port, "tls", "127.0.0.1")])
        ids = {item.rule_id for item in result.findings}
        self.assertIn("network.tls.version.1.3", ids)
        kex_rules = {
            "X25519": "network.tls.kex.x25519",
            "X25519MLKEM768": "network.tls.kex.x25519mlkem768",
            "ECDH": "network.tls.kex.ecdh",
        }
        self.assertIn(kex_rules[observation.kex], ids)
        self.assertTrue(any(item.family == "cert" for item in result.findings))
        cert = next(item for item in result.findings if item.family == "cert")
        self.assertEqual(cert.certificate_role, "leaf")
        self.assertTrue(result.endpoints)
        self.assertIn("negotiated_group", result.endpoints[0])
        self.assertLessEqual(result.endpoints[0]["connections"], 3)
        kex = next(item for item in result.findings if item.rule_id == kex_rules[observation.kex])
        if observation.kex == "X25519MLKEM768":
            self.assertEqual(kex.quantum_status, "hybrid")
        else:
            self.assertEqual(kex.lane, "harvest_now_decrypt_later")
        cert = next(item for item in result.findings if item.family == "cert")
        self.assertEqual(cert.lane, "forge_later")
        self.assertEqual(cert.expires_at, "2031-01-02T00:00:00Z")
        text = json.dumps([item.__dict__ for item in result.findings], default=str)
        self.assertNotIn(SUBJECT, text)
        self.assertNotIn("PRIVATE KEY", text)

    def test_tls12_loopback_reads_plaintext_certificate(self):
        port = self.serve(_tls_handler(self.cert, self.key, tls12=True))
        observation = probe_tls("127.0.0.1", port, 3, None)
        self.assertEqual(observation.version, "TLS 1.2")
        self.assertTrue(observation.certificates)
        result = audit_report([Target("127.0.0.1", port, "tls", "x")])
        self.assertTrue(any(item.rule_id == "network.tls.version.1.2" for item in result.findings))

    def test_classical_hello_from_fixture_server(self):
        port = self.serve(_reply_handler(_server_hello(group=0x001D)))
        observation = probe_tls("127.0.0.1", port, 3, None)
        self.assertEqual(observation.kex, "X25519")
        findings = tls_findings(observation, f"tls://127.0.0.1:{port}")
        kex = next(item for item in findings if item.rule_id == "network.tls.kex.x25519")
        self.assertEqual(kex.lane, "harvest_now_decrypt_later")

    def test_hybrid_hello_from_fixture_server(self):
        port = self.serve(_reply_handler(_server_hello(group=0x11EC)))
        observation = probe_tls("127.0.0.1", port, 3, None)
        self.assertEqual(observation.kex, "X25519MLKEM768")
        findings = tls_findings(observation, f"tls://127.0.0.1:{port}")
        hybrid = next(item for item in findings if item.rule_id.endswith("x25519mlkem768"))
        self.assertEqual(hybrid.quantum_status, "hybrid")
        self.assertEqual(hybrid.severity, "info")

    def test_hybrid_capable_server_is_not_reported_classical(self):
        def handle(conn: socket.socket) -> None:
            conn.settimeout(2)
            try:
                hello = conn.recv(8192)
                # supported_groups lists 0x001d on the default hello and omits it
                # on the hybrid-only follow-up.
                groups = hello.split(b"\x00\x0a", 1)[-1][:32]
                if b"\x11\xec" in groups and b"\x00\x1d" not in groups:
                    conn.sendall(_server_hello(group=0x11EC))
                else:
                    conn.sendall(_server_hello(group=0x001D))
            except OSError:
                pass

        port = self.serve(handle)
        result = audit_report([Target("127.0.0.1", port, "tls", "x")])
        ids = {item.rule_id for item in result.findings}
        self.assertIn("network.tls.kex.hybrid-capable", ids)
        self.assertNotIn("network.tls.kex.x25519", ids)
        self.assertTrue(result.endpoints)
        endpoint = result.endpoints[0]
        self.assertEqual(endpoint["negotiated_group"], "x25519")
        self.assertTrue(endpoint["hybrid_supported"])
        self.assertLessEqual(endpoint["connections"], 3)

    def test_ssh_loopback(self):
        port = self.serve(
            _ssh_handler(
                ("mlkem768x25519-sha256", "diffie-hellman-group14-sha256"),
                ("ssh-ed25519",),
            )
        )
        observation = probe_ssh("127.0.0.1", port, 3)
        self.assertIn("mlkem768x25519-sha256", observation.kex_algorithms)
        result = audit_report([Target("127.0.0.1", port, "ssh", "x")])
        ids = {item.rule_id for item in result.findings}
        self.assertIn("network.ssh.kex.mlkem768x25519", ids)
        self.assertIn("network.ssh.kex.dh", ids)

    def test_errors_are_skips_not_crashes(self):
        result = audit_report(
            [Target("127.0.0.1", 1, "tls", "closed")],
            timeout=0.3,
            concurrency=1,
        )
        self.assertEqual(result.scanned_files, 0)
        self.assertTrue(result.coverage_gaps)
        self.assertEqual(result.item_noun, "endpoint")

    def test_reports_validate_and_round_trip(self):
        port = self.serve(_tls_handler(self.cert, self.key))
        result = audit_report([Target("127.0.0.1", port, "tls", "x")])
        cbom_validator().validate(build_cbom(result))
        sarif_validator().validate(build_sarif(result))
        path = self.root / "net.cbom.json"
        path.write_text(json.dumps(build_cbom(result)), encoding="utf-8")
        imported = ingest_cbom(path)
        self.assertTrue(imported)
        self.assertTrue(any(item.rule_id.startswith("network.") for item in imported))
        plan = build_plan(imported)
        self.assertTrue(plan.sections)

    def test_cli_and_ingest_merge(self):
        port = self.serve(_tls_handler(self.cert, self.key))
        repo = self.root / "repo"
        repo.mkdir()
        (repo / "app.py").write_text(
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
            encoding="utf-8",
        )
        scan = scan_report(repo)
        cbom_path = self.root / "scan.cbom.json"
        cbom_path.write_text(json.dumps(build_cbom(scan)), encoding="utf-8")
        runner = __import__("click.testing", fromlist=["CliRunner"]).CliRunner()
        result = runner.invoke(
            cli,
            [
                "audit-network",
                f"tls://127.0.0.1:{port}",
                "--format",
                "json",
                "--ingest",
                str(cbom_path),
            ],
        )
        self.assertEqual(result.exit_code, 0, result.output)
        payload = json.loads(result.output)
        paths = {item["location"]["path"] for item in payload["findings"]}
        self.assertIn("app.py", paths)
        self.assertTrue(any(path.startswith("tls://") for path in paths))
        self.assertNotIn(SUBJECT, result.output)

    def test_cli_rejects_cidr_without_connecting(self):
        runner = __import__("click.testing", fromlist=["CliRunner"]).CliRunner()
        result = runner.invoke(cli, ["audit-network", "10.0.0.0/24"])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("CIDR", result.output)

    def test_scan_stays_offline_and_does_not_import_network(self):
        (self.root / "a.py").write_text("rsa.generate_private_key()\n", encoding="utf-8")
        script = r"""
import socket
import sys

opened = []
_real = socket.socket

class Guard(_real):
    def connect(self, *args, **kwargs):
        opened.append(args)
        raise AssertionError("scan opened a socket")
    def connect_ex(self, *args, **kwargs):
        opened.append(args)
        raise AssertionError("scan opened a socket")

def no_dns(*args, **kwargs):
    raise AssertionError("scan resolved DNS")

def no_connect(*args, **kwargs):
    raise AssertionError("scan opened a socket")

socket.socket = Guard
socket.getaddrinfo = no_dns
socket.create_connection = no_connect

from pqmigrate.cli import main
sys.argv = ["pqmigrate", "scan", sys.argv[1], "--format", "json"]
try:
    main()
except SystemExit as error:
    if error.code not in (0, None):
        raise
assert not opened
for name in (
    "pqmigrate.network",
    "pqmigrate.network.tls",
    "pqmigrate.network.ssh",
    "pqmigrate.network.io",
):
    assert name not in sys.modules, name
"""
        completed = subprocess.run(
            [sys.executable, "-c", script, str(self.root)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_scan_ingest_does_not_import_network_sockets(self):
        (self.root / "a.py").write_text(
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
            encoding="utf-8",
        )
        cbom = self.root / "scan.cbom.json"
        cbom.write_text(json.dumps(build_cbom(scan_report(self.root))), encoding="utf-8")
        script = r"""
import sys
from pqmigrate.cli import main
sys.argv = ["pqmigrate", "scan", sys.argv[1], "--ingest", sys.argv[2], "--format", "json"]
try:
    main()
except SystemExit as error:
    if error.code not in (0, None):
        raise
for name in (
    "pqmigrate.network",
    "pqmigrate.network.tls",
    "pqmigrate.network.ssh",
    "pqmigrate.network.io",
):
    assert name not in sys.modules, name
"""
        completed = subprocess.run(
            [sys.executable, "-c", script, str(self.root), str(cbom)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_slow_drip_tls_respects_wall_clock_timeout(self):
        def drip(conn: socket.socket) -> None:
            conn.settimeout(3)
            try:
                conn.recv(4096)
                for _ in range(40):
                    conn.sendall(b"\x16")
                    time.sleep(0.4)
            except OSError:
                pass

        port = self.serve(drip)
        started = time.monotonic()
        result = audit_report(
            [Target("127.0.0.1", port, "tls", "drip")],
            timeout=1.0,
            concurrency=1,
        )
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.5)
        self.assertEqual(result.skip_reasons.get("timeout"), 1)

    def test_slow_drip_ssh_respects_wall_clock_timeout(self):
        def drip(conn: socket.socket) -> None:
            conn.settimeout(3)
            try:
                for byte in b"SSH-2.0-slow\r\n":
                    conn.sendall(bytes([byte]))
                    time.sleep(0.4)
                conn.recv(256)
            except OSError:
                pass

        port = self.serve(drip)
        started = time.monotonic()
        result = audit_report(
            [Target("127.0.0.1", port, "ssh", "drip")],
            timeout=1.0,
            concurrency=1,
        )
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.5)
        self.assertEqual(result.skip_reasons.get("timeout"), 1)

    def test_endless_ssh_pre_banner_lines_are_bounded(self):
        def chatter(conn: socket.socket) -> None:
            conn.settimeout(3)
            try:
                while True:
                    conn.sendall(b"notice\r\n")
                    time.sleep(0.05)
            except OSError:
                pass

        port = self.serve(chatter)
        started = time.monotonic()
        result = audit_report(
            [Target("127.0.0.1", port, "ssh", "chat")],
            timeout=1.0,
            concurrency=1,
        )
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 2.5)
        self.assertTrue(result.coverage_gaps)

    def test_endpoint_html_cards_do_not_talk_about_product_code(self):
        from pqmigrate.report.html import render_html

        port = self.serve(_tls_handler(self.cert, self.key))
        result = audit_report([Target("127.0.0.1", port, "tls", "x")])
        html = render_html(result)
        self.assertIn("Endpoint findings", html)
        self.assertNotIn("In product code", html)
        self.assertNotIn("In tests and fixtures", html)


class HandshakeRecordTests(unittest.TestCase):
    def test_parse_server_hello_body_from_record(self):
        record = _server_hello(group=0x11EB)
        body = record[9:]
        observation = parse_server_hello(body)
        self.assertEqual(observation.named_group, "SecP256r1MLKEM768")
