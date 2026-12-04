"""Regression tests for the Cut 3 adversarial review (EDGE2.md, findings E10 onwards)."""

import base64
import datetime as dt
import json
import random
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from pqmigrate.cli import cli
from pqmigrate.report import render_json, render_text
from pqmigrate.scan import scan_report


def certificate_der(key) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fuzz")])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(dt.datetime(2026, 1, 1))
        .not_valid_after(dt.datetime(2030, 1, 1))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )


def pem(label: str, der: bytes) -> bytes:
    body = base64.encodebytes(der)
    return f"-----BEGIN {label}-----\n".encode() + body + f"-----END {label}-----\n".encode()


class TemporaryRoot(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return path


class AnalysisErrorTests(TemporaryRoot):
    """E10: an exception on one file is a coverage gap, never the end of the scan."""

    def test_invalid_certificate_version_is_a_gap_and_the_scan_continues(self):
        key = ec.generate_private_key(ec.SECP256R1())
        der = certificate_der(key)
        bad = der.replace(b"\xa0\x03\x02\x01\x02", b"\xa0\x03\x02\x01\x05", 1)
        self.assertNotEqual(bad, der)
        self.write("bad.crt", pem("CERTIFICATE", bad))
        self.write("bad.der", bad)
        self.write("good.crt", pem("CERTIFICATE", der))
        self.write(
            "app.py",
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        )
        report = scan_report(self.root)
        gaps = dict(report.coverage_gaps)
        self.assertEqual(gaps["bad.crt"], "analysis_error:InvalidVersion")
        self.assertEqual(gaps["bad.der"], "analysis_error:InvalidVersion")
        paths = {item.location.path for item in report.findings}
        self.assertIn("good.crt", paths)
        self.assertIn("app.py", paths)
        self.assertIn("could not be analysed (InvalidVersion)", render_text(report))

        runner = CliRunner()
        failed = runner.invoke(cli, ["scan", str(self.root), "--fail-on", "high"])
        self.assertEqual(failed.exit_code, 1, failed.output)
        allowed = runner.invoke(cli, ["scan", str(self.root), "--fail-on", "high", "--allow-skips"])
        self.assertEqual(allowed.exit_code, 0, allowed.output)
        plan = runner.invoke(cli, ["plan", str(self.root), "--fail-on", "high"])
        self.assertEqual(plan.exit_code, 1, plan.output)
        self.assertNotIn("Traceback", plan.output)

    def test_gap_keeps_only_the_exception_class(self):
        self.write("a.py", "import hashlib\n")
        secret = "content-quoted-in-exception-message"
        with mock.patch("pqmigrate.scan.detect_config", side_effect=ValueError(secret)):
            report = scan_report(self.root)
        self.assertEqual(report.coverage_gaps, (("a.py", "analysis_error:ValueError"),))
        self.assertEqual(report.scanned_files, 0)
        for output in (render_text(report), render_json(report)):
            self.assertNotIn(secret, output)
            self.assertNotIn("Traceback", output)

    def test_fuzzed_certificates_and_keys_never_end_the_scan(self):
        rng = random.Random(20261204)
        ec_key = ec.generate_private_key(ec.SECP256R1())
        ed_key = ed25519.Ed25519PrivateKey.generate()
        seeds = {
            "cert": (certificate_der(ec_key), "CERTIFICATE"),
            "ec": (
                ec_key.private_bytes(
                    serialization.Encoding.DER,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ),
                "PRIVATE KEY",
            ),
            "ed": (
                ed_key.public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                ),
                "PUBLIC KEY",
            ),
        }
        count = 0
        for name, (der, label) in seeds.items():
            for index in range(40):
                data = bytearray(der)
                if name == "cert" and index % 4 == 0:
                    version = bytes([0xA0, 3, 2, 1, rng.randrange(3, 256)])
                    data = bytearray(der.replace(b"\xa0\x03\x02\x01\x02", version, 1))
                    data[-1] ^= rng.randrange(1, 256)
                for _ in range(rng.randint(0 if index % 4 == 0 else 1, 4)):
                    choice = rng.random()
                    position = rng.randrange(len(data))
                    if choice < 0.6:
                        data[position] = rng.randrange(256)
                    elif choice < 0.8:
                        del data[position:]
                        data.append(rng.randrange(256))
                    else:
                        data[position:position] = bytes(rng.randrange(256) for _ in range(3))
                self.write(f"{name}{index}.der", bytes(data))
                self.write(f"{name}{index}.pem", pem(label, bytes(data)))
                count += 2
        report = scan_report(self.root)
        gaps = {path for path, _ in report.coverage_gaps}
        self.assertEqual(report.scanned_files + len(gaps), count)
        for _, reason in report.coverage_gaps:
            self.assertRegex(reason, r"^[a-z_]+(:[A-Za-z_][A-Za-z0-9_]*)?$")
        self.assertIn(
            "analysis_error:InvalidVersion", {reason for _, reason in report.coverage_gaps}
        )
        json.loads(render_json(report))


class OutputTests(TemporaryRoot):
    """E11: --output never writes through a link planted at the output path."""

    def scan_to(self, target):
        self.write("repo/app.py", "import hashlib\nhashlib.sha256(b'')\n")
        return CliRunner().invoke(
            cli,
            ["scan", str(self.root / "repo"), "--format", "sarif", "--output", str(target)],
        )

    @unittest.skipUnless(hasattr(__import__("os"), "symlink"), "needs symlinks")
    def test_symlinked_sarif_is_refused_and_the_target_is_untouched(self):
        victim = self.write("outside/victim.txt", "keep me\n")
        link = self.root / "repo" / "pqmigrate.sarif"
        link.parent.mkdir(parents=True, exist_ok=True)
        try:
            link.symlink_to(Path("..") / "outside" / "victim.txt")
        except OSError:
            self.skipTest("symlinks are not available")
        result = self.scan_to(link)
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("is a symbolic link", result.output)
        self.assertEqual(victim.read_text(), "keep me\n")
        self.assertTrue(link.is_symlink())

    @unittest.skipUnless(hasattr(__import__("os"), "symlink"), "needs symlinks")
    def test_dangling_symlink_is_refused(self):
        link = self.root / "repo" / "pqmigrate.sarif"
        link.parent.mkdir(parents=True, exist_ok=True)
        (self.root / "outside").mkdir()
        try:
            link.symlink_to(self.root / "outside" / "new.txt")
        except OSError:
            self.skipTest("symlinks are not available")
        result = self.scan_to(link)
        self.assertNotEqual(result.exit_code, 0)
        self.assertFalse((self.root / "outside" / "new.txt").exists())

    def test_directory_target_is_refused(self):
        target = self.root / "repo" / "out.sarif"
        target.mkdir(parents=True)
        result = self.scan_to(target)
        self.assertNotEqual(result.exit_code, 0)
        self.assertTrue(target.is_dir())

    def test_regular_file_is_replaced_and_no_temporary_file_is_left(self):
        target = self.write("out/pqmigrate.sarif", "old\n")
        result = self.scan_to(target)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(json.loads(target.read_text())["version"], "2.1.0")
        self.assertEqual(sorted(p.name for p in target.parent.iterdir()), ["pqmigrate.sarif"])
