"""Regression tests for the Cut 1 adversarial review (EDGE.md, findings E1 to E7)."""

import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from pqmigrate.scan import scan_report

_RSA_4096 = None


def rsa_4096():
    global _RSA_4096
    if _RSA_4096 is None:
        _RSA_4096 = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    return _RSA_4096


class EdgeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return path

    def test_e1_many_rsa_private_keys_scan_quickly(self):
        key = rsa_4096()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        count = 4_900_000 // len(pem)
        self.write("many.pem", pem * count)
        ssh = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        self.write("many_ssh.pem", ssh * 200)
        start = time.perf_counter()
        report = scan_report(self.root)
        elapsed = time.perf_counter() - start
        print(f"E1: {count} PEM + 200 OpenSSH RSA-4096 private keys scanned in {elapsed:.2f} s")
        self.assertEqual(len(report.findings), count + 200)
        self.assertTrue(all(item.key_size_bits == 4096 for item in report.findings))
        self.assertLess(elapsed, 5.0)

    def test_e1_openssh_public_section_is_read(self):
        key = ed25519.Ed25519PrivateKey.generate()
        self.write(
            "id_ed25519",
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.OpenSSH,
                serialization.NoEncryption(),
            ),
        )
        (finding,) = scan_report(self.root).findings
        self.assertEqual((finding.algorithm, finding.evidence_kind), ("Ed25519", "openssh_key"))
