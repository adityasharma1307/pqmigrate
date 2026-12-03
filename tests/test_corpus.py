import tempfile
import unittest
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from pqmigrate.rules import load_rules
from pqmigrate.scan import scan

CORPUS = yaml.safe_load(
    (Path(__file__).parent / "fixtures" / "corpus.yaml").read_text(encoding="utf-8")
)


@lru_cache(maxsize=1)
def assets() -> dict[str, bytes]:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ssh_key = ed25519.Ed25519PrivateKey.generate()
    pem = serialization.Encoding.PEM
    no_password = serialization.NoEncryption()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "certificate-subject-secret")])
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    end = datetime(2030, 1, 2, tzinfo=timezone.utc)

    def certificate(public_key, serial):
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(public_key)
            .serial_number(serial)
            .not_valid_before(start)
            .not_valid_after(end)
            .sign(rsa_key, hashes.SHA256())
        )

    ssh_public = ssh_key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    return {
        "rsa_private": rsa_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, no_password),
        "ec_public": ec_key.public_key().public_bytes(
            pem, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        "ssh_public": ssh_public,
        "ssh_private": ssh_key.private_bytes(pem, serialization.PrivateFormat.OpenSSH, no_password),
        "ssh_authorized": (
            b'command="echo option-secret",no-pty ' + ssh_public + ' comment-secret café "'.encode()
        ),
        "cert_pem": certificate(rsa_key.public_key(), 1).public_bytes(pem),
        "cert_der": certificate(ec_key.public_key(), 2).public_bytes(serialization.Encoding.DER),
        "encrypted_private": rsa_key.private_bytes(
            pem,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"fixture-password"),
        ),
    }


def _scan_fixture(case, directory: str):
    root = Path(directory).resolve()
    path = root / case["path"]
    content = assets()[case["asset"]] if "asset" in case else case["content"].encode()
    path.write_bytes(content)
    return scan(root)


class CorpusTests(unittest.TestCase):
    def test_all_positive_findings(self):
        sources = load_rules().sources
        self.assertGreaterEqual(len(CORPUS["positive"]), 60)
        for case in CORPUS["positive"]:
            with self.subTest(case=case["id"]), tempfile.TemporaryDirectory() as directory:
                findings = _scan_fixture(case, directory)
                self.assertEqual(len(findings), len(case["findings"]))
                self.assertEqual(len({finding.id for finding in findings}), len(findings))
                for actual, expected in zip(findings, case["findings"]):
                    self.assertEqual(actual.location.path, case["path"])
                    self.assertIsNone(actual.location.snippet)
                    self.assertEqual(actual.rule_id, expected["rule_id"])
                    self.assertEqual(actual.location.line, expected["line"])
                    self.assertEqual(actual.key_size_bits, expected.get("key_size_bits"))
                    self.assertEqual(actual.expires_at, expected.get("expires_at"))
                    if "quantum_status" in expected:
                        self.assertEqual(actual.quantum_status, expected["quantum_status"])
                    self.assertTrue(actual.source_ids)
                    self.assertLessEqual(set(actual.source_ids), sources.keys())

    def test_benign_gate(self):
        benign = CORPUS["benign"]
        self.assertGreaterEqual(len(benign), 40)
        false_positive_cases = []
        false_positive_findings = 0
        for case in benign:
            with tempfile.TemporaryDirectory() as directory:
                self.assertEqual(case["findings"], [])
                if findings := _scan_fixture(case, directory):
                    false_positive_cases.append(case["id"])
                    false_positive_findings += len(findings)
        true_positives = sum(len(case["findings"]) for case in CORPUS["positive"])
        precision = true_positives / (true_positives + false_positive_findings)
        benign_pass_rate = 1 - len(false_positive_cases) / len(benign)
        print(
            f"Corpus: {len(CORPUS['positive'])} positive cases ({true_positives} findings); "
            f"{len(benign)} benign cases; {len(false_positive_cases)} false-positive cases "
            f"({false_positive_findings} findings); precision {precision:.2%}; "
            f"benign pass rate {benign_pass_rate:.2%}."
        )
        self.assertGreaterEqual(precision, 0.95)
        self.assertGreaterEqual(benign_pass_rate, 0.95, false_positive_cases)
