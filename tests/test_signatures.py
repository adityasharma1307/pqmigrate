import base64
import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from pqmigrate.report import render_json, render_text
from pqmigrate.rules import load_rules
from pqmigrate.scan import scan_report

FIXTURES = Path(__file__).parent / "fixtures" / "signatures"
SIGSTORE = "application/vnd.dev.sigstore.bundle.v0.3+json"


def certificate(key) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "signer-subject-secret")])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2027, 1, 1, tzinfo=timezone.utc))
        .sign(key, None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256())
    )


class SignatureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return path

    def found(self):
        report = scan_report(self.root)
        return {
            item.location.path: (item.algorithm, item.rule_id, item.confidence)
            for item in report.findings
            if item.evidence_kind == "signature_file"
        }, report

    def test_openpgp_and_ssh_signature_files(self):
        for path in FIXTURES.glob("*.*"):
            if path.suffix != ".md":
                shutil.copy(path, self.root / path.name)
        found, report = self.found()
        self.assertEqual(
            found,
            {
                "app-ed25519.tar.gz.sig": ("Ed25519", "artefact.ed25519.signature", "high"),
                "app-rsa.tar.gz.asc": ("RSA", "artefact.rsa.signature", "high"),
                "app-ssh-ecdsa.tar.gz.sig": ("ECDSA", "artefact.ecdsa.signature", "high"),
                "app-ssh-ed25519.tar.gz.sig": ("Ed25519", "artefact.ed25519.signature", "high"),
                "app-ssh-rsa.tar.gz.sig": ("RSA", "artefact.rsa.signature", "high"),
            },
        )
        # Signature files produce exactly one finding each and nothing else.
        self.assertEqual(len(report.findings), 5)
        for item in report.findings:
            self.assertEqual(item.lane, "forge_later")
            self.assertLessEqual(set(item.source_ids), load_rules().sources.keys())
        encoded = render_json(report) + render_text(report)
        for path in FIXTURES.glob("*.*"):
            if not path.read_bytes().isascii():
                continue
            for line in path.read_bytes().splitlines():
                if len(line) > 20 and not line.startswith(b"-----"):
                    self.assertNotIn(line.decode(), encoded)
        self.assertNotIn("example.invalid", encoded)

    def test_minisign_cosign_and_sigstore_bundles(self):
        signature = base64.b64encode(b"Ed" + b"\x01" * 8 + b"\x02" * 64).decode()
        self.write("tool.tar.gz.minisig", f"untrusted comment: comment-secret\n{signature}\n")
        key = ec.generate_private_key(ec.SECP256R1())
        der_signature = key.sign(b"artefact", ec.ECDSA(hashes.SHA256()))
        self.write("image.tar.sig", base64.b64encode(der_signature))
        raw = base64.b64encode(certificate(key).public_bytes(serialization.Encoding.DER)).decode()
        self.write(
            "app.sigstore.json",
            json.dumps(
                {
                    "mediaType": SIGSTORE,
                    "verificationMaterial": {"certificate": {"rawBytes": raw}},
                    "messageSignature": {"signature": "c2lnbmF0dXJlLXNlY3JldA=="},
                }
            ),
        )
        edkey = ed25519.Ed25519PrivateKey.generate()
        chain = base64.b64encode(certificate(edkey).public_bytes(serialization.Encoding.DER))
        self.write(
            "chain.sigstore",
            json.dumps(
                {
                    "mediaType": SIGSTORE.replace("v0.3", "v0.2"),
                    "verificationMaterial": {
                        "x509CertificateChain": {"certificates": [{"rawBytes": chain.decode()}]}
                    },
                }
            ),
        )
        pem = base64.b64encode(certificate(key).public_bytes(serialization.Encoding.PEM)).decode()
        self.write("legacy.bundle", json.dumps({"base64Signature": "c2ln", "cert": pem}))
        self.write(
            "model.bundle.json",
            json.dumps(
                {
                    "mediaType": SIGSTORE,
                    "dsseEnvelope": {
                        "payload": "cGF5bG9hZC1zZWNyZXQ=",
                        "signatures": [
                            {"sig": "AAAA", "keyid": "ed25519"},
                            {"sig": "AAAA", "keyid": "ml-dsa-87"},
                        ],
                    },
                }
            ),
        )
        self.write(
            "pq.sigstore.json",
            json.dumps(
                {
                    "mediaType": SIGSTORE,
                    "dsseEnvelope": {"signatures": [{"sig": "AAAA", "keyid": "ml-dsa-65"}]},
                }
            ),
        )
        found, report = self.found()
        self.assertEqual(
            found,
            {
                "tool.tar.gz.minisig": ("Ed25519", "artefact.ed25519.signature", "high"),
                "image.tar.sig": ("ECDSA", "artefact.ecdsa.signature", "medium"),
                "app.sigstore.json": ("ECDSA", "artefact.ecdsa.signature", "high"),
                "chain.sigstore": ("Ed25519", "artefact.ed25519.signature", "high"),
                "legacy.bundle": ("ECDSA", "artefact.ecdsa.signature", "high"),
                "model.bundle.json": ("Ed25519 + ML-DSA-87", "artefact.hybrid.signature", "low"),
                "pq.sigstore.json": ("ML-DSA-65", "artefact.ml-dsa.signature", "low"),
            },
        )
        statuses = {item.location.path: item.quantum_status for item in report.findings}
        self.assertEqual(statuses["model.bundle.json"], "hybrid")
        self.assertEqual(statuses["pq.sigstore.json"], "pq_safe")
        encoded = render_json(report) + render_text(report)
        for secret in ("comment-secret", "signer-subject-secret", "c2lnbmF0dXJl", "cGF5bG9hZC1z"):
            self.assertNotIn(secret, encoded)
        self.assertNotIn(raw[:40], encoded)

    def test_look_alikes_are_not_reported(self):
        cases = {
            "notes.sig": "Regards,\nA. Person\n",
            "key.asc": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQENBF\n-----END PGP PUBLIC KEY BLOCK-----\n",
            "empty.sig": "",
            "garbage.sig": bytes(range(256)),
            "short.asc": "-----BEGIN PGP SIGNATURE-----\n\n!!!!\n-----END PGP SIGNATURE-----\n",
            "bad.minisig": "untrusted comment: x\nnot-base64\n",
            "other.bundle": json.dumps({"name": "webpack bundle"}),
            "list.sigstore.json": "[1, 2, 3]",
            "broken.sigstore.json": "{",
            "deep.bundle": "[" * 100_000,
            "truncated.sig": "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n",
            "random-b64.sig": base64.b64encode(b"\x30\x05\x02\x01\x01\x02\x01").decode(),
            "app.signature.txt": "-----BEGIN PGP SIGNATURE-----\n",
        }
        for name, data in cases.items():
            self.write(name, data)
        found, report = self.found()
        self.assertEqual(found, {})
        self.assertEqual(report.findings, [])

    def test_unknown_openpgp_algorithm_is_not_guessed(self):
        packet = bytes([0xC2, 6, 4, 0x00, 99, 8, 0, 0])
        self.write("future.sig", packet)
        found, _ = self.found()
        self.assertEqual(found, {"future.sig": ("Unknown", "artefact.unknown.signature", "high")})
