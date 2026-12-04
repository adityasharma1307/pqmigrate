import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from pqmigrate import ingest
from pqmigrate.cli import cli
from pqmigrate.ingest import MAX_CBOM_BYTES, ingest_cbom, is_cbom
from pqmigrate.rules import load_rules

FIXTURES = Path(__file__).parent / "fixtures" / "cbom"


def summary(findings):
    return [
        (item.location.path, item.location.line, item.algorithm, item.family, item.quantum_status)
        for item in findings
    ]


class IngestTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, name, document):
        path = self.root / name
        data = document if isinstance(document, (bytes, str)) else json.dumps(document)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        return path

    def test_cyclonedx_1_6(self):
        findings = ingest_cbom(FIXTURES / "cbomkit-1.6.json")
        self.assertEqual(
            summary(findings),
            [
                ("cbomkit-1.6.json#alg-ecdsa", None, "ECDSA", "signature", "broken_by_shor"),
                ("cbomkit-1.6.json#key-ec-pub", None, "EC", "key", "broken_by_shor"),
                ("deploy/nginx.conf", 30, "ECDH", "kex", "broken_by_shor"),
                ("deploy/server.crt", None, "EC", "cert", "broken_by_shor"),
                ("src/main/java/App.java", 12, "RSA", "signature", "broken_by_shor"),
                ("src/main/java/Box.java", 3, "AES", "cipher", "weakened_by_grover"),
                ("src/main/java/Kem.java", 9, "ML-KEM", "kex", "pq_safe"),
                ("src/main/java/Signer.java", 40, "RSA", "signature", "broken_by_shor"),
                ("src/main/java/Tls.java", 7, "ECDH", "kex", "broken_by_shor"),
                ("src/main/java/Wrap.java", 21, "RSA", "cipher", "broken_by_shor"),
            ],
        )
        by_path = {item.location.path: item for item in findings}
        self.assertEqual(by_path["src/main/java/App.java"].key_size_bits, 2048)
        self.assertEqual(by_path["deploy/server.crt"].expires_at, "2030-01-02T00:00:00Z")
        self.assertEqual(by_path["src/main/java/Wrap.java"].lane, "harvest_now_decrypt_later")
        self.assertEqual(by_path["src/main/java/App.java"].lane, "forge_later")
        sources = load_rules().sources
        for item in findings:
            self.assertEqual(item.evidence_kind, "cbom")
            self.assertEqual(item.confidence, "medium")
            self.assertIsNone(item.location.snippet)
            self.assertTrue(item.rule_id.startswith("cbom."))
            self.assertTrue(item.source_ids)
            self.assertLessEqual(set(item.source_ids), sources.keys())
        self.assertEqual(len({item.id for item in findings}), len(findings))
        encoded = json.dumps([str(item) for item in findings])
        self.assertNotIn("KEY-MATERIAL-MUST-NOT-LEAK", encoded)
        self.assertNotIn("subject-must-not-leak", encoded)

    def test_cyclonedx_1_4_and_1_5(self):
        self.assertEqual(
            summary(ingest_cbom(FIXTURES / "cbomkit-1.4.json")),
            [
                ("app/crypto.py", 5, "RSA", "cipher", "broken_by_shor"),
                ("app/sign.py", 8, "Ed25519", "signature", "broken_by_shor"),
            ],
        )
        self.assertEqual(ingest_cbom(FIXTURES / "cbomkit-1.4.json")[0].key_size_bits, 3072)
        self.assertEqual(
            summary(ingest_cbom(FIXTURES / "pqaudit-1.5.json")),
            [
                ("lib/handshake.ts", 14, "X25519", "kex", "broken_by_shor"),
                ("lib/handshake.ts", 15, "X25519MLKEM768", "kex", "hybrid"),
                ("pqaudit-1.5.json#ML-DSA-65", None, "ML-DSA", "signature", "pq_safe"),
            ],
        )

    def test_missing_and_wrong_typed_fields_are_tolerated(self):
        findings = ingest_cbom(FIXTURES / "tolerant-1.6.json")
        self.assertEqual(
            summary(findings),
            [
                # The two ok.go occurrences (bad line values) are the same place, so one finding.
                ("ok.go", None, "ECDSA", "signature", "broken_by_shor"),
                (
                    "tolerant-1.6.json#RSA\x1b[31m-terminal-escape",
                    None,
                    "RSA",
                    "key",
                    "broken_by_shor",
                ),
                ("tolerant-1.6.json#cert", None, "Unknown", "cert", "unknown"),
            ],
        )
        self.assertIsNone(findings[-1].expires_at)
        self.assertEqual(
            ingest_cbom(self.write("empty.json", {"bomFormat": "CycloneDX", "specVersion": "1.6"})),
            [],
        )

    def test_rejects_non_cbom_bad_versions_and_bad_json(self):
        cases = {
            "list.json": [],
            "spdx.json": {"spdxVersion": "SPDX-2.3"},
            "old.json": {"bomFormat": "CycloneDX", "specVersion": "1.3"},
            "new.json": {"bomFormat": "CycloneDX", "specVersion": "2.0"},
            "broken.json": '{"bomFormat": "CycloneDX", ',
            "binary.json": b"\xff\xfe\x00garbage",
            "nan.json": '{"bomFormat": "CycloneDX", "specVersion": "1.6", "x": NaN',
        }
        for name, document in cases.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                ingest_cbom(self.write(name, document))

    def test_size_depth_and_component_caps(self):
        big = self.write("big.json", b" " * (MAX_CBOM_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "8 MB"):
            ingest_cbom(big)
        deep = self.write(
            "deep.json", '{"bomFormat": "CycloneDX", "x": ' + "[" * 200_000 + "]" * 200_000 + "}"
        )
        with self.assertRaises(ValueError):
            ingest_cbom(deep)
        nested = {
            "type": "cryptographic-asset",
            "name": "ECDH",
            "cryptoProperties": {"assetType": "algorithm"},
        }
        for _ in range(60):
            nested = {"type": "library", "name": "wrap", "components": [nested]}
        document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [nested]}
        self.assertEqual(ingest_cbom(self.write("nested.json", document)), [])
        many = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": "x"}] * 11,
        }
        with (
            patch.object(ingest, "MAX_COMPONENTS", 10),
            self.assertRaisesRegex(ValueError, "components"),
        ):
            ingest_cbom(self.write("many.json", many))

    def test_file_content_is_never_executed(self):
        marker = self.root / "executed"
        document = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "cryptographic-asset",
                    "name": f"__import__('pathlib').Path({str(marker)!r}).touch()",
                    "cryptoProperties": {"assetType": "algorithm"},
                }
            ],
        }
        self.assertEqual(ingest_cbom(self.write("code.json", document)), [])
        self.assertFalse(marker.exists())

    def test_is_cbom_and_plan_route(self):
        self.assertTrue(is_cbom(FIXTURES / "cbomkit-1.6.json"))
        self.assertFalse(is_cbom(self.write("package.json", {"name": "x"})))
        self.assertFalse(is_cbom(self.root))
        runner = CliRunner()
        result = runner.invoke(
            cli, ["plan", str(FIXTURES / "cbomkit-1.6.json"), "--format", "json"]
        )
        self.assertEqual(result.exit_code, 0, result.output)
        data = json.loads(result.output)
        self.assertEqual(data["total_findings"], 10)
        self.assertEqual(data["sections"][0]["key"], "harvest_now_decrypt_later")
        self.assertNotIn("KEY-MATERIAL-MUST-NOT-LEAK", result.output)
        bad = self.write("bad.json", {"bomFormat": "CycloneDX", "specVersion": "9.9"})
        result = runner.invoke(cli, ["plan", str(bad)])
        self.assertEqual(result.exit_code, 1)
        self.assertIn("Unsupported CycloneDX specVersion", result.output)


class EncodingTests(unittest.TestCase):
    """A CBOM saved as UTF-16 (for example by PowerShell) is ingested, not skipped."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.text = (FIXTURES / "cbomkit-1.4.json").read_text(encoding="utf-8")
        self.expected = summary(ingest_cbom(FIXTURES / "cbomkit-1.4.json"))

    def test_utf16_utf32_and_utf8_sig_are_ingested(self):
        encodings = {
            "utf-16": self.text.encode("utf-16"),
            "utf-16-le-bom": b"\xff\xfe" + self.text.encode("utf-16-le"),
            "utf-16-be-bom": b"\xfe\xff" + self.text.encode("utf-16-be"),
            "utf-16-le-nobom": self.text.encode("utf-16-le"),
            "utf-16-be-nobom": self.text.encode("utf-16-be"),
            "utf-32": self.text.encode("utf-32"),
            "utf-8-sig": self.text.encode("utf-8-sig"),
        }
        for name, data in encodings.items():
            path = self.root / f"{name}.json"
            path.write_bytes(data)
            with self.subTest(encoding=name):
                self.assertTrue(is_cbom(path))
                self.assertEqual(summary(ingest_cbom(path)), self.expected)

    def test_plan_routes_utf16_cbom(self):
        path = self.root / "windows.cbom.json"
        path.write_bytes(self.text.encode("utf-16"))
        result = CliRunner().invoke(cli, ["plan", str(path), "--format", "json"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(json.loads(result.output)["total_findings"], len(self.expected))

    def test_undecodable_cbom_fails_clearly(self):
        path = self.root / "bad.json"
        path.write_bytes(b"\xff\xfe" + b"\x00\xd8" * 10)  # BOM, then lone surrogates
        with self.assertRaisesRegex(ValueError, "not valid JSON"):
            ingest_cbom(path)
        path.write_bytes(b'{"bomFormat": "CycloneDX"}'.decode().encode("latin-1") + b"\xe9")
        with self.assertRaises(ValueError):
            ingest_cbom(path)
