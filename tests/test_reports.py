import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from jsonschema import Draft4Validator, Draft7Validator
from referencing import Registry, Resource

from pqmigrate.report.cbom import build_cbom
from pqmigrate.report.sarif import build_sarif
from pqmigrate.scan import scan_report

SCHEMAS = Path(__file__).parent / "schemas"
SUBJECT = "report-subject-secret"
PYTHON_RSA = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
)
PYTHON_ECDH = (
    "from cryptography.hazmat.primitives.asymmetric import ec\n"
    "shared = private_key.exchange(ec.ECDH(), peer_public_key)\n"
)


def _schema(name: str) -> dict:
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))


def cbom_validator() -> Draft7Validator:
    bom = _schema("bom-1.6.schema.json")
    resources = [
        (schema["$id"], Resource.from_contents(schema))
        for schema in (bom, _schema("spdx.schema.json"), _schema("jsf-0.82.schema.json"))
    ]
    return Draft7Validator(bom, registry=Registry().with_resources(resources))


def sarif_validator() -> Draft4Validator:
    return Draft4Validator(_schema("sarif-schema-2.1.0.json"))


def write_tree(root: Path) -> dict[str, bytes]:
    """Write source, a key, and a certificate; return the secret bytes that must not leak."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, SUBJECT)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(ec_key.public_key())
        .serial_number(7)
        .not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
        .not_valid_after(datetime(2030, 1, 2, tzinfo=timezone.utc))
        .sign(key, hashes.SHA256())
    )
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    (root / "src").mkdir()
    (root / "tests").mkdir()
    (root / "src" / "app.py").write_text(PYTHON_RSA, encoding="utf-8")
    (root / "tests" / "test_kex.py").write_text(PYTHON_ECDH, encoding="utf-8")
    (root / "deploy.key").write_bytes(private)
    (root / "server.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    (root / "big.bin").write_bytes(b"\0" * (5 * 1024 * 1024 + 1))
    body = b"".join(private.splitlines()[1:-1])
    return {"key_body": body[:64], "key_tail": body[-64:], "subject": SUBJECT.encode()}


class ReportFormatTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name).resolve()
        cls.secrets = write_tree(cls.root)
        cls.result = scan_report(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def assert_no_secrets(self, output: str):
        for value in self.secrets.values():
            self.assertNotIn(value.decode(), output)

    def test_fixture_tree_has_every_evidence_kind(self):
        kinds = {item.family for item in self.result.findings}
        self.assertLessEqual({"key", "cert", "kex"}, kinds)
        self.assertEqual(self.result.skip_reasons.get("oversized"), 1)

    def test_cbom_validates_against_cyclonedx_1_6(self):
        document = build_cbom(self.result)
        cbom_validator().validate(document)
        self.assertEqual(len(document["components"]), len(self.result.findings))
        by_name = {}
        for component in document["components"]:
            self.assertEqual(component["type"], "cryptographic-asset")
            self.assertTrue(component["evidence"]["occurrences"][0]["location"])
            by_name.setdefault(component["cryptoProperties"]["assetType"], []).append(component)
        self.assertIn("certificate", by_name)
        self.assertIn("related-crypto-material", by_name)
        certificate = by_name["certificate"][0]["cryptoProperties"]["certificateProperties"]
        self.assertEqual(certificate["notValidAfter"], "2030-01-02T00:00:00Z")
        self.assertNotIn("subjectName", certificate)
        key = by_name["related-crypto-material"][0]["cryptoProperties"]
        self.assertEqual(key["relatedCryptoMaterialProperties"], {"type": "key", "size": 2048})
        self.assert_no_secrets(json.dumps(document))
        skipped = {item["name"]: item["value"] for item in document["metadata"]["properties"]}
        self.assertEqual(skipped["pqmigrate:skipped:oversized"], "1")

    def test_sarif_validates_against_2_1_0(self):
        document = build_sarif(self.result)
        sarif_validator().validate(document)
        run = document["runs"][0]
        self.assertEqual(len(run["results"]), len(self.result.findings))
        rule_ids = [rule["id"] for rule in run["tool"]["driver"]["rules"]]
        self.assertEqual(len(rule_ids), len(set(rule_ids)))
        for result in run["results"]:
            self.assertEqual(rule_ids[result["ruleIndex"]], result["ruleId"])
            location = result["locations"][0]["physicalLocation"]
            self.assertFalse(location["artifactLocation"]["uri"].startswith("/"))
            self.assertGreaterEqual(location["region"]["startLine"], 1)
        uris = {
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run["results"]
        }
        self.assertIn("src/app.py", uris)
        self.assert_no_secrets(json.dumps(document))

    def test_empty_scan_is_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            result = scan_report(Path(directory).resolve())
        cbom_validator().validate(build_cbom(result))
        sarif_validator().validate(build_sarif(result))

    def test_unusual_paths_stay_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "dir with space").mkdir()
            (root / "dir with space" / "café #1%.py").write_text(PYTHON_RSA, encoding="utf-8")
            result = scan_report(root)
        sarif = build_sarif(result)
        sarif_validator().validate(sarif)
        cbom_validator().validate(build_cbom(result))
        uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(
            uri["artifactLocation"]["uri"], "dir%20with%20space/caf%C3%A9%20%231%25.py"
        )

    def test_cli_formats_and_output_file(self):
        for output_format, validator in (("cbom", cbom_validator()), ("sarif", sarif_validator())):
            with self.subTest(output_format), tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / f"report.{output_format}.json"
                completed = subprocess.run(
                    [sys.executable, "-m", "pqmigrate.cli", "scan", str(self.root)]
                    + ["--format", output_format, "--output", str(target)],
                    capture_output=True,
                    check=True,
                )
                self.assertEqual(completed.stdout, b"")
                validator.validate(json.loads(target.read_text(encoding="utf-8")))
