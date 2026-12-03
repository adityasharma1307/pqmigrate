import json
import os
import re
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

from pqmigrate.model import Finding, Location
from pqmigrate.report.cbom import build_cbom, render_cbom
from pqmigrate.report.html import render_html
from pqmigrate.report.sarif import build_sarif, render_sarif
from pqmigrate.scan import scan_report
from pqmigrate.scan.result import ScanResult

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


HOSTILE_PATHS = (
    "<script>alert(1)</script>.py",
    '"><img src=x onerror=alert(1)>.pem',
    "bad\udcff.py",  # lone surrogate, as in a surrogateescape 0xFF byte
    "term\x1b[31mred\x07.py",
    "evil\u202egnp.py",
)


def _hostile_finding(path: str, index: int) -> Finding:
    return Finding(
        id=f"{index:064x}",
        rule_id="source.rsa.key",
        algorithm="RSA",
        family="key",
        lane=None,
        severity="medium",
        quantum_status="broken_by_shor",
        location=Location(path, 1),
        confidence="high",
        evidence_kind="source",
        fix="Identify how this key is used.",
        source_ids=("nist-ir-8547",),
    )


def _assert_valid_utf8_json(text: str, validator) -> dict:
    raw = text.encode("utf-8")
    assert b"\x1b" not in raw
    assert b"\x07" not in raw
    document = json.loads(raw)
    validator.validate(document)

    def walk(value):
        if isinstance(value, str):
            value.encode("utf-8")
            assert "\x1b" not in value
            assert "\x07" not in value
        elif isinstance(value, dict):
            for key, item in value.items():
                walk(key)
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(document)
    return document

    def test_cli_ingest_merges_cbom_findings(self):
        cbom = Path(__file__).parent / "fixtures" / "cbom" / "cbomkit-1.6.json"
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory).resolve()
            completed = subprocess.run(
                [sys.executable, "-m", "pqmigrate.cli", "scan", str(empty), "--format", "json"]
                + ["--ingest", str(cbom)],
                capture_output=True,
                check=True,
                text=True,
            )
        data = json.loads(completed.stdout)
        self.assertGreater(len(data["findings"]), 0)
        self.assertTrue(any(item["evidence_kind"] == "cbom" for item in data["findings"]))

    def test_cli_ingest_missing_file_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pqmigrate.cli",
                    "scan",
                    directory,
                    "--ingest",
                    "/no/such.cbom",
                ],
                capture_output=True,
            )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(b"ingest", completed.stderr.lower())


class HostileNameTests(unittest.TestCase):
    def setUp(self):
        self.result = ScanResult(
            [_hostile_finding(path, index) for index, path in enumerate(HOSTILE_PATHS)],
            5,
            {},
        )

    def test_cbom_is_valid_utf8_json_and_has_no_raw_escapes(self):
        document = _assert_valid_utf8_json(render_cbom(self.result), cbom_validator())
        locations = [
            item["evidence"]["occurrences"][0]["location"] for item in document["components"]
        ]
        self.assertEqual(
            locations,
            [
                "<script>alert(1)</script>.py",
                '"><img src=x onerror=alert(1)>.pem',
                "bad\\udcff.py",
                "term\\u001b[31mred\\u0007.py",
                "evil\\u202egnp.py",
            ],
        )

    def test_sarif_percent_encodes_uris_and_is_valid_utf8_json(self):
        document = _assert_valid_utf8_json(render_sarif(self.result), sarif_validator())
        uris = [
            item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for item in document["runs"][0]["results"]
        ]
        self.assertEqual(
            uris,
            [
                "%3Cscript%3Ealert%281%29%3C/script%3E.py",
                "%22%3E%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E.pem",
                "bad%FF.py",
                "term%1B%5B31mred%07.py",
                "evil%E2%80%AEgnp.py",
            ],
        )
        for uri in uris:
            self.assertNotIn("<", uri)
            self.assertNotIn(">", uri)

    def test_html_escapes_names_and_is_valid_utf8(self):
        output = render_html(self.result)
        output.encode("utf-8")
        self.assertNotIn("\x1b", output)
        self.assertNotIn("\x07", output)
        self.assertNotIn("\udcff", output)
        self.assertNotIn("\u202e", output)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;.py", output)
        self.assertIn("&quot;&gt;&lt;img src=x onerror=alert(1)&gt;.pem", output)
        self.assertIn("bad\\udcff.py", output)
        self.assertIn("term\\u001b[31mred\\u0007.py", output)
        self.assertIn("evil\\u202egnp.py", output)
        for name, value in re.findall(r'([a-z-]+)="([^"]*)"', output):
            if name == "href":
                self.assertTrue(value.startswith("https://"), value)
            self.assertNotIn("<", value)

    def test_scan_of_surrogateescape_file_names_when_the_os_allows_them(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            try:
                fd = os.open(
                    os.path.join(os.fsencode(root), b"bad\xff.py"),
                    os.O_CREAT | os.O_WRONLY | os.O_EXCL,
                    0o600,
                )
                os.write(fd, PYTHON_RSA.encode())
                os.close(fd)
            except (OSError, UnicodeError) as error:
                self.skipTest(f"this platform rejects non-UTF-8 names: {error}")
            result = scan_report(root)
        self.assertEqual(len(result.findings), 1)
        self.assertIn("\udcff", result.findings[0].location.path)
        _assert_valid_utf8_json(render_cbom(result), cbom_validator())
        document = _assert_valid_utf8_json(render_sarif(result), sarif_validator())
        uri = document["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        self.assertEqual(uri, "bad%FF.py")
        html = render_html(result)
        html.encode("utf-8")
        self.assertIn("bad\\udcff.py", html)


class EvidenceKindAndSkipTests(unittest.TestCase):
    def test_new_evidence_kinds_validate_in_cbom_and_sarif(self):
        findings = [
            _hostile_finding("keys/legacy.der", 1),
            _hostile_finding("release/pkg.sig", 2),
            _hostile_finding("imported.cdx.json", 3),
        ]
        findings[0] = Finding(
            **{**findings[0].__dict__, "evidence_kind": "der_key", "key_size_bits": 2048}
        )
        findings[1] = Finding(
            **{
                **findings[1].__dict__,
                "evidence_kind": "signature_file",
                "family": "signature",
                "algorithm": "RSA",
            }
        )
        findings[2] = Finding(**{**findings[2].__dict__, "evidence_kind": "cbom", "family": "kex"})
        result = ScanResult(findings, 3, {})
        cbom = _assert_valid_utf8_json(render_cbom(result), cbom_validator())
        by_kind = {}
        for component in cbom["components"]:
            props = {row["name"]: row["value"] for row in component["properties"]}
            by_kind[props["pqmigrate:evidence_kind"]] = component
        self.assertEqual(
            by_kind["der_key"]["cryptoProperties"]["relatedCryptoMaterialProperties"]["format"],
            "DER",
        )
        self.assertEqual(
            by_kind["signature_file"]["cryptoProperties"]["relatedCryptoMaterialProperties"][
                "type"
            ],
            "signature",
        )
        self.assertEqual(by_kind["cbom"]["cryptoProperties"]["assetType"], "algorithm")
        sarif = _assert_valid_utf8_json(render_sarif(result), sarif_validator())
        reported = {item["properties"]["evidence_kind"] for item in sarif["runs"][0]["results"]}
        self.assertEqual(reported, {"der_key", "signature_file", "cbom"})

    def test_skipped_paths_appear_in_cbom_sarif_and_html(self):
        finding = _hostile_finding("app.py", 0)
        result = ScanResult(
            [finding],
            1,
            {"oversized": 2, "symlink": 1},
            (
                ("big.bin", "oversized"),
                ("also.bin", "oversized"),
                ("link.py", "symlink"),
            ),
        )
        cbom = _assert_valid_utf8_json(render_cbom(result), cbom_validator())
        props = [(row["name"], row["value"]) for row in cbom["metadata"]["properties"]]
        self.assertIn(("pqmigrate:coverage_gaps", "2"), props)
        paths = [value for name, value in props if name == "pqmigrate:skipped-path"]
        self.assertEqual(
            paths, ["big.bin (oversized)", "also.bin (oversized)", "link.py (symlink)"]
        )
        sarif = _assert_valid_utf8_json(render_sarif(result), sarif_validator())
        run = sarif["runs"][0]
        self.assertEqual(
            [item["path"] for item in run["properties"]["coverage_gaps"]],
            ["big.bin", "also.bin"],
        )
        notes = run["invocations"][0]["toolExecutionNotifications"]
        self.assertEqual(len(notes), 2)
        self.assertIn("big.bin", notes[0]["message"]["text"])
        html = render_html(result)
        self.assertIn("big.bin", html)
        self.assertIn("coverage gap", html)
        self.assertIn("policy skip", html)
        self.assertIn("<tr><td>over 5 MB</td><td>2</td></tr>", html)
