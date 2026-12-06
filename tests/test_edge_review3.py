"""Regression tests for the third edge review (E20-E29)."""

import base64
import datetime as dt
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from jsonschema import Draft4Validator, Draft7Validator
from referencing import Registry, Resource

from pqmigrate import cli_sign
from pqmigrate.cli import cli
from pqmigrate.ingest import read_cbom
from pqmigrate.report import render_text
from pqmigrate.report.cbom import build_cbom, render_cbom
from pqmigrate.report.html import render_html
from pqmigrate.report.sarif import render_sarif
from pqmigrate.scan import scan_report

REAL_PYTHON = sys.executable
SCHEMAS = Path(__file__).parent / "schemas"


def _schema(name: str) -> dict:
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))


def valid_cbom(text: str) -> dict:
    bom = _schema("bom-1.6.schema.json")
    resources = [
        (schema["$id"], Resource.from_contents(schema))
        for schema in (bom, _schema("spdx.schema.json"), _schema("jsf-0.82.schema.json"))
    ]
    document = json.loads(text)
    Draft7Validator(bom, registry=Registry().with_resources(resources)).validate(document)
    return document


def valid_sarif(text: str) -> dict:
    document = json.loads(text)
    Draft4Validator(_schema("sarif-schema-2.1.0.json")).validate(document)
    return document


PYTHON_RSA = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
)


def certificate_der() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bundle")])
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


def pem_private_key() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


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


class RustGlobCostTests(TemporaryRoot):
    def rule_lines(self):
        return [(item.rule_id, item.location.line) for item in scan_report(self.root).findings]

    def test_many_globs_and_many_calls_scan_in_linear_time(self):
        globs = "".join(f"use openssl::m{index}::*;\n" for index in range(6000))
        calls = "Rsa::generate(1); " * 6000
        self.write("src/lib.rs", f"{globs}use openssl::rsa::*;\nfn f() {{ {calls}}}\n")
        started = time.perf_counter()
        findings = scan_report(self.root).findings
        elapsed = time.perf_counter() - started
        # E30: 50 per rule in a file are listed and the other 5,950 counted.
        self.assertEqual(len(findings), 50)
        self.assertEqual(scan_report(self.root).findings_not_shown, 5950)
        self.assertEqual({item.rule_id for item in findings}, {"source.rsa.key"})
        # 6,000 globs x 6,000 calls took about 6 s when each call tried every glob.
        self.assertLess(elapsed, 3.0)

    def test_a_glob_reaches_only_names_under_it(self):
        self.write(
            "src/lib.rs",
            "use openssl::rsa::*;\nfn f() { Rsa::generate(1); }\n"
            "fn g() { RsaPrivateKey::new(); }\n",
        )
        self.assertEqual(self.rule_lines(), [("source.rsa.key", 2)])

    def test_a_glob_reaches_a_nested_path(self):
        self.write("src/lib.rs", "use openssl::*;\nfn f() { rsa::Rsa::generate(1); }\n")
        self.assertEqual(self.rule_lines(), [("source.rsa.key", 2)])

    def test_a_crate_local_glob_reaches_nothing(self):
        self.write("src/lib.rs", "use crate::*;\nfn f() { Rsa::generate(1); }\n")
        self.assertEqual(self.rule_lines(), [])


def plant_qknot(directory: Path) -> Path:
    """An executable `qknot` that only records that it ran (writes RAN beside itself)."""
    directory.mkdir(parents=True, exist_ok=True)
    command = directory / "qknot"
    marker = str(directory / "RAN")
    command.write_text(
        f"#!{REAL_PYTHON}\nimport pathlib\npathlib.Path({marker!r}).write_text('x')\n",
        encoding="utf-8",
    )
    command.chmod(0o755)
    return command


@unittest.skipIf(os.name == "nt", "POSIX launchers")
class QknotNotFromPathTests(TemporaryRoot):
    """E22: without --qknot, PATH is never searched, so a checkout with no .git (a release
    tarball, a CI workspace) cannot get its own bin/qknot or node_modules/.bin/qknot run."""

    def setUp(self):
        super().setUp()
        self.repo = self.root / "repo"
        self.artefact = self.write("repo/dist/app.tar.gz", b"release")
        (self.repo / "packages" / "x").mkdir(parents=True)
        self.outside = self.root / "home"
        self.outside.mkdir()
        self.pybin = self.root / "pybin"
        for patcher in (
            mock.patch.object(cli_sign.sys, "executable", str(self.pybin / "python")),
            mock.patch.object(cli_sign, "_scripts_directory", lambda: None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(os.chdir, Path.cwd())

    def sign(self, path_entries, cwd, *extra):
        os.chdir(cwd)
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(map(str, path_entries))}):
            return CliRunner().invoke(cli, ["sign", str(self.artefact), *extra])

    def test_planted_commands_in_a_checkout_without_git_never_run(self):
        self.assertFalse((self.repo / ".git").exists())
        npm = plant_qknot(self.repo / "node_modules" / ".bin")
        repo_bin = plant_qknot(self.repo / "bin")
        cases = [
            (npm.parent, self.repo / "packages" / "x"),
            (repo_bin.parent, self.repo / "dist"),
            (repo_bin.parent, self.outside),
        ]
        for entry, cwd in cases:
            with self.subTest(path=entry, cwd=cwd):
                result = self.sign([entry, "/usr/bin", "/bin"], cwd)
                self.assertEqual(result.exit_code, 1, result.output)
                self.assertIn("does not search PATH", result.output)
                self.assertIn("--qknot /path/to/qknot", result.output)
        self.assertFalse(list(self.root.rglob("RAN")))

    def test_explicit_qknot_still_runs(self):
        chosen = plant_qknot(self.root / "tools")
        result = self.sign([], self.outside, "--qknot", str(chosen))
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue((chosen.parent / "RAN").exists())

    def test_qknot_beside_the_interpreter_still_runs(self):
        planted = plant_qknot(self.repo / "bin")
        own = plant_qknot(self.pybin)
        result = self.sign([planted.parent], self.repo / "dist")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue((own.parent / "RAN").exists())
        self.assertFalse((planted.parent / "RAN").exists())


class PathKindBelowRootTests(TemporaryRoot):
    """E20: path kind comes from the path below the scan root, never from its parents,
    and the number of findings lowered to info is reported."""

    def scan(self, root, *extra):
        return CliRunner().invoke(cli, ["scan", str(root), "--fail-on", "low", *extra])

    def test_a_repository_inside_a_directory_named_tests_keeps_its_severity(self):
        for parent in ("tests", "spec", "fixtures"):
            repo = self.root / parent / "repo"
            self.write(f"{parent}/repo/server.pem", pem_private_key())
            self.write(f"{parent}/repo/app.py", PYTHON_RSA)
            with self.subTest(parent=parent):
                result = scan_report(repo)
                self.assertEqual({item.path_kind for item in result.findings}, {"product"})
                self.assertNotIn("info", {item.severity for item in result.findings})
                self.assertEqual(result.downgraded_in_tests, 0)
                self.assertEqual(self.scan(repo).exit_code, 1)

    def test_a_repository_named_spec_keeps_its_severity(self):
        repo = self.root / "spec" / "spec"
        self.write("spec/spec/src/server.pem", pem_private_key())
        result = scan_report(repo)
        self.assertEqual([item.severity for item in result.findings], ["medium"])
        self.assertEqual(self.scan(repo).exit_code, 1)

    def test_an_api_call_in_a_test_named_file_keeps_its_severity(self):
        self.write("src/test_x.py", PYTHON_RSA)
        result = scan_report(self.root)
        self.assertEqual(
            [(item.path_kind, item.severity) for item in result.findings], [("test", "medium")]
        )
        self.assertEqual(result.downgraded_in_tests, 0)
        output = self.scan(self.root)
        self.assertEqual(output.exit_code, 1)
        self.assertIn("1 finding.", output.output)

    def test_a_key_under_tests_below_the_root_is_lowered_and_counted(self):
        self.write("tests/server.pem", pem_private_key())
        self.write("tests/fixtures/client.pem", pem_private_key())
        self.write("app.py", PYTHON_RSA)
        result = scan_report(self.root)
        lowered = {(item.location.path, item.severity) for item in result.findings}
        self.assertEqual(
            lowered,
            {
                ("app.py", "medium"),
                ("tests/server.pem", "info"),
                ("tests/fixtures/client.pem", "info"),
            },
        )
        self.assertEqual(result.downgraded_in_tests, 2)
        text = self.scan(self.root).output
        self.assertIn(
            "3 findings (2 static test keys or certificates under tests or fixtures lowered "
            "to info).",
            text,
        )
        summary = json.loads(self.scan(self.root, "--format", "json").output)["summary"]
        self.assertEqual(summary["downgraded_in_tests"], 2)
        sarif = json.loads(self.scan(self.root, "--format", "sarif").output)
        self.assertEqual(sarif["runs"][0]["properties"]["downgraded_in_tests"], 2)

    def test_ingested_keys_under_tests_are_counted(self):
        self.write("tree/tests/server.pem", pem_private_key())
        cbom = self.root / "out.cdx.json"
        made = CliRunner().invoke(
            cli, ["scan", str(self.root / "tree"), "--format", "cbom", "--output", str(cbom)]
        )
        self.assertEqual(made.exit_code, 0, made.output)
        (self.root / "empty").mkdir()
        result = CliRunner().invoke(
            cli, ["scan", str(self.root / "empty"), "--ingest", str(cbom), "--format", "json"]
        )
        report = json.loads(result.output)
        self.assertEqual([item["severity"] for item in report["findings"]], ["info"])
        self.assertEqual(report["summary"]["downgraded_in_tests"], 1)

    def test_nothing_lowered_adds_no_summary_key(self):
        self.write("app.py", PYTHON_RSA)
        summary = json.loads(self.scan(self.root, "--format", "json").output)["summary"]
        self.assertNotIn("downgraded_in_tests", summary)


class CoverageNotesInEveryFormatTests(TemporaryRoot):
    """E25: archives not unpacked and ignored directories appear in SARIF, HTML and CBOM,
    archives are not counted as scanned, and ingest never reads the notes back."""

    ARCHIVES = ["dist/app.jar", "dist/bundle.whl", "dist/bundle.zip"]

    def setUp(self):
        super().setUp()
        for name in self.ARCHIVES:
            self.write(name, b"PK\x03\x04" + bytes(40))
        self.write("src/node_modules/hidden.py", PYTHON_RSA)
        self.write("src/main.py", "print('hi')\n")

    def test_archives_are_not_counted_as_scanned(self):
        report = scan_report(self.root)
        self.assertEqual(report.scanned_files, 1)
        self.assertEqual(sorted(report.archives), self.ARCHIVES)
        self.assertTrue(render_text(report).startswith("Scanned 1 file, skipped 1"))

    def test_sarif_lists_the_notes_in_run_properties_and_a_notification(self):
        run = valid_sarif(render_sarif(scan_report(self.root)))["runs"][0]
        notes = run["properties"]["coverage_notes"]
        self.assertEqual(sorted(notes["archives_not_unpacked"]), self.ARCHIVES)
        self.assertEqual(notes["ignored_directories"], ["src/node_modules"])
        self.assertIs(notes["fails_fail_on"], False)
        messages = [
            (item["level"], item["message"]["text"])
            for item in run["invocations"][0]["toolExecutionNotifications"]
        ]
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0][0], "note")
        self.assertIn(
            "1 ignored directory (node_modules) and 3 archives not unpacked", messages[0][1]
        )

    def test_html_lists_the_notes(self):
        html = render_html(scan_report(self.root))
        self.assertIn("<h2>Not looked inside</h2>", html)
        for path in [*self.ARCHIVES, "src/node_modules"]:
            self.assertIn(path, html)

    def test_cbom_metadata_lists_the_notes(self):
        document = valid_cbom(render_cbom(scan_report(self.root)))
        properties = [(row["name"], row["value"]) for row in document["metadata"]["properties"]]
        self.assertIn(("pqmigrate:archives_not_unpacked", "3"), properties)
        self.assertIn(("pqmigrate:ignored_directories", "1"), properties)
        listed = sorted(
            value for name, value in properties if name == "pqmigrate:archive-not-unpacked"
        )
        self.assertEqual(listed, self.ARCHIVES)

    def test_no_notification_or_html_section_without_notes(self):
        self.write("other/main.py", "print('hi')\n")
        report = scan_report(self.root / "other")
        run = valid_sarif(render_sarif(report))["runs"][0]
        self.assertEqual(run["invocations"][0]["toolExecutionNotifications"], [])
        self.assertNotIn("Not looked inside", render_html(report))

    def test_ingest_does_not_read_the_notes_back(self):
        self.write("src/server.pem", pem_private_key())
        document = valid_cbom(render_cbom(scan_report(self.root)))
        honest = self.write("honest.cdx.json", json.dumps(document))
        document["metadata"]["properties"] = [
            {"name": "pqmigrate:archives_not_unpacked", "value": "0"},
            {"name": "pqmigrate:fails_fail_on", "value": "true"},
            {"name": "pqmigrate:severity", "value": "info"},
            {"name": "pqmigrate:archive-not-unpacked", "value": "src/server.pem"},
        ]
        forged = self.write("forged.cdx.json", json.dumps(document))
        self.assertEqual(read_cbom(forged), read_cbom(honest))
        self.assertEqual([item.severity for item in read_cbom(forged).findings], ["medium"])


@unittest.skipIf(os.name == "nt", "creating symlinks needs privileges on Windows")
class OutputThroughLinkedDirectoryTests(TemporaryRoot):
    """E23: --output refuses a path whose directory is reached through a symbolic link."""

    def setUp(self):
        super().setUp()
        self.write("tree/app.py", PYTHON_RSA)
        self.target = self.root / "elsewhere"
        self.target.mkdir()
        (self.root / "tree" / "reports").symlink_to(self.target, target_is_directory=True)
        self.addCleanup(os.chdir, Path.cwd())

    def scan(self, output):
        return CliRunner().invoke(
            cli, ["scan", str(self.root / "tree"), "--format", "sarif", "--output", output]
        )

    def test_a_linked_parent_directory_is_refused(self):
        os.chdir(self.root / "tree")
        for output in (
            str(self.root / "tree" / "reports" / "r.sarif"),
            "reports/r.sarif",
            "reports/deeper/../r.sarif",
        ):
            with self.subTest(output=output):
                result = self.scan(output)
                self.assertEqual(result.exit_code, 1, result.output)
                # Since E31 a `..` path is refused before the link check, with its own reason.
                self.assertRegex(result.output, r"symbolic link|'\.\.' component")
        self.assertEqual(list(self.target.iterdir()), [])

    def test_a_link_higher_up_is_refused(self):
        (self.target / "sub").mkdir()
        result = self.scan(str(self.root / "tree" / "reports" / "sub" / "r.sarif"))
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertEqual(list((self.target / "sub").iterdir()), [])

    def test_a_real_directory_is_written(self):
        (self.root / "tree" / "out").mkdir()
        result = self.scan(str(self.root / "tree" / "out" / "r.sarif"))
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue((self.root / "tree" / "out" / "r.sarif").is_file())


class BundleWithOneBadCertificateTests(TemporaryRoot):
    """E24: one unreadable certificate in a PEM bundle no longer hides the others."""

    def test_good_certificates_are_kept_and_the_bad_one_is_a_gap(self):
        good = certificate_der()
        bad = certificate_der().replace(b"\xa0\x03\x02\x01\x02", b"\xa0\x03\x02\x01\x05", 1)
        bundle = pem("CERTIFICATE", good) + pem("CERTIFICATE", bad) + pem("CERTIFICATE", good)
        self.write("bundle.pem", bundle)
        report = scan_report(self.root)
        self.assertEqual(
            [(item.rule_id, item.location.line) for item in report.findings],
            [
                ("asset.ec.cert", 1),
                ("asset.ec.cert", bundle.count(b"\n", 0, bundle.rindex(b"-----BEGIN")) + 1),
            ],
        )
        self.assertEqual(report.coverage_gaps, (("bundle.pem", "analysis_error:InvalidVersion"),))
        self.assertEqual(report.scanned_files, 0)
        result = CliRunner().invoke(cli, ["scan", str(self.root), "--fail-on", "high"])
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn("could not be analysed (InvalidVersion)", result.output)


class DamagedCertificateTests(TemporaryRoot):
    """E29: truncated or bad-length certificate data is a coverage gap, not silence."""

    def gaps(self):
        report = scan_report(self.root)
        return report.findings, dict(report.coverage_gaps)

    def test_truncated_and_bad_length_pem_certificates_are_gaps(self):
        der = certificate_der()
        negative = der[:1] + b"\x84\xff\xff\xff\xff" + der[4:]
        indefinite = der[:1] + b"\x80" + der[4:]
        for name, data in (
            ("truncated.crt", der[:-40]),
            ("negative.crt", negative),
            ("indefinite.crt", indefinite),
        ):
            self.write(f"pem/{name}", pem("CERTIFICATE", data))
        findings, gaps = self.gaps()
        self.assertEqual(findings, [])
        self.assertEqual(
            gaps,
            {
                "pem/truncated.crt": "analysis_error:ValueError",
                "pem/negative.crt": "analysis_error:ValueError",
                "pem/indefinite.crt": "analysis_error:ValueError",
            },
        )

    def test_a_truncated_der_certificate_file_is_a_gap(self):
        self.write("server.crt", certificate_der()[:-40])
        self.assertEqual(self.gaps()[1], {"server.crt": "analysis_error:ValueError"})

    def test_a_truncated_certificate_keeps_the_good_one_beside_it(self):
        good = certificate_der()
        self.write("bundle.pem", pem("CERTIFICATE", good) + pem("CERTIFICATE", good[:-40]))
        findings, gaps = self.gaps()
        self.assertEqual([item.location.line for item in findings], [1])
        self.assertEqual(gaps, {"bundle.pem": "analysis_error:ValueError"})

    def test_placeholders_and_other_der_files_stay_quiet(self):
        self.write(
            "README.md",
            "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n"
            "-----BEGIN CERTIFICATE-----\n<your certificate here>\n-----END CERTIFICATE-----\n",
        )
        self.write("crl.der", b"\x30\x82\x01\x00" + bytes(40))
        self.assertEqual(self.gaps(), ([], {}))


class ScanPlusIngestOfTheSameTreeTests(TemporaryRoot):
    """E26: scanning a tree together with its own CBOM gives unique bom-refs."""

    def test_own_findings_are_not_repeated(self):
        self.write("tree/app.py", PYTHON_RSA)
        self.write("tree/tests/server.pem", pem_private_key())
        cbom = self.root / "tree" / "pqmigrate.cdx.json"
        tree = str(self.root / "tree")
        made = CliRunner().invoke(cli, ["scan", tree, "--format", "cbom", "--output", str(cbom)])
        self.assertEqual(made.exit_code, 0, made.output)
        alone = json.loads(CliRunner().invoke(cli, ["scan", tree, "--format", "json"]).output)
        result = CliRunner().invoke(cli, ["scan", tree, "--ingest", str(cbom), "--format", "cbom"])
        document = valid_cbom(result.output)
        refs = [item["bom-ref"] for item in document["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        self.assertEqual(len(refs), len(alone["findings"]))
        merged = json.loads(
            CliRunner()
            .invoke(cli, ["scan", tree, "--ingest", str(cbom), "--format", "json"])
            .output
        )
        self.assertEqual(merged["findings"], alone["findings"])
        self.assertEqual(merged["summary"]["downgraded_in_tests"], 1)

    def test_a_repeated_finding_gets_a_numbered_ref(self):
        self.write("app.py", PYTHON_RSA)
        result = scan_report(self.root)
        doubled = build_cbom(
            type(result)(result.findings * 2, result.scanned_files, result.skip_reasons)
        )
        refs = [item["bom-ref"] for item in doubled["components"]]
        self.assertEqual(refs[1], refs[0] + ":2")
        self.assertEqual(len(set(refs)), 2)


if __name__ == "__main__":
    unittest.main()
