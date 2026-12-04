"""Regression tests for the third edge review (E20-E29)."""

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pqmigrate import cli_sign
from pqmigrate.cli import cli
from pqmigrate.scan import scan_report

REAL_PYTHON = sys.executable
PYTHON_RSA = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
)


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
        self.assertEqual(len(findings), 6000)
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


if __name__ == "__main__":
    unittest.main()
