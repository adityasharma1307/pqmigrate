"""Regression tests for the third edge review (E20-E29)."""

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from click.testing import CliRunner

from pqmigrate import cli_sign
from pqmigrate.cli import cli
from pqmigrate.scan import scan_report

REAL_PYTHON = sys.executable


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


if __name__ == "__main__":
    unittest.main()
