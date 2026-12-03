import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from pqmigrate import cli_sign
from pqmigrate.cli import cli

# A stand-in for the qknot console script: records what it was started with and exits
# with a chosen code.
FAKE_SCRIPT = """#!{python}
import json, os, sys
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "settings.json"), encoding="utf-8") as handle:
    settings = json.load(handle)
with open(settings["log"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps({{"argv": sys.argv[1:], "cwd": os.getcwd(), "env": sorted(os.environ)}}) + "\\n")
sys.exit(settings["exit"])
"""

REAL_PYTHON = sys.executable
PLANTED = "import pathlib\npathlib.Path(__file__).with_name('RAN').write_text('x')\n"


@unittest.skipIf(os.name == "nt", "the stand-in is a shebang script")
class SignTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "art").mkdir()
        self.artefact = self.root / "art" / "app-1.0.tar.gz"
        self.artefact.write_bytes(b"release")
        self.runner = CliRunner()
        # Keep the real environment's qknot, if any, out of every test.
        patcher = patch.object(cli_sign.sys, "executable", str(self.root / "pybin" / "python"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def fake_qknot(self, exit_code=0, extra_path=()):
        binary = self.root / "bin"
        binary.mkdir()
        script = binary / "qknot"
        script.write_text(FAKE_SCRIPT.format(python=REAL_PYTHON), encoding="utf-8")
        script.chmod(0o755)
        log = self.root / "calls.log"
        (binary / "settings.json").write_text(
            json.dumps({"log": str(log), "exit": exit_code}), encoding="utf-8"
        )
        path = os.pathsep.join([*extra_path, str(binary)])
        environment = {
            "PATH": path,
            "PYTHONPATH": str(self.root / "evil-pythonpath"),
            "PYTHONSTARTUP": str(self.root / "evil-startup.py"),
        }
        return log, patch.dict(os.environ, environment)

    def calls(self, log):
        return [json.loads(line)["argv"] for line in log.read_text(encoding="utf-8").splitlines()]

    def test_missing_qknot_gives_an_actionable_error(self):
        with patch.dict(os.environ, {"PATH": str(self.root / "empty")}):
            for command in ("sign", "verify"):
                result = self.runner.invoke(cli, [command, str(self.artefact)])
                self.assertEqual(result.exit_code, 1)
                self.assertIn("pip install 'pqmigrate[sign]'", result.output)
                self.assertIn("does not run `python -m qknot`", result.output)
                self.assertNotIn("Traceback", result.output)

    def test_sign_defaults_offline_hybrid_suite(self):
        log, environment = self.fake_qknot()
        with environment:
            result = self.runner.invoke(cli, ["sign", str(self.artefact)])
        self.assertEqual(result.exit_code, 0, result.output)
        bundle = str(self.root / "art" / "app-1.0.tar.gz.sigstore.json")
        self.assertEqual(
            self.calls(log),
            [
                [
                    "sign",
                    str(self.artefact),
                    "--out",
                    bundle,
                    "--suite",
                    "ed25519+ml-dsa-87",
                    "--name",
                    "app-1.0.tar.gz",
                    "--context",
                    "",
                    "--no-beacon",
                ]
            ],
        )

    def test_sign_options_and_verify(self):
        log, environment = self.fake_qknot()
        bundle = self.root / "out.json"
        keys = self.root / "keys.json"
        with environment:
            signed = self.runner.invoke(
                cli,
                [
                    "sign",
                    str(self.artefact),
                    "--bundle",
                    str(bundle),
                    "--suite",
                    "ed25519+ml-dsa-65",
                    "--context",
                    "release",
                    "--keys-out",
                    str(keys),
                    "--allow-network",
                ],
            )
            verified = self.runner.invoke(
                cli,
                ["verify", str(self.artefact), "--bundle", str(bundle), "--context", "release"],
            )
        self.assertEqual((signed.exit_code, verified.exit_code), (0, 0))
        sign_call, verify_call = self.calls(log)
        self.assertNotIn("--no-beacon", sign_call)
        self.assertEqual(sign_call[sign_call.index("--keys-out") + 1], str(keys))
        self.assertEqual(sign_call[sign_call.index("--suite") + 1], "ed25519+ml-dsa-65")
        self.assertEqual(
            verify_call,
            [
                "verify",
                str(self.artefact),
                "--bundle",
                str(bundle),
                "--context",
                "release",
                "--mode",
                "strict",
            ],
        )

    def test_qknot_failure_exit_code_is_kept(self):
        log, environment = self.fake_qknot(exit_code=3)
        with environment:
            result = self.runner.invoke(cli, ["verify", str(self.artefact)])
        self.assertEqual(result.exit_code, 3)

    def test_no_slh_dsa_suite_is_offered(self):
        result = self.runner.invoke(cli, ["sign", str(self.artefact), "--suite", "slh-dsa-128s"])
        self.assertEqual(result.exit_code, 2)
        self.assertFalse(any("slh" in suite for suite in cli_sign.SUITES))

    def test_missing_artefact(self):
        result = self.runner.invoke(cli, ["sign", str(self.root / "missing")])
        self.assertEqual(result.exit_code, 2)

    def test_planted_qknot_in_cwd_and_beside_the_artefact_never_runs(self):
        evil = self.root / "evil"
        evil.mkdir()
        for directory in (evil, self.artefact.parent):
            (directory / "qknot").mkdir()
            (directory / "qknot" / "__init__.py").write_text("", encoding="utf-8")
            (directory / "qknot" / "__main__.py").write_text(PLANTED, encoding="utf-8")
        planted_script = evil / "qknot.py"
        planted_script.write_text(PLANTED, encoding="utf-8")
        log, environment = self.fake_qknot(
            extra_path=("", ".", str(evil), str(self.artefact.parent))
        )
        here = Path.cwd()
        os.chdir(evil)
        self.addCleanup(os.chdir, here)
        with environment:
            signed = self.runner.invoke(cli, ["sign", str(self.artefact), "--bundle", "out.json"])
            verified = self.runner.invoke(
                cli, ["verify", str(self.artefact), "--bundle", "out.json"]
            )
        self.assertEqual((signed.exit_code, verified.exit_code), (0, 0), signed.output)
        for directory in (evil, self.artefact.parent):
            self.assertFalse((directory / "qknot" / "RAN").exists())
        recorded = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(recorded), 2)
        for call in recorded:
            self.assertNotEqual(Path(call["cwd"]).resolve(), evil)
            self.assertNotIn(str(self.root), call["cwd"])
            self.assertFalse({"PYTHONPATH", "PYTHONSTARTUP"} & set(call["env"]))
            self.assertIn("PYTHONSAFEPATH", call["env"])
        # The relative bundle path was made absolute before the working directory changed.
        self.assertEqual(
            recorded[0]["argv"][recorded[0]["argv"].index("--out") + 1], str(evil / "out.json")
        )

    def test_planted_command_is_not_used_when_it_is_the_only_qknot(self):
        evil = self.root / "evil"
        evil.mkdir()
        script = evil / "qknot"
        script.write_text("#!/bin/sh\ntouch RAN\n", encoding="utf-8")
        script.chmod(0o755)
        here = Path.cwd()
        os.chdir(evil)
        self.addCleanup(os.chdir, here)
        for path in (str(evil), "", ".", str(self.artefact.parent)):
            with self.subTest(path=path), patch.dict(os.environ, {"PATH": path}):
                result = self.runner.invoke(cli, ["sign", str(self.artefact)])
                self.assertEqual(result.exit_code, 1)
                self.assertIn("not found in a trusted location", result.output)
        self.assertFalse((evil / "RAN").exists())

    def test_the_interpreters_own_environment_is_trusted(self):
        own = self.root / "pybin"
        own.mkdir()
        script = own / "qknot"
        script.write_text(FAKE_SCRIPT.format(python=REAL_PYTHON), encoding="utf-8")
        script.chmod(0o755)
        log = self.root / "calls.log"
        (own / "settings.json").write_text(json.dumps({"log": str(log), "exit": 0}), "utf-8")
        with patch.dict(os.environ, {"PATH": ""}):
            result = self.runner.invoke(cli, ["verify", str(self.artefact)])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(len(self.calls(log)), 1)
