import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from pqmigrate import cli_sign
from pqmigrate.cli import cli

# A stand-in for the qknot command line: records its arguments and exits with a chosen code.
FAKE_MAIN = """import json, os, sys
with open(os.environ["FAKE_QKNOT_LOG"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(sys.argv[1:]) + "\\n")
sys.exit(int(os.environ.get("FAKE_QKNOT_EXIT", "0")))
"""


class SignTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.artefact = self.root / "app-1.0.tar.gz"
        self.artefact.write_bytes(b"release")
        self.runner = CliRunner()

    def fake_qknot(self, exit_code=0):
        package = self.root / "fake" / "qknot"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        (package / "__main__.py").write_text(FAKE_MAIN, encoding="utf-8")
        log = self.root / "calls.log"
        environment = {
            "PYTHONPATH": str(package.parent),
            "FAKE_QKNOT_LOG": str(log),
            "FAKE_QKNOT_EXIT": str(exit_code),
        }
        return (
            log,
            patch.dict(os.environ, environment),
            patch.object(cli_sign, "find_spec", lambda name: object()),
        )

    def calls(self, log):
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]

    def test_missing_qknot_gives_an_actionable_error(self):
        with patch.object(cli_sign, "find_spec", lambda name: None):
            for command in ("sign", "verify"):
                result = self.runner.invoke(cli, [command, str(self.artefact)])
                self.assertEqual(result.exit_code, 1)
                self.assertIn("pip install 'pqmigrate[sign]'", result.output)
                self.assertNotIn("Traceback", result.output)

    def test_sign_defaults_offline_hybrid_suite(self):
        log, environment, spec = self.fake_qknot()
        with environment, spec:
            result = self.runner.invoke(cli, ["sign", str(self.artefact)])
        self.assertEqual(result.exit_code, 0, result.output)
        bundle = str(self.root / "app-1.0.tar.gz.sigstore.json")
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
        log, environment, spec = self.fake_qknot()
        bundle = self.root / "out.json"
        keys = self.root / "keys.json"
        with environment, spec:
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
        log, environment, spec = self.fake_qknot(exit_code=3)
        with environment, spec:
            result = self.runner.invoke(cli, ["verify", str(self.artefact)])
        self.assertEqual(result.exit_code, 3)

    def test_no_slh_dsa_suite_is_offered(self):
        result = self.runner.invoke(cli, ["sign", str(self.artefact), "--suite", "slh-dsa-128s"])
        self.assertEqual(result.exit_code, 2)
        self.assertFalse(any("slh" in suite for suite in cli_sign.SUITES))

    def test_missing_artefact(self):
        result = self.runner.invoke(cli, ["sign", str(self.root / "missing")])
        self.assertEqual(result.exit_code, 2)
