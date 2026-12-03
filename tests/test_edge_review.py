"""Regression tests for the Cut 1 adversarial review (EDGE.md, findings E1 to E7)."""

import json
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from pqmigrate.cli import cli
from pqmigrate.report import render_json, render_text
from pqmigrate.scan import scan_report

_RSA_4096 = None


def rsa_4096():
    global _RSA_4096
    if _RSA_4096 is None:
        _RSA_4096 = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    return _RSA_4096


class EdgeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return path

    def test_e1_many_rsa_private_keys_scan_quickly(self):
        key = rsa_4096()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        count = 4_900_000 // len(pem)
        self.write("many.pem", pem * count)
        ssh = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        self.write("many_ssh.pem", ssh * 200)
        start = time.perf_counter()
        report = scan_report(self.root)
        elapsed = time.perf_counter() - start
        print(f"E1: {count} PEM + 200 OpenSSH RSA-4096 private keys scanned in {elapsed:.2f} s")
        self.assertEqual(len(report.findings), count + 200)
        self.assertTrue(all(item.key_size_bits == 4096 for item in report.findings))
        self.assertLess(elapsed, 5.0)

    def test_e1_openssh_public_section_is_read(self):
        key = ed25519.Ed25519PrivateKey.generate()
        self.write(
            "id_ed25519",
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.OpenSSH,
                serialization.NoEncryption(),
            ),
        )
        (finding,) = scan_report(self.root).findings
        self.assertEqual((finding.algorithm, finding.evidence_kind), ("Ed25519", "openssh_key"))


RSA_SOURCE = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
)


class SymlinkRootTests(unittest.TestCase):
    """E2: the temporary root is deliberately not resolved, as on macOS /tmp."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / "real" / "p").mkdir(parents=True)
        (self.root / "real" / "p" / "app.py").write_text(RSA_SOURCE, encoding="utf-8")
        try:
            (self.root / "link").symlink_to(self.root / "real", target_is_directory=True)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symlinks not available: {error}")

    def test_e2_symlinked_root_and_ancestor_are_scanned(self):
        runner = CliRunner()
        for target in (self.root / "link", self.root / "link" / "p"):
            with self.subTest(target=target.name):
                result = runner.invoke(cli, ["scan", str(target), "--fail-on", "low"])
                self.assertEqual(result.exit_code, 1, result.output)
                self.assertIn("app.py", result.output)

    def test_e2_unresolvable_root_fails_closed(self):
        (self.root / "broken").symlink_to(self.root / "missing")
        (self.root / "loop").symlink_to(self.root / "loop")
        runner = CliRunner()
        for name in ("broken", "loop", "missing"):
            with self.subTest(name=name):
                result = runner.invoke(cli, ["scan", str(self.root / name), "--fail-on", "low"])
                self.assertEqual(result.exit_code, 1)
                self.assertIn("Error:", result.output)


class SkipVisibilityTests(unittest.TestCase):
    """E3: skipped files are named and make --fail-on fail unless --allow-skips is given."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        cases = {
            "long_line.py": RSA_SOURCE + "TEXT = '" + "a" * 8_300 + "'\n",
            "long_list.py": RSA_SOURCE + "T = [" + ",".join(map(str, range(600))) + "]\n",
            "py2.py": RSA_SOURCE + 'print "x"\n',
            "big.py": RSA_SOURCE + ("# filler line\n" * 20_000),
        }
        for name, text in cases.items():
            (self.root / name).write_text(text, encoding="utf-8")
        self.gaps = {"long_line.py", "long_list.py", "py2.py", "big.py"}

    def test_e3_skipped_paths_are_listed(self):
        report = scan_report(self.root)
        self.assertEqual({path for path, _ in report.coverage_gaps}, self.gaps)
        self.assertEqual(report.findings, [])
        text = render_text(report)
        for name in self.gaps:
            self.assertIn(json.dumps(name), text)
        listed = json.loads(render_json(report))["skipped_paths"]
        self.assertEqual({item["path"] for item in listed}, self.gaps)

    def test_e3_text_list_is_capped_and_json_is_complete(self):
        for index in range(30):
            (self.root / f"extra{index}.py").write_text(
                RSA_SOURCE + 'print "x"\n', encoding="utf-8"
            )
        report = scan_report(self.root)
        text = render_text(report)
        self.assertIn("(+14 more; --format json lists all)", text)
        self.assertEqual(len(json.loads(render_json(report))["skipped_paths"]), 34)

    def test_e3_fail_on_fails_on_skips_unless_allowed(self):
        runner = CliRunner()
        gated = runner.invoke(cli, ["scan", str(self.root), "--fail-on", "high"])
        self.assertEqual(gated.exit_code, 1)
        allowed = runner.invoke(cli, ["scan", str(self.root), "--fail-on", "high", "--allow-skips"])
        self.assertEqual(allowed.exit_code, 0, allowed.output)
        plain = runner.invoke(cli, ["scan", str(self.root)])
        self.assertEqual(plain.exit_code, 0)

    def test_e3_policy_skips_do_not_fail_the_gate(self):
        for name in self.gaps:
            (self.root / name).unlink()
        (self.root / ".git").mkdir()
        (self.root / ".git" / "x.py").write_text(RSA_SOURCE, encoding="utf-8")
        result = CliRunner().invoke(cli, ["scan", str(self.root), "--fail-on", "low"])
        self.assertEqual(result.exit_code, 0, result.output)

    def test_e3_case_variant_vendor_names_are_scanned(self):
        for name in self.gaps:
            (self.root / name).unlink()
        for directory in ("Node_Modules", ".GIT"):
            (self.root / directory).mkdir()
            (self.root / directory / "app.py").write_text(RSA_SOURCE, encoding="utf-8")
        report = scan_report(self.root)
        self.assertEqual(
            sorted(item.location.path for item in report.findings),
            [".GIT/app.py", "Node_Modules/app.py"],
        )
