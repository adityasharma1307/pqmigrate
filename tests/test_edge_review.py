"""Regression tests for the Cut 1 adversarial review (EDGE.md, findings E1 to E7)."""

import base64
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

import yaml
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from hostile_names import undecodable, unsupported, write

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
        # E30: at most 50 findings per rule in a file are listed; the rest are counted.
        self.assertEqual(len(report.findings), 50 + 50)
        self.assertEqual(report.findings_not_shown, count + 200 - 100)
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


def _ssh_string(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def passphrase_openssh(key) -> bytes:
    """An openssh-key-v1 file as `ssh-keygen -N` writes it, with a random encrypted part."""
    public = key.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    blob = base64.b64decode(public.split()[1])
    body = (
        b"openssh-key-v1\0"
        + _ssh_string(b"aes256-ctr")
        + _ssh_string(b"bcrypt")
        + _ssh_string(_ssh_string(os.urandom(16)) + (16).to_bytes(4, "big"))
        + (1).to_bytes(4, "big")
        + _ssh_string(blob)
        + _ssh_string(os.urandom(144))
    )
    encoded = base64.encodebytes(body).replace(b"\n", b"")
    lines = [encoded[i : i + 70] for i in range(0, len(encoded), 70)]
    return b"\n".join(
        [b"-----BEGIN OPENSSH PRIVATE KEY-----", *lines, b"-----END OPENSSH PRIVATE KEY-----", b""]
    )


class HiddenKeyTests(unittest.TestCase):
    """E4: encrypted, DER and embedded keys are reported without key material."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def test_e4_keys_are_reported_and_never_printed(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem, der = serialization.Encoding.PEM, serialization.Encoding.DER
        pkcs8, legacy = (
            serialization.PrivateFormat.PKCS8,
            serialization.PrivateFormat.TraditionalOpenSSL,
        )
        secret = serialization.BestAvailableEncryption(b"hunter2")
        plain = serialization.NoEncryption()
        ed = ed25519.Ed25519PrivateKey.generate()
        escaped = key.private_bytes(pem, pkcs8, plain).decode().replace("\n", "\\n")
        files = {
            "enc_pkcs8.pem": key.private_bytes(pem, pkcs8, secret),
            "enc_pkcs1.pem": key.private_bytes(pem, legacy, secret),
            "id_ed25519": passphrase_openssh(ed),
            "key.der": key.private_bytes(der, pkcs8, plain),
            "pub.der": key.public_key().public_bytes(
                der, serialization.PublicFormat.SubjectPublicKeyInfo
            ),
            "service-account.json": json.dumps(
                {
                    "type": "service_account",
                    "private_key": key.private_bytes(pem, pkcs8, plain).decode(),
                }
            ),
            ".env": f'PRIVATE_KEY="{escaped}"\n',
        }
        for name, data in files.items():
            (self.root / name).write_bytes(data if isinstance(data, bytes) else data.encode())
        report = scan_report(self.root)
        found = {
            item.location.path: (item.algorithm, item.key_size_bits) for item in report.findings
        }
        self.assertEqual(
            found,
            {
                "enc_pkcs8.pem": ("unknown, key present", None),
                "enc_pkcs1.pem": ("RSA", None),
                "id_ed25519": ("Ed25519", 256),
                "key.der": ("RSA", 2048),
                "pub.der": ("RSA", 2048),
                "service-account.json": ("RSA", 2048),
                ".env": ("RSA", 2048),
            },
        )
        self.assertEqual(
            {item.location.path: item.location.line for item in report.findings}[".env"], 1
        )
        encoded = render_json(report) + render_text(report)
        self.assertNotIn("hunter2", encoded)
        self.assertNotIn("-----BEGIN", encoded)
        for data in files.values():
            text = data.decode("latin-1") if isinstance(data, bytes) else data
            for line in text.replace("\\n", "\n").splitlines():
                if len(line) > 40 and "-----" not in line:
                    self.assertNotIn(line, encoded)

    def test_e4_escaped_scan_is_bounded(self):
        line = "-----BEGIN PRIVATE KEY-----\\n" * 9_000
        (self.root / "many.json").write_text(f'{{"k": "{line}"}}\n', encoding="utf-8")
        start = time.perf_counter()
        self.assertEqual(scan_report(self.root).findings, [])
        self.assertLess(time.perf_counter() - start, 3.0)


class CorpusLabelTests(unittest.TestCase):
    """E5: real crypto is never labelled benign; known misses are tracked separately."""

    def test_e5_benign_floor_and_known_misses(self):
        corpus = yaml.safe_load(
            (Path(__file__).parent / "fixtures" / "corpus.yaml").read_text(encoding="utf-8")
        )
        benign = {case["id"] for case in corpus["benign"]}
        misses = {case["id"] for case in corpus["known_misses"]}
        positive = {case["id"] for case in corpus["positive"]}
        self.assertGreaterEqual(len(benign), 40)
        self.assertFalse(benign & misses or benign & positive or misses & positive)
        self.assertIn("encrypted-pkcs8", positive)
        self.assertEqual(
            misses,
            {
                "oqs-python-draft-algorithm",
                "liboqs-draft-macro",
                "oqs-python-indirect-choice",
                "liboqs-dynamic-choice",
                "go-shadowed-package",
                "pyca-mldsa-tooling-reference",
            },
        )
        detected = 0
        for case in corpus["known_misses"]:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                (root / case["path"]).write_text(case["content"], encoding="utf-8")
                detected += bool(scan_report(root).findings)
        print(f"Known misses: {len(misses)} tracked, {detected} now detected.")


class JavaScriptBlindSpotTests(unittest.TestCase):
    """E6: window/self aliases and resolution beyond the 64-scope hop cap."""

    def scan_js(self, source):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "app.js").write_text(source, encoding="utf-8")
            return [item.rule_id for item in scan_report(root).findings]

    def test_e6_window_and_self_crypto(self):
        for host in ("window", "self"):
            with self.subTest(host=host):
                found = self.scan_js(
                    f"{host}.crypto.subtle.generateKey({{name: 'RSA-OAEP'}}, true, ['encrypt']);\n"
                )
                self.assertEqual(found, ["source.rsa.encryption"])

    def test_e6_deep_nesting_resolves_module_bindings(self):
        source = (
            "const c = require('node:crypto');\n"
            + "{" * 66
            + "c.generateKeyPairSync('rsa', {modulusLength: 2048});"
            + "}" * 66
            + "\n"
        )
        self.assertEqual(self.scan_js(source), ["source.rsa.key"])

    def test_e6_local_self_shadows_global(self):
        source = "function f() { const self = {crypto: stub}; self.crypto.subtle.generateKey({name: 'ECDSA'}); }\n"
        self.assertEqual(self.scan_js(source), [])


class PlanSkipTests(unittest.TestCase):
    """The plan never reports a clean result over files it could not scan."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        (self.root / "py2.py").write_text(RSA_SOURCE + 'print "x"\n', encoding="utf-8")
        (self.root / "long.py").write_text(RSA_SOURCE + "T = '" + "a" * 9_000 + "'\n", "utf-8")

    def test_plan_lists_skipped_files_and_is_not_clean(self):
        result = CliRunner().invoke(cli, ["plan", str(self.root)])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertNotIn("Nothing to migrate", result.output)
        self.assertIn("2 files were not scanned", result.output)
        self.assertIn("Not scanned, so cryptography here is not reported:", result.output)
        self.assertIn('"py2.py": invalid Python syntax', result.output)
        data = json.loads(
            CliRunner().invoke(cli, ["plan", str(self.root), "--format", "json"]).output
        )
        self.assertEqual({item["path"] for item in data["skipped_paths"]}, {"py2.py", "long.py"})

    def test_plan_list_is_capped_like_scan(self):
        for index in range(30):
            (self.root / f"extra{index}.py").write_text(
                RSA_SOURCE + 'print "x"\n', encoding="utf-8"
            )
        output = CliRunner().invoke(cli, ["plan", str(self.root)]).output
        self.assertIn("(+12 more; --format json lists all)", output)
        data = json.loads(
            CliRunner().invoke(cli, ["plan", str(self.root), "--format", "json"]).output
        )
        self.assertEqual(len(data["skipped_paths"]), 32)

    def test_plan_fail_on_follows_scan_rule(self):
        runner = CliRunner()
        failing = runner.invoke(cli, ["plan", str(self.root), "--fail-on", "high"])
        self.assertEqual(failing.exit_code, 1)
        allowed = runner.invoke(cli, ["plan", str(self.root), "--fail-on", "high", "--allow-skips"])
        self.assertEqual(allowed.exit_code, 0)
        (self.root / "ok.py").write_text(RSA_SOURCE, encoding="utf-8")
        found = runner.invoke(cli, ["plan", str(self.root), "--fail-on", "low", "--allow-skips"])
        self.assertEqual(found.exit_code, 1)

    def test_clean_tree_still_says_nothing_found(self):
        (self.root / "py2.py").unlink()
        (self.root / "long.py").unlink()
        output = CliRunner().invoke(cli, ["plan", str(self.root)]).output
        self.assertIn("Nothing to migrate was found", output)

    def test_arguable_cases_are_tracked_separately_and_benign_is_honest(self):
        corpus = yaml.safe_load(
            (Path(__file__).parent / "fixtures" / "corpus.yaml").read_text(encoding="utf-8")
        )
        arguable = {case["id"] for case in corpus["arguable"]}
        self.assertEqual(
            arguable, {"python-unbound-method", "js-dynamic-prefix", "js-wrong-literal-position"}
        )
        benign = {case["id"] for case in corpus["benign"]}
        self.assertFalse(arguable & benign)
        self.assertGreaterEqual(len(benign), 42)
        for case in corpus["benign"] + corpus["arguable"]:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                (root / case["path"]).write_text(case["content"], encoding="utf-8")
                self.assertEqual(scan_report(root).findings, [], case["id"])


class HostileNameRenderTests(unittest.TestCase):
    """Edge E8: file names that are not valid UTF-8 never reach output as lone surrogates."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        # (name, source). The first two are not valid UTF-8 (a lone surrogate after
        # os.fsdecode); the last two need no such bytes, so Windows and macOS still run them.
        names = [
            (undecodable(b"bad\xff\n\x1b[31mname.py"), RSA_SOURCE),
            (undecodable(b"skip\xfe.py"), RSA_SOURCE + 'print "x"\n'),
            ("bidi\u202ename'onmouseover='x.py", RSA_SOURCE),
            ("skip\u202e.py", RSA_SOURCE + 'print "x"\n'),
        ]
        self.created: set[str] = set()
        self.not_created: list[tuple[str, str]] = []
        for name, source in names:
            if (reason := unsupported(name)) is not None:
                self.not_created.append((name, reason))
            else:
                write(self.root, name, source)
                self.created.add(name)
        assert self.created, "the portable hostile names must always be creatable"

    def test_platform_limits_are_reported_not_hidden(self):
        for name, reason in self.not_created:
            with self.subTest(name=name):
                self.skipTest(reason)

    def check(self, output):
        output.encode("utf-8")  # raises on a lone surrogate
        self.assertNotIn("\x1b", output)

    def test_scan_and_plan_text_and_json_are_valid_unicode(self):
        runner = CliRunner()
        for command in ("scan", "plan"):
            for extra in ([], ["--format", "json"]):
                with self.subTest(command=command, extra=extra):
                    result = runner.invoke(cli, [command, str(self.root), *extra])
                    self.assertEqual(result.exit_code, 0, result.output)
                    self.check(result.output)
                    if extra:
                        data = json.loads(result.output)
                        for char in json.dumps(data, ensure_ascii=False):
                            self.assertFalse(0xD800 <= ord(char) <= 0xDFFF)
                        if "bad\udcff\n\x1b[31mname.py" in self.created:
                            self.assertIn("bad\\\\udcff", result.output)
                    elif "bad\udcff\n\x1b[31mname.py" in self.created:
                        self.assertIn("bad\\udcff", result.output)
                    if "bidi\u202ename'onmouseover='x.py" in self.created:
                        self.assertNotIn("\u202e", result.output)
