import ast
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from hostile_names import unsupported, write
from test_corpus import assets

from pqmigrate.report import render_json, render_text
from pqmigrate.rules import load_rules
from pqmigrate.scan import scan, scan_report, walker
from pqmigrate.scan.walker import MAX_FILE_BYTES, walk

PYTHON_RSA = b"""from cryptography.hazmat.primitives.asymmetric import rsa
rsa.generate_private_key(key_size=2048, public_exponent=65537)
"""


class CrossFileDetectionTests(unittest.TestCase):
    def test_java_qualified_constant_resolves_across_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "OtherClass.java").write_text(
                'class OtherClass { static final String ALGORITHM = "RSA"; }\n',
                encoding="utf-8",
            )
            (root / "Use.java").write_text(
                "import java.security.KeyPairGenerator;\n"
                "class Use { Object k() throws Exception {\n"
                "  return KeyPairGenerator.getInstance(OtherClass.ALGORITHM); } }\n",
                encoding="utf-8",
            )
            found = scan(root)
            self.assertEqual(
                [(item.rule_id, item.location.path) for item in found],
                [("source.rsa.key", "Use.java")],
            )

    def test_go_parameter_type_does_not_hide_import(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "sig.go").write_text(
                "package main\n"
                'import "crypto/ed25519"\n'
                "func check(pub ed25519.PublicKey, msg, sig []byte) {\n"
                "    ed25519.Verify(pub, msg, sig)\n"
                "}\n",
                encoding="utf-8",
            )
            found = scan(root)
            self.assertEqual(
                [(item.rule_id, item.location.line) for item in found],
                [("source.ed25519", 4)],
            )

    def test_go_local_assignment_hides_import(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "local.go").write_text(
                "package main\n"
                'import "crypto/rsa"\n'
                "type wrapper struct{}\n"
                "func make() {\n"
                "    rsa := wrapper{}\n"
                "    rsa.GenerateKey(nil, 2048)\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(scan(root), [])

    def test_c_macro_definition_is_reported_when_unused_here(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "dh.h").write_text(
                "#include <openssl/dh.h>\n#define NEW_DH() DH_new()\n",
                encoding="utf-8",
            )
            found = scan(root)
            self.assertEqual(
                [(item.rule_id, item.location.path) for item in found],
                [("source.dh", "dh.h")],
            )

    def test_c_project_header_reaches_openssl(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "crypto.h").write_text("#include <openssl/rsa.h>\n", encoding="utf-8")
            (root / "app.c").write_text(
                '#include "crypto.h"\n'
                "int make(void) { return RSA_generate_key_ex(0, 2048, 0, 0); }\n",
                encoding="utf-8",
            )
            found = scan(root)
            self.assertEqual(
                [(item.rule_id, item.location.path) for item in found],
                [("source.rsa.key", "app.c")],
            )


class ScanTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def write(self, name: str, data: bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def test_skip_vendor_binary_and_archives(self):
        self.write(".git/repo.py", PYTHON_RSA)
        self.write("sub/node_modules/repo.py", PYTHON_RSA)
        self.write("large.bin", b"\0" * (MAX_FILE_BYTES + 1))
        self.write("large.py", PYTHON_RSA + b"#" * MAX_FILE_BYTES)
        self.write("binary.py", b"\0" + PYTHON_RSA)
        self.write("sub/source.py", PYTHON_RSA)
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as zipped:
            zipped.writestr("../outside.py", PYTHON_RSA)
        self.write("archive.zip", archive.getvalue())

        self.assertEqual(
            [file for file, _ in walk(self.root)], ["archive.zip", "binary.py", "sub/source.py"]
        )
        self.assertEqual([item.location.path for item in scan(self.root)], ["sub/source.py"])
        report = scan_report(self.root)
        # archive.zip is read but not unpacked, so it is listed, not counted as scanned (E25).
        self.assertEqual(report.scanned_files, 2)
        self.assertEqual(report.archives, ("archive.zip",))
        self.assertEqual(report.skip_reasons, {"ignored_path": 2, "oversized": 2})

    def test_regular_file_boundary(self):
        at_limit = self.write("exactly.bin", b"\0" * MAX_FILE_BYTES)
        self.assertEqual(
            [(name, len(data)) for name, data in walk(at_limit)], [("exactly.bin", MAX_FILE_BYTES)]
        )

    def test_exclude_recursive_glob_matches_zero_or_more_directories(self):
        self.write("src/generated.py", PYTHON_RSA)
        self.write("src/lib/generated.py", PYTHON_RSA)
        self.write("src/lib/product.py", PYTHON_RSA)
        result = scan_report(self.root, exclude=("src/**/generated.py",))
        self.assertEqual(result.skip_reasons, {"excluded": 2})
        self.assertEqual([item.location.path for item in result.findings], ["src/lib/product.py"])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFOs are not supported")
    def test_ignores_fifo(self):
        os.mkfifo(self.root / "blocking.py")
        self.assertEqual(list(walk(self.root)), [])

    def test_ignores_symlinks_including_direct_input(self):
        real = self.write("outside/key.py", PYTHON_RSA)
        target = self.root / "target"
        target.mkdir()
        try:
            (target / "loop").symlink_to(target, target_is_directory=True)
            (target / "escaped").symlink_to(real.parent, target_is_directory=True)
            (target / "file.py").symlink_to(real)
            (target / "broken.py").symlink_to(real.parent / "missing")
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"Symlinks not available on this runner: {error}")
        self.assertEqual(scan(target), [])
        self.assertEqual(scan(target / "file.py"), [])
        self.assertEqual(scan(target / "escaped"), [])
        self.assertEqual(scan(target / "escaped" / real.name), [])
        self.assertEqual(scan(target / "loop" / "escaped" / real.name), [])
        self.assertEqual(scan_report(target).skip_reasons, {"symlink": 4})
        self.assertEqual(scan_report(target / "escaped" / real.name).skip_reasons, {"symlink": 1})

    @unittest.skipUnless(os.name == "nt", "Windows share-mode regression")
    def test_windows_directory_cannot_be_replaced_during_walk(self):
        source = self.write("scan/sub/key.py", PYTHON_RSA)
        target = self.root / "scan"
        original = walker._children

        def try_replacing(directory):
            if directory == source.parent:
                with self.assertRaises(PermissionError):
                    source.parent.rename(self.root / "renamed")
            return original(directory)

        with patch.object(walker, "_children", side_effect=try_replacing):
            self.assertEqual([item.location.path for item in scan(target)], ["sub/key.py"])

    def test_scan_does_not_execute_import_or_connect(self):
        marker = self.root / "executed"
        payload = f"open({str(marker)!r}, 'w').close()\n".encode()
        self.write("malicious.py", payload)
        self.write("src.py", b"import malicious\n" + payload + PYTHON_RSA)
        with (
            patch("socket.socket.connect", side_effect=AssertionError("unexpected network")),
            patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")),
            patch.dict("sys.modules", {"malicious": None}),
        ):
            findings = scan(self.root)
        self.assertFalse(marker.exists())
        self.assertEqual([item.location.path for item in findings], ["src.py"])

    def test_findings_use_relative_paths_and_stable_ids(self):
        path = self.write("inner/key.py", PYTHON_RSA)
        first = scan(self.root)
        self.assertEqual(first, scan(self.root))
        self.assertEqual(first[0].location.path, "inner/key.py")
        self.assertEqual(scan(path)[0].location.path, "key.py")
        self.assertNotEqual(first[0].id, scan(path)[0].id)

    def test_python_scope_and_encoding(self):
        path = self.write(
            "scope.py",
            b"# coding: latin-1\n# caf\xe9\n"
            b"from cryptography.hazmat.primitives.asymmetric import rsa\n"
            b"def mock(rsa):\n    rsa.generate_private_key()\n"
            b"def actual():\n    return rsa.generate_private_key(65537, 2048)\n",
        )
        self.assertEqual([item.location.line for item in scan(path)], [7])

    def test_bundle_and_report_redaction(self):
        sample = assets()
        path = self.write(
            "chain.pem", sample["rsa_private"] + sample["cert_pem"] + sample["ec_public"]
        )
        self.write("key.pub", sample["ssh_authorized"])
        self.write("der.cer", sample["cert_der"])
        self.write("source.py", PYTHON_RSA.rstrip() + b"  # source-secret\n")
        self.assertEqual(len(scan(path)), 3)
        report = scan_report(self.root)
        findings = report.findings
        text = render_text(report)
        encoded = render_json(report)
        parsed = json.loads(encoded)
        self.assertEqual(len(parsed["findings"]), 6)
        self.assertEqual(
            {
                item["certificate_signature_algorithm"]
                for item in parsed["findings"]
                if item["evidence_kind"] == "x509_certificate"
            },
            {"RSA-SHA256"},
        )
        der = next(item for item in findings if item.location.path == "der.cer")
        self.assertEqual(der.algorithm, "EC")
        self.assertEqual(der.certificate_signature_algorithm, "RSA-SHA256")
        self.assertIn("expires 2030-01-02T00:00:00Z", text)
        for secret in (
            "-----BEGIN",
            sample["rsa_private"].splitlines()[1].decode(),
            sample["ssh_public"].split()[1].decode(),
            "certificate-subject-secret",
            "option-secret",
            "comment-secret",
            "source-secret",
        ):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret, encoded)

    def test_control_sequences_are_not_emitted(self):
        # The last name needs no control character, so Windows and macOS still run it.
        candidates = {
            "unsafe\x1b[31m\n.py",
            r"unsafe\x1b[31m\n.py",
            "unsafe\u202e'onmouseover=x;$(id)&.py",
        }
        names = set()
        for name in sorted(candidates):
            with self.subTest(name=name):
                if (reason := unsupported(name)) is not None:
                    self.skipTest(reason)
                write(self.root, name, PYTHON_RSA)
                names.add(name)
        self.assertTrue(names, "at least one hostile name must be creatable everywhere")
        report = scan_report(self.root)
        findings = report.findings
        output = render_text(report)
        self.assertNotIn("\x1b", output)
        self.assertEqual({item.location.path for item in findings}, names)
        self.assertEqual(len({item.id for item in findings}), len(names))
        self.assertNotIn("\u202e", output)
        for name in names:
            self.assertIn(json.dumps(name), output)

    def run_scan(self, path: Path, assertion: str, timeout: int = 6):
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; from pathlib import Path; from pqmigrate.scan import scan_report; "
                f"result = scan_report(Path(sys.argv[1])); assert {assertion}, result",
                str(path),
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_five_mb_unterminated_quotes_and_templates_finish(self):
        prefix = b"const c=require('node:crypto');c.createSign('RSA-SHA256');const text="
        for delimiter in (b'"', b"`"):
            head = prefix + delimiter
            pattern = b"abc\\" + delimiter
            count, pad = divmod(MAX_FILE_BYTES - len(head) - 1, len(pattern))
            payload = head + pattern * count + b"a" * pad + b"\\"
            self.assertEqual(len(payload), MAX_FILE_BYTES)
            path = self.write("unterminated.js", payload)
            with self.subTest(delimiter=delimiter):
                self.run_scan(path, "result.scanned_files == 1 and len(result.findings) == 1")

    def test_five_mb_minified_js_hits_token_cap(self):
        prefix = b"const c=require('node:crypto');c.createSign('RSA-SHA256');"
        count, pad = divmod(MAX_FILE_BYTES - len(prefix), 4)
        path = self.write("bundle.js", prefix + b"a();" * count + b";" * pad)
        self.run_scan(path, "result.skip_reasons == {'token_limit': 1} and not result.findings")

    def test_python_bounds_large_and_deep_source(self):
        deep_not = b"bad = " + b"not " * 20_000 + b"True"
        deep_lambda = PYTHON_RSA + b"bad = " + b"lambda:" * 20_000 + b"True"
        wrapped = PYTHON_RSA + b"bad = (\n" + b"not\n" * 8_000 + b"True\n)\n"
        self.write("unary.py", deep_not)
        self.write("lambda.py", deep_lambda)
        self.write("wrapped.py", wrapped)
        self.write("large.py", PYTHON_RSA.ljust(MAX_FILE_BYTES, b" "))
        self.write("good.py", PYTHON_RSA)
        self.run_scan(
            self.root,
            "result.skip_reasons == {'python_complexity': 3, 'python_size_limit': 1} "
            "and result.scanned_files == 1 and len(result.findings) == 1",
        )

    def test_python_parser_errors_are_counted_and_scan_continues(self):
        self.write("good.py", PYTHON_RSA)
        self.write("memory.py", PYTHON_RSA + b"# test-memory\n")
        self.write("recurse.py", PYTHON_RSA + b"# test-recurse\n")
        parse = ast.parse

        def sometimes_fails(source):
            if "# test-memory" in source:
                raise MemoryError
            if "# test-recurse" in source:
                raise RecursionError
            return parse(source)

        with patch("pqmigrate.scan.python.ast.parse", side_effect=sometimes_fails):
            result = scan_report(self.root)
        self.assertEqual(result.skip_reasons, {"python_complexity": 2})
        self.assertEqual(result.scanned_files, 1)
        self.assertEqual([item.location.path for item in result.findings], ["good.py"])

    def test_reports_group_paths_and_collapse_hashes(self):
        sha = b"import hashlib\nhashlib.sha256(b'a')\nhashlib.sha256(b'b')\n"
        self.write("src/release.py", sha)
        self.write("src/other.py", sha)
        self.write("tests/test_release.py", PYTHON_RSA)
        self.write("tests/fixtures/key.py", PYTHON_RSA)
        result = scan_report(self.root)
        text = render_text(result)
        self.assertIn("Product code:", text)
        self.assertIn("Tests and fixtures:", text)
        self.assertEqual(text.count("SHA-256 (2 uses)"), 2)
        self.assertEqual(render_text(result, verbose=True).count("[info] SHA-256"), 4)
        parsed = json.loads(render_json(result))
        self.assertEqual(len(parsed["findings"]), 6)
        self.assertEqual(parsed["summary"], {"scanned_files": 4, "skipped": 0, "skip_reasons": {}})
        self.assertEqual(
            {item.location.path: item.path_kind for item in result.findings},
            {
                "src/other.py": "product",
                "src/release.py": "product",
                "tests/test_release.py": "test",
                "tests/fixtures/key.py": "fixture",
            },
        )

    def test_bundle_rules_are_cited(self):
        rules = load_rules()
        self.assertLessEqual(
            {
                "nist-fips-203",
                "nist-fips-204",
                "nist-fips-205",
                "nist-ir-8547",
                "cnsa-2.0",
                "nsa-cnsa-2.0-advisory",
            },
            rules.sources.keys(),
        )
        source_ids = {
            source for rule in rules.assets.values() for source in rule.profile.source_ids
        }
        self.assertTrue(source_ids)
        self.assertLessEqual(source_ids, rules.sources.keys())

    def test_cli_json_text_and_missing_input(self):
        path = self.write("source.py", PYTHON_RSA)
        args = [sys.executable, "-m", "pqmigrate.cli", "scan"]
        result = subprocess.run(
            [*args, str(path), "--format", "json"], capture_output=True, check=True
        )
        output = json.loads(result.stdout)
        self.assertEqual(output["findings"][0]["algorithm"], "RSA")
        self.assertEqual(output["sources"]["nist-fips-203"]["published"], "2024-08-13")
        self.assertEqual(result.stderr, b"")
        text = subprocess.run([*args, str(path)], capture_output=True, check=True)
        self.assertIn(b"1 finding.", text.stdout)
        missing = subprocess.run(
            [*args, str(self.root / "absent")], capture_output=True, check=False
        )
        self.assertEqual(missing.returncode, 1)
        self.assertIn(b"does not exist", missing.stderr)

    def test_cli_version_excludes_and_severity_threshold(self):
        self.write("target/a.py", PYTHON_RSA)
        self.write("target/nested/b.py", PYTHON_RSA)
        self.write("target/vendor/sub/c.py", PYTHON_RSA)
        self.write("nested/unrelated.txt", b"")
        self.write("vendor/unrelated.txt", b"")
        args = [sys.executable, "-m", "pqmigrate.cli"]
        version = subprocess.run([*args, "--version"], capture_output=True, check=True)
        self.assertIn(b"0.1.2", version.stdout)
        target = self.root / "target"
        args.extend(["scan", str(target), "--exclude", "nested/**", "--exclude", "vendor/**"])
        medium = subprocess.run(
            [*args, "--format", "json", "--fail-on", "medium"],
            cwd=self.root,
            capture_output=True,
            check=False,
        )
        self.assertEqual(medium.returncode, 1)
        payload = json.loads(medium.stdout)
        self.assertEqual(
            payload["summary"], {"scanned_files": 1, "skipped": 2, "skip_reasons": {"excluded": 2}}
        )
        self.assertEqual([item["location"]["path"] for item in payload["findings"]], ["a.py"])
        high = subprocess.run(
            [*args, "--fail-on", "high"], cwd=self.root, capture_output=True, check=True
        )
        self.assertIn(b"Scanned 1 file, skipped 2: 2 excluded.", high.stdout)
        empty = subprocess.run(
            [*args, "--exclude", "*.py"], cwd=self.root, capture_output=True, check=True
        )
        self.assertIn(b"Scanned 0 files, skipped 3: 3 excluded.", empty.stdout)
        self.assertIn(b"0 findings.", empty.stdout)
