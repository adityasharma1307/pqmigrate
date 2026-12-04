"""Regression tests for the third edge review (E20-E29)."""

import tempfile
import time
import unittest
from pathlib import Path

from pqmigrate.scan import scan_report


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


if __name__ == "__main__":
    unittest.main()
