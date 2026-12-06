"""Regression tests for the last edge-review items (E16 lexer gaps, hostile names)."""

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

    def found(self, name, text):
        self.write(name, text)
        return [
            (item.rule_id, item.location.line)
            for item in scan_report(self.root).findings
            if item.location.path == name
        ]


class RustLexerTests(TemporaryRoot):
    """E16: Rust block comments nest, and a stray `use` does not hide the code after it."""

    CALL = "use openssl::rsa::Rsa;\nfn f() { Rsa::generate(2048); }\n"

    def test_code_inside_a_nested_comment_is_not_code(self):
        text = "/* outer /* inner */ " + self.CALL.replace("\n", " ") + " */\n"
        self.assertEqual(self.found("a.rs", text), [])

    def test_code_after_a_nested_comment_is_found(self):
        text = "/* a /* b */ c */\n" + self.CALL
        self.assertEqual(self.found("a.rs", text), [("source.rsa.key", 3)])

    def test_a_flat_comment_still_ends_at_the_first_close(self):
        self.assertEqual(self.found("a.rs", "/* a */\n" + self.CALL), [("source.rsa.key", 3)])

    def test_an_unterminated_nested_comment_runs_to_the_end(self):
        self.assertEqual(self.found("a.rs", "/* /* */\n" + self.CALL), [])

    def test_deep_nesting_is_linear(self):
        started = time.perf_counter()
        text = self.CALL + "/* " * 200_000 + "*/ " * 200_000
        self.assertEqual(self.found("a.rs", text), [("source.rsa.key", 2)])
        self.assertLess(time.perf_counter() - started, 3.0)

    def test_a_stray_use_without_a_semicolon_does_not_hide_later_code(self):
        text = "use openssl::rsa::Rsa;\nuse\nfn f() { Rsa::generate(2048); }\n"
        self.assertEqual(self.found("a.rs", text), [("source.rsa.key", 3)])

    def test_a_stray_use_before_a_block_does_not_hide_it(self):
        text = "use openssl::rsa::Rsa;\nuse a::b\nstruct S;\nfn f() { Rsa::generate(2048); }\n"
        self.assertEqual(self.found("a.rs", text), [("source.rsa.key", 4)])

    def test_real_use_declarations_still_bind(self):
        text = "use openssl::rsa::{Rsa as R};\nfn f() { R::generate(2048); }\n"
        self.assertEqual(self.found("a.rs", text), [("source.rsa.key", 2)])
        text = "pub use openssl::rsa::*;\nfn f() { Rsa::generate(2048); }\n"
        self.assertEqual(self.found("b.rs", text), [("source.rsa.key", 2)])


if __name__ == "__main__":
    unittest.main()
