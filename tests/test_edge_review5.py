"""Regression tests for the last edge-review items (E16 lexer gaps, hostile names)."""

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import hostile_names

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


class CLexerTests(TemporaryRoot):
    """E16: C and C++ spellings of an include, line splices and raw strings."""

    CALL = "void f(void){ RSA_generate_key_ex(r, 2048, e, NULL); }\n"
    RSA = [("source.rsa.key", 2)]

    def test_plain_include_is_the_control(self):
        self.assertEqual(self.found("a.c", "#include <openssl/rsa.h>\n" + self.CALL), self.RSA)

    def test_trigraph_and_digraph_include(self):
        self.assertEqual(self.found("a.c", "??=include <openssl/rsa.h>\n" + self.CALL), self.RSA)
        self.assertEqual(self.found("b.c", "%:include <openssl/rsa.h>\n" + self.CALL), self.RSA)

    def test_include_through_a_macro(self):
        text = "#define H <openssl/rsa.h>\n#include H\n"
        self.assertEqual(self.found("a.c", text + self.CALL), [("source.rsa.key", 3)])
        text = '#define H "openssl/rsa.h"\n#include H\n'
        self.assertEqual(self.found("b.c", text + self.CALL), [("source.rsa.key", 3)])

    def test_a_macro_for_another_header_is_not_a_crypto_include(self):
        text = "#define H <stdio.h>\n#include H\n"
        self.assertEqual(self.found("a.c", text + self.CALL), [])
        self.assertEqual(self.found("b.c", "#include H\n" + self.CALL), [])

    def test_include_split_by_a_line_continuation(self):
        text = "#inc\\\nlude <openssl/rsa.h>\n" + self.CALL
        self.assertEqual(self.found("a.c", text), [("source.rsa.key", 3)])
        text = "#include <openssl/\\\nrsa.h>\n" + self.CALL
        self.assertEqual(self.found("b.c", text), [("source.rsa.key", 3)])
        text = "#include <openssl/rsa.h>\r\nvoid f(void){ RSA_gener\\\r\nate_key_ex(r, 2048, e, NULL); }\r\n"
        self.assertEqual(self.found("c.c", text), self.RSA)

    def test_a_continued_line_comment_hides_the_next_line(self):
        text = "#include <openssl/rsa.h>\n// note \\\nRSA_generate_key_ex(r, 2048, e, NULL);\n"
        self.assertEqual(self.found("a.c", text), [])
        text = "#include <openssl/rsa.h>\n// note\nRSA_generate_key_ex(r, 2048, e, NULL);\n"
        self.assertEqual(self.found("b.c", text), [("source.rsa.key", 3)])

    def test_a_raw_string_is_not_code(self):
        text = '#include <openssl/rsa.h>\nconst char *d = R"(\nRSA_generate_key_ex(r, 2048, e, NULL);\n)";\n'
        self.assertEqual(self.found("a.cpp", text), [])
        text = '#include <openssl/rsa.h>\nconst char *d = u8R"x(\n)" RSA_generate_key_ex(r, 2048, e, NULL);\n)x";\n'
        self.assertEqual(self.found("b.cpp", text), [])

    def test_code_after_a_raw_string_is_found_with_its_line(self):
        text = '#include <openssl/rsa.h>\nconst char *d = R"(\nx\n)";\n' + self.CALL
        self.assertEqual(self.found("a.cpp", text), [("source.rsa.key", 5)])

    def test_hostile_splices_and_raw_strings_are_linear(self):
        started = time.perf_counter()
        for name, text in (
            ("a.c", "#include <openssl/rsa.h>\n" + "\\\n" * 300_000 + "x"),
            ("b.c", "#include <openssl/rsa.h>\n// " + "x\\\n" * 200_000),
            ("c.cpp", "#include <openssl/rsa.h>\n" + 'R"abc(' * 100_000),
        ):
            self.found(name, text)
        self.assertLess(time.perf_counter() - started, 3.0)


class HostileNameRulesTests(unittest.TestCase):
    """The platform rules behind the hostile-name tests, checked on any platform by
    pretending to be Windows or macOS. The tests that write such names skip a name only with
    the reason given here."""

    CONTROL = "unsafe\x1b[31m\n.py"
    BACKSLASH = r"unsafe\x1b[31m\n.py"
    PORTABLE = "unsafe\u202e'onmouseover=x;$(id)&.py"
    SURROGATE = hostile_names.undecodable(b"bad\xff.py")

    def reason(self, name, *, system):
        os_name = "nt" if system == "windows" else "posix"
        platform = "darwin" if system == "macos" else "linux"
        with (
            mock.patch.object(hostile_names.os, "name", os_name),
            mock.patch.object(hostile_names.sys, "platform", platform),
        ):
            return hostile_names.unsupported(name)

    def test_windows(self):
        self.assertIn("NTFS forbids '\\x1b'", self.reason(self.CONTROL, system="windows"))
        self.assertIn("NTFS forbids '\\\\'", self.reason(self.BACKSLASH, system="windows"))
        self.assertIn("UTF-16", self.reason(self.SURROGATE, system="windows"))
        self.assertIn("NTFS forbids '\"'", self.reason('a".py', system="windows"))
        self.assertIn("trailing dots", self.reason("a.py.", system="windows"))
        self.assertIsNone(self.reason(self.PORTABLE, system="windows"))

    def test_macos(self):
        for name in (self.CONTROL, self.BACKSLASH, self.PORTABLE):
            self.assertIsNone(self.reason(name, system="macos"), name)
        self.assertIn("valid UTF-8", self.reason(self.SURROGATE, system="macos"))
        self.assertIn("255", self.reason("a" * 256, system="macos"))

    def test_linux_holds_every_name(self):
        for name in (self.CONTROL, self.BACKSLASH, self.PORTABLE, self.SURROGATE):
            self.assertIsNone(self.reason(name, system="linux"), name)

    def test_the_portable_name_is_written_here(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertIsNotNone(hostile_names.write(root, self.PORTABLE, b"x"))
            self.assertEqual((root / self.PORTABLE).read_bytes(), b"x")


if __name__ == "__main__":
    unittest.main()
