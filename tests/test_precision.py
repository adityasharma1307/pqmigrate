"""Precision fixes from Product's Cut 3 dogfood (paramiko, qknot)."""

import tempfile
import unittest
from pathlib import Path

from pqmigrate.scan import scan


def scan_text(name: str, content: str):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        (root / name).write_text(content, encoding="utf-8")
        return scan(root)


class HashDigestTests(unittest.TestCase):
    def test_plain_sha256_digest_is_info_with_no_action_needed(self):
        (finding,) = scan_text("digest.py", "import hashlib\nhashlib.sha256(b'payload')\n")
        self.assertEqual(finding.severity, "info")
        self.assertTrue(finding.fix.startswith("No action needed"))
        self.assertNotIn("Grover", finding.fix)
        self.assertNotIn("security strength", finding.fix)
