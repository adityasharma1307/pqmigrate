import json
import tempfile
import unittest
from pathlib import Path

import yaml

from pqmigrate.report import render_json, render_text
from pqmigrate.rules import load_rules
from pqmigrate.scan import scan, scan_report

CORPUS = yaml.safe_load(
    (Path(__file__).parent / "fixtures" / "config_corpus.yaml").read_text(encoding="utf-8")
)


def _scan_case(case, directory: str):
    root = Path(directory).resolve()
    path = root / case["path"]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(case["content"], encoding="utf-8")
    return scan(root)


class ConfigCorpusTests(unittest.TestCase):
    def test_positive_cases(self):
        sources = load_rules().sources
        for case in CORPUS["positive"]:
            with self.subTest(case=case["id"]), tempfile.TemporaryDirectory() as directory:
                findings = _scan_case(case, directory)
                actual = [
                    {"rule_id": item.rule_id, "line": item.location.line}
                    | ({"key_size_bits": item.key_size_bits} if item.key_size_bits else {})
                    for item in findings
                ]
                expected = [
                    {key: value for key, value in row.items() if key != "confidence"}
                    for row in case["findings"]
                ]
                self.assertEqual(actual, expected)
                for item, row in zip(findings, case["findings"], strict=True):
                    if "confidence" in row:
                        self.assertEqual(item.confidence, row["confidence"])
                for item in findings:
                    self.assertEqual(item.location.path, case["path"])
                    self.assertIsNone(item.location.snippet)
                    self.assertLessEqual(set(item.source_ids), sources.keys())

    def test_benign_cases_have_no_findings(self):
        self.assertGreaterEqual(len(CORPUS["benign"]), len(CORPUS["positive"]) - 3)
        false_positives = []
        for case in CORPUS["benign"]:
            with tempfile.TemporaryDirectory() as directory:
                if _scan_case(case, directory):
                    false_positives.append(case["id"])
        self.assertEqual(false_positives, [])

    def test_key_literals_are_not_reported(self):
        case = next(item for item in CORPUS["positive"] if item["id"] == "git-ssh-rsa-literal")
        with tempfile.TemporaryDirectory() as directory:
            _scan_case(case, directory)
            report = scan_report(Path(directory).resolve())
        for output in (render_text(report), render_json(report)):
            self.assertNotIn("AAAAB3Nza", output)
        self.assertEqual(json.loads(render_json(report))["findings"][0]["algorithm"], "RSA")

    def test_binary_and_unrelated_files_are_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "sshd_config").write_bytes(b"KexAlgorithms diffie-hellman-group14-sha1\0")
            (root / "notes.txt").write_text("KexAlgorithms diffie-hellman-group14-sha1\n")
            self.assertEqual(scan(root), [])
