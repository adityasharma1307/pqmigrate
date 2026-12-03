import tempfile
import unittest
from pathlib import Path

import yaml

from pqmigrate.scan import scan

CASES = yaml.safe_load(
    (Path(__file__).parent / "fixtures" / "dogfood.yaml").read_text(encoding="utf-8")
)


def run(case):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        (root / case["path"]).write_text(case["content"], encoding="utf-8")
        return scan(root)


class IndirectModuleTests(unittest.TestCase):
    def test_indirect_positives_are_found_with_medium_confidence(self):
        for case in CASES["positive"]:
            with self.subTest(case=case["id"]):
                findings = run(case)
                self.assertEqual(
                    [(item.rule_id, item.location.line) for item in findings],
                    [(item["rule_id"], item["line"]) for item in case["findings"]],
                )
                self.assertTrue(all(item.confidence == "medium" for item in findings))

    def test_indirect_look_alikes_are_not_reported(self):
        for case in CASES["benign"]:
            with self.subTest(case=case["id"]):
                self.assertEqual(run(case), [])


class DilithiumPyRuleTests(unittest.TestCase):
    def test_rule_is_progress_cited_and_flags_the_caveat(self):
        from pqmigrate.rules import load_rules

        rules = load_rules()
        self.assertIn("dilithium-py", rules.sources)
        self.assertTrue(rules.sources["dilithium-py"].url.startswith("https://pypi.org/"))
        (finding,) = run(CASES["direct"][0])
        self.assertEqual(finding.quantum_status, "pq_safe")
        self.assertEqual(finding.severity, "info")
        self.assertIn("dilithium-py", finding.source_ids)
        self.assertIn("educational", finding.fix)
        self.assertIn("pre-standard", finding.fix)

    def test_direct_dilithium_py_cases(self):
        for case in CASES["direct"]:
            with self.subTest(case=case["id"]):
                findings = run(case)
                self.assertEqual(
                    [(item.rule_id, item.location.line) for item in findings],
                    [(item["rule_id"], item["line"]) for item in case["findings"]],
                )
