"""Rust and C/C++ detectors (CTO Cut 3, M3) over tests/fixtures/native_corpus.yaml."""

import tempfile
import unittest
from pathlib import Path

import yaml

from pqmigrate.scan import scan

CORPUS = yaml.safe_load(
    (Path(__file__).parent / "fixtures" / "native_corpus.yaml").read_text(encoding="utf-8")
)


def run(case):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        target = root / case["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(case["content"], encoding="utf-8")
        return scan(root)


class NativeCorpusTests(unittest.TestCase):
    def test_positive_cases_are_found(self):
        for language, sets in CORPUS.items():
            for case in sets["positive"]:
                with self.subTest(language=language, case=case["id"]):
                    findings = run(case)
                    self.assertEqual(
                        sorted((item.rule_id, item.location.line) for item in findings),
                        sorted((item["rule_id"], item["line"]) for item in case["findings"]),
                    )
                    for expected in case["findings"]:
                        if "quantum_status" in expected:
                            (match,) = [f for f in findings if f.rule_id == expected["rule_id"]]
                            self.assertEqual(match.quantum_status, expected["quantum_status"])

    def test_benign_look_alikes_have_no_findings(self):
        false_positives = []
        for language, sets in CORPUS.items():
            for case in sets["benign"]:
                with self.subTest(language=language, case=case["id"]):
                    findings = run(case)
                    false_positives.extend(findings)
                    self.assertEqual(findings, [])
        counts = ", ".join(
            f"{language}: {len(sets['positive'])} positive, {len(sets['benign'])} benign"
            for language, sets in CORPUS.items()
        )
        print(f"\nNative corpus: {counts}; {len(false_positives)} false positives.")

    def test_corpus_size_floor(self):
        for language in CORPUS:
            self.assertGreaterEqual(len(CORPUS[language]["positive"]), 10)
            self.assertGreaterEqual(len(CORPUS[language]["benign"]), 10)
        ids = [case["id"] for sets in CORPUS.values() for kind in sets.values() for case in kind]
        self.assertEqual(len(ids), len(set(ids)))


class HostileNativeInputTests(unittest.TestCase):
    def test_deep_use_nesting_and_unterminated_tokens_do_not_crash(self):
        cases = {
            "deep.rs": "use a::" + "{b::" * 20_000 + "c" + "}" * 20_000 + ";\n",
            "raw.rs": 'r#"' + "x" * 100_000,
            "lifetimes.rs": "'a " * 50_000,
            "string.rs": '"' + "rsa::RsaPrivateKey::new(r, 1)" * 1_000,
            "deep.c": "#include <openssl/rsa.h>\n" + "(" * 100_000,
        }
        for name, content in cases.items():
            with self.subTest(name=name):
                self.assertEqual(run({"path": name, "content": content}), [])
