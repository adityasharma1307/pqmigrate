import hashlib
import json
import re
import tempfile
import unittest
from importlib.resources import files
from pathlib import Path

from click.testing import CliRunner

from pqmigrate.cli import cli
from pqmigrate.model import Finding, Location
from pqmigrate.plan import SECTIONS, build_plan, load_plan_data, render_plan_json, render_plan_text
from pqmigrate.rules import load_rules


def finding(
    rule_id="source.ecdh",
    algorithm="ECDH",
    family="kex",
    lane="harvest_now_decrypt_later",
    severity="high",
    confidence="high",
    status="broken_by_shor",
    path="a.py",
    line=1,
    path_kind="product",
):
    return Finding(
        id=hashlib.sha256(f"{rule_id}{path}{line}".encode()).hexdigest(),
        rule_id=rule_id,
        algorithm=algorithm,
        family=family,
        lane=lane,
        severity=severity,
        quantum_status=status,
        location=Location(path, line),
        confidence=confidence,
        evidence_kind="source",
        fix=None,
        source_ids=("nist-ir-8547",),
        path_kind=path_kind,
    )


SIGNATURE = {"rule_id": "source.ed25519", "algorithm": "Ed25519", "family": "signature"}


class PlanTests(unittest.TestCase):
    def test_lanes_and_sections(self):
        plan = build_plan(
            [
                finding(**SIGNATURE, lane="forge_later", severity="medium"),
                finding(),
                finding("source.rsa.key", "RSA", "key", None, "medium"),
                finding(
                    "source.sha256", "SHA-256", "hash", None, "info", status="weakened_by_grover"
                ),
                finding("source.ml-kem", "ML-KEM", "kex", None, "info", status="pq_safe"),
            ]
        )
        self.assertEqual(
            [section.info.key for section in plan.sections],
            ["harvest_now_decrypt_later", "forge_later", "inspect", "low", "progress"],
        )
        self.assertEqual(plan.total_findings, 5)

    def test_order_by_severity_then_confidence_then_count(self):
        items = [finding("r.low-many", "DH", line=line, severity="low") for line in range(5)] + [
            finding("r.high-medium", "DH", confidence="medium"),
            finding("r.high-high-one", "DH"),
            finding("r.high-high-two", "DH", line=1),
            finding("r.high-high-two", "DH", line=2, path_kind="test"),
        ]
        section = build_plan(items).sections[0]
        self.assertEqual(
            [item.rule_id for item in section.items],
            ["r.high-high-two", "r.high-high-one", "r.high-medium", "r.low-many"],
        )
        top = section.items[0]
        self.assertEqual((top.count, top.test_count), (2, 1))
        self.assertEqual(section.items[-1].count, 5)
        self.assertEqual(len(section.items[-1].locations), 5)

    def test_every_item_has_a_cited_fix(self):
        sources = load_rules().sources
        plan = build_plan(
            [
                finding(),
                finding("source.dsa", "DSA", "signature", "forge_later", "medium"),
                finding("asset.rsa.cert", "RSA", "cert", "forge_later", "medium"),
                finding("source.rsa.encryption", "RSA", "cipher"),
                finding(**SIGNATURE, lane="forge_later", severity="medium"),
            ]
        )
        fixes = {
            item.algorithm + "/" + item.family: item.fix.id
            for s in plan.sections
            for item in s.items
        }
        self.assertEqual(
            fixes,
            {
                "ECDH/kex": "fix.key-exchange",
                "DSA/signature": "fix.dsa",
                "RSA/cert": "fix.certificate",
                "RSA/cipher": "fix.rsa-encryption",
                "Ed25519/signature": "fix.signature",
            },
        )
        for section in plan.sections:
            for item in section.items:
                self.assertTrue(item.fix.replace_with and item.fix.hybrid and item.fix.library)
                self.assertTrue(item.source_ids)
                self.assertLessEqual(set(item.source_ids), sources.keys())

    def test_plan_data_is_complete_and_cited(self):
        sections, fixes = load_plan_data()
        self.assertEqual(set(sections), set(SECTIONS))
        sources = load_rules().sources
        for fix in fixes:
            self.assertLessEqual(set(fix.source_ids), sources.keys())

    def test_slh_dsa_is_a_hedge_not_compliance(self):
        _, fixes = load_plan_data()
        text = files("pqmigrate.rules").joinpath("plan.yaml").read_text("utf-8")
        self.assertNotRegex(text.lower(), r"\bcomplian(t|ce)\b(?! route)")
        for fix in fixes:
            for field in (fix.replace_with, fix.hybrid, fix.library):
                self.assertNotIn("SLH-DSA", field)
            if fix.hedge is not None:
                self.assertIn("SLH-DSA", fix.hedge)
                self.assertIn("not a compliance route", fix.hedge)
                self.assertIn("CNSA 2.0 approves neither SLH-DSA nor Ed25519", fix.hedge)

    def test_items_research_left_unverified_are_absent(self):
        text = files("pqmigrate.rules").joinpath("plan.yaml").read_text("utf-8")
        for claim in ("Chrome 131", "FIPS 207", "14412", "M-26-15", "60,000", "Quantum Act"):
            self.assertNotIn(claim, text)

    def test_cli_plan_text_and_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(
                "from cryptography.hazmat.primitives.asymmetric import ec, ed25519\n"
                "ec.ECDH()\n"
                "ed25519.Ed25519PrivateKey.generate()\n",
                encoding="utf-8",
            )
            runner = CliRunner()
            text = runner.invoke(cli, ["plan", str(root)])
            self.assertEqual(text.exit_code, 0, text.output)
            self.assertLess(text.output.index("Lane 2"), text.output.index("Lane 1"))
            self.assertIn("Replace with: ML-KEM-768", text.output)
            self.assertIn("Hedge: For long-lived roots, SLH-DSA", text.output)
            data = json.loads(runner.invoke(cli, ["plan", str(root), "--format", "json"]).output)
            self.assertEqual(
                [section["key"] for section in data["sections"]],
                ["harvest_now_decrypt_later", "forge_later"],
            )
            cited = {key for s in data["sections"] for i in s["items"] for key in i["source_ids"]}
            self.assertLessEqual(cited, data["sources"].keys())
            missing = runner.invoke(cli, ["plan", str(root / "missing")])
            self.assertEqual(missing.exit_code, 1)
            self.assertIn("does not exist", missing.output)

    def test_empty_plan_says_rule_based(self):
        plan = build_plan([])
        self.assertIn("rule-based", render_plan_text(plan))
        self.assertEqual(json.loads(render_plan_json(plan))["sections"], [])

    def test_paths_are_escaped_in_text(self):
        text = render_plan_text(build_plan([finding(path="a\x1b[31m.py")]))
        self.assertIsNone(re.search("\x1b", text))
