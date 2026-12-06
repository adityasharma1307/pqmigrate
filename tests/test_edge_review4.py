"""Regression tests for the fourth edge review (E30-E33, E19)."""

import json
import os
import random
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from pqmigrate.cli import cli
from pqmigrate.report import MAX_LISTED_PATHS, render_json, render_text
from pqmigrate.report.cbom import render_cbom
from pqmigrate.report.html import render_html
from pqmigrate.report.sarif import render_sarif
from pqmigrate.scan import python as python_scan
from pqmigrate.scan import scan_report
from pqmigrate.scan.result import MAX_FINDINGS, MAX_FINDINGS_PER_FILE_RULE, SourceSkipped, reaches

RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
RSA_CALL = "rsa.generate_private_key(65537, 2048)\n"
OAEP = (
    "from cryptography.hazmat.primitives.asymmetric import padding\n"
    "padding.OAEP(mgf=None, algorithm=None, label=None)\n"
)


def pem_private_key() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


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


def own_component(rule_id, line):
    values = {"rule_id": rule_id, "confidence": "high", "evidence_kind": "source"}
    return {
        "type": "cryptographic-asset",
        "name": "RSA",
        "cryptoProperties": {"assetType": "algorithm"},
        "evidence": {"occurrences": [{"location": "app.py", "line": line}]},
        "properties": [
            {"name": f"pqmigrate:{key}", "value": value} for key, value in values.items()
        ],
    }


class FindingCapTests(TemporaryRoot):
    """E30: findings are listed up to 50 per rule in a file and 10,000 per scan; the rest
    are counted by severity, reported in every format, and still decide --fail-on."""

    def test_at_most_50_per_rule_in_a_file(self):
        self.write("app.py", RSA + RSA_CALL * 120 + OAEP)
        self.write("other.py", RSA + RSA_CALL * 3)
        report = scan_report(self.root)
        listed = [(item.location.path, item.rule_id) for item in report.findings]
        self.assertEqual(listed.count(("app.py", "source.rsa.key")), MAX_FINDINGS_PER_FILE_RULE)
        self.assertEqual(listed.count(("app.py", "source.rsa.encryption")), 1)
        self.assertEqual(listed.count(("other.py", "source.rsa.key")), 3)
        self.assertEqual(report.findings_not_shown, 70)
        self.assertEqual(report.not_shown_severities, {"medium": 70})
        # The first 50 by line are the ones listed.
        lines = sorted(
            item.location.line
            for item in report.findings
            if item.location.path == "app.py" and item.rule_id == "source.rsa.key"
        )
        self.assertEqual(lines, list(range(2, 52)))

    def test_at_most_10000_per_scan_most_severe_first(self):
        for index in range(205):
            self.write(f"a{index:03}.py", RSA + RSA_CALL * 50)
        self.write("z_last.py", OAEP)
        report = scan_report(self.root)
        self.assertEqual(len(report.findings), MAX_FINDINGS)
        self.assertEqual(report.findings_not_shown, 205 * 50 + 1 - MAX_FINDINGS)
        self.assertEqual(report.not_shown_severities, {"medium": 251})
        self.assertIn("source.rsa.encryption", {item.rule_id for item in report.findings})
        result = CliRunner().invoke(cli, ["scan", str(self.root), "--fail-on", "high"])
        self.assertEqual(result.exit_code, 1)

    def test_the_note_is_in_all_five_formats(self):
        self.write("app.py", RSA + RSA_CALL * 60)
        report = scan_report(self.root)
        text = render_text(report)
        self.assertIn("50 findings.", text)
        self.assertIn("10 more findings not shown (at most 50 per rule in a file", text)
        self.assertIn("they still count for --fail-on", text)
        summary = json.loads(render_json(report))["summary"]
        self.assertEqual(summary["findings_not_shown"], 10)
        self.assertEqual(summary["not_shown_by_severity"], {"medium": 10})
        run = json.loads(render_sarif(report))["runs"][0]
        self.assertEqual(run["properties"]["findings_not_shown"], 10)
        self.assertEqual(run["properties"]["not_shown_by_severity"], {"medium": 10})
        notes = [
            item["message"]["text"] for item in run["invocations"][0]["toolExecutionNotifications"]
        ]
        self.assertTrue(any("10 more findings not shown" in note for note in notes))
        self.assertIn("10 more findings not shown", render_html(report))
        properties = {
            row["name"]: row["value"]
            for row in json.loads(render_cbom(report))["metadata"]["properties"]
        }
        self.assertEqual(properties["pqmigrate:findings_not_shown"], "10")
        self.assertEqual(properties["pqmigrate:not_shown:medium"], "10")

    def test_nothing_capped_adds_no_summary_keys(self):
        self.write("app.py", RSA + RSA_CALL)
        summary = json.loads(render_json(scan_report(self.root)))["summary"]
        self.assertNotIn("findings_not_shown", summary)
        self.assertNotIn("not_shown_by_severity", summary)
        self.assertNotIn("more findings not shown", render_text(scan_report(self.root)))

    def test_a_dropped_high_still_trips_fail_on_high(self):
        # The ingest cap keeps the first 10,000 in file order, so the one high-severity
        # finding (RSA encryption) at the end is dropped, yet --fail-on high still fails.
        components = [own_component("source.rsa.key", line) for line in range(1, 10_001)]
        components.append(own_component("source.rsa.encryption", 20_000))
        cbom = self.write(
            "forged.cdx.json",
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}),
        )
        empty = self.root / "empty"
        empty.mkdir()
        result = CliRunner().invoke(
            cli, ["scan", str(empty), "--ingest", str(cbom), "--format", "json"]
        )
        report = json.loads(result.output)
        self.assertNotIn("high", {item["severity"] for item in report["findings"]})
        self.assertEqual(report["summary"]["not_shown_by_severity"], {"high": 1})
        for command in (
            ["scan", str(empty), "--ingest", str(cbom), "--fail-on", "high"],
            ["plan", str(cbom), "--fail-on", "high"],
        ):
            with self.subTest(command=command[0]):
                self.assertEqual(CliRunner().invoke(cli, command).exit_code, 1)

    def test_reaches_counts_not_shown_severities(self):
        self.assertTrue(reaches([], {"high": 1}, "high"))
        self.assertTrue(reaches([], {"high": 1}, "low"))
        self.assertFalse(reaches([], {"medium": 3, "high": 0}, "high"))
        self.assertFalse(reaches([], {}, "info"))

    def test_hash_parameters_past_the_cap_are_not_counted(self):
        lines = "ec.ECDSA(hashes.SHA256())\n" * 60
        self.write(
            "sign.py",
            "from cryptography.hazmat.primitives.asymmetric import ec\n"
            "from cryptography.hazmat.primitives import hashes\n" + lines,
        )
        report = scan_report(self.root)
        self.assertEqual({item.rule_id for item in report.findings}, {"source.ecdsa"})
        self.assertEqual(report.not_shown_severities, {"medium": 10})

    def test_plan_reports_scan_findings_not_shown(self):
        self.write("app.py", RSA + RSA_CALL * 60)
        text = CliRunner().invoke(cli, ["plan", str(self.root)]).output
        self.assertIn("10 more findings not shown", text)
        plan = json.loads(
            CliRunner().invoke(cli, ["plan", str(self.root), "--format", "json"]).output
        )
        self.assertEqual(plan["findings_not_shown"], 10)


@unittest.skipIf(os.name == "nt", "creating symlinks needs privileges on Windows")
class OutputDotDotTests(TemporaryRoot):
    """E31: `--output link/../x` would land beside the link's target, so `..` is refused."""

    def test_dot_dot_through_a_link_is_refused(self):
        self.write("tree/app.py", RSA + RSA_CALL)
        (self.root / "far" / "deep").mkdir(parents=True)
        (self.root / "lnk").symlink_to(self.root / "far" / "deep", target_is_directory=True)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(self.root)
        for output in ("lnk/../escaped.txt", str(self.root / "lnk" / ".." / "escaped.txt")):
            with self.subTest(output=output):
                result = CliRunner().invoke(
                    cli, ["scan", str(self.root / "tree"), "--output", output]
                )
                self.assertEqual(result.exit_code, 1, result.output)
                self.assertIn("'..' component", result.output)
        self.assertFalse((self.root / "far" / "escaped.txt").exists())
        self.assertFalse((self.root / "escaped.txt").exists())

    def test_a_plain_relative_path_is_written(self):
        self.write("tree/app.py", RSA + RSA_CALL)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(self.root)
        result = CliRunner().invoke(cli, ["scan", "tree", "--output", "out.txt"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue((self.root / "out.txt").is_file())


class TestNamedKeyFileTests(TemporaryRoot):
    """E32: file-name test rules apply to source files only, and the downgrade count is
    shown in HTML and CBOM metadata too."""

    def test_key_files_named_like_tests_outside_test_dirs_stay_product(self):
        for name in ("deploy/test_server.key", "deploy/server.spec.crt", "deploy/x.test.pem"):
            self.write(name, pem_private_key())
        report = scan_report(self.root)
        self.assertEqual(
            {(item.path_kind, item.severity) for item in report.findings}, {("product", "medium")}
        )
        self.assertEqual(report.downgraded_in_tests, 0)
        result = CliRunner().invoke(cli, ["scan", str(self.root), "--fail-on", "low"])
        self.assertEqual(result.exit_code, 1)

    def test_a_key_in_a_test_source_file_or_test_dir_is_still_lowered(self):
        key = pem_private_key().decode()
        self.write("src/test_keys.py", f'KEY = """\n{key}"""\n')
        self.write("tests/server.key", pem_private_key())
        report = scan_report(self.root)
        self.assertEqual({item.severity for item in report.findings}, {"info"})
        self.assertEqual(report.downgraded_in_tests, 2)
        html = render_html(report)
        self.assertIn(
            "2 static test keys or certificates under tests or fixtures lowered to info", html
        )
        properties = {
            row["name"]: row["value"]
            for row in json.loads(render_cbom(report))["metadata"]["properties"]
        }
        self.assertEqual(properties["pqmigrate:downgraded_in_tests"], "2")

    def test_ingest_recomputes_the_count_and_ignores_the_metadata(self):
        self.write("tree/deploy/test_server.key", pem_private_key())
        self.write("tree/tests/server.key", pem_private_key())
        document = json.loads(render_cbom(scan_report(self.root / "tree")))
        for row in document["metadata"]["properties"]:
            if row["name"] == "pqmigrate:downgraded_in_tests":
                row["value"] = "999"
        cbom = self.write("forged.cdx.json", json.dumps(document))
        empty = self.root / "empty"
        empty.mkdir()
        result = CliRunner().invoke(
            cli, ["scan", str(empty), "--ingest", str(cbom), "--format", "json"]
        )
        report = json.loads(result.output)
        self.assertEqual(report["summary"]["downgraded_in_tests"], 1)
        severities = {item["location"]["path"]: item["severity"] for item in report["findings"]}
        self.assertEqual(
            severities, {"deploy/test_server.key": "medium", "tests/server.key": "info"}
        )


class ListedPathCapTests(TemporaryRoot):
    """E33: archive, ignored-directory and skipped-path lists stop at 1,000 in every
    format, with the totals kept, so a CBOM of a hostile tree stays ingestible."""

    def setUp(self):
        super().setUp()
        for index in range(MAX_LISTED_PATHS + 5):
            (self.root / f"a{index:04}.zip").write_bytes(b"")
        for index in range(MAX_LISTED_PATHS + 3):
            (self.root / f"p{index:04}" / "node_modules").mkdir(parents=True)
        self.report = scan_report(self.root)

    def test_every_format_lists_at_most_1000_and_keeps_totals(self):
        self.assertEqual(len(self.report.archives), MAX_LISTED_PATHS + 5)
        document = json.loads(render_json(self.report))
        notes = document["coverage_notes"]
        self.assertEqual(len(notes["archives_not_unpacked"]), MAX_LISTED_PATHS)
        self.assertEqual(notes["archives_total"], MAX_LISTED_PATHS + 5)
        self.assertEqual(len(notes["ignored_directories"]), MAX_LISTED_PATHS)
        self.assertEqual(notes["ignored_directories_total"], MAX_LISTED_PATHS + 3)
        self.assertEqual(len(document["skipped_paths"]), MAX_LISTED_PATHS)
        self.assertEqual(document["summary"]["skipped_paths_not_listed"], 3)
        properties = json.loads(render_sarif(self.report))["runs"][0]["properties"]
        self.assertEqual(len(properties["skipped_paths"]), MAX_LISTED_PATHS)
        self.assertEqual(properties["skipped_paths_total"], MAX_LISTED_PATHS + 3)
        self.assertEqual(len(properties["coverage_notes"]["archives_not_unpacked"]), 1000)
        rows = json.loads(render_cbom(self.report))["metadata"]["properties"]
        names = [row["name"] for row in rows]
        self.assertEqual(names.count("pqmigrate:archive-not-unpacked"), MAX_LISTED_PATHS)
        self.assertEqual(names.count("pqmigrate:skipped-path"), MAX_LISTED_PATHS)
        values = {row["name"]: row["value"] for row in rows}
        self.assertEqual(values["pqmigrate:archives_not_unpacked"], str(MAX_LISTED_PATHS + 5))
        self.assertEqual(values["pqmigrate:archives_not_listed"], "5")
        self.assertEqual(values["pqmigrate:skipped_paths_not_listed"], "3")
        self.assertIn("1005 archives not unpacked", render_text(self.report))

    def test_the_cbom_stays_small(self):
        # At most 1,000 skipped paths and 1,000 archives are listed (about 210 KB here);
        # 100,000 archives gave a 10 MB CBOM that --ingest refused (8 MB cap).
        self.assertLess(len(render_cbom(self.report)), 500_000)


class IngestedPathTests(TemporaryRoot):
    """E19: a `..`, absolute or drive location in an ingested CBOM never reaches a report
    as a path, so it cannot look like a file outside (or inside) the checkout."""

    HOSTILE = [
        "../../../etc/passwd",
        "/etc/passwd",
        "a/../../b",
        "..\\..\\x",
        "C:\\Windows\\x",
        "./x",
    ]

    def ingest(self, location, fmt):
        component = own_component("source.rsa.key", 3)
        component["evidence"]["occurrences"][0]["location"] = location
        document = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [component],
        }
        cbom = self.write("in.cdx.json", json.dumps(document))
        (self.root / "empty").mkdir(exist_ok=True)
        result = CliRunner().invoke(
            cli, ["scan", str(self.root / "empty"), "--ingest", str(cbom), "--format", fmt]
        )
        self.assertEqual(result.exit_code, 0, result.output)
        return result.output

    def test_no_format_carries_the_hostile_path(self):
        for location in self.HOSTILE:
            for fmt in ("text", "json", "sarif", "html", "cbom"):
                with self.subTest(location=location, format=fmt):
                    output = self.ingest(location, fmt)
                    self.assertNotIn("passwd", output)
                    self.assertNotIn("Windows", output)
                    self.assertIn("RSA", output)

    def test_sarif_uri_is_a_plain_relative_name(self):
        for location in self.HOSTILE:
            with self.subTest(location=location):
                run = json.loads(self.ingest(location, "sarif"))["runs"][0]
                uri = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
                    "uri"
                ]
                self.assertTrue(uri.startswith("in.cdx.json%23"), uri)
                self.assertNotIn("..", uri)
                self.assertFalse(uri.startswith("/"))

    def test_ordinary_nested_paths_are_kept(self):
        for location in ("src/app.py", "src/a..b/app.py", ".github/x.py"):
            with self.subTest(location=location):
                found = json.loads(self.ingest(location, "json"))["findings"]
                self.assertEqual(found[0]["location"]["path"], location)


class StatementShortcutTests(unittest.TestCase):
    """The tokenizer pass is skipped only when it could not have refused the file."""

    PIECES = ["x", "1", "+", ",", "(", ")", "[", "]", "{", "}", "'", '"', "'a'", '"b"', "#",
              "\\", "\n", "\n", "\n", " ", "f(", "))", '"""', "\t", "'(", ")'", "# (", "\r"]  # fmt: skip

    def exact_refuses(self, source):
        try:
            python_scan._check_statements(source)
        except SourceSkipped:
            return True
        except Exception:  # noqa: BLE001 - a tokenizer error is not a complexity refusal
            return False
        return False

    def test_a_shortcut_never_lets_through_a_file_the_exact_check_refuses(self):
        rng = random.Random(1234)
        shortcuts = refusals = 0
        for _ in range(6000):
            pool = [*rng.sample(self.PIECES, rng.randint(3, 8)), "x", "\n"]
            source = "".join(rng.choice(pool) for _ in range(rng.randint(5, 60)))
            with unittest.mock.patch.object(python_scan, "_MAX_STATEMENT_TOKENS", 8):
                shortcut = python_scan._statements_are_short(source)
                refused = self.exact_refuses(source)
            shortcuts += shortcut
            refusals += refused
            if shortcut:
                self.assertFalse(refused, repr(source))
        # Both outcomes were really exercised.
        self.assertGreater(shortcuts, 100)
        self.assertGreater(refusals, 100)

    def test_known_shapes(self):
        short = "import os\nx = f(1, 'a)')  # (\n" * 100
        self.assertTrue(python_scan._statements_are_short(short))
        for source in (
            "x = (\n" + "1,\n" * 2000 + ")\n",
            "x = 1 + \\\n" + "1 + \\\n" * 2000 + "1\n",
            'x = """\n' + "a\n" * 2000 + '"""\n',
            "x = f(" + "1, " * 2000 + ")\n",
            "x = (')'\n" + "1,\n" * 2000 + ")\n",
        ):
            self.assertFalse(python_scan._statements_are_short(source))

    def test_a_huge_multi_line_statement_is_still_refused(self):
        with self.assertRaises(SourceSkipped):
            list(python_scan.calls("x = [\n" + "1,\n" * 2000 + "]\n"))


if __name__ == "__main__":
    unittest.main()
