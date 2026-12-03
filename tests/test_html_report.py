import re
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from test_reports import write_tree

from pqmigrate.model import Finding, Location
from pqmigrate.report.html import render_html
from pqmigrate.scan import scan_report
from pqmigrate.scan.result import ScanResult

HOSTILE_PATHS = [
    "<script>alert(1)</script>.py",
    '"><img src=x onerror=alert(1)>.pem',
    "</style><style>*{display:none}</style>.go",
    "javascript:alert(1)//.java",
    "a&b&amp;.js",
    "evil\u202egnp.py",
    "term\x1b[31mred\n.py",
    "' onmouseover='alert(1).ts",
]


def finding(path: str, index: int, **changes) -> Finding:
    values = dict(
        id=f"{index:064x}",
        rule_id="source.rsa.key",
        algorithm="RSA",
        family="key",
        lane=None,
        severity="medium",
        quantum_status="broken_by_shor",
        location=Location(path, index + 1),
        confidence="high",
        evidence_kind="source",
        fix="Identify how this key is used.",
        source_ids=("nist-ir-8547",),
    )
    values.update(changes)
    return Finding(**values)


class TagCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags: list[str] = []
        self.attributes: list[tuple[str, str | None]] = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attributes.extend(attrs)


class HtmlReportTests(unittest.TestCase):
    def test_hostile_file_names_are_escaped(self):
        findings = [finding(path, i) for i, path in enumerate(HOSTILE_PATHS)]
        findings.append(
            finding("tests/<b>bold</b>.py", 99, path_kind="test", algorithm="<i>ECDH</i>")
        )
        output = render_html(ScanResult(findings, 9, {"<marquee>": 2}))
        parser = TagCollector()
        parser.feed(output)
        allowed = {
            "html", "head", "meta", "title", "style", "body", "h1", "h2", "p", "div", "b",
            "ul", "ol", "li", "span", "br", "table", "thead", "tbody", "tr", "th", "td",
            "details", "summary", "a",
        }  # fmt: skip
        self.assertLessEqual(set(parser.tags), allowed)
        self.assertEqual(parser.tags.count("style"), 1)
        self.assertEqual(parser.tags.count("b"), 10)  # 7 summary cards and 3 lane labels only
        names = {name for name, _ in parser.attributes}
        self.assertLessEqual(names, {"lang", "charset", "http-equiv", "content", "name", "class",
                                     "href", "style"})  # fmt: skip
        for name, value in parser.attributes:
            if name == "href":
                self.assertTrue(value.startswith("https://"), value)
        self.assertNotIn("\x1b", output)
        self.assertNotIn("\u202e", output)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;.py", output)
        self.assertIn("a&amp;b&amp;amp;.js", output)
        self.assertIn("evil\\u202egnp.py", output)
        self.assertIn("&lt;marquee&gt;", output)

    def test_self_contained(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            secrets = write_tree(root)
            output = render_html(scan_report(root))
        self.assertIn("src/app.py:2", output)
        lowered = output.lower()
        for marker in ("<script", "<link", "<img", "<iframe", "@import", "url(", " src="):
            self.assertNotIn(marker, lowered)
        self.assertIn("default-src 'none'", output)
        for value in secrets.values():
            self.assertNotIn(value.decode(), output)

    def test_summary_lanes_fixes_and_skips(self):
        findings = [
            finding("a.py", 1, lane="harvest_now_decrypt_later", severity="high",
                    family="kex", algorithm="ECDH", fix="Move to ML-KEM."),
            finding("b.py", 2, lane="harvest_now_decrypt_later", severity="high",
                    family="kex", algorithm="ECDH", fix="Move to ML-KEM."),
            finding("c.py", 3, lane="forge_later", family="signature", algorithm="ECDSA",
                    fix="Plan ML-DSA."),
            finding("tests/d.py", 4, path_kind="test", algorithm="ML-KEM",
                    quantum_status="pq_safe", severity="info", fix=None),
        ]  # fmt: skip
        output = render_html(ScanResult(findings, 40, {"oversized": 3, "symlink": 1}))
        cards = dict(
            (label, int(count))
            for count, label in re.findall(r'<div class="card[^"]*"><b>(\d+)</b>([^<]+)</div>',
                                           output)
        )  # fmt: skip
        self.assertEqual(cards["Harvest now, decrypt later"], 2)
        self.assertEqual(cards["Forge later"], 1)
        self.assertEqual(cards["Post-quantum or hybrid uses"], 1)
        self.assertEqual(cards["In product code"], 3)
        self.assertEqual(cards["In tests and fixtures"], 1)
        self.assertEqual(cards["Files skipped"], 4)
        fixes = output.split("<h2>Top fixes</h2>")[1]
        self.assertLess(fixes.index("Move to ML-KEM."), fixes.index("Plan ML-DSA."))
        self.assertIn("(2 findings in 2 files)", fixes)
        self.assertIn("<tr><td>over 5 MB</td><td>3</td></tr>", output)
        self.assertLess(output.index("Product code (3)"), output.index("Tests and fixtures (1)"))
