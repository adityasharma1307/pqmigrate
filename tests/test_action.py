import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_reports import PYTHON_RSA

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (
    Path(sys.prefix)
    / ("Scripts" if os.name == "nt" else "bin")
    / ("pqmigrate.exe" if os.name == "nt" else "pqmigrate")
)


class ActionDefinitionTests(unittest.TestCase):
    def test_action_calls_the_console_script_from_a_temporary_directory(self):
        text = (ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertNotIn("-m pqmigrate", text)
        self.assertNotIn("python -c", text)
        self.assertNotIn("python -m pqmigrate", text)
        self.assertIn('cd "$RUNNER_TEMP"', text)
        self.assertIn('echo "pqmigrate=$cmd"', text)
        self.assertIn('"$PQMIGRATE" "${args[@]}"', text)
        self.assertIn("WORKSPACE", text)
        self.assertIn("SCAN_PATH=", text)
        self.assertIn("allow-skips", text)
        self.assertIn("--allow-skips", text)

    def test_sarif_is_written_under_runner_temp_and_preexisting_paths_are_removed(self):
        text = (ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn('rm -f -- "$SARIF_FILE"', text)
        self.assertIn('echo "sarif-file=$SARIF_FILE"', text)
        self.assertIn('SARIF_FILE="$temp/$name"', text)
        self.assertIn('temp="${RUNNER_TEMP%/}"', text)
        self.assertNotIn('SARIF_FILE="${WORKSPACE%/}/$SARIF_FILE"', text)
        self.assertIn("sarif_file: ${{ steps.scan.outputs.sarif-file }}", text)
        self.assertNotIn("sarif_file: ${{ inputs.sarif-file }}", text)
        self.assertIn("value: ${{ steps.scan.outputs.sarif-file }}", text)
        self.assertIn("default: pqmigrate.sarif", text)

    def test_apply_fail_on_names_the_reason(self):
        text = (ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("fail-reason", text)
        self.assertIn('"$REASON" = "skipped-files"', text)
        self.assertIn("could not be scanned", text)
        self.assertIn("found findings at or above severity", text)


class FailReasonContractTests(unittest.TestCase):
    """The Action tells findings from skipped files by the CLI's stderr message."""

    def pattern(self):
        text = (ROOT / "action.yml").read_text(encoding="utf-8")
        match = re.search(r"grep -Eq '([^']+)' \"\$errfile\"", text)
        self.assertIsNotNone(match)
        return re.compile(match.group(1), re.MULTILINE)

    def run_scan(self, root, *extra, level="high"):
        return subprocess.run(
            [str(SCRIPT), "scan", str(root), "--fail-on", level, *extra],
            capture_output=True,
            text=True,
            cwd=root.parent,
        )

    def test_skipped_files_only_matches_the_pattern(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "huge.txt").write_bytes(b"a" * 5_000_001)
            completed = self.run_scan(root)
            self.assertEqual(completed.returncode, 1, completed.stderr)
            self.assertRegex(completed.stderr, self.pattern())
            allowed = self.run_scan(root, "--allow-skips")
            self.assertEqual(allowed.returncode, 0, allowed.stderr)

    def test_a_finding_at_the_threshold_does_not_match_the_pattern(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "app.py").write_text(PYTHON_RSA, encoding="utf-8")
            (root / "huge.txt").write_bytes(b"a" * 5_000_001)
            completed = self.run_scan(root, level="info")
            self.assertEqual(completed.returncode, 1, completed.stderr)
            self.assertNotRegex(completed.stderr, self.pattern())


class ConsoleScriptIsolationTests(unittest.TestCase):
    def test_running_the_script_from_a_temp_dir_ignores_shadow_packages(self):
        self.assertTrue(SCRIPT.is_file(), SCRIPT)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "app.py").write_text(PYTHON_RSA, encoding="utf-8")
            canary = root / "SHADOW_CANARY"
            payload = f"from pathlib import Path\nPath({str(canary)!r}).write_text('imported')\n"
            for name in ("click", "yaml"):
                (root / name).mkdir()
                (root / name / "__init__.py").write_text(payload, encoding="utf-8")
            with tempfile.TemporaryDirectory() as workdir:
                work = Path(workdir).resolve()
                report = work / "out.sarif"
                completed = subprocess.run(
                    [str(SCRIPT), "scan", str(root), "--format", "sarif", "--output", str(report)],
                    cwd=work,
                    capture_output=True,
                    check=True,
                )
                self.assertFalse(canary.exists(), completed.stderr)
                document = json.loads(report.read_bytes())
                self.assertEqual(document["version"], "2.1.0")
                self.assertTrue(document["runs"][0]["results"])
