import json
import os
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
