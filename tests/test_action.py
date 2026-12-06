import json
import os
import shutil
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
    """The Action decides the fail reason from the first scan's exit status and SARIF."""

    def run_scan(self, root, *extra, level="high"):
        return subprocess.run(
            [str(SCRIPT), "scan", str(root), "--fail-on", level, *extra],
            capture_output=True,
            text=True,
            cwd=root.parent,
        )

    def test_action_does_not_run_a_second_scan(self):
        text = (ROOT / "action.yml").read_text(encoding="utf-8")
        helper = (ROOT / "action_fail_reason.py").read_text(encoding="utf-8")
        self.assertEqual(text.count('"$PQMIGRATE" "${args[@]}"'), 1)
        self.assertNotIn('--format json --fail-on "$FAIL_ON" --allow-skips', text)
        self.assertIn("action_fail_reason.py", text)
        self.assertIn("coverage_gaps_total", helper)
        self.assertIn("not_shown_by_severity", helper)
        self.assertIn('reason="error"', text)

    def test_skipped_files_only_fails_without_allow_skips_and_passes_with_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "huge.txt").write_bytes(b"a" * 5_000_001)
            strict = self.run_scan(root)
            self.assertEqual(strict.returncode, 1, strict.stderr)
            # The first scan's SARIF records the coverage gap; --allow-skips exits 0.
            lenient = self.run_scan(root, "--allow-skips")
            self.assertEqual(lenient.returncode, 0, lenient.stderr)

    def test_a_finding_at_the_threshold_still_fails_with_allow_skips(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "app.py").write_text(PYTHON_RSA, encoding="utf-8")
            (root / "huge.txt").write_bytes(b"a" * 5_000_001)
            strict = self.run_scan(root, level="info")
            self.assertEqual(strict.returncode, 1, strict.stderr)
            # The first scan's SARIF still records the finding when skips are allowed.
            lenient = self.run_scan(root, "--allow-skips", level="info")
            self.assertEqual(lenient.returncode, 1, lenient.stderr)

    def test_the_json_report_carries_coverage_notes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "node_modules").mkdir()
            (root / "app.py").write_text(PYTHON_RSA, encoding="utf-8")
            completed = subprocess.run(
                [str(SCRIPT), "scan", str(root), "--format", "json"],
                capture_output=True,
                text=True,
                cwd=root.parent,
                check=True,
            )
            notes = json.loads(completed.stdout)["coverage_notes"]
            self.assertEqual(notes["fails_fail_on"], False)
            self.assertIn("node_modules", " ".join(notes["ignored_directories"]))


def sarif_path_snippet():
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    start = text.index("# sarif-path:begin")
    end = text.index("# sarif-path:end")
    lines = text[start:end].splitlines()
    return "\n".join(line[8:] if line.startswith(" " * 8) else line for line in lines)


class SarifPathContractTests(unittest.TestCase):
    """E27: the report path always ends up directly under RUNNER_TEMP."""

    def run_snippet(self, temp, name):
        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "bash is needed to run the Action's path check")
        script = sarif_path_snippet() + '\nprintf "%s" "$SARIF_FILE"\n'
        # Run it from a file, as the Actions runner does. Git for Windows bash re-parses a
        # `-c` argument and drops the backslash in `${temp//\\//}`, which a file avoids.
        with tempfile.TemporaryDirectory() as holder:
            path = Path(holder) / "sarif-path.sh"
            path.write_text(script, encoding="utf-8", newline="\n")
            return self._run_file(bash, path, temp, name)

    def _run_file(self, bash, path, temp, name):
        return subprocess.run(
            [bash, str(path)],
            capture_output=True,
            text=True,
            env={
                **os.environ,
                "RUNNER_TEMP": str(temp),
                "SARIF_FILE": name,
                # Git for Windows rewrites path-like environment values at start-up.
                # Keep these two exactly as given, so Linux and Windows test the same text.
                "MSYS2_ENV_CONV_EXCL": "RUNNER_TEMP;SARIF_FILE",
            },
        )

    def test_plain_names_and_directory_parts_end_up_directly_under_temp(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory).resolve()
            for name in (
                "pqmigrate.sarif",
                "sub/dir/out.sarif",
                str(temp / ".." / "escape.sarif"),
                "/etc/passwd.sarif",
                "..\\\\win\\\\x.sarif",
            ):
                with self.subTest(name=name):
                    completed = self.run_snippet(temp, name)
                    self.assertEqual(
                        completed.returncode, 0, repr((name, completed.stdout, completed.stderr))
                    )
                    final = completed.stdout.replace("\\", "/")
                    base = final.rsplit("/", 1)[1]
                    self.assertEqual(os.path.realpath(final), str(temp / base))
                    self.assertNotIn("..", base)

    def test_names_with_dot_dot_or_empty_names_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory).resolve()
            for name in ("..", "a..b.sarif", "...", "dir/", "", "."):
                with self.subTest(name=name):
                    completed = self.run_snippet(temp, name)
                    self.assertEqual(
                        completed.returncode, 1, repr((name, completed.stdout, completed.stderr))
                    )
                    self.assertIn("::error::", completed.stdout)

    def test_a_preexisting_symlink_is_removed_not_followed(self):
        if os.name == "nt":
            self.skipTest("symlinks need elevated rights on Windows runners")
        with tempfile.TemporaryDirectory() as directory:
            temp = Path(directory).resolve()
            canary = temp / "canary.txt"
            canary.write_text("untouched", encoding="utf-8")
            (temp / "pqmigrate.sarif").symlink_to(canary)
            completed = self.run_snippet(temp, "pqmigrate.sarif")
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertFalse((temp / "pqmigrate.sarif").is_symlink())
            self.assertFalse((temp / "pqmigrate.sarif").exists())
            self.assertEqual(canary.read_text(encoding="utf-8"), "untouched")



def input_check_snippet():
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    start = text.index("# input-check:begin")
    end = text.index("# input-check:end")
    lines = text[start:end].splitlines()
    return "\n".join(line[8:] if line.startswith(" " * 8) else line for line in lines)


def fail_reason_script():
    text = (ROOT / "action_fail_reason.py").read_text(encoding="utf-8")
    start = text.index("# fail-reason-py:begin")
    end = text.index("# fail-reason-py:end")
    return "\n".join(text[start:end].splitlines()[1:])


class InputCheckContractTests(unittest.TestCase):
    """E34: CR, LF or NUL in any Action input fails the step before later use."""

    NAMES = (
        "path",
        "fail-on",
        "allow-skips",
        "sarif-file",
        "upload-sarif",
        "category",
        "python-version",
    )

    def run_check(self, **values):
        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "bash is needed to run the Action's input check")
        env = {
            **os.environ,
            "PATH_INPUT": values.get("path", "."),
            "FAIL_ON": values.get("fail-on", ""),
            "ALLOW_SKIPS": values.get("allow-skips", "false"),
            "SARIF_FILE": values.get("sarif-file", "pqmigrate.sarif"),
            "UPLOAD_SARIF": values.get("upload-sarif", "false"),
            "CATEGORY": values.get("category", "pqmigrate"),
            "PYTHON_VERSION": values.get("python-version", "3.12"),
        }
        with tempfile.TemporaryDirectory() as holder:
            path = Path(holder) / "input-check.sh"
            path.write_text(input_check_snippet() + "\n", encoding="utf-8", newline="\n")
            return subprocess.run([bash, str(path)], capture_output=True, text=True, env=env)

    def test_every_input_is_checked_and_a_clean_set_passes(self):
        text = (ROOT / "action.yml").read_text(encoding="utf-8")
        block = text[text.index("# input-check:begin") : text.index("# input-check:end")]
        for name in self.NAMES:
            self.assertIn(f'check_input "{name}"', block)
        self.assertIn("carriage return, line feed or NUL", block)
        # The check step is the first step, before setup-python uses python-version.
        self.assertLess(text.index("Check inputs"), text.index("actions/setup-python"))
        completed = self.run_check()
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)

    def test_a_newline_plus_fake_output_line_is_rejected(self):
        completed = self.run_check( **{"sarif-file": "report.sarif\nexit-code=0\nfail-reason=none"} )
        self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
        self.assertIn("sarif-file", completed.stdout)
        self.assertIn("line feed", completed.stdout)
        self.assertNotIn("exit-code=0", completed.stdout)
        self.assertNotIn("fail-reason=none", completed.stdout)

    def test_a_carriage_return_in_any_input_is_rejected(self):
        for name in self.NAMES:
            with self.subTest(name=name):
                completed = self.run_check(**{name: "ok\rbad"})
                self.assertEqual(completed.returncode, 1, completed.stdout + completed.stderr)
                self.assertIn(name, completed.stdout)


class FailReasonFromSarifTests(unittest.TestCase):
    """E35: the fail reason comes from the first run's exit status and its SARIF."""

    def reason(self, code, fail_on, sarif_path=""):
        env = {**os.environ, "SCAN_CODE": str(code), "FAIL_ON": fail_on, "SARIF_FILE": sarif_path}
        with tempfile.TemporaryDirectory() as holder:
            script = Path(holder) / "fail-reason.py"
            script.write_text(fail_reason_script(), encoding="utf-8")
            completed = subprocess.run(
                [sys.executable, "-I", str(script)],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
        return completed.stdout

    def write_sarif(self, root, *extra, level="high"):
        report = root / "out.sarif"
        completed = subprocess.run(
            [
                str(SCRIPT),
                "scan",
                str(root),
                "--format",
                "sarif",
                "--output",
                str(report),
                "--fail-on",
                level,
                *extra,
            ],
            capture_output=True,
            text=True,
            cwd=root.parent,
        )
        return completed.returncode, report

    def test_exit_status_other_than_fail_on_is_error(self):
        self.assertEqual(self.reason(0, "high"), "")
        self.assertEqual(self.reason(2, "high"), "error")
        self.assertEqual(self.reason(1, "high", sarif_path=""), "error")

    def test_a_coverage_gap_without_a_finding_is_skipped_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "huge.txt").write_bytes(b"a" * 5_000_001)
            code, report = self.write_sarif(root, level="high")
            self.assertEqual(code, 1)
            self.assertEqual(self.reason(code, "high", str(report)), "skipped-files")
            # --allow-skips on the same tree: exit 0, no reason.
            allowed, report = self.write_sarif(root, "--allow-skips", level="high")
            self.assertEqual(allowed, 0)
            self.assertEqual(self.reason(allowed, "high", str(report)), "")

    def test_a_finding_at_the_threshold_is_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "app.py").write_text(PYTHON_RSA, encoding="utf-8")
            (root / "huge.txt").write_bytes(b"a" * 5_000_001)
            code, report = self.write_sarif(root, level="info")
            self.assertEqual(code, 1)
            self.assertEqual(self.reason(code, "info", str(report)), "findings")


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
