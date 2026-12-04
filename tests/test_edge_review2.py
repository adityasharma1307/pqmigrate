"""Regression tests for the Cut 3 adversarial review (EDGE2.md, findings E10 onwards)."""

import base64
import datetime as dt
import json
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from pqmigrate import cli_sign
from pqmigrate.cli import cli
from pqmigrate.ingest import MAX_CBOM_BYTES, MAX_INGESTED_FINDINGS, read_cbom
from pqmigrate.report import render_json, render_text
from pqmigrate.scan import scan_report


def certificate_der(key) -> bytes:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fuzz")])
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(dt.datetime(2026, 1, 1))
        .not_valid_after(dt.datetime(2030, 1, 1))
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )


def pem(label: str, der: bytes) -> bytes:
    body = base64.encodebytes(der)
    return f"-----BEGIN {label}-----\n".encode() + body + f"-----END {label}-----\n".encode()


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


class AnalysisErrorTests(TemporaryRoot):
    """E10: an exception on one file is a coverage gap, never the end of the scan."""

    def test_invalid_certificate_version_is_a_gap_and_the_scan_continues(self):
        key = ec.generate_private_key(ec.SECP256R1())
        der = certificate_der(key)
        bad = der.replace(b"\xa0\x03\x02\x01\x02", b"\xa0\x03\x02\x01\x05", 1)
        self.assertNotEqual(bad, der)
        self.write("bad.crt", pem("CERTIFICATE", bad))
        self.write("bad.der", bad)
        self.write("good.crt", pem("CERTIFICATE", der))
        self.write(
            "app.py",
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        )
        report = scan_report(self.root)
        gaps = dict(report.coverage_gaps)
        self.assertEqual(gaps["bad.crt"], "analysis_error:InvalidVersion")
        self.assertEqual(gaps["bad.der"], "analysis_error:InvalidVersion")
        paths = {item.location.path for item in report.findings}
        self.assertIn("good.crt", paths)
        self.assertIn("app.py", paths)
        self.assertIn("could not be analysed (InvalidVersion)", render_text(report))

        runner = CliRunner()
        failed = runner.invoke(cli, ["scan", str(self.root), "--fail-on", "high"])
        self.assertEqual(failed.exit_code, 1, failed.output)
        allowed = runner.invoke(cli, ["scan", str(self.root), "--fail-on", "high", "--allow-skips"])
        self.assertEqual(allowed.exit_code, 0, allowed.output)
        plan = runner.invoke(cli, ["plan", str(self.root), "--fail-on", "high"])
        self.assertEqual(plan.exit_code, 1, plan.output)
        self.assertNotIn("Traceback", plan.output)

    def test_gap_keeps_only_the_exception_class(self):
        self.write("a.py", "import hashlib\n")
        secret = "content-quoted-in-exception-message"
        with mock.patch("pqmigrate.scan.detect_config", side_effect=ValueError(secret)):
            report = scan_report(self.root)
        self.assertEqual(report.coverage_gaps, (("a.py", "analysis_error:ValueError"),))
        self.assertEqual(report.scanned_files, 0)
        for output in (render_text(report), render_json(report)):
            self.assertNotIn(secret, output)
            self.assertNotIn("Traceback", output)

    def test_fuzzed_certificates_and_keys_never_end_the_scan(self):
        rng = random.Random(20261204)
        ec_key = ec.generate_private_key(ec.SECP256R1())
        ed_key = ed25519.Ed25519PrivateKey.generate()
        seeds = {
            "cert": (certificate_der(ec_key), "CERTIFICATE"),
            "ec": (
                ec_key.private_bytes(
                    serialization.Encoding.DER,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ),
                "PRIVATE KEY",
            ),
            "ed": (
                ed_key.public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                ),
                "PUBLIC KEY",
            ),
        }
        count = 0
        for name, (der, label) in seeds.items():
            for index in range(40):
                data = bytearray(der)
                if name == "cert" and index % 4 == 0:
                    version = bytes([0xA0, 3, 2, 1, rng.randrange(3, 256)])
                    data = bytearray(der.replace(b"\xa0\x03\x02\x01\x02", version, 1))
                    data[-1] ^= rng.randrange(1, 256)
                for _ in range(rng.randint(0 if index % 4 == 0 else 1, 4)):
                    choice = rng.random()
                    position = rng.randrange(len(data))
                    if choice < 0.6:
                        data[position] = rng.randrange(256)
                    elif choice < 0.8:
                        del data[position:]
                        data.append(rng.randrange(256))
                    else:
                        data[position:position] = bytes(rng.randrange(256) for _ in range(3))
                self.write(f"{name}{index}.der", bytes(data))
                self.write(f"{name}{index}.pem", pem(label, bytes(data)))
                count += 2
        report = scan_report(self.root)
        gaps = {path for path, _ in report.coverage_gaps}
        self.assertEqual(report.scanned_files + len(gaps), count)
        for _, reason in report.coverage_gaps:
            self.assertRegex(reason, r"^[a-z_]+(:[A-Za-z_][A-Za-z0-9_]*)?$")
        self.assertIn(
            "analysis_error:InvalidVersion", {reason for _, reason in report.coverage_gaps}
        )
        json.loads(render_json(report))


class OutputTests(TemporaryRoot):
    """E11: --output never writes through a link planted at the output path."""

    def scan_to(self, target):
        self.write("repo/app.py", "import hashlib\nhashlib.sha256(b'')\n")
        return CliRunner().invoke(
            cli,
            ["scan", str(self.root / "repo"), "--format", "sarif", "--output", str(target)],
        )

    @unittest.skipUnless(hasattr(__import__("os"), "symlink"), "needs symlinks")
    def test_symlinked_sarif_is_refused_and_the_target_is_untouched(self):
        victim = self.write("outside/victim.txt", "keep me\n")
        link = self.root / "repo" / "pqmigrate.sarif"
        link.parent.mkdir(parents=True, exist_ok=True)
        try:
            link.symlink_to(Path("..") / "outside" / "victim.txt")
        except OSError:
            self.skipTest("symlinks are not available")
        result = self.scan_to(link)
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("is a symbolic link", result.output)
        self.assertEqual(victim.read_text(), "keep me\n")
        self.assertTrue(link.is_symlink())

    @unittest.skipUnless(hasattr(__import__("os"), "symlink"), "needs symlinks")
    def test_dangling_symlink_is_refused(self):
        link = self.root / "repo" / "pqmigrate.sarif"
        link.parent.mkdir(parents=True, exist_ok=True)
        (self.root / "outside").mkdir()
        try:
            link.symlink_to(self.root / "outside" / "new.txt")
        except OSError:
            self.skipTest("symlinks are not available")
        result = self.scan_to(link)
        self.assertNotEqual(result.exit_code, 0)
        self.assertFalse((self.root / "outside" / "new.txt").exists())

    def test_directory_target_is_refused(self):
        target = self.root / "repo" / "out.sarif"
        target.mkdir(parents=True)
        result = self.scan_to(target)
        self.assertNotEqual(result.exit_code, 0)
        self.assertTrue(target.is_dir())

    def test_regular_file_is_replaced_and_no_temporary_file_is_left(self):
        target = self.write("out/pqmigrate.sarif", "old\n")
        result = self.scan_to(target)
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(json.loads(target.read_text())["version"], "2.1.0")
        self.assertEqual(sorted(p.name for p in target.parent.iterdir()), ["pqmigrate.sarif"])


def cbom(components) -> str:
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components})


class IngestLimitTests(TemporaryRoot):
    """E12: repeated occurrences collapse, and ingested findings are capped with a note."""

    def test_explosion_shaped_cbom_collapses_repeated_occurrences(self):
        # The shape of Edge's explode.json (protocol components with ten cipher suites and
        # 1,000 identical occurrences each), scaled down so the file stays small.
        suites = [
            {"name": name}
            for name in (
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_RSA_WITH_AES_128_CBC_SHA",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                "TLS_AES_128_GCM_SHA256",
            )
        ]
        component = {
            "name": "tls",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {"cipherSuites": suites},
            },
            "evidence": {"occurrences": [{"location": "a"}] * 1000},
        }
        path = self.write("explode.json", cbom([component] * 300))
        imported = read_cbom(path)
        places = [(item.rule_id, item.location) for item in imported.findings]
        self.assertEqual(len(places), len(set(places)))
        self.assertLess(len(places), 10)
        self.assertEqual(imported.not_shown, 0)

    def test_findings_beyond_the_cap_are_counted_and_reported(self):
        components = [
            {
                "name": "RSA",
                "cryptoProperties": {"assetType": "algorithm"},
                "evidence": {
                    "occurrences": [
                        {"location": f"f{index}.py", "line": line} for line in range(1, 1001)
                    ]
                },
            }
            for index in range(11)
        ]
        path = self.write("many.json", cbom(components))
        imported = read_cbom(path)
        self.assertEqual(len(imported.findings), MAX_INGESTED_FINDINGS)
        self.assertEqual(imported.not_shown, 11_000 - MAX_INGESTED_FINDINGS)
        empty = self.root / "empty"
        empty.mkdir()
        runner = CliRunner()
        text = runner.invoke(cli, ["scan", str(empty), "--ingest", str(path)])
        self.assertIn("1,000 more ingested CBOM findings not shown", text.output)
        data = runner.invoke(cli, ["scan", str(empty), "--ingest", str(path), "--format", "json"])
        self.assertEqual(json.loads(data.output)["summary"]["ingested_not_shown"], 1000)
        plan = runner.invoke(cli, ["plan", str(path), "--format", "json"])
        self.assertEqual(json.loads(plan.output)["ingested_not_shown"], 1000)
        self.assertIn("1,000 more", runner.invoke(cli, ["plan", str(path)]).output)

    def test_file_size_cap(self):
        path = self.write("big.json", b" " * (MAX_CBOM_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "larger than 8 MB"):
            read_cbom(path)
        self.assertLessEqual(MAX_CBOM_BYTES, 8 * 1024 * 1024)


REAL_PYTHON = sys.executable


def plant_qknot(directory: Path) -> Path:
    """An executable `qknot` that only records that it ran (touch RAN beside itself)."""
    directory.mkdir(parents=True, exist_ok=True)
    command = directory / "qknot"
    marker = str(directory / "RAN")
    command.write_text(
        f"#!{REAL_PYTHON}\nimport pathlib\npathlib.Path({marker!r}).write_text('x')\n",
        encoding="utf-8",
    )
    command.chmod(0o755)
    return command


@unittest.skipIf(os.name == "nt", "POSIX launchers and permission bits")
class QknotLookupTests(TemporaryRoot):
    """E13: PATH candidates from the artefact's checkout or writable by others never run
    (since E22, no PATH candidate runs at all)."""

    def setUp(self):
        super().setUp()
        self.repo = self.root / "repo"
        (self.repo / ".git").mkdir(parents=True)
        self.artefact = self.write("repo/packages/web/dist/app-1.0.tgz", b"release")
        self.home = self.root / "home"
        self.home.mkdir()
        for patcher in (
            # Keep the real interpreter's own qknot, if installed, out of these tests.
            mock.patch.object(cli_sign.sys, "executable", str(self.root / "pybin" / "python")),
            mock.patch.object(cli_sign, "_scripts_directory", lambda: None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        here = Path.cwd()
        self.addCleanup(os.chdir, here)

    def sign(self, path_entries, cwd, *extra):
        os.chdir(cwd)
        with mock.patch.dict(os.environ, {"PATH": os.pathsep.join(map(str, path_entries))}):
            return CliRunner().invoke(cli, ["sign", str(self.artefact), *extra])

    def test_npm_bin_in_the_artefact_checkout_is_refused(self):
        # `npm run` in a monorepo package puts the parent's absolute node_modules/.bin on PATH.
        planted = plant_qknot(self.repo / "node_modules" / ".bin")
        for cwd in (self.home, self.artefact.parent):
            with self.subTest(cwd=cwd):
                result = self.sign([planted.parent], cwd)
                self.assertEqual(result.exit_code, 1, result.output)
                self.assertIn("--qknot /path/to/qknot", result.output)
                self.assertIn("does not search PATH", result.output)
        self.assertFalse((planted.parent / "RAN").exists())

    def test_repo_bin_on_path_is_refused_from_a_subdirectory(self):
        planted = plant_qknot(self.repo / "bin")
        result = self.sign([planted.parent], self.artefact.parent)
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertFalse((planted.parent / "RAN").exists())

    def test_world_writable_path_directory_is_refused(self):
        planted = plant_qknot(self.root / "shared-bin")
        planted.parent.chmod(0o777)
        self.addCleanup(planted.parent.chmod, 0o755)
        result = self.sign([planted.parent], self.home)
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertIn("does not search PATH", result.output)
        self.assertFalse((planted.parent / "RAN").exists())

    def test_group_writable_command_is_refused(self):
        planted = plant_qknot(self.root / "tools")
        planted.chmod(0o775)
        result = self.sign([planted.parent], self.home)
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertFalse((planted.parent / "RAN").exists())

    def test_safe_path_directory_outside_the_checkout_needs_explicit_qknot(self):
        tool = plant_qknot(self.root / "tools")
        result = self.sign([tool.parent], self.home)
        self.assertEqual(result.exit_code, 1, result.output)
        self.assertFalse((tool.parent / "RAN").exists())
        result = self.sign([tool.parent], self.home, "--qknot", str(tool))
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue((tool.parent / "RAN").exists())

    def test_explicit_qknot_is_used_even_inside_the_checkout(self):
        planted = plant_qknot(self.repo / "node_modules" / ".bin")
        chosen = plant_qknot(self.repo / "tools")
        result = self.sign([planted.parent], self.home, "--qknot", str(chosen))
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertTrue((chosen.parent / "RAN").exists())
        self.assertFalse((planted.parent / "RAN").exists())
        os.chdir(self.home)
        verified = CliRunner().invoke(cli, ["verify", str(self.artefact), "--qknot", str(chosen)])
        self.assertEqual(verified.exit_code, 0, verified.output)

    def test_explicit_qknot_must_be_an_absolute_executable_file(self):
        chosen = plant_qknot(self.root / "tools")
        os.chdir(self.root)
        not_executable = self.write("tools/plain", "#!/bin/sh\n")
        for value in (
            "tools/qknot",
            str(self.root / "missing"),
            str(not_executable),
            str(self.root),
        ):
            with self.subTest(value=value):
                result = self.sign([], self.root, "--qknot", value)
                self.assertEqual(result.exit_code, 2, result.output)
        self.assertFalse((chosen.parent / "RAN").exists())


def own_component(rule_id, **overrides):
    values = {
        "rule_id": rule_id,
        "family": "key",
        "severity": "info",
        "quantum_status": "pq_safe",
        "confidence": "high",
        "evidence_kind": "source",
        "key_size_bits": "2048",
        **overrides,
    }
    return {
        "type": "cryptographic-asset",
        "name": "RSA",
        "cryptoProperties": {"assetType": "algorithm"},
        "evidence": {"occurrences": [{"location": "app.py", "line": 3}]},
        "properties": [
            {"name": f"pqmigrate:{key}", "value": value} for key, value in values.items()
        ],
    }


class ForgedClassificationTests(TemporaryRoot):
    """Review 6 A1: severity and quantum status come from the bundled rules, not the file."""

    def test_forged_safe_rsa_still_fails_fail_on_high(self):
        path = self.write("forged.json", cbom([own_component("source.rsa.encryption")]))
        (finding,) = read_cbom(path).findings
        self.assertEqual((finding.severity, finding.quantum_status), ("high", "broken_by_shor"))
        self.assertEqual((finding.family, finding.key_size_bits), ("cipher", 2048))
        empty = self.root / "empty"
        empty.mkdir()
        runner = CliRunner()
        result = runner.invoke(
            cli, ["scan", str(empty), "--ingest", str(path), "--fail-on", "high"]
        )
        self.assertEqual(result.exit_code, 1, result.output)
        plan = runner.invoke(cli, ["plan", str(path), "--fail-on", "high"])
        self.assertEqual(plan.exit_code, 1, plan.output)

    def test_unknown_rule_id_uses_the_generic_name_mapping(self):
        path = self.write("forged.json", cbom([own_component("source.made-up.rule")]))
        (finding,) = read_cbom(path).findings
        self.assertEqual(finding.evidence_kind, "cbom")
        self.assertEqual(finding.quantum_status, "broken_by_shor")

    def test_algorithm_name_comes_from_the_rule(self):
        component = own_component("source.rsa.encryption")
        component["name"] = "ML-KEM"
        path = self.write("forged.json", cbom([component]))
        (finding,) = read_cbom(path).findings
        self.assertEqual(finding.algorithm, "RSA")

    def test_out_of_range_line_and_non_ascii_size_are_dropped(self):
        component = own_component("source.rsa.encryption", key_size_bits="\u00b2")
        component["evidence"]["occurrences"][0]["line"] = 10**12
        path = self.write("forged.json", cbom([component]))
        (finding,) = read_cbom(path).findings
        self.assertIsNone(finding.location.line)
        self.assertIsNone(finding.key_size_bits)


class ShortAndEncryptedDerTests(TemporaryRoot):
    """E14: encrypted PKCS#8 DER and DER keys under 128 bytes are reported."""

    def test_short_and_encrypted_der_keys(self):
        ec_key = ec.generate_private_key(ec.SECP384R1())
        ed_key = ed25519.Ed25519PrivateKey.generate()
        encrypted = serialization.BestAvailableEncryption(b"test passphrase")
        spki = serialization.PublicFormat.SubjectPublicKeyInfo
        der = serialization.Encoding.DER
        pkcs8 = serialization.PrivateFormat.PKCS8
        self.write("p384.der", ec_key.public_key().public_bytes(der, spki))
        self.write("ed25519.pub", ed_key.public_key().public_bytes(der, spki))
        self.write("ed25519.key", ed_key.private_bytes(der, pkcs8, serialization.NoEncryption()))
        self.write("ec_encrypted.der", ec_key.private_bytes(der, pkcs8, encrypted))
        self.write("ed_encrypted.der", ed_key.private_bytes(der, pkcs8, encrypted))
        found = {item.location.path: item for item in scan_report(self.root).findings}
        self.assertEqual(found["p384.der"].rule_id, "asset.ec.key")
        self.assertEqual(found["ed25519.pub"].rule_id, "asset.ed25519.key")
        self.assertEqual(found["ed25519.key"].rule_id, "asset.ed25519.key")
        for name in ("ec_encrypted.der", "ed_encrypted.der"):
            self.assertEqual(found[name].rule_id, "asset.unknown.key")
            self.assertEqual(found[name].evidence_kind, "der_key")
        self.assertEqual(len(found), 5)

    def test_short_sequences_that_are_not_keys_are_not_reported(self):
        self.write("noise.bin", bytes([0x30, 0x05, 1, 2, 3, 4, 5]))
        self.write("zero.txt", "0\nsome notes")
        self.write(
            "oid_only.bin", bytes([0x30, 0x0D]) + bytes.fromhex("06092a864886f70d01050d0500")
        )
        self.write("truncated.der", bytes([0x30, 0x20]) + bytes(10))
        self.assertEqual(scan_report(self.root).findings, [])


PYTHON_RSA = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
)


class IgnoredRootAndArchiveTests(TemporaryRoot):
    """E15: the ignore list never hides the root, and what is not looked inside is listed."""

    def test_root_named_node_modules_is_scanned(self):
        self.write("x/node_modules/pkg/app.py", PYTHON_RSA)
        for root in (self.root / "x" / "node_modules", self.root / "x" / "node_modules" / "pkg"):
            with self.subTest(root=root):
                report = scan_report(root)
                self.assertEqual(len(report.findings), 1)
                self.assertEqual(report.ignored_directories, ())
        single = scan_report(self.root / "x" / "node_modules" / "pkg" / "app.py")
        self.assertEqual(len(single.findings), 1)

    def test_nested_node_modules_and_archives_are_listed_but_do_not_fail(self):
        self.write("src/node_modules/hidden.py", PYTHON_RSA)
        self.write("src/main.py", "print('hi')\n")
        for name in ("bundle.zip", "app.jar", "tool-1.0-py3-none-any.whl"):
            self.write(f"dist/{name}", b"PK\x03\x04" + bytes(40))
        report = scan_report(self.root)
        self.assertEqual(report.ignored_directories, ("src/node_modules",))
        self.assertEqual(
            sorted(report.archives),
            ["dist/app.jar", "dist/bundle.zip", "dist/tool-1.0-py3-none-any.whl"],
        )
        text = render_text(report)
        self.assertIn(
            "Not looked inside: 1 ignored directory (node_modules) and 3 archives not "
            "unpacked; this does not fail --fail-on",
            text,
        )
        notes = json.loads(render_json(report))["coverage_notes"]
        self.assertEqual(notes["ignored_directories"], ["src/node_modules"])
        self.assertEqual(len(notes["archives_not_unpacked"]), 3)
        self.assertIs(notes["fails_fail_on"], False)
        result = CliRunner().invoke(cli, ["scan", str(self.root), "--fail-on", "low"])
        self.assertEqual(result.exit_code, 0, result.output)

    def test_no_note_without_ignored_directories_or_archives(self):
        self.write("main.py", "print('hi')\n")
        self.assertNotIn("Not looked inside", render_text(scan_report(self.root)))


X25519_FIXED = (
    "from binascii import unhexlify\n"
    "from cryptography.hazmat.primitives.asymmetric import x25519\n"
    "KEY = x25519.X25519PrivateKey.from_private_bytes(unhexlify(b'21' * 32))\n"
)


def pem_private_key() -> bytes:
    return ed25519.Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


class TestPathSeverityTests(TemporaryRoot):
    """Polish P2 (narrowed): only static key or certificate material under tests or
    fixtures is info. Ordinary API calls keep their bundled severity."""

    def test_fixed_test_key_is_info_and_product_use_keeps_its_severity(self):
        # Narrowed: only a key file under tests/ is info; an API call in product stays high.
        self.write("tests/test_key.pem", pem_private_key())
        self.write("app/kex.py", X25519_FIXED)
        found = {item.location.path: item for item in scan_report(self.root).findings}
        self.assertEqual(found["tests/test_key.pem"].severity, "info")
        self.assertEqual(found["tests/test_key.pem"].path_kind, "test")
        self.assertEqual(found["tests/test_key.pem"].quantum_status, "broken_by_shor")
        self.assertEqual(found["app/kex.py"].severity, "high")

    def test_tests_only_do_not_trip_fail_on_high(self):
        # Narrowed: a PEM key under tests/ is info, so it does not trip --fail-on high.
        self.write("tests/test_key.pem", pem_private_key())
        result = CliRunner().invoke(cli, ["scan", str(self.root), "--fail-on", "high"])
        self.assertEqual(result.exit_code, 0, result.output)

    def test_ingest_derives_path_kind_from_the_location(self):
        component = own_component("source.rsa.encryption", path_kind="test")
        path = self.write("forged.json", cbom([component]))
        (finding,) = read_cbom(path).findings
        self.assertEqual((finding.path_kind, finding.severity), ("product", "high"))
        # An API-call finding under tests/ keeps its bundled severity; a forged "test"
        # path_kind cannot lower it, and a real tests/ location cannot either.
        component["evidence"]["occurrences"][0]["location"] = "tests/test_app.py"
        path = self.write("tests.json", cbom([component]))
        (finding,) = read_cbom(path).findings
        self.assertEqual((finding.path_kind, finding.severity), ("test", "high"))

    def test_api_call_under_tests_keeps_severity_and_trips_fail_on_high(self):
        self.write("tests/test_kex.py", X25519_FIXED)
        (finding,) = scan_report(self.root).findings
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.path_kind, "test")
        self.assertEqual(finding.evidence_kind, "source")
        result = CliRunner().invoke(cli, ["scan", str(self.root), "--fail-on", "high"])
        self.assertEqual(result.exit_code, 1, result.output)

    def test_pem_key_file_under_tests_is_info(self):
        self.write("tests/fixtures/server.key", pem_private_key())
        (finding,) = scan_report(self.root).findings
        self.assertEqual(finding.severity, "info")
        self.assertEqual(finding.path_kind, "fixture")
        self.assertEqual(finding.evidence_kind, "pem_key")

    def test_embedded_key_literal_in_a_test_file_is_info(self):
        pem = pem_private_key().decode()
        self.write("tests/test_keys.py", f"KEY = {pem!r}\n")
        found = [
            item for item in scan_report(self.root).findings if item.evidence_kind == "pem_key"
        ]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "info")
        self.assertEqual(found[0].path_kind, "test")
        self.assertEqual(found[0].location.path, "tests/test_keys.py")

    def test_forged_ingest_cannot_lower_an_api_call_finding(self):
        component = own_component(
            "source.x25519",
            path_kind="test",
            severity="info",
            family="kex",
            evidence_kind="source",
        )
        component["name"] = "X25519"
        component["evidence"]["occurrences"][0]["location"] = "tests/test_kex.py"
        path = self.write("forged.json", cbom([component]))
        (finding,) = read_cbom(path).findings
        self.assertEqual(finding.path_kind, "test")
        self.assertEqual(finding.evidence_kind, "source")
        self.assertEqual(finding.severity, "high")
        # A static key under the same tests/ path is still lowered.
        key = own_component("asset.ed25519.key", evidence_kind="pem_key", family="key")
        key["name"] = "Ed25519"
        key["evidence"]["occurrences"][0]["location"] = "tests/test_key.pem"
        path = self.write("key.json", cbom([key]))
        (finding,) = read_cbom(path).findings
        self.assertEqual(
            (finding.path_kind, finding.severity, finding.evidence_kind),
            ("test", "info", "pem_key"),
        )
