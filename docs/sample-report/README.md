# Sample report

These files are real `pqmigrate` 0.1.1 output from a scan of this repository at
commit `21c029b` (`v0.1.1`). Paths are relative to the repository root. The
reports contain no key material, certificate subjects, or source snippets.

| File | Command |
| --- | --- |
| [`repo-report.html`](repo-report.html) | `pqmigrate scan . --format html -o docs/sample-report/repo-report.html` |
| [`sample.cdx.json`](sample.cdx.json) | `pqmigrate scan . --format cbom -o docs/sample-report/sample.cdx.json` |
| [`remediation-plan.txt`](remediation-plan.txt) | `pqmigrate plan .` |

GitHub shows the HTML file as source. Download `repo-report.html` and open it in
a browser to see the formatted report. `sample.cdx.json` is a CycloneDX 1.6 CBOM
and can be read on GitHub.

## What the scan found

The scan read 128 files and skipped `.git`. It reported 42 findings:

- 1 high finding in product code: X25519 key exchange in
  `src/pqmigrate/network/tls.py` (harvest now, decrypt later).
- SHA-256 uses in product code, listed at `info` with no action needed.
- 37 findings in `tests/` and `tests/fixtures/`, including RSA, elliptic-curve
  and Ed25519 test keys and classical release-signature fixtures.

The HTML report groups findings by lane and lists product code separately from
tests and fixtures. The CBOM records the same inventory as CycloneDX components.
The plan puts the X25519 finding in lane 2 and the classical signatures in
lane 1, with a suggested replacement for each group.

`pqmigrate scan` stays offline. Live TLS and SSH checks are a separate opt-in
command, `pqmigrate audit-network`. This sample is a static scan of the
repository only.
