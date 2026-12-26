# Changelog

## Unreleased

- `pqmigrate audit-network` audits listed TLS and SSH endpoints. It is opt-in.
  `pqmigrate scan` stays offline. Findings use the same report formats and can be
  merged with a repository scan through `--ingest` or `plan` on a CBOM.

## 0.1.0 (6 Dec 2026)

First release, on PyPI as pqmigrate.

- `pqmigrate scan` finds RSA, elliptic-curve, Diffie-Hellman, EdDSA and
  post-quantum use in Python, JavaScript and TypeScript, Go, Java, Rust and C/C++
  source, in PEM, DER and OpenSSH keys and certificates, in SSH, TLS, OpenSSL and
  git signing settings, and in release signature bundles.
- Output as text, JSON, CycloneDX 1.6 CBOM, SARIF 2.1.0 or a single HTML file.
  `--fail-on` for CI, with `--allow-skips` for files that could not be scanned.
- `pqmigrate plan` groups findings into two lanes with a suggested replacement
  for each. It also reads CBOMs from other tools.
- `pqmigrate sign` and `verify` make and check a hybrid Ed25519 + ML-DSA release
  signature through qknot.
- A GitHub Action that runs the scan and uploads SARIF.
- Rule-based, so it will miss things. The README lists the known gaps.
