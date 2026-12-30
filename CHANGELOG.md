# Changelog

## Unreleased

- Source scan resolves simple in-file algorithm constants and defaults, covers
  more Java, Go, Rust and C/C++ library APIs, and reports unresolved
  key-agreement, signature and key-generation calls instead of staying silent.
- `audit-network` offers a hybrid TLS key share, checks hybrid support when a
  classical group is negotiated, labels leaf versus chain certificates, and
  records the negotiated group per endpoint in JSON.

## [0.1.2] - 2026-12-28

- Sample scan of this repository is published in `docs/sample-report/`: HTML
  report, CycloneDX CBOM, and remediation plan from pqmigrate 0.1.1.
- README GitHub Action pin updated to v0.1.1
  (`21c029b07ecbd9d13bcf50ea74631de86c9b1a82`).
- PyPI description, keywords and project URLs now cover CBOM/SARIF inventory
  and the opt-in TLS/SSH auditor, and link the sample report.

## [0.1.1] - 2026-12-26

- `pqmigrate audit-network` audits listed TLS and SSH endpoints. It is opt-in
  and connects only to explicit targets. `pqmigrate scan` stays offline and does
  not import the auditor.
- TLS uses a pure-Python ClientHello/ServerHello probe so hybrid groups such as
  `X25519MLKEM768` can be detected, and reads the presented certificate chain.
  SSH reads the banner and `SSH_MSG_KEXINIT` only; it does not authenticate.
- Each endpoint has one wall-clock deadline covering DNS, connect, handshake
  reads and certificate fetch.
- Findings use the same text, JSON, CycloneDX 1.6 CBOM, SARIF 2.1.0 and HTML
  reports as `scan`, and can be merged through `--ingest` or `plan` on a CBOM.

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
