# pqmigrate

pqmigrate inventories cryptography that a large quantum computer could break:
RSA, elliptic-curve and Diffie-Hellman keys, signatures and certificates, and
the settings that use them. `scan` reads files, never runs them, and can write a
CycloneDX CBOM, SARIF 2.1.0, or a single HTML report. It works offline.
`pqmigrate audit-network` is a separate opt-in command that checks listed TLS
and SSH endpoints for post-quantum readiness.

Sample output from this repository: [rendered preview](https://adityasharma1307.github.io/pqmigrate/)
and the files in [`docs/sample-report/`](docs/sample-report/)
([HTML report](docs/sample-report/repo-report.html),
[CycloneDX CBOM](docs/sample-report/sample.cdx.json),
[remediation plan](docs/sample-report/remediation-plan.txt),
[summary](docs/sample-report/README.md)).

```sh
pipx install pqmigrate
pqmigrate scan .
```

Python 3.10 or newer. Alternatively: `pipx install git+https://github.com/adityasharma1307/pqmigrate`.

## First result

A scan of [qknot](https://github.com/adityasharma1307/qknot) at commit `fa0e3e3`,
tests excluded, trimmed:

```text
$ pqmigrate scan qknot --exclude 'tests/**'
Scanned 147 files, skipped 4: 1 excluded, 1 ignored path, 2 over 5 MB.
45 findings.
Not looked inside: 1 ignored directory (.git) and 1 archive not unpacked; this does not fail --fail-on (--format json lists them).

Not scanned, so cryptography here is not reported:
"data/npm_frame_2026-07-30.txt": over 5 MB
"data/pypi_2026-07-30.jsonl": over 5 MB

Product code:
"release/qknot-0.1.1.bundle.json": [info] Ed25519 + ML-DSA-87 (signature; hybrid; low confidence) [artefact.hybrid.signature]
"release/registration/fulcio_root_0.der": [medium] EC (cert; broken_by_shor; high confidence; forge_later; 384 bits; expires 2031-02-23T03:20:29Z; issuer signature ECDSA-SHA384) [asset.ec.cert]
  Review the subject key and issuer signature. Coordinate migration with the issuer and relying parties.
...
```

`--fail-on high` on that scan exits 1. No finding is high; the exit comes from the
two files over 5 MB. Add `--allow-skips` to accept that.

## Commands

```sh
pqmigrate scan .                  # list findings
pqmigrate plan .                  # the same findings grouped by lane, with a fix for each
pqmigrate audit-network host:443  # opt-in live TLS/SSH audit of listed endpoints
pqmigrate sign release.tar.gz     # hybrid Ed25519 + ML-DSA signature, made by qknot
pqmigrate verify release.tar.gz   # check that signature
```

`sign` and `verify` need the signing extra: `pipx inject pqmigrate qknot`. They
look for `qknot` only in the environment pqmigrate is installed in. `PATH` is never
searched, so a `qknot` planted in a repository cannot be picked up. To use one
installed elsewhere, pass `--qknot /absolute/path/to/qknot`. Signing stays offline
unless you pass `--allow-network`. [qknot](https://github.com/adityasharma1307/qknot)
has the details on keys and bundles.

`scan` can write other formats. Reports never contain key material, certificate
subjects or source snippets.

```sh
pqmigrate scan . --format html -o report.html     # one file, no scripts
pqmigrate scan . --format sarif -o results.sarif  # SARIF 2.1.0
pqmigrate scan . --format cbom -o crypto.cdx.json # CycloneDX 1.6
pqmigrate scan . --format json
pqmigrate scan . --exclude 'vendor/**' --fail-on high
pqmigrate scan . --ingest other.cbom.json         # add another tool's CBOM
```

`--fail-on LEVEL` exits 1 if any finding is at or above LEVEL. It also exits 1 if
any file could not be scanned, unless you pass `--allow-skips`. Archives are not
unpacked and `node_modules` and `.git` directories are skipped, but neither fails
`--fail-on`. Every output format lists them (text and HTML under "Not looked
inside", JSON and SARIF as `coverage_notes`, CBOM as properties). `--output`
refuses to write through a symbolic link or into a directory reached through one.
SHA-2 digests are listed at `info`, marked no action needed. The
text output shows one line per file for them, and `--verbose` shows every use.

## Network audit

`pqmigrate scan` never opens a network connection. Live checks are a separate
opt-in command. It connects only to the hosts and ports you list. It does not
expand CIDR ranges, walk subnets, or try ports you did not name. It does not
authenticate, and it does not send application data.

```sh
pqmigrate audit-network example.com:443
pqmigrate audit-network tls://example.com:443 ssh://example.com:22
pqmigrate audit-network --targets-file hosts.txt --format json
pqmigrate audit-network example.com --format cbom -o net.cdx.json
pqmigrate scan . --ingest net.cdx.json
pqmigrate plan net.cdx.json
```

`--targets-file` takes one target per line and ignores blank lines and `#`
comments. A target is `host`, `host:port`, `tls://host:port`, `https://host:port`
or `ssh://host:port`. Bare hosts use TLS on port 443, or SSH on port 22 with
`--protocol ssh`. `--timeout`, `--concurrency`, `--format`, `--output` and
`--fail-on` work as they do for `scan`.

TLS audits read the negotiated version, cipher suite and named group from a
ClientHello/ServerHello probe, including hybrid groups such as `X25519MLKEM768`.
The probe offers a hybrid key share, so a server that prefers that group can
select it without HelloRetryRequest. If TLS 1.3 still negotiates a classical
group, one extra handshake offers only hybrid groups. A server that accepts that
handshake is reported as hybrid-capable, not as classical-only. JSON output lists
each endpoint's negotiated group, hybrid support, hostname match and connection
count. A TLS endpoint uses two connections (probe and certificate fetch), or
three when the extra hybrid-support probe runs. SSH uses one.

They also read the public certificate chain: key algorithm, size, signature
algorithm and expiry. The leaf certificate is labelled separately from the rest
of the chain. Hostname match is informational and does not print certificate
names. Subjects and key material are not written to the report.
SSH audits read the banner and `SSH_MSG_KEXINIT` and stop. Classical key exchange
is Lane 2 (harvest now, decrypt later). Classical certificates and SSH host keys
are Lane 1 (forge later).

## What it reads

- Python, JavaScript and TypeScript, Go and Java source: calls to documented
  crypto APIs, including ML-KEM, ML-DSA, SLH-DSA and hybrid use. Java, Go, Rust
  and C/C++ also resolve simple in-file constants and defaults, JWT algorithm
  identifiers used with a crypto API, and TLS group settings. A key-agreement,
  signature or key-generation call whose algorithm cannot be resolved is reported
  as unresolved and needs review.
- Rust (`use` of a known crypto crate) and C and C++ (files that include a
  crypto header, use OpenSSL-style types such as `EVP_PKEY` or `SSL_CTX`, or
  include a project header that reaches those). These two are token-level
  matchers. Simple `#define` wrappers around a crypto call are followed at the
  use site. Covers common
  library APIs such as JCA/JCE, BouncyCastle, jjwt, Nimbus, Spring JWT
  algorithms, Go `crypto/*` and `crypto/tls` groups, golang-jwt, go-jose, ring,
  aws-lc-rs, rustls, dalek crates, jsonwebtoken, OpenSSL, wolfSSL, mbedTLS,
  libsodium, libgcrypt and Crypto++.
- PEM, DER and OpenSSH keys and certificates: algorithm, key size, expiry and
  issuer signature algorithm. An encrypted private key is reported as a key whose
  algorithm could not be read.
- `sshd_config` and `ssh_config` key exchange and host key lines; nginx and Apache
  curve and group directives; `Groups`, `Curves` and `default_bits` in
  `openssl.cnf`; commit and tag signing in `.gitconfig`.
- Release signature bundles: which algorithm signed.
- CycloneDX 1.4 to 1.6 CBOMs from other tools, through `--ingest`, and `plan` on a
  CBOM file.

## Tried on real projects

qknot is the example above. Here are two more, run on the same build as that example. Trimmed:

```text
$ pqmigrate scan paramiko        # Python, commit 0e9ccb9
Scanned 196 files, skipped 1: 1 ignored path.
53 findings (25 static test keys or certificates under tests or fixtures lowered to info).
Not looked inside: 1 ignored directory (.git); this does not fail --fail-on (--format json lists them).
"paramiko/kex_curve25519.py":30: [high] X25519 (kex; broken_by_shor; high confidence; harvest_now_decrypt_later) [source.x25519]
"paramiko/kex_mlkem.py":76: [info] X25519 (with ML-KEM in this file) (kex; hybrid; medium confidence) [source.x25519.hybrid-component]
...

$ pqmigrate scan golang-jwt      # Go, commit 3623013
Scanned 78 files, skipped 1: 1 ignored path.
20 findings (12 static test keys or certificates under tests or fixtures lowered to info).
Not looked inside: 1 ignored directory (.git); this does not fail --fail-on (--format json lists them).
"ecdsa.go":83: [medium] ECDSA (signature; broken_by_shor; medium confidence; forge_later) [source.ecdsa]
"rsa.go":65: [medium] RSA (signature; broken_by_shor; medium confidence; forge_later) [source.rsa.signature]
...
```

What it got wrong or missed on these three:

- paramiko has 7 high findings: X25519 and ECDH key exchange in `kex_curve25519.py`
  and `kex_ecdh_nist.py`, and one in `tests/test_kex.py:142`. The test one is a
  fixed test key, but API calls in test files keep their severity. The 25 test key
  files were rated info.
- It misses paramiko's finite-field Diffie-Hellman in `kex_group14.py` and
  `kex_gex.py` (written as `pow(g, x, p)`), and the algorithm-name tables in
  `transport.py`.
- It reports ML-KEM in `kex_mlkem.py` once per key, not for `encapsulate` and
  `decapsulate` separately.
- It misses `ed25519Key.Sign` in golang-jwt (`ed25519.go:73`) and the key parsing in
  `rsa_utils.go`. Only `ed25519.Verify` is reported.
- In qknot it cannot see the `dilithium_py` loader, which looks the module up by
  name from a dictionary, and it does not open `release/qknot-0.1.1.tar.gz`.

## Sources and dates

Each finding lists the sources behind its advice, all in
[`sources.yaml`](src/pqmigrate/rules/sources.yaml). The main one is NIST IR 8547
(final, October 2026, [csrc.nist.gov/pubs/ir/8547/final](https://csrc.nist.gov/pubs/ir/8547/final)).
It says NIST will deprecate quantum-vulnerable public-key cryptography (RSA,
ECDSA, EdDSA, Diffie-Hellman) after 2030 and disallow it under NIST standards and
guidelines after 2035. Other systems have earlier or different deadlines, and
pqmigrate does not choose one for you.

Key exchange and RSA encryption protect data in transit that someone could record
now and decrypt later, so the plan puts those first. Signatures and certificates
can only be forged once a large quantum computer exists, but roots of trust take
years to replace, so begin that work now.

## GitHub Action

The Action runs the offline `scan` and can upload SARIF. Live TLS and SSH checks
stay on the opt-in `pqmigrate audit-network` command.

```yaml
name: pqmigrate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write  # to upload SARIF
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      # SARIF is written under $RUNNER_TEMP. A file already at that path is
      # removed first (the path itself, not a symlink target), so a committed or
      # symlinked pqmigrate.sarif in the checkout is not uploaded or overwritten.
      - uses: adityasharma1307/pqmigrate@1a0ff78019d08518b12d76d8b8a7ad610a696860  # v0.1.2
        with:
          fail-on: high  # optional
```

Inputs are `path`, `fail-on`, `allow-skips`, `sarif-file`, `upload-sarif`,
`category` and `python-version`. Set `upload-sarif: "false"` where code scanning
is unavailable, for example a private repository without GitHub Advanced
Security. The action needs no secrets. When `fail-on` trips, the error says
whether findings or skipped files caused it.

The action installs pqmigrate into a temporary virtual environment and runs the
installed `pqmigrate` command from a temporary directory, so a scanned repository
cannot shadow its imports. The SARIF report goes in the runner's temporary
directory, not the checkout. A `pqmigrate.sarif` already in the repository is
left alone and is not uploaded. Leave `path` at the repository root unless you
want code-scanning file links to start under a subdirectory.

## Limits

It is rule-based and will miss things. A clean scan means the rules found nothing.
This is not a vulnerability scanner, and it does not check compliance or prove that
the code is safe.
Known gaps:

- No lockfile scanning.
- The offline scan has no rules for SHA-1, TLS protocol versions or weak symmetric
  ciphers. A server with no explicit algorithm setting gets no finding, because
  pqmigrate does not know your OpenSSL or OpenSSH defaults. Config matching is
  line by line and does not follow `Include`. Live TLS versions and negotiated
  groups are reported only by `audit-network`.
- `audit-network` sees the certificate chain of a TLS 1.3 server only when a
  second handshake succeeds. If the server offers only groups the local TLS stack
  cannot finish, the key-exchange finding is still reported and the certificate
  may be missing. SSH reports advertised algorithms, not the one later negotiated.
- Go: `ed25519.PrivateKey.Sign` and x509 parsing are not reported.
- Python: finite-field Diffie-Hellman written as `pow(g, x, p)` is not reported.
- SSH algorithm names listed in source code (tables of `diffie-hellman-group14-sha256`
  and the like) are not read. Only config files are.
- Indirect use is missed. A name looked up in a dictionary and loaded later is not
  found. Constants are resolved inside one file, and a Java `Class.NAME` string
  constant is also resolved when that class is declared in another scanned file.
- Rust `use crate::*` is not followed.
- Rust and C/C++ matching is by token. C and C++ files that do not include a
  crypto header, a project header that reaches one, or a crypto type such as
  `EVP_PKEY` are not looked at. Include following stays inside the scan root.
  A TLS group list passed as a variable is reported as unresolved. A macro
  defined in another file is not expanded at the call site; the definition is
  still reported when it names a crypto call.
- ML-KEM `encapsulate` and `decapsulate` are not reported separately from key
  generation.
- Static key and certificate files under `tests` or `fixtures` folders below the
  scan root are rated `info`, and the report says how many. API calls in those
  folders keep their severity.
- Reports list at most 50 findings per rule in a file and 10,000 per scan, most
  severe first. The rest are counted by severity ("N more findings not shown"),
  appear in every format, and still count for `--fail-on`. Skipped paths, archives
  and ignored directories are listed up to 1,000 each in JSON, SARIF and CBOM, with
  totals kept; text and HTML show fewer and point to `--format json`.
- Ingested CBOMs (`plan` on a CBOM, or `--ingest`) are limited to 8 MiB and 10,000
  findings. A large scan's own CBOM can be bigger than that: one with 10,000
  findings is about 18 MB, so it cannot be fed back in. Severity is recomputed on
  ingest, so a CBOM cannot lower a finding, and ingested findings the scan already
  reported are dropped.
- Python files that are too large, too complex or have a syntax error are listed
  as not scanned, with no fallback. They make `--fail-on` fail unless you pass
  `--allow-skips`, as do files over 5 MB.
- Archives (`.zip`, `.jar`, `.war`, `.whl`, `.tar`, `.tar.gz`) are not opened, and
  `node_modules` and `.git` directories are skipped. These are reported as not
  looked inside and do not fail `--fail-on`. Symlinks are skipped. Certificate trust
  is not checked.

## Speed

On Linux x86-64 with Python 3.13.5, a tree of 50,000 small files (100 with
findings) scanned in 0.79 s, not counting the time to create it. Run
`python benchmarks/scan.py` to repeat it.

## Contact / Audits

Free Pilot PQC Readiness Audit: a codebase CBOM, a live TLS/SSH check, and a
written remediation plan. Optional paid hands-on migration PRs can ship the
fixes. [aditya-sharma.com](https://aditya-sharma.com). Repository issues:
[github.com/adityasharma1307/pqmigrate/issues](https://github.com/adityasharma1307/pqmigrate/issues).

## License

MIT.
