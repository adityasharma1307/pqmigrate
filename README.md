# pqmigrate

pqmigrate finds the cryptography in a repository that a large quantum computer
could break, and says what to move first. It reads files and never runs them. It
works offline.

```sh
pipx install git+https://github.com/adityasharma1307/pqmigrate
pqmigrate scan .
```

Python 3.10 or newer. It is not on PyPI yet.

## First result

This is a scan of [qknot](https://github.com/adityasharma1307/qknot) at commit
`fa0e3e3`, with its tests excluded. The output is trimmed.

```text
$ pqmigrate scan qknot --exclude 'tests/**'
Scanned 148 files, skipped 4: 1 excluded, 1 ignored path, 2 over 5 MB.
45 findings.

Not scanned, so cryptography here is not reported:
"data/npm_frame_2026-07-30.txt": over 5 MB
"data/pypi_2026-07-30.jsonl": over 5 MB

Product code:
"release/qknot-0.1.1.bundle.json": [info] Ed25519 + ML-DSA-87 (signature; hybrid; low confidence) [artefact.hybrid.signature]
"release/registration/fulcio_root_0.der": [medium] EC (cert; broken_by_shor; high confidence; forge_later; 384 bits; expires 2031-02-23T03:20:29Z; issuer signature ECDSA-SHA384) [asset.ec.cert]
  Review the subject key and issuer signature. Coordinate migration with the issuer and relying parties.
"scripts/verify/check_sigstore_fixture.py":211: [medium] ECDSA (signature; broken_by_shor; high confidence; forge_later) [source.ecdsa]
  Check that the signing and verification tools both support ML-DSA or SLH-DSA. Inventory long-lived trust roots first.
...
```

`--fail-on high` on the same scan exits 1. No finding is high; the exit comes
from the two files over 5 MB. Add `--allow-skips` to accept that.

## Commands

```sh
pqmigrate scan .                  # list findings
pqmigrate plan .                  # the same findings grouped by lane, with a fix for each
pqmigrate sign release.tar.gz     # hybrid Ed25519 + ML-DSA signature, made by qknot
pqmigrate verify release.tar.gz   # check that signature
```

`sign` and `verify` need the signing extra: `pipx inject pqmigrate qknot`. Signing
is done by [qknot](https://github.com/adityasharma1307/qknot), which has the
details on keys and bundles. Signing stays offline unless you pass
`--allow-network`.

`scan` can also write other formats. Reports never contain key material,
certificate subjects or source snippets.

```sh
pqmigrate scan . --format html -o report.html     # one file, no scripts
pqmigrate scan . --format sarif -o results.sarif  # SARIF 2.1.0
pqmigrate scan . --format cbom -o crypto.cdx.json # CycloneDX 1.6
pqmigrate scan . --format json
pqmigrate scan . --exclude 'vendor/**' --fail-on high
pqmigrate scan . --ingest other.cbom.json         # add another tool's CBOM
```

`--fail-on LEVEL` exits 1 if any finding is at or above LEVEL. It also exits 1 if
any file could not be scanned, unless you pass `--allow-skips`. `scan` lists SHA-2
hashes at `info`, marked no action needed, so an inventory is complete. The text
output shows one line per file for them, and `--verbose` shows every use.

## What it reads

- Python, JavaScript and TypeScript, Go and Java source: calls to documented
  crypto APIs, including ML-KEM, ML-DSA, SLH-DSA and hybrid use.
- Rust (`use` of a known crypto crate) and C and C++ (files that include a
  crypto header). These two are token-level matchers.
- Unencrypted PEM and OpenSSH keys, and PEM or DER certificates: algorithm, key
  size, expiry and issuer signature algorithm.
- `sshd_config` and `ssh_config` key exchange and host key lines; nginx and Apache
  curve and group directives; `Groups`, `Curves` and `default_bits` in
  `openssl.cnf`; commit and tag signing in `.gitconfig`.
- Release signatures (`.sig`, `.asc` and related bundles): which algorithm signed.
- CycloneDX 1.4 to 1.6 CBOMs from other tools, through `--ingest`.

## Two lanes

Key exchange and RSA encryption protect secrets in transit. Traffic recorded
today can be decrypted later, so these go first. Signatures and certificates can
only be forged once the machine exists, but a root of trust takes years to
replace, so plan those now.

NIST IR 8547 (final, October 2026) deprecates RSA, ECDSA, EdDSA and
Diffie-Hellman after 2030 and disallows them after 2035
([csrc.nist.gov/pubs/ir/8547/final](https://csrc.nist.gov/pubs/ir/8547/final)).
Other systems have other deadlines, and pqmigrate does not pick one for you.
Every source is in [`sources.yaml`](src/pqmigrate/rules/sources.yaml).

## GitHub Action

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
      - uses: adityasharma1307/pqmigrate@COMMIT_SHA  # pin to a release commit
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
cannot shadow its imports. The SARIF report is written under the runner's
temporary directory, not the checkout, and any file already at that path is
removed first (the path itself, not a symlink target). A `pqmigrate.sarif`
committed in the repository, or a symlink of that name, is not uploaded and is
not overwritten. Leave `path` at the repository root unless you want
code-scanning file links to start under a subdirectory.

## Limits

It is rule-based and will miss things. These are known:

- No lockfile scanning.
- Go: `ed25519.PrivateKey.Sign` and x509 parsing are not reported.
- Python: finite-field Diffie-Hellman written as `pow(g, x, p)` is not reported.
- SSH algorithm names listed in source code (tables of `diffie-hellman-group14-sha256`
  and the like) are not read. Only config files are.
- Indirect use is missed. A name looked up in a dictionary and loaded later, like
  qknot's `dilithium_py` loader, gives no finding.
- The rustls group `SECP256R1MLKEM768` is not mapped.
- Rust and C/C++ matching is by token. C and C++ files that do not include a
  crypto header are not looked at.
- No rules for SHA-1, TLS protocol versions or weak symmetric ciphers. A server
  with no explicit algorithm setting gets no finding, because pqmigrate does not
  know your OpenSSL or OpenSSH defaults. Config matching is line by line and
  does not follow `Include`.
- It skips `.git`, `node_modules`, symlinks, archives, encrypted keys and files
  over 5 MB, and it does not check certificate trust. Skipped files are counted,
  and they make `--fail-on` fail unless you pass `--allow-skips`.

## What this is not

It is not a vulnerability scanner, a compliance check or a proof that code is
safe. A clean scan means the rules found nothing.

## Speed

On Linux x86-64 with Python 3.13.5, a tree of 50,000 small files (100 with
findings) scanned in 0.75 s, not counting the time to create it. Run
`python benchmarks/scan.py` to repeat this.

## License

MIT.
