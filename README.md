# pqmigrate

pqmigrate lists the cryptography in a repository that a large quantum computer
could break, and sorts it by what to move first. It reads files and does not run
them. It works offline.

```sh
pipx install git+https://github.com/adityasharma1307/pqmigrate
pqmigrate scan .
```

Requires Python 3.10 or newer. It is not on PyPI yet.

## Example

Below is real output from a scan of [qknot](https://github.com/adityasharma1307/qknot)
(commit `fa0e3e3`), trimmed. Tests are excluded.

```text
$ pqmigrate scan qknot --exclude 'tests/**'
Scanned 148 files, skipped 4: 1 excluded, 1 ignored path, 2 over 5 MB.
49 findings.

Not scanned, so cryptography here is not reported:
"data/npm_frame_2026-07-30.txt": over 5 MB
"data/pypi_2026-07-30.jsonl": over 5 MB

Product code:
"release/qknot-0.1.1.bundle.json": [info] Ed25519 + ML-DSA-87 (signature; hybrid; low confidence) [artefact.hybrid.signature]
  Sources: nist-fips-204, ietf-ssh-composite-draft-01
"release/registration/fulcio_root_0.der": [medium] EC (cert; broken_by_shor; high confidence; forge_later; 384 bits; expires 2031-02-23T03:20:29Z; issuer signature ECDSA-SHA384) [asset.ec.cert]
  Review the subject key and issuer signature. Coordinate migration with the issuer and relying parties.
  Sources: nist-ir-8547, nist-fips-204, nist-fips-205
"src/qknot/audit/capability.py":122: [info] ML-DSA (signature; pq_safe; medium confidence) [source.ml-dsa]
  Sources: nist-fips-204
"src/qknot/signing/backends.py":168: [medium] Ed25519 (signature; broken_by_shor; high confidence; forge_later) [source.ed25519]
  Check that the signing and verification tools both support ML-DSA or SLH-DSA. Inventory long-lived trust roots first.
  Sources: nist-ir-8547, nist-fips-204, nist-fips-205
...
```

`pqmigrate scan qknot --fail-on high` exits 1 because those two files in `data/`
exceed 5 MB, even though the scan found no high-severity findings. Pass
`--allow-skips` if you want to accept that gap.

## Output formats

```sh
pqmigrate scan . --format html -o report.html    # one file, no scripts, opens offline
pqmigrate scan . --format sarif -o results.sarif # SARIF 2.1.0, for code scanning
pqmigrate scan . --format cbom -o crypto.cdx.json # CycloneDX 1.6 CBOM
pqmigrate scan . --format json
pqmigrate scan . --exclude 'vendor/**' --fail-on high
pqmigrate scan . --ingest other.cbom.json --format html -o report.html
```

The HTML report shows counts per lane, the most common fixes, product code
separately from tests and fixtures, and how many files were skipped and why.
The CBOM records each finding as a `cryptographic-asset` component with its file
and line. Reports never include key material, certificate subjects, or source
snippets. `--fail-on` exits 1 when any finding is at or above that severity, and also
when some files could not be scanned, unless `--allow-skips` is set.

## What it reads

- Python, JavaScript/TypeScript, Go and Java source: calls to documented
  crypto APIs, including ML-KEM, ML-DSA, SLH-DSA and hybrid use. C and C++ only
  for direct liboqs calls.
- Unencrypted PEM and OpenSSH keys, and PEM or DER X.509 certificates: algorithm,
  key size, expiry, and issuer signature algorithm.
- `sshd_config` and `ssh_config`: key exchange and host key algorithms.
- nginx and Apache `.conf` files: `ssl_ecdh_curve`, `ssl_conf_command Groups`,
  `SSLOpenSSLConfCmd Groups` and `Curves`.
- `openssl.cnf` and other `.cnf` files: `Groups` and `Curves`, and
  `default_bits` in `[req]`.
- `.gitconfig`: commit and tag signing with SSH, OpenPGP or X.509 keys.
- Release artefacts (`.sig`, `.asc`, and related bundles): which algorithm signed them.
- Other tools' CycloneDX 1.4-1.6 CBOMs, via `--ingest`.

## Two lanes

Findings that protect secrets in transit (key exchange, RSA encryption) are in
the "harvest now, decrypt later" lane: traffic recorded today can be decrypted
once a large enough quantum computer exists, so these move first. Signatures and
certificates are in the "forge later" lane: they can be forged only once that
computer exists, but long-lived roots of trust take years to replace.

NIST IR 8547 (final, October 2026) deprecates RSA, ECDSA, EdDSA and
finite-field and elliptic-curve Diffie-Hellman after 2030 and disallows them after
2035 ([csrc.nist.gov/pubs/ir/8547/final](https://csrc.nist.gov/pubs/ir/8547/final)).
Other deadlines apply to other systems; pqmigrate does not infer one for your
project. All references are in
[`sources.yaml`](src/pqmigrate/rules/sources.yaml). For why artefact signing
matters, see qknot's audit in the [qknot repository](https://github.com/adityasharma1307/qknot).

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

The action installs pqmigrate from its own checkout into a temporary virtual
environment and runs the installed `pqmigrate` command, not `python -m`. The
scan process starts in a temporary directory and `path` is resolved against the
workspace, so a repository cannot shadow the scanner's imports. Code-scanning
file links are relative to the directory that was scanned, so leave `path` at
the repository root (the default) unless you want those links to start under a
subdirectory. Inputs: `path`, `fail-on`, `allow-skips`, `sarif-file`, `upload-sarif` (set
`"false"` when code scanning is not available, for example on a private
repository without GitHub Advanced Security), `category`, and `python-version`.
It needs no secrets.

## Limits

This is rule-based and will miss things. It does not see algorithms chosen at
runtime, indirect calls, or libraries outside the rule table, and it cannot tell
what a server actually negotiates. Config detection is line-based: it does not
follow `Include` directives or know your OpenSSL or OpenSSH defaults, so a server
with no explicit setting gets no finding. It does not yet flag SHA-1 in
`default_md`, TLS protocol versions, or weak symmetric ciphers. It does not unpack archives, follow
symlinks, read encrypted keys, or validate certificate trust. It skips `.git`,
`node_modules` and files over 5 MB. Python files over 256 KiB and other source
files over 200,000 tokens are skipped and counted.

## Speed

On Linux x86-64 with Python 3.13.5, a synthetic tree of 50,000 small files
(100 with findings) scanned in 0.62 s, excluding the time to create it. Run
`python benchmarks/scan.py` to reproduce this and the 5 MB parser cases.

## License

MIT.
