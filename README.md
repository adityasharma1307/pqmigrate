# pqmigrate

Find cryptography in source code, keys, and certificates. Requires Python 3.10 or newer.

```sh
pipx install .
pqmigrate scan .
pqmigrate scan path/to/repo --format json
pqmigrate scan . --exclude 'vendor/**' --exclude '**/*.generated.js' --fail-on high
```

The scanner reads Python, JavaScript/TypeScript, Go, and Java source. It recognizes
selected documented APIs, including uses of post-quantum and hybrid algorithms.
It also recognizes direct liboqs API calls in C and C++ source.
This is a rule-based inventory: it misses dynamic algorithm choices, indirect
calls, and APIs outside the rule table. Results do not show what was negotiated
at runtime.

The scanner also reads unencrypted PEM and OpenSSH keys, plus PEM and DER X.509
certificates. It reports the subject key algorithm and size, certificate expiration
in UTC, and the issuer signature algorithm when recognized. Key size is not
security strength. The scanner does not validate certificate trust or ask for
passwords.

The scan runs offline and does not execute or import repository code. It skips
`.git`, `node_modules`, symlinks (including ancestors in a supplied path), and
files over 5 MB. It does not unpack archives. The Python parser caps source at
256 KiB, physical lines at 8 KiB, and logical statements at 1,024 tokens.
Other source lexers stop at 200,000 tokens. Files without a rule keyword can
skip parsing without losing coverage for the bundled rules.

Reports include paths and line numbers, but no source snippets or key contents.
Text separates product findings from tests and fixtures, and summarizes SHA-256
uses per file unless `--verbose` is set. JSON keeps individual findings and
includes a coverage `summary` and the cited `sources`. A pruned directory
counts once; the scanner does not count its unvisited descendants.
`--exclude` matches scan-relative paths, with `/` separators. `--fail-on`
prints the report and exits 1 if any finding meets or exceeds the given severity.

The migration references are in [`sources.yaml`](src/pqmigrate/rules/sources.yaml).
NIST and CNSA 2.0 timelines apply to different systems; the scan does not infer a
compliance deadline for your project.

On a Linux x86-64 runner with Python 3.12.3, the synthetic 50,000-file tree
(100 matching files) scanned in 0.52 s, excluding fixture creation. Reproduce
that measurement and the 5 MB parser cases with `python benchmarks/scan.py`.
