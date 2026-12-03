# pqmigrate

Find cryptography in source code, keys, and certificates. Requires Python 3.10 or newer.

```sh
pipx install .
pqmigrate scan .
pqmigrate scan path/to/repo --format json
```

The scanner reads Python, JavaScript/TypeScript, Go, and Java source. It recognizes
selected documented APIs, including uses of post-quantum and hybrid algorithms.
This is a rule-based inventory: it misses dynamic algorithm choices, indirect
calls, and APIs outside the rule table. JavaScript/TypeScript, Go, and Java files
over 200,000 tokens are skipped for source detection. Results do not show what
was negotiated at runtime.

The scanner also reads unencrypted PEM and OpenSSH keys, plus PEM and DER X.509
certificates. It reports the subject key algorithm and size, certificate expiration
in UTC, and the issuer signature algorithm when recognized. Key size is not
security strength. The scanner does not validate certificate trust or ask for
passwords.

The scan runs offline and does not execute or import repository code. It skips
`.git`, `node_modules`, symlinks (including ancestors in a supplied path), and
files over 5 MB. It does not unpack archives.
Reports include paths and line numbers, but no source snippets or key contents.
JSON includes a `findings` array and the cited `sources` keyed by ID.

The migration references are in [`sources.yaml`](src/pqmigrate/rules/sources.yaml).
NIST and CNSA 2.0 timelines apply to different systems; the scan does not infer a
compliance deadline for your project.
