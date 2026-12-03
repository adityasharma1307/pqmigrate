"""Time a synthetic 50,000-file tree and exact-size parser stress cases."""

import platform
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from pqmigrate.scan import scan_report
from pqmigrate.scan.walker import MAX_FILE_BYTES

_JS_PREFIX = b"const c=require('node:crypto');c.createSign('RSA-SHA256');"
_PYTHON = b"from hashlib import sha256\nsha256(b'example')\n"
_SAMPLES = (
    ("py", b"from math import sqrt\nvalue = sqrt(4)\n"),
    ("js", b"const menu = ['open', 'save']; export { menu };\n"),
    ("ts", b"export function sum(x: number, y: number) { return x + y; }\n"),
    ("go", b'package sample\nimport "fmt"\nfunc hello() { fmt.Println("hello") }\n'),
    ("java", b'class Example { String hello() { return "hello"; } }\n'),
)


def _filled(prefix: bytes, pattern: bytes, ending: bytes = b"") -> bytes:
    count, pad = divmod(MAX_FILE_BYTES - len(prefix) - len(ending), len(pattern))
    return prefix + pattern * count + b" " * pad + ending


def _measure(label: str, path: Path) -> None:
    start = perf_counter()
    report = scan_report(path)
    elapsed = perf_counter() - start
    print(
        f"{label}: {elapsed:.3f} s "
        f"({report.scanned_files} scanned, {report.skipped} skipped, "
        f"{len(report.findings)} findings)"
    )


def main() -> None:
    print(f"{platform.system()} {platform.machine()}, Python {platform.python_version()}")
    with TemporaryDirectory() as temporary:
        root = Path(temporary).resolve()
        tree = root / "tree"
        for folder in range(100):
            directory = tree / str(folder)
            directory.mkdir(parents=True)
            for index in range(500):
                extension, data = ("py", _PYTHON) if index == 0 else _SAMPLES[index % 5]
                (directory / f"sample{index}.{extension}").write_bytes(data)
        _measure("50,000 small files", tree)

        for name, prefix, pattern, ending in (
            ("unterminated-quote.js", _JS_PREFIX + b'const text="', b'abc\\"', b"\\"),
            ("unterminated-template.js", _JS_PREFIX + b"const text=`", b"abc\\`", b"\\"),
            ("minified.js", _JS_PREFIX, b"a();", b""),
            ("large.py", _PYTHON, b"value=0\n", b""),
        ):
            path = root / name
            data = _filled(prefix, pattern, ending)
            assert len(data) == MAX_FILE_BYTES
            path.write_bytes(data)
            _measure(f"5 MB {name}", path)


if __name__ == "__main__":
    main()
