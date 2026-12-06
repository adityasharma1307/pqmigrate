"""Which hostile file names the running platform's filesystem can hold.

A test that writes a file with an awkward name asks `unsupported(name)` first. It returns a
precise reason, taken from the platform's documented naming rules, when the name cannot exist
there, and None when it can. Only a name with a reason is skipped; on any other platform a
failure to create the file is a test error, not a skip.
"""

import os
import sys
from pathlib import Path

_NTFS_FORBIDDEN = '<>:"/\\|?*'
_SEPARATOR = {"/": "the path separator", "\\": "the path separator on Windows"}


def _lone_surrogate(name: str) -> bool:
    return any(0xD800 <= ord(char) <= 0xDFFF for char in name)


def undecodable(raw: bytes) -> str:
    """The name that POSIX os.fsdecode gives for RAW, which is not valid UTF-8.

    On Windows os.fsdecode raises for such bytes, so a module or setUp that called it would
    error before `unsupported` could give the reason. This builds the same string (lone
    surrogates via surrogateescape) on every platform; `unsupported` then decides.
    """
    name = raw.decode("utf-8", "surrogateescape")
    if os.name != "nt":
        assert name == os.fsdecode(raw), (name, os.fsdecode(raw))
    return name


def unsupported(name: str) -> str | None:
    """Why this platform cannot create a file called NAME, or None if it can.

    A name that is not valid UTF-8 is written as lone surrogates (os.fsdecode).
    """
    if os.name == "nt":
        if _lone_surrogate(name):
            return "Windows file names are UTF-16 text, so a name from non-UTF-8 bytes cannot exist"
        for char in name:
            if char in _NTFS_FORBIDDEN or ord(char) < 32:
                what = _SEPARATOR.get(char, "reserved")
                return f"NTFS forbids {char!r} in file names ({what})"
        if name.endswith((" ", ".")):
            return "Windows strips trailing dots and spaces from file names"
    elif sys.platform == "darwin":
        if _lone_surrogate(name):
            return "APFS and HFS+ require file names to be valid UTF-8 (EILSEQ)"
        if "/" in name or "\0" in name:
            return "macOS forbids '/' and NUL in file names"
        if len(name.encode("utf-8", "surrogatepass")) > 255:
            return "macOS limits a file name to 255 UTF-8 bytes"
    return None


def write(root: Path, name: str, data: bytes | str) -> Path | None:
    """Write DATA to ROOT/NAME and return the path, or None when `unsupported(name)`.

    Never swallows an error on a platform where the name should be allowed.
    """
    if unsupported(name) is not None:
        return None
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    return path
