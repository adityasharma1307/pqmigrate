"""Helpers shared by the structured report formats."""

import re
from importlib.metadata import PackageNotFoundError, version
from urllib.parse import quote

TOOL_NAME = "pqmigrate"
TOOL_URI = "https://github.com/adityasharma1307/pqmigrate"

# C0/C1 controls, bidi overrides, and lone surrogates (e.g. surrogateescape bytes).
_UNSAFE = re.compile(
    "[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]"
)


def tool_version() -> str:
    try:
        return version(TOOL_NAME)
    except PackageNotFoundError:
        return "0+unknown"


def safe_text(value: str) -> str:
    """Return valid Unicode with controls and lone surrogates shown as \\uXXXX."""
    return _UNSAFE.sub(lambda match: f"\\u{ord(match.group()):04x}", value)


def path_uri(path: str) -> str:
    """Percent-encode a scan-relative path as a relative URI in valid UTF-8."""
    encoded = bytearray()
    for char in path:
        code = ord(char)
        if 0xDC00 <= code <= 0xDCFF:
            encoded.append(code - 0xDC00)
        elif 0xD800 <= code <= 0xDFFF:
            encoded.extend(f"\\u{code:04x}".encode())
        else:
            encoded.extend(char.encode())
    return quote(bytes(encoded), safe="/")
