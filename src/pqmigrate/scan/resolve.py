"""Resolve simple in-file algorithm names: literals, constants and defaults."""

import re

from pqmigrate.scan.tokens import Token

_JAVA_TYPES = frozenset({"String", "CharSequence", "var"})
_MAX_VALUE = 128


def _store(found: dict[str, str | None], name: str, value: str | None) -> None:
    if not name or value is None or not value or len(value) > _MAX_VALUE:
        return
    previous = found.get(name, value)
    found[name] = value if previous == value else None


def _spring_default(literal: str) -> str | None:
    if not (literal.startswith("${") and literal.endswith("}") and ":" in literal):
        return None
    default = literal[2:-1].rsplit(":", 1)[-1]
    return default or None


_JAVA_CLASS = re.compile(rb"\b(?:class|interface|record|enum)\s+([A-Za-z_][A-Za-z0-9_]*)")
_JAVA_STRING = re.compile(rb'\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"\\]*)"')


def java_exported_constants_bytes(data: bytes) -> dict[str, str]:
    """`Class.NAME` string constants, read without tokenizing the file."""
    found: dict[str, str | None] = {}
    current = None
    for raw in data.splitlines():
        if match := _JAVA_CLASS.search(raw):
            current = match.group(1).decode("ascii")
        if current and (match := _JAVA_STRING.search(raw)):
            name = match.group(1).decode("ascii")
            if name not in {"class", "interface"}:
                _store(found, f"{current}.{name}", match.group(2).decode("utf-8", "replace"))
    return {name: value for name, value in found.items() if value}


def java_exported_constants(tokens: list[Token]) -> dict[str, str]:
    """`Class.NAME` string constants declared in one Java file."""
    found: dict[str, str | None] = {}
    current = None
    for index, token in enumerate(tokens[:-3]):
        if (
            token.text in {"class", "interface", "record", "enum"}
            and tokens[index + 1].kind == "name"
        ):
            current = tokens[index + 1].text
        if (
            current
            and token.kind == "name"
            and tokens[index + 1].text == "="
            and tokens[index + 2].literal
            and (index == 0 or tokens[index - 1].text not in {".", "("})
        ):
            _store(found, f"{current}.{token.text}", tokens[index + 2].literal)
    return {name: value for name, value in found.items() if value}


def java_constants(tokens: list[Token]) -> dict[str, str]:
    """Field and local strings, plus Spring `@Value("${key:DEFAULT}")` defaults."""
    found: dict[str, str | None] = {}
    count = len(tokens)
    index = 0
    while index < count:
        token = tokens[index]
        if (
            token.text == "@"
            and index + 1 < count
            and tokens[index + 1].text == "Value"
            and index + 3 < count
            and tokens[index + 2].text == "("
        ):
            default = None
            cursor = index + 3
            while cursor < count and tokens[cursor].text != ")":
                if tokens[cursor].literal:
                    default = _spring_default(tokens[cursor].literal) or default
                cursor += 1
            cursor += 1
            while cursor < count and tokens[cursor].text in {
                "public",
                "private",
                "protected",
                "static",
                "final",
                "transient",
                "volatile",
            }:
                cursor += 1
            if (
                default
                and cursor + 1 < count
                and tokens[cursor].text in _JAVA_TYPES
                and tokens[cursor + 1].kind == "name"
            ):
                _store(found, tokens[cursor + 1].text, default)
            index = cursor
            continue
        if (
            token.kind == "name"
            and index + 2 < count
            and tokens[index + 1].text == "="
            and tokens[index + 2].literal
            and (index == 0 or tokens[index - 1].text not in {".", "("})
        ):
            _store(found, token.text, tokens[index + 2].literal)
        index += 1
    return {name: value for name, value in found.items() if value}


def go_constants(tokens: list[Token]) -> dict[str, str]:
    found: dict[str, str | None] = {}
    for index, token in enumerate(tokens[:-2]):
        if token.kind != "name":
            continue
        nxt = tokens[index + 1].text
        if nxt in {"=", ":="} and tokens[index + 2].literal:
            _store(found, token.text, tokens[index + 2].literal)
    return {name: value for name, value in found.items() if value}


def rust_constants(tokens: list[Token]) -> dict[str, str]:
    found: dict[str, str | None] = {}
    for index, token in enumerate(tokens[:-2]):
        if token.text in {"const", "static", "let"} and tokens[index + 1].kind == "name":
            cursor = index + 2
            while cursor < len(tokens) and tokens[cursor].text not in {"=", ";", ","}:
                cursor += 1
            if (
                cursor + 1 < len(tokens)
                and tokens[cursor].text == "="
                and tokens[cursor + 1].literal
            ):
                _store(found, tokens[index + 1].text, tokens[cursor + 1].literal)
        elif token.kind == "name" and tokens[index + 1].text == "=" and tokens[index + 2].literal:
            _store(found, token.text, tokens[index + 2].literal)
    return {name: value for name, value in found.items() if value}


def c_constants(tokens: list[Token]) -> dict[str, str]:
    found: dict[str, str | None] = {}
    count = len(tokens)
    for index, token in enumerate(tokens[:-2]):
        if (
            token.text == "#"
            and tokens[index + 1].text == "define"
            and tokens[index + 2].kind == "name"
        ):
            cursor = index + 3
            if cursor < count and tokens[cursor].literal:
                _store(found, tokens[index + 2].text, tokens[cursor].literal)
        elif token.kind == "name" and tokens[index + 1].text == "=" and tokens[index + 2].literal:
            _store(found, token.text, tokens[index + 2].literal)
    return {name: value for name, value in found.items() if value}


def constants_for(tokens: list[Token], language: str) -> dict[str, str]:
    if language == "java":
        return java_constants(tokens)
    if language == "go":
        return go_constants(tokens)
    if language == "rust":
        return rust_constants(tokens)
    if language == "c":
        return c_constants(tokens)
    return {}


def canonical_algorithm(name: str) -> str:
    """Map common aliases onto the names the rule table already matches."""
    key = name.strip()
    lowered = key.lower().replace("_", "").replace("-", "")
    aliases = {
        "curve25519": "X25519",
        "x25519": "X25519",
        "curve448": "X448",
        "x448": "X448",
        "ed25519": "Ed25519",
        "ed448": "Ed448",
        "prime256v1": "secp256r1",
        "p256": "secp256r1",
        "secp256r1": "secp256r1",
        "p384": "secp384r1",
        "secp384r1": "secp384r1",
        "p521": "secp521r1",
        "secp521r1": "secp521r1",
        "diffiehellman": "DH",
        "dh": "DH",
        "ecdh": "ECDH",
        "eddsa": "EdDSA",
        "xdh": "XDH",
    }
    return aliases.get(lowered, key)
