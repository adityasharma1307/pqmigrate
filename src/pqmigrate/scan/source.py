"""Match calls and imported members against the bundled rule table."""

import io
import re
import tokenize as python_tokenize
from collections.abc import Callable, Iterator

from pqmigrate.model import Finding
from pqmigrate.rules import Match, RuleTable
from pqmigrate.scan.bindings import (
    go_bindings,
    is_crypto_require,
    java_bindings,
    javascript_bindings,
)
from pqmigrate.scan.python import MAX_PYTHON_BYTES, MAX_PYTHON_LINE_BYTES, calls
from pqmigrate.scan.result import SourceSkipped
from pqmigrate.scan.tokens import Token, dotted, tokenize

_LANGUAGES = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "javascript",
    ".mts": "javascript",
    ".cts": "javascript",
    ".tsx": "javascript",
    ".go": "go",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cc": "c",
    ".cpp": "c",
    ".hpp": "c",
}
_WEB_PREFIXES = ("globalThis.crypto.", "node.crypto.webcrypto.")
_OBJECT_END = {"(", "[", "{"}


def _liboqs_header(tokens: list[Token]) -> bool:
    for i, token in enumerate(tokens[:-2]):
        if token.text != "#" or tokens[i + 1].text != "include":
            continue
        header = tokens[i + 2]
        if header.literal in {"oqs/oqs.h", "oqs/sig.h", "oqs/kem.h"}:
            return True
        if header.text == "<" and i + 8 < len(tokens):
            name = "".join(part.text for part in tokens[i + 3 : i + 9])
            if name in {"oqs/oqs.h>", "oqs/sig.h>", "oqs/kem.h>"}:
                return True
    return False


def _skip_arguments(tokens: list[Token], index: int, count: int) -> int:
    if not count:
        return index
    depth = 0
    for i in range(index, min(index + 256, len(tokens))):
        symbol = tokens[i].text
        if symbol in _OBJECT_END:
            depth += 1
        elif symbol in {")", "]", "}"}:
            if not depth:
                break
            depth -= 1
        elif not depth and symbol == ",":
            count -= 1
            if not count:
                return i + 1
    return len(tokens)


def _literal_argument(tokens: list[Token], index: int, language: str) -> str | None:
    if index + 1 >= len(tokens):
        return None
    token = tokens[index]
    if tokens[index + 1].text in {",", ")"}:
        if language == "c" and token.kind == "name" and len(token.text) <= 128:
            return token.text
        if (language == "javascript" or token.text.startswith('"')) and len(token.text) <= 128:
            return token.literal
    if language != "javascript" or token.text != "{":
        return None
    stop = min(index + 128, len(tokens) - 2)
    depth = 1
    result = None
    for i in range(index + 1, stop):
        text = tokens[i].text
        if text in _OBJECT_END:
            depth += 1
        elif text in {")", "]", "}"}:
            depth -= 1
            if not depth:
                return result if tokens[i + 1].text in {",", ")"} else None
        elif depth == 1 and tokens[i - 1].text in {"{", ","}:
            if text == "." or text == "[":
                return None
            if (text == "name" or tokens[i].literal == "name") and tokens[i + 1].text == ":":
                value = tokens[i + 2]
                if (
                    i + 3 < len(tokens)
                    and tokens[i + 3].text in {",", "}"}
                    and len(value.text) <= 128
                ):
                    result = value.literal
                else:
                    result = None
    return None


def _resolved(
    tokens: list[Token], index: int, language: str, resolve: Callable[[str], str | None]
) -> tuple[str, int]:
    symbol, end = dotted(tokens, index)
    root, separator, member = symbol.partition(".")
    target = resolve(root)
    if target:
        symbol = target + separator + member
    elif language not in {"java", "c"} or target is not None:
        return "", end
    if language == "javascript":
        if target == "require" and is_crypto_require(tokens, index):
            start = index + 5
            if (
                start < len(tokens)
                and tokens[start - 1].text == "."
                and tokens[start].kind == "name"
            ):
                member, end = dotted(tokens, start)
                symbol = f"node.crypto.{member}"
        for prefix in _WEB_PREFIXES:
            if symbol.startswith(prefix):
                symbol = "webcrypto." + symbol[len(prefix) :]
                break
    return symbol, end


def _token_findings(
    text: str, language: str, path: str, matches: dict[str, list[Match]]
) -> Iterator[Finding]:
    tokens = tokenize(text, language)
    if language == "javascript":
        scopes, aliases = javascript_bindings(tokens), {}
    else:
        scopes = None
        if language == "c" and not _liboqs_header(tokens):
            return
        aliases = (
            go_bindings(tokens)
            if language == "go"
            else java_bindings(tokens, matches)
            if language == "java"
            else {}
        )

    for index, token in enumerate(tokens):
        if token.kind != "name" or (index and tokens[index - 1].text in {".", "import", "static"}):
            continue
        resolve = aliases.get if scopes is None else scopes[index].resolve
        symbol, end = _resolved(tokens, index, language, resolve)
        if symbol not in matches:
            continue
        is_call = end < len(tokens) and tokens[end].text == "("
        arguments: dict[int, str | None] = {}
        for match in matches[symbol]:
            if not match.member and not is_call:
                continue
            if match.argument is not None:
                position = match.argument_index
                if position not in arguments:
                    first = _skip_arguments(tokens, end + 1, position)
                    arguments[position] = _literal_argument(tokens, first, language)
                argument = arguments[position]
                if argument is None or match.argument.fullmatch(argument) is None:
                    continue
            yield match.rule.finding(
                path, token.line, token.position, "source", confidence="medium"
            )


def source_hints(rules: RuleTable) -> dict[str, re.Pattern[bytes]]:
    return {
        language: re.compile(
            b"|".join(sorted({re.escape(symbol.rsplit(".", 1)[-1].encode()) for symbol in symbols}))
        )
        for language, symbols in rules.code.items()
    }


def detect_source(
    data: bytes, path: str, rules: RuleTable, hints: dict[str, re.Pattern[bytes]]
) -> Iterator[Finding]:
    stem, _, extension = path.rsplit("/", 1)[-1].rpartition(".")
    language = _LANGUAGES.get("." + extension.lower()) if stem else None
    if language is None or b"\0" in data:
        return
    if language == "python":
        if len(data) > MAX_PYTHON_BYTES:
            raise SourceSkipped("python_size_limit")
        if len(data) > MAX_PYTHON_LINE_BYTES and any(
            len(line) > MAX_PYTHON_LINE_BYTES for line in data.splitlines()
        ):
            raise SourceSkipped("python_complexity")
    if not hints[language].search(data) and (language != "python" or data.isascii()):
        return
    try:
        encoding = "utf-8-sig"
        if language == "python":
            encoding, _ = python_tokenize.detect_encoding(io.BytesIO(data).readline)
        text = data.decode(encoding)
    except (UnicodeError, SyntaxError, LookupError):
        raise SourceSkipped("source_encoding") from None

    matches = rules.code[language]
    if language == "python":
        for call in calls(text):
            for match in matches.get(call.symbol, ()):
                if match.dynamic_argument:
                    if not call.dynamic_argument:
                        continue
                elif match.argument is not None and not (
                    call.literals
                    and all(match.argument.fullmatch(value) for value in call.literals)
                ):
                    continue
                yield match.rule.finding(
                    path,
                    call.line,
                    call.position,
                    "source",
                    confidence="medium" if call.inferred else "high",
                )
    else:
        yield from _token_findings(text, language, path, matches)
