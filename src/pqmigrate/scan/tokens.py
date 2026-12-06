"""Small lexer shared by the JavaScript, Go, Java, C/C++ and Rust detectors."""

import re
from dataclasses import dataclass

from pqmigrate.scan.result import SourceSkipped

MAX_TOKENS = 200_000
_PLAIN = re.compile(r"(?P<skip>\s+)|(?P<name>[$\w]+)|(?P<symbol>=>|:=|==|!=|.)", re.S)
_QUOTED = {
    '"': re.compile(r'["\\\r\n]'),
    "'": re.compile(r"['\\\r\n]"),
    "`": re.compile(r"[`\\]"),
    '"""': re.compile(r'"""|\\'),
}
_NEWLINE = re.compile(r"[\r\n]")
_REGEX_SPECIAL = re.compile(r"[/\\\[\]\r\n]")
_REGEX_FLAGS = re.compile(r"[a-zA-Z]*")
# Rust: raw strings (r"..", r#".."#, br".."), strings that may span lines, char literals,
# and lifetimes ('a), which must not be read as the start of a quoted string.
_RUST_RAW = re.compile(r'b?r(#*)"')
_RUST_STRING = re.compile(r'"(?:[^"\\]|\\.)*"', re.S)
_RUST_CHAR = re.compile(r"'(?:[^'\\\r\n]|\\[^\r\n]{1,10}?)'")
_RUST_LIFETIME = re.compile(r"'[A-Za-z_][A-Za-z0-9_]*")
_BLOCK_COMMENT_MARK = re.compile(r"/\*|\*/")
_REGEX_AFTER = {"", "=", "(", "[", "{", ",", ":", ";", "!", "?", "=>", "return", "throw", "case"}


@dataclass(frozen=True, slots=True)
class Token:
    text: str
    kind: str
    line: int
    position: int

    @property
    def literal(self) -> str | None:
        if self.kind in {"string", "raw"} and len(self.text) >= 2:
            if self.text[0] == self.text[-1] and "\\" not in self.text:
                return self.text[1:-1]
        return None


def _quoted_end(source: str, position: int, quote: str, javascript: bool) -> int:
    # Advance monotonically, including for a final escape and missing delimiter.
    special = _QUOTED[quote]
    while match := special.search(source, position):
        symbol = match[0]
        if symbol == quote:
            return match.end()
        if symbol in {"\r", "\n"}:
            return match.start()
        position = match.end()
        if quote in {"'", '"'}:
            if javascript and source.startswith("\r\n", position):
                position += 2
                continue
            if not javascript and source[position : position + 1] in {"\n", "\r"}:
                return position
        position += 1
    return len(source)


def _nested_comment_end(source: str, position: int) -> int:
    """End of a Rust block comment, which nests: `/* a /* b */ c */` is one comment."""
    depth = 0
    for mark in _BLOCK_COMMENT_MARK.finditer(source, position):
        depth += 1 if mark[0] == "/*" else -1
        if not depth:
            return mark.end()
    return len(source)


def _regex_end(source: str, position: int) -> int:
    in_class = False
    while match := _REGEX_SPECIAL.search(source, position):
        symbol = match[0]
        position = match.end()
        if symbol in {"\r", "\n"}:
            return match.start()
        if symbol == "\\":
            if source[position : position + 1] in {"\r", "\n"}:
                return position
            position += 1
        elif symbol == "[":
            in_class = True
        elif symbol == "]":
            in_class = False
        elif not in_class:
            flags = _REGEX_FLAGS.match(source, position)
            return flags.end() if flags else position
    return len(source)


def tokenize(source: str, language: str) -> list[Token]:
    tokens: list[Token] = []
    javascript = language == "javascript"
    line = 1
    position = 0
    end = len(source)
    rust = language == "rust"
    while position < end:
        char = source[position]
        raw = _RUST_RAW.match(source, position) if rust and char in "br" else None
        if raw is not None:
            close = source.find('"' + raw.group(1), raw.end())
            stop = close + 1 + len(raw.group(1)) if close >= 0 else end
            kind = "string"
        elif rust and char == '"':
            string = _RUST_STRING.match(source, position)
            stop, kind = (string.end() if string else end), "string"
        elif rust and char == "'":
            quoted = _RUST_CHAR.match(source, position)
            if quoted is not None:
                stop, kind = quoted.end(), "string"
            else:
                lifetime = _RUST_LIFETIME.match(source, position)
                stop, kind = (lifetime.end() if lifetime else position + 1), "skip"
        elif rust and source.startswith("::", position):
            stop, kind = position + 2, "symbol"
        elif char in {'"', "'"}:
            quote = '"""' if language == "java" and source.startswith('"""', position) else char
            stop = _quoted_end(source, position + len(quote), quote, javascript)
            kind = "opaque" if quote == '"""' else "string"
        elif char == "`" and javascript:
            stop, kind = _quoted_end(source, position + 1, "`", True), "opaque"
        elif char == "`" and language == "go":
            close = source.find("`", position + 1)
            stop, kind = (close + 1 if close >= 0 else end), "raw"
        elif char == "/" and source.startswith("//", position):
            newline = _NEWLINE.search(source, position + 2)
            stop, kind = (newline.start() if newline else end), "skip"
        elif char == "/" and rust and source.startswith("/*", position):
            stop, kind = _nested_comment_end(source, position), "skip"
        elif char == "/" and source.startswith("/*", position):
            close = source.find("*/", position + 2)
            stop, kind = (close + 2 if close >= 0 else end), "skip"
        elif char == "/" and javascript and (tokens[-1].text if tokens else "") in _REGEX_AFTER:
            stop, kind = _regex_end(source, position + 1), "opaque"
        else:
            match = _PLAIN.match(source, position)
            assert match is not None
            stop, kind = match.end(), match.lastgroup or ""
        if kind != "skip":
            if len(tokens) == MAX_TOKENS:
                raise SourceSkipped("token_limit")
            text = source[position:stop] if kind != "opaque" else ""
            tokens.append(Token(text, kind, line, position))
        line += source.count("\n", position, stop)
        position = stop
    return tokens


def dotted(tokens: list[Token], index: int, limit: int = 12) -> tuple[str, int]:
    """Return a dotted identifier and the index of the first following token."""
    parts = [tokens[index].text]
    index += 1
    while (
        len(parts) < limit
        and index + 1 < len(tokens)
        and tokens[index].text == "."
        and tokens[index + 1].kind == "name"
    ):
        parts.append(tokens[index + 1].text)
        index += 2
    return ".".join(parts), index
