"""Small lexer shared by the JavaScript, Go, and Java detectors."""

import re
from dataclasses import dataclass

MAX_TOKENS = 200_000
_COMMON = r"""(?P<skip>\s+|//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z))
    |(?P<string>"(?:\\[^\r\n]|[^"\\\r\n])*(?:"|(?=[\r\n]|\Z))
               |'(?:\\[^\r\n]|[^'\\\r\n])*(?:'|(?=[\r\n]|\Z)))
    |(?P<name>[$\w]+)|(?P<symbol>=>|:=|==|!=|.)"""
_LEXERS = {
    "javascript": re.compile(r"(?P<opaque>`(?:\\[\s\S]|[^`\\])*(?:`|\Z))|" + _COMMON, re.X),
    "go": re.compile(r"(?P<raw>`[^`]*(?:`|\Z))|" + _COMMON, re.X),
    "java": re.compile(r'(?P<opaque>"""(?:\\[\s\S]|(?!""")[^\\])*(?:"""|\Z))|' + _COMMON, re.X),
}
_REGEX = re.compile(r"/(?:\\[^\r\n]|\[(?:\\[^\r\n]|[^\]\\\r\n])*\]|[^[/\\\r\n])+/[a-zA-Z]*")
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


def tokenize(source: str, language: str) -> list[Token]:
    tokens: list[Token] = []
    lexer = _LEXERS[language]
    line = 1
    position = 0
    end = len(source)
    while position < end:
        match = lexer.match(source, position)
        if match is None:
            # A trailing escape in a truncated string is not a call site.
            break
        kind = match.lastgroup
        if language == "javascript" and kind == "symbol" and match[0] == "/":
            previous = tokens[-1].text if tokens else ""
            if previous in _REGEX_AFTER and (regex := _REGEX.match(source, position)) is not None:
                match, kind = regex, "opaque"
        text = match[0]
        if kind != "skip":
            tokens.append(Token(text if kind != "opaque" else "", kind or "", line, position))
            if len(tokens) > MAX_TOKENS:
                return []
        line += text.count("\n")
        position = match.end()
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
