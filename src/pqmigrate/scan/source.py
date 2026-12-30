"""Match calls and imported members against the bundled rule table."""

import io
import re
import tokenize as python_tokenize
from collections.abc import Callable, Iterator

from pqmigrate.model import Finding
from pqmigrate.rules import Match, Rule, RuleTable
from pqmigrate.scan.bindings import (
    go_bindings,
    is_crypto_require,
    java_bindings,
    javascript_bindings,
    rust_bindings,
)
from pqmigrate.scan.python import MAX_PYTHON_BYTES, MAX_PYTHON_LINE_BYTES, calls
from pqmigrate.scan.resolve import canonical_algorithm, constants_for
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
    ".cxx": "c",
    ".hh": "c",
    ".hxx": "c",
    ".rs": "rust",
}
SOURCE_SUFFIXES = frozenset(_LANGUAGES)
# A C or C++ file is only matched when it includes a crypto library header, so a project's
# own function with the same name as an OpenSSL call is not reported.
_C_HEADERS = (
    "openssl/",
    "oqs/",
    "sodium",
    "wolfssl/",
    "mbedtls/",
    "psa/crypto",
    "gcrypt.h",
    "cryptopp/",
    "crypto++/",
    "secp256k1",
)
# Application code often includes a project wrapper rather than openssl/*.h.
# These type names are evidence the file is using a crypto library.
_C_CRYPTO_TYPES = frozenset(
    {
        "EVP_PKEY",
        "EVP_PKEY_CTX",
        "EVP_MD_CTX",
        "SSL_CTX",
        "EC_KEY",
        "EC_GROUP",
        "X509",
        "X509_STORE_CTX",
        "RSA",
        "DH",
        "DSA",
        "HMAC_CTX",
    }
)
# A name before a call means a declaration or definition (`int RSA_sign(...)`), not a call.
_C_CALL_AFTER = frozenset({"return", "else", "do", "case", "sizeof", "co_return", "co_await"})
_WEB_PREFIXES = ("globalThis.crypto.", "node.crypto.webcrypto.")
_OBJECT_END = {"(", "[", "{"}


class FindingBudget:
    """Builds at most CAP findings per rule in one file. Later matches keep only their rule
    and line, which is enough to count them by severity without building each finding."""

    def __init__(self, cap: int) -> None:
        self.cap = cap
        self.counts: dict[str, int] = {}
        self.overflow: list[tuple[Rule, int | None]] = []

    def allow(self, rule: Rule, line: int | None) -> bool:
        count = self.counts.get(rule.id, 0) + 1
        self.counts[rule.id] = count
        if count <= self.cap:
            return True
        self.overflow.append((rule, line))
        return False


def _header_name(tokens: list[Token], index: int) -> str | None:
    """The header named by the tokens at INDEX: `"x.h"` or `<x.h>`."""
    if index >= len(tokens):
        return None
    header = tokens[index]
    if (name := header.literal) is not None:
        return name
    if header.text == "<":
        return "".join(part.text for part in tokens[index + 1 : index + 17]).partition(">")[0]
    return None


def _crypto_header(tokens: list[Token]) -> bool:
    """Whether the file includes a crypto library header, directly or through a macro
    (`#define H <openssl/rsa.h>` then `#include H`)."""
    macros: dict[str, str] = {}
    for i, token in enumerate(tokens[:-2]):
        if token.text != "#":
            continue
        directive = tokens[i + 1].text
        if directive == "define" and tokens[i + 2].kind == "name":
            if (defined := _header_name(tokens, i + 3)) is not None:
                macros[tokens[i + 2].text] = defined
        elif directive == "include":
            name = _header_name(tokens, i + 2)
            if name is None and tokens[i + 2].kind == "name":
                name = macros.get(tokens[i + 2].text)
            if name and name.startswith(_C_HEADERS):
                return True
    return any(token.kind == "name" and token.text in _C_CRYPTO_TYPES for token in tokens)


def _c_includes(tokens: list[Token]) -> list[str]:
    names: list[str] = []
    macros: dict[str, str] = {}
    for i, token in enumerate(tokens[:-2]):
        if token.text != "#":
            continue
        directive = tokens[i + 1].text
        if directive == "define" and tokens[i + 2].kind == "name":
            if (defined := _header_name(tokens, i + 3)) is not None:
                macros[tokens[i + 2].text] = defined
        elif directive == "include":
            name = _header_name(tokens, i + 2)
            if name is None and tokens[i + 2].kind == "name":
                name = macros.get(tokens[i + 2].text)
            if name:
                names.append(name.replace("\\", "/"))
    return names


def _c_define_lines(tokens: list[Token]) -> set[int]:
    lines: set[int] = set()
    for i, token in enumerate(tokens[:-1]):
        if token.text == "#" and tokens[i + 1].text == "define":
            lines.add(token.line)
    return lines


def _c_macros(
    tokens: list[Token], matches: dict[str, list[Match]]
) -> dict[str, tuple[str, str | None]]:
    """Map a simple function-like or object macro to a crypto call in its body."""
    found: dict[str, tuple[str, str | None]] = {}
    known = set(matches)
    index = 0
    while index < len(tokens) - 2:
        if tokens[index].text != "#" or tokens[index + 1].text != "define":
            index += 1
            continue
        if tokens[index + 2].kind != "name":
            index += 1
            continue
        name = tokens[index + 2].text
        line = tokens[index].line
        cursor = index + 3
        body: list[Token] = []
        while cursor < len(tokens) and tokens[cursor].line == line:
            body.append(tokens[cursor])
            cursor += 1
        target = None
        argument = None
        for i, token in enumerate(body):
            if token.kind == "name" and token.text in known:
                target = token.text
                for later in body[i + 1 :]:
                    if later.literal:
                        argument = later.literal
                        break
                break
        if target:
            found[name] = (target, argument)
        index = cursor
    return found


_C_INCLUDE = re.compile(rb"^[ \t]*#[ \t]*include[ \t]*([<\"])([^>\"]+)[>\"]", re.M)


def c_file_includes(data: bytes) -> tuple[list[str], bool]:
    """Include names and whether the bytes already show a crypto header or type."""
    if b"\0" in data:
        return [], False
    names = [
        match.group(2).decode("ascii", "replace").replace("\\", "/")
        for match in _C_INCLUDE.finditer(data)
    ]
    crypto = any(name.startswith(_C_HEADERS) for name in names) or any(
        marker in data for marker in (b"EVP_PKEY", b"SSL_CTX", b"EC_KEY", b"openssl/")
    )
    return names, crypto


def c_include_scope(files: dict[str, tuple[list[str], bool]]) -> set[str]:
    """C/C++ paths that reach a crypto header, directly or through a project header."""
    reaching = {path for path, (_names, crypto) in files.items() if crypto}
    changed = True
    while changed:
        changed = False
        bases = {path.rsplit("/", 1)[-1] for path in reaching}
        for path, (names, _crypto) in files.items():
            if path in reaching:
                continue
            if any(
                name.rsplit("/", 1)[-1] in bases or name.startswith(_C_HEADERS) for name in names
            ):
                reaching.add(path)
                changed = True
    return reaching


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


def _literal_argument(
    tokens: list[Token],
    index: int,
    language: str,
    constants: dict[str, str] | None = None,
) -> str | None:
    if index + 1 >= len(tokens):
        return None
    token = tokens[index]
    constants = constants or {}
    if (
        language == "java"
        and token.kind == "name"
        and index + 3 < len(tokens)
        and tokens[index + 1].text == "."
        and tokens[index + 2].kind == "name"
        and tokens[index + 3].text in {",", ")"}
    ):
        value = constants.get(f"{token.text}.{tokens[index + 2].text}")
        if value:
            return canonical_algorithm(value)
    if tokens[index + 1].text in {",", ")"}:
        value = None
        if language == "c" and token.kind == "name" and len(token.text) <= 128:
            value = constants.get(token.text, token.text)
        elif token.kind == "name" and token.text in constants:
            value = constants[token.text]
        elif (language == "javascript" or token.text.startswith('"')) and len(token.text) <= 128:
            value = token.literal
        if value:
            return canonical_algorithm(value) if language != "javascript" else value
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


def _list_argument(
    tokens: list[Token],
    index: int,
    language: str,
    constants: dict[str, str],
    pattern,
) -> str | None:
    """Return one matching item from a TLS group list or string array, if any."""
    values: list[str] = []
    value = _literal_argument(tokens, index, language, constants)
    if value:
        values.append(value)
    depth = 0
    for i in range(index, min(index + 64, len(tokens))):
        text = tokens[i].text
        if text in _OBJECT_END:
            depth += 1
        elif text in {")", "]", "}"}:
            if depth <= 1 and text == ")":
                break
            depth = max(depth - 1, 0)
        elif tokens[i].literal:
            values.append(tokens[i].literal)
        elif tokens[i].kind == "name" and tokens[i].text in constants:
            values.append(constants[tokens[i].text])
    for raw in values:
        for item in raw.replace(",", ":").split(":"):
            piece = item.strip()
            name = canonical_algorithm(piece)
            if piece and (pattern.fullmatch(name) or pattern.fullmatch(piece)):
                return name if pattern.fullmatch(name) else piece
    return None


def _cxx_path(tokens: list[Token], index: int) -> tuple[str, int]:
    parts = [tokens[index].text]
    end = index + 1
    while (
        end + 2 < len(tokens)
        and tokens[end].text == ":"
        and tokens[end + 1].text == ":"
        and tokens[end + 2].kind == "name"
        and len(parts) < 12
    ):
        parts.append(tokens[end + 2].text)
        end += 3
    return "::".join(parts), end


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


# Keywords after which `::name` starts a new path rather than continuing one.
_RUST_BEFORE_PATH = frozenset(
    {"return", "in", "else", "match", "if", "while", "move", "break", "let", "mut", "ref"}
)


def _rust_findings(
    tokens: list[Token], path: str, matches: dict[str, list[Match]], budget: FindingBudget
) -> Iterator[Finding]:
    names, shadowed, in_use, globs = rust_bindings(tokens)
    through_glob = _rust_glob_index(globs, matches)
    count = len(tokens)
    for index, token in enumerate(tokens):
        if token.kind != "name" or index in in_use:
            continue
        previous = tokens[index - 1].text if index else ""
        # `::rsa::RsaPrivateKey::new` names the extern crate from the root, so no `use`
        # alias or local name applies.
        absolute = previous == "::" and (
            index < 2
            or tokens[index - 2].text in _RUST_BEFORE_PATH
            or tokens[index - 2].kind != "name"
            and tokens[index - 2].text not in {">", ")", "]", "?"}
        )
        if not absolute and previous in {
            "::",
            ".",
            "fn",
            "struct",
            "enum",
            "trait",
            "mod",
            "type",
            "'",
        }:
            continue
        parts = [token.text]
        end = index + 1
        while end + 1 < count and tokens[end].text == "::" and len(parts) < 12:
            if tokens[end + 1].text == "<":
                # A turbofish, as in SigningKey::<MlDsa65>::generate(); the path goes on after it.
                after = _skip_generics(tokens, end + 1)
                if after == end + 1 or after + 1 >= count or tokens[after].text != "::":
                    break
                end = after
                continue
            if tokens[end + 1].kind != "name":
                break
            parts.append(tokens[end + 1].text)
            end += 2
        root = parts[0]
        symbol: str | None = "::".join(parts)
        if absolute:
            pass
        elif root in names:
            target = names[root]
            if target is None:
                continue
            symbol = "::".join(target.split("::") + parts[1:])
        elif root in shadowed:
            continue
        elif symbol not in matches:
            symbol = through_glob.get(symbol)
        if symbol is None or symbol not in matches:
            continue
        if end + 1 < count and tokens[end].text == "::" and tokens[end + 1].text == "<":
            end = _skip_generics(tokens, end + 1)
        is_call = end < count and tokens[end].text == "("
        for match in matches[symbol]:
            if (match.member or is_call) and budget.allow(match.rule, token.line):
                yield match.rule.finding(
                    path, token.line, token.position, "source", confidence="medium"
                )


def _rust_glob_index(globs: tuple[str, ...], matches: dict[str, list[Match]]) -> dict[str, str]:
    """Map each name a glob import brings in (`use rsa::*;` then `Rsa::new`) to the rule
    symbol it reaches. Built once per file from the rule symbols, so a file with many
    globs and many calls costs globs + calls rather than globs * calls. The earliest
    glob wins, as when the globs were tried in order."""
    if not globs:
        return {}
    order = {glob: rank for rank, glob in enumerate(globs)}
    best: dict[str, tuple[int, str]] = {}
    for symbol in matches:
        parts = symbol.split("::")
        for cut in range(1, len(parts)):
            rank = order.get("::".join(parts[:cut]))
            if rank is None:
                continue
            suffix = "::".join(parts[cut:])
            if suffix not in best or rank < best[suffix][0]:
                best[suffix] = (rank, symbol)
    return {suffix: symbol for suffix, (_, symbol) in best.items()}


def _skip_generics(tokens: list[Token], index: int) -> int:
    depth = 0
    for i in range(index, min(index + 64, len(tokens))):
        if tokens[i].text == "<":
            depth += 1
        elif tokens[i].text == ">":
            depth -= 1
            if not depth:
                return i + 1
    return index


def _token_findings(
    text: str,
    language: str,
    path: str,
    matches: dict[str, list[Match]],
    budget: FindingBudget,
    *,
    c_in_scope: bool = False,
    java_globals: dict[str, str] | None = None,
) -> Iterator[Finding]:
    tokens = tokenize(text, language)
    if language == "rust":
        yield from _rust_findings(tokens, path, matches, budget)
        return
    if language == "javascript":
        scopes, aliases = javascript_bindings(tokens), {}
    else:
        scopes = None
        if language == "c" and not c_in_scope and not _crypto_header(tokens):
            return
        aliases = (
            go_bindings(tokens)
            if language == "go"
            else java_bindings(tokens, matches)
            if language == "java"
            else {}
        )
    constants = constants_for(tokens, language)
    if language == "java" and java_globals:
        constants = {**java_globals, **constants}
    macros = _c_macros(tokens, matches) if language == "c" else {}
    define_lines = _c_define_lines(tokens) if language == "c" else set()
    followed_define_lines = set()
    if language == "c" and macros:
        used = {
            tokens[i].text
            for i in range(len(tokens))
            if tokens[i].kind == "name"
            and tokens[i].text in macros
            and tokens[i].line not in define_lines
        }
        for i, token in enumerate(tokens[:-2]):
            if token.text == "#" and tokens[i + 1].text == "define" and tokens[i + 2].text in used:
                followed_define_lines.add(token.line)

    for index, token in enumerate(tokens):
        if token.kind != "name" or (index and tokens[index - 1].text in {".", "import", "static"}):
            continue
        if language == "c" and token.line in followed_define_lines:
            continue
        if language == "c" and index:
            before = tokens[index - 1]
            if before.kind == "name" and before.text not in _C_CALL_AFTER:
                continue  # a declaration: `int RSA_sign(...)`
            if before.text == ">" and index > 1 and tokens[index - 2].text == "-":
                continue  # member access through a pointer: `ops->RSA_sign(...)`
            if (
                before.text == ":"
                and index > 2
                and tokens[index - 2].text == ":"
                and tokens[index - 3].kind == "name"
                and tokens[index - 3].text not in _C_CALL_AFTER
            ):
                continue  # continuation of a C++ path: CryptoPP::RSA; keep ::DH_new()
        if language == "go":

            def resolve(name: str, at: int = index) -> str | None:
                return aliases.resolve(name, at)

        else:
            resolve = aliases.get if scopes is None else scopes[index].resolve
        symbol, end = _resolved(tokens, index, language, resolve)
        if language == "c" and token.text in macros:
            symbol = macros[token.text][0]
            end = index + 1
            if end < len(tokens) and tokens[end].text == "(":
                pass
            elif symbol not in matches:
                continue
        if language == "c":
            cxx, cxx_end = _cxx_path(tokens, index)
            if cxx in matches:
                symbol, end = cxx, cxx_end
        if symbol not in matches:
            continue
        is_call = end < len(tokens) and tokens[end].text == "("
        arguments: dict[int, str | None] = {}
        matched = False
        unresolved_rule = None
        for match in matches[symbol]:
            if match.unresolved:
                unresolved_rule = match.rule
                continue
            if not match.member and not is_call:
                continue
            if match.argument is not None:
                position = match.argument_index
                first = _skip_arguments(tokens, end + 1, position)
                if match.list_argument:
                    argument = _list_argument(tokens, first, language, constants, match.argument)
                else:
                    if position not in arguments:
                        arguments[position] = _literal_argument(tokens, first, language, constants)
                        if arguments[position] is None and token.text in macros:
                            arguments[position] = macros[token.text][1]
                    argument = arguments[position]
                if argument is None or (
                    not match.list_argument and match.argument.fullmatch(argument) is None
                ):
                    continue
            if budget.allow(match.rule, token.line):
                matched = True
                yield match.rule.finding(
                    path, token.line, token.position, "source", confidence="medium"
                )
        if (
            not matched
            and unresolved_rule is not None
            and is_call
            and budget.allow(unresolved_rule, token.line)
        ):
            yield unresolved_rule.finding(
                path, token.line, token.position, "source", confidence="low"
            )


def source_hints(rules: RuleTable) -> dict[str, re.Pattern[bytes]]:
    return {
        language: re.compile(
            b"|".join(
                sorted(
                    {
                        re.escape(symbol.rsplit("::", 1)[-1].rsplit(".", 1)[-1].encode())
                        for symbol in symbols
                    }
                )
            )
        )
        for language, symbols in rules.code.items()
    }


def detect_source(
    data: bytes,
    path: str,
    rules: RuleTable,
    hints: dict[str, re.Pattern[bytes]],
    budget: FindingBudget | None = None,
    *,
    c_in_scope: bool = False,
    java_globals: dict[str, str] | None = None,
) -> Iterator[Finding]:
    """Source findings in one file. With a BUDGET, matches past its per-rule cap are only
    recorded in budget.overflow; without one, every match is built."""
    if budget is None:
        budget = FindingBudget(cap=2**62)
    stem, _, extension = path.rsplit("/", 1)[-1].rpartition(".")
    language = _LANGUAGES.get("." + extension.lower()) if stem else None
    if language is None or language not in hints or b"\0" in data:
        return
    if language == "python":
        if len(data) > MAX_PYTHON_BYTES:
            raise SourceSkipped("python_size_limit")
        if len(data) > MAX_PYTHON_LINE_BYTES and any(
            len(line) > MAX_PYTHON_LINE_BYTES for line in data.splitlines()
        ):
            raise SourceSkipped("python_complexity")
    if not hints[language].search(data) and (language != "python" or data.isascii()):
        # A C name can be split by a backslash-newline, so the hint is not found in the bytes.
        if language != "c" or (b"\\\n" not in data and b"\\\r" not in data):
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
                if match.within is not None and not match.within.fullmatch(call.enclosing):
                    continue
                if match.dynamic_argument:
                    if not call.dynamic_argument:
                        continue
                elif match.argument is not None and not (
                    call.literals
                    and all(match.argument.fullmatch(value) for value in call.literals)
                ):
                    continue
                if not budget.allow(match.rule, call.line):
                    continue
                yield match.rule.finding(
                    path,
                    call.line,
                    call.position,
                    "source",
                    confidence="medium" if call.inferred else "high",
                )
    else:
        yield from _token_findings(
            text,
            language,
            path,
            matches,
            budget,
            c_in_scope=c_in_scope,
            java_globals=java_globals,
        )
