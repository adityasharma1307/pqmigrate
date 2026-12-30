"""Resolve the import forms used by the token-based detectors."""

from dataclasses import dataclass, field

from pqmigrate.rules import Match
from pqmigrate.scan.tokens import Token, dotted

_NODE_CRYPTO = {"crypto", "node:crypto"}
_OPENERS = {"(": ")", "[": "]", "{": "}"}
_CLOSERS = set(_OPENERS.values())
_STATEMENT_STARTERS = {"const", "let", "var", "function", "class", "export", "return"}


def _bind(names: dict[str, str], name: str, target: str) -> None:
    names[name] = target if names.get(name, target) == target else ""


def _members(tokens: list[Token], index: int, rename: str) -> tuple[dict[str, str], int]:
    members: dict[str, str] = {}
    stop = min(index + 128, len(tokens))
    while index < stop:
        token = tokens[index]
        if token.text == "}":
            return members, index + 1
        if token.kind != "name":
            break
        original = local = token.text
        index += 1
        if index + 1 < stop and tokens[index].text == rename and tokens[index + 1].kind == "name":
            local = tokens[index + 1].text
            index += 2
        members[local] = original
        if index < stop and tokens[index].text == ",":
            index += 1
        elif index >= stop or tokens[index].text != "}":
            break
    return {}, index


def _js_import(tokens: list[Token], index: int) -> tuple[dict[str, str], str | None]:
    members = {}
    if index < len(tokens) and tokens[index].kind == "name":
        members[tokens[index].text] = ""
        index += 1
        if index < len(tokens) and tokens[index].text == ",":
            index += 1
    if index + 2 < len(tokens) and tokens[index].text == "*" and tokens[index + 1].text == "as":
        if tokens[index + 2].kind == "name":
            members[tokens[index + 2].text] = ""
            index += 3
    elif index < len(tokens) and tokens[index].text == "{":
        named, index = _members(tokens, index + 1, "as")
        members.update(named)
    if index + 1 < len(tokens) and tokens[index].text == "from":
        return members, tokens[index + 1].literal
    return {}, None


def is_crypto_require(tokens: list[Token], index: int) -> bool:
    return (
        index + 3 < len(tokens)
        and tokens[index].text == "require"
        and tokens[index + 1].text == "("
        and tokens[index + 2].literal in _NODE_CRYPTO
        and tokens[index + 3].text == ")"
    )


def _js_parameters(tokens: list[Token], index: int, direction: int) -> set[str]:
    names = set()
    depth = 1
    end = ")" if direction == 1 else "("
    for _ in range(128):
        if not 0 <= index < len(tokens):
            break
        token = tokens[index]
        if token.text == end:
            depth -= 1
            if not depth:
                return names
        elif token.text == ("(" if direction == 1 else ")"):
            depth += 1
        elif token.kind == "name":
            names.add(token.text)
        index += direction
    return set()


@dataclass(slots=True)
class _LexicalScope:
    parent: "_LexicalScope | None"
    function: bool = False
    names: dict[str, str] = field(default_factory=dict)
    var_scope: "_LexicalScope" = field(init=False, repr=False)
    module: "_LexicalScope" = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.var_scope = self if self.function or self.parent is None else self.parent.var_scope
        # The module scope (or the builtins scope itself), used when the hop cap is hit.
        top = self.parent is None or self.parent.parent is None
        self.module = self if top else self.parent.module

    def resolve(self, name: str) -> str | None:
        scope: _LexicalScope | None = self
        for _ in range(64):
            if scope is None:
                break
            if name in scope.names:
                return scope.names[name]
            scope = scope.parent
        if scope is not None:
            # Deeper than the cap: fall back to module-level and builtin names.
            for outer in (self.module, self.module.parent):
                if outer is not None and name in outer.names:
                    return outer.names[name]
        return None


def _js_regions(tokens: list[Token]) -> tuple[dict[int, int], dict[int, tuple[int, set[str]]]]:
    openings: list[int] = []
    pairs: dict[int, int] = {}
    for i, token in enumerate(tokens):
        if token.text in _OPENERS:
            openings.append(i)
        elif token.text in _CLOSERS and openings:
            if _OPENERS[tokens[openings[-1]].text] == token.text:
                pairs[openings.pop()] = i

    # End indices for expression-bodied arrows, ignoring commas and closing
    # delimiters inside groups. Compute them once even if arrows are nested.
    stops = [len(tokens)] * (len(tokens) + 1)
    for i in reversed(range(len(tokens))):
        text = tokens[i].text
        if text in {",", ";", ")", "]", "}"} or (
            i and tokens[i].line > tokens[i - 1].line and text in _STATEMENT_STARTERS
        ):
            stops[i] = i
        else:
            stops[i] = stops[pairs.get(i, i) + 1]

    functions: dict[int, tuple[int, set[str]]] = {}
    for i, token in enumerate(tokens[:-1]):
        if token.text == "function":
            start = i + 1
            if tokens[start].text == "*":
                start += 1
            if start < len(tokens) and tokens[start].kind == "name":
                start += 1
            if start in pairs and tokens[start].text == "(":
                body = pairs[start] + 1
                if body in pairs and tokens[body].text == "{":
                    functions[body] = pairs[body], _js_parameters(tokens, start + 1, 1)
        elif token.text == "=>" and i:
            body = i + 1
            end = pairs.get(body, len(tokens)) if tokens[body].text == "{" else stops[body]
            if tokens[i - 1].text == ")":
                parameters = _js_parameters(tokens, i - 2, -1)
            elif tokens[i - 1].kind == "name":
                parameters = {tokens[i - 1].text}
            else:
                continue
            if body < end:
                functions[body] = end, parameters
    return pairs, functions


_WEB_CRYPTO_OBJECTS = frozenset({"webcrypto", "globalThis.crypto", "node.crypto.webcrypto"})


def _web_crypto_source(tokens: list[Token], index: int, scope: "_LexicalScope") -> str | None:
    """`= <expr>` at index where expr is exactly the Web Crypto object; its resolved name."""
    if index + 1 >= len(tokens) or tokens[index].text != "=" or tokens[index + 1].kind != "name":
        return None
    symbol, end = dotted(tokens, index + 1)
    if (
        end < len(tokens)
        and tokens[end].text not in {";", ","}
        and (tokens[end].line == tokens[end - 1].line)
    ):
        return None
    root, separator, rest = symbol.partition(".")
    target = scope.resolve(root)
    if not target:
        return None
    resolved = target + separator + rest
    return resolved if resolved in _WEB_CRYPTO_OBJECTS else None


def javascript_bindings(tokens: list[Token]) -> list[_LexicalScope]:
    builtins = _LexicalScope(
        None,
        names={
            "crypto": "webcrypto",
            "globalThis": "globalThis",
            "window": "globalThis",
            "self": "globalThis",
            "require": "require",
        },
    )
    module_scope = _LexicalScope(builtins, function=True)
    pairs, functions = _js_regions(tokens)
    stack = [(len(tokens), module_scope)]
    scopes = []
    pending_requires: list[tuple[_LexicalScope, _LexicalScope, dict[str, str]]] = []
    for i, token in enumerate(tokens):
        while i >= stack[-1][0]:
            stack.pop()
        scope = stack[-1][1]
        if i in functions:
            stop, parameters = functions[i]
            scope = _LexicalScope(scope, True, dict.fromkeys(parameters, ""))
            stack.append((stop, scope))
        elif token.text == "{" and i in pairs:
            scope = _LexicalScope(scope)
            stack.append((pairs[i], scope))
        scopes.append(scope)
        if i + 1 == len(tokens):
            continue
        if token.text == "import":
            imported, module = _js_import(tokens, i + 1)
            for name, member in imported.items():
                target = f"node.crypto.{member}" if member else "node.crypto"
                _bind(scope.names, name, target if module in _NODE_CRYPTO else "")
        elif token.text in {"const", "let", "var"}:
            binding = scope.var_scope if token.text == "var" else scope
            if tokens[i + 1].text == "{":
                members, end = _members(tokens, i + 2, ":")
            elif tokens[i + 1].kind == "name":
                members, end = {tokens[i + 1].text: ""}, i + 2
            else:
                continue
            if "require" in members:
                _bind(binding.names, "require", "")
            if end < len(tokens) and tokens[end].text == "=" and is_crypto_require(tokens, end + 1):
                pending_requires.append((scope, binding, members))
            elif (web := _web_crypto_source(tokens, end, scope)) and tokens[i + 1].text == "{":
                # const { subtle } = globalThis.crypto (or window/self.crypto, crypto)
                for name, member in members.items():
                    _bind(binding.names, name, f"{web}.{member}" if member else "")
            else:
                for name in members:
                    _bind(binding.names, name, "")
        elif token.text in {"function", "class"} and tokens[i + 1].kind == "name":
            _bind(scope.names, tokens[i + 1].text, "")
    for scope, binding, members in pending_requires:
        trusted = scope.resolve("require") == "require"
        for name, member in members.items():
            target = f"node.crypto.{member}" if member else "node.crypto"
            _bind(binding.names, name, target if trusted else "")
    return scopes


_GO_PACKAGE_NAMES = {
    "github.com/golang-jwt/jwt": "jwt",
    "github.com/golang-jwt/jwt/v4": "jwt",
    "github.com/golang-jwt/jwt/v5": "jwt",
    "github.com/dgrijalva/jwt-go": "jwt",
    "github.com/go-jose/go-jose/v3": "jose",
    "github.com/go-jose/go-jose/v4": "jose",
    "gopkg.in/go-jose/go-jose.v2": "jose",
    "gopkg.in/square/go-jose.v2": "jose",
    "golang.org/x/crypto/curve25519": "curve25519",
    "golang.org/x/crypto/ed25519": "ed25519",
}


def _go_package_name(module: str) -> str:
    if module in _GO_PACKAGE_NAMES:
        return _GO_PACKAGE_NAMES[module]
    last = module.rsplit("/", 1)[-1]
    if last.startswith("v") and last[1:].isdigit() and "/" in module:
        parent = module.rsplit("/", 2)
        if len(parent) >= 2:
            return parent[-2]
    return last


_GO_BUILTIN_TYPES = frozenset(
    {
        "bool",
        "byte",
        "complex64",
        "complex128",
        "error",
        "float32",
        "float64",
        "int",
        "int8",
        "int16",
        "int32",
        "int64",
        "rune",
        "string",
        "uint",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "uintptr",
        "any",
        "comparable",
    }
)


def _go_skip_type(tokens: list[Token], index: int, end: int) -> int:
    while index < end and tokens[index].text != ",":
        if tokens[index].text in {"(", "[", "{"}:
            close = {"(": ")", "[": "]", "{": "}"}[tokens[index].text]
            index = _go_matching(tokens, index, tokens[index].text, close) + 1
        else:
            index += 1
    return index


def _go_param_names(tokens: list[Token], start: int, end: int) -> set[str]:
    """Declared parameter names. `ed25519.PublicKey` is a type, not a name."""
    names: set[str] = set()
    index = start
    pending: list[str] = []
    while index < end:
        token = tokens[index]
        if token.text == ",":
            index += 1
            continue
        if token.kind != "name" or (index + 1 < end and tokens[index + 1].text == "."):
            pending.clear()
            index = _go_skip_type(tokens, index, end)
            continue
        nxt = tokens[index + 1].text if index + 1 < end else ","
        if nxt == ",":
            # Shared type comes later: `msg, sig []byte`.
            pending.append(token.text)
            index += 1
            continue
        if index + 1 >= end:
            # Unnamed type, unless earlier names are waiting for this type.
            if pending:
                names.update(pending)
            pending.clear()
            index += 1
            continue
        pending.append(token.text)
        names.update(pending)
        pending.clear()
        index = _go_skip_type(tokens, index + 1, end)
    return names


def _go_matching(tokens: list[Token], start: int, opener: str, closer: str) -> int:
    depth = 0
    for index in range(start, len(tokens)):
        if tokens[index].text == opener:
            depth += 1
        elif tokens[index].text == closer:
            depth -= 1
            if not depth:
                return index
    return len(tokens) - 1


class GoBindings:
    """Import aliases, with parameter shadowing limited to the enclosing function."""

    def __init__(
        self,
        imports: dict[str, str],
        package_shadow: set[str],
        functions: list[tuple[int, int, set[str]]],
    ) -> None:
        self.imports = imports
        self.package_shadow = package_shadow
        self.functions = functions

    def resolve(self, name: str, index: int) -> str | None:
        if name in self.package_shadow or name not in self.imports:
            return None
        for start, end, shadowed in self.functions:
            if start <= index <= end and name in shadowed:
                return None
        return self.imports[name]

    def get(self, name: str) -> str | None:
        return self.resolve(name, -1)


def go_bindings(tokens: list[Token]) -> GoBindings:
    names: dict[str, str] = {}
    package_shadow: set[str] = set()
    functions: list[tuple[int, int, set[str]]] = []
    depth = 0
    for i, token in enumerate(tokens[:-1]):
        if token.text == "{":
            depth += 1
        elif token.text == "}":
            depth = max(depth - 1, 0)
        if token.text == "import":
            index = i + 1
            grouped = tokens[index].text == "("
            index += grouped
            while index < len(tokens):
                alias = None
                if tokens[index].kind == "name" or tokens[index].text == ".":
                    alias = tokens[index].text
                    index += 1
                if index >= len(tokens) or (module := tokens[index].literal) is None:
                    break
                if alias not in {".", "_"}:
                    _bind(names, alias or _go_package_name(module), module)
                index += 1
                if not grouped:
                    break
        elif token.text == "func":
            cursor = i + 1
            params: set[str] = set()
            if cursor < len(tokens) and tokens[cursor].text == "(":
                close = _go_matching(tokens, cursor, "(", ")")
                params |= _go_param_names(tokens, cursor + 1, close)
                cursor = close + 1
            if cursor < len(tokens) and tokens[cursor].kind == "name":
                if depth == 0:
                    package_shadow.add(tokens[cursor].text)
                cursor += 1
            if cursor < len(tokens) and tokens[cursor].text == "(":
                close = _go_matching(tokens, cursor, "(", ")")
                params |= _go_param_names(tokens, cursor + 1, close)
                cursor = close + 1
            while cursor < len(tokens) and tokens[cursor].text not in {"{", ";"}:
                cursor += 1
            if cursor < len(tokens) and tokens[cursor].text == "{":
                end = _go_matching(tokens, cursor, "{", "}")
                local = set(params)
                for j in range(cursor, end):
                    if tokens[j].kind == "name" and tokens[j + 1].text == ":=":
                        local.add(tokens[j].text)
                    elif (
                        tokens[j].text in {"var", "const"}
                        and j + 1 < end
                        and tokens[j + 1].kind == "name"
                    ):
                        local.add(tokens[j + 1].text)
                functions.append((cursor, end, local))
        elif depth == 0 and token.text in {"var", "const", "type"} and tokens[i + 1].kind == "name":
            package_shadow.add(tokens[i + 1].text)
        elif depth == 0 and token.kind == "name" and tokens[i + 1].text == ":=":
            package_shadow.add(token.text)
    return GoBindings(names, package_shadow, functions)


def java_bindings(tokens: list[Token], symbols: dict[str, list[Match]]) -> dict[str, str]:
    names: dict[str, str] = {}
    classes = {symbol.rsplit(".", 1)[0] for symbol in symbols if "." in symbol}
    declared = set()
    for i, token in enumerate(tokens[:-1]):
        if token.text in {"class", "interface", "record", "enum"} and tokens[i + 1].kind == "name":
            declared.add(tokens[i + 1].text)
        if token.text != "import":
            continue
        start = i + 1
        if start < len(tokens) and tokens[start].text == "module":
            module, end = dotted(tokens, start + 1)
            if module in {"java.base", "java.se"}:
                for candidate in classes:
                    parent, name = candidate.rsplit(".", 1)
                    if parent.startswith(
                        ("java.security", "javax.crypto", "javax.net.ssl", "javax.security")
                    ):
                        _bind(names, name, candidate)
            continue
        static = tokens[start].text == "static"
        start += static
        if start >= len(tokens) or tokens[start].kind != "name":
            continue
        target, end = dotted(tokens, start)
        if end < len(tokens) and tokens[end].text == ";":
            _bind(names, target.rsplit(".", 1)[-1], target)
        elif end + 1 < len(tokens) and tokens[end].text == "." and tokens[end + 1].text == "*":
            for candidate in symbols if static else classes:
                if "." not in candidate:
                    continue
                parent, name = candidate.rsplit(".", 1)
                if parent == target:
                    _bind(names, name, candidate)
    for name in declared:
        names[name] = ""
    return names


_RUST_LOCAL_ROOTS = frozenset({"crate", "self", "super", "Self"})
_RUST_ITEMS = frozenset(
    {"mod", "struct", "enum", "trait", "type", "fn", "union", "static", "const"}
)


_MAX_USE_DEPTH = 16


def _rust_use_tree(
    tokens: list[Token],
    index: int,
    prefix: list[str],
    names: dict[str, str | None],
    depth: int = 0,
    globs: list[str] | None = None,
) -> int:
    """Parse one `use` tree starting at index; bind its names. Returns the next index.
    Nesting deeper than _MAX_USE_DEPTH is not bound (the caller skips to the `;`)."""
    if depth > _MAX_USE_DEPTH:
        return index
    path = list(prefix)
    while index < len(tokens):
        token = tokens[index]
        if token.text == "::":
            index += 1
            continue
        if token.text == "{":
            index += 1
            while index < len(tokens) and tokens[index].text not in {"}", ";"}:
                if tokens[index].text == ",":
                    index += 1
                    continue
                before = index
                index = _rust_use_tree(tokens, index, path, names, depth + 1, globs)
                if index == before:
                    index += 1
            return index + 1 if index < len(tokens) and tokens[index].text == "}" else index
        if token.text == "*":
            # `use rsa::*;` brings in every public name; crate-local globs are ignored.
            if globs is not None and path and path[0] not in _RUST_LOCAL_ROOTS:
                globs.append("::".join(path))
            return index + 1
        if token.kind != "name":
            return index
        path.append(token.text)
        index += 1
        if index < len(tokens) and tokens[index].text == "::":
            continue
        alias = path[-1]
        if path[-1] == "self":
            path.pop()
            alias = path[-1] if path else "self"
        if index + 1 < len(tokens) and tokens[index].text == "as":
            alias = tokens[index + 1].text
            index += 2
        if alias != "_" and path:
            target = None if path[0] in _RUST_LOCAL_ROOTS else "::".join(path)
            if names.get(alias, target) != target:
                target = None
            names[alias] = target
        return index
    return index


_USE_SYMBOLS = frozenset({"::", "{", "}", ",", "*"})
_NOT_IN_USE = _RUST_ITEMS | {
    "use",
    "let",
    "impl",
    "pub",
    "extern",
    "unsafe",
    "async",
    "macro_rules",
}


def _in_use_tail(token: Token) -> bool:
    """Whether TOKEN can still belong to a `use` declaration (a path, braces, `as`, `*`)."""
    if token.kind == "name":
        return token.text not in _NOT_IN_USE
    return token.text in _USE_SYMBOLS


def rust_bindings(
    tokens: list[Token],
) -> tuple[dict[str, str | None], set[str], set[int], tuple[str, ...]]:
    """`use` aliases (None for local or conflicting ones), names declared in the file that
    can shadow a crate name, the token indexes inside `use` declarations, and the paths of
    glob imports (`use rsa::*;` gives "rsa")."""
    globs: list[str] = []
    names: dict[str, str | None] = {}
    shadowed: set[str] = set()
    in_use: set[int] = set()
    index = 0
    while index < len(tokens):
        token = tokens[index]
        previous = tokens[index - 1].text if index else ""
        if token.text == "use" and previous in {"", ";", "}", "{", "pub", ")", "]"}:
            start = index
            index = _rust_use_tree(tokens, index + 1, [], names, globs=globs)
            # Skip to the `;`, but stop at anything a `use` cannot contain (an item keyword,
            # a call, a block) so a stray `use` without `;` does not hide the code after it.
            while index < len(tokens) and tokens[index].text != ";" and _in_use_tail(tokens[index]):
                index += 1
            if index < len(tokens) and tokens[index].text == ";":
                in_use.update(range(start, index + 1))
            else:
                in_use.update(range(start, index))
                index -= 1
        elif (
            token.text == "extern" and index + 2 < len(tokens) and tokens[index + 1].text == "crate"
        ):
            crate = tokens[index + 2].text
            alias = crate
            if index + 4 < len(tokens) and tokens[index + 3].text == "as":
                alias = tokens[index + 4].text
            names[alias] = crate
            in_use.update(range(index, index + 5))
        elif (
            token.text in _RUST_ITEMS
            and index + 1 < len(tokens)
            and tokens[index + 1].kind == "name"
            and previous != "::"
        ):
            shadowed.add(tokens[index + 1].text)
        index += 1
    return names, shadowed, in_use, tuple(dict.fromkeys(globs))
