"""Resolve the import forms used by the token-based detectors."""

from pqmigrate.rules import Match
from pqmigrate.scan.tokens import Token, dotted

_NODE_CRYPTO = {"crypto", "node:crypto"}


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


def javascript_bindings(tokens: list[Token]) -> dict[str, str]:
    names = {"crypto": "webcrypto", "globalThis": "globalThis"}
    imports: dict[str, str] = {}
    requires: dict[str, str] = {}
    shadowed: set[str] = set()
    for i, token in enumerate(tokens[:-1]):
        if token.text == "import":
            imported, module = _js_import(tokens, i + 1)
            for name, member in imported.items():
                target = f"node.crypto.{member}" if member else "node.crypto"
                _bind(imports, name, target if module in _NODE_CRYPTO else "")
        elif token.text in {"const", "let", "var"}:
            if tokens[i + 1].text == "{":
                members, end = _members(tokens, i + 2, ":")
            elif tokens[i + 1].kind == "name":
                members, end = {tokens[i + 1].text: ""}, i + 2
            else:
                continue
            if end < len(tokens) and tokens[end].text == "=" and is_crypto_require(tokens, end + 1):
                for name, member in members.items():
                    _bind(requires, name, f"node.crypto.{member}" if member else "node.crypto")
            else:
                shadowed.update(members)
        elif token.text == "function":
            start = i + 1
            if tokens[start].text == "*":
                start += 1
            if start < len(tokens) and tokens[start].kind == "name":
                shadowed.add(tokens[start].text)
                start += 1
            if start < len(tokens) and tokens[start].text == "(":
                shadowed.update(_js_parameters(tokens, start + 1, 1))
        elif token.text == "=>" and i:
            if tokens[i - 1].text == ")":
                shadowed.update(_js_parameters(tokens, i - 2, -1))
            elif tokens[i - 1].kind == "name":
                shadowed.add(tokens[i - 1].text)
    if "require" not in shadowed and "require" not in imports:
        for name, target in requires.items():
            _bind(imports, name, target)
        names["require"] = "require"
    names.update(imports)
    for name in shadowed:
        names.pop(name, None)
    return names


def go_bindings(tokens: list[Token]) -> dict[str, str]:
    names: dict[str, str] = {}
    shadowed: set[str] = set()
    for i, token in enumerate(tokens[:-1]):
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
                    _bind(names, alias or module.rsplit("/", 1)[-1], module)
                index += 1
                if not grouped:
                    break
        elif token.kind == "name" and tokens[i + 1].text == ":=":
            shadowed.add(token.text)
        elif token.text in {"var", "const", "type", "func"} and tokens[i + 1].kind == "name":
            shadowed.add(tokens[i + 1].text)
        elif (
            i
            and token.kind == "name"
            and tokens[i - 1].text in {"(", ","}
            and (tokens[i + 1].kind == "name" or tokens[i + 1].text in {"*", "["})
        ):
            # A parameter or receiver such as (rsa *wrapper) can hide an import.
            shadowed.add(token.text)
    return {name: target for name, target in names.items() if name not in shadowed}


def java_bindings(tokens: list[Token], symbols: dict[str, list[Match]]) -> dict[str, str]:
    names: dict[str, str] = {}
    classes = {symbol.rsplit(".", 1)[0] for symbol in symbols}
    declared = set()
    for i, token in enumerate(tokens[:-1]):
        if token.text in {"class", "interface", "record", "enum"} and tokens[i + 1].kind == "name":
            declared.add(tokens[i + 1].text)
        if token.text != "import":
            continue
        start = i + 1
        static = tokens[start].text == "static"
        start += static
        if start >= len(tokens) or tokens[start].kind != "name":
            continue
        target, end = dotted(tokens, start)
        if end < len(tokens) and tokens[end].text == ";":
            _bind(names, target.rsplit(".", 1)[-1], target)
        elif end + 1 < len(tokens) and tokens[end].text == "." and tokens[end + 1].text == "*":
            for candidate in symbols if static else classes:
                parent, name = candidate.rsplit(".", 1)
                if parent == target:
                    _bind(names, name, candidate)
    for name in declared:
        names[name] = ""
    return names
