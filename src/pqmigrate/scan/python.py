"""Extract calls bound to imports using Python's AST without importing the file."""

import ast
import io
import re
import tokenize
import warnings
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import NamedTuple

from pqmigrate.scan.pyflow import INFERRED, analyse
from pqmigrate.scan.result import SourceSkipped

MAX_PYTHON_BYTES = 256 * 1024
MAX_PYTHON_LINE_BYTES = 8_192
_MAX_STATEMENT_TOKENS = 1_024
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_SCOPES = (*_FUNCTIONS, ast.ClassDef, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


@dataclass
class _Scope:
    parent: "_Scope | None" = None
    names: dict[str, str | None] = field(default_factory=dict)
    class_body: bool = False

    def bind(self, name: str, target: str | None = None) -> None:
        self.names[name] = target if self.names.get(name, target) == target else None

    def resolve(self, name: str) -> str | None:
        scope: _Scope | None = self
        while scope is not None:
            if name in scope.names:
                return scope.names[name]
            scope = scope.parent
        return None


class PythonCall(NamedTuple):
    symbol: str
    line: int
    position: int
    # Candidate string values of the first argument; empty when not a known literal.
    literals: tuple[str, ...]
    # True when the module was traced through a helper (scan/pyflow.py), not an import.
    inferred: bool = False
    # True when there is a first argument and it is not a string literal in the call itself
    # (a variable, attribute or expression), so the algorithm is not statically known.
    dynamic_argument: bool = False
    # Name of the method this call is a direct argument of (`key.sign(x, padding.PSS())`
    # gives "sign" for the PSS call), or "".
    enclosing: str = ""


_IMPORT_ERRORS = frozenset({"ImportError", "ModuleNotFoundError"})
# Node types _record_binding acts on; every other node is only walked.
_BINDING_NODES = frozenset(
    {
        ast.Import,
        ast.ImportFrom,
        ast.Name,
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.ClassDef,
        ast.ExceptHandler,
        ast.MatchAs,
        ast.MatchStar,
        ast.MatchMapping,
        ast.Global,
        ast.Nonlocal,
    }
)
_SCOPE_NODES = frozenset(_SCOPES)


def _import_fallbacks(tree: ast.AST) -> set[int]:
    """ids of `name = None` stores in an `except ImportError:` whose `try:` imports name.

    `try: from x import mod` / `except ImportError: mod = None` is an optional import, not
    a rebinding, so the fallback must not hide the module from later calls.
    """
    ignored: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        imported = {
            item.asname or item.name.split(".", 1)[0]
            for statement in node.body
            if isinstance(statement, (ast.Import, ast.ImportFrom))
            for item in statement.names
        }
        for handler in node.handlers:
            kinds = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
            if not all(isinstance(kind, ast.Name) and kind.id in _IMPORT_ERRORS for kind in kinds):
                continue
            for statement in handler.body:
                if (
                    isinstance(statement, ast.Assign)
                    and isinstance(statement.value, ast.Constant)
                    and statement.value.value is None
                ):
                    for target in statement.targets:
                        if isinstance(target, ast.Name) and target.id in imported:
                            ignored.add(id(target))
    return ignored


def _record_binding(
    node: ast.AST,
    scope: _Scope,
    stores: dict[int, str],
    ignored: frozenset[int] | set[int] = frozenset(),
) -> None:
    if isinstance(node, ast.Import):
        for item in node.names:
            root = item.name.split(".", 1)[0]
            scope.bind(item.asname or root, item.name if item.asname else root)
    elif isinstance(node, ast.ImportFrom):
        for item in node.names:
            if item.name != "*":
                target = f"{node.module}.{item.name}" if not node.level and node.module else None
                scope.bind(item.asname or item.name, target)
    elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        if id(node) not in ignored:
            scope.bind(node.id, stores.get(id(node)))
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        scope.bind(node.name)
    elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar, ast.MatchMapping)):
        name = node.rest if isinstance(node, ast.MatchMapping) else node.name
        if name:
            scope.bind(name)
    elif isinstance(node, (ast.Global, ast.Nonlocal)):
        for name in node.names:
            scope.bind(name)


def _scoped_children(node: ast.AST, parent: _Scope) -> Iterator[tuple[ast.AST, _Scope]]:
    if not isinstance(node, _SCOPES):
        yield from ((child, parent) for child in ast.iter_child_nodes(node))
        return
    outer = parent.parent if parent.class_body else parent
    inner = _Scope(outer, class_body=isinstance(node, ast.ClassDef))
    if isinstance(node, _FUNCTIONS):
        args = node.args
        named = [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]
        for arg in named:
            if arg is not None:
                inner.bind(arg.arg)
        yield args, parent
    for key, value in ast.iter_fields(node):
        if key == "args":
            continue
        scope = parent if key in {"decorator_list", "bases", "keywords", "returns"} else inner
        if isinstance(value, ast.AST):
            yield value, scope
        elif isinstance(value, list):
            yield from ((child, scope) for child in value if isinstance(child, ast.AST))


def _symbol(expr: ast.AST, scope: _Scope) -> str | None:
    attrs = []
    while isinstance(expr, ast.Attribute):
        attrs.append(expr.attr)
        expr = expr.value
    if isinstance(expr, ast.Name) and (root := scope.resolve(expr.id)) is not None:
        return ".".join([root, *reversed(attrs)])
    return None


def calls(source: str) -> Iterator[PythonCall]:
    try:
        if len(source) > _MAX_STATEMENT_TOKENS and not _statements_are_short(source):
            _check_statements(source)
        yield from _calls(source)
    except (MemoryError, RecursionError):
        raise SourceSkipped("python_complexity") from None
    except (SyntaxError, ValueError, tokenize.TokenError):
        raise SourceSkipped("python_syntax") from None


_SIMPLE_STRING = re.compile(r"\"[^\"\\\n]*\"|'[^'\\\n]*'")


def _statements_are_short(source: str) -> bool:
    """True only when no statement can have more than _MAX_STATEMENT_TOKENS tokens, so the
    tokenizer pass can be skipped. A token is at least one character, so a physical line of
    at most that many characters is safe; a logical line that spans lines needs a backslash,
    a triple-quoted string, or a bracket left open at the end of a line, and every line
    here is checked to have none (strings removed, comments cut, brackets balanced). Any
    doubt (an unusual line, a quote left over, `\\r`) returns False and the exact check runs.
    """
    if "\\" in source or '"""' in source or "'''" in source or "\r" in source:
        return False
    for line in source.split("\n"):
        if len(line) > _MAX_STATEMENT_TOKENS:
            return False
        if '"' in line or "'" in line:
            line = _SIMPLE_STRING.sub("", line)
            if '"' in line or "'" in line:
                return False
        if "#" in line:
            line = line[: line.index("#")]
        if line.count("(") + line.count("[") + line.count("{") != (
            line.count(")") + line.count("]") + line.count("}")
        ):
            return False
    return True


def _check_statements(source: str) -> None:
    # A long expression can span physical lines inside parentheses or after a backslash.
    count = 0
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.NEWLINE:
            count = 0
        elif token.type not in {tokenize.COMMENT, tokenize.NL} and token.string:
            count += 1
            if count > _MAX_STATEMENT_TOKENS:
                raise SourceSkipped("python_complexity")


def _dynamic(node: ast.Call) -> bool:
    if not node.args:
        return False
    argument = node.args[0]
    return not (isinstance(argument, ast.Constant) and isinstance(argument.value, str))


def _calls(source: str) -> Iterator[PythonCall]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        warnings.simplefilter("ignore", DeprecationWarning)
        tree = ast.parse(source)

    indirect = analyse(tree)
    # The fallback search walks the whole tree, so only run it when it can match.
    ignored = (
        _import_fallbacks(tree)
        if "ImportError" in source or "ModuleNotFoundError" in source
        else set()
    )
    pending: list[tuple[ast.AST, _Scope]] = [(tree, _Scope())]
    visited_calls: list[tuple[ast.Call, _Scope]] = []
    enclosing: dict[int, str] = {}
    stores = indirect.stores
    while pending:
        node, scope = pending.pop()
        kind = type(node)
        if kind in _BINDING_NODES:
            _record_binding(node, scope, stores, ignored)
        elif kind is ast.Call:
            visited_calls.append((node, scope))  # type: ignore[arg-type]
            if isinstance(node.func, ast.Attribute):  # type: ignore[attr-defined]
                method = node.func.attr  # type: ignore[attr-defined]
                for argument in (
                    *node.args,  # type: ignore[attr-defined]
                    *(item.value for item in node.keywords),  # type: ignore[attr-defined]
                ):
                    if type(argument) is ast.Call:
                        enclosing[id(argument)] = method
        if kind in _SCOPE_NODES:
            pending.extend(_scoped_children(node, scope))
            continue
        # Same children, in the same order, as ast.iter_child_nodes; contexts (Load,
        # Store, Del) carry nothing and are not visited.
        for name in node._fields:
            value = getattr(node, name, None)
            if type(value) is list:
                pending.extend((child, scope) for child in value if isinstance(child, ast.AST))
            elif isinstance(value, ast.AST) and not isinstance(value, ast.expr_context):
                pending.append((value, scope))
    # In source order, so a per-rule cap on findings keeps the first ones in the file.
    visited_calls.sort(key=lambda entry: (entry[0].lineno, entry[0].col_offset))
    for node, scope in visited_calls:
        if (symbol := _symbol(node.func, scope)) is not None:
            argument = node.args[0] if node.args else None
            literal = argument.value if isinstance(argument, ast.Constant) else None
            literal = literal if isinstance(literal, str) and len(literal) <= 128 else None
            inferred = symbol.startswith(INFERRED)
            yield PythonCall(
                symbol.removeprefix(INFERRED),
                node.lineno,
                node.col_offset,
                (literal,) if literal is not None else (),
                inferred,
                _dynamic(node),
                enclosing.get(id(node), ""),
            )
        elif (traced := indirect.calls.get(id(node))) is not None:
            symbol, literals = traced
            literals = tuple(value for value in literals if len(value) <= 128)
            dynamic = _dynamic(node)
            yield PythonCall(
                symbol,
                node.lineno,
                node.col_offset,
                () if dynamic else literals,
                True,
                dynamic,
                enclosing.get(id(node), ""),
            )
