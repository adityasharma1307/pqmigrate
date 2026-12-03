"""Cheap, single-file tracking of crypto modules passed through helper functions.

Covers two indirect forms that plain import binding misses:

1. A module-level helper that imports a module and returns it:
   `def _load(): from x import mod; return mod` then `mod = _load(); mod.f()`.
2. A class that stores such a module on an attribute:
   `self._lib = self._load()` then `self._lib.Signature(self.name)`, where
   `self.name` is set only from class-level string constants.

Nothing is executed or imported. Anything ambiguous (a name or attribute assigned more
than one way) is left unresolved, so the heuristic only ever adds high-signal matches.
"""

import ast
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

INFERRED = "?"  # prefix marking a binding target that came from this module
_NESTED = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass
class Indirect:
    # id() of an ast.Name store node -> module target it is bound to
    stores: dict[int, str] = field(default_factory=dict)
    # id() of an ast.Call -> (symbol, candidate first-argument literals)
    calls: dict[int, tuple[str, tuple[str, ...]]] = field(default_factory=dict)


def _own_nodes(function: ast.AST) -> Iterator[ast.AST]:
    """Nodes in a function body, not descending into nested functions or classes."""
    pending = list(ast.iter_child_nodes(function))
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, _NESTED):
            pending.extend(ast.iter_child_nodes(node))


def _imports(function: ast.AST) -> tuple[dict[str, str | None], set[str]]:
    imports: dict[str, str | None] = {}
    stored: set[str] = set()

    def bind(name: str, target: str | None) -> None:
        imports[name] = target if imports.get(name, target) == target else None

    for node in _own_nodes(function):
        if isinstance(node, ast.Import):
            for item in node.names:
                root = item.name.split(".", 1)[0]
                bind(item.asname or root, item.name if item.asname else root)
        elif isinstance(node, ast.ImportFrom):
            for item in node.names:
                if item.name != "*":
                    target = (
                        f"{node.module}.{item.name}" if not node.level and node.module else None
                    )
                    bind(item.asname or item.name, target)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            stored.add(node.id)
    return imports, stored


def _first_parameter(function: ast.AST) -> str | None:
    arguments = [*function.args.posonlyargs, *function.args.args]
    return arguments[0].arg if arguments else None


def _is_none(node: ast.AST | None) -> bool:
    return node is None or isinstance(node, ast.Constant) and node.value is None


def _self_attribute(node: ast.AST, owner: str | None) -> str | None:
    if (
        owner is not None
        and isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == owner
    ):
        return node.attr
    return None


def _factory(
    function: ast.AST, attribute_ok: Callable[[str, str], bool] | None = None
) -> str | None:
    """The single module target a function returns, if that is all it returns."""
    imports, stored = _imports(function)
    owner = _first_parameter(function) if attribute_ok is not None else None
    targets = set()
    for node in _own_nodes(function):
        if not isinstance(node, ast.Return) or _is_none(node.value):
            continue
        value = node.value
        if isinstance(value, ast.Name):
            target = imports.get(value.id)
            if target is None or value.id in stored:
                return None
            targets.add(target)
        elif (name := _self_attribute(value, owner)) is not None:
            targets.add(("attribute", name))
        else:
            return None
    modules = {item for item in targets if isinstance(item, str)}
    if len(modules) != 1:
        return None
    (module,) = modules
    for item in targets - modules:
        if not attribute_ok(item[1], module):
            return None
    return module


def _string_values(node: ast.AST) -> tuple[str, ...] | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return (node.value,)
    if isinstance(node, ast.Dict):
        values = node.values
    elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        values = node.elts
    else:
        return None
    if values and all(isinstance(v, ast.Constant) and isinstance(v.value, str) for v in values):
        return tuple(v.value for v in values)
    return None


def _class(node: ast.ClassDef, result: Indirect) -> None:
    methods = [item for item in node.body if isinstance(item, _FUNCTIONS)]
    constants: dict[str, list[ast.AST | None]] = {}
    for item in node.body:
        if isinstance(item, ast.Assign):
            for target in item.targets:
                if isinstance(target, ast.Name):
                    constants.setdefault(target.id, []).append(item.value)
        elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
            constants.setdefault(item.target.id, []).append(item.value)

    # Every assignment to self.X / cls.X in any method, with the method it is in.
    assigned: dict[str, list[tuple[ast.AST, ast.AST]]] = {}
    for method in methods:
        owner = _first_parameter(method)
        for inner in _own_nodes(method):
            if isinstance(inner, (ast.Assign, ast.AnnAssign)):
                targets = inner.targets if isinstance(inner, ast.Assign) else [inner.target]
                for target in targets:
                    if (name := _self_attribute(target, owner)) is not None:
                        assigned.setdefault(name, []).append((inner.value, method))
            elif isinstance(inner, ast.AugAssign) and (
                name := _self_attribute(inner.target, owner)
            ):
                assigned.setdefault(name, []).append((None, method))

    def holds_module(name: str, module: str) -> bool:
        if not all(_is_none(value) for value in constants.get(name, [])):
            return False
        for value, method in assigned.get(name, []):
            if _is_none(value):
                continue
            imports, stored = _imports(method)
            if not (
                isinstance(value, ast.Name)
                and imports.get(value.id) == module
                and value.id not in stored
            ):
                return False
        return True

    factories = {method.name: _factory(method, holds_module) for method in methods}
    attributes: dict[str, str] = {}
    for name, values in assigned.items():
        found = set()
        for value, method in values:
            owner = _first_parameter(method)
            call = value if isinstance(value, ast.Call) and not value.args else None
            method_name = _self_attribute(call.func, owner) if call is not None else None
            found.add(factories.get(method_name) if method_name else None)
        if len(found) == 1 and None not in found and name not in constants:
            attributes[name] = found.pop()

    def literals(argument: ast.AST, owner: str | None) -> tuple[str, ...]:
        if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
            return (argument.value,)
        name = _self_attribute(argument, owner)
        if name is None or name not in assigned:
            return ()
        found: set[str] = set()
        for value, method in assigned[name]:
            inner_owner = _first_parameter(method)
            source = value.value if isinstance(value, ast.Subscript) else value
            if isinstance(source, ast.Constant):
                strings = _string_values(source)
            else:
                constant = _self_attribute(source, inner_owner)
                if constant is None and isinstance(source, ast.Name):
                    constant = source.id if source.id in constants else None
                rows = constants.get(constant, []) if constant else []
                strings = _string_values(rows[0]) if len(rows) == 1 else None
            if not strings:
                return ()
            found.update(strings)
        return tuple(sorted(found))

    if not attributes:
        return
    for method in methods:
        owner = _first_parameter(method)
        for inner in ast.walk(method):
            if not isinstance(inner, ast.Call):
                continue
            chain = []
            expr = inner.func
            while isinstance(expr, ast.Attribute) and not (
                isinstance(expr.value, ast.Name) and expr.value.id == owner
            ):
                chain.append(expr.attr)
                expr = expr.value
            name = _self_attribute(expr, owner)
            if name in attributes and chain:
                symbol = ".".join([attributes[name], *reversed(chain)])
                argument = inner.args[0] if inner.args else None
                result.calls[id(inner)] = (
                    symbol,
                    literals(argument, owner) if argument is not None else (),
                )


def analyse(tree: ast.Module) -> Indirect:
    result = Indirect()
    functions = {}
    defined: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            defined[node.name] = defined.get(node.name, 0) + 1
        if isinstance(node, _FUNCTIONS):
            functions[node.name] = node
        elif isinstance(node, ast.ClassDef):
            _class(node, result)
    for node in tree.body:
        targets = node.targets if isinstance(node, ast.Assign) else []
        for target in targets:
            if isinstance(target, ast.Name):
                defined[target.id] = defined.get(target.id, 0) + 1
    factories = {
        name: target
        for name, node in functions.items()
        if defined[name] == 1 and (target := _factory(node)) is not None
    }
    if not factories:
        return result
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Name)
            and node.value.func.id in factories
            and not node.value.args
        ):
            result.stores[id(node.targets[0])] = INFERRED + factories[node.value.func.id]
    return result
