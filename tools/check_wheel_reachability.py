#!/usr/bin/env python3
"""Wheel reachability gate: every shipped .py file must be reachable from runtime entrypoints.

Reads [tool.uv.build-backend] wheel-exclude from pyproject.toml, collects every shipped .py file
under core/recursion_core/, computes AST import reachability from the eight live runtime entrypoints,
and exits 1 if any shipped module is unreachable, unparseable, or missing, or 2 if the package cannot
be read completely (including any unreadable directory). Stdlib only; no network.

Usage: python -X utf8 -B tools/check_wheel_reachability.py [--repo DIR] [--json]
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import stat
import sys
import tomllib
from collections import deque
from typing import NamedTuple

DEFAULT_ENTRYPOINTS: tuple[str, ...] = (
    "recursion_core._entrypoints", "recursion_core.control.__main__", "recursion_core.control.mcp.__main__",
    "recursion_core.daemon.__main__", "recursion_core.plugin_host.__main__",
    "recursion_core.plugin_security.__main__", "recursion_core.remote.__main__",
    "recursion_core.__main__",
)


def _compile_glob(glob: str) -> re.Pattern[str]:
    out, i = [], 0
    while i < len(glob):
        if glob.startswith("**/", i):
            out.append("(?:.*/)?"); i += 3
        elif glob.startswith("/**", i) and i + 3 == len(glob):
            out.append("(?:/.*)?"); i += 3
        elif glob[i] in ("*", "?"):
            out.append("[^/]*" if glob[i] == "*" else "[^/]"); i += 1
        else:
            out.append(re.escape(glob[i])); i += 1
    return re.compile("".join(out))


def is_excluded(rel_path: str, patterns: tuple[re.Pattern[str], ...]) -> bool:
    parts = rel_path.split("/")
    candidates = ["/".join(parts[:end]) for end in range(1, len(parts) + 1)]
    return any(pat.fullmatch(cand) for pat in patterns for cand in candidates)


def path_to_module(rel_path: str) -> tuple[str, bool]:
    if not rel_path.endswith(".py"):
        return "", False
    is_pkg = rel_path.endswith("/__init__.py")
    parts = rel_path[:-12 if is_pkg else -3].split("/")
    # "a.b.py" is not the module a.b: no import statement can load a file or folder with such a name.
    return (".".join(parts), is_pkg) if all(part.isidentifier() for part in parts) else ("", False)


def _parents(mod_name: str) -> tuple[str, ...]:
    parts = mod_name.split(".")
    return tuple(".".join(parts[:idx]) for idx in range(1, len(parts)))


def _expand_from(current_mod: str, is_pkg: bool, level: int, target: str | None) -> str | None:
    if level == 0:
        return target or ""
    pkg_parts = current_mod.split(".") if is_pkg else current_mod.split(".")[:-1]
    if level - 1 >= len(pkg_parts):
        return None
    return ".".join(pkg_parts[: len(pkg_parts) - (level - 1)] + (target.split(".") if target else []))


def _eval_all(node: ast.AST, current: set[str]) -> set[str] | None:
    if isinstance(node, (ast.List, ast.Tuple)):
        return {e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)}
    if isinstance(node, ast.Name) and node.id == "__all__":
        return set(current)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _eval_all(node.left, current), _eval_all(node.right, current)
        if left is not None or right is not None:
            return (left or set()) | (right or set())
    return None


def _target_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        return [name for elt in node.elts for name in _target_names(elt)]
    return _target_names(node.value) if isinstance(node, ast.Starred) else []


def _inspect_init(tree: ast.Module, pkg_mod: str) -> tuple[tuple[str, ...], frozenset[str]]:
    exports, bound, self_submods = set(), set(), set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(stmt.name)
        elif isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                names = _target_names(tgt)
                bound.update(names)
                if "__all__" in names:
                    vals = _eval_all(stmt.value, exports)
                    exports = vals if vals is not None else set()
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            bound.add(stmt.target.id)
            if stmt.target.id == "__all__":
                vals = _eval_all(stmt.value, exports)
                exports = vals if vals is not None else set()
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
            bound.add(stmt.target.id)
            if stmt.target.id == "__all__" and isinstance(stmt.op, ast.Add):
                vals = _eval_all(stmt.value, exports)
                if vals:
                    exports.update(vals)
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            if isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
                if call.func.value.id == "__all__" and call.args:
                    if call.func.attr == "extend":
                        vals = _eval_all(call.args[0], exports)
                        if vals:
                            exports.update(vals)
                    elif call.func.attr == "append" and isinstance(call.args[0], ast.Constant):
                        if isinstance(call.args[0].value, str):
                            exports.add(call.args[0].value)
        elif isinstance(stmt, ast.Import):
            for a in stmt.names:
                if a.name.startswith(pkg_mod + "."):
                    self_submods.add(a.name[len(pkg_mod) + 1:].split(".")[0])
                bound_name = a.asname or a.name.split(".")[0]
                if a.name != f"{pkg_mod}.{bound_name}" and not a.name.startswith(f"{pkg_mod}.{bound_name}."):
                    bound.add(bound_name)
        elif isinstance(stmt, ast.ImportFrom):
            base = _expand_from(pkg_mod, True, stmt.level, stmt.module)
            for a in () if base is None else stmt.names:
                if a.name != "*":
                    name = a.asname or a.name
                    full = f"{base}.{a.name}" if base else a.name
                    (self_submods if full == f"{pkg_mod}.{name}" else bound).add(name)
    return tuple(sorted(exports)), frozenset(bound - self_submods)


_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


class _TypingScope:
    """Only an unambiguous, unconditional binding can rule out a runtime edge."""

    def __init__(self, owner: ast.AST, outer: _TypingScope | None = None) -> None:
        self.owner = owner
        # Methods, nested classes and comprehensions do not close over a class namespace.
        self.outer = outer.outer if outer and isinstance(outer.owner, ast.ClassDef) else outer
        body = getattr(owner, "body", ())
        self.body = {body} if isinstance(body, ast.AST) else set(body)
        self.bindings: dict[str, tuple[str, ast.stmt] | None] = {}
        if isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            for arg in ast.iter_child_nodes(owner.args):
                if isinstance(arg, ast.arg):
                    self.bindings[arg.arg] = None
        for param in getattr(owner, "type_params", ()):
            self.bindings[param.name] = None

    def bind(self, name: str, kind: str | None, stmt: ast.stmt) -> None:
        if kind and stmt in self.body and name not in self.bindings:
            self.bindings[name] = (kind, stmt)
        else:
            self.bindings[name] = None

    def matches(self, use: ast.Name, kind: str) -> bool:
        scope = self
        while scope is not None:
            if "*" in scope.bindings:
                return False
            if use.id in scope.bindings:
                binding = scope.bindings[use.id]
                if binding is None:
                    return False
                actual, stmt = binding
                return actual == kind and (stmt.lineno, stmt.col_offset) < (use.lineno, use.col_offset)
            scope = scope.outer
        # Keep the conventional bare guards when there is no explicit binding.
        return use.id == kind


def _typing_scopes(tree: ast.AST) -> dict[ast.AST, _TypingScope]:
    """Collect bindings before evaluating guards, including locals declared later in a block."""
    guards = {}
    pending = [(tree, _TypingScope(tree))]
    while pending:
        node, scope = pending.pop()
        if isinstance(node, (ast.If, ast.IfExp, ast.While, ast.BoolOp)):
            guards[node] = scope
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            if not isinstance(node, ast.Lambda):
                scope.bindings[node.name] = None
            inner = _TypingScope(node, scope)
            # Defaults, decorators and bases are evaluated outside the new body.
            for child in ast.iter_child_nodes(node):
                pending.append((child, inner if child in inner.body else scope))
            continue
        elif isinstance(node, _COMPREHENSIONS):
            inner = _TypingScope(node, scope)
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.comprehension):
                    pending.append((child.iter, scope if child is node.generators[0] else inner))
                    pending.append((child.target, inner))
                    pending.extend((test, inner) for test in child.ifs)
                else:
                    pending.append((child, inner))
            continue
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                name = a.asname or a.name.split(".")[0]
                if isinstance(node, ast.Import):
                    kind = "typing" if a.name == "typing" else None
                else:
                    is_flag = not node.level and node.module == "typing" and a.name == "TYPE_CHECKING"
                    kind = "TYPE_CHECKING" if is_flag else None
                scope.bind(name, kind, node)
            continue
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "TYPE_CHECKING"
              and isinstance(node.value, ast.Constant) and node.value.value is False):
            scope.bind("TYPE_CHECKING", "TYPE_CHECKING", node)
            continue
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            scope.bindings[node.id] = None
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            scope.bindings[node.name] = None
        elif isinstance(node, ast.MatchMapping) and node.rest:
            scope.bindings[node.rest] = None
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            # A write through these declarations can change a binding in another scope.
            shadowed = dict.fromkeys(node.names)
            scope.bindings.update(shadowed)
            outer = scope.outer
            while outer is not None:
                if isinstance(node, ast.Global) and outer.outer is None:
                    outer.bindings.update(shadowed)
                elif isinstance(node, ast.Nonlocal) and outer.outer is not None:
                    outer.bindings.update(shadowed)
                outer = outer.outer
        elif isinstance(node, ast.NamedExpr) and isinstance(scope.owner, _COMPREHENSIONS):
            # A walrus in a comprehension binds in the enclosing non-comprehension scope.
            outer = scope
            while outer.outer is not None and isinstance(outer.owner, _COMPREHENSIONS):
                outer = outer.outer
            outer.bindings[node.target.id] = None
        pending.extend((child, scope) for child in ast.iter_child_nodes(node))
    return guards


def _static_truth(node: ast.AST, scope: _TypingScope) -> bool | None:
    """The value a test always has at run time, or None when it can be either."""
    match node:
        case ast.Constant(value=value):
            return bool(value)
        case ast.Name() if scope.matches(node, "TYPE_CHECKING"):
            return False
        case ast.Attribute(value=ast.Name() as base, attr="TYPE_CHECKING") if scope.matches(base, "typing"):
            return False
        case ast.UnaryOp(op=ast.Not(), operand=operand):
            truth = _static_truth(operand, scope)
            return None if truth is None else not truth
        case ast.BoolOp(op=op, values=values):
            found = [_static_truth(value, scope) for value in values]
            stop = isinstance(op, ast.Or)
            return stop if stop in found else None if None in found else not stop
    return None


def _extract_edges(tree: ast.AST, mod: str, is_pkg: bool, mod_to_path: dict[str, str],
                   pkg_all: dict[str, tuple[str, ...]], pkg_shadowed: dict[str, frozenset[str]]) -> set[str]:
    targets: set[str] = set()

    def add(name: str) -> None:
        if name:
            targets.update(mod_to_path[p] for p in _parents(name) if p in mod_to_path)
            if name in mod_to_path:
                targets.add(mod_to_path[name])

    scopes = _typing_scopes(tree)

    def import_from(node: ast.ImportFrom) -> None:
        base = _expand_from(mod, is_pkg, node.level, node.module)
        if base is None:
            return
        add(base)
        shadowed = pkg_shadowed.get(base, frozenset())
        for a in node.names:
            for item in (pkg_all.get(base, ()) if a.name == "*" else (a.name,)):
                if item not in shadowed:
                    add(f"{base}.{item}" if base else item)

    def call(node: ast.Call) -> None:
        match node.func:
            case ast.Name(id="import_module") | ast.Attribute(value=ast.Name(id="importlib"), attr="import_module"):
                pass
            case _:
                return
        if not node.args or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
            return
        name = node.args[0].value
        if not name.startswith("."):
            add(name)
        elif len(node.args) == 2:
            target = name.lstrip(".")
            level = len(name) - len(target)
            match node.args[1]:
                case ast.Name(id="__package__"):
                    add(_expand_from(mod, is_pkg, level, target) or "")
                case ast.Constant(value=str(package)) if package:
                    add(_expand_from(package, True, level, target) or "")

    # An explicit stack: a long elif chain or "a + b + ..." is valid source deeper than Python's recursion limit.
    pending: list[ast.AST] = [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, ast.Import):
            for a in node.names:
                add(a.name)
        elif isinstance(node, ast.ImportFrom):
            import_from(node)
        elif isinstance(node, ast.Call):
            call(node)
        if isinstance(node, (ast.If, ast.IfExp, ast.While)):
            truth = _static_truth(node.test, scopes[node])
            pending.append(node.test)
            for branch, dead in ((node.body, truth is False), (node.orelse, truth is True)):
                if not dead:
                    pending.extend(branch if isinstance(branch, list) else [branch])
        elif isinstance(node, ast.BoolOp):
            stop = isinstance(node.op, ast.Or)  # the value after which the other operands never run
            for value in node.values:
                pending.append(value)
                if _static_truth(value, scopes[node]) is stop:
                    break
        else:
            pending.extend(ast.iter_child_nodes(node))
    return targets


class WheelReachabilityReport(NamedTuple):
    reachable: tuple[str, ...]
    unreachable: tuple[str, ...]
    missing_entrypoints: tuple[str, ...]
    unparseable: tuple[str, ...]
    shipped_loc: int
    unreachable_loc: int

    @property
    def ok(self) -> bool:
        return not (self.unreachable or self.missing_entrypoints or self.unparseable)

    def as_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok, "shipped_count": len(self.reachable) + len(self.unreachable),
            "shipped_loc": self.shipped_loc, "reachable_count": len(self.reachable),
            "unreachable_count": len(self.unreachable), "unreachable_loc": self.unreachable_loc,
            "unreachable": list(self.unreachable), "missing_entrypoints": list(self.missing_entrypoints),
            "unparseable": list(self.unparseable),
        }


def _raise_walk_error(exc: OSError) -> None:
    """Fail closed: os.walk skips unreadable directories unless its onerror callback raises."""
    raise OSError(f"unreadable package directory: {exc}") from exc


def _is_link(path: str) -> bool:
    return os.path.islink(path) or os.path.isjunction(path)


def _backend(config: dict) -> tuple[tuple[str, ...], str, str]:
    """The wheel excludes, module root and module name, or ValueError unless they stay in the repository."""
    backend: object = config
    for key in ("tool", "uv", "build-backend"):
        if not isinstance(backend, dict):
            raise ValueError(f"the parent of {key!r} is not a table in pyproject.toml")
        backend = backend[key]
    if not isinstance(backend, dict):
        raise ValueError("[tool.uv.build-backend] is not a table")
    excludes = backend.get("wheel-exclude", [])
    if not isinstance(excludes, list) or not all(isinstance(glob, str) for glob in excludes):
        raise ValueError("wheel-exclude must be a list of strings")
    folders = backend.get("module-root", "core"), backend.get("module-name", "recursion_core")
    for folder in folders:
        if not isinstance(folder, str) or re.search(r"[\0:\\]|^/|(?:^|/)\.\.(?:/|$)", folder):
            raise ValueError(f"module-root and module-name must be folders inside the repository, not {folder!a}")
    return tuple(excludes), *folders


def _read_source(path: str, rel_path: str) -> bytes:
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise OSError(f"not a regular file: {rel_path}")
    with open(path, "rb") as handle:
        return handle.read()


def scan_repo(repo_dir: str, entrypoints: tuple[str, ...] = DEFAULT_ENTRYPOINTS) -> WheelReachabilityReport:
    """Read pyproject.toml wheel-exclude and verify AST reachability of all shipped .py files."""
    repo_abs = os.path.abspath(repo_dir)
    with open(os.path.join(repo_abs, "pyproject.toml"), "rb") as handle:
        excludes, module_root, module_name = _backend(tomllib.load(handle))
    patterns = tuple(_compile_glob(g) for g in excludes)
    core_abs = os.path.abspath(os.path.join(repo_abs, module_root))
    pkg_abs = os.path.abspath(os.path.join(core_abs, module_name))
    if not os.path.isdir(pkg_abs):
        raise FileNotFoundError(f"package directory not found: {pkg_abs}")
    if _is_link(core_abs) or _is_link(pkg_abs):
        raise OSError(f"linked package directory: {pkg_abs}")
    core_lead, sources = core_abs.rstrip("/\\") + os.sep, {}
    for base, dirs, files in os.walk(pkg_abs, onerror=_raise_walk_error):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        rel_dir = base[len(core_lead):].replace(os.sep, "/")
        for name in dirs:
            # os.walk does not enter a symlink, so the modules behind it would never be reported.
            if not is_excluded(f"{rel_dir}/{name}", patterns) and _is_link(os.path.join(base, name)):
                raise OSError(f"linked package directory: {rel_dir}/{name}")
        for name in sorted(files):
            rel_path = f"{rel_dir}/{name}"
            if name.endswith(".py") and not is_excluded(rel_path, patterns):
                sources[rel_path] = _read_source(os.path.join(base, name), rel_path)
    path_info = {p: path_to_module(p) for p in sorted(sources)}
    mod_to_path = {mod: p for p, (mod, _) in path_info.items() if mod}
    trees, adj, pkg_all, pkg_shadowed, unparseable = {}, {}, {}, {}, []
    for rel_path, data in sorted(sources.items()):
        mod, is_pkg = path_info[rel_path]
        try:
            # Bytes, as the import system reads them: a coding cookie counts and invalid UTF-8 is an error.
            tree = ast.parse(data, filename=rel_path)
            if is_pkg and mod:
                pkg_all[mod], pkg_shadowed[mod] = _inspect_init(tree, mod)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            unparseable.append(rel_path)
            continue
        trees[rel_path] = tree
    for rel_path, tree in trees.items():
        try:
            adj[rel_path] = _extract_edges(tree, *path_info[rel_path], mod_to_path, pkg_all, pkg_shadowed)
        except RecursionError:
            unparseable.append(rel_path)
    lines = {p: len(data.decode("utf-8", "replace").splitlines()) for p, data in sources.items()}
    seeds, missing = [], []
    for entry in entrypoints:
        target = mod_to_path.get(entry) or (entry if entry in sources else None)
        if target is None:
            missing.append(entry)
        else:
            seeds.append(target)
            seeds.extend(mod_to_path[p] for p in _parents(path_info[target][0]) if p in mod_to_path)
    visited, queue = set(), deque(sorted(set(seeds)))
    while queue:
        cur = queue.popleft()
        if cur not in visited:
            visited.add(cur)
            queue.extend(nxt for nxt in sorted(adj.get(cur, ())) if nxt not in visited)
    reachable = tuple(sorted(p for p in sources if p in visited))
    unreachable = tuple(sorted(p for p in sources if p not in visited))
    return WheelReachabilityReport(
        reachable, unreachable, tuple(sorted(missing)), tuple(sorted(unparseable)),
        sum(lines.values()), sum(lines[p] for p in unreachable),
    )


def _printable(text: object) -> str:
    return "".join(c if " " <= c <= "~" else ascii(c)[1:-1] for c in str(text))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify every shipped wheel .py file is reachable.")
    parser.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit canonical JSON report")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    try:
        report = scan_repo(args.repo)
    except (OSError, KeyError, ValueError, RecursionError) as exc:
        sys.stderr.write(f"error: {type(exc).__name__}: {_printable(exc)}\n")
        return 2
    if args.as_json:
        sys.stdout.write(json.dumps(report.as_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n")
    else:
        shipped = len(report.reachable) + len(report.unreachable)
        sys.stdout.write(f"WHEEL REACHABILITY {'PASS' if report.ok else 'FAIL'}: shipped={shipped} "
                         f"reachable={len(report.reachable)} unreachable={len(report.unreachable)} "
                         f"shipped_loc={report.shipped_loc} unreachable_loc={report.unreachable_loc}\n")
        for label, items in (("MISSING ENTRYPOINT", report.missing_entrypoints),
                             ("UNPARSEABLE", report.unparseable), ("UNREACHABLE", report.unreachable)):
            for path in items:
                sys.stdout.write(f"  {label}: {_printable(path)}\n")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
