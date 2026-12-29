#!/usr/bin/env python3
"""Wheel reachability gate: every shipped .py file must be reachable from runtime entrypoints.

Reads [tool.uv.build-backend] wheel-exclude from pyproject.toml, collects every shipped .py file
under core/recursion_core/, computes AST import reachability from the eight live runtime entrypoints,
and exits 1 if any shipped module is unreachable, unparseable, or missing. Stdlib only; no network.

Usage: python -X utf8 -B tools/check_wheel_reachability.py [--repo DIR] [--json]
"""
from __future__ import annotations

import argparse
import ast
import codecs
import json
import os
import re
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
    if rel_path.endswith("/__init__.py"):
        return rel_path[:-12].replace("/", "."), True
    return (rel_path[:-3].replace("/", "."), False) if rel_path.endswith(".py") else ("", False)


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


def _extract_edges(tree: ast.AST, mod: str, is_pkg: bool, mod_to_path: dict[str, str],
                   pkg_all: dict[str, tuple[str, ...]], pkg_shadowed: dict[str, frozenset[str]]) -> set[str]:
    targets: set[str] = set()

    def add(name: str) -> None:
        if name:
            targets.update(mod_to_path[p] for p in _parents(name) if p in mod_to_path)
            if name in mod_to_path:
                targets.add(mod_to_path[name])

    class Imports(ast.NodeVisitor):
        def visit_If(self, node: ast.If) -> None:
            match node.test:
                case (ast.Constant(value=False) | ast.Name(id="TYPE_CHECKING")
                      | ast.Attribute(value=ast.Name(id="typing"), attr="TYPE_CHECKING")):
                    for stmt in node.orelse:
                        self.visit(stmt)
                case _:
                    self.generic_visit(node)

        def visit_Import(self, node: ast.Import) -> None:
            for a in node.names:
                add(a.name)

        def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
            base = _expand_from(mod, is_pkg, node.level, node.module)
            if base is None:
                return
            add(base)
            shadowed = pkg_shadowed.get(base, frozenset())
            for a in node.names:
                for item in (pkg_all.get(base, ()) if a.name == "*" else (a.name,)):
                    if item not in shadowed:
                        add(f"{base}.{item}" if base else item)

        def visit_Call(self, node: ast.Call) -> None:
            self.generic_visit(node)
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

    Imports().visit(tree)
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


_LINE_RE = re.compile(rb"[^\r\n]*(?:\r\n|\r|\n)?")
_BLANK_OR_COMMENT_RE = re.compile(rb"^[ \t\f]*(?:#|$)")
_COOKIE_RE = re.compile(rb"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")


def _raise_walk_error(error: OSError) -> None:
    raise error


def _normal_encoding(name: str) -> str:
    low = name[:12].lower().replace("_", "-")
    if low == "utf-8" or low.startswith("utf-8-"):
        return "utf-8"
    if low in ("latin-1", "iso-8859-1", "iso-latin-1") or low.startswith(("latin-1-", "iso-8859-1-", "iso-latin-1-")):
        return "iso-8859-1"
    return name


def _decode_source(raw: bytes) -> str:
    if b"\x00" in raw:
        raise ValueError("source code string cannot contain null bytes")
    has_bom = raw.startswith(codecs.BOM_UTF8)
    body = raw[len(codecs.BOM_UTF8):] if has_bom else raw
    encoding = None
    first_two = [
        m.group(0).rstrip(b"\r\n")
        for _, m in zip(range(2), (m for m in _LINE_RE.finditer(body) if m.group(0)))
    ]
    for idx, line in enumerate(first_two):
        if match := _COOKIE_RE.match(line):
            encoding = _normal_encoding(match.group(1).decode("ascii"))
            break
        if idx == 0 and not _BLANK_OR_COMMENT_RE.match(line):
            break
    if encoding is None:
        encoding = "utf-8"
    elif has_bom and encoding != "utf-8":
        raise SyntaxError(f"encoding problem: {encoding} with BOM")
    info = codecs.lookup(encoding)
    if not getattr(info, "_is_text_encoding", True) or b"#abc\r\n".decode(encoding) != "#abc\r\n":
        raise SyntaxError(f"encoding problem: {encoding}")
    return body.decode(encoding)


def _parse_source(raw: bytes, filename: str = "<unknown>") -> ast.Module:
    tree = ast.parse(raw, filename=filename)
    _decode_source(raw)
    return tree


def scan_repo(repo_dir: str, entrypoints: tuple[str, ...] = DEFAULT_ENTRYPOINTS) -> WheelReachabilityReport:
    """Read pyproject.toml wheel-exclude and verify AST reachability of all shipped .py files."""
    repo_abs = os.path.abspath(repo_dir)
    with open(os.path.join(repo_abs, "pyproject.toml"), "rb") as handle:
        backend = tomllib.load(handle)["tool"]["uv"]["build-backend"]
    patterns = tuple(_compile_glob(g) for g in backend.get("wheel-exclude", ()))
    core_abs = os.path.abspath(os.path.join(repo_abs, backend.get("module-root", "core")))
    pkg_abs = os.path.abspath(os.path.join(core_abs, backend.get("module-name", "recursion_core")))
    if not os.path.isdir(pkg_abs):
        raise FileNotFoundError(f"package directory not found: {pkg_abs}")
    core_lead, sources = core_abs.rstrip("/\\") + os.sep, {}
    for base, dirs, files in os.walk(pkg_abs, onerror=_raise_walk_error):
        rel_dir = base[len(core_lead):].replace(os.sep, "/")
        dirs[:] = sorted(d for d in dirs if d != "__pycache__" and not is_excluded(f"{rel_dir}/{d}", patterns))
        for name in sorted(files):
            rel_path = f"{rel_dir}/{name}"
            if name.endswith(".py") and not is_excluded(rel_path, patterns):
                with open(os.path.join(base, name), "rb") as fh:
                    sources[rel_path] = fh.read()
    path_info = {p: path_to_module(p) for p in sorted(sources)}
    mod_to_path = {mod: p for p, (mod, _) in path_info.items() if mod}
    trees, pkg_all, pkg_shadowed, unparseable = {}, {}, {}, []
    for rel_path, raw in sorted(sources.items()):
        try:
            tree = _parse_source(raw, rel_path)
        except (SyntaxError, UnicodeError, LookupError, ValueError, RecursionError, MemoryError):
            unparseable.append(rel_path)
            continue
        trees[rel_path] = tree
        mod, is_pkg = path_info[rel_path]
        if is_pkg and mod:
            pkg_all[mod], pkg_shadowed[mod] = _inspect_init(tree, mod)
    adj = {p: _extract_edges(t, *path_info[p], mod_to_path, pkg_all, pkg_shadowed) for p, t in trees.items()}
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
        sum(len(sources[p].splitlines()) for p in sources),
        sum(len(sources[p].splitlines()) for p in unreachable),
    )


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
    except (OSError, KeyError, ValueError) as exc:
        sys.stderr.write(f"error: {type(exc).__name__}: {exc}\n")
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
                sys.stdout.write(f"  {label}: {path}\n")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
