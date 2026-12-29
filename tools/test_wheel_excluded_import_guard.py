#!/usr/bin/env python3
"""Static AST guard: shipped wheel modules must guard imports of wheel-excluded modules.

Reads [tool.uv.build-backend] wheel-exclude from pyproject.toml and verifies every import of a
wheel-excluded module from a shipped module sits inside a TYPE_CHECKING guard or a non-raising
try-block matching the runtime exception (ModuleNotFoundError for direct, submodule,
excluded-package, or dynamic imports; ImportError for explicit from-import aliases under a
shipped package; AttributeError for wildcard __all__ expansions under a shipped package).
Dynamic-import scanning is best-effort: it resolves direct importlib.import_module,
import_module, __import__, and builtins.__import__ calls with literal targets (plus __package__
or literal package=); aliased bindings, __import__ with non-zero level/fromlist, __spec__.parent,
and indirect lazy-export tables are outside static coverage.
"""

from __future__ import annotations

import ast
import importlib
import importlib.util
import os
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import NamedTuple

REPO = Path(__file__).resolve().parents[1]
_IMPORT_ERRS = frozenset({"ImportError", "Exception", "BaseException"})
_MOD_NF_ERRS = _IMPORT_ERRS | frozenset({"ModuleNotFoundError"})
_ATTR_ERRS = frozenset({"AttributeError", "Exception", "BaseException"})
_GROUP_ERRS = frozenset({"ExceptionGroup", "BaseExceptionGroup"})


def _load_tool(name: str):
    spec = importlib.util.spec_from_file_location(f"guard_{name}", REPO / "tools" / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


REACH = _load_tool("check_wheel_reachability")
CI_GATE = _load_tool("ci_gate")
ExcludedImportHit = NamedTuple(
    "ExcludedImportHit",
    [("source_path", str), ("lineno", int), ("imported", str), ("matched_excluded", str), ("guarded", bool)],
)


def _is_qual(expr: ast.expr, owner: str, attrs: frozenset[str]) -> bool:
    return (
        isinstance(expr, ast.Attribute)
        and isinstance(expr.value, ast.Name)
        and expr.value.id == owner
        and expr.attr in attrs
    )


def _is_valid_exc_target(expr: ast.expr, *, is_star: bool) -> bool:
    if isinstance(expr, ast.Name):
        return not (is_star and expr.id in _GROUP_ERRS)
    if isinstance(expr, ast.Attribute):
        if is_star and expr.attr in _GROUP_ERRS:
            return False
        cur: ast.expr = expr.value
        while isinstance(cur, ast.Attribute):
            cur = cur.value
        return isinstance(cur, ast.Name)
    return False


def _handler_invalid(handler: ast.ExceptHandler, *, is_star: bool) -> bool:
    if handler.type is None:
        return is_star
    items = handler.type.elts if isinstance(handler.type, ast.Tuple) else (handler.type,)
    return any(not _is_valid_exc_target(e, is_star=is_star) for e in items)


def _handler_matches(handler: ast.ExceptHandler, exc_names: frozenset[str]) -> bool:
    if handler.type is None:
        return True
    items = handler.type.elts if isinstance(handler.type, ast.Tuple) else (handler.type,)
    return any(
        (isinstance(e, ast.Name) and e.id in exc_names) or _is_qual(e, "builtins", exc_names)
        for e in items
    )


def _may_raise(stmts: list[ast.stmt]) -> bool:
    """Return True if any immediately reachable statement in stmts may raise."""
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if isinstance(stmt, (ast.Raise, ast.Assert)):
            return True
        if isinstance(stmt, ast.ClassDef):
            if _may_raise(stmt.body):
                return True
        elif isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While)):
            if _may_raise(stmt.body) or _may_raise(stmt.orelse):
                return True
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            if _may_raise(stmt.body):
                return True
        elif isinstance(stmt, ast.Match):
            if any(_may_raise(c.body) for c in stmt.cases):
                return True
        elif isinstance(stmt, ast.Try):
            if (
                _may_raise(stmt.finalbody)
                or _may_raise(stmt.orelse)
                or any(_may_raise(h.body) for h in stmt.handlers)
                or (
                    _may_raise(stmt.body)
                    and (
                        not any(h.type is None for h in stmt.handlers)
                        or any(_handler_invalid(h, is_star=False) for h in stmt.handlers)
                    )
                )
            ):
                return True
        elif isinstance(stmt, ast.TryStar):
            if (
                _may_raise(stmt.body)
                or _may_raise(stmt.orelse)
                or _may_raise(stmt.finalbody)
                or any(_may_raise(h.body) for h in stmt.handlers)
            ):
                return True
    return False


def _is_pure_bare_rethrow(stmts: list[ast.stmt]) -> bool:
    """True iff stmts only re-raise via bare `raise` without nested try/class/assert/yield/await."""
    found_bare = False
    stack: list[ast.AST] = list(stmts)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stack.extend(cur.decorator_list)
            stack.extend(cur.args.defaults)
            stack.extend(d for d in cur.args.kw_defaults if d is not None)
            if cur.returns is not None:
                stack.append(cur.returns)
            for arg in (*cur.args.posonlyargs, *cur.args.args, *cur.args.kwonlyargs, cur.args.vararg, cur.args.kwarg):
                if arg is not None and arg.annotation is not None:
                    stack.append(arg.annotation)
            continue
        if isinstance(cur, ast.Lambda):
            stack.extend(cur.args.defaults)
            stack.extend(d for d in cur.args.kw_defaults if d is not None)
            continue
        if isinstance(cur, (ast.Try, ast.TryStar, ast.ClassDef, ast.Assert, ast.Yield, ast.YieldFrom, ast.Await)):
            return False
        if isinstance(cur, ast.Raise):
            if cur.exc is not None:
                return False
            found_bare = True
            continue
        stack.extend(ast.iter_child_nodes(cur))
    return found_bare


def _try_outcome(node: ast.Try | ast.TryStar, exc_names: frozenset[str]) -> str:
    """Classify how a try/try* block treats exc_names: swallow, rethrow_same, transform, or pass_through."""
    if node.finalbody and _may_raise(node.finalbody):
        return "transform"
    is_star = isinstance(node, ast.TryStar)
    if is_star and any(_handler_invalid(h, is_star=True) for h in node.handlers):
        return "transform"
    for handler in node.handlers:
        if not is_star and _handler_invalid(handler, is_star=False):
            return "transform"
        if _handler_matches(handler, exc_names):
            if not _may_raise(handler.body):
                return "swallow"
            if isinstance(node, ast.Try) and _is_pure_bare_rethrow(handler.body):
                return "rethrow_same"
            return "transform"
    return "pass_through"


def _next_depth(outer_depth: int, outcome: str) -> int:
    if outcome == "swallow":
        return outer_depth + 1
    if outcome == "transform":
        return 0
    return outer_depth


def _is_tc_test(test: ast.expr) -> bool:
    return (
        (isinstance(test, ast.Constant) and test.value is False)
        or (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING")
        or _is_qual(test, "typing", frozenset({"TYPE_CHECKING"}))
    )


def _match_excluded(
    target: str, excl_mods: set[str], excl_pkgs: set[str], pkg: str, pats: tuple[object, ...],
) -> str | None:
    if not target:
        return None
    if target in excl_mods or target in excl_pkgs:
        return target
    for parent in REACH._parents(target):
        if parent in excl_mods or parent in excl_pkgs:
            return parent
    if target == pkg or target.startswith(pkg + "."):
        rel_base = target.replace(".", "/")
        if REACH.is_excluded(rel_base + ".py", pats) or REACH.is_excluded(rel_base, pats):
            return target
    return None


def scan_module_excluded_imports(
    source: str, rel_path: str, mod_name: str, is_pkg: bool,
    excl_mods: set[str], excl_pkgs: set[str], pkg: str, pats: tuple[object, ...],
    pkg_all: dict[str, tuple[str, ...]] | None = None,
) -> list[ExcludedImportHit]:
    """Return every shipped-to-excluded import in one AST with its guarded status."""
    tree = ast.parse(source.replace("\r\n", "\n"), filename=rel_path)
    hits: list[ExcludedImportHit] = []

    class _Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.tc_depth = 0
            self.import_err_depth = 0
            self.mod_nf_depth = 0
            self.attr_err_depth = 0
            self.poison_depth = 0

        def _check(self, lineno: int, target: str, *, exc_kind: str = "mod_nf") -> bool:
            hit = _match_excluded(target, excl_mods, excl_pkgs, pkg, pats)
            if hit is None:
                return False
            depth = (
                self.import_err_depth
                if exc_kind == "import"
                else (self.attr_err_depth if exc_kind == "attr" else self.mod_nf_depth)
            )
            guarded = self.tc_depth > 0 or (self.poison_depth == 0 and depth > 0)
            hits.append(ExcludedImportHit(rel_path, lineno, target, hit, guarded))
            return True

        def visit_If(self, node: ast.If) -> None:
            if not _is_tc_test(node.test):
                self.generic_visit(node)
                return
            self.tc_depth += 1
            for stmt in node.body:
                self.visit(stmt)
            self.tc_depth -= 1
            for stmt in node.orelse:
                self.visit(stmt)

        def _visit_loop(self, node: ast.For | ast.AsyncFor | ast.While) -> None:
            if isinstance(node, ast.While):
                self.visit(node.test)
            else:
                self.visit(node.target)
                self.visit(node.iter)
            else_raises = bool(node.orelse) and _may_raise(node.orelse)
            if else_raises:
                self.poison_depth += 1
            try:
                for stmt in node.body:
                    self.visit(stmt)
            finally:
                if else_raises:
                    self.poison_depth -= 1
            for stmt in node.orelse:
                self.visit(stmt)

        def _visit_try(self, node: ast.Try | ast.TryStar) -> None:
            saved = (self.import_err_depth, self.mod_nf_depth, self.attr_err_depth)
            fin_raises = bool(node.finalbody) and _may_raise(node.finalbody)
            if fin_raises:
                self.poison_depth += 1
            try:
                self.import_err_depth = _next_depth(saved[0], _try_outcome(node, _IMPORT_ERRS))
                self.mod_nf_depth = _next_depth(saved[1], _try_outcome(node, _MOD_NF_ERRS))
                self.attr_err_depth = _next_depth(saved[2], _try_outcome(node, _ATTR_ERRS))
                for stmt in node.body:
                    self.visit(stmt)
                if fin_raises or isinstance(node, ast.TryStar):
                    self.import_err_depth = self.mod_nf_depth = self.attr_err_depth = 0
                else:
                    self.import_err_depth, self.mod_nf_depth, self.attr_err_depth = saved
                for stmt in node.handlers:
                    self.visit(stmt)
                if fin_raises:
                    self.import_err_depth = self.mod_nf_depth = self.attr_err_depth = 0
                else:
                    self.import_err_depth, self.mod_nf_depth, self.attr_err_depth = saved
                for stmt in node.orelse:
                    self.visit(stmt)
            finally:
                if fin_raises:
                    self.poison_depth -= 1
                self.import_err_depth, self.mod_nf_depth, self.attr_err_depth = saved
            for stmt in node.finalbody:
                self.visit(stmt)

        def _visit_deferred(self, node: ast.AST) -> None:
            saved = (self.import_err_depth, self.mod_nf_depth, self.attr_err_depth, self.poison_depth)
            self.import_err_depth = self.mod_nf_depth = self.attr_err_depth = self.poison_depth = 0
            try:
                self.generic_visit(node)
            finally:
                self.import_err_depth, self.mod_nf_depth, self.attr_err_depth, self.poison_depth = saved

        def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
            if node.generators:
                self.visit(node.generators[0].iter)
            saved = (self.import_err_depth, self.mod_nf_depth, self.attr_err_depth, self.poison_depth)
            self.import_err_depth = self.mod_nf_depth = self.attr_err_depth = self.poison_depth = 0
            try:
                self.visit(node.elt)
                for idx, gen in enumerate(node.generators):
                    if idx > 0:
                        self.visit(gen.iter)
                    self.visit(gen.target)
                    for cond in gen.ifs:
                        self.visit(cond)
            finally:
                self.import_err_depth, self.mod_nf_depth, self.attr_err_depth, self.poison_depth = saved

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            for child in (*node.decorator_list, *node.bases, *node.keywords):
                self.visit(child)
            tparams = getattr(node, "type_params", ())
            if tparams:
                saved = (self.import_err_depth, self.mod_nf_depth, self.attr_err_depth, self.poison_depth)
                self.import_err_depth = self.mod_nf_depth = self.attr_err_depth = self.poison_depth = 0
                try:
                    for tp in tparams:
                        self.visit(tp)
                finally:
                    self.import_err_depth, self.mod_nf_depth, self.attr_err_depth, self.poison_depth = saved
            for stmt in node.body:
                self.visit(stmt)

        visit_Try = visit_TryStar = _visit_try
        visit_For = visit_AsyncFor = visit_While = _visit_loop
        visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = visit_TypeAlias = _visit_deferred

        def visit_Import(self, node: ast.Import) -> None:
            for alias in node.names:
                self._check(node.lineno, alias.name, exc_kind="mod_nf")

        def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
            base = REACH._expand_from(mod_name, is_pkg, node.level, node.module)
            if base is None or self._check(node.lineno, base, exc_kind="mod_nf"):
                return
            for alias in node.names:
                if alias.name == "*":
                    for item in (pkg_all or {}).get(base, ()):
                        self._check(
                            node.lineno,
                            f"{base}.{item}" if base else item,
                            exc_kind="attr",
                        )
                else:
                    self._check(
                        node.lineno,
                        f"{base}.{alias.name}" if base else alias.name,
                        exc_kind="import",
                    )

        def visit_Call(self, node: ast.Call) -> None:
            self.generic_visit(node)
            fn = node.func
            imp_mod = (isinstance(fn, ast.Name) and fn.id == "import_module") or _is_qual(
                fn, "importlib", frozenset({"import_module"}),
            )
            dunder = (isinstance(fn, ast.Name) and fn.id == "__import__") or _is_qual(
                fn, "builtins", frozenset({"__import__"}),
            )
            if not (imp_mod or dunder):
                return
            kw = {k.arg: k.value for k in node.keywords if k.arg}
            arg0 = node.args[0] if node.args else kw.get("name")
            if not isinstance(arg0, ast.Constant) or not isinstance(arg0.value, str):
                return
            if not arg0.value.startswith("."):
                self._check(node.lineno, arg0.value)
            elif imp_mod:
                pkg_arg = node.args[1] if len(node.args) >= 2 else kw.get("package")
                tgt = arg0.value.lstrip(".")
                lvl = len(arg0.value) - len(tgt)
                if isinstance(pkg_arg, ast.Name) and pkg_arg.id == "__package__":
                    self._check(node.lineno, REACH._expand_from(mod_name, is_pkg, lvl, tgt) or "")
                elif isinstance(pkg_arg, ast.Constant) and isinstance(pkg_arg.value, str) and pkg_arg.value:
                    self._check(node.lineno, REACH._expand_from(pkg_arg.value, True, lvl, tgt) or "")

    _Visitor().visit(tree)
    return hits


def scan_repo_excluded_imports(repo_dir: Path) -> tuple[int, int, list[ExcludedImportHit]]:
    """Scan every shipped wheel module in repo_dir for imports of wheel-excluded modules."""
    toml_data = tomllib.loads((repo_dir / "pyproject.toml").read_text(encoding="utf-8"))
    backend = toml_data["tool"]["uv"]["build-backend"]
    pats = tuple(REACH._compile_glob(g) for g in backend.get("wheel-exclude", ()))
    pkg_name = backend.get("module-name", "recursion_core")
    core_dir = (repo_dir / backend.get("module-root", "core")).resolve()
    shipped, excl_mods, excl_pkgs, pkg_all = {}, set(), set(), {}
    for base, dirs, files in os.walk((core_dir / pkg_name).resolve()):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        rel_dir = Path(base).relative_to(core_dir).as_posix()
        if REACH.is_excluded(rel_dir, pats):
            excl_pkgs.add(rel_dir.replace("/", "."))
        for fname in sorted(files):
            if not fname.endswith(".py"):
                continue
            rel = f"{rel_dir}/{fname}"
            mod, is_pkg = REACH.path_to_module(rel)
            if REACH.is_excluded(rel, pats):
                if mod:
                    excl_mods.add(mod)
                if mod and is_pkg:
                    excl_pkgs.add(mod)
            else:
                shipped[rel] = (mod, is_pkg)
    sources = {rel: (core_dir / rel).read_text(encoding="utf-8") for rel in sorted(shipped)}
    for rel, (mod, is_pkg) in shipped.items():
        if is_pkg and mod:
            tree = ast.parse(sources[rel].replace("\r\n", "\n"), filename=rel)
            pkg_all[mod] = REACH._inspect_init(tree, mod)[0]
    hits = [
        h
        for rel, (mod, is_pkg) in sorted(shipped.items())
        for h in scan_module_excluded_imports(
            sources[rel], rel, mod, is_pkg, excl_mods, excl_pkgs, pkg_name, pats, pkg_all,
        )
    ]
    return len(shipped), len(excl_mods), hits


class WheelExcludedImportGuardTests(unittest.TestCase):
    def test_shipped_modules_guard_all_excluded_imports(self) -> None:
        shipped_n, excluded_n, hits = scan_repo_excluded_imports(REPO)
        self.assertGreaterEqual(shipped_n, 300)
        self.assertGreaterEqual(excluded_n, 100)
        self.assertEqual([h for h in hits if not h.guarded], [], f"Unguarded excluded imports: {hits}")
        guarded_pairs = {(h.source_path, h.matched_excluded) for h in hits if h.guarded}
        self.assertIn(
            ("recursion_core/plugin_host/_ring_host_bridge.py", "recursion_core.plugin_host.ring_lease"),
            guarded_pairs,
        )

    def test_negative_unguarded_and_positive_guarded_ast_cases(self) -> None:
        excl = {"recursion_core.plugin_host.ring_lease"}
        pkgs = {"recursion_core.cgroup_leaf"}
        pats = (
            REACH._compile_glob("recursion_core/plugin_host/ring_lease.py"),
            REACH._compile_glob("recursion_core/cgroup_leaf"),
        )

        def _try(tail: str) -> str:
            return f"try:\n    from . import ring_lease\n{tail}\n"

        imp_stmt = "from . import ring_lease\n"
        cases = [
            (False, "top_level", "import recursion_core.plugin_host.ring_lease\n"),
            (False, "func_rel", f"def f():\n    {imp_stmt}"),
            (False, "excl_pkg", "from recursion_core.cgroup_leaf import leaf\n"),
            (False, "wrong_exc", _try("except ValueError:\n    pass")),
            (False, "reraise", _try("except ImportError:\n    raise")),
            (False, "reraise_from", _try("except ImportError as e:\n    raise RuntimeError() from e")),
            (False, "exc_reraise", _try("except Exception:\n    raise")),
            (False, "reraise_shadow", _try("except ImportError:\n    raise\nexcept Exception:\n    x = 1")),
            (
                False,
                "if_both_raise",
                _try("except ImportError:\n    if flag:\n        raise ValueError()\n    else:\n        raise"),
            ),
            (
                False,
                "finally_raise",
                _try("except ImportError:\n    try:\n        cleanup()\n    finally:\n        raise"),
            ),
            (False, "try_else", f"try:\n    pass\nexcept ImportError:\n    pass\nelse:\n    {imp_stmt}"),
            (False, "try_fin", f"try:\n    pass\nexcept ImportError:\n    pass\nfinally:\n    {imp_stmt}"),
            (False, "exc_body", f"try:\n    pass\nexcept ImportError:\n    {imp_stmt}"),
            (False, "def_in_try", f"try:\n    def f():\n        {imp_stmt}except ImportError:\n    pass\n"),
            (False, "tc_else", f"if TYPE_CHECKING:\n    pass\nelse:\n    {imp_stmt}"),
            (
                False,
                "imp_abs",
                "import importlib\nimportlib.import_module('recursion_core.plugin_host.ring_lease')\n",
            ),
            (
                False,
                "imp_rel_kw",
                "from importlib import import_module\nimport_module('.ring_lease', package=__package__)\n",
            ),
            (False, "dunder", "__import__('recursion_core.plugin_host.ring_lease')\n"),
            (True, "imp_err", _try("except ImportError:\n    ring_lease = None")),
            (False, "from_alias_mod_nf", _try("except ModuleNotFoundError:\n    pass")),
            (
                False,
                "from_abs_alias_mod_nf",
                "try:\n    from recursion_core.plugin_host import ring_lease\nexcept ModuleNotFoundError:\n    pass\n",
            ),
            (
                True,
                "from_alias_mnf_reraise_then_imp",
                _try("except ModuleNotFoundError:\n    raise\nexcept ImportError:\n    ring_lease = None"),
            ),
            (
                True,
                "import_stmt_mod_nf",
                "try:\n    import recursion_core.plugin_host.ring_lease\nexcept ModuleNotFoundError:\n    pass\n",
            ),
            (
                True,
                "from_submod_mod_nf",
                "try:\n    from .ring_lease import X\nexcept ModuleNotFoundError:\n    pass\n",
            ),
            (
                True,
                "from_excl_pkg_mod_nf",
                "try:\n    from recursion_core.cgroup_leaf import leaf\nexcept ModuleNotFoundError:\n    pass\n",
            ),
            (
                False,
                "from_submod_mnf_reraise_then_imp",
                "try:\n    from .ring_lease import X\nexcept ModuleNotFoundError:\n    raise\nexcept ImportError:\n    pass\n",
            ),
            (
                True,
                "nested_outer_imp_inner_mnf",
                "try:\n    try:\n        from . import ring_lease\n    except ModuleNotFoundError:\n        pass\n"
                "except ImportError:\n    ring_lease = None\n",
            ),
            (True, "tuple_bi", _try("except (OSError, builtins.ImportError):\n    pass")),
            (True, "try_star", _try("except* ImportError:\n    pass")),
            (
                False,
                "cond_ret_may_raise",
                f"def f():\n    try:\n        {imp_stmt}"
                "    except ImportError:\n        if ok:\n            return None\n        raise\n",
            ),
            (
                True,
                "cond_ret_swallow",
                f"def f():\n    try:\n        {imp_stmt}"
                "    except ImportError:\n        if ok:\n            return None\n        return 0\n",
            ),
            (True, "tc", f"if TYPE_CHECKING:\n    {imp_stmt}"),
            (True, "typing_tc", f"if typing.TYPE_CHECKING:\n    def f():\n        {imp_stmt}"),
        ]
        for expected, label, src in cases:
            with self.subTest(case=label):
                hits = scan_module_excluded_imports(
                    src, "recursion_core/plugin_host/s.py", "recursion_core.plugin_host.s",
                    False, excl, pkgs, "recursion_core", pats,
                )
                self.assertEqual([h.guarded for h in hits], [expected], (label, hits))

    def test_wildcard_all_imports_require_attribute_error_guard_and_restore_sys_modules(self) -> None:
        excl = {"recursion_core.plugin_host.ring_lease"}
        pkgs = {"recursion_core.cgroup_leaf"}
        pats = (
            REACH._compile_glob("recursion_core/plugin_host/ring_lease.py"),
            REACH._compile_glob("recursion_core/cgroup_leaf"),
        )
        pkg_all = {"recursion_core.plugin_host": ("ring_lease",)}
        def _wrap(stmt: str, tail: str) -> str:
            return f"try:\n    {stmt}\n{tail}\n"

        def _nest(stmt: str, inner: str, outer: str = "except AttributeError:\n    pass") -> str:
            indented = "\n".join(f"    {ln}" for ln in inner.splitlines())
            return f"try:\n    try:\n        {stmt}\n{indented}\n{outer}\n"

        abs_s = "from recursion_core.plugin_host import *"
        rel_s = "from . import *"
        ast_cases = [
            (False, "abs_star_unguarded", f"{abs_s}\n"),
            (False, "rel_star_unguarded", f"{rel_s}\n"),
            (False, "abs_star_imp_only", _wrap(abs_s, "except ImportError:\n    pass")),
            (False, "rel_star_imp_only", _wrap(rel_s, "except ImportError:\n    pass")),
            (False, "abs_star_mnf_then_imp", _wrap(abs_s, "except ModuleNotFoundError:\n    raise\nexcept ImportError:\n    pass")),
            (False, "rel_star_mnf_then_imp", _wrap(rel_s, "except ModuleNotFoundError:\n    raise\nexcept ImportError:\n    pass")),
            (False, "abs_star_attr_shadow", _wrap(abs_s, "except AttributeError:\n    raise\nexcept Exception:\n    pass")),
            (False, "rel_star_trystar_imp", _wrap(rel_s, "except* ImportError:\n    pass")),
            (False, "rel_star_deferred_def", _wrap("def f():\n        from . import *", "except AttributeError:\n    pass")),
            (True, "abs_star_attr", _wrap(abs_s, "except AttributeError:\n    pass")),
            (True, "rel_star_attr", _wrap(rel_s, "except AttributeError:\n    pass")),
            (True, "abs_star_bi_attr", _wrap(abs_s, "except builtins.AttributeError:\n    pass")),
            (True, "rel_star_imp_then_attr", _wrap(rel_s, "except ImportError:\n    raise\nexcept AttributeError:\n    pass")),
            (True, "abs_star_mnf_then_exc", _wrap(abs_s, "except ModuleNotFoundError:\n    raise\nexcept Exception:\n    pass")),
            (True, "rel_star_exc", _wrap(rel_s, "except Exception:\n    pass")),
            (True, "rel_star_bare", _wrap(rel_s, "except:\n    pass")),
            (True, "rel_star_trystar_attr", _wrap(rel_s, "except* AttributeError:\n    pass")),
            (True, "excl_pkg_star_mod_nf", _wrap("from recursion_core.cgroup_leaf import *", "except ModuleNotFoundError:\n    pass")),
            (False, "nested_abs_star_xlate", _nest(abs_s, "except AttributeError as e:\n    raise ImportError('no') from e")),
            (False, "nested_rel_star_xlate", _nest(rel_s, "except AttributeError as e:\n    raise ImportError('no') from e")),
            (False, "nested_abs_star_trystar", _nest(abs_s, "except* AttributeError:\n    raise")),
            (False, "nested_rel_star_trystar", _nest(rel_s, "except* AttributeError:\n    raise")),
            (True, "nested_rel_star_bare_reraise", _nest(rel_s, "except AttributeError:\n    raise")),
            (False, "nested_alias_xlate", _nest("from . import ring_lease", "except ImportError as e:\n    raise RuntimeError() from e", "except ImportError:\n    pass")),
            (False, "nested_alias_trystar", _nest("from . import ring_lease", "except* ImportError:\n    raise", "except ImportError:\n    pass")),
            (False, "nested_mnf_xlate", _nest("import recursion_core.plugin_host.ring_lease", "except ModuleNotFoundError as e:\n    raise RuntimeError() from e", "except ModuleNotFoundError:\n    pass")),
            (False, "nested_mnf_trystar", _nest("import recursion_core.plugin_host.ring_lease", "except* ModuleNotFoundError:\n    raise", "except ModuleNotFoundError:\n    pass")),
            (False, "nested_star_fin_raises", _nest(rel_s, "except AttributeError:\n    pass\nfinally:\n    raise RuntimeError()")),
            (False, "nested_star_try_fin_raise", _nest(rel_s, "except AttributeError as e:\n    try:\n        {}[e.name]\n    finally:\n        raise")),
            (False, "nested_star_classdef_raise", _nest(rel_s, "except AttributeError:\n    class F:\n        raise RuntimeError()\n    raise")),
            (False, "nested_trystar_inner_try", _nest(rel_s, "except* AttributeError:\n    try:\n        raise\n    except AttributeError:\n        pass")),
            (False, "star_inner_try_keyerr", _wrap(rel_s, "except AttributeError:\n    try:\n        raise\n    except KeyError:\n        pass")),
            (False, "star_for_raise", _wrap(rel_s, "except AttributeError:\n    for _ in (1,):\n        raise")),
            (False, "star_fin_try_keyerr", _wrap(rel_s, "except AttributeError:\n    pass\nfinally:\n    try:\n        raise RuntimeError()\n    except KeyError:\n        pass")),
            (False, "star_for_else_raise", _wrap(rel_s, "except AttributeError:\n    for _ in (1,):\n        pass\n    else:\n        raise RuntimeError()")),
            (False, "trystar_eg_before", _wrap(rel_s, "except* ExceptionGroup:\n    pass\nexcept* AttributeError:\n    pass")),
            (False, "trystar_beg_after", _wrap(rel_s, "except* AttributeError:\n    pass\nexcept* (ValueError, builtins.BaseExceptionGroup):\n    pass")),
            (False, "genexpr_lazy_if", _wrap("g = (x for x in (1,) if __import__('recursion_core.plugin_host.ring_lease'))", "except ModuleNotFoundError:\n    pass")),
            (False, "genexpr_lazy_inner_iter", _wrap("g = (y for _ in (1,) for y in __import__('recursion_core.plugin_host.ring_lease'))", "except ModuleNotFoundError:\n    pass")),
            (True, "genexpr_eager_outer_iter", _wrap("g = (x for x in __import__('recursion_core.plugin_host.ring_lease'))", "except ModuleNotFoundError:\n    pass")),
            (False, "rethrow_def_default_yield", "def outer():\n" + "\n".join("    " + ln for ln in _nest("import recursion_core.plugin_host.ring_lease", "except ModuleNotFoundError:\n    def inner(x=(yield 1)):\n        pass\n    raise", "except ModuleNotFoundError:\n    pass").splitlines()) + "\n"),
            (False, "rethrow_lambda_default_yield", "def outer():\n" + "\n".join("    " + ln for ln in _nest("import recursion_core.plugin_host.ring_lease", "except ModuleNotFoundError:\n    f = lambda x=(yield 1): None\n    raise", "except ModuleNotFoundError:\n    pass").splitlines()) + "\n"),
            (True, "rethrow_def_body_yield", "def outer():\n" + "\n".join("    " + ln for ln in _nest("import recursion_core.plugin_host.ring_lease", "except ModuleNotFoundError:\n    def inner():\n        yield 1\n    raise", "except ModuleNotFoundError:\n    pass").splitlines()) + "\n"),
        ]
        for expected, label, src in ast_cases:
            with self.subTest(case=label):
                hits = scan_module_excluded_imports(
                    src, "recursion_core/plugin_host/s.py", "recursion_core.plugin_host.s",
                    False, excl, pkgs, "recursion_core", pats, pkg_all,
                )
                self.assertEqual([h.guarded for h in hits], [expected], (label, hits))

        # CPython runtime parity for wildcard __all__ exports + sys.modules restoration check.
        pyproject = (
            "[tool.uv.build-backend]\n"
            'module-root = "core"\n'
            'module-name = "demo_pkg"\n'
            'wheel-exclude = ["demo_pkg/staged.py"]\n'
        )
        d_abs = "from demo_pkg import *"
        runtime_star_cases = [
            (False, AttributeError, _wrap(d_abs, "except ImportError:\n    pass")),
            (False, AttributeError, _wrap(rel_s, "except ImportError:\n    pass")),
            (False, AttributeError, _wrap(d_abs, "except ModuleNotFoundError:\n    raise\nexcept ImportError:\n    pass")),
            (False, AttributeError, _wrap(rel_s, "except AttributeError:\n    raise\nexcept Exception:\n    pass")),
            (True, None, _wrap(d_abs, "except AttributeError:\n    pass")),
            (True, None, _wrap(rel_s, "except AttributeError:\n    pass")),
            (True, None, _wrap(rel_s, "except ImportError:\n    raise\nexcept AttributeError:\n    pass")),
            (True, None, _wrap(d_abs, "except Exception:\n    pass")),
            (False, ImportError, _nest(d_abs, "except AttributeError as e:\n    raise ImportError('no') from e")),
            (False, ImportError, _nest(rel_s, "except AttributeError as e:\n    raise ImportError('no') from e")),
            (False, ExceptionGroup, _nest(d_abs, "except* AttributeError:\n    raise")),
            (False, ExceptionGroup, _nest(rel_s, "except* AttributeError:\n    raise")),
            (True, None, _nest(rel_s, "except AttributeError:\n    raise")),
            (False, RuntimeError, _nest("from . import staged", "except ImportError as e:\n    raise RuntimeError() from e", "except ImportError:\n    pass")),
            (False, ExceptionGroup, _nest("import demo_pkg.staged", "except* ModuleNotFoundError:\n    raise", "except ModuleNotFoundError:\n    pass")),
            (False, KeyError, _nest(rel_s, "except AttributeError as e:\n    try:\n        {}[e.name]\n    finally:\n        raise")),
            (False, RuntimeError, _nest(rel_s, "except AttributeError:\n    class F:\n        raise RuntimeError()\n    raise")),
            (False, ExceptionGroup, _nest(rel_s, "except* AttributeError:\n    try:\n        raise\n    except AttributeError:\n        pass")),
            (False, AttributeError, _wrap(rel_s, "except AttributeError:\n    try:\n        raise\n    except KeyError:\n        pass")),
            (False, AttributeError, _wrap(rel_s, "except AttributeError:\n    for _ in (1,):\n        raise")),
            (False, RuntimeError, _wrap(rel_s, "except AttributeError:\n    pass\nfinally:\n    try:\n        raise RuntimeError()\n    except KeyError:\n        pass")),
            (False, RuntimeError, _wrap(rel_s, "except AttributeError:\n    for _ in (1,):\n        pass\n    else:\n        raise RuntimeError()")),
            (True, None, _wrap(rel_s, "except AttributeError:\n    class F:\n        def run(self):\n            raise RuntimeError()")),
            (False, ExceptionGroup, _nest("raise ExceptionGroup('b', [ValueError(), KeyError()])", "except* ValueError:\n    from . import *\nexcept* KeyError:\n    from . import *")),
            (False, TypeError, _wrap(rel_s, "except* ExceptionGroup:\n    pass\nexcept* AttributeError:\n    pass")),
            (False, TypeError, "import builtins\n" + _wrap(rel_s, "except* AttributeError:\n    pass\nexcept* (ValueError, builtins.BaseExceptionGroup):\n    pass")),
            (False, TypeError, _wrap(rel_s, "except ((ValueError,),):\n    pass\nexcept AttributeError:\n    pass")),
            (False, ModuleNotFoundError, "try:\n    g = (__import__('demo_pkg.staged') for _ in (1,))\nexcept ImportError:\n    pass\nfor _ in g:\n    pass\n"),
            (True, None, "try:\n    g = (x for x in __import__('demo_pkg.staged'))\nexcept ModuleNotFoundError:\n    pass\n"),
            (False, RuntimeError, "for _ in (1,):\n    try:\n        from . import *\n    except AttributeError:\n        continue\n    else:\n        break\nelse:\n    raise RuntimeError()\n"),
            (False, RuntimeError, "for _ in (1,):\n    try:\n        from . import *\n    except AttributeError:\n        pass\n    else:\n        break\nelse:\n    raise RuntimeError()\n"),
            (True, None, "for _ in (1,):\n    try:\n        from . import *\n    except AttributeError:\n        continue\n    else:\n        break\nelse:\n    pass\n"),
            (False, RuntimeError, "try:\n    try:\n        from . import *\n    except AttributeError:\n        pass\nfinally:\n    raise RuntimeError()\n"),
            (False, TypeError, _wrap(rel_s, "except* AttributeError:\n    pass\nexcept* ValueError | KeyError:\n    pass")),
            (False, TypeError, _wrap(rel_s, "except* AttributeError:\n    pass\nexcept* -1:\n    pass")),
            (False, TypeError, _wrap(rel_s, "except* AttributeError:\n    pass\nexcept* (*[ExceptionGroup],):\n    pass")),
            (True, None, _wrap(rel_s, "except* AttributeError:\n    pass\nexcept* (ValueError, KeyError):\n    pass")),
            (False, TypeError, _wrap(rel_s, "except AttributeError:\n    try:\n        raise\n    except None:\n        pass\n    except:\n        pass")),
            (False, TypeError, _wrap(rel_s, "except AttributeError:\n    try:\n        raise\n    except ((KeyError,),):\n        pass\n    except:\n        pass")),
            (False, TypeError, _wrap(rel_s, "except AttributeError:\n    pass\nfinally:\n    try:\n        raise RuntimeError()\n    except None:\n        pass\n    except:\n        pass")),
            (True, None, _wrap(rel_s, "except AttributeError:\n    try:\n        raise\n    except KeyError:\n        pass\n    except:\n        pass")),
        ]
        sentinel = object()
        had_demo = "demo_pkg" in sys.modules
        orig_demo = sys.modules.get("demo_pkg")
        sys.modules["demo_pkg"] = sentinel  # type: ignore[assignment]
        try:
            with tempfile.TemporaryDirectory(prefix="rc-star-") as tmp:
                root = Path(tmp)
                pkg = root / "core" / "demo_pkg"
                pkg.mkdir(parents=True)
                (root / "pyproject.toml").write_text(pyproject, encoding="ascii")
                (pkg / "__init__.py").write_text('__all__ = ["staged"]\n', encoding="ascii")
                (pkg / "staged.py").write_text("V = 1\n", encoding="ascii")
                wheel_root = root / "wheel_site"
                wheel_pkg = wheel_root / "demo_pkg"
                wheel_pkg.mkdir(parents=True)
                (wheel_pkg / "__init__.py").write_text('__all__ = ["staged"]\n', encoding="ascii")
                for idx, (expected_ok, expected_exc, code) in enumerate(runtime_star_cases):
                    with self.subTest(case=idx, expected_ok=expected_ok, expected_exc=expected_exc):
                        (pkg / "live.py").write_text(code, encoding="ascii")
                        found = scan_repo_excluded_imports(root)[2]
                        self.assertTrue(found, (idx, code))
                        self.assertEqual([h.guarded for h in found], [expected_ok] * len(found))
                        (wheel_pkg / "live.py").write_text(code, encoding="ascii")
                        self._run_isolated_import(wheel_root, "demo_pkg", "demo_pkg.live", expected_ok, expected_exc)
            self.assertIs(sys.modules.get("demo_pkg"), sentinel)
        finally:
            if had_demo:
                sys.modules["demo_pkg"] = orig_demo  # type: ignore[assignment]
            else:
                sys.modules.pop("demo_pkg", None)

    def _run_isolated_import(
        self, wheel_root: Path, pkg_name: str, mod_name: str,
        expected_ok: bool, expected_exc: type[BaseException] | None,
    ) -> None:
        prefix = pkg_name + "."
        saved = {k: v for k, v in sys.modules.items() if k == pkg_name or k.startswith(prefix)}
        for mod_k in saved:
            sys.modules.pop(mod_k, None)
        sys.path.insert(0, str(wheel_root))
        try:
            importlib.invalidate_caches()
            if expected_ok:
                importlib.import_module(mod_name)
            else:
                assert expected_exc is not None
                with self.assertRaises(expected_exc) as ctx:
                    importlib.import_module(mod_name)
                self.assertIs(type(ctx.exception), expected_exc)
        finally:
            sys.path.remove(str(wheel_root))
            for mod_k in [k for k in sys.modules if k == pkg_name or k.startswith(prefix)]:
                sys.modules.pop(mod_k, None)
            sys.modules.update(saved)

    def test_mini_repo_fault_injection_and_ci_gate_accounting(self) -> None:
        pyproject = (
            "[tool.uv.build-backend]\n"
            'module-root = "core"\n'
            'module-name = "demo_pkg"\n'
            'wheel-exclude = ["demo_pkg/staged.py"]\n'
        )
        with tempfile.TemporaryDirectory(prefix="rc-excl-") as tmp:
            root = Path(tmp)
            pkg = root / "core" / "demo_pkg"
            pkg.mkdir(parents=True)
            (root / "pyproject.toml").write_text(pyproject, encoding="ascii")
            (pkg / "__init__.py").write_text("", encoding="ascii")
            (pkg / "staged.py").write_text("V = 1\n", encoding="ascii")
            (pkg / "live.py").write_text(
                "try:\n    from . import staged\nexcept ImportError:\n    staged = None\n",
                encoding="ascii",
            )
            s_n, e_n, hits = scan_repo_excluded_imports(root)
            self.assertEqual(((s_n, e_n), [h.guarded for h in hits]), ((2, 1), [True]))
            (pkg / "live.py").write_text("from . import staged\n", encoding="ascii")
            self.assertEqual([h.guarded for h in scan_repo_excluded_imports(root)[2]], [False])
            # Runtime import parity: wheel excludes staged.py while keeping demo_pkg.
            runtime_cases = [
                (False, ImportError, "try:\n    from . import staged\nexcept ModuleNotFoundError:\n    staged = None\n"),
                (True, None, "try:\n    from . import staged\nexcept ImportError:\n    staged = None\n"),
                (
                    True,
                    None,
                    "try:\n    from . import staged\nexcept ModuleNotFoundError:\n    raise\nexcept ImportError:\n    staged = None\n",
                ),
                (True, None, "try:\n    from .staged import V\nexcept ModuleNotFoundError:\n    V = None\n"),
                (
                    False,
                    ModuleNotFoundError,
                    "try:\n    from .staged import V\nexcept ModuleNotFoundError:\n    raise\nexcept ImportError:\n    V = None\n",
                ),
                (True, None, "try:\n    import demo_pkg.staged\nexcept ModuleNotFoundError:\n    pass\n"),
            ]
            wheel_root = root / "wheel_site"
            wheel_pkg = wheel_root / "demo_pkg"
            wheel_pkg.mkdir(parents=True)
            (wheel_pkg / "__init__.py").write_text("", encoding="ascii")
            for expected_ok, expected_exc, code in runtime_cases:
                with self.subTest(runtime_code=code.splitlines()[1].strip(), expected_ok=expected_ok):
                    (pkg / "live.py").write_text(code, encoding="ascii")
                    self.assertEqual([h.guarded for h in scan_repo_excluded_imports(root)[2]], [expected_ok])
                    (wheel_pkg / "live.py").write_text(code, encoding="ascii")
                    self._run_isolated_import(wheel_root, "demo_pkg", "demo_pkg.live", expected_ok, expected_exc)
        self.assertIn("tools/test_wheel_excluded_import_guard.py", CI_GATE.assert_tests_accounted(REPO))


if __name__ == "__main__":
    unittest.main()
