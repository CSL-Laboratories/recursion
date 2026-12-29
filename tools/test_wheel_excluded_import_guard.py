#!/usr/bin/env python3
"""Static AST guard: shipped wheel modules must guard imports of wheel-excluded modules.

Reads [tool.uv.build-backend] wheel-exclude from pyproject.toml and verifies every import of a
wheel-excluded module from a shipped module sits inside a non-raising ImportError try-block or
TYPE_CHECKING guard. Dynamic-import scanning is best-effort: it resolves direct
importlib.import_module, import_module, __import__, and builtins.__import__ calls with literal
targets (plus __package__ or literal package=); aliased bindings, __import__ with non-zero
level/fromlist, __spec__.parent, and indirect lazy-export tables are outside static coverage.
"""

from __future__ import annotations

import ast
import importlib.util
import os
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import NamedTuple

REPO = Path(__file__).resolve().parents[1]
_IMPORT_ERRS = frozenset({"ImportError", "ModuleNotFoundError", "Exception", "BaseException"})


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


def _handler_matches_import_error(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    items = handler.type.elts if isinstance(handler.type, ast.Tuple) else (handler.type,)
    return any(
        (isinstance(e, ast.Name) and e.id in _IMPORT_ERRS) or _is_qual(e, "builtins", _IMPORT_ERRS)
        for e in items
    )


def _flow(stmts: list[ast.stmt]) -> tuple[bool, bool, bool]:
    """Return (can_fallthrough, can_loop_jump, can_return) for a statement sequence."""
    can_fall, can_jump, can_ret = True, False, False
    for stmt in stmts:
        if not can_fall:
            break
        if isinstance(stmt, ast.Raise):
            s_fall, s_jump, s_ret = False, False, False
        elif isinstance(stmt, ast.Return):
            s_fall, s_jump, s_ret = False, False, True
        elif isinstance(stmt, (ast.Break, ast.Continue)):
            s_fall, s_jump, s_ret = False, True, False
        elif isinstance(stmt, ast.If):
            (bf, bj, br), (ef, ej, er) = _flow(stmt.body), _flow(stmt.orelse)
            s_fall, s_jump, s_ret = bf or ef, bj or ej, br or er
        elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            (_, _, br), (_, ej, er) = _flow(stmt.body), _flow(stmt.orelse)
            s_fall, s_jump, s_ret = True, ej, br or er
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            s_fall, s_jump, s_ret = _flow(stmt.body)
        elif isinstance(stmt, ast.Match):
            has_def = any(
                c.guard is None and isinstance(c.pattern, ast.MatchAs) and c.pattern.pattern is None
                for c in stmt.cases
            )
            flows = [_flow(c.body) for c in stmt.cases]
            s_fall = (not has_def) or any(f for f, _, _ in flows)
            s_jump = any(j for _, j, _ in flows)
            s_ret = any(r for _, _, r in flows)
        elif isinstance(stmt, (ast.Try, ast.TryStar)):
            ff, fj, fr = _flow(stmt.finalbody)
            if not ff:
                s_fall, s_jump, s_ret = False, fj, fr
            else:
                tf, tj, tr = _flow(stmt.body)
                of, oj, or_ = _flow(stmt.orelse) if tf else (False, False, False)
                hf = [_flow(h.body) for h in stmt.handlers]
                s_fall = of or any(f for f, _, _ in hf)
                s_jump = tj or oj or fj or any(j for _, j, _ in hf)
                s_ret = tr or or_ or fr or any(r for _, _, r in hf)
        else:
            s_fall, s_jump, s_ret = True, False, False
        can_jump = can_jump or s_jump
        can_ret = can_ret or s_ret
        can_fall = s_fall
    return can_fall, can_jump, can_ret


def _catches_import_error(node: ast.Try | ast.TryStar) -> bool:
    for handler in node.handlers:
        if _handler_matches_import_error(handler):
            return any(_flow(handler.body))
    return False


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
            self.try_depth = 0

        def _check(self, lineno: int, target: str) -> bool:
            hit = _match_excluded(target, excl_mods, excl_pkgs, pkg, pats)
            if hit is None:
                return False
            guarded = self.tc_depth > 0 or self.try_depth > 0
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

        def _visit_try(self, node: ast.Try | ast.TryStar) -> None:
            guard = 1 if _catches_import_error(node) else 0
            self.try_depth += guard
            for stmt in node.body:
                self.visit(stmt)
            self.try_depth -= guard
            for stmt in (*node.handlers, *node.orelse, *node.finalbody):
                self.visit(stmt)

        def _visit_deferred(self, node: ast.AST) -> None:
            saved, self.try_depth = self.try_depth, 0
            try:
                self.generic_visit(node)
            finally:
                self.try_depth = saved

        visit_Try = visit_TryStar = _visit_try
        visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = _visit_deferred

        def visit_Import(self, node: ast.Import) -> None:
            for alias in node.names:
                self._check(node.lineno, alias.name)

        def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
            base = REACH._expand_from(mod_name, is_pkg, node.level, node.module)
            if base is None or self._check(node.lineno, base):
                return
            for alias in node.names:
                items = (pkg_all or {}).get(base, ()) if alias.name == "*" else (alias.name,)
                for item in items:
                    self._check(node.lineno, f"{base}.{item}" if base else item)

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
            (True, "mod_nf", _try("except ModuleNotFoundError:\n    pass")),
            (True, "tuple_bi", _try("except (OSError, builtins.ImportError):\n    pass")),
            (True, "try_star", _try("except* ImportError:\n    pass")),
            (
                True,
                "cond_ret",
                f"def f():\n    try:\n        {imp_stmt}"
                "    except ImportError:\n        if ok:\n            return None\n        raise\n",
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
        self.assertIn("tools/test_wheel_excluded_import_guard.py", CI_GATE.assert_tests_accounted(REPO))


if __name__ == "__main__":
    unittest.main()
