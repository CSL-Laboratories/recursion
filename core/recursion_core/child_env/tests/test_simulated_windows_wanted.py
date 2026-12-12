"""Regression tests for parent-hoisted ``_wanted_modules`` in ``test_simulated_windows``."""

from __future__ import annotations

import ast
import concurrent.futures
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.child_env.tests import test_simulated_windows as sim


class SimulatedWindowsWantedModulesTests(unittest.TestCase):
    def test_statement_walk_matches_full_ast_walk_across_all_core_files(self) -> None:
        expected: set[str] = set()
        for path in sim.CORE.glob("recursion_core/**/*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    expected.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                    expected.add(node.module)
        want = tuple(sorted(name for name in expected if name.split(".")[0] != "recursion_core"))
        self.assertEqual(sim._wanted_modules(), want)

    def test_statement_walk_finds_imports_in_every_nested_compound_block(self) -> None:
        sample = """
import mod_top
def f():
    import mod_def
    if True:
        from mod_if import x
    else:
        import mod_else
    try:
        import mod_try
    except Exception:
        import mod_except
    else:
        import mod_try_else
    finally:
        import mod_finally
    for _ in ():
        import mod_for
    else:
        import mod_for_else
    while False:
        import mod_while
    else:
        import mod_while_else
    with ctx():
        import mod_with
    match 1:
        case 1:
            import mod_match
class C:
    import mod_class
async def af():
    async for _ in a:
        import mod_afor
    async with b:
        import mod_awith
from . import relative_ignored
"""
        with tempfile.TemporaryDirectory(prefix="simwin-ast-") as td:
            p = Path(td) / "sample.py"
            p.write_text(sample, encoding="utf-8")
            got = sim._file_imports(p)
        want = {
            "mod_top", "mod_def", "mod_if", "mod_else", "mod_try", "mod_except",
            "mod_try_else", "mod_finally", "mod_for", "mod_for_else", "mod_while",
            "mod_while_else", "mod_with", "mod_match", "mod_class", "mod_afor", "mod_awith",
        }
        self.assertEqual(got, want)

    def test_wanted_modules_is_computed_once_under_concurrent_threads(self) -> None:
        calls = []
        real = sim._file_imports

        def counted(path: Path) -> set[str]:
            calls.append(path)
            return real(path)

        with tempfile.TemporaryDirectory(prefix="simwin-cache-") as td:
            pkg = Path(td) / "recursion_core" / "sample"
            pkg.mkdir(parents=True)
            (pkg / "a.py").write_text("import json\nfrom recursion_core import x\n", encoding="utf-8")
            (pkg / "b.py").write_text("import math\nfrom collections import deque\n", encoding="utf-8")
            saved_cache = sim._WANTED_CACHE
            try:
                sim._WANTED_CACHE = None
                with (
                    mock.patch.object(sim, "CORE", Path(td)),
                    mock.patch.object(sim, "_file_imports", side_effect=counted),
                ):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                        results = list(pool.map(lambda _: sim._wanted_modules_json(), range(16)))
                    self.assertEqual(sim._wanted_modules(), ("collections", "json", "math"))
                self.assertEqual(len(set(results)), 1)
                self.assertEqual(json.loads(results[0]), ["collections", "json", "math"])
                self.assertEqual(len(calls), 2)
            finally:
                sim._WANTED_CACHE = saved_cache

    def test_simulate_passes_precomputed_wanted_env_to_child(self) -> None:
        captured: dict[str, object] = {}

        def fake_run(argv, *, env=None, **kwargs):
            captured["argv"] = argv
            captured["env"] = dict(env or {})
            return mock.Mock(returncode=0, stdout=f"\n{sim._MARK}{json.dumps({'ok': True})}\n", stderr="")

        with mock.patch.object(sim.subprocess, "run", side_effect=fake_run):
            out = sim.simulate("--probe")
        self.assertEqual(out, {"ok": True})
        child_env = captured["env"]
        assert isinstance(child_env, dict)
        self.assertIn(sim._WANTED_ENV, child_env)
        self.assertEqual(json.loads(child_env[sim._WANTED_ENV]), list(sim._wanted_modules()))


if __name__ == "__main__":
    unittest.main()
