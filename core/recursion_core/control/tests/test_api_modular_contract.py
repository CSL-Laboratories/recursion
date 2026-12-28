"""Structural and compatibility contract for the modular ``recursion_core.control.api`` split."""

from __future__ import annotations

import ast
import importlib
import inspect
import json
import os
import pathlib
import runpy
import subprocess
import sys
import types
import unittest
from unittest import mock

from recursion_core import control
from recursion_core.control import api
from recursion_core.control.api import ControlAPI
from recursion_core.control.registry import EMPTY, InMemoryRunRegistry, StaleGeneration

CONTROL_DIR = pathlib.Path(os.path.abspath(__file__)).parents[1]
CORE_DIR = CONTROL_DIR.parents[1]
SPLIT_FILES = ("api.py", "_api_cgroup.py", "_api_stop.py")
LEAF_MODULES = {
    "recursion_core.control._api_cgroup",
    "recursion_core.control._api_stop",
}
SPLIT_MODULES = LEAF_MODULES | {"recursion_core.control.api"}
MAX_SPLIT_LOC = 550

EXPECTED_API_SYMBOLS = (
    "STARTED",
    "OK",
    "STOPPED",
    "PENDING",
    "RUN_UNKNOWN",
    "REQUEST_INVALID",
    "START_FAILED",
    "METHOD_UNKNOWN",
    "START_UNCONFIRMED",
    "REGISTRY_UNAVAILABLE",
    "CODES",
    "SUCCESS_CODES",
    "_PENDING_REASON",
    "LIST_LIMIT_MAX",
    "STALE_RETRIES",
    "_RUN_ID",
    "_UNIT",
    "_SUPERVISED_SLICE",
    "Starter",
    "_RegistryError",
    "ArgumentError",
    "ARGUMENTS_INVALID",
    "_FIELDS",
    "_text",
    "control_params",
    "_new_run_id",
    "ControlAPI",
    "_start_lock_key",
    "_run_lock_key",
    "os",
    "errno",
    "Path",
    "re",
    "stat",
)


def _imported_control_targets(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                pkg_base = "recursion_core.control"
                base = f"{pkg_base}.{base}" if base else pkg_base
            if base:
                found.add(base)
                for alias in node.names:
                    found.add(f"{base}.{alias.name}")
    return found


def _fresh_json(code: str) -> dict:
    script = f"import json, sys\nsys.path.insert(0, {str(CORE_DIR)!r})\n{code}\n"
    done = subprocess.run(
        [sys.executable, "-S", "-B", "-c", script],
        capture_output=True,
        text=True,
        cwd=str(CORE_DIR),
        timeout=120,
    )
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout.strip().splitlines()[-1])


class _NoopKill:
    def __init__(self, answer: str = EMPTY, cgroup_root: str | None = None) -> None:
        self._answer = answer
        self.cgroup_root = cgroup_root

    def request_stop(self, cgroup: str) -> None:
        return None

    def confirm(self, cgroup: str, timeout_s: float) -> str:
        return self._answer


class _AlwaysStalePutRegistry(InMemoryRunRegistry):
    def __init__(self) -> None:
        super().__init__()
        self.stale_puts = 0

    def put(self, rec: dict) -> dict:
        if rec.get("state") == "stopped":
            self.stale_puts += 1
            gen = rec.get("generation")
            raise StaleGeneration(rec["run_id"], gen, (gen or 0) + 1)
        return super().put(rec)


class ControlApiModularContractTests(unittest.TestCase):
    def test_split_modules_are_ascii_and_within_line_budget(self) -> None:
        for filename in SPLIT_FILES:
            raw = (CONTROL_DIR / filename).read_bytes()
            with self.subTest(file=filename):
                text = raw.decode("ascii")
                self.assertLessEqual(len(text.splitlines()), MAX_SPLIT_LOC)

    def test_split_import_graph_is_a_three_file_acyclic_dag(self) -> None:
        edges: dict[str, set[str]] = {}
        for filename in SPLIT_FILES:
            mod = f"recursion_core.control.{filename[:-3]}"
            targets = _imported_control_targets(CONTROL_DIR / filename)
            edges[mod] = {t for t in targets if t in SPLIT_MODULES}

        self.assertEqual(edges["recursion_core.control.api"], LEAF_MODULES)
        self.assertEqual(edges["recursion_core.control._api_cgroup"], set())
        self.assertEqual(edges["recursion_core.control._api_stop"], set())

        indegree = {node: 0 for node in edges}
        for targets in edges.values():
            for target in targets:
                indegree[target] += 1
        ready = sorted(node for node, deg in indegree.items() if deg == 0)
        order: list[str] = []
        while ready:
            node = ready.pop(0)
            order.append(node)
            for target in sorted(edges[node]):
                indegree[target] -= 1
                if indegree[target] == 0:
                    ready.append(target)
        self.assertEqual(len(order), len(SPLIT_FILES))

    def test_all_public_and_test_symbols_available_on_facade(self) -> None:
        for name in EXPECTED_API_SYMBOLS:
            with self.subTest(symbol=name):
                self.assertTrue(hasattr(api, name), f"missing {name} on control.api")
        star_ns: dict = {}
        exec("from recursion_core.control.api import *", star_ns)
        self.assertIn("re", star_ns)
        self.assertIn("stat", star_ns)
        self.assertIsNone(inspect.getdoc(ControlAPI))
        self.assertEqual(api._RegistryError.__module__, "recursion_core.control.api")
        for exported in ("CODES", "PENDING", "RUN_UNKNOWN", "STOPPED", "ControlAPI"):
            with self.subTest(exported=exported):
                self.assertIs(getattr(control, exported), getattr(api, exported))
        doc = api.__doc__ or ""
        self.assertIn("not a second look at the process table", doc)
        method_doc = inspect.getdoc(ControlAPI._refused_attestation) or ""
        self.assertIn("not a second look at the process table", method_doc)

    def test_mount_table_source_invariants_preserved(self) -> None:
        api_text = (CONTROL_DIR / "api.py").read_text(encoding="utf-8")
        self.assertIn("held_cgroup2_mount", api_text)
        forbidden = "mount" + "info"
        for filename in SPLIT_FILES:
            with self.subTest(file=filename):
                text = (CONTROL_DIR / filename).read_text(encoding="utf-8")
                self.assertNotIn(forbidden, text)

    def test_facade_cgroup_patches_and_mid_call_timing_propagate(self) -> None:
        import re as stdlib_re

        ctrl = ControlAPI(InMemoryRunRegistry(), _NoopKill(cgroup_root="/cg"), lambda p: {"cgroup": "/cg/r1"}, lambda: 1.0)
        seen_paths: list[str] = []

        class _SentinelPath:
            def __init__(self, raw: str) -> None:
                seen_paths.append(raw)
                self.raw = raw

        with mock.patch.object(api, "Path", _SentinelPath):
            root_val = ctrl._known_cgroup_root()
            self.assertIsInstance(root_val, _SentinelPath)
            self.assertEqual(seen_paths, ["/cg"])

        class _FakeErrno:
            ENOENT = 9999
            ESRCH = 9998

        class _FailProcPath:
            def __init__(self, raw: str) -> None:
                self.raw = raw

            def read_text(self) -> str:
                raise OSError(9999, "patched-enoent")

        with mock.patch.object(api, "Path", _FailProcPath), mock.patch.object(api, "errno", _FakeErrno):
            self.assertIs(ctrl._listed_pid_alive(42), False)

        dir_stat = types.SimpleNamespace(st_mode=0o040755, st_dev=7, st_ino=9)

        class _FakePath:
            def __init__(self, raw: str) -> None:
                self._raw = raw
                self.parts = tuple(p for p in raw.split("/") if p)
                self.name = self.parts[-1] if self.parts else ""

            def is_absolute(self) -> bool:
                return self._raw.startswith("/")

            def lstat(self):
                return dir_stat

            def joinpath(self, *more: str):
                return _FakePath(self._raw.rstrip("/") + "/" + "/".join(more))

            def __truediv__(self, part: str):
                return _FakePath(self._raw.rstrip("/") + "/" + part)

            def relative_to(self, other):
                rel = self._raw[len(other._raw):].lstrip("/")
                return _FakePath(rel)

        rec = {"run_id": "r1", "cgroup": "/app.slice/recursion-run-r1.service", "cgroup_marker": "m1"}
        ctrl._kill.cgroup_root = _FakePath("/cg")
        with mock.patch.object(api, "Path", _FakePath):
            self.assertIsNotNone(ctrl._proved_cgroup_directory(rec))
            with mock.patch.object(api, "_RUN_ID", stdlib_re.compile(r"only_x")):
                self.assertIsNone(ctrl._proved_cgroup_directory(rec))
            with mock.patch.object(api, "_UNIT", stdlib_re.compile(r"never")):
                self.assertIsNone(ctrl._proved_cgroup_directory(rec))
            with mock.patch.object(api, "_SUPERVISED_SLICE", "other.slice"):
                self.assertIsNone(ctrl._proved_cgroup_directory(rec))

        # Mid-call api.os swap during open propagates to stat/rmdir/close, and held_cgroup2_mount
        # is captured once before leaf stat (matching base timing).
        import recursion_core.daemon as daemon_mod

        calls: list[str] = []
        os_after = types.SimpleNamespace(
            open=lambda *a, **kw: (calls.append("after.open"), 12)[1],
            fstat=lambda fd: (calls.append("after.fstat"), dir_stat)[1],
            stat=lambda *a, **kw: (calls.append("after.stat"), dir_stat)[1],
            rmdir=lambda *a, **kw: calls.append("after.rmdir"),
            close=lambda fd: calls.append("after.close"),
        )

        def swap_on_open(*args, **kwargs):
            calls.append("before.open")
            api.os = os_after
            return 11

        os_before = types.SimpleNamespace(
            O_NOFOLLOW=1, O_DIRECTORY=2, O_CLOEXEC=4, O_RDONLY=0,
            open=swap_on_open,
            close=lambda fd: calls.append("before.close"),
        )
        with (
            mock.patch.object(api, "Path", _FakePath),
            mock.patch.object(api, "os", os_before),
            mock.patch.object(daemon_mod, "held_cgroup2_mount", return_value=True),
            mock.patch.object(daemon_mod, "held_leaf_gone", return_value=True),
        ):
            self.assertEqual(ctrl._remove_recorded_cgroup(rec), "removed")
        self.assertEqual(
            calls,
            ["before.open", "after.open", "after.close", "after.fstat", "after.stat", "after.rmdir", "after.fstat", "after.close"],
        )

        def missing_stat_swaps_mount(*args, **kwargs):
            daemon_mod.held_cgroup2_mount = lambda fd: True
            raise FileNotFoundError(api.errno.ENOENT, "gone")

        os_missing = types.SimpleNamespace(
            O_NOFOLLOW=1, O_DIRECTORY=2, O_CLOEXEC=4, O_RDONLY=0,
            open=lambda *a, **kw: 12,
            fstat=lambda fd: dir_stat,
            stat=missing_stat_swaps_mount,
            close=lambda fd: None,
        )
        with (
            mock.patch.object(api, "Path", _FakePath),
            mock.patch.object(api, "os", os_missing),
            mock.patch.object(daemon_mod, "held_cgroup2_mount", lambda fd: False),
        ):
            self.assertEqual(ctrl._remove_recorded_cgroup(rec), "unproven")

    def test_facade_stop_patches_start_retry_budget_and_helper_reload(self) -> None:
        reg = _AlwaysStalePutRegistry()
        ctrl = ControlAPI(reg, _NoopKill(), lambda p: {"cgroup": "/cg/run-1"}, lambda: 1.0, new_run_id=lambda: "run-1")
        started = ctrl.call("run.start", {"tenant": "t", "engine": "codex", "prompt": "hi"})
        self.assertEqual(started["code"], api.STARTED)

        with mock.patch.object(api, "STALE_RETRIES", 1), mock.patch.object(api, "PENDING", "custom_pending"):
            stopped = ctrl.call("run.stop", {"run_id": "run-1"})
        self.assertEqual(stopped["code"], "custom_pending")
        self.assertEqual(stopped["reason"], "cgroup_changed")
        self.assertFalse(stopped["recorded"])
        self.assertEqual(reg.stale_puts, 2)

        with mock.patch.object(api, "RUN_UNKNOWN", "custom_unknown"):
            self.assertEqual(ctrl.call("run.stop", {"run_id": "missing"})["code"], "custom_unknown")

        reg2 = InMemoryRunRegistry()
        ctrl2 = ControlAPI(reg2, _NoopKill(answer="custom_tok"), lambda p: {"cgroup": "/cg/run-2"}, lambda: 1.0, new_run_id=lambda: "run-2")
        ctrl2.call("run.start", {"tenant": "t", "engine": "codex", "prompt": "hi"})
        with mock.patch.object(api, "_PENDING_REASON", {"custom_tok": "custom_reason"}):
            ans = ctrl2.call("run.stop", {"run_id": "run-2"})
        self.assertEqual((ans["code"], ans["reason"]), (api.PENDING, "custom_reason"))

        with mock.patch.object(api, "STOPPED", "custom_stopped"), mock.patch.object(api, "EMPTY", "custom_tok"):
            ans_ok = ctrl2.call("run.stop", {"run_id": "run-2"})
        self.assertEqual(ans_ok["code"], "custom_stopped")

        # Mid-call STALE_RETRIES drop during _start re-checks exhaustion before retrying.
        reg3 = InMemoryRunRegistry()
        ctrl3 = ControlAPI(reg3, _NoopKill(), mock.Mock(side_effect=RuntimeError("boom")), lambda: 1.0, new_run_id=lambda: "run-3")
        self.assertEqual(ctrl3.call("run.start", {"tenant": "t", "engine": "codex", "prompt": "p", "client_key": "k"})["code"], api.START_FAILED)
        commits = 0
        orig_put = reg3.put

        def drop_budget_put(rec: dict) -> dict:
            nonlocal commits
            commits += 1
            api.STALE_RETRIES = 0
            raise StaleGeneration(rec["run_id"], rec.get("generation"), 99)

        with mock.patch.object(api, "STALE_RETRIES", 3), mock.patch.object(reg3, "put", side_effect=drop_budget_put):
            res = ctrl3.call("run.start", {"tenant": "t", "engine": "codex", "prompt": "p", "client_key": "k"})
        self.assertEqual(res["code"], api.REGISTRY_UNAVAILABLE)
        self.assertEqual(commits, 1)
        self.assertEqual(reg3.put, orig_put)

        # Custom StaleGeneration / StopUnattested patched on api propagate into _api_stop._commit.
        class _CustomStale(Exception):
            pass

        class _CustomUnattested(Exception):
            reason = "custom_unattested"

        with (
            mock.patch.object(api, "StaleGeneration", _CustomStale),
            mock.patch.object(reg3, "put", side_effect=_CustomStale()),
        ):
            self.assertEqual(ctrl3._commit({"run_id": "run-3"}), "stale")
        with (
            mock.patch.object(api, "StopUnattested", _CustomUnattested),
            mock.patch.object(reg3, "put", side_effect=_CustomUnattested()),
        ):
            self.assertEqual(ctrl3._commit({"run_id": "run-3"}), "unattested")
            self.assertEqual(ctrl3._local.unattested_reason, "custom_unattested")

        # Reloading _api_stop keeps _RegistryError caught by api.ControlAPI.call.
        from recursion_core.control import _api_stop

        importlib.reload(_api_stop)
        failing = InMemoryRunRegistry()
        with mock.patch.object(failing, "put", side_effect=RuntimeError("disk down")):
            ctrl_reload = ControlAPI(failing, _NoopKill(), lambda p: {"cgroup": "/cg/r"}, lambda: 1.0)
            out = ctrl_reload.call("run.start", {"tenant": "t", "engine": "codex", "prompt": "p"})
        self.assertEqual(out["code"], api.REGISTRY_UNAVAILABLE)

    def test_concurrent_private_import_locking_and_private_attr_isolation(self) -> None:
        got = _fresh_json(
            "import importlib, importlib.machinery, threading, types\n"
            "import recursion_core.control as c\n"
            "entered, release = threading.Event(), threading.Event()\n"
            "orig_exec = importlib.machinery.SourceFileLoader.exec_module\n"
            "def gated_exec(self, module):\n"
            "    if module.__name__ == 'recursion_core.control._lean':\n"
            "        entered.set()\n"
            "        release.wait(timeout=5.0)\n"
            "    return orig_exec(self, module)\n"
            "importlib.machinery.SourceFileLoader.exec_module = gated_exec\n"
            "errs, ok = [], []\n"
            "def worker_a():\n"
            "    try:\n"
            "        importlib.import_module('recursion_core.control._lean')\n"
            "    except BaseException as exc:\n"
            "        errs.append(('a', repr(exc)))\n"
            "def worker_b():\n"
            "    try:\n"
            "        from recursion_core.control import _lean\n"
            "        ok.append(callable(_lean.try_run))\n"
            "    except BaseException as exc:\n"
            "        errs.append(('b', repr(exc)))\n"
            "t1 = threading.Thread(target=worker_a)\n"
            "t2 = threading.Thread(target=worker_b)\n"
            "t1.start()\n"
            "entered.wait(timeout=5.0)\n"
            "t2.start()\n"
            "threading.Event().wait(0.05)\n"
            "release.set()\n"
            "t1.join(timeout=5.0)\n"
            "t2.join(timeout=5.0)\n"
            "del c._lean\n"
            "deleted_raised = False\n"
            "try:\n"
            "    getattr(c, '_lean')\n"
            "except AttributeError:\n"
            "    deleted_raised = True\n"
            "sys.modules['recursion_core.control._synthetic'] = False\n"
            "synth_raised = False\n"
            "try:\n"
            "    getattr(c, '_synthetic')\n"
            "except AttributeError:\n"
            "    synth_raised = True\n"
            "print(json.dumps({'errs': errs, 'ok': ok, 'deleted': deleted_raised, 'synth': synth_raised}))\n"
        )
        self.assertEqual(got, {"errs": [], "ok": [True], "deleted": True, "synth": True})

    def test_standalone_execution_import_order_and_package_patch_preservation(self) -> None:
        # Standalone execution where __package__ is None must not fail on cleanup.
        ns = runpy.run_path(str(CONTROL_DIR / "api.py"), run_name="standalone_control_api")
        self.assertIn("ControlAPI", ns)

        # Lazy package attributes stay clean on normal import, while pre-existing helper bindings
        # and active mock patches on control survive api import/reload intact.
        got = _fresh_json(
            "import importlib, types\n"
            "from unittest import mock\n"
            "import recursion_core.control as c\n"
            "[getattr(c, name) for name in c.__all__]\n"
            "subs_before = sorted(k for k, v in vars(c).items() if isinstance(v, types.ModuleType)\n"
            "                     and v.__name__.startswith('recursion_core.control.'))\n"
            "import recursion_core.control._api_cgroup as cg\n"
            "from recursion_core.control import _api_stop as st\n"
            "subs_after = sorted(k for k, v in vars(c).items() if isinstance(v, types.ModuleType)\n"
            "                    and v.__name__.startswith('recursion_core.control.'))\n"
            "sentinel = object()\n"
            "with mock.patch.object(c, '_api_stop', sentinel):\n"
            "    importlib.reload(c.api)\n"
            "    kept_patch = c._api_stop is sentinel\n"
            "print(json.dumps({\n"
            "    'subs_before': subs_before,\n"
            "    'subs_after': subs_after,\n"
            "    'table': sorted(c._SUBMODULES),\n"
            "    'cg_ok': cg is importlib.import_module('recursion_core.control._api_cgroup'),\n"
            "    'st_ok': st is importlib.import_module('recursion_core.control._api_stop'),\n"
            "    'kept_patch': kept_patch,\n"
            "}))"
        )
        self.assertEqual(got["subs_before"], got["table"])
        self.assertEqual(got["subs_after"], got["table"])
        self.assertTrue(got["cg_ok"])
        self.assertTrue(got["st_ok"])
        self.assertTrue(got["kept_patch"])

        # Importing _api_cgroup before api preserves its package attribute.
        cold_order = _fresh_json(
            "import recursion_core.control._api_cgroup as cg\n"
            "import recursion_core.control as c\n"
            "import recursion_core.control.api\n"
            "print(json.dumps({'kept': vars(c).get('_api_cgroup') is cg}))\n"
        )
        self.assertTrue(cold_order["kept"])


if __name__ == "__main__":
    unittest.main()
