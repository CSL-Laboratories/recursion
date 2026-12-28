"""Modularization contract for daemon/control_adapter.py and its layered helpers."""
from __future__ import annotations

import ast
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

from recursion_core.daemon import _control_common, _control_routes, _control_surface, control_adapter

DAEMON_DIR = Path(control_adapter.__file__).resolve().parent
CORE_DIR = DAEMON_DIR.parents[1]
MODULES = (
    "_control_common",
    "_control_routes",
    "_control_surface",
    "control_adapter",
)
MAX_LOC = 650

EXPECTED_LAYER_IMPORTS = {
    "_control_common": set(),
    "_control_routes": {"_control_common"},
    "_control_surface": {"_control_common", "_control_routes"},
    "control_adapter": {"_control_common", "_control_routes", "_control_surface"},
}

EXPECTED_EXPORTS = (
    "CONTROL_IDLE_ROW",
    "DESCRIPTOR_MARGIN",
    "DEVICE_COOKIE",
    "DEVICE_TOKEN_FILE",
    "ENDED",
    "LIST_ENVELOPE_BYTES",
    "LIST_REPLY_BYTES",
    "LISTEN_BACKLOG_ROW",
    "LOST_REBOOT",
    "NO_BAR_EVIDENCE",
    "OUTPUT_TAIL_BYTES",
    "OUTPUT_TAIL_LINES",
    "READING_FRAME_ROW",
    "READING_MAX_ROW",
    "RELAYED_FOR",
    "RELAYED_FOR_UNREADABLE",
    "RELAYED_PEER",
    "RESULT_STATUS_BYTES",
    "ROUTES_FILE",
    "STOP_RESERVE_ROWS",
    "STOP_RETRY_BASE_S",
    "STOP_RETRY_MAX_S",
    "STOP_SILENT_ROW",
    "WIRED_ENGINES",
    "Composition",
    "ControlRecordInvalid",
    "DaemonControl",
    "DeviceDoor",
    "DurableRunRegistry",
    "RouteStarter",
    "RoutesUnreadable",
    "StartRefused",
    "_LAZY_IMPORTS",
    "_SURROGATE",
    "_clear_result_temp",
    "_discard_opened_result_temp",
    "_frame_scalar",
    "_installed_profile_store_refusal",
    "_lazy",
    "_open_regular",
    "_read_result",
    "_read_summaries",
    "_status_result",
    "_text_prefix",
    "_wire_size",
    "admit_peer",
    "compose_control",
    "control_server",
    "door_directory",
    "is_stop_request",
    "load_routes",
    "log",
    "no_custody",
    "peer_is_engine",
    "pid_alive",
    "relayed_for",
    "route_connection",
    "route_unbindable",
    "route_unsupported",
)


def _intra_layer_edges(module_name: str) -> set[str]:
    source = (DAEMON_DIR / f"{module_name}.py").read_text(encoding="utf-8")
    tree = ast.parse(source, filename=f"{module_name}.py")
    edges: set[str] = set()
    layer_set = set(MODULES)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                tail = alias.name.rsplit(".", 1)[-1]
                if alias.name.startswith("recursion_core.daemon.") and tail in layer_set:
                    edges.add(tail)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if node.level == 1:
                if mod in layer_set:
                    edges.add(mod)
                elif not mod:
                    for alias in node.names:
                        if alias.name in layer_set:
                            edges.add(alias.name)
            elif mod == "recursion_core.daemon":
                for alias in node.names:
                    if alias.name in layer_set:
                        edges.add(alias.name)
            elif mod.startswith("recursion_core.daemon."):
                tail = mod.rsplit(".", 1)[-1]
                if tail in layer_set:
                    edges.add(tail)
    return edges


class ControlAdapterModularContractTests(unittest.TestCase):
    def test_each_module_stays_below_loc_cap(self) -> None:
        for mod_name in MODULES:
            path = DAEMON_DIR / f"{mod_name}.py"
            loc = len(path.read_text(encoding="utf-8").splitlines())
            with self.subTest(module=mod_name, loc=loc):
                self.assertLessEqual(loc, MAX_LOC)

    def test_layered_import_dag_has_zero_cycles(self) -> None:
        graph = {mod_name: _intra_layer_edges(mod_name) for mod_name in MODULES}
        self.assertEqual(graph, EXPECTED_LAYER_IMPORTS)
        visited: dict[str, int] = {}

        def has_cycle(node: str) -> bool:
            visited[node] = 1
            for nxt in graph[node]:
                if visited.get(nxt) == 1 or (visited.get(nxt, 0) == 0 and has_cycle(nxt)):
                    return True
            visited[node] = 2
            return False

        self.assertFalse(any(has_cycle(m) for m in MODULES if visited.get(m, 0) == 0))

    def test_fresh_subprocess_imports_each_layer_independently(self) -> None:
        env = dict(os.environ, PYTHONPATH=str(CORE_DIR), PYTHONDONTWRITEBYTECODE="1")
        for mod_name in MODULES:
            with self.subTest(module=mod_name):
                cmd = [
                    sys.executable,
                    *(["-X", "gil=0"] if sys._xoptions.get("gil") == "0" else []),
                    "-B",
                    "-c",
                    f"import recursion_core.daemon.{mod_name}",
                ]
                res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_facade_reexports_all_expected_symbols_and_lazy_names(self) -> None:
        for name in EXPECTED_EXPORTS:
            with self.subTest(export=name):
                self.assertTrue(hasattr(control_adapter, name), f"missing export {name}")
        self.assertIs(control_adapter.DaemonControl, _control_surface.DaemonControl)
        self.assertIs(control_adapter.RouteStarter, _control_routes.RouteStarter)
        self.assertIs(control_adapter.DurableRunRegistry, _control_common.DurableRunRegistry)
        self.assertIs(control_adapter.log, _control_common.log)
        self.assertEqual(control_adapter.log.name, "recursion_core.daemon.control_adapter")
        self.assertEqual(control_adapter.WIRED_ENGINES, _control_common.WIRED_ENGINES)
        listed = set(dir(control_adapter))
        self.assertTrue(set(_control_common._LAZY_IMPORTS).issubset(listed))
        with self.assertRaises(AttributeError):
            getattr(control_adapter, "no_such_control_adapter_symbol")

    def test_facade_lazy_patch_propagates_to_helper_modules(self) -> None:
        sentinel = object()
        with mock.patch.object(control_adapter, "settings_file", sentinel):
            self.assertIs(_control_common._lazy("settings_file"), sentinel)
        with mock.patch.object(control_adapter, "OUTPUT_TAIL_BYTES", 123):
            self.assertEqual(_control_common._facade("OUTPUT_TAIL_BYTES", 0), 123)


if __name__ == "__main__":
    unittest.main()
