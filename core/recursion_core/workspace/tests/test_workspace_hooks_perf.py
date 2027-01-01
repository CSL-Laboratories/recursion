"""Workspace event charges, admission, dispatch and streaming diff contracts."""

import hashlib
import tracemalloc
import unittest
from collections import UserDict
from types import MappingProxyType
from unittest.mock import patch

from recursion_core.workspace import hooks


class PayloadTests(unittest.TestCase):
    def test_scalar_and_container_charges(self):
        for value, expected in (
            ("abc", 11), ("a\ud800", 16), (b"abc", 11), (bytearray(3), 11), (None, 16),
            (True, 16), (1.25, 16), (object(), 16), ((), 16), ([1, "x"], 41),
            ({"ab": [1, True, None, b"bin"]}, 117), (UserDict({"x": "y"}), 50),
            (MappingProxyType({"x": "y"}), 50),
        ):
            with self.subTest(value=value):
                self.assertEqual(hooks._approx_payload_bytes(value, limit=500), expected)

    def test_exact_overrun_includes_the_first_item_over_budget(self):
        for limit, charge in ((7, 8), (8, 9), (31, 32), (32, 41), (40, 41), (41, 50), (49, 50), (50, 50)):
            with self.subTest(limit=limit):
                self.assertEqual(hooks._approx_payload_bytes({"a": "b"}, limit=limit), charge)

        class Unreadable(list):
            def __len__(self):
                raise AssertionError("read beyond the first overrun")

        self.assertEqual(hooks._approx_payload_bytes(["abc", Unreadable()], limit=26), 27)

    def test_depth_and_cycles(self):
        deep = []
        for _ in range(31):
            deep = [deep]
        self.assertEqual(hooks._approx_payload_bytes(deep, limit=1024), 512)
        self.assertEqual(hooks._approx_payload_bytes([deep], limit=1024), 1025)
        cycle = {}
        cycle["again"] = cycle
        self.assertEqual(hooks._approx_payload_bytes(cycle, limit=4096), 4097)


class FlightHookTests(unittest.TestCase):
    def test_filters_precede_payload_walk(self):
        svc = hooks.WorkspaceFlightService()
        params = {"engine": "recursion_loop"}
        started = {"code": "started"}
        failure = {"observed": {"detail": "result_publish_failed"}}
        with patch.object(hooks, "_approx_payload_bytes", side_effect=AssertionError("charged a refused start")):
            for request, answer in (
                (params, {"code": "start_failed"}), (params, dict(started, duplicate=True)),
                (None, started), ({"engine": "other"}, started), (dict(params, cwd=None), started),
                (dict(params, workspace_dir=""), started), (params, dict(started, run=failure)),
            ):
                self.assertFalse(svc._buffer_start_locked(request, answer))
            with patch.object(hooks, "_MAX_PENDING_FLIGHT_EVENTS", 0):
                self.assertFalse(svc._buffer_start_locked(params, started))
        self.assertEqual((svc._pending_flight_events, svc._pending_flight_bytes), ([], 0))

    def test_remaining_budget_and_exact_fit(self):
        svc = hooks.WorkspaceFlightService()
        svc._pending_byte_cap = 319
        params = {"engine": "recursion_loop"}
        answer = {"code": "started"}
        self.assertTrue(svc._buffer_start_locked(params, answer))
        self.assertEqual(svc._pending_flight_bytes, 160)
        self.assertFalse(svc._buffer_start_locked(params, answer))
        self.assertEqual((len(svc._pending_flight_events), svc._pending_flight_bytes), (1, 160))
        svc._pending_byte_cap = 320
        self.assertTrue(svc._buffer_start_locked(params, answer))
        self.assertEqual((len(svc._pending_flight_events), svc._pending_flight_bytes), (2, 320))

    def test_reused_start_mappings_do_not_change_the_charged_snapshot(self):
        svc = hooks.WorkspaceFlightService()
        params = UserDict(engine="recursion_loop")
        observed = {"detail": "ok"}
        run = UserDict(run_id="a", observed=MappingProxyType(observed))
        answer = {"code": "start_unconfirmed", "run": run, "duplicate": 1}
        with patch.object(hooks, "_approx_payload_bytes", return_value=123) as charge:
            self.assertTrue(svc._buffer_start_locked(params, answer))
        params.clear()
        observed.clear()
        run.clear()
        answer.clear()
        expected = ("run.start", {"engine": "recursion_loop"}, {
            "code": "start_unconfirmed", "run": {"run_id": "a", "observed": {"detail": "ok"}}, "duplicate": 1,
        })
        charge.assert_called_once_with(expected, limit=svc._pending_byte_cap)
        self.assertEqual((svc._pending_flight_events, svc._pending_flight_bytes), ([expected], 123))

    def test_dispatch_order_and_live_controller_lookup(self):
        svc = hooks.WorkspaceFlightService()
        self.assertEqual(svc.dispatch("unknown"), {"code": "unavailable", "detail": "service_starting"})
        svc.start(None)
        try:
            svc._on_run_event("run.status", {}, UserDict())
            svc._on_run_pre_start("before", "token", {})
            self.assertIsNone(svc._flight_ctrl)
            self.assertEqual(svc.dispatch("unknown"), {"code": "method_unknown", "detail": "unknown"})
            self.assertEqual(svc.dispatch("flight.record", {"mode": False, "run_id": ""}),
                             {"code": "request_invalid", "detail": "mode"})
            with patch.object(svc, "_ensure_flight") as lookup:
                params = {"limit": 1}
                reply = svc.dispatch("flight.list", params)
                lookup.return_value.dispatch.assert_called_once_with("flight.list", params)
                self.assertIs(reply, lookup.return_value.dispatch.return_value)
            self.assertEqual(svc._inflight_ops, 0)
        finally:
            svc.stop()
        self.assertEqual(svc.dispatch("unknown"), {"code": "unavailable", "detail": "daemon_closing"})

    def test_search_record_redacts_only_the_stored_boundary_and_replays(self):
        svc = hooks.WorkspaceFlightService()
        svc.start(None)
        self.addCleanup(svc.stop)
        env = {"API_TOKEN": "synthetic", "MODE": "dev"}
        request = {"bundle_id": "probe", "ambient": {"env_boundary": env}, "base_files": {"/a": "match"},
                   "steps": [{"tool": "vfs.search", "args": {"pattern": "match"}}]}
        recorded = svc.dispatch("flight.record", request)
        self.assertEqual(recorded["code"], "ok", recorded)
        self.assertEqual(recorded["touched_paths"], ["/a"])
        self.assertEqual(env["API_TOKEN"], "synthetic")
        bundle = svc._flight._bundles["probe"][0]
        self.assertEqual(dict(bundle.ambient_boundary.env_boundary), {"API_TOKEN": "<redacted>", "MODE": "dev"})
        replay = svc.dispatch("flight.replay", {"bundle_id": "probe"})
        self.assertEqual(replay["code"], "ok", replay)
        self.assertTrue(replay["report"]["step_output_digests_matched"])


class DiffTests(unittest.TestCase):
    def test_interleaved_changes_and_validation_order(self):
        from recursion_core.vfs import names

        svc = hooks.WorkspaceFlightService()
        mount = svc.mount_files("m", {"/b": b"old", "/d": b"d", "/e": b"same"})
        branch = mount.main.fork()
        branch.commit({"/a": b"a", "/b": b"new", "/c": b"c", "/d": None, "/z": b"z"}, branch.generation)
        with patch.object(names, "canonical", wraps=names.canonical) as check:
            rows = svc.diff("m", target_branch_id=branch.id)["changes"]
        self.assertEqual([c.args[0] for c in check.call_args_list], ["/a", "/b", "/c", "/d", "/e", "/z"])
        self.assertEqual([(r["path"], r["action"], r["old_size"], r["new_size"]) for r in rows], [
            ("/a", "add", 0, 1), ("/b", "modify", 3, 3), ("/c", "add", 0, 1),
            ("/d", "delete", 1, 0), ("/z", "add", 0, 1),
        ])
        self.assertEqual(rows[1]["old_sha256"], hashlib.sha256(b"old").hexdigest())
        self.assertEqual(rows[1]["new_sha256"], hashlib.sha256(b"new").hexdigest())
        self.assertIsNone(rows[0]["old_sha256"])
        self.assertIsNone(rows[3]["new_sha256"])

    def test_unchanged_tree_needs_no_full_size_index(self):
        svc = hooks.WorkspaceFlightService()
        svc.mount_files("m", {f"/item{i}": b"x" for i in range(2048)})
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            start = tracemalloc.get_traced_memory()[0]
            tracemalloc.reset_peak()
            result = svc.diff("m")
            peak = tracemalloc.get_traced_memory()[1] - start
        finally:
            if not tracing:
                tracemalloc.stop()
        self.assertEqual(result["changes"], [])
        self.assertLess(peak, 64 * 1024)
