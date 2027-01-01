"""Control request contracts and peak allocations, independent of execution speed."""

import json
import tracemalloc
import unittest
from collections import UserDict
from types import MappingProxyType, SimpleNamespace
from unittest.mock import call, patch

from recursion_core.control import api
from recursion_core.control.tests.fakes import FakeKillTree, make_api, started


START = {"tenant": "t", "engine": "codex", "prompt": "hello"}


class RequestTests(unittest.TestCase):
    def test_first_refusal_prevents_dispatch(self):
        class Text(str):
            pass

        cases = (
            ("run.start", {1: False, "tenant": ""}, "arguments_invalid"),
            ("run.start", dict(START, tenant="", prompt="\ud800", other=True), "tenant"),
            ("run.start", dict(START, prompt="x\udfff", client_key=False, other=True), "prompt"),
            ("run.start", dict(START, client_key=Text("key")), "client_key"),
            ("run.start", dict(START, owner="other"), "arguments_invalid"),
            ("run.list", {"limit": True, "after": "", "extra": 0}, "limit"),
            ("run.list", {"limit": None, "after": "", "extra": 0}, "after"),
            ("run.status", {"run_id": Text("r")}, "run_id"),
            ("run.stop", {Text("run_id"): "r"}, "arguments_invalid"),
            ("run.stop", [("run_id", "r")], "arguments_invalid"),
        )
        client, _, _, _ = make_api()
        with patch.object(client, "_call") as dispatch:
            for method, params, detail in cases:
                with self.subTest(method=method, params=params):
                    self.assertEqual(client.call(method, params), {"code": "request_invalid", "detail": detail})
            dispatch.assert_not_called()

    def test_plain_snapshot_preserves_optional_fields_and_key_order(self):
        for wrap in (dict, UserDict, MappingProxyType):
            for method, fields in (
                ("run.start", dict(START, prompt="\u00e9\U0001f680", client_key="")),
                ("run.list", {"after": None, "limit": 1000}),
                ("extension.read", {"b": 1, "a": None}),
            ):
                with self.subTest(wrap=wrap, method=method):
                    given = wrap(fields)
                    checked = api.control_params(method, given)
                    self.assertIs(type(checked), dict)
                    self.assertEqual(list(checked.items()), list(fields.items()))
                    checked.clear()
                    self.assertEqual(given, fields)
                    self.assertTrue(given)

    def test_direct_start_still_rejects_a_surrogate_before_any_write(self):
        client, registry, _, starter = make_api()
        self.assertEqual(client.start(dict(START, prompt="a" * 65536 + "\ud800")),
                         {"code": "request_invalid", "detail": "prompt"})
        self.assertEqual((registry.list(), starter.calls), ([], []))

    def test_dispatch_resolves_the_current_method_without_exposing_attributes(self):
        client, _, _, _ = make_api()
        args = {"run_id": "r"}
        self.assertEqual(client.call("run.status", args), {"code": "run_unknown", "run_id": "r"})
        with patch.object(client, "status", return_value={"code": "ok"}) as status, \
                patch.object(client, "stop") as stop:
            self.assertEqual(client.call("run.status", args), {"code": "ok"})
            status.assert_called_once_with("r")
            for method in ("stop", "_stop", "run._stop"):
                self.assertEqual(client.call(method, args), {"code": "method_unknown", "detail": method})
            stop.assert_not_called()


class LifecycleTests(unittest.TestCase):
    def test_keyed_start_and_retry_read_live_module_bindings(self):
        client, registry, _, starter = make_api()
        params = dict(START, prompt="caf\u00e9", client_key="")
        with patch.object(api, "hashlib") as hashing, patch.object(api, "STARTED", "accepted"):
            hashing.sha256.return_value.hexdigest.return_value = "a" * 64
            first = client.call("run.start", params)
            retry = client.call("run.start", params)
        self.assertEqual(hashing.sha256.call_args_list, [call(b"caf\xc3\xa9")] * 2)
        self.assertEqual((first["code"], first["duplicate"]), ("accepted", False))
        self.assertEqual((retry["code"], retry["duplicate"]), ("accepted", True))
        self.assertEqual(starter.calls, [dict(params, run_id="run-1")])
        stored = registry.get("run-1")
        self.assertNotIn("prompt", stored)
        self.assertEqual(stored["start_key"], {"client_key": "", "engine": "codex", "prompt_sha256": "a" * 64})

    def test_pending_stop_rechecks_without_resending(self):
        client, registry, kill, _ = make_api(kill=FakeKillTree(("waiting", "empty")))
        rid = started(client)
        with patch.object(api, "_PENDING_REASON", {"waiting": "not_ready"}), patch.object(api, "PENDING", "later"):
            self.assertEqual(client.call("run.stop", {"run_id": rid}),
                             {"code": "later", "run_id": rid, "state": "pending", "reason": "not_ready"})
        self.assertEqual(client.stop(rid), {"code": "stopped", "run_id": rid, "state": "stopped", "repeat": True})
        record = registry.get(rid)
        self.assertEqual(record["stop_attestation"]["proof"], "empty")
        self.assertEqual(kill.requests, [record["cgroup"]])
        self.assertEqual(kill.confirms, kill.requests * 2)

    def test_exhausted_stale_writes_never_attest_a_stop(self):
        client, registry, _, _ = make_api()
        rid = started(client)
        with patch.object(api, "STALE_RETRIES", 1), \
                patch.object(registry, "put", side_effect=api.StaleGeneration(rid, 2, 3)) as put:
            answer = client.call("run.stop", {"run_id": rid})
        self.assertEqual(put.call_count, 2)
        self.assertEqual(answer, {"code": "pending", "run_id": rid, "state": "pending",
                                  "reason": "cgroup_changed", "recorded": False})
        self.assertEqual(registry.get(rid)["state"], "running")


def _peak_bytes(fn, *args):
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        result = fn(*args)
        return result, tracemalloc.get_traced_memory()[1] - before
    finally:
        if not tracing:
            tracemalloc.stop()


class AllocationTests(unittest.TestCase):
    def test_ascii_preflight_does_not_materialize_prompt_bytes(self):
        params = dict(START, prompt="p" * 131072)
        checked, peak = _peak_bytes(api.control_params, "run.start", params)
        self.assertEqual(checked, params)
        self.assertIsNot(checked, params)
        self.assertLess(peak, 16384)

    def test_list_only_registry_copies_just_the_requested_window(self):
        rows = [{"run_id": str(i)} for i in range(16384)]
        client, _, _, _ = make_api(registry=SimpleNamespace(list=lambda: rows))
        page, peak = _peak_bytes(client.call, "run.list", {"after": "1", "limit": 2})
        self.assertEqual(json.dumps(page, separators=(",", ":")),
                         '{"code":"ok","runs":[{"run_id":"2"},{"run_id":"3"}],"next_after":"3"}')
        self.assertLess(peak, 16384)
        self.assertEqual(client.call("run.list", {"after": "16381", "limit": 2}),
                         {"code": "ok", "runs": [{"run_id": "16382"}, {"run_id": "16383"}]})
        self.assertEqual(client.call("run.list", {"after": "16383", "limit": 2}), {"code": "ok", "runs": []})
        self.assertEqual(client.call("run.list", {"after": "missing", "limit": 2}),
                         {"code": "request_invalid", "detail": "after_unknown"})
