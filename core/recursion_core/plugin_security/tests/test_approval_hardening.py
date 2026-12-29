"""Regression and concurrency tests for ApprovalGate rollback, lookup isolation, and run indexing."""

from __future__ import annotations

import importlib
import os
import sys
import threading
import types
import unittest
from unittest import mock

from recursion_core import _native
from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.plugin_security import ApprovalGate, Refused, _native_dispatch, canonical, check_effect, parse
from recursion_core.plugin_security import approval as approval_module
from recursion_core.plugin_security.tests.support import OPERATOR_TOKEN, Clock, authenticate, effect

canonical_module = importlib.import_module("recursion_core.plugin_security.canonical")

try:
    from recursion_core.control.tests.test_seams import FakeStore
except ImportError:  # pragma: no cover
    FakeStore = None

needs_store = unittest.skipUnless(FakeStore is not None, "the shared fake of the event store is not in this tree")


class _DrawInterrupt(BaseException):
    """Non-Exception BaseException used to verify rollback under interrupts."""


def _note(run_id: str = "run-1", **payload) -> dict:
    return effect(kind="note.post", amount=0, run_id=run_id, payload=payload or {"intent": "a"})


class DrawRollbackTests(unittest.TestCase):
    def test_failed_draw_rolls_back_pending_entry_and_never_stalls_run(self) -> None:
        clock = Clock()

        def boom(*_args) -> None:
            raise RuntimeError("draw failed")

        gate = ApprovalGate(boom, authenticate, clock, ttl_seconds=30, max_retained=8)
        with self.assertRaises(RuntimeError):
            gate.request(_note("run-orphan"))
        self.assertEqual(gate._live, 0)
        self.assertEqual(gate._approvals, {})
        self.assertEqual(gate._by_run, {})
        self.assertEqual(gate._run_heaps, {})
        self.assertIsNone(gate.run_state("run-orphan"))
        clock.now += 60
        self.assertIsNone(gate.run_state("run-orphan"))

    def test_base_exception_in_draw_rolls_back_and_restores_prior_run_state(self) -> None:
        clock = Clock()
        fail_next = [False]

        def maybe_boom(*_args) -> None:
            if fail_next[0]:
                raise _DrawInterrupt("aborted")

        gate = ApprovalGate(maybe_boom, authenticate, clock, ttl_seconds=30, max_retained=8)
        first_id, _ = gate.request(_note("run-1", n=1))
        clock.now += 5
        fail_next[0] = True
        with self.assertRaises(_DrawInterrupt):
            gate.request(_note("run-1", n=2))
        self.assertEqual(gate._live, 1)
        self.assertEqual(len(gate._approvals), 1)
        state = gate.run_state("run-1")
        self.assertIsNotNone(state)
        self.assertEqual((state["state"], state["approval_id"]), ("waiting_approval", first_id))

    def test_repeated_draw_failures_keep_expiry_heap_bounded(self) -> None:
        clock = Clock()

        def boom(*_args) -> None:
            raise RuntimeError("draw unavailable")

        gate = ApprovalGate(boom, authenticate, clock, ttl_seconds=300, max_retained=8)
        for idx in range(120):
            with self.assertRaises(RuntimeError):
                gate.request(_note(f"run-{idx}", n=idx))
        self.assertEqual(gate._live, 0)
        self.assertEqual(gate._approvals, {})
        self.assertEqual(gate._by_run, {})
        self.assertEqual(gate._run_heaps, {})
        self.assertLessEqual(len(gate._expiry), 8)

    def test_reentrant_draw_veto_before_raising_is_not_undone(self) -> None:
        clock = Clock()
        holder: list[ApprovalGate] = []

        def veto_then_fail(approval_id: str, digest: str, _raw: bytes) -> None:
            holder[0].decide(approval_id, digest, OPERATOR_TOKEN, False)
            raise RuntimeError("post-veto draw failure")

        gate = ApprovalGate(veto_then_fail, authenticate, clock, ttl_seconds=300, max_retained=8)
        holder.append(gate)
        eff = _note("run-veto")
        with self.assertRaises(RuntimeError):
            gate.request(eff)
        self.assertEqual(gate._live, 0)
        self.assertTrue(gate.is_vetoed(approval_module.effect_digest(eff)))
        with self.assertRaises(Refused) as caught:
            gate.request(eff)
        self.assertEqual(caught.exception.code, "approval_vetoed")


class IdentifierAndTypeIsolationTests(unittest.TestCase):
    def test_check_effect_refuses_empty_and_non_string_identifiers(self) -> None:
        for field in ("plugin_id", "run_id", "connection"):
            for bad in ("", 0, 1, True, False, None, [], {"x": 1}):
                eff = _note()
                eff[field] = bad
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(Refused) as caught:
                        check_effect(eff)
                    self.assertEqual(caught.exception.code, "effect_fields")

    def test_check_effect_fast_path_matches_canonical_and_error_precedence(self) -> None:
        cases = [
            _note("run 1", nested={"a": [1, True, None, "ok"]}, empty={}),
            _note("run-del", text="a\x7fb", escaped="a\\u007fb", ctrl="line1\nline2\t\"q\""),
            _note("run-tuple", seq=(1, 2, (3, "x"))),
        ]
        for eff in cases:
            with self.subTest(run_id=eff["run_id"]):
                raw = check_effect(eff)
                self.assertEqual(raw, canonical(eff))
                self.assertEqual(parse(raw)["run_id"], eff["run_id"])
        # Non-canonical payloads still take precedence over field errors.
        for bad_payload in ({"f": 1.5}, {"u": "caf\xe9"}, {"big": 2**53}, {"bad": object()}):
            eff = _note()
            eff["amount_minor"] = -5
            eff["payload"] = bad_payload
            with self.subTest(bad_payload=bad_payload):
                with self.assertRaises(Refused) as caught:
                    check_effect(eff)
                self.assertEqual(caught.exception.code, "effect_noncanonical")

    def test_check_effect_honors_native_switch_and_depth_limit(self) -> None:
        eff = _note("run-native")
        with mock.patch.dict(os.environ, {"RECURSION_NATIVE": " 1 "}):
            try:
                expected = canonical(eff)
            except Exception as exc:  # noqa: BLE001
                with self.assertRaises(type(exc)):
                    check_effect(eff)
            else:
                self.assertEqual(check_effect(eff), expected)
        deep: dict = {}
        cur = deep
        for _ in range(40):
            nxt: dict = {}
            cur["n"] = nxt
            cur = nxt
        bad = _note("run-deep")
        bad["payload"] = deep
        with self.assertRaises(Refused) as caught:
            check_effect(bad)
        self.assertEqual(caught.exception.code, "effect_noncanonical")

    def test_check_effect_auto_discovers_native_before_and_after_sys_modules_load(self) -> None:
        eff = _note("run-auto-native")
        expected = canonical_module._canonical_py(eff)
        tag = _native.build_tag()
        ver = f"csl-native/{_native_dispatch._effective_root_version()}/{tag}"
        calls: list[str] = []
        probes: list[int] = []

        fake_native = types.ModuleType(_native.MODULE)
        fake_native.BUILD_TAG = tag
        fake_native.NATIVE_VERSION = ver

        def fake_canon(value: object, *, profile: str = canonical_module.CANONICAL_PROFILE_V0) -> bytes:
            calls.append("canonicalize")
            return canonical_module._canonical_py(value)

        def fake_parse(raw: bytes, *, profile: str = canonical_module.CANONICAL_PROFILE_V0) -> object:
            calls.append("parse")
            return canonical_module._parse_py(raw)

        fake_native.jcs_canonicalize = fake_canon
        fake_native.jcs_parse_strict = fake_parse

        def reset_cache() -> None:
            _native_dispatch._CACHE = (None,) * 4

        self.addCleanup(reset_cache)
        orig_mod = sys.modules.pop(_native.MODULE, None)
        if orig_mod is not None:
            self.addCleanup(sys.modules.__setitem__, _native.MODULE, orig_mod)
        else:
            self.addCleanup(sys.modules.pop, _native.MODULE, None)

        def spy_probe():
            probes.append(1)
            return fake_native

        # Before csl_recursion_native appears in sys.modules: auto discovery still probes and dispatches.
        reset_cache()
        with mock.patch.dict(os.environ, {"RECURSION_NATIVE": "auto"}), \
                mock.patch.object(_native, "probe", side_effect=spy_probe):
            got = check_effect(eff)
        self.assertEqual(got, expected)
        self.assertEqual(len(probes), 1)
        self.assertEqual(calls, ["canonicalize", "parse"])

        # After csl_recursion_native is loaded in sys.modules: auto discovery also dispatches natively.
        calls.clear()
        probes.clear()
        sys.modules[_native.MODULE] = fake_native
        reset_cache()
        with mock.patch.dict(os.environ, {"RECURSION_NATIVE": "auto"}), \
                mock.patch.object(_native, "probe", side_effect=spy_probe):
            got_loaded = check_effect(eff)
        self.assertEqual(got_loaded, expected)
        self.assertEqual(len(probes), 1)
        self.assertEqual(calls, ["canonicalize", "parse"])

    def test_in_memory_run_state_separates_bool_int_and_unhashable_keys(self) -> None:
        clock = Clock()
        gate = ApprovalGate(lambda *a: None, authenticate, clock)

        def allow_int_run(value: object) -> bytes:
            return canonical(value)

        with mock.patch.object(approval_module, "check_effect", allow_int_run):
            eff = _note()
            eff["run_id"] = 1
            approval_id, _ = gate.request(eff)
        self.assertEqual(gate.run_state(1)["approval_id"], approval_id)
        self.assertIsNone(gate.run_state(True))
        self.assertIsNone(gate.run_state(False))
        self.assertIsNone(gate.run_state([1]))
        self.assertIsNone(gate.run_state({"run_id": 1}))

    def test_run_state_uses_index_without_scanning_approvals_dict(self) -> None:
        class CountingDict(dict):
            scans = 0

            def items(self):
                CountingDict.scans += 1
                return super().items()

            def values(self):
                CountingDict.scans += 1
                return super().values()

        clock = Clock()
        gate = ApprovalGate(lambda *a: None, authenticate, clock, max_retained=256)
        gate._approvals = CountingDict()
        for idx in range(200):
            eff = _note(f"run-{idx}", n=idx)
            aid, dig = gate.request(eff)
            gate.decide(aid, dig, OPERATOR_TOKEN, True)
            gate.take(aid, eff)
        target_id, _ = gate.request(_note("run-target", n=999))
        CountingDict.scans = 0
        state = gate.run_state("run-target")
        self.assertEqual(CountingDict.scans, 0)
        self.assertEqual(state["approval_id"], target_id)
        self.assertIsNone(gate.run_state("run-missing"))
        self.assertEqual(CountingDict.scans, 0)

    def test_backward_clock_after_eviction_preserves_older_pending_approval(self) -> None:
        clock = Clock(1_000)
        gate = ApprovalGate(lambda *a: None, authenticate, clock, ttl_seconds=300, max_retained=1)
        first_id, _ = gate.request(_note("run-r", n=1))
        clock.now = 1_010
        second_id, second_dig = gate.request(_note("run-r", n=2))
        gate.decide(second_id, second_dig, OPERATOR_TOKEN, False)
        other_id, other_dig = gate.request(_note("run-other", n=3))
        gate.decide(other_id, other_dig, OPERATOR_TOKEN, False)  # evicts second_id tombstone
        clock.now = 900
        fourth_id, fourth_dig = gate.request(_note("run-r", n=4))
        gate.decide(fourth_id, fourth_dig, OPERATOR_TOKEN, True)
        state = gate.run_state("run-r")
        self.assertIsNotNone(state)
        self.assertEqual((state["state"], state["approval_id"]), ("waiting_approval", first_id))

    def test_backward_clock_after_draw_rollback_preserves_older_pending_approval(self) -> None:
        clock = Clock(1_000)
        fail_next = [False]

        def maybe_fail(*_args) -> None:
            if fail_next[0]:
                raise RuntimeError("draw failed")

        gate = ApprovalGate(maybe_fail, authenticate, clock, ttl_seconds=300, max_retained=4)
        first_id, _ = gate.request(_note("run-r", n=1))
        clock.now = 1_010
        fail_next[0] = True
        with self.assertRaises(RuntimeError):
            gate.request(_note("run-r", n=2))
        fail_next[0] = False
        clock.now = 900
        third_id, third_dig = gate.request(_note("run-r", n=3))
        gate.decide(third_id, third_dig, OPERATOR_TOKEN, True)
        state = gate.run_state("run-r")
        self.assertIsNotNone(state)
        self.assertEqual((state["state"], state["approval_id"]), ("waiting_approval", first_id))

    def test_same_run_tombstones_do_not_scan_bucket_after_failed_draws(self) -> None:
        class CountingBucket(dict):
            scans = 0

            def items(self):
                CountingBucket.scans += 1
                return super().items()

            def values(self):
                CountingBucket.scans += 1
                return super().values()

            def keys(self):
                CountingBucket.scans += 1
                return super().keys()

            def __iter__(self):
                CountingBucket.scans += 1
                return super().__iter__()

        clock = Clock(1_000)
        fail_draw = [False]

        def maybe_fail(*_args) -> None:
            if fail_draw[0]:
                raise RuntimeError("draw failed")

        gate = ApprovalGate(maybe_fail, authenticate, clock, ttl_seconds=600, max_retained=2048)
        for idx in range(1024):
            eff = _note("run-hot", n=idx)
            aid, dig = gate.request(eff)
            gate.decide(aid, dig, OPERATOR_TOKEN, True)
            gate.take(aid, eff)
        key = (str, "run-hot")
        gate._by_run[key] = CountingBucket(gate._by_run[key])
        CountingBucket.scans = 0
        fail_draw[0] = True
        for idx in range(50):
            with self.assertRaises(RuntimeError):
                gate.request(_note("run-hot", failed=idx))
            self.assertIsNone(gate.run_state("run-hot"))
        self.assertEqual(CountingBucket.scans, 0)
        self.assertLessEqual(len(gate._run_heaps[key]), 2 * len(gate._by_run[key]) + 64)

    def test_supported_lifecycle_eviction_and_expiry_keep_run_index_and_heaps_bounded(self) -> None:
        clock = Clock(1_000)
        gate = ApprovalGate(lambda *a: None, authenticate, clock, ttl_seconds=300, max_retained=4)
        first_id, _ = gate.request(_note("run-a", n=1))
        clock.now = 900  # clock steps backward: first_id still has higher requested_at
        gate.request(_note("run-a", n=2))
        self.assertEqual(gate.run_state("run-a")["approval_id"], first_id)
        for idx in range(100):
            eff = _note("run-burst", n=idx)
            aid, dig = gate.request(eff)
            gate.decide(aid, dig, OPERATOR_TOKEN, True)
            gate.take(aid, eff)
        self.assertLessEqual(len(gate._tombstones), 4)
        self.assertEqual(set(gate._run_heaps), set(gate._by_run))
        indexed_ids = {aid for bucket in gate._by_run.values() for aid in bucket}
        self.assertEqual(indexed_ids, set(gate._approvals))
        for key, bucket in gate._by_run.items():
            self.assertTrue(bucket)
            self.assertLessEqual(len(gate._run_heaps[key]), 2 * len(bucket) + 64)
        clock.now = 1_400
        state = gate.run_state("run-a")
        self.assertIsNotNone(state)
        self.assertEqual((state["state"], state["approval_id"]), ("stalled", first_id))
        self.assertEqual(gate._live, 0)

    def test_lazy_heap_skips_externally_removed_top_entry(self) -> None:
        # Direct mutation of private _approvals is outside the supported lifecycle; verify only
        # that lazy heap lookup skips a missing top entry to surface the next retained approval.
        clock = Clock(1_000)
        gate = ApprovalGate(lambda *a: None, authenticate, clock, ttl_seconds=300, max_retained=4)
        first_id, _ = gate.request(_note("run-a", n=1))
        clock.now = 900
        second_id, _ = gate.request(_note("run-a", n=2))
        del gate._approvals[first_id]
        self.assertEqual(gate.run_state("run-a")["approval_id"], second_id)


@needs_store
class StoreWildcardIsolationTests(unittest.TestCase):
    def test_sql_lookup_does_not_expand_wildcards_or_fold_case(self) -> None:
        store = FakeStore()
        self.addCleanup(store.close)
        clock = Clock()
        gate = ApprovalGate(lambda *a: None, authenticate, clock, store=store)
        queue = ApprovalQueue(clock=lambda: float(clock.now))
        queue.attach(store, declare_tables=False)

        ids = [
            queue.request("plugin_effect", _note("run-1", n=1), session_id="ses-1", run_id="run-1"),
            queue.request("plugin_effect", _note("runa1", n=2), session_id="ses-1", run_id="runa1"),
            queue.request("plugin_effect", _note("RUN-1", n=3), session_id="ses-1", run_id="RUN-1"),
            queue.request("plugin_effect", _note("run-10", n=4), session_id="ses-1", run_id="run-10"),
        ]
        self.assertEqual(len(ids), 4)

        loaded: list[str] = []
        real_load = gate._load

        def spy_load(tx, approval_id, now):
            loaded.append(approval_id)
            return real_load(tx, approval_id, now)

        with mock.patch.object(gate, "_load", side_effect=spy_load):
            for probe in ("%", "_", "run_1", "run-2", "", 'a"b', "run\\1", "\n", "\x7f"):
                loaded.clear()
                self.assertIsNone(gate.run_state(probe), probe)
                self.assertEqual(loaded, [], f"unexpected rows loaded for probe={probe!r}: {loaded}")

            # Exact case-sensitive match loads only the target row (not RUN-1 or run-10).
            loaded.clear()
            got = gate.run_state("run-1")
            self.assertEqual(got["approval_id"], ids[0])
            self.assertEqual(loaded, [ids[0]])

            loaded.clear()
            got_upper = gate.run_state("RUN-1")
            self.assertEqual(got_upper["approval_id"], ids[2])
            self.assertEqual(loaded, [ids[2]])


class ConcurrentRunIndexStressTests(unittest.TestCase):
    def test_concurrent_requests_draw_failures_decisions_and_run_state_stay_consistent(self) -> None:
        clock = Clock()

        def flaky_draw(approval_id: str, _digest: str, _raw: bytes) -> None:
            if int(approval_id[-2:], 16) % 5 == 0:
                raise RuntimeError("transient draw error")

        gate = ApprovalGate(flaky_draw, authenticate, clock, ttl_seconds=300, max_retained=32)
        workers = 8
        rounds = 60
        barrier = threading.Barrier(workers)
        errors: list[BaseException] = []

        def worker(tid: int) -> None:
            try:
                barrier.wait(10.0)
                for step in range(rounds):
                    run_id = f"run-{(tid + step) % 6}"
                    eff = _note(run_id, tid=tid, step=step)
                    try:
                        aid, dig = gate.request(eff)
                    except RuntimeError:
                        gate.run_state(run_id)
                        continue
                    if step % 3 == 0:
                        gate.decide(aid, dig, OPERATOR_TOKEN, True)
                        gate.take(aid, eff)
                    elif step % 3 == 1:
                        gate.decide(aid, dig, OPERATOR_TOKEN, False)
                    gate.run_state(run_id)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(idx,), daemon=True) for idx in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30.0)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])

        with gate._lock:
            live_in_map = sum(1 for item in gate._approvals.values() if item.state not in {"used", "vetoed", "expired"})
            self.assertEqual(gate._live, live_in_map)
            indexed_ids = {aid for bucket in gate._by_run.values() for aid in bucket}
            self.assertEqual(indexed_ids, set(gate._approvals))
            self.assertEqual(set(gate._run_heaps), set(gate._by_run))
            self.assertLessEqual(len(gate._tombstones), 32)
            self.assertTrue(all(bool(bucket) for bucket in gate._by_run.values()))
            for key, bucket in gate._by_run.items():
                self.assertLessEqual(len(gate._run_heaps[key]), 2 * len(bucket) + 64)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == "__main__":
    unittest.main()
