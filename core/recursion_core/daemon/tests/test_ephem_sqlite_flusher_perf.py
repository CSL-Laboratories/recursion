"""Exact SQLite text, snapshot boundaries and working space for ephemeral batches."""

import json
import os
import sqlite3
import threading
import tracemalloc
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from recursion_core.daemon import _crossos_store as store, _ephem_sqlite_flusher as ef
from recursion_core.events import db as events_db


class SerializationTests(unittest.TestCase):
    def test_python_record_dialect(self):
        record = {"\U00010000": 3.0, "\ue000": -0.0, "a": (2**80, float("nan"), float("inf"), "\ud800")}
        expected = (r'{"a": [1208925819614629174706176, NaN, Infinity, "\ud800"], '
                    r'"\ue000": -0.0, "\ud800\udc00": 3.0}')
        self.assertEqual(ef._record_json(record), expected)
        self.assertEqual(ef._record_json({3: False, 2: None}), '{"2": null, "3": false}')
        with self.assertRaises(TypeError):
            ef._record_json({"a": 1, 2: "b"})
        cycle = []
        cycle.append(cycle)
        with self.assertRaisesRegex(ValueError, "Circular reference"):
            ef._record_json(cycle)

    def test_large_values_match_stdlib_on_the_active_backend(self):
        prefix = "a: b, c" * 4096
        for text in ("a" * 16384, "b" * 16385, "x" * 262142, "y" * 262143,
                     prefix + "".join(map(chr, range(127))), prefix + "\x7f", prefix + "\ud800",
                     prefix + "\U00010000", "\\" * 65536, prefix + "\0" * 65536):
            record = {'"\udfff': text}
            expected = json.dumps(record, sort_keys=True)
            self.assertEqual(ef._freeze_run_record("id", record).payload, expected)
            self.assertEqual(ef._prepare_observation({}, record, None, None)[3], expected)

    def test_only_eligible_strings_reach_native_dispatch(self):
        from recursion_core.plugin_security import _native_dispatch as nd

        class Text(str):
            pass

        text = "line, a: b\n" * 2048
        encoded = b'"' + br"line, a: b\n" * 2048 + b'"'
        native = Mock(return_value=encoded)
        with (patch.dict(os.environ, RECURSION_NATIVE="auto"),
              patch.object(nd, "impl", return_value=native) as resolve):
            for record in ({"x": text + "\x7f"}, {"x": text + "\udfff"}, {"x": Text(text)},
                           {"x": text, "y": -0.0}, {"x": "\n" * 65536}, {1: text}):
                self.assertEqual(ef._record_json(record), json.dumps(record, sort_keys=True))
            record = {"\xe9": text}
            expected = json.dumps(record, sort_keys=True)
            with patch.dict(os.environ, RECURSION_NATIVE="0"):
                self.assertEqual(ef._record_json(record), expected)
            resolve.assert_not_called()
            self.assertEqual(ef._record_json(record), expected)
            resolve.assert_called_once_with("jcs_canonicalize")
            native.assert_called_once_with(text, profile=nd.V0)
            native.return_value = b'"truncated"'
            self.assertEqual(ef._record_json(record), expected)
            for error in (ValueError("E_JCS_SIZE"), nd.NativeDispatchError("E_JCS_SIZE"), ImportError()):
                native.side_effect = error
                self.assertEqual(ef._record_json(record), expected)

    def test_native_failures_propagate_unchanged(self):
        from recursion_core.plugin_security import _native_dispatch as nd

        with patch.dict(os.environ, RECURSION_NATIVE="auto"), patch.object(nd, "impl") as resolve:
            for error in (nd.NativeDispatchError("E_NATIVE_SHADOW_DIVERGENCE"),
                          nd.NativeDispatchError("E_NATIVE_UNAVAILABLE"), RuntimeError("encoder failed")):
                with self.subTest(error=error):
                    resolve.return_value.side_effect = error
                    with self.assertRaises(type(error)) as caught:
                        ef._record_json({"x": "a" * 20000})
                    self.assertIs(caught.exception, error)

    def test_missing_wheel_falls_back_only_in_auto(self):
        from recursion_core.plugin_security import _native_dispatch as nd

        record = {"x": "a" * 20000}
        with patch.object(nd, "_probe_for", return_value=None), patch.dict(os.environ, RECURSION_NATIVE="auto"):
            self.assertIs(nd.impl("jcs_canonicalize"), nd._canonicalize)
            self.assertEqual(ef._record_json(record), json.dumps(record, sort_keys=True))
            with patch.dict(os.environ, RECURSION_NATIVE="1"), self.assertRaises(nd.NativeDispatchError) as caught:
                ef._record_json(record)
            self.assertEqual(caught.exception.code, "E_NATIVE_REQUIRED")

    def test_json_hook_and_recursion_refusals(self):
        dumps = Mock(side_effect=["obs", "res", "run", "members"])
        with patch.object(ef, "json", SimpleNamespace(dumps=dumps)):
            self.assertEqual(ef._prepare_observation({}, {"a": 1}, None, None)[2:], ("obs", "res"))
            self.assertEqual(ef._record_json({"a": "x" * 20000}), "run")
            self.assertEqual(ef._meta_row_args("r", {"member_pids": [(1, "t")]})[8], "members")
            self.assertEqual(dumps.call_args_list, [
                call({}, sort_keys=True), call({"a": 1}, sort_keys=True),
                call({"a": "x" * 20000}, sort_keys=True),
                call({"clean_shutdown": False, "members": [[1, "t"]]}, sort_keys=True)])
            dumps.side_effect = RecursionError()
            with self.assertRaisesRegex(ValueError, "^record nested too deeply$"):
                ef._record_json({})
            with self.assertRaises(RecursionError):
                ef._prepare_observation({}, None, None, None)

    def test_failed_drain_replays_arrivals_over_durable_rows(self):
        writes = []
        lock = threading.RLock()

        def write(batch, relax):
            self.assertFalse(queue._q_lock.locked())
            writes.append(([(rid, cur["pid"]) for rid, cur, _ in batch], relax))
            if len(writes) == 1:
                queue.enqueue_locked_state("c", {"pid": 3}, None, durable=True)
                queue.enqueue_locked_state("a", {"pid": 4}, None)
                raise sqlite3.OperationalError("busy")
            self.assertEqual(batch[0][2].payload, '{"state": "running"}')

        queue = ef.EphemeralSqliteFlusher(lock, write)
        queue.enqueue_locked_state("a", {"pid": 1}, {"state": "running"}, durable=True)
        queue.enqueue_locked_state("b", {"pid": 2}, None)
        with lock, self.assertRaises(sqlite3.OperationalError):
            queue.flush_locked(relax=True)
        self.assertEqual(queue._durable_ids, {"a", "c"})
        with lock:
            queue.flush_locked(relax=True)
        self.assertEqual(writes, [([("a", 1), ("b", 2)], False), ([("a", 4), ("b", 2), ("c", 3)], False)])
        self.assertFalse(queue.has_pending())
        self.assertFalse(queue._durable_ids)


class RowTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(store._RUNS_SCHEMA_SQL)

    def test_frozen_and_plain_rows_share_run_time_and_keep_order(self):
        observed = {"state": "done", "exit_code": 0}
        result = {"value": [1]}
        obs, res, obs_s, res_s = ef._prepare_observation(observed, result, 0, None)
        result["value"].append(2)
        observed.clear()
        self.assertEqual((obs["state"], res["value"]), ("done", [1]))
        pair = [11, "ct"]
        cur = {"observed": obs, "result": res, "exit_code": 0, "member_pids": [pair], "job_name": "job"}
        frozen = ef._freeze_meta_row("b", cur, obs_s, res_s)
        run = ef._freeze_run_record("b", result)
        pair[0] = 99
        result.clear()
        batch = [("b", frozen, run), ("a", {"pid": 2}, {"a": True}), ("c", {}, None)]
        clock = SimpleNamespace(time=iter([10.0, 11.0, 12.0]).__next__)
        with patch.object(ef, "time", clock):
            ef._write_rows(self.db, batch, background=True)
        self.assertEqual(self.db.execute("SELECT * FROM crossos_runs ORDER BY rowid").fetchall(), [
            ("b", '{"value": [1, 2]}', 10.0), ("a", '{"a": true}', 10.0)])
        self.assertEqual(self.db.execute("SELECT * FROM crossos_run_meta ORDER BY rowid").fetchall(), [
            ("b", None, None, None, None, '{"exit_code": 0, "state": "done"}', '{"value": [1]}', 0,
             '{"clean_shutdown": false, "job_name": "job", "members": [[11, "ct"]]}', 10.0),
            ("a", 2, None, None, None, None, None, None, None, 11.0),
            ("c", None, None, None, None, None, None, None, None, 12.0)])

    def test_bad_second_run_precedes_any_meta_and_restores_timeout(self):
        self.db.execute("PRAGMA busy_timeout=1234")
        batch = [("a", {"pid": False}, {}), ("b", {}, {"x": object()})]
        with (patch.object(ef, "_meta_args") as meta, self.assertRaisesRegex(TypeError, "serializable")):
            ef._write_rows(self.db, batch, background=True)
        meta.assert_not_called()
        self.assertEqual(self.db.execute("SELECT run_id FROM crossos_runs").fetchall(), [("a",)])
        self.assertEqual(self.db.execute("PRAGMA busy_timeout").fetchone(), (1234,))
        self.db.rollback()
        self.assertEqual(self.db.execute("SELECT * FROM crossos_runs").fetchall(), [])

    def test_refusal_order_and_shutdown_proof(self):
        class BindAsOther(str):
            def __conform__(self, protocol):
                return "other"

        with self.assertRaisesRegex(TypeError, "^run_id$"):
            ef._freeze_run_record(BindAsOther("run"), {"bad": object()})
        with self.assertRaisesRegex(OverflowError, "^pid$"):
            ef._meta_row_args("r", {"pid": 1 << 63, "pgid": False, "cgroup": "\udfff"})
        with self.assertRaisesRegex(TypeError, "^member_create_time$"):
            ef._meta_row_args("r", {"member_pids": [(1, BindAsOther("ct"))]})
        with self.assertRaises(UnicodeEncodeError):
            ef._meta_row_args("r", {"member_pids": [(1, "\ud800")]})
        prefix = ("r", None, None, None, None, None, None, None)
        with self.assertRaises(events_db.StoreError) as caught:
            ef._decode_meta_row((*prefix, '{"clean_shutdown":false,"clean_shutdown":true}'))
        self.assertEqual((caught.exception.code, caught.exception.detail), ("store_corrupt", "invalid_meta_json:r"))
        bad = '{"clean_shutdown":true,"members":[[true,"t"]]}'
        self.assertFalse(ef._decode_meta_row((*prefix, bad))["clean_shutdown"])

    def test_tuple_members_do_not_allocate_a_second_tree(self):
        members = [(i, str(i)) for i in range(4096)]
        expected = json.dumps({"clean_shutdown": False, "members": members}, sort_keys=True)
        if not tracemalloc.is_tracing():
            tracemalloc.start()
            self.addCleanup(tracemalloc.stop)
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        actual = ef._meta_row_args("r", {"member_pids": members})[8]
        peak = tracemalloc.get_traced_memory()[1] - before
        self.assertEqual(actual, expected)
        self.assertLess(peak, 2 * len(expected) + 32768)


if __name__ == "__main__":
    unittest.main()
