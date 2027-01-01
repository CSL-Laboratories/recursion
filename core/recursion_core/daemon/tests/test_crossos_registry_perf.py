"""Cross-OS registry work bounds, commit visibility and restart ordering."""

import json
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest import mock

from recursion_core.control.registry import StaleGeneration
from recursion_core.daemon import _crossos_registry as registry, _crossos_store
from recursion_core.events.db import StoreError


class ReadCounts(dict):
    def __init__(self, runs):
        super().__init__(runs)
        self.reads = []

    def __getitem__(self, key):
        self.reads.append(key)
        return super().__getitem__(key)

    def values(self):
        raise AssertionError("pending-stop check walked all runs")


class RegistryTests(unittest.TestCase):
    def setUp(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.path = os.path.join(root, "runs.db")
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(_crossos_store._RUNS_SCHEMA_SQL)
        self.enterContext(mock.patch.object(registry, "_open_runs_sqlite", self.open_db))

    def open_db(self, state):
        return sqlite3.connect(self.path, check_same_thread=False), self.path

    def registry(self, **kwargs):
        return self.enterContext(closing(registry.DurableLocalRunRegistry("state", **kwargs)))

    def test_reconcile_reads_only_pending_runs_in_list_order(self):
        reg = self.registry(defer_ephemeral_runs=True)
        for i in range(80):
            reg.put(dict(run_id=str(i), engine="recursion_loop", state="running"))
        reg._runs = ReadCounts(reg._runs)
        self.assertFalse(reg.has_stop_pending())
        for rid in ("9", "2", "10"):
            reg.compare_and_swap(rid, 1, dict(state="stop_pending", cgroup="cg-" + rid, stop={"requested": True}))
        tree = mock.Mock()
        tree.poll_pending_stop.return_value = False, None
        reconciler = registry.CrossOSExitReconciler(reg, tree, None)
        reconciler.reconcile_all()
        self.assertEqual(reg._runs.reads, ["10", "2", "9"])
        self.assertEqual(tree.poll_pending_stop.call_args_list, [mock.call("cg-" + rid) for rid in ("10", "2", "9")])
        with mock.patch.object(reg, "list", return_value=[]) as listing:
            reconciler.reconcile_all()
            listing.assert_called_once_with()
        for rid in ("9", "10", "2"):
            reg.compare_and_swap(rid, 2, dict(state="running", engine="recursion_loop"))
        self.assertFalse(reg.has_stop_pending())
        reg.close()
        self.assertFalse(self.registry().has_stop_pending())

    def test_stop_meta_failure_rolls_back_both_tables_and_pending_state(self):
        reg = self.registry()
        rec = reg.put(dict(run_id="r", state="stop_pending", cgroup="cg", cgroup_marker="m"))
        stop = dict(rec, state="stopped", stop_attestation=dict(proof="empty", generation=1, member_ids=[],
                                                              cgroup="cg", cgroup_marker="m"))
        reg._conn.execute("CREATE TRIGGER fail BEFORE INSERT ON crossos_run_meta "
                          "BEGIN SELECT RAISE(ABORT, 'meta'); END")
        with self.assertRaises(StoreError) as error:
            reg.put(stop)
        self.assertEqual((error.exception.code, error.exception.detail), ("store_unavailable", "runs_db_write:IntegrityError"))
        self.assertFalse(reg._conn.in_transaction)
        for reader in (reg, self.registry()):
            self.assertTrue(reader.has_stop_pending())
            self.assertEqual(reader.get("r"), rec)
            self.assertIsNone(reader.get_meta("r"))
        reg._conn.execute("DROP TRIGGER fail")
        reg.put(stop)
        for reader in (reg, self.registry()):
            self.assertFalse(reader.has_stop_pending())
            self.assertEqual(reader.get("r")["generation"], 2)
            self.assertTrue(reader.get_meta_observed("r").stop_requested)

    def test_only_the_winning_generation_affects_pending_state(self):
        reg = self.registry()
        reg.put(dict(run_id="run", state="running"))
        barrier = threading.Barrier(2, timeout=10)
        reg.commit_gate = lambda _: barrier.wait()

        def compete(state):
            try:
                return reg.compare_and_swap("run", 1, {"state": state})["state"]
            except StaleGeneration as exc:
                return exc.expected, exc.actual

        with ThreadPoolExecutor(2) as pool:
            answers = list(pool.map(compete, ["running", "stop_pending"]))
        winner = reg.get("run")["state"]
        self.assertCountEqual(answers, [winner, (1, 2)])
        for reader in (reg, self.registry()):
            self.assertEqual(reader.has_stop_pending(), winner == "stop_pending")
            self.assertEqual(reader.get("run")["state"], winner)

    def test_custom_state_equality_is_checked_at_read_time(self):
        class MutableState(str):
            pending = False

            def __eq__(self, other):
                return self.pending if other == "stop_pending" else super().__eq__(other)

        reg = self.registry()
        reg.put(dict(run_id="r", state=MutableState("running")))
        self.assertFalse(reg.has_stop_pending())
        MutableState.pending = True
        self.assertTrue(reg.has_stop_pending())

    def test_load_refuses_in_run_json_then_meta_then_generation_order(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.executemany("INSERT INTO crossos_runs VALUES(?, ?, 0)",
                           [("c", "{"), ("a", '{"run_id":"a","generation":0}'), ("b", '[]')])
            db.execute("INSERT INTO crossos_run_meta(run_id, observed_json, updated_at) VALUES('d','{',0)")
            for rid, detail in (("b", "invalid_run_record:b"), ("c", "invalid_run_json:c"), ("d", "invalid_meta_json:d")):
                db.commit()
                with self.assertRaises(StoreError) as error:
                    self.registry()
                self.assertEqual((error.exception.code, error.exception.detail), ("store_corrupt", detail))
                db.execute("DELETE FROM crossos_runs WHERE run_id=?", (rid,))
            db.execute("DELETE FROM crossos_run_meta")
            db.commit()
        with self.assertRaises(StaleGeneration):
            self.registry()

    def test_member_snapshots_isolate_lists_and_keep_default_identity(self):
        reg = self.registry()
        for members in ([(1, "ct")], [[2, "other"]]):
            reg.save_member_pids("r", members, clean_shutdown=True)
            expected = [members[0][:]]
            if isinstance(members[0], list):
                members[0][0] = 0
            members.clear()
            first, second, default = reg.get_meta_fields("r", ("member_pids", "member_pids", "missing"), members)
            self.assertIs(default, members)
            if isinstance(first[0], list):
                first[0][1] = "changed"
            first.clear()
            self.assertEqual(second, expected)
            self.assertEqual(reg.get_meta_field("r", "member_pids"), expected)

    def test_full_snapshot_copies_members_and_nested_results(self):
        reg = self.registry()
        reg.save_member_pids("r", [(1, "ct")])
        reg.save_observation("r", observed={"state": "running"}, result={"nested": [["ok"]]})
        for item in (reg.get_meta("r"), reg.all_meta()["r"]):
            item["member_pids"].append((2, "changed"))
            item["result"]["nested"][0].clear()
        self.assertEqual(reg.get_meta_fields("r", ("member_pids", "result")), ([(1, "ct")], {"nested": [["ok"]]}))

    def test_patched_decoder_keeps_ownership_of_its_result(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("INSERT INTO crossos_runs VALUES('r', '{}', 0)")
            db.commit()
        decoded = dict(run_id="r", state="running", extra=[])
        with mock.patch.object(registry.json, "loads", return_value=decoded) as load:
            reg = self.registry()
            load.assert_called_once_with("{}")
        self.assertNotIn("generation", decoded)
        decoded["extra"].append("changed")
        self.assertEqual(reg.get("r")["extra"], [])

    def test_one_large_record_does_not_force_a_second_copy_of_every_row(self):
        rows = [(str(i), json.dumps({"run_id": str(i), "state": "running"})) for i in range(50)]
        rows.append(("z", json.dumps({"run_id": "z", "extra": [{} for _ in range(200)]})))
        with closing(sqlite3.connect(self.path)) as db:
            db.executemany("INSERT INTO crossos_runs VALUES(?, ?, 0)", rows)
            db.commit()
        with mock.patch.object(registry.copy, "deepcopy", wraps=registry.copy.deepcopy) as copies:
            reg = self.registry()
        self.assertLessEqual(copies.call_count, 1)
        self.assertEqual(len(reg.list()), 51)

    def test_sorted_encoding_and_patched_encoder_failure_precede_writes(self):
        reg = self.registry()
        reg.save_observation("r", observed={"state": "running", "detail": "\u00e9"}, result={"z": 0, "a": 1})
        with mock.patch.object(registry.json, "dumps", side_effect=ValueError("encode")) as encode:
            with self.assertRaisesRegex(ValueError, "encode"):
                reg.put(dict(run_id="r", state="stop_pending"))
            self.assertEqual(encode.call_args.kwargs, {"sort_keys": True})
        self.assertFalse(reg.has_stop_pending())
        self.assertIsNone(reg.get("r"))
        row = reg._conn.execute("SELECT observed_json, result_json FROM crossos_run_meta").fetchone()
        self.assertEqual(row, ('{"detail": "\\u00e9", "state": "running"}', '{"a": 1, "z": 0}'))
        self.assertEqual(json.loads(row[0])["detail"], "\u00e9")

    def test_restart_reserves_live_owners_before_legacy_rows_and_metadata(self):
        reg = self.registry()
        for rid, state in (("b", "running"), ("a", "start_failed"), ("c", "running")):
            reg.put(dict(run_id=rid, state=state, cgroup="shared"))
        reg.save_observation("b", observed={"state": "terminated"}, cgroup="other")
        tree = mock.Mock()
        registry.CrossOSExitReconciler(reg, tree, mock.Mock()).adopt_on_startup()
        self.assertEqual(tree.reserve_cgroup_owner.call_args_list, [
            mock.call("shared", "c"), mock.call("shared", "a"), mock.call("shared", "b"), mock.call("other", "b")])
