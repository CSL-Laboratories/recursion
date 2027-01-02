"""Flight retry, observer, input, summary and capture regression tests."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.workspace import _dwpd as dwpd
from recursion_core.workspace import _dwpd_retry as retry
from recursion_core.workspace import _flight_control as control
from recursion_core.workspace import _flight_handlers as handlers
from recursion_core.workspace import _flight_schema as schema
from recursion_core.workspace import _flight_summary_cache as summaries
from recursion_core.workspace import _flight_workspace_capture as capture
from recursion_core.workspace import _types as wt
from recursion_core.workspace._flight_store import _compute_envelope_hmac


BAD_LIMITS = (True, -1, 1.5, "3", float("inf"), float("-inf"), float("nan"))


class TempCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()


class RetryTests(TempCase):
    def setUp(self):
        super().setUp()
        self.db = self.root / "test.db"
        self.path = dwpd.dwpd_sidecar_path(self.db)
        self.doc = dict(schema=dwpd.DWPD_LEDGER_SCHEMA, bytes_written=10, day_ordinal=1)
        self.path.write_bytes(json.dumps(self.doc).encode("ascii"))

    def flush(self, *, day=1, spent=20, today=1, retrying=True):
        pending = self.db, day, spent, {"db": 0}, dwpd.WalState()
        return retry.flush_pending_clean_ledger(pending, cur_day_ordinal=today, retrying=retrying)

    def test_invalid_ledger_cannot_be_overwritten_or_reported_as_spend(self):
        for fields in ({"schema": "other"}, {"day_ordinal": True}, {"bytes_written": -1},
                       {"bytes_written": 2 ** 63}, {"pending_bytes": False}, {"pending_kind": []},
                       {"last_observed_files": {"wal": True}}, {"last_observed_wal": {"page_size": -1}}):
            raw = json.dumps({**self.doc, **fields}).encode("ascii")
            self.path.write_bytes(raw)
            with self.subTest(fields=fields):
                with self.assertRaisesRegex(ValueError, "dwpd ledger"):
                    self.flush()
                self.assertEqual(self.path.read_bytes(), raw)

    def test_invalid_retry_inputs_fail_before_lock_or_write(self):
        for fields in ({"spent": -1}, {"spent": False}, {"today": True}, {"today": -1},
                       {"day": 1.0}, {"retrying": 1}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.flush(**fields)

    def test_sidecar_growth_after_initial_stat_is_bounded(self):
        size = self.path.stat().st_size
        grown = self.path.read_bytes() + b" " * 100

        def grow(_):
            self.path.write_bytes(grown)
            return None

        with mock.patch.object(dwpd, "_MAX_SIDECAR_BYTES", size), mock.patch.object(retry._tl, "_take_lock", grow):
            with self.assertRaisesRegex(ValueError, "too large"):
                self.flush(spent=5)
        self.assertEqual(self.path.read_bytes(), grown)

    def test_both_reads_check_the_open_descriptor_and_close_on_refusal(self):
        real_fstat = os.fstat
        for fail_at in (1, 2):
            seen = []

            def check(fd):
                seen.append(fd)
                if len(seen) == fail_at:
                    return SimpleNamespace(st_mode=stat.S_IFIFO, st_size=0)
                return real_fstat(fd)

            with (self.subTest(read=fail_at), mock.patch.object(retry._tl, "_take_lock", return_value=17),
                  mock.patch.object(retry._tl, "_drop_lock") as drop, mock.patch.object(os, "fstat", check)):
                with self.assertRaisesRegex(ValueError, "regular file"):
                    self.flush()
                drop.assert_called_once_with(17)
                with self.assertRaises(OSError):
                    real_fstat(seen[-1])

    def test_growth_during_read_is_limited_and_both_locks_are_released(self):
        size = self.path.stat().st_size
        held = retry.sidecar_lock(self.db)
        with (mock.patch.object(dwpd, "_MAX_SIDECAR_BYTES", size),
              mock.patch.object(retry._tl, "_take_lock", return_value=17),
              mock.patch.object(retry._tl, "_drop_lock") as drop,
              mock.patch.object(os, "read", side_effect=[self.path.read_bytes(), b"x"]) as read):
            with self.assertRaisesRegex(ValueError, "too large"):
                self.flush(spent=5)
            self.assertEqual([call.args[1] for call in read.call_args_list], [size + 1, 1])
            drop.assert_called_once_with(17)
        self.assertFalse(held.locked())

    def test_negative_file_baseline_is_not_persisted_as_zero(self):
        pending = self.db, 1, 20, {"db": -1}, dwpd.WalState()
        with self.assertRaises(ValueError):
            retry.flush_pending_clean_ledger(pending, cur_day_ordinal=1)

    def test_nul_never_becomes_a_lock_key(self):
        with self.assertRaises(ValueError):
            retry.sidecar_lock("a\x00b")


class Service:
    def __init__(self):
        self.lock = threading.Lock()
        self.active = 0

    def enter_flight_op(self):
        with self.lock:
            self.active += 1
        return True

    def leave_flight_op(self):
        with self.lock:
            self.active -= 1


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.service = Service()
        self.ctrl = control.DaemonFlightController(self.service)
        self.addCleanup(self.ctrl.stop)

    def test_extra_roots_are_whole_nonempty_paths(self):
        for bad in ("some/path", b"abc", ("",), ("bad\0path",), (b"foo",)):
            with self.subTest(roots=bad), self.assertRaises(ValueError):
                control.DaemonFlightController(self.service, workspace_roots=bad)

    def test_invalid_rotation_reserve_is_not_silently_rounded(self):
        for bad in BAD_LIMITS:
            with self.subTest(value=bad), self.assertRaises(ValueError):
                self.ctrl._rotate_tbw1_if_needed(reserve_bytes=bad)

    def test_rotation_leaves_nonregular_entries_alone(self):
        self.service.reset_recorder = mock.Mock()
        special = SimpleNamespace(st_mode=stat.S_IFIFO)
        with (mock.patch.object(control.persist, "load_dwpd_ledger", return_value=0),
              mock.patch.object(control.persist, "save_dwpd_ledger"),
              mock.patch.object(os.path, "lexists", return_value=True),
              mock.patch.object(os, "lstat", return_value=special), mock.patch.object(os, "unlink") as unlink):
            self.ctrl._do_rotate_tbw1_locked(Path("example"), 1)
        unlink.assert_not_called()

    def test_rubric_counts_toward_memory_only_budget(self):
        ctrl = control.DaemonFlightController(self.service, max_cache_ram_bytes=4096)
        self.addCleanup(ctrl.stop)
        with control.flight_recorder.CausalFlightRecorder() as recorder:
            with mock.patch.object(ctrl, "_daemon_recorder", return_value=recorder):
                result = ctrl.handle_record({"bundle_id": "big", "rubric": {"checks": [
                    {"check_id": "c", "kind": "file_contains", "path": "/a", "expected": "x" * 5000}]}})
        self.assertEqual(result["code"], "budget_exceeded")
        self.assertNotIn("big", ctrl._bundles)

    def test_early_result_is_owned_before_start_arrives(self):
        result = dict(status="error", exit_code=1, text="original")
        self.ctrl.on_run_result("run1", result)
        result.update(status="ok", exit_code=0, text="changed")
        with mock.patch.object(self.ctrl, "_build_run_bundle") as build:
            self.ctrl.on_run_event("run.start", {}, {"code": "started", "run_id": "run1"})
        record = build.call_args.args[1]
        self.assertEqual((record["state"], record["claim"], record["result"]["exit_code"]), ("failed", "original", 1))
        self.assertEqual(self.service.active, 0)

    def test_duplicate_pre_start_does_not_leave_thread_local_tokens(self):
        params = dict(tenant="t", engine="e", prompt="p", cwd="ws")
        for _ in range(3):
            self.ctrl.on_run_pre_start("before", "token", params)
        self.ctrl.on_run_pre_start("after", "token", params)
        self.assertEqual(self.ctrl._pre_start_local.tokens, [])

    def test_failed_memory_only_replacement_preserves_last_record(self):
        with self.ctrl._lock:
            self.assertTrue(self.ctrl._cache_bundle_locked("id", "first", None, {}, disk_backed=False, entry_bytes=10))
            self.assertFalse(self.ctrl._cache_bundle_locked(
                "id", "second", None, {}, disk_backed=False, entry_bytes=self.ctrl.max_cache_ram_bytes + 1))
            self.assertEqual(self.ctrl._cache_ram_bytes, 10)
            self.assertEqual(self.ctrl._bundles["id"][0], "first")

    def test_failed_attach_undoes_registration_and_observers(self):
        registry = mock.Mock()
        registry.starter.add_result_observer.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.ctrl.start(SimpleNamespace(control=registry))
        registry.remove_flight_observer.assert_called_once_with(self.ctrl.on_run_event)
        registry.remove_flight_pre_start_observer.assert_called_once_with(self.ctrl.on_run_pre_start)
        self.assertEqual(registry.unregister_control_method.call_count, len(control.FLIGHT_METHODS))
        self.assertIsNone(self.ctrl._control)

    def test_query_preserves_read_errors(self):
        for code in ("unavailable", "bundle_corrupt"):
            err = {"code": code, "detail": "read failed"}
            with self.subTest(code=code), mock.patch.object(self.ctrl, "_load_bundle", return_value=(None, None, None, err)):
                self.assertEqual(self.ctrl.handle_record({"mode": "query", "bundle_id": "a"}), err)

    def test_queue_constructor_failure_rolls_back_admission(self):
        queue = self.ctrl._prelim
        with mock.patch.object(threading, "Thread", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            queue.submit("one", {}, False, finalized=True)
        self.assertEqual((queue.has_pending(), self.service.active, len(queue._queue)), (False, 0, 0))
        with mock.patch.object(threading, "Thread", side_effect=RuntimeError):
            self.assertFalse(queue.submit("two", {}, False))
        self.assertEqual((queue.has_pending(), self.service.active), (False, 0))

    def test_interrupted_clock_does_not_leak_flight_op(self):
        with mock.patch.object(handlers.time, "monotonic", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.ctrl._prelim.submit("one", {}, False)
        self.assertEqual(self.service.active, 0)

    def test_queue_owns_nested_metadata_before_returning(self):
        entered, release = threading.Event(), threading.Event()
        built = []

        def build(rid, record, **kwargs):
            if rid == "one":
                entered.set()
                release.wait(10)
            else:
                built.append(record["events"][0]["args"]["text"])

        queue = self.ctrl._prelim
        with mock.patch.object(self.ctrl, "_build_run_bundle", build):
            try:
                self.assertTrue(queue.submit("one", {}, False))
                queue.drain(0)
                self.assertTrue(entered.wait(5))
                args = {"text": "early"}
                self.assertTrue(queue.submit("two", {"events": [{"args": args}]}, False))
                args["text"] = "late"
            finally:
                release.set()
                self.assertTrue(queue.drain(5))
        self.assertEqual((built, self.service.active), (["early"], 0))


class SchemaTests(unittest.TestCase):
    def test_bare_root_is_not_an_allowlist(self):
        for roots in ("root", b"root"):
            with self.subTest(roots=roots):
                path, err = schema.validate_contained_workspace_dir("abc", roots)
                self.assertIsNone(path)
                self.assertEqual(err["code"], "scope_refused")

    def test_actions_own_the_validated_nested_arguments(self):
        nested = [{"n": [1]}]
        actions, err = schema._parse_actions([{"tool": "log", "args": {"entries": nested}}])
        self.assertIsNone(err)
        nested[0]["n"].append(float("inf"))
        self.assertEqual(actions[0].args["entries"], [{"n": [1]}])

    def test_action_list_cannot_grow_during_parsing(self):
        class Grow(dict):
            def keys(self):
                steps.append({"tool": "extra"})
                return super().keys()

            def __iter__(self):
                return super().__iter__()

        steps = [Grow(tool="first")]
        with mock.patch.object(schema, "MAX_STEPS", 1):
            actions, err = schema._parse_actions(steps)
        self.assertIsNone(err)
        self.assertEqual([a.tool for a in actions], ["first"])

    def test_rubric_checks_cannot_grow_during_validation(self):
        class Grow(dict):
            def keys(self):
                checks.append({"check_id": "late", "kind": "all_tool_exits_ok"})
                return super().keys()

            def __iter__(self):
                return super().__iter__()

        checks = [Grow(check_id="first", kind="all_tool_exits_ok")]
        with mock.patch.object(schema, "MAX_RUBRIC_CHECKS", 1):
            rubric, err = schema._parse_rubric({"checks": checks})
        self.assertIsNone(err)
        self.assertEqual([c.check_id for c in rubric.checks], ["first"])

    def test_ambient_permissions_cannot_change_while_flags_are_read(self):
        permissions = ["read"]

        class Flags(dict):
            def keys(self):
                permissions.append("write")
                return super().keys()

            def __iter__(self):
                return super().__iter__()

        ambient, err = schema._parse_ambient({"permissions": permissions, "feature_flags": Flags(debug=False)})
        self.assertIsNone(err)
        self.assertEqual(ambient.permissions, ("read",))

    def test_repeated_base_file_cannot_silently_overwrite(self):
        class Repeated(dict):
            def items(self):
                return (("/x", "first"), ("/x", "second"))

        files, err = schema._parse_base_files(Repeated(), 1000)
        self.assertIsNone(files)
        self.assertEqual(err["code"], "request_invalid")

    def test_binary_flags_and_fallback_paths_are_validated_as_dispatched(self):
        for step in ({"tool": "vfs.write", "path": "/x", "args": {"is_binary": 1, "content_b64": "YQ=="}},
                     {"tool": "vfs.ls", "args": {"path": False}},
                     {"tool": "vfs.search", "args": {"path": "/../x", "pattern": "x"}}):
            with self.subTest(step=step):
                actions, err = schema._parse_actions([step], "corrected_actions")
                self.assertIsNone(actions)
                self.assertEqual(err["code"], "request_invalid")
                self.assertTrue(err["detail"].startswith("corrected_actions_"))

    def test_base_file_budget_requires_an_exact_count(self):
        for bad in BAD_LIMITS:
            with self.subTest(limit=bad):
                self.assertEqual(schema._parse_base_files({}, bad)[1]["code"], "request_invalid")

    def test_count_actual_base_files_even_if_mapping_understates_its_size(self):
        class UnderCount(dict):
            def __len__(self):
                return 0

        with mock.patch.object(schema, "MAX_BASE_FILES", 1):
            files, err = schema._parse_base_files(UnderCount({"/a": "", "/b": ""}), 1000)
        self.assertIsNone(files)
        self.assertEqual(err, {"code": "request_invalid", "detail": "base_files"})

    def test_oversized_base64_is_refused_before_decoding(self):
        with (mock.patch.object(schema, "MAX_BASE_FILE_BYTES", 3),
              mock.patch.object(schema.base64, "b64decode", side_effect=AssertionError("decoded oversized input"))):
            self.assertEqual(schema._parse_base_files({"/a": {"b64": "AAAAAA=="}}, 10)[1]["detail"],
                             "base_file_too_large")
            step = {"tool": "vfs.write", "path": "/x", "args": {"content_b64": "AAAAAA=="}}
            self.assertEqual(schema._parse_actions([step])[1]["detail"], "steps_content_too_large:0")


class SummaryTests(unittest.TestCase):
    sig = (1, 2, 3, 4, 5)
    key = b"k"

    def setUp(self):
        self.cache = summaries.BoundedSummaryCache(10_000)
        self.row = {"touched_paths": ["/a"]}
        self.cache.put_entry("id", self.sig, self.key, self.row)

    def test_overlapping_replacements_charge_only_the_winner(self):
        entered, release = threading.Event(), threading.Event()
        estimate = summaries.estimate_summary_entry_bytes

        def delayed(bid, sig, row):
            if row == {"first": 1}:
                entered.set()
                self.assertTrue(release.wait(5))
            return estimate(bid, sig, row)

        with mock.patch.object(summaries, "estimate_summary_entry_bytes", delayed), ThreadPoolExecutor(1) as pool:
            future = pool.submit(self.cache.put_entry, "id", self.sig, self.key, {"first": 1})
            try:
                self.assertTrue(entered.wait(5))
                self.assertTrue(self.cache.put_entry("id", self.sig, self.key, {"second": 2}))
            finally:
                release.set()
            self.assertTrue(future.result(timeout=5))
        self.assertEqual(self.cache.get_entry("id", self.sig, self.key), (True, {"first": 1}))
        self.cache.pop("id")
        self.assertEqual(self.cache.bytes_used, 0)

    def test_estimator_bounds_the_depth_of_caller_owned_rows(self):
        row = {}
        for _ in range(200):
            row = {"child": row}
        with self.assertRaises(ValueError):
            summaries.estimate_summary_entry_bytes("id", self.sig, row)

    def test_large_keys_are_charged_to_the_budget(self):
        for key, row in ((self.key, {"x" * 20_000: 1}), (b"x" * 20_000, None)):
            with self.subTest(row=row is None):
                self.assertFalse(self.cache.put_entry("other", self.sig, key, row))

    def test_unusable_row_does_not_remove_previous_entry(self):
        before = self.cache.bytes_used
        cycle = {"x": []}
        cycle["x"].append(cycle)
        deep = {}
        for _ in range(3000):
            deep = {"x": deep}
        for bad in ({"x": float("nan")}, cycle, deep):
            with self.assertRaises(ValueError):
                self.cache.put_entry("id", self.sig, self.key, bad)
            self.assertEqual(self.cache.bytes_used, before)
            self.assertEqual(self.cache.get_entry("id", self.sig, self.key), (True, self.row))

    def test_mapping_reads_cannot_mutate_resident_rows(self):
        for read in (lambda c: c["id"], lambda c: c.get("id"), lambda c: c.setdefault("id"),
                     lambda c: next(iter(c.items()))[1], lambda c: next(iter(c.values()))):
            with self.subTest(read=read):
                read(self.cache)[2]["touched_paths"].append("/b")
                self.assertEqual(self.cache.get_entry("id", self.sig, self.key), (True, self.row))

    def test_cache_keys_cannot_be_changed_after_insertion(self):
        key = bytearray(b"k")
        with self.assertRaises(ValueError):
            self.cache.put_entry("other", self.sig, key, self.row)
        self.assertEqual(self.cache.get_entry("id", self.sig, key), (False, None))

    def test_invalid_stat_signatures_cannot_hit_or_be_retained(self):
        for sig in ((True, 2, 3, 4, 5), (1.0, 2, 3, 4, 5), list(self.sig), (1,)):
            with self.subTest(sig=sig):
                self.assertEqual(self.cache.get_entry("id", sig, self.key), (False, None))
                with self.assertRaises(ValueError):
                    self.cache.put_entry("id", sig, self.key, None)

    def test_signed_summary_refuses_invalid_field_types_and_virtual_names(self):
        bundle = {"schema": wt.BUNDLE_SCHEMA, "outcome": "pass", "steps": [], "boundary": {}, "run_id": "r"}
        body = {"envelope_schema": schema.FLIGHT_ENVELOPE_SCHEMA, "bundle_id": "id", "bundle": bundle}
        for fields, meta in (({"run_id": []}, {}), ({"run_id": "a\0b"}, {}), ({"hard_task": 1}, {}),
                             ({}, {"promoted": "false"}), ({}, {"source": {}}), ({"steps": ["bad"]}, {}),
                             ({"boundary": {"read_set": [1]}}, {}), ({"boundary": {"write_set": ["/\x7f"]}}, {}),
                             ({"boundary": {"read_set": ["/\u00e9"]}}, {}), ({"boundary": {"pre_state_hash": []}}, {})):
            doc = {**body, **meta, "bundle": {**bundle, **fields}}
            doc["envelope_hmac"] = _compute_envelope_hmac(self.key, doc)
            with self.subTest(fields=fields, meta=meta):
                self.assertIsNone(summaries.parse_summary_bytes(
                    "id", wt.canonical_json(doc).encode("ascii"), self.key, compute_hmac=_compute_envelope_hmac))


class CaptureTests(TempCase):
    def test_nul_root_uses_capture_refusal(self):
        with self.assertRaises(capture.WorkspaceCaptureRefused) as caught:
            capture.capture_workspace_snapshot(str(self.root) + "\x00x")
        self.assertEqual(caught.exception.code, "unreadable_root")

    def test_trailing_separator_does_not_hide_a_link_root(self):
        link = self.root / "link"
        target = self.root / "target"
        target.mkdir()
        try:
            link.symlink_to(target, target_is_directory=True)
            patch = mock.patch.object(capture, "_is_link_or_reparse", wraps=capture._is_link_or_reparse)
        except (NotImplementedError, OSError):
            link.mkdir()
            patch = mock.patch.object(capture, "_is_link_or_reparse", side_effect=lambda p: os.fspath(p) == str(link))
        with patch, self.assertRaises(capture.WorkspaceCaptureRefused) as caught:
            capture.capture_workspace_snapshot(str(link) + os.sep)
        self.assertEqual(caught.exception.code, "symlink_root")

    def test_walk_selector_is_a_bool(self):
        for bad in (0, "false", 1.0):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                capture.capture_workspace_snapshot(self.root, by_fd=bad)

    def test_contained_snapshots_do_not_raise_the_requested_limit(self):
        (self.root / "a").write_bytes(b"ab")
        opts = dict(state_dir=None, flight_dir=None, max_total_bytes=1)
        directory, t0, err = capture.capture_contained_t0(str(self.root), (self.root,), **opts)
        self.assertIsNone(err)
        with self.subTest("t0"):
            self.assertEqual((t0.total_bytes, t0.truncated), (0, True))
        (self.root / "b").write_bytes(b"cd")
        diff, err = capture.capture_contained_t1_diff(directory, t0, (self.root,), **opts)
        self.assertIsNone(err)
        self.assertEqual((diff.added_count, diff.t1_truncated), (0, True))

    def test_invalid_limits_are_never_coerced(self):
        t0 = capture.capture_workspace_snapshot(self.root)
        for bad in BAD_LIMITS:
            opts = dict(state_dir=None, flight_dir=None, max_total_bytes=bad)
            with self.subTest(t0=bad), self.assertRaises(ValueError):
                capture.capture_contained_t0(str(self.root), (self.root,), **opts)
            with self.subTest(t1=bad), self.assertRaises(ValueError):
                capture.capture_contained_t1_diff(self.root, t0, (self.root,), **opts)
            with self.subTest(prose=bad), self.assertRaises(ValueError):
                capture.safe_extract_result_metadata({"text": "hello"}, max_prose_bytes=bad)
            budgets = dict(budget_bytes=4096, max_cache_ram_bytes=4096, max_bundle_file_bytes=4096)
            for field in budgets:
                with self.subTest(field=field, value=bad), self.assertRaises(ValueError):
                    capture.effective_capture_max_bytes(**{**budgets, field: bad})
        self.assertEqual(capture.effective_capture_max_bytes(
            budget_bytes=0, max_cache_ram_bytes=4096, max_bundle_file_bytes=4096), 0)

    def test_result_fields_are_read_once_and_never_overflow_json(self):
        class Once(dict):
            def get(self, key, default=None):
                return self.pop(key, default)

        result = Once(status="error", code="oops", assistant_claim="claim", text="fallback")
        with self.subTest("one read"):
            self.assertEqual(capture.safe_extract_result_metadata(result, max_prose_bytes=10),
                             (True, {"status": "error", "code": "oops"}, "claim", ""))
        deep = []
        for _ in range(3000):
            deep = [deep]
        failed, safe, _, _ = capture.safe_extract_result_metadata(
            dict(status=deep, code=deep, exit_code=10 ** 5000), max_prose_bytes=10)
        self.assertTrue(failed)
        self.assertNotIn("exit_code", safe)
        wt.canonical_json(safe)

    def test_read_requests_stop_at_remaining_limit_plus_one(self):
        with mock.patch.object(os, "read", side_effect=[b"a", b"bc"]) as read:
            self.assertIsNone(capture._read_fd_bounded(9, 2))
            self.assertEqual(read.call_args_list, [mock.call(9, 3), mock.call(9, 2)])

    def test_child_fd_closed_on_scan_interruption(self):
        # Virtual directory handles exercise the same ownership transfer on all hosts.
        directory = SimpleNamespace(st_mode=stat.S_IFDIR, st_dev=1, st_ino=2)
        state = capture._ScanState(10, 10, 10)
        with (mock.patch.object(os, "O_DIRECTORY", 0, create=True),
              mock.patch.object(os, "O_NOFOLLOW", 0, create=True),
              mock.patch.object(os, "O_NONBLOCK", 0, create=True),
              mock.patch.object(os, "lstat", return_value=directory),
              mock.patch.object(os, "stat", return_value=directory),
              mock.patch.object(os, "fstat", return_value=directory),
              mock.patch.object(os, "open", side_effect=[90, 91]),
              mock.patch.object(os, "close") as close,
              mock.patch.object(capture, "_bounded_dir_names", side_effect=[["child"], KeyboardInterrupt])):
            with self.assertRaises(KeyboardInterrupt):
                capture._walk_by_fd(str(self.root), "/workspace", state)
        self.assertEqual(close.call_args_list, [mock.call(91), mock.call(90)])

    def test_special_file_does_not_become_a_false_deletion(self):
        path = self.root / "entry"
        path.write_bytes(b"abc")
        t0 = capture.capture_workspace_snapshot(self.root)
        real = os.lstat

        def special(name, *args, **kwargs):
            if Path(name) == path:
                return SimpleNamespace(st_mode=stat.S_IFIFO)
            return real(name, *args, **kwargs)

        with mock.patch.object(os, "lstat", special):
            t1 = capture.capture_workspace_snapshot(self.root, by_fd=False)
        diff = capture.compute_workspace_diff(t0, t1)
        self.assertEqual((diff.deleted_count, diff.omitted_paths), (0, ("/workspace/entry",)))

    def test_skipped_paths_are_charged_to_live_snapshot_ram(self):
        (self.root / "oversize").write_bytes(b"x")
        snap = capture.capture_workspace_snapshot(self.root, max_file_bytes=0)
        self.assertGreater(capture.snapshot_ram_bytes(snap), 512 + len("/workspace/oversize"))

    def test_skipped_manifest_is_immutable_and_printable(self):
        state = capture._ScanState(1, 1, 1)
        state.record_skip("a\n\x7f", "name_excluded")
        with self.subTest("control characters"):
            self.assertTrue(state.skipped_files[0]["path"].isprintable())
        (self.root / "a.key").write_bytes(b"")
        snap = capture.capture_workspace_snapshot(self.root)
        with self.assertRaises(TypeError):
            snap.skipped_files[0]["reason"] = "late"
        wt.canonical_json(snap.to_manifest_dict())

    def test_provenance_rejects_invalid_child_names_and_blob_references(self):
        sha = hashlib.sha256(b"x").hexdigest()
        cases = [
            ({"known_dirs": {"/d": [[name, "file"]]}}, {}, ())
            for name in ("..", "a/b", "a\n", "\u00e9", "NUL")
        ]
        cases.extend([
            ({"known_dirs": {"/d": [], 1: []}}, {}, ()),
            ({"blob_shas": [1]}, {"1": b"x"}, ()),
            ({"blob_shas": ["bad"]}, {"bad": b"x"}, ()),
            ({"known_contents": [["/a", sha]]}, {}, sha),
            ({}, {}, b"abc"),
        ])
        for raw, blobs, boundary in cases:
            with self.subTest(raw=raw, boundary=boundary), self.assertRaises(ValueError):
                capture.deserialize_provenance_envelope(raw, blobs, boundary)


if __name__ == "__main__":
    unittest.main()
