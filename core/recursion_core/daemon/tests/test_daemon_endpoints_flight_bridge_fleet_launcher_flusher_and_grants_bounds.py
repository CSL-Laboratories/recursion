"""Bounds of the daemon's endpoint locks, workspace bindings, launcher records, SQLite flusher and MCP grants.

Each case names one state the code before its fix got wrong; the assertions beside it that also held there keep the
fix from refusing too much. Every host runs every case with no skip: the POSIX and Win32 calls a host lacks are
stand-ins, and no engine, provider, network, service manager or installed daemon is used. A loop that used to run
without end is stopped by a counter, never by a clock.
"""
from __future__ import annotations

import contextlib
import errno
import itertools
import json
import math
import os
import posixpath
import shutil
import sqlite3
import stat
import sys
import tempfile
import threading
import unicodedata
import unittest
from collections import OrderedDict
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import recursion_core.win32 as win32_package
from recursion_core import daemon
from recursion_core.control_transport.errors import InsecureSocketPath
from recursion_core.daemon import (
    END_RECORD, _compose_lifecycle as lifecycle, _crossos_registry as crossos, _daemon as daemon_module,
    _ephem_sqlite_flusher as ef, _fleet_launcher as fleet, _flight_bridge as fb, _local_endpoint as ep,
    _mcp_grants as grants,
)
from recursion_core.events import db as events_db
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.routes import _mcp_inject as inject

WAIT_S = 10.0
RUN = "run-tier2-1"
UNIT = f"recursion-run-{RUN}.service"
SID = "S-1-5-21-111-222-333-1001"


class Renamed(str):
    """Text that a format string reads as another name."""

    def __str__(self) -> str:
        return "other"


class Agreeable(str):
    """Text that says it is equal to whatever it is compared with."""

    __hash__ = str.__hash__
    __eq__ = lambda self, _other: True  # noqa: E731
    __ne__ = lambda self, _other: False  # noqa: E731


def endless(answer, limit: int = 50):
    """``answer()`` each time, until a loop that should have ended has asked ``limit`` times."""
    calls = itertools.count(1)

    def call(*_args, **_kwargs):
        if next(calls) > limit:
            raise AssertionError("the loop does not end")
        return answer()

    return call


def raising(error: BaseException):
    def call(*_args, **_kwargs):
        raise error

    return call


def runs_db(path) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE IF NOT EXISTS crossos_run_meta(run_id PRIMARY KEY, pid, process_create_time, pgid, "
                 "cgroup, observed_json, result_json, exit_code, member_pids_json, updated_at)")
    conn.execute("CREATE TABLE IF NOT EXISTS crossos_runs(run_id PRIMARY KEY, record_json, updated_at)")
    return conn


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(os.path.realpath(tempfile.mkdtemp(prefix="daemon-tier2-")))
        self.addCleanup(shutil.rmtree, self.root, True)


class FlusherTests(unittest.TestCase):
    def flusher(self, write, **timing) -> ef.EphemeralSqliteFlusher:
        made = ef.EphemeralSqliteFlusher(threading.RLock(), write, **timing)
        self.addCleanup(lambda: made.join(made.begin_close(), 1.0))
        return made

    def test_a_worker_that_died_is_replaced_by_the_next_producer(self) -> None:
        class Failing(threading.Condition):
            def wait(self, timeout=None):
                if threading.current_thread() is first:
                    raise MemoryError
                return super().wait(timeout)

        died, written, both = [], [], threading.Event()

        def write(batch, _relax) -> None:
            written.extend(entry[0] for entry in batch)
            if len(written) == 2:
                both.set()

        self.enterContext(mock.patch.object(threading, "excepthook", lambda args: died.append(args.exc_type)))
        flusher = self.flusher(write, idle_window_s=0.0, max_defer_s=0.0)
        first = None
        flusher._cond = Failing(flusher._q_lock)
        real_start = threading.Thread.start

        def start(thread) -> None:
            nonlocal first
            first = first or thread
            real_start(thread)

        flusher.enqueue_locked_state("run-1", {"run_id": "run-1"}, None)
        with mock.patch.object(threading.Thread, "start", start):
            flusher.ensure_worker_started()
        first.join(WAIT_S)
        self.assertEqual((first.is_alive(), died, written), (False, [MemoryError], ["run-1"]))
        # On a dead worker every later row was queued, answered as accepted, and written only at shutdown.
        self.assertEqual(flusher.enqueue_locked_state("run-2", {"run_id": "run-2"}, None), (True, True))
        flusher.ensure_worker_started()
        self.assertTrue(both.wait(WAIT_S), "no worker writes the queue")
        self.assertEqual(written, ["run-1", "run-2"])

    def test_a_start_that_ends_late_leaves_the_worker_that_took_over_alone(self) -> None:
        real_start = threading.Thread.start
        for error in (None, RuntimeError("can't start new thread"), KeyboardInterrupt()):
            with self.subTest(type(error).__name__):
                workers, registered, begin = [], threading.Event(), threading.Event()
                self.addCleanup(begin.set)

                class Failing(threading.Condition):
                    def wait(self, timeout=None):
                        if threading.current_thread() is workers[0]:
                            raise MemoryError
                        return super().wait(timeout)

                flusher = self.flusher(lambda *_: None, idle_window_s=0.0, max_defer_s=0.0)
                flusher._cond = Failing(flusher._q_lock)
                other = threading.Thread(target=flusher.ensure_worker_started, daemon=True)

                def start(thread) -> None:
                    workers.append(thread)
                    if len(workers) == 2:  # registered by the other producer, and held before it begins
                        registered.set()
                        begin.wait(WAIT_S)
                        return real_start(thread)
                    real_start(thread)
                    thread.join(WAIT_S)  # it died, and the call that started it has not returned
                    self.assertEqual(flusher.enqueue_locked_state("run-2", {"run_id": "run-2"}, None), (True, True))
                    real_start(other)
                    self.assertTrue(registered.wait(WAIT_S))
                    if error is not None:
                        raise error

                flusher.enqueue_locked_state(RUN, {"run_id": RUN}, None)
                with mock.patch.object(threading, "excepthook"), mock.patch.object(threading.Thread, "start", start):
                    if isinstance(error, KeyboardInterrupt):
                        with self.assertRaises(KeyboardInterrupt):
                            flusher.ensure_worker_started()
                    else:
                        flusher.ensure_worker_started()
                    second = flusher.begin_close()
                    self.assertIs(second, workers[1], "the worker that took over was forgotten")
                    # Joined here, a thread that has not begun raised RuntimeError out of the daemon's shutdown.
                    flusher.join(second, 0.01)
                    begin.set()
                    other.join(WAIT_S)
                flusher.join(second, WAIT_S)
                self.assertEqual((other.is_alive(), second.is_alive(), len(workers)), (False, False, 2))

    def test_an_interrupt_as_a_worker_is_registered_does_not_leave_it_there_unstarted(self) -> None:
        class Interrupting(threading.Condition):
            armed = True

            def __exit__(self, *args):
                answer = super().__exit__(*args)
                if self.armed:
                    self.armed = False
                    raise KeyboardInterrupt
                return answer

        written = threading.Event()
        flusher = self.flusher(lambda *_: written.set(), idle_window_s=0.0, max_defer_s=0.0)
        flusher._cond = Interrupting(flusher._q_lock)
        with self.assertRaises(KeyboardInterrupt):
            flusher.ensure_worker_started()
        self.assertEqual(flusher.enqueue_locked_state(RUN, {"run_id": RUN}, None), (True, True))
        flusher.ensure_worker_started()
        self.assertTrue(written.wait(WAIT_S), "no worker writes the queue")

    def test_a_worker_that_was_told_to_end_is_still_the_one_that_close_joins(self) -> None:
        flusher = self.flusher(lambda *_: None, idle_window_s=0.0, max_defer_s=0.0)
        flusher.enqueue_locked_state(RUN, {"run_id": RUN}, None)
        flusher.ensure_worker_started()
        worker = flusher.begin_close()
        flusher.join(worker, WAIT_S)
        self.assertFalse(worker.is_alive())
        self.assertIs(flusher._worker, worker)
        self.assertEqual(flusher.enqueue_locked_state(RUN, {"run_id": RUN}, None), (False, False))

    def test_a_record_nested_past_the_encoder_does_not_cost_the_other_runs_their_rows(self) -> None:
        deep: list = []
        for _ in range(200_000):
            deep = [deep]
        committed, quarantined = [], []
        pending = {"run-deep": {"run_id": "run-deep", "x": deep}, "run-good": {"run_id": "run-good"}}
        ef._flush_deferred_close(pending, committed.extend, lambda rid, exc: quarantined.append((rid, type(exc))), 0.0)
        self.assertEqual([row[:2] for row in committed], [("run-good", '{"run_id": "run-good"}')])
        self.assertEqual((quarantined, pending), ([("run-deep", ValueError)], {}))
        # The same for the queue: a batch with one row that cannot be encoded was put back whole, again and again.
        conn = runs_db(":memory:")
        self.addCleanup(conn.close)
        flusher = self.flusher(lambda batch, _relax: ef._write_rows(conn, batch, background=False))
        entries = {rid: (rid, cur, None) for rid, cur in (("run-deep", {"observed": deep}), ("run-good", {"pid": 7}))}
        with self.assertLogs(ef.__name__, "WARNING"):
            flusher._write_or_isolate(entries, False, set())
        self.assertEqual(conn.execute("SELECT DISTINCT run_id, pid FROM crossos_run_meta").fetchall(), [("run-good", 7)])

    def test_a_flush_that_runs_out_of_stack_loses_no_row(self) -> None:
        flusher = self.flusher(raising(RecursionError()))
        flusher.enqueue_locked_state(RUN, {"run_id": RUN}, None)
        with flusher._db_lock, self.assertRaises(RecursionError):
            flusher.flush_locked(relax=False)
        self.assertTrue(flusher.has_pending())
        self.assertEqual(list(flusher._quarantined), [])

    def test_a_deadline_that_is_no_number_ends_the_retry(self) -> None:
        locked = sqlite3.OperationalError("database is locked")
        with mock.patch.object(ef.time, "sleep"):
            for deadline in (math.nan, -math.inf, 0.0):
                with self.subTest(deadline=deadline), self.assertRaises(sqlite3.OperationalError):
                    ef._retry_close(endless(raising(locked)), deadline)
            write = mock.Mock(side_effect=[locked, None])  # before its deadline a retry still goes on
            ef._retry_close(write, ef.time.monotonic() + WAIT_S)
        self.assertEqual(write.call_count, 2)

    def test_a_join_takes_only_a_wait_it_can_make(self) -> None:
        flusher, worker = self.flusher(lambda *_: None), mock.Mock()
        flusher._worker = worker
        for bad in (math.nan, math.inf, -1.0, True, "1", None, threading.TIMEOUT_MAX * 2):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                flusher.join(worker, bad)
        worker.join.assert_not_called()
        flusher.join(worker, 1)
        worker.join.assert_called_once()
        flusher._worker = None

    def test_an_interrupt_leaves_the_shared_connection_its_busy_timeout(self) -> None:
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.execute("PRAGMA busy_timeout=4321")

        def execute(sql):
            answer = conn.execute(sql)
            if sql == "PRAGMA busy_timeout=0":
                raise KeyboardInterrupt
            return answer

        with self.assertRaises(KeyboardInterrupt), ef._nonblocking_sqlite(SimpleNamespace(execute=execute)):
            self.fail("the body ran")
        # At 0 every later foreground write on this connection fails at once with "database is locked".
        self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone(), (4321,))
        with ef._nonblocking_sqlite(conn):
            self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone(), (0,))
        self.assertEqual(conn.execute("PRAGMA busy_timeout").fetchone(), (4321,))

    def test_a_shutdown_mark_said_twice_is_a_corrupt_row(self) -> None:
        def decode(members: str) -> dict:
            return ef._decode_meta_row((RUN, 7, "ct", 7, "cg", None, None, None, members))

        # Clean with no members reads as "the run is gone": the last of two answers must not decide that.
        for text in ('{"clean_shutdown": false, "clean_shutdown": true, "members": []}',
                     '{"clean_shutdown": true, "members": [[7, "ct"]], "members": []}',
                     '{"clean_shutdown": false, "clean_shutdown": true, "job_name": "job\\udcff"}'):
            with self.subTest(text), self.assertRaises(events_db.StoreError) as caught:
                decode(text)
            self.assertEqual(caught.exception.code, "store_corrupt")
        self.assertIs(decode('{"clean_shutdown": true, "members": []}')["clean_shutdown"], True)

    def test_a_process_row_that_was_written_can_be_read(self) -> None:
        lone = ("\ud800", "job\udcff", "\udfffjob", "\ud83d\ude00")  # the last: two halves, read back as one character
        for job in lone:
            for write in (ef._meta_row_args, ef._freeze_meta_row):
                with self.subTest(job=ascii(job)), self.assertRaises(UnicodeEncodeError) as caught:
                    write(RUN, {"job_name": job})
                self.assertTrue(ef._is_data_error(caught.exception), "it is that row's error and no other's")
        for job in ("Local\\recursion-job-1", "caf\u00e9", "\U0001f600", "a\0b", '"\\', Renamed("job"), "", None):
            for members in ([], [(7, "ct"), ((1 << 63) - 1, "\u00e9")]):
                for clean in (True, False, None):
                    with self.subTest(job=ascii(job), members=len(members), clean=clean):
                        cur = {"job_name": job, "member_pids": members, "clean_shutdown": clean, "cgroup": "cg",
                               "observed": {"detail": "\udcff"}, "result": {"exit": math.inf}}
                        got = ef._decode_meta_row(ef._meta_row_args(RUN, cur)[:-1])
                        self.assertEqual((got["job_name"], got["member_pids"], got["clean_shutdown"]),
                                         (job or None, members, bool(clean)))
                        self.assertEqual((got["observed"], got["result"]), (cur["observed"], cur["result"]))

    def store(self) -> str:
        """A folder for the registry over a real file; how a host proves it private is no subject here."""
        root = tempfile.mkdtemp(prefix="daemon-tier2-")
        self.addCleanup(shutil.rmtree, root, True)
        self.enterContext(mock.patch.object(
            crossos, "_open_runs_sqlite", lambda state: (runs_db(os.path.join(state, "runs.db")), Path(state))))
        return root

    def test_a_store_that_an_earlier_daemon_wrote_opens_and_takes_writes(self) -> None:
        root = self.store()
        conn = runs_db(os.path.join(root, "runs.db"))
        for run_id, job in (("run-old", "job\udcff"), ("run-good", "Local\\job")):  # serialized as that daemon did
            text = json.dumps({"clean_shutdown": True, "members": [[7, "ct"]], "job_name": job}, sort_keys=True)
            conn.execute("INSERT INTO crossos_run_meta VALUES(?, 7, 'ct', 7, 'cg', NULL, NULL, NULL, ?, 0)", (run_id, text))
        conn.commit()
        conn.close()
        fields = ("pid", "member_pids", "clean_shutdown", "job_name", "exit_code")
        for code in (None, 3):  # as it was left, then as this daemon wrote it
            registry = crossos.DurableLocalRunRegistry(root)
            try:
                for run_id, last in (("run-old", (None, code)), ("run-good", ("Local\\job", None))):
                    self.assertEqual(registry.get_meta_fields(run_id, fields), (7, [(7, "ct")], True, *last))
                registry.save_observation("run-old", observed={"state": "terminated"}, exit_code=3)
            finally:
                registry.close()

    def test_a_job_name_that_cannot_be_read_back_does_not_close_the_store_for_good(self) -> None:
        root = self.store()

        def save(registry, run_id: str, job: str) -> None:
            registry.save_process_meta(run_id, pid=7, process_create_time="ct", pgid=7, cgroup="cg", job_name=job)

        registry = crossos.DurableLocalRunRegistry(root)
        try:
            save(registry, "run-good", "caf\u00e9")
            for run_id in ("run-bad", "run-good"):
                with self.assertRaises(UnicodeEncodeError):
                    save(registry, run_id, "job\udcff")
        finally:
            registry.close()
        registry = crossos.DurableLocalRunRegistry(root)  # StoreError("store_corrupt"), and so at every later start
        self.addCleanup(registry.close)
        self.assertEqual(registry.meta_run_ids(), ("run-good",))
        self.assertEqual(registry.get_meta_field("run-good", "job_name"), "caf\u00e9")


class FlightBridgeTests(TempCase):
    KEY = ("t", "k")

    def control(self, find_start=lambda *_: None) -> SimpleNamespace:
        quiet = SimpleNamespace(notify=lambda *_: None)
        api = mock.Mock()
        api.call.side_effect = lambda *_: {"code": "started"}
        return SimpleNamespace(
            starter=SimpleNamespace(supports_workspace_dir=True, failures={}), api=api,
            registry=SimpleNamespace(find_start=find_start), _state=self.root, _starts_lock=threading.Lock(),
            _starts_in_flight=0, _run_observers=quiet, _flight_observers=quiet, _flight_pre_start_observers=quiet)

    def start(self, control, workspace="/w") -> dict:
        params = {"tenant": "t", "engine": "e", "prompt": "p", "client_key": "k", "cwd": workspace}
        return fb.dispatch_run_api(control, "run.start", params)

    def bind(self, text: str) -> None:
        folder = self.root / "runs" / RUN
        folder.mkdir(parents=True, exist_ok=True)
        (folder / fb._WORKSPACE_BINDING_FILE).write_text(text, encoding="utf-8")

    def test_a_key_that_cannot_be_looked_up_starts_nothing(self) -> None:
        # The API asks the registry again. When that second read works, the run bound to /a was answered for /b.
        failed, found = sqlite3.OperationalError("disk I/O error"), {"run_id": RUN}
        find_start = mock.Mock(side_effect=[failed, found, found])
        self.bind(json.dumps({"run_id": RUN, "workspace_dir": fb._normalize_workspace_binding("/a")}))
        control = self.control(find_start)
        self.assertEqual(self.start(control, "/b"),
                         {"code": "registry_unavailable", "detail": "find_start:OperationalError"})
        control.api.call.assert_not_called()
        self.assertEqual(fb._read_persisted_workspace_binding(self.root, RUN),
                         (True, fb._normalize_workspace_binding("/a")), "the binding on disk was written over")
        self.assertEqual(self.start(control, "/b"), {"code": "request_invalid", "detail": "client_key_reused"})
        self.assertEqual(self.start(self.control(lambda *_: {"run_id": RUN}), "/a"), {"code": "started"})

    def interrupted(self, arm, kind) -> int:
        """Interrupt a start at its first step, its second, and so on to its end; after each, nothing may be held."""
        workspace = fb._normalize_workspace_binding("/a")
        for others in ({}, {self.KEY: (workspace, 1)}):  # alone, and beside another start of the same key
            for step in itertools.count(1):
                control, ended = self.control(), False
                control._start_key_inflight, control._starts_lock = dict(others), mock.MagicMock()
                with self.subTest(kind.__name__, others=len(others), step=step):
                    with contextlib.suppress(kind), arm(control, step, kind()):
                        ended = self.start(control, "/a") == {"code": "started"}
                    self.assertEqual((control._start_key_inflight, control._starts_in_flight), (others, 0))
                    self.assertIsNone(fb.current_start_workspace())
                    control._starts_lock = threading.Lock()
                    self.assertEqual(self.start(control, "/a" if others else "/b"), {"code": "started"})
                if ended:
                    break
        return step

    def test_a_start_interrupted_at_any_line_gives_back_what_it_holds(self) -> None:
        @contextlib.contextmanager
        def arm(_control, step, error):
            steps, before = itertools.count(1), sys.gettrace()

            def trace(frame, event, _arg):
                if frame.f_globals is not vars(fb):
                    return None
                if event != "exception" and next(steps) == step:
                    raise error  # at a "return" too: the reservation is made and its caller does not have the answer
                return trace

            sys.settrace(trace)
            try:
                yield
            finally:
                sys.settrace(before)

        for kind in (KeyboardInterrupt, MemoryError):
            self.assertGreater(self.interrupted(arm, kind), 50)

    def test_a_start_interrupted_as_a_lock_is_released_gives_back_what_it_holds(self) -> None:
        def arm(control, step, error):
            leave = itertools.chain([False] * (step - 1), [error], itertools.repeat(False))
            control._starts_lock.__exit__.side_effect = leave
            return contextlib.nullcontext()

        for kind in (KeyboardInterrupt, MemoryError):
            self.assertEqual(self.interrupted(arm, kind), 5, "reserved, counted in, counted out, given back")

    def test_a_binding_with_two_answers_is_corrupt(self) -> None:
        for extra in ('"workspace_dir": "/w"', '"x": NaN', '"x": 1e999'):
            self.bind('{"run_id": "%s", "workspace_dir": "/other", %s}' % (RUN, extra))
            with self.subTest(extra), self.assertRaisesRegex(ValueError, "^workspace_binding_corrupt$"):
                fb._read_persisted_workspace_binding(self.root, RUN)
        self.bind('{"run_id": "%s", "workspace_dir": "/w"}' % RUN)
        self.assertEqual(fb._read_persisted_workspace_binding(self.root, RUN), (True, "/w"))

    def test_a_binding_whose_bytes_cannot_be_read_is_a_typed_refusal(self) -> None:
        self.bind(json.dumps({"run_id": RUN, "workspace_dir": "/w"}))
        for name in ("read", "fstat"):
            control = self.control(lambda *_: {"run_id": RUN})
            with self.subTest(name), mock.patch.object(os, name, side_effect=OSError(errno.EIO, "I/O error")):
                self.assertEqual(self.start(control), {"code": "request_invalid", "detail": "client_key_reused"})
            control.api.call.assert_not_called()
            self.assertEqual(control._start_key_workspaces, OrderedDict(), "kept as an unbound run")

    def test_a_binding_write_without_progress_ends(self) -> None:
        # Every start waits for the lock this write is made under.
        with mock.patch.object(os, "write", endless(lambda: 0)):
            self.assertIs(fb._write_persisted_workspace_binding(self.root, RUN, "/w"), False)
        self.assertEqual(os.listdir(self.root / "runs" / RUN), [])
        self.assertIs(fb._write_persisted_workspace_binding(self.root, RUN, "/w"), True)
        self.assertEqual(fb._read_persisted_workspace_binding(self.root, RUN), (True, "/w"))

    @staticmethod
    def volume(same, *folders, unread=()) -> SimpleNamespace:
        """The ``os`` of a POSIX host with these folders, on a volume where ``same`` gives one folder's names one key."""
        nodes: dict = {}
        for folder in folders:
            while folder != "/":
                nodes.setdefault(same(folder), len(nodes) + 2)
                folder = posixpath.dirname(folder)
        nodes["/"] = 1

        def look(path) -> SimpleNamespace:
            if path in unread:
                raise PermissionError(errno.EACCES, "denied", path)
            if same(path) not in nodes:
                raise FileNotFoundError(errno.ENOENT, "absent", path)
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_dev=1, st_ino=nodes[same(path)])

        path = SimpleNamespace(
            isabs=posixpath.isabs, abspath=posixpath.normpath, normpath=posixpath.normpath, join=posixpath.join,
            normcase=posixpath.normcase, commonpath=posixpath.commonpath, dirname=posixpath.dirname,
            samestat=posixpath.samestat, realpath=lambda text, strict=False: text)
        return SimpleNamespace(path=path, name="posix", fspath=os.fspath, lstat=look, stat=look)

    def allowed(self, fake, platform: str, state: str, *workspaces: str) -> list:
        with mock.patch.object(fb, "os", fake), mock.patch.object(sys, "platform", platform):
            return [ws for ws in workspaces if fb.resolve_launch_workspace(ws, state_dir=state) is not None]

    def test_the_daemons_own_folders_are_refused_in_every_spelling_the_volume_reads(self) -> None:
        composed = lambda text: unicodedata.normalize("NFD", text)  # noqa: E731  what a case-sensitive APFS ignores
        caseless = lambda text: composed(composed(text).casefold())  # noqa: E731
        state = "/S/caf\u00e9"
        folders = [state + tail for tail in ("/runs/x", "/plugins/p", "/work", "/runs2")]
        free = (state + "/work", state + "/runs2", "/S")
        exact = (state, state + "/runs", state + "/runs/x")
        spelled = ("/S/cafe\u0301", "/S/cafe\u0301/plugins/p")
        cased = (state + "/RUNS/x", state + "/RUNS", "/S/Caf\u00e9/runs", "/s/CAFE\u0301", "/S/cafe\u0301/Plugins/p")
        every = (*free, *exact, *spelled, *cased)
        # Case-insensitive, as macOS formats a disk: realpath keeps the spelling it was given, the folder is the same.
        self.assertEqual(self.allowed(self.volume(caseless, *folders), "darwin", state, *every), [*free])
        # Case-sensitive: what differs in case is another folder, there or not, and its owner may work in it.
        apart = self.volume(composed, *folders, *cased)
        self.assertEqual(self.allowed(apart, "darwin", state, *every), [*free, *cased])
        new = self.volume(composed, "/Work/State/RUNS/x", "/Work/state/RUNS/x")
        self.assertEqual(self.allowed(new, "darwin", "/Work/state", "/Work/State", "/Work/State/RUNS",
                                      "/Work/state/RUNS/x", "/Work/state"),
                         ["/Work/State", "/Work/State/RUNS", "/Work/state/RUNS/x"])
        # No other POSIX host reads two spellings as one name, and none of them is asked.
        linux = self.volume(str, *folders, *spelled, *cased)
        linux.stat = raising(AssertionError("asked"))
        self.assertEqual(self.allowed(linux, "linux", state, *every), [*free, *spelled, *cased])

    def test_a_volume_that_does_not_answer_gives_away_no_folder_of_the_daemon(self) -> None:
        state, folders = "/S/state", ("/S/state/RUNS/x", "/S/State/work", "/S/state/work")
        unread = [state + "/" + sub for sub in fb._DAEMON_INTERNAL_SUBDIRS]
        for hidden in (unread, [*unread, state]):
            fake = self.volume(str, *folders, unread=hidden)
            self.assertEqual(self.allowed(fake, "darwin", state, *folders), [*folders[1:]])
        self.assertEqual(self.allowed(self.volume(str, "/S/STATE", unread=[state]), "darwin", state, "/S/STATE"), [])


class FleetLauncherTests(TempCase):
    MINE, OTHER = ("/tmp/recursion-mcp-" + digit * 24 for digit in "ab")

    def test_the_end_that_is_read_is_the_end_of_the_run_that_was_named(self) -> None:
        asked = []
        manager = SimpleNamespace(read_end=lambda unit: asked.append(unit) or {"exit": "3", "unit_result": "exit-code"})
        service = SimpleNamespace(manager=manager)
        self.assertIsNone(fleet.read_unit_exit_code(service, Renamed(RUN), None))
        self.assertEqual(asked, [])
        self.assertEqual(fleet.read_unit_exit_code(service, RUN, None), 3)
        self.assertEqual(asked, [UNIT])

    def test_an_end_record_with_two_exits_is_not_read_as_the_last(self) -> None:
        path = self.root / END_RECORD
        service = SimpleNamespace(manager=SimpleNamespace(read_end=lambda _unit: {"exit": "137"}))
        path.write_text('{"exit": "137", "exit": "0", "unit_result": "success"}', encoding="utf-8")
        self.assertIsNone(fleet.read_unit_exit_code(None, RUN, self.root))
        self.assertEqual(fleet.read_unit_exit_code(service, RUN, self.root), 137, "the manager is asked instead")
        path.write_text('{"exit": "0", "unit_result": "success"}', encoding="utf-8")
        self.assertEqual(fleet.read_unit_exit_code(service, RUN, self.root), 0)

    def test_a_limit_record_write_without_progress_ends(self) -> None:
        record = {"stream": "stdout", "limit_bytes": 5}
        with (mock.patch.object(os, "write", endless(lambda: 0)),
              self.assertLogs("recursion_core.daemon.launcher", "ERROR")):
            self.assertIs(fleet.record_output_limit(self.root, record), False)
        self.assertEqual(os.listdir(self.root), [])
        self.assertIs(fleet.record_output_limit(self.root, record), True)
        self.assertEqual(json.loads((self.root / fleet.OUTPUT_LIMIT_FILE).read_text(encoding="utf-8")), record)

    def extract(self, engine: str, carrier: str, value: str, lineage: str):
        command = {"command": "/usr/bin/python3", "args": ["-m", inject.MCP_MODULE, "--socket", "/tmp/mcp.sock",
                                                           "--lineage-file", lineage + "/lineage.grant"]}
        parent = {inject.ENV_MCP_COMMAND: json.dumps(command), carrier: value}
        accept = lambda path, **_expected: path  # noqa: E731  the file itself is the validator's own subject
        with mock.patch.multiple(inject, create=True, validate_ephemeral_opencode_config=accept,
                                 validate_ephemeral_gemini_settings=accept, validate_ephemeral_grok_home=accept):
            try:
                return sorted(fleet._extract_mcp_env(engine, parent, refused_fn=PermissionError))
            except PermissionError as exc:
                return str(exc)

    def test_the_grant_of_another_run_is_refused_beside_any_config_carrier(self) -> None:
        for engine, carrier, leaf in (("opencode", inject.ENV_OPENCODE_CONFIG, "/opencode-mcp.json"),
                                      ("gemini_cli", inject.ENV_GEMINI_SETTINGS, "/gemini_cli-mcp.json"),
                                      ("grok", inject.ENV_GROK_HOME, "")):
            with self.subTest(engine):
                self.assertEqual(self.extract(engine, carrier, self.MINE + leaf, self.OTHER),
                                 f"child_env:{inject.ENV_MCP_COMMAND}:mcp_command_lineage_mismatch")
                self.assertEqual(self.extract(engine, carrier, self.MINE + leaf, self.MINE),
                                 sorted((inject.ENV_MCP_COMMAND, carrier)))


class ComposeLifecycleTests(TempCase):
    def test_a_host_lock_taken_by_an_interrupted_start_is_released(self) -> None:
        parts = dict(server=SimpleNamespace(), hooks=None, context=None, runtime_dir=None, state_dir=None)
        for error in (KeyboardInterrupt(), RuntimeError("late")):
            with self.subTest(type(error).__name__):
                service = mock.Mock(**{"acquire_for_composition.side_effect": error})  # once the lock is taken
                with (mock.patch.object(lifecycle.hostos_hooks, "HostPersistenceService", return_value=service),
                      self.assertRaises(type(error)) as caught):
                    lifecycle.start_composition_locks(**parts)
                self.assertIs(caught.exception, error)
                # Nobody else knows this service: its lock would be held for good.
                service.release_for_composition.assert_called_once_with()

    def test_the_lock_of_a_registered_service_is_left_to_its_owner(self) -> None:
        registered = mock.Mock()
        registered.acquire_for_composition.side_effect = PermissionError("a composition still holds it")
        with (mock.patch.object(lifecycle.hostos_hooks, "find_service", return_value=registered),
              self.assertRaises(PermissionError)):
            lifecycle.start_composition_locks(
                server=SimpleNamespace(), hooks=None, context=None, runtime_dir=None, state_dir=None)
        registered.release_for_composition.assert_not_called()

    def test_a_part_without_its_closing_method_does_not_end_the_teardown(self) -> None:
        for lacking in ("hooks", "door"):
            with self.subTest(lacking):
                log: list = []
                step = lambda name: lambda *_args, **_kwargs: log.append(name)  # noqa: E731
                parts = {
                    "hooks": SimpleNamespace(begin_close=step("begin"), finish_close=step("finish")),
                    "door": SimpleNamespace(close=step("door")),
                    "server": SimpleNamespace(close=step("server"), release_lock=step("socket lock"),
                                              SUPPORTS_DEFERRED_LOCK_RELEASE=True),
                    "plugins": SimpleNamespace(close=step("plugins")), "breaker": SimpleNamespace(close=step("breaker")),
                    "hostos_svc": SimpleNamespace(release_for_composition=step("host lock")),
                }
                want = ["begin", "server", "finish", "door", "plugins", "breaker", "host lock", "socket lock"]
                for gone in {"hooks": ("begin", "finish"), "door": ("door",)}[lacking]:
                    want.remove(gone)
                parts[lacking] = SimpleNamespace()
                with self.assertRaises(AttributeError):
                    lifecycle.teardown_composition(context=None, **parts)
                self.assertEqual(log, want)


class DaemonTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(mock.patch.object(daemon, "require_posix"))
        self.enterContext(mock.patch.object(daemon, "log"))

    def service(self, **manager) -> daemon.Daemon:
        registry = mock.Mock(directory=self.root)
        registry.control_identity.return_value = (False, None)
        registry.get.return_value = daemon.Run(RUN, UNIT, False, "starting", "boot", "")
        registry.add.return_value = registry.get.return_value
        return daemon.Daemon(registry, SimpleNamespace(**manager), boot_id=lambda: "boot", clock=lambda: 10.0)

    def test_the_arguments_that_were_checked_are_the_ones_launched(self) -> None:
        class Changing(list):
            """A list another thread changes: it holds NUL from the second time it is read."""
            reads = 0

            def __iter__(self):
                self.reads += 1
                return iter(["/x", "safe"] if self.reads == 1 else ["/x", "a\0b"])

        service = self.service(start=mock.Mock(), observe=lambda _unit: "running")
        service.start(RUN, Changing(["/x", "safe"]))
        service.manager.start.assert_called_once_with(UNIT, ["/x", "safe"])

    def host(self, name: str, encoding: str, errors: str = "surrogateescape"):
        """A host whose ``subprocess`` encodes arguments so. ``os.fsencode`` is what POSIX ``subprocess`` uses."""
        fake = SimpleNamespace(name=name, fsencode=lambda text: text.encode(encoding, errors))
        return mock.patch.object(daemon_module, "os", fake)

    def test_an_argument_no_process_can_be_given_leaves_no_run_behind(self) -> None:
        service = self.service(start=mock.Mock(), observe=lambda _unit: "running")
        with self.host("posix", "utf-8"):
            for bad in ("\ud800", "a\udfff", "\udc7f", "a\0b"):
                with self.subTest(ascii(bad)), self.assertRaisesRegex(ValueError, "argv must be"):
                    service.start(RUN, ["/x", bad])
            service.registry.add.assert_not_called()
            # U+DC80 to U+DCFF spell the bytes of a POSIX argument that is not UTF-8.
            service.start(RUN, ["/x", "caf\u00e9", "\udc80\udcff"])
        service.manager.start.assert_called_once_with(UNIT, ["/x", "caf\u00e9", "\udc80\udcff"])

    def test_an_argument_the_locale_cannot_encode_leaves_no_run_behind(self) -> None:
        # LC_ALL=C without UTF-8 mode: subprocess raised UnicodeEncodeError after the run was registered.
        service = self.service(start=mock.Mock(), observe=lambda _unit: "running")
        for encoding, bad, good in (("ascii", "cafe\u0301", "\udcc3\udca9"), ("ascii", "caf\u00e9", "cafe"),
                                    ("latin-1", "\u20ac", "caf\u00e9")):
            with self.subTest(encoding=encoding, bad=ascii(bad)), self.host("posix", encoding):
                service.registry.add.reset_mock()
                service.manager.start.reset_mock()
                with self.assertRaisesRegex(ValueError, "argv must be"):
                    service.start(RUN, ["/x", bad])
                service.registry.add.assert_not_called()
                service.start(RUN, ["/x", good])
                service.manager.start.assert_called_once_with(UNIT, ["/x", good])

    def test_windows_arguments_are_checked_as_before(self) -> None:
        # There os.fsencode lets every lone surrogate pass, and no locale decides what a command line can hold.
        with self.host("nt", "utf-8", "surrogatepass"):
            for arg, want in (("caf\u00e9", True), ("\U0001f600", True), ("\ud800", False), ("a\udfff", False),
                              ("a\0b", False), (Renamed("a"), False), (b"a", False), (None, False)):
                with self.subTest(ascii(arg)):
                    self.assertIs(daemon_module._launchable(arg), want)

    def test_a_kill_count_that_is_no_count_is_not_a_memory_kill(self) -> None:
        run = daemon.Run(RUN, UNIT, False, "running", "boot", "")
        for kills, cause in ((True, "ended"), (False, "ended"), ("3", "ended"), (0, "ended"), (2, "memory_kill")):
            with self.subTest(kills=kills):
                end = {"unit_result": "success", "exit": "0", "memory_kills": kills}
                service = self.service(read_end=lambda _unit: end)
                with mock.patch.object(service, "_write_end_record") as write:
                    said = service._read_end(run, "")
                self.assertEqual(write.call_args.args[1]["end_cause"], cause)
                self.assertEqual("could not be read" in said, type(kills) is not int, said)

    def test_only_the_recorded_cgroup_is_removed(self) -> None:
        service = self.service(remove_cleared_cgroup=mock.Mock(return_value="removed"))
        service.registry.get.return_value = daemon.Run(RUN, UNIT, True, "terminated", "boot", "")
        service.registry.control_document.return_value = {"cgroup": "/mine/" + UNIT, "cgroup_marker": "m"}
        self.assertEqual(service.remove_cleared_cgroup(RUN, Agreeable("/other/" + UNIT)), "empty")
        service.manager.remove_cleared_cgroup.assert_not_called()
        self.assertEqual(service.remove_cleared_cgroup(RUN, "/mine/" + UNIT), "removed")


class GrantTests(unittest.TestCase):
    def test_a_run_that_ended_keeps_no_grant_however_its_id_is_typed(self) -> None:
        for ended in (Renamed(RUN), Agreeable(RUN)):
            for revoke in ("revoke", "revoke_result"):
                with self.subTest(kind=type(ended).__name__, revoke=revoke):
                    store = grants.RunCallerGrantStore()
                    grant, other = store.issue(RUN), store.issue("other")
                    getattr(store, revoke)(ended)
                    self.assertIsNone(store.resolve(grant), "the grant outlived its run")
                    self.assertIs(store.is_active(RUN), False)
                    self.assertEqual(store.resolve(other), "other")

    def test_what_is_no_run_id_revokes_nothing(self) -> None:
        store = grants.RunCallerGrantStore()
        grant = store.issue(RUN)
        for bad in (None, 7, RUN.encode(), [RUN], Agreeable("run-x")):
            self.assertIs(store.revoke(bad), False)
        self.assertEqual(store.resolve(grant), RUN)


class LockFolder(SimpleNamespace):
    """The ``os`` of a POSIX host over one private folder with one lock file; ``fds`` holds what is open."""

    O_RDONLY, O_RDWR, O_CREAT, O_NOFOLLOW, O_DIRECTORY, O_CLOEXEC = 0, 2, 0o100, 0o400000, 0o200000, 0o2000000

    def __init__(self) -> None:
        super().__init__(name="posix", path=posixpath, geteuid=lambda: 1000, fds={}, folder_error=None)

    def mkdir(self, _path, _mode) -> None:
        raise FileExistsError

    def open(self, name, _flags, _mode=0o777, dir_fd=None) -> int:
        fd = 10 + len(self.fds)
        self.fds[fd] = name
        return fd

    def fstat(self, fd) -> SimpleNamespace:
        return self.lstat(self.fds[fd])

    def lstat(self, name, dir_fd=None) -> SimpleNamespace:
        mode = stat.S_IFREG | 0o600 if name == "x.lock" else stat.S_IFDIR | 0o700
        return SimpleNamespace(st_mode=mode, st_uid=1000, st_nlink=1, st_dev=1, st_ino=len(name))

    def close(self, fd) -> None:
        if self.fds.pop(fd) == "/rt" and self.folder_error is not None:
            raise self.folder_error


class EndpointTests(unittest.TestCase):
    def test_a_lock_that_is_not_returned_is_not_kept(self) -> None:
        fake = LockFolder()
        with (mock.patch.object(ep, "os", fake), mock.patch.object(ep, "_check_socket_ancestors"),
              mock.patch.object(ep, "fcntl", mock.Mock(LOCK_EX=2, LOCK_NB=4))):
            for error, want in ((OSError(errno.EIO, "I/O error"), InsecureSocketPath),
                                (KeyboardInterrupt(), KeyboardInterrupt)):
                with self.subTest(want=want.__name__):
                    fake.folder_error = error
                    with self.assertRaises(want):
                        ep.posix_acquire_endpoint_lock("/rt", "x.lock")
                    self.assertEqual(fake.fds, {}, "a lock nobody can release refuses every later start")
            fake.folder_error = None
            fd = ep.posix_acquire_endpoint_lock("/rt", "x.lock")
            self.assertEqual(fake.fds, {fd: "x.lock"})

    def test_a_release_that_fails_strands_no_handle(self) -> None:
        released: list = []

        def release(handle) -> None:
            released.append(handle)
            if handle == "file":
                raise KeyboardInterrupt

        real = SimpleNamespace(release_handle=release, describe=raising(OSError("describe")))
        wapi = mock.MagicMock()
        wapi._nt_open.return_value = (0, "file")
        msvcrt = SimpleNamespace(open_osfhandle=raising(OSError("no descriptor")))
        self.enterContext(mock.patch.dict(sys.modules, {"msvcrt": msvcrt, "recursion_core.win32._api": wapi}))
        self.enterContext(mock.patch.object(win32_package, "_api", wapi, create=True))
        self.enterContext(mock.patch.object(ep, "win32_open_verified_dir", return_value=(real, "dir", SID, "", True)))
        self.enterContext(mock.patch.object(ep, "win32_allowed_owners", return_value=frozenset({SID})))
        for name, call in (("read", lambda: ep.win32_read_verified_endpoint("/rt/x.json", api=real)),
                           ("write", lambda: ep.win32_write_endpoint("/rt-absent", "x.json", b"{}", api=real)),
                           ("unlink", lambda: ep.win32_unlink_owned_file("/rt", "x.json", (1, 2), api=real))):
            with self.subTest(name):
                released.clear()
                with self.assertRaises(KeyboardInterrupt):
                    call()
                self.assertEqual(released, ["file", "dir"])


if __name__ == "__main__":
    unittest.main()
