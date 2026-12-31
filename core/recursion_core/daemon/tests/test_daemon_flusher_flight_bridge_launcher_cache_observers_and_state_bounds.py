"""Regressions for seven daemon modules: flusher, flight bridge, launcher helpers, composition, cache, observers, state.

Every case here failed before the change it covers, on Windows and on Linux. No case is skipped anywhere: where a
host lacks a POSIX name (``O_NONBLOCK``, ``fchmod``, ``mkfifo``) the case supplies it or checks the flag instead.
No engine, provider, network or installed daemon is used. A case that could hang runs on a daemon thread.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import math
import os
import shutil
import sqlite3
import tempfile
import threading
import unittest
from collections import OrderedDict
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import END_RECORD
from recursion_core.daemon import _compose_lifecycle as lifecycle
from recursion_core.daemon import _ephem_sqlite_flusher as ef
from recursion_core.daemon import _flight_bridge as fb
from recursion_core.daemon import _fleet_launcher as fleet
from recursion_core.daemon import _run_observers as ro
from recursion_core.daemon import _state
from recursion_core.daemon import _summary_cache as summaries
from recursion_core.events import db as events_db

WAIT_S = 10.0
RUN = "run-bounds-1"
RUN_LOG = "recursion_core.daemon._run_observers"
NONBLOCK = getattr(os, "O_NONBLOCK", 1 << 23)


class Conforming(str):
    """Text to every check, and another value to SQLite."""

    def __conform__(self, _protocol):
        return "other"


class Unprintable(Exception):
    def __repr__(self) -> str:
        raise RuntimeError("no repr")


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(os.path.realpath(tempfile.mkdtemp(prefix="daemon-bounds-")))
        self.addCleanup(shutil.rmtree, self.root, True)

    def finishes(self, call):
        """``call()`` on a daemon thread: its answer or its exception. A call that hangs fails the test."""
        done: list = []

        def run() -> None:
            try:
                done.append((call(), None))
            except BaseException as exc:  # noqa: BLE001 - handed to the test
                done.append((None, exc))

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(WAIT_S)
        self.assertTrue(done, "the call did not return")
        return done[0]

    @contextlib.contextmanager
    def recorded_opens(self):
        """The flags of each ``os.open``, on a host with or without ``O_NONBLOCK``."""
        real, native, seen = os.open, hasattr(os, "O_NONBLOCK"), []

        def spy(path, flags, *args, **kwargs):
            seen.append(flags)
            return real(path, flags if native else flags & ~NONBLOCK, *args, **kwargs)

        with mock.patch.object(os, "O_NONBLOCK", NONBLOCK, create=True), mock.patch.object(os, "open", spy):
            yield seen


# -- _ephem_sqlite_flusher ------------------------------------------------------------------------------------
class FlusherTests(TempCase):
    def flusher(self, write, **timing) -> ef.EphemeralSqliteFlusher:
        made = ef.EphemeralSqliteFlusher(threading.RLock(), write, **timing)
        self.addCleanup(lambda: made.join(made.begin_close(), 1.0))
        return made

    def test_the_worker_outlives_an_interruption_and_writes_the_batch(self) -> None:
        written, calls = threading.Event(), []

        def write(batch, _relax) -> None:
            calls.append([entry[0] for entry in batch])
            if len(calls) == 1:
                raise SystemExit(3)
            written.set()

        flusher = self.flusher(write, idle_window_s=0.0, max_defer_s=0.0)
        self.assertEqual(flusher.enqueue_locked_state(RUN, {"run_id": RUN}, None), (True, True))
        flusher.ensure_worker_started()
        self.assertTrue(written.wait(WAIT_S), "the queued row was never written")
        self.assertEqual(calls, [[RUN], [RUN]])

    def test_an_interrupt_before_the_worker_begins_lets_the_next_producer_start_one(self) -> None:
        written, abandoned = threading.Event(), []
        flusher = self.flusher(lambda _batch, _relax: written.set(), idle_window_s=0.0, max_defer_s=0.0)
        flusher.enqueue_locked_state(RUN, {"run_id": RUN}, None)

        def interrupted(thread) -> None:
            abandoned.append(thread)
            raise KeyboardInterrupt

        with mock.patch.object(threading.Thread, "start", interrupted), self.assertRaises(KeyboardInterrupt):
            flusher.ensure_worker_started()
        self.assertEqual(flusher.enqueue_locked_state("run-2", {"run_id": "run-2"}, None), (True, True))
        # The abandoned thread, should it begin after all, is not a second worker.
        abandoned[0].start()
        abandoned[0].join(WAIT_S)
        self.assertFalse(abandoned[0].is_alive())
        self.assertFalse(written.is_set())
        flusher.ensure_worker_started()
        self.assertTrue(written.wait(WAIT_S))

    def test_an_interrupt_after_the_worker_began_keeps_that_worker(self) -> None:
        written, real = threading.Event(), threading.Thread.start
        flusher = self.flusher(lambda _batch, _relax: written.set(), idle_window_s=0.0, max_defer_s=0.0)

        def interrupted(thread) -> None:
            real(thread)
            raise KeyboardInterrupt

        with mock.patch.object(threading.Thread, "start", interrupted), self.assertRaises(KeyboardInterrupt):
            flusher.ensure_worker_started()
        self.assertFalse(flusher._starting, "close would wait its whole timeout for a start that is over")
        self.assertEqual(flusher.enqueue_locked_state(RUN, {"run_id": RUN}, None), (True, False))
        self.assertTrue(written.wait(WAIT_S))

    def test_an_interrupt_as_the_queue_lock_is_released_keeps_the_batch(self) -> None:
        class Interrupting(threading.Condition):
            armed = False

            def __exit__(self, *args):
                answer = super().__exit__(*args)
                if self.armed:
                    self.armed = False
                    raise KeyboardInterrupt
                return answer

        written = []
        flusher = self.flusher(lambda batch, relax: written.append(([entry[0] for entry in batch], relax)))
        flusher._cond = Interrupting(flusher._q_lock)
        flusher.enqueue_locked_state(RUN, {"run_id": RUN}, None, durable=True)
        flusher._cond.armed = True
        with self.assertRaises(KeyboardInterrupt), flusher._db_lock:
            flusher.flush_locked(relax=True)
        self.assertTrue(flusher.has_pending(), "the batch was lost")
        with flusher._db_lock:
            flusher.flush_locked(relax=True)
        self.assertEqual(written, [([RUN], False)], "a durable row is still written with full sync")

    def test_a_wait_the_worker_cannot_make_is_refused(self) -> None:
        for name in ("idle_window_s", "max_defer_s"):
            for bad in (math.nan, math.inf, -1.0, True, "1", None, threading.TIMEOUT_MAX * 2):
                with self.subTest(name=name, bad=bad), self.assertRaises(ValueError):
                    self.flusher(lambda *_: None, **{name: bad})
        for bad in (0, -1, True, 1.5, math.nan):
            with self.subTest(batch_size=bad), self.assertRaises(ValueError):
                self.flusher(lambda *_: None, batch_size=bad)
        self.flusher(lambda *_: None, idle_window_s=0, max_defer_s=60, batch_size=1)

    def test_a_queued_record_is_not_the_callers(self) -> None:
        written = []
        flusher = self.flusher(lambda batch, _relax: written.extend(batch))
        cur = {"run_id": RUN, "observed": {"state": "running"}}
        flusher.enqueue_locked_state(RUN, cur, None)
        cur["observed"]["state"] = "changed"
        with flusher._db_lock:
            flusher.flush_locked(relax=False)
        self.assertEqual(written[0][1], {"run_id": RUN, "observed": {"state": "running"}})

    @staticmethod
    def row(*, observed=None, members=None) -> tuple:
        return (RUN, 7, "ct", 7, "cg", observed, None, None, members)

    def test_only_a_true_clean_shutdown_with_readable_members_is_one(self) -> None:
        # Clean with no members reads as "the run is gone" when the daemon adopts what is left.
        cases = {
            "text": {"clean_shutdown": "false", "members": []},
            "number": {"clean_shutdown": 1, "members": []},
            "unreadable member": {"clean_shutdown": True, "members": [["7", "ct"]]},
            "short member": {"clean_shutdown": True, "members": [[7]]},
        }
        for name, payload in cases.items():
            with self.subTest(name):
                self.assertIs(ef._decode_meta_row(self.row(members=json.dumps(payload)))["clean_shutdown"], False)
        for members in ([], [[7, "ct"]]):
            payload = json.dumps({"clean_shutdown": True, "members": members})
            meta = ef._decode_meta_row(self.row(members=payload))
            self.assertEqual((meta["clean_shutdown"], meta["member_pids"]), (True, [tuple(one) for one in members]))

    def test_a_corrupt_row_is_the_stores_own_refusal(self) -> None:
        deep = "[" * 400_000
        cases = {"members": self.row(members='{"members": 5}'), "deep": self.row(observed=deep),
                 "deep members": self.row(members=deep), "not text": self.row(observed=5.5)}
        for name, row in cases.items():
            with self.subTest(name):
                with self.assertRaises(events_db.StoreError) as caught:
                    ef._decode_meta_row(row)
                self.assertEqual(caught.exception.code, "store_corrupt")

    def test_text_that_sqlite_reads_as_another_value_is_refused(self) -> None:
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        self.assertEqual(conn.execute("SELECT ?", (Conforming("cg"),)).fetchone(), ("other",))
        for call in (lambda: ef._freeze_meta_row(RUN, {"cgroup": Conforming("cg")}),
                     lambda: ef._freeze_meta_row(Conforming(RUN), {}),
                     lambda: ef._freeze_run_record(Conforming(RUN), {}),
                     lambda: ef._prepare_observation({}, None, None, Conforming("cg"))):
            with self.assertRaises(TypeError):
                call()


# -- observers: _run_observers and _flight_bridge --------------------------------------------------------------
class ObserverTests(TempCase):
    KINDS = ((ro.RunObserverRegistry, 3), (fb.ResultObserverRegistry, 2), (fb.PreStartObserverRegistry, 3))

    def each(self, check) -> None:
        for kind, count in self.KINDS:
            with self.subTest(kind.__name__):
                check(kind(), ("run.status", "x", {})[:count])

    def test_an_interruption_reaches_the_caller_after_every_observer_was_called(self) -> None:
        def check(registry, args) -> None:
            for error in (SystemExit(2), asyncio.CancelledError(), KeyboardInterrupt()):
                got = []
                first, second = mock.Mock(side_effect=error), mock.Mock(side_effect=GeneratorExit)
                for observer in (first, second, last := lambda *seen: got.append(seen)):
                    registry.add(observer)
                with self.assertRaises(type(error)) as caught:
                    registry.notify(*args)
                self.assertIs(caught.exception, error)
                self.assertEqual(got, [args])
                for observer in (first, second, last):
                    registry.remove(observer)

        self.each(check)

    def test_an_observer_may_use_the_registry_while_it_is_compared(self) -> None:
        def check(registry, args) -> None:
            called = []

            class Reentrant:
                busy = False

                def __call__(self, *_args) -> None:
                    called.append(self)

                def __eq__(self, other) -> bool:
                    if not self.busy:
                        self.busy = True
                        registry.remove(other)
                    return self is other

                __hash__ = None

            one, two = Reentrant(), lambda *_: called.append("two")
            registry.add(one)
            _, error = self.finishes(lambda: (registry.add(two), registry.notify(*args), registry.remove(one),
                                              registry.notify(*args)))
            self.assertIsNone(error)
            self.assertEqual(called, [one, "two", "two"])

        self.each(check)

    def test_a_control_method_handler_may_use_the_registry_while_it_is_compared(self) -> None:
        registry = fb.ServiceControlRegistry()

        class Handler:
            def __call__(self, _method, _params):
                return {"code": "ok"}

            def __eq__(self, other) -> bool:
                return bool(registry.names()) and self is other

            __hash__ = None

        handler = Handler()
        registry.register("x.y", handler)
        _, error = self.finishes(lambda: registry.unregister("x.y", Handler()))
        self.assertIsNone(error)
        self.assertEqual(registry.names(), ("x.y",))
        self.finishes(lambda: registry.unregister("x.y", handler))
        self.assertEqual(registry.names(), ())

    def test_what_cannot_be_called_is_not_an_observer(self) -> None:
        def check(registry, args) -> None:
            for bad in (None, "observer", 3):
                with self.assertRaises(TypeError):
                    registry.add(bad)
            registry.notify(*args)

        self.each(check)

    def test_a_failing_observer_is_logged_and_the_next_one_called(self) -> None:
        registry, got = ro.RunObserverRegistry(), []
        registry.add(mock.Mock(side_effect=[RuntimeError("bad"), SystemExit(1)]))
        registry.add(lambda *args: got.append(args[0]))
        with self.assertLogs(RUN_LOG, "ERROR") as logs:
            registry.notify("run.stop", None, {})
        self.assertIn("run observer failed on run.stop", logs.output[0])
        with self.assertRaises(SystemExit):
            registry.notify("run.list", None, {})
        self.assertEqual((got, len(registry)), (["run.stop", "run.list"], 2))

    def test_an_observed_copy_shares_no_member_with_the_record(self) -> None:
        record = {"run_id": RUN, "stop": {"requested": False}, "observed": {"state": "terminated"}}
        before = json.loads(json.dumps(record))

        def observe(run, *, full) -> None:
            run["observed"]["state"] = "running" if full else "other"

        copied = ro.observe_run_record(SimpleNamespace(_observe=observe), record)
        copied["stop"]["requested"] = True
        self.assertEqual(copied["observed"], {"state": "running"})
        self.assertEqual(record, before)


# -- _flight_bridge ---------------------------------------------------------------------------------------------
class FlightBridgeTests(TempCase):
    def control(self, stages: list) -> SimpleNamespace:
        quiet = SimpleNamespace(notify=lambda *_: None)
        before = SimpleNamespace(notify=lambda stage, *_: stages.append(stage))
        return SimpleNamespace(
            starter=SimpleNamespace(supports_workspace_dir=True, failures={}),
            api=SimpleNamespace(call=lambda _method, _params: {"code": "started"}),
            registry=SimpleNamespace(find_start=lambda *_: {"run_id": RUN}),
            _state=self.root, _starts_lock=threading.Lock(), _starts_in_flight=0,
            _run_observers=quiet, _flight_observers=quiet, _flight_pre_start_observers=before)

    def bind(self, workspace: str = "/w") -> Path:
        folder = self.root / "runs" / RUN
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / fb._WORKSPACE_BINDING_FILE
        path.write_text(json.dumps({"run_id": RUN, "workspace_dir": workspace}), encoding="utf-8")
        return path

    def test_a_start_leaves_no_workspace_on_its_thread_when_the_cleanup_fails(self) -> None:
        self.addCleanup(fb._START_CTX.__dict__.pop, "workspace", None)
        params = {"tenant": "t", "engine": "e", "prompt": "p", "cwd": str(self.root)}
        for error in (OSError("disk"), KeyboardInterrupt()):
            with self.subTest(type(error).__name__):
                stages: list = []
                with (mock.patch.object(fb, "_finalize_start_key_workspace", side_effect=error),
                      self.assertRaises(type(error))):
                    fb.dispatch_run_api(self.control(stages), "run.start", params)
                self.assertIsNone(fb.current_start_workspace())
                self.assertEqual(stages, ["before", "after"])

    def test_a_started_run_is_answered_when_its_state_folder_cannot_be_looked_into(self) -> None:
        control, key = self.control([]), ("t", "k")
        control._start_key_inflight = {key: ("/w", 1)}
        with mock.patch.object(fb.Path, "is_dir", side_effect=PermissionError(13, "denied")):
            fb._finalize_start_key_workspace(control, key, "/w")
        self.assertEqual(control._start_key_workspaces, OrderedDict({RUN: ("/w", False)}))
        self.assertEqual(control._start_key_inflight, {})

    def test_an_unreadable_binding_is_not_an_unbound_run(self) -> None:
        folder, real = self.root / "runs" / RUN, os.lstat

        def denied(path, *args, **kwargs):
            if os.fspath(path) == str(folder / fb._WORKSPACE_BINDING_FILE):
                raise PermissionError(13, "denied")
            return real(path, *args, **kwargs)

        control, cache = self.control([]), OrderedDict()
        with mock.patch.object(os, "lstat", denied):
            with self.assertRaisesRegex(ValueError, "workspace_binding_unreadable:PermissionError"):
                fb._read_persisted_workspace_binding(self.root, RUN)
            self.assertEqual(fb._lookup_run_workspace_locked(control, cache, RUN), (False, None))
        self.assertEqual(cache, {}, "an unreadable binding was kept as an unbound run")
        self.assertEqual(fb._read_persisted_workspace_binding(self.root, RUN), (False, None))

    def test_a_binding_nested_past_the_parser_is_corrupt(self) -> None:
        self.bind()
        with (mock.patch.object(fb.json, "loads", side_effect=RecursionError),
              self.assertRaisesRegex(ValueError, "workspace_binding_corrupt")):
            fb._read_persisted_workspace_binding(self.root, RUN)

    def test_a_fifo_at_the_binding_does_not_hold_the_reader(self) -> None:
        path = self.bind()
        with self.recorded_opens() as flags:
            self.assertEqual(fb._read_persisted_workspace_binding(self.root, RUN), (True, "/w"))
        self.assertTrue(flags and all(one & NONBLOCK for one in flags), flags)
        if hasattr(os, "mkfifo"):
            path.unlink()
            os.mkfifo(path)
            _, error = self.finishes(lambda: fb._read_persisted_workspace_binding(self.root, RUN))
            self.assertEqual(str(error), "workspace_binding_invalid_file")

    def test_an_interrupted_binding_write_leaves_no_temp_file(self) -> None:
        with mock.patch.object(os, "fsync", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            fb._write_persisted_workspace_binding(self.root, RUN, "/w")
        self.assertEqual(os.listdir(self.root / "runs" / RUN), [])

    def test_a_linked_workspace_is_refused_however_its_path_ends(self) -> None:
        target, link, real = self.root / "target", self.root / "link", os.lstat
        target.mkdir()
        try:
            os.symlink(target, link, target_is_directory=True)
        except OSError:  # Windows without the symlink privilege
            import _winapi
            _winapi.CreateJunction(str(target), str(link))

        def posix(path, *args, **kwargs):
            """POSIX resolves the last link of a path that goes on after it."""
            goes_on = os.fspath(path).endswith((os.sep, os.sep + "."))
            return os.stat(path) if goes_on else real(path, *args, **kwargs)

        with mock.patch.object(os, "lstat", posix):
            for tail in ("", os.sep, os.sep + "."):
                with self.subTest(tail=tail):
                    self.assertIsNone(fb.resolve_launch_workspace(f"{link}{tail}"))
                    self.assertEqual(fb.resolve_launch_workspace(f"{target}{tail}"), target)


# -- _fleet_launcher --------------------------------------------------------------------------------------------
class FleetLauncherTests(TempCase):
    LIMIT = {"stream": "stdout", "limit_bytes": 5}

    def test_an_exit_that_is_no_number_is_unknown(self) -> None:
        for bad in ("\u00b2", "9" * 5000, "\u0663", "signal \u00b2", "signal " + "9" * 5000, 10 ** 40, -(10 ** 40)):
            with self.subTest(str(bad)[:12]):
                self.assertIsNone(fleet.exit_code_from_end_record({"exit": bad}))
        for good, code in (("0", 0), ("137", 137), ("signal 9, core dumped", -9), (3, 3), (0xC0000005, 0xC0000005)):
            self.assertEqual(fleet.exit_code_from_end_record({"exit": good}), code)

    def test_a_fifo_or_a_deep_end_record_does_not_hold_or_end_the_reader(self) -> None:
        path = self.root / END_RECORD
        path.write_text('{"exit": "4"}', encoding="utf-8")
        with self.recorded_opens() as flags:
            self.assertEqual(fleet.read_unit_exit_code(None, RUN, self.root), 4)
        self.assertTrue(flags and all(one & NONBLOCK for one in flags), flags)
        with mock.patch.object(fleet.json, "loads", side_effect=RecursionError):
            self.assertIsNone(fleet.read_unit_exit_code(None, RUN, self.root))
        if hasattr(os, "mkfifo"):
            path.unlink()
            os.mkfifo(path)
            self.assertEqual(self.finishes(lambda: fleet.read_unit_exit_code(None, RUN, self.root)), (None, None))

    def test_a_temp_file_of_a_dead_daemon_does_not_cost_the_limit_record(self) -> None:
        name = fleet.OUTPUT_LIMIT_FILE
        (self.root / f".{name}.tmp-{os.getpid()}-{threading.get_ident()}").write_text("left", encoding="utf-8")
        self.assertTrue(fleet.record_output_limit(self.root, self.LIMIT))
        self.assertEqual(json.loads((self.root / name).read_text(encoding="utf-8")), self.LIMIT)
        self.assertTrue(fleet.record_output_limit(self.root, {"stream": "stderr"}))
        self.assertEqual(json.loads((self.root / name).read_text(encoding="utf-8")), self.LIMIT, "recorded once")

    def test_only_a_regular_file_is_a_limit_record(self) -> None:
        path = self.root / fleet.OUTPUT_LIMIT_FILE
        path.mkdir()
        with self.assertLogs("recursion_core.daemon.launcher", "ERROR"):
            self.assertFalse(fleet.record_output_limit(self.root, self.LIMIT))
        self.assertEqual(os.listdir(self.root), [path.name], "the temp file was left")
        path.rmdir()
        with contextlib.suppress(OSError):  # Windows without the symlink privilege plants nothing here
            os.symlink(self.root / "nowhere", path)
        self.assertTrue(fleet.record_output_limit(self.root, self.LIMIT))
        self.assertFalse(path.is_symlink())
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), self.LIMIT)

    def test_an_interrupted_limit_record_leaves_no_temp_file(self) -> None:
        with mock.patch.object(os, "fsync", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            fleet.record_output_limit(self.root, self.LIMIT)
        self.assertEqual(os.listdir(self.root), [])

    def test_a_guarded_engine_name_is_exact_text(self) -> None:
        class Renamed(str):
            def __str__(self) -> str:
                return "../other"

        with self.assertRaises(ValueError):
            fleet.validate_guarded_engine(Renamed("devin"))
        self.assertEqual(fleet.validate_guarded_engine("devin"), "devin")


# -- _compose_lifecycle -----------------------------------------------------------------------------------------
class ComposeLifecycleTests(TempCase):
    def parts(self, log: list, **errors) -> dict:
        def step(name: str):
            def run(*_args, **_kwargs) -> None:
                log.append(name)
                if name in errors:
                    raise errors[name]
            return run

        names = SimpleNamespace
        return {
            "hooks": names(begin_close=step("begin"), finish_close=step("finish"), start_services=step("services"),
                           open_store=lambda _state: None),
            "context": names(store=None), "door": names(publish=step("publish"), close=step("door")),
            "server": names(start=step("start"), close=step("server"), release_lock=step("socket lock"),
                            SUPPORTS_DEFERRED_LOCK_RELEASE=True),
            "plugins": names(close=step("plugins")), "breaker": names(close=step("breaker")),
        }

    def test_a_failed_rollback_does_not_replace_why_the_start_failed(self) -> None:
        closing = ["begin", "server", "finish", "door", "plugins", "breaker", "host lock", "socket lock"]
        for stage in ("services", "start", "publish"):
            with self.subTest(stage):
                log: list = []
                cause, second = PermissionError("why"), RuntimeError("the door stuck")
                parts = self.parts(log, **{stage: cause, "door": second})
                host = SimpleNamespace(release_for_composition=lambda: log.append("host lock"))
                with (mock.patch.object(lifecycle, "start_composition_locks", return_value=host),
                      self.assertRaises(PermissionError) as caught):
                    lifecycle.start_composition_runtime(
                        control=None, starter=None, runtime_dir=None, state_dir=self.root, log=mock.Mock(), **parts)
                self.assertIs(caught.exception, cause)
                self.assertIn("the door stuck", "\n".join(cause.__notes__))
                self.assertEqual(log[-len(closing):], closing)

    def test_an_error_without_a_repr_does_not_end_the_teardown(self) -> None:
        for later in ("door", "breaker"):
            with self.subTest(later):
                log: list = []
                first = OSError("first")
                parts = self.parts(log, **{"plugins" if later == "breaker" else "begin": first, later: Unprintable()})
                host = SimpleNamespace(release_for_composition=lambda: log.append("host lock"))
                with self.assertRaises(OSError) as caught:
                    lifecycle.teardown_composition(hostos_svc=host, **parts)
                self.assertIs(caught.exception, first)
                self.assertEqual(log[-2:], ["host lock", "socket lock"], "a lock was left held")
                self.assertIn("Unprintable", "\n".join(first.__notes__))


# -- _summary_cache ---------------------------------------------------------------------------------------------
class StatusResultTests(unittest.TestCase):
    BUDGET = 4096

    def shown(self, **members) -> dict:
        result = {key: None for key in summaries._STATUS_RESULT_KEYS}
        result.update({"contract": "c", "request_id": RUN, "status": "error", "code": "x", "text": "t",
                       "events": [], "detail": "why"}, **members)

        def fit(kind, empty):
            return lambda short, key, force=False: summaries.fit_prefix(
                short, key, kind, empty, budget=self.BUDGET, force=force)

        return summaries.status_result(
            result, budget=self.BUDGET, wire_size_fn=summaries.wire_size, fit_chars=fit(str, ""),
            fit_items=fit(list, []), drop=lambda short, key: summaries.drop_if_that_fits(short, key, budget=self.BUDGET))

    def test_no_member_of_a_result_file_takes_the_answer_over_its_budget(self) -> None:
        big = "x" * (self.BUDGET * 3)
        for key in ("contract", "request_id", "status", "code", "retry_at", "breaker_effect"):
            for value in (big, {"blob": big}, [big]):
                with self.subTest(key=key, kind=type(value).__name__):
                    shown = self.shown(**{key: value})
                    self.assertLessEqual(summaries.wire_size(shown), self.BUDGET)
                    self.assertEqual(shown["events"], [])
                    kept = {name: shown[name] for name in ("contract", "request_id", "status") if name != key}
                    want = {"contract": "c", "request_id": RUN, "status": "error"}
                    self.assertEqual(kept, {name: want[name] for name in kept}, "a member that fits was cut")
        every = self.shown(contract=big, request_id=big, status=big, code=big, detail=big, text=big, events=[big])
        self.assertLessEqual(summaries.wire_size(every), self.BUDGET)


# -- _state -----------------------------------------------------------------------------------------------------
class StateTests(TempCase):
    def test_a_released_lock_never_closes_a_descriptor_again(self) -> None:
        lock, real = _state.UserLock(self.root), os.close
        fd = os.open(self.root / "one", os.O_CREAT | os.O_RDWR, 0o600)
        lock.fd = fd

        def fails(number) -> None:
            real(number)
            raise OSError(5, "close failed")

        with mock.patch.object(os, "close", fails), self.assertRaises(OSError):
            lock.__exit__(None, None, None)
        self.assertIsNone(lock.fd, "the number may already be another file's")
        other = os.open(self.root / "two", os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(real, other)
        lock.__exit__(None, None, None)
        os.fstat(other)

    def test_a_kill_count_that_is_no_count_is_said_as_unread(self) -> None:
        for bad in (True, False, "3", -1, 2.0, None):
            with self.subTest(repr(bad)):
                said = _state.end_words({"unit_result": "success", "exit": "0", "memory_kills": bad})
                self.assertIn("could not be read", said)
        self.assertEqual(_state.end_words({"unit_result": "success", "exit": "0", "memory_kills": 0}), "")
        self.assertIn("(2 processes)", _state.end_words({"memory_kills": 2}))

    def test_a_private_file_that_was_not_finished_is_removed(self) -> None:
        path = self.root / "registry.tmp"
        flags = {name: getattr(os, name, 0) for name in ("O_NOFOLLOW", "O_CLOEXEC")}
        for error in (PermissionError(1, "refused"), KeyboardInterrupt()):
            with self.subTest(type(error).__name__):
                with contextlib.ExitStack() as patches:
                    for name, value in flags.items():
                        patches.enter_context(mock.patch.object(os, name, value, create=True))
                    patches.enter_context(mock.patch.object(os, "fchmod", side_effect=error, create=True))
                    with self.assertRaises(type(error)):
                        _state._create_private_file(path)
                self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
