"""Regressions for eight daemon modules: in-process launcher and fast path, cross-OS store, frame scalar, run
context, Win32 result publish, and the two evidence harnesses.

Every case here failed before the change it covers, on Windows and on Linux. No case is skipped anywhere: where a
host lacks a Windows or a POSIX name the case supplies it, or checks the call instead of its effect. No engine,
provider, network, systemd or installed daemon is used. A case that could hang runs on a daemon thread.
"""
from __future__ import annotations

import contextlib
import ctypes
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import NamedTuple
from unittest import mock

import recursion_core.win32 as win32_package
from recursion_core.daemon import RUN_ID
from recursion_core.daemon import _crossos_store as store
from recursion_core.daemon import _in_process_launcher as ipl
from recursion_core.daemon import _inproc_fastpath as fp
from recursion_core.daemon import _run_context as run_context
from recursion_core.daemon import _win32_result_publish as publish
from recursion_core.daemon._frame_scalar import _frame_scalar
from recursion_core.daemon._run_context import RunContext, _current, bound_run
from recursion_core.events import db as events_db

WAIT_S = 10.0
RUN = "run-bounds-1"
INF, NAN = float("inf"), float("nan")
BINARY = getattr(os, "O_BINARY", 1 << 27)
DAEMON = Path(ipl.__file__).resolve().parent


def _load_installed():
    spec = importlib.util.spec_from_file_location("evidence_installed_bounds", DAEMON / "evidence_installed.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


installed = _load_installed()
e2e = installed.e2e


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(os.path.realpath(tempfile.mkdtemp(prefix="inproc-bounds-")))
        self.addCleanup(shutil.rmtree, self.root, True)

    def finishes(self, call):
        """``call()`` on a daemon thread: its answer. A call that hangs fails the test; what it raises is raised."""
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
        if done[0][1] is not None:
            raise AssertionError(f"raised {done[0][1]!r}") from done[0][1]
        return done[0][0]

    def later(self, call) -> None:
        timer = threading.Timer(0.05, call)
        timer.daemon = True
        timer.start()
        self.addCleanup(timer.cancel)

    def fake_win32(self) -> mock.MagicMock:
        """A stand-in ``win32._api``, on a host that has the real one too."""
        wapi = mock.MagicMock(_INVALID=-1)
        self.enterContext(mock.patch.dict(sys.modules, {"recursion_core.win32._api": wapi}))
        self.enterContext(mock.patch.object(win32_package, "_api", wapi, create=True))
        return wapi


# -- _run_context ---------------------------------------------------------------------------------------------
class RunContextTests(TempCase):
    def test_a_nan_wait_ends_at_once(self) -> None:
        ctx = RunContext(RUN)
        self.addCleanup(ctx.finished, {})  # frees the spinning thread where the wait never ends
        self.assertIs(self.finishes(lambda: ctx.wait_started(NAN)), False)

    def test_an_endless_wait_sees_the_launch(self) -> None:
        for wanted in (INF, 1e300):
            with self.subTest(wanted=wanted):
                ctx = RunContext(RUN)
                self.later(lambda ctx=ctx: ctx.launched("/in-process/x", object()))
                self.assertIs(self.finishes(lambda ctx=ctx, wanted=wanted: ctx.wait_started(wanted)), True)

    def test_an_endless_wait_for_what_never_comes_ends(self) -> None:
        handle = ipl.InProcessHandle(RUN, "recursion_loop")
        handle.enter_loop()
        with mock.patch.object(run_context, "MAX_WAIT_S", 0.05, create=True):
            self.assertIs(self.finishes(lambda: RunContext(RUN).wait_started(INF)), False)
            self.assertIs(self.finishes(lambda: handle.stop(timeout_s=INF)), False)

    def test_an_inner_run_gives_the_thread_back_to_the_outer_one(self) -> None:
        outer, inner = RunContext("outer"), RunContext("inner")
        binding = bound_run(outer)
        with binding:
            with contextlib.suppress(LookupError), bound_run(inner):
                self.assertIs(_current.ctx, inner)
                raise LookupError
            self.assertIs(_current.ctx, outer)
            with binding:
                pass
            self.assertIs(_current.ctx, outer)
        self.assertIsNone(_current.ctx)


# -- _frame_scalar --------------------------------------------------------------------------------------------
class Usage(NamedTuple):
    model: str
    cost: float


class FrameScalarTests(unittest.TestCase):
    def test_a_named_tuple_is_rebuilt_from_its_fields(self) -> None:
        framed = _frame_scalar({"usage": Usage("m\ud800", INF)})
        self.assertEqual(framed, {"usage": Usage("m\ufffd", None)})
        self.assertIs(type(framed["usage"]), Usage)


# -- _win32_result_publish ------------------------------------------------------------------------------------
class ResultPublishTests(TempCase):
    def test_a_leaf_that_encodes_as_another_name_is_refused(self) -> None:
        class Leaf(str):
            def encode(self, *_args):
                return "..\\outside".encode("utf-16-le")

        class Status(ctypes.Structure):
            _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_void_p)]

        self.fake_win32()._IO_STATUS_BLOCK = Status
        rename = mock.Mock(return_value=0)
        with mock.patch.object(publish, "ensure_nt_set_information_file", return_value=rename):
            self.assertIs(publish.rename_temp_handle_in_place(5, Leaf("result.json")), False)
            rename.assert_not_called()
            self.assertIs(publish.rename_temp_handle_in_place(5, "result.json"), True)


# -- _crossos_store -------------------------------------------------------------------------------------------
class StoreTests(TempCase):
    def test_a_file_refused_after_the_open_does_not_hold_the_database_open(self) -> None:
        real, conn = mock.Mock(), mock.Mock()

        def harden(_real, _dir, name, *_args, **_kwargs) -> None:
            if name.endswith("-wal"):
                raise events_db.StoreError("store_unavailable", "store_path_hard_linked")

        with (mock.patch.object(store, "is_native_win32", return_value=True),
              mock.patch.object(store, "_win32_open_verified_folder", return_value=(real, 7, "sid", frozenset(), "sddl")),
              mock.patch.object(store, "_win32_check_existing_file"),
              mock.patch.object(store, "_win32_harden_file_dacl", harden),
              mock.patch.object(store, "_init_runs_conn", return_value=conn)):
            with self.assertRaises(events_db.StoreError) as caught:
                store._open_runs_sqlite(self.root)
        self.assertEqual(caught.exception.args[:1], events_db.StoreError("store_unavailable", "x").args[:1])
        conn.close.assert_called_once_with()
        real.release_handle.assert_called_once_with(7)

    def test_an_interrupt_after_the_posix_open_closes_the_database(self) -> None:
        conn = mock.Mock()
        with (mock.patch.object(store, "is_native_win32", return_value=False),
              mock.patch.object(events_db, "fcntl", object()),
              mock.patch.object(store, "_posix_verify_and_prepare_runs_db", return_value="db"),
              mock.patch.object(store, "_posix_tighten_sidecars", side_effect=KeyboardInterrupt),
              mock.patch.object(store, "_init_runs_conn", return_value=conn)):
            self.assertRaises(KeyboardInterrupt, store._open_runs_sqlite, self.root)
        conn.close.assert_called_once_with()

    def test_a_state_folder_given_as_bytes_is_refused_as_every_other_wrong_one(self) -> None:
        with mock.patch.object(events_db, "fcntl", object()):
            with self.assertRaises(events_db.StoreError) as caught:
                store._open_runs_sqlite(os.fsencode(self.root))
        self.assertIn("state_dir_not_a_folder", str(caught.exception))

    def test_a_handle_the_crt_did_not_take_is_closed_on_an_interrupt(self) -> None:
        wapi = self.fake_win32()
        wapi._nt_open.return_value = (0, 31)
        crt = SimpleNamespace(open_osfhandle=mock.Mock(side_effect=KeyboardInterrupt))
        with mock.patch.dict(sys.modules, {"msvcrt": crt}):
            self.assertRaises(KeyboardInterrupt, store._win32_open_stdout_fd, 5)
        wapi._kernel32.CloseHandle.assert_called_once_with(31)

    def test_an_interrupted_folder_walk_releases_the_folder_it_had_just_opened(self) -> None:
        released: list = []

        def release(handle) -> None:
            released.append(handle)
            if len(released) == 1:
                raise KeyboardInterrupt

        real = mock.Mock(release_handle=release)
        real.open_root.return_value, real.open_dir.return_value = 1, 2
        real.probe_attributes.return_value = SimpleNamespace(is_reparse=False, is_dir=True)
        real.current_user_sid.return_value = "S-1-5-21-1-2-3-1001"
        self.fake_win32().Api.return_value = real
        with mock.patch.object(store, "win32_allowed_owners", return_value=frozenset()):
            self.assertRaises(KeyboardInterrupt, store._win32_open_verified_folder, "C:\\a\\b\\c")
        self.assertEqual(released, [1, 2])

    def test_an_interrupted_backend_load_still_consumes_the_slot(self) -> None:
        with (mock.patch.object(store, "_get_win32_fs", side_effect=KeyboardInterrupt),
              mock.patch.object(store, "_win32_delete_and_close") as discard):
            self.assertRaises(KeyboardInterrupt, store._win32_atomic_write_result_rel, 5, b"x", preopened_tmp=9)
        discard.assert_called_once_with(9)

    def test_a_link_planted_at_the_temp_name_is_never_opened(self) -> None:
        create = mock.Mock(return_value=27)
        fs = {"k32": SimpleNamespace(CreateFileW=create), "ctypes": SimpleNamespace(), "invalid": -1}
        with (mock.patch.object(store, "_get_win32_fs", return_value=fs),
              mock.patch.object(store, "_win32_write_then_publish", return_value=True) as write,
              mock.patch.object(os.path, "islink", lambda path: str(path).endswith("result.json.tmp"))):
            self.assertIs(store._win32_atomic_write_result(self.root / "result.json", b"x"), True)
        self.assertEqual([os.path.basename(call.args[0]) for call in create.call_args_list], ["result.durable.1.tmp"])
        self.assertEqual(write.call_args.kwargs["tmp_leaf"], "result.durable.1.tmp")


# -- _in_process_launcher: the run folder and its stdout ------------------------------------------------------
class OutputWriterTests(TempCase):
    def junction(self, link: Path) -> Path:
        """A Windows junction at ``link``. Elsewhere, a folder whose ``lstat`` reads as Windows reads a junction."""
        outside = self.root / "outside"
        outside.mkdir()
        try:
            from _winapi import CreateJunction
        except ImportError:
            link.mkdir()
            real = os.lstat

            def lstat(path, *args, **kwargs):
                info = real(path, *args, **kwargs)
                if os.fspath(path) != os.fspath(link):
                    return info
                return SimpleNamespace(st_mode=info.st_mode, st_uid=info.st_uid, st_file_attributes=0x410)

            self.enterContext(mock.patch.object(os, "lstat", lstat))
            return link
        CreateJunction(str(outside), str(link))
        return outside

    def writer(self, **kwargs) -> ipl._BoundedOutputWriter:
        folder = self.root / RUN
        folder.mkdir(exist_ok=True)
        made = ipl._BoundedOutputWriter(folder, **kwargs)
        self.addCleanup(made.close)
        return made

    def test_a_runs_folder_that_is_a_junction_is_refused(self) -> None:
        outside = self.junction(self.root / "runs")
        self.assertEqual(ipl._ensure_in_process_run_dir_ex(self.root, RUN), (None, False))
        self.assertEqual(os.listdir(outside), [])

    def test_a_run_folder_that_is_a_junction_is_refused(self) -> None:
        (self.root / "runs").mkdir()
        self.junction(self.root / "runs" / RUN)
        self.assertEqual(ipl._ensure_in_process_run_dir_ex(self.root, RUN), (None, False))

    def test_a_state_folder_with_a_nul_in_its_name_is_refused(self) -> None:
        self.assertEqual(ipl._ensure_in_process_run_dir_ex("state\0dir", RUN), (None, False))

    def test_another_name_of_a_file_is_not_written_through(self) -> None:
        victim = self.root / "victim"
        victim.write_bytes(b"kept")
        (self.root / RUN).mkdir()
        os.link(victim, self.root / RUN / "stdout.jsonl")
        self.assertIs(self.writer().write_delta("x"), False)
        self.assertEqual(victim.read_bytes(), b"kept")

    def test_a_link_in_a_fresh_folder_is_not_opened_where_no_open_flag_refuses_it(self) -> None:
        with (mock.patch.object(os, "O_NOFOLLOW", 0, create=True), mock.patch.object(os.path, "islink", return_value=True),
              mock.patch.object(os, "open", side_effect=AssertionError("opened")) as opened):
            self.assertIs(self.writer(created_fresh=True).write_delta("x"), False)
        opened.assert_not_called()

    def test_the_stream_is_opened_as_bytes(self) -> None:
        real, native, seen = os.open, hasattr(os, "O_BINARY"), []

        def spy(path, flags, *args, **kwargs):
            if os.path.basename(os.fspath(path)) == "stdout.jsonl":
                seen.append(bool(flags & BINARY))
            return real(path, flags if native else flags & ~BINARY, *args, **kwargs)

        with mock.patch.object(os, "O_BINARY", BINARY, create=True), mock.patch.object(os, "open", spy):
            for fresh in (True, False):
                writer = self.writer(created_fresh=fresh)
                self.assertIs(writer.write_delta("x"), True)
                writer.close()
        self.assertEqual(seen, [True, True])
        self.assertNotIn(b"\r", (self.root / RUN / "stdout.jsonl").read_bytes())

    def test_a_lone_surrogate_does_not_end_the_run(self) -> None:
        text = "a\ud83d\u00e9"
        self.assertIs(self.writer().write_delta(text), True)
        line = (self.root / RUN / "stdout.jsonl").read_bytes().decode("utf-8")
        self.assertEqual(json.loads(line)["params"]["delta"], text)

    def test_nothing_is_appended_to_an_interrupted_line(self) -> None:
        writer, real = self.writer(), os.write
        cut = [lambda fd, view: real(fd, bytes(view[:5])), mock.Mock(side_effect=KeyboardInterrupt)]
        with mock.patch.object(os, "write", lambda fd, view: cut.pop(0)(fd, view)):
            self.assertRaises(KeyboardInterrupt, writer.write_delta, "first")
        self.assertIs(writer.write_delta("second"), False)
        self.assertIs(writer.capped, True)
        self.assertEqual((self.root / RUN / "stdout.jsonl").read_bytes(), b'{"met')

    def test_a_write_budget_that_bounds_nothing_is_refused(self) -> None:
        for budget in (NAN, INF, True, 0, -1, "9"):
            with self.subTest(budget=budget), self.assertRaisesRegex(ValueError, "max_bytes must be a positive int"):
                ipl._BoundedOutputWriter(None, max_bytes=budget)


# -- _in_process_launcher: handles and launches ---------------------------------------------------------------
class Output:
    """An output writer whose first ``close`` is interrupted."""

    _state_dir = None

    def __init__(self) -> None:
        self.calls: list = []

    def close(self) -> None:
        self.calls.append("close")
        if self.calls.count("close") == 1:
            raise KeyboardInterrupt

    def close_result_handles(self) -> None:
        self.calls.append("handles")


class Daemon:
    def __init__(self, fail: str = "") -> None:
        self.registry, self.rows, self.fail = self, [], fail

    def add(self, run_id, _boot) -> None:
        if self.fail == "add":
            raise KeyboardInterrupt
        self.rows.append((run_id, "starting", ""))

    def state(self, run_id, state, detail) -> None:
        self.rows.append((run_id, state, detail))


class LauncherTests(TempCase):
    def interrupted_handle(self) -> ipl.InProcessHandle:
        return ipl.InProcessHandle(RUN, "recursion_loop", output_writer=Output())

    def test_stop_waits_out_a_loop_under_an_endless_timeout(self) -> None:
        for wanted in (INF, 1e300):
            with self.subTest(wanted=wanted):
                handle = ipl.InProcessHandle(RUN, "recursion_loop")
                handle.enter_loop()
                self.later(handle.exit_loop)
                self.assertIs(self.finishes(lambda handle=handle, wanted=wanted: handle.stop(timeout_s=wanted)), True)

    def test_a_loop_whose_last_close_was_interrupted_has_ended(self) -> None:
        handle = self.interrupted_handle()
        handle._loop_entered = True
        self.assertRaises(KeyboardInterrupt, handle.exit_loop)
        self.assertIs(handle.is_running, False)
        self.assertIs(handle.stop(timeout_s=0), True)

    def test_an_interrupted_close_still_gives_up_the_result_handles(self) -> None:
        handle = self.interrupted_handle()
        self.assertRaises(KeyboardInterrupt, handle.close)
        self.assertEqual(handle._output_writer.calls, ["close", "handles"])
        self.assertEqual((handle.closed, handle.stopped), (True, True))

    def test_an_interrupted_release_is_finished_by_the_next_look(self) -> None:
        daemon = Daemon()
        launcher = ipl.InProcessLoopLauncher(daemon=daemon)
        launcher(run_id=RUN)._output_writer = Output()
        self.assertRaises(KeyboardInterrupt, launcher.release, RUN)
        self.assertEqual(launcher.active_run_ids(), ())
        self.assertEqual(daemon.rows[-1][1], "terminated")

    def test_an_interrupted_registration_leaves_no_run_behind(self) -> None:
        launcher = ipl.InProcessLoopLauncher(daemon=Daemon("add"))
        self.assertRaises(KeyboardInterrupt, launcher, run_id=RUN)
        self.assertEqual(launcher.active_run_ids(), ())

    def test_a_launch_that_failed_does_not_leave_its_row_running(self) -> None:
        daemon = Daemon()
        launcher = ipl.InProcessLoopLauncher(daemon=daemon, state_dir=self.root)
        with mock.patch.object(ipl, "_BoundedOutputWriter", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, launcher, run_id=RUN)
        self.assertEqual(daemon.rows[-1], (RUN, "terminated", "start_abandoned"))
        self.assertEqual(launcher.active_run_ids(), ())

    def test_an_interrupted_close_of_the_launcher_closes_the_rest(self) -> None:
        launcher, order = ipl.InProcessLoopLauncher(), []
        launcher._slot_pool = mock.Mock(close=mock.Mock(side_effect=KeyboardInterrupt))
        launcher._stdout_flusher = mock.Mock(close=lambda: order.append("flusher"))
        launcher._prepped = {RUN: mock.Mock(discard_unused=lambda: order.append("writer"))}
        launcher._runs_handle = 77
        with mock.patch.object(ipl, "_win32_close_handle", order.append):
            self.assertRaises(KeyboardInterrupt, launcher.close)
        self.assertEqual(order, ["writer", "flusher", 77])
        self.assertIsNone(launcher._runs_handle)


# -- _inproc_fastpath -----------------------------------------------------------------------------------------
class FlusherTests(TempCase):
    def flusher(self, write, **options) -> fp._CoalescedStdoutFlusher:
        self.enterContext(mock.patch.object(fp, "_write_stdout_safe", write))
        made = fp._CoalescedStdoutFlusher(**{"quiet_s": 0.0, "max_wait_s": 0.0, **options})
        self.addCleanup(made.close, 1.0)
        return made

    def test_pacing_that_never_ends_is_refused(self) -> None:
        for name in ("quiet_s", "max_wait_s", "idle_exit_s", "backpressure_timeout_s", "publish_yield_s"):
            for value in (NAN, INF, "1", True):
                with self.subTest(name=name, value=value), self.assertRaisesRegex(ValueError, name):
                    fp._CoalescedStdoutFlusher(**{name: value})

    def test_an_endless_timeout_waits_for_the_write(self) -> None:
        for wait in ("drain", "flush_run", "close"):
            with self.subTest(wait=wait):
                gate, landed = threading.Event(), []

                def write(key, payload, _opener, gate=gate, landed=landed) -> bool:
                    gate.wait(WAIT_S)
                    landed.append(payload)
                    return True

                flusher = self.flusher(write, quiet_s=0.0 if wait != "flush_run" else 5.0, max_wait_s=5.0)
                self.assertIs(flusher.enqueue("/runs/a", b"x"), True)
                self.later(gate.set)
                args = ("/runs/a",) if wait == "flush_run" else ()
                self.finishes(lambda: getattr(flusher, wait)(*args, timeout_s=INF))
                self.assertEqual(landed, [b"x"])

    def test_bytes_lost_to_an_interrupted_write_are_reported_and_the_next_ones_written(self) -> None:
        calls, wrote, flushed = [], threading.Event(), []

        def write(key, _payload, _opener) -> bool:
            calls.append(key)
            if len(calls) == 1:
                raise SystemExit(3)
            wrote.set()
            return True

        flusher = self.flusher(write, on_flushed=lambda key, ok: flushed.append((key, ok)))
        flusher.enqueue("/runs/a", b"lost")
        self.assertIs(flusher.drain(WAIT_S), False)
        self.assertIs(flusher.has_failed("/runs/a"), True)
        self.assertEqual(flushed, [("/runs/a", False)])
        flusher.enqueue("/runs/b", b"kept")
        self.assertTrue(wrote.wait(WAIT_S), "no worker took the next bytes")

    def deferred(self, flusher, cache=None):
        buffer = fp._DeferredStdoutBuffer(max_bytes=1 << 20)
        return buffer, SimpleNamespace(_closed=False, _capped=False, _written=0, _stdout_flusher=flusher, _dir_ev=None,
                                       _run_dir_path="/runs/" + RUN, _run_id=RUN, _tail_cache=cache, _state_dir=None)

    def test_a_spill_interrupted_before_it_was_queued_is_a_failed_one(self) -> None:
        flusher = self.flusher(mock.Mock(return_value=True))
        buffer, writer = self.deferred(flusher)
        with mock.patch.object(flusher, "enqueue", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, buffer.write_locked, writer, b"x" * (fp._SPILL_BYTES + 1))
        self.assertIs(flusher.has_failed(writer._run_dir_path), True)

    def test_a_close_interrupted_with_bytes_in_hand_leaves_no_complete_tail(self) -> None:
        flusher, cache = self.flusher(mock.Mock(return_value=True)), fp._OutputTailCache()
        buffer, writer = self.deferred(flusher, cache)
        buffer.append(b"line\n")

        def finalize(*_args, cache, run_id, total, lines, **_kwargs) -> None:
            cache.put(run_id, total, lines)
            raise KeyboardInterrupt

        with mock.patch.object(flusher, "finalize_run", finalize):
            self.assertRaises(KeyboardInterrupt, buffer.close_locked, writer)
        self.assertIsNone(cache.get(RUN))
        self.assertIs(flusher.has_failed(writer._run_dir_path), True)

    def test_a_tail_of_no_lines_holds_none(self) -> None:
        self.assertEqual(fp.compute_output_tail(b"a\nb\n", 4, max_lines=0)["lines"], [])


# -- the evidence harnesses -----------------------------------------------------------------------------------
class EvidenceCase(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def harness(self, run=None) -> e2e.Harness:
        made = e2e.Harness(self.root / "out", "python", linger_stubbed=False)
        made.work.mkdir(parents=True)
        if run is not None:
            made.run = run
        return made

    @staticmethod
    def said(stdout: str = "", returncode: int = 0) -> SimpleNamespace:
        return SimpleNamespace(stdout=stdout, stderr="", returncode=returncode)


class AnswerTests(EvidenceCase):
    def test_an_answer_that_is_not_one_strict_object_is_not_an_answer(self) -> None:
        for text in ('{"code": "failed", "code": "ok"}', '{"code": "ok", "n": NaN}', '{"code": "ok", "n": 1e999}',
                     '{"code": "ok", "n": -Infinity}', '{"code":' * 200000, '["ok"]'):
            with self.subTest(text=text[:40]):
                self.assertEqual(list(installed.answer_of(text)), ["unparsed_stdout"])
                harness = e2e.Harness(self.root, "python", linger_stubbed=False)
                harness.run = lambda _argv, text=text, **_kw: self.said(text)
                self.assertEqual(sorted(harness.cli("list")[1]), ["stderr", "unparsed_stdout"])
                self.assertEqual(sorted(harness.socket("route.list")), ["stderr", "unparsed_stdout"])
        self.assertEqual(installed.answer_of('{"code": "ok"}'), {"code": "ok"})

    def test_a_run_is_named_only_by_a_run_id(self) -> None:
        for run in ({"run_id": "*", "cgroup": 7}, {"run_id": "../../x"}, {"run_id": ["r"]}, "text"):
            with self.subTest(run=run):
                harness = self.harness_for({"code": "started", "run": run})
                self.assertEqual(harness.start_run("p", "k")[3:], (None, None))
        harness = self.harness_for({"run": {"run_id": RUN, "cgroup": "/g"}})
        self.assertEqual(harness.start_run("p", "k")[3:], (RUN, "/g"))
        self.assertEqual(e2e.RUN_ID.pattern, RUN_ID.pattern)

    def harness_for(self, answer) -> e2e.Harness:
        harness = e2e.Harness(self.root, "python", linger_stubbed=False)
        harness.cli = lambda *_argv: (0, answer, 0.0)
        return harness

    def test_what_a_child_prints_need_not_be_text(self) -> None:
        harness = e2e.Harness(self.root, sys.executable, linger_stubbed=False)
        done = harness.run([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'a\\x81b')"])
        self.assertEqual(done.stdout, "a\ufffdb")

    def test_the_line_the_engine_is_still_writing_is_left_out(self) -> None:
        harness = self.harness()
        folder = harness.work / "state" / "recursion" / "runs" / RUN
        folder.mkdir(parents=True)
        (folder / "stdout.jsonl").write_bytes('{"text":"a\u2028b"}\n\n{"te'.encode("utf-8"))
        self.assertEqual(harness.output_lines(RUN), [{"text": "a\u2028b"}])


class ProbeTests(EvidenceCase):
    def test_only_a_missing_process_is_gone(self) -> None:
        stat = self.root / "stat"
        stat.write_bytes(b"7 (\xff\x81) S 1 1")
        with mock.patch.object(e2e, "Path", lambda _path: stat):
            self.assertIs(e2e.Harness.pid_exists(7), True)
        for error, alive in ((PermissionError(), True), (FileNotFoundError(), False), (ProcessLookupError(), False)):
            unread = SimpleNamespace(read_text=mock.Mock(side_effect=error))
            with self.subTest(error=error), mock.patch.object(e2e, "Path", lambda _path, unread=unread: unread):
                self.assertIs(e2e.Harness.pid_exists(7), alive)

    def test_a_cgroup_is_looked_up_below_its_mount_only(self) -> None:
        harness = self.harness()
        self.assertIsNone(harness.cgroup_pids(None))
        for group in ("/../../../tmp", "/a/../../b", "/a\0b"):
            with self.subTest(group=group), self.assertRaisesRegex(ValueError, "not a cgroup path"):
                harness.cgroup_pids(group)

    def test_a_run_that_never_had_a_cgroup_is_not_a_clean_one(self) -> None:
        harness = self.harness()
        view = {"cgroup": None, "cgroup_pids": None, "pids_alive": {}, "unit": {"ActiveState": "inactive"}}
        self.assertIs(harness.is_clean(view), False)
        self.assertIs(harness.is_clean({**view, "cgroup": "/g"}), True)

    def test_the_daemon_log_is_not_held_open(self) -> None:
        harness, logs = self.harness(), []
        harness.env, harness.port = {"XDG_RUNTIME_DIR": str(self.root)}, 1

        def popen(_argv, stdout, **_kwargs):
            logs.append(stdout)
            if len(logs) == 2:
                raise KeyboardInterrupt
            return SimpleNamespace(poll=lambda: 1)

        with mock.patch.object(e2e.subprocess, "Popen", popen):
            self.assertIs(harness.start_daemon(), False)
            self.assertRaises(KeyboardInterrupt, harness.start_daemon)
        self.assertEqual([log.closed for log in logs], [True, True])

    def test_a_relative_output_folder_gives_absolute_state_and_engine_paths(self) -> None:
        harness = e2e.Harness("rel-out", "python", linger_stubbed=False, exec_dir="rel-exec")
        self.assertEqual([os.path.isabs(path) for path in (harness.work, harness.exec_dir)], [True, True])


class FinishTests(EvidenceCase):
    def test_an_interrupted_run_still_stops_what_it_started(self) -> None:
        out = str(self.root / "out")
        argv = ["evidence", "--out", out]
        cases = (("e2e", e2e.Harness, lambda: e2e.main()),
                 ("installed", installed.InstalledHarness, lambda: installed.main([
                     *argv[1:], "--venv", str(self.root / "venv"), "--wheel", str(self.root / "w"), "--disposable-host"])))
        for name, kind, main in cases:
            finished = mock.Mock(return_value=1)
            shutil.rmtree(out, True)
            with (self.subTest(harness=name), mock.patch.object(sys, "argv", argv), mock.patch.object(sys, "platform", "linux"),
                  mock.patch.object(kind, "main", side_effect=KeyboardInterrupt), mock.patch.object(kind, "finish", finished)):
                self.assertRaises(KeyboardInterrupt, main)
                finished.assert_called_once_with()

    def test_a_cleanup_that_failed_is_written_down_with_the_rest(self) -> None:
        def run(argv, **_kwargs):
            raise FileNotFoundError(argv[0])

        harness = self.harness(run)
        harness.check("seen", True)
        self.assertEqual(harness.finish(), 1)
        report = json.loads((harness.out / "evidence.json").read_text(encoding="utf-8"))
        self.assertEqual((report["passed"], report["failed"], report["commit"]), (1, 1, "unknown"))
        self.assertIn("FileNotFoundError: systemctl", report["checks"][-1]["detail"])

    def test_the_evidence_replaces_a_link_and_holds_any_detail(self) -> None:
        harness = self.harness(lambda _argv, **_kwargs: self.said())
        victim = self.root / "victim"
        victim.write_bytes(b"kept")
        for name in ("evidence.json", "evidence.md"):
            os.link(victim, harness.out / name)
        harness.check("seen", True, "\u2603\ud800")
        self.assertEqual(harness.finish(), 0)
        self.assertEqual(victim.read_bytes(), b"kept")
        self.assertIn("\u2603\\ud800", (harness.out / "evidence.md").read_text(encoding="utf-8"))
        self.assertEqual(sorted(os.listdir(harness.out)), ["evidence.json", "evidence.md", harness.work.name])

    def test_interrupted_evidence_leaves_the_last_whole_one(self) -> None:
        harness = self.harness(lambda _argv, **_kwargs: self.said())
        harness.check("seen", True)
        harness.finish()
        before = (harness.out / "evidence.json").read_bytes()
        harness.check("later", True)
        with mock.patch.object(os, "replace", side_effect=KeyboardInterrupt):
            self.assertRaises(KeyboardInterrupt, harness.finish)
        self.assertEqual((harness.out / "evidence.json").read_bytes(), before)
        self.assertEqual(sorted(os.listdir(harness.out)), ["evidence.json", "evidence.md", harness.work.name])


class InstalledTests(EvidenceCase):
    def prepared(self, package: str) -> installed.InstalledHarness:
        wheel = self.root / "w.whl"
        wheel.write_bytes(b"wheel")
        made = installed.InstalledHarness(self.root / "out", self.root / "venv", wheel, "/engine")
        made.config = self.root / ".config" / "recursion"
        made.work.mkdir(parents=True, exist_ok=True)
        made.run = lambda _argv, **_kwargs: self.said(f"{package}\n0.1.0\nFalse\n")
        return made

    def test_a_package_beside_the_virtual_environment_is_not_in_it(self) -> None:
        for folder, inside in (("venv", True), ("venv-old", False), ("venv/../src", False)):
            with self.subTest(folder=folder):
                harness = self.prepared(os.path.join(self.root / folder, "my lib", "recursion_core", "__init__.py"))
                harness.prepare()
                self.assertIs(harness.checks[-1]["ok"], inside)
                self.assertEqual(harness.installed["version"], "0.1.0")

    def test_routes_are_replaced_whole_and_only_when_they_are_these(self) -> None:
        harness = self.prepared("x")
        routes = harness.config / "routes.json"
        harness.config.mkdir(parents=True)
        victim, same = self.root / "victim", json.dumps(installed.routes_for(Path("/engine"), harness.model))
        victim.write_text(same, encoding="utf-8")
        os.link(victim, routes)
        harness.prepare()
        self.assertEqual(victim.read_text(encoding="utf-8"), same)
        self.assertEqual(json.loads(routes.read_text(encoding="utf-8")), json.loads(same))
        for other in ('{"routes": {"other": 1}, ' + same[1:], "null", "{}", "{"):
            with self.subTest(other=other):
                routes.write_text(other, encoding="utf-8")
                self.assertRaisesRegex(RuntimeError, "routes_present", harness.prepare)
                self.assertEqual(routes.read_text(encoding="utf-8"), other)
        routes.unlink()
        routes.mkdir()  # as a FIFO: not a regular file, so it is never opened
        self.assertRaisesRegex(RuntimeError, "routes_present", harness.prepare)

    def test_the_wait_for_the_end_has_an_end(self) -> None:
        for bound in ("inf", "nan", "1e999", "-1", "0", "3601", "x"):
            argv = ["--out", str(self.root / "o"), "--venv", "v", "--wheel", "w", "--end-bound-s=" + bound]
            with self.subTest(bound=bound), self.assertRaises(SystemExit) as caught:
                raise SystemExit(installed.main(argv))
            self.assertEqual(caught.exception.code, 2)
            self.assertIn("--end-bound-s: must be a number of seconds", sys.stderr.getvalue())
            sys.stderr.truncate(0)
        self.assertEqual(installed.end_bound("90"), 90.0)

    def test_the_pin_names_one_commit(self) -> None:
        pin = self.root / "pin.json"
        pin.write_text('{"path": "P", "commit": "aaaaaaaaaa", "commit": "bbbbbbbbbb"}', encoding="utf-8")
        self.assertRaisesRegex(ValueError, "repeated key", installed.spec_label, pin)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402,F401
if __name__ == "__main__":
    unittest.main()
