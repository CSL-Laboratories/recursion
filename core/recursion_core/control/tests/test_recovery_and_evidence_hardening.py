"""Limits on operator output and clean-room evidence, including concurrent sampling."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock
import zipfile

from recursion_core.control import recovery as R
from recursion_core.daemon import evidence_cleanroom_day1 as E


class Unprintable:
    def __str__(self):
        raise AssertionError("unexpected conversion")

    __repr__ = __str__

    def __eq__(self, other):
        raise AssertionError("unexpected comparison")

    __hash__ = object.__hash__


class RendererTests(unittest.TestCase):
    def test_escaping_does_work_only_on_visible_input(self):
        real = json.dumps
        calls = []

        def count(ch, **kwargs):
            calls.append(ch)
            if len(calls) > 8:
                self.fail("read past the visible portion")
            return real(ch, **kwargs)

        with mock.patch.object(R.json, "dumps", count):
            self.assertEqual(R.safe("\x07" * 2000000, 8), "\\u0007\\u")
            self.assertEqual(R.safe("\x07", 0), "")

    def test_limits_have_a_safe_default(self):
        for bad in (False, True, -1, 0.5, "8", []):
            with self.subTest(limit=bad):
                self.assertEqual(R.safe("x" * 500, bad), "x" * 400)
        self.assertEqual(R.safe("y" * 501, None), "y" * 501)

    def test_objects_and_invalid_numbers_cannot_drive_rendering(self):
        for bad in (float("inf"), float("-inf"), float("nan"), 1 << 50000, Unprintable()):
            self.assertEqual(R._shown(bad), "<invalid>")
            self.assertIn("<invalid>", R.render_answer({"code": "run_unknown", "detail": bad}))
            self.assertEqual(R.safe(bad), "<invalid>")
        self.assertIn("<invalid>: ok", R.render_answer({Unprintable(): "ok"}))

    def test_cycles_versus_shared_children(self):
        branch, rows = {}, []
        branch["back"] = rows
        rows.append(branch)
        for value in (rows, branch):
            self.assertIn("<cycle>", R._shown(value))
            self.assertIn("<cycle>", R.render_answer({"code": "ok", "data": value}))
            self.assertIn("<cycle>", R.render_answer({"code": "run_unknown", "detail": value}))
            self.assertIn("<cycle>", R.render_answer({"checks": 4, "remediation": value}))
        leaf = {"note": "shared"}
        self.assertEqual(R.render_answer({"a": [leaf, leaf]}).count("note: shared"), 2)

    def test_second_field_of_a_list_row_costs_a_level(self):
        row = {"a": 1, "b": {"c": "end"}}
        lines = R._render_list([row], 0, depth=R._STRUCT_DEPTH_MAX - 1)
        self.assertEqual(lines, ["- a: 1", '  b: {"c": "end"}'])

    def test_deep_nesting_and_repeated_subtrees_are_bounded(self):
        value = ["end"]
        for _ in range(3000):
            value = [value]
        self.assertIn("...", R._shown(value))
        self.assertLess(len(R.render_answer({"tree": value})), 5000)
        value = {"value": "leaf"}
        for _ in range(14):
            value = [value, value]
        text = R.render_answer({"data": value})
        self.assertIn("leaf", text)
        self.assertIn("...", text)
        self.assertLess(len(text.splitlines()), 2200)
        self.assertLess(len(R._shown(["a" * 5000] * 1000)), 70000)

    def test_wide_inputs_and_doctor_checks_share_finite_budgets(self):
        text = R.render_answer({str(i): i for i in range(10000)})
        self.assertLess(len(text.splitlines()), 2200)
        self.assertIn("...", text)
        row = {"id": "test", "state": "ok", "detail": "fine", "subject": []}
        text = R.render_answer({"checks": [row] * 10000})
        self.assertIn("test: ok  fine", text)
        self.assertLess(len(text.splitlines()), 2200)
        self.assertEqual(R._render_report({"checks": 7}), "")
        self.assertEqual(R._render_report({"checks": [dict(row, subject=Unprintable())]}), "test: ok  fine\n")
        many = '{"code":"run_unknown"}\n' * 4000
        rendered = R.render_output(many)
        self.assertLessEqual(len(rendered.splitlines()), R._OUTPUT_LINES_MAX + 1)
        self.assertTrue(rendered.endswith("\n...\n"))

    def test_plain_values_do_not_invoke_user_hooks(self):
        value = Unprintable()
        self.assertEqual(R._values(value), {})
        for code in (value, {}, []):
            self.assertIsNone(R.lookup(code))
            self.assertIsNone(R.most_specific(code))
        answer = {"code": "control_api_unavailable", "detail": value, "start_error": {"code": value}}
        self.assertEqual(R.most_specific(answer), answer["code"])
        self.assertEqual(R.lookup("route_not_configured", answer), R.lookup("route_not_configured"))
        self.assertIn("<invalid>", R.render_answer(answer))

    def test_strict_object_lines_and_stdin(self):
        for field in ('"code":"ok"', '"n":NaN', '"n":Infinity', '"n":-Infinity', '"n":1e999',
                      '"x":{"item":1,"item":2}'):
            line = '{"code":"run_unknown",' + field + '}'
            with self.subTest(field=field):
                self.assertIsNone(R._last_object(line))
                self.assertEqual(R.render_output(line), line + "\n")
                out = io.StringIO()
                self.assertEqual(R.explain_command("-", io.StringIO(line), out, human=False, environ={}), 1)
                self.assertEqual(json.loads(out.getvalue())["code"], "request_invalid")
        self.assertEqual(R._last_object('{"code":"start_failed"}\n{"code":NaN}'), {"code": "start_failed"})
        self.assertEqual(R._last_object('{"code":"start_failed"}\n{bad'), {"code": "start_failed"})
        self.assertEqual(R.render_output('  {"code":"ok","n":1.5}\n'), "OK: ok\n  n: 1.5\n")

    def test_read_failures_are_typed_and_color_is_optional(self):
        stream = SimpleNamespace(isatty=lambda: True)
        for env in (None, 3, [], "bad", {"TERM": 1}):
            self.assertFalse(R.color_wanted(stream, env))
        self.assertTrue(R.color_wanted(stream, {"TERM": "xterm"}))
        for source in (io.BytesIO(b'{"code":"ok"}'), mock.Mock(read=lambda size: None),
                       mock.Mock(read=mock.Mock(side_effect=OSError)), None):
            out = io.StringIO()
            self.assertEqual(R.explain_command("-", source, out, human=False, environ=None), 1)
            self.assertEqual(json.loads(out.getvalue())["code"], "request_invalid")

    def test_output_bounds_precede_parsing_and_splitting(self):
        huge = '{"code":"ok","item":"' + "x" * 2000000 + '"}'
        with mock.patch.object(R.json, "loads", side_effect=AssertionError("oversized input")):
            self.assertLessEqual(len(R.render_output(huge)), R.STDIN_MAX + 4)
            self.assertIsNone(R._last_object(huge))
        long_json = R.render_output('{"code":"ok"}\n' * 5000)
        self.assertEqual(long_json.splitlines(), ["OK: ok"] * 5000)
        long_plain = R.render_output("".join(f"row-{i}\n" for i in range(3000)))
        self.assertEqual(long_plain.splitlines(), [f"row-{i}" for i in range(3000)])
        capped = R.render_output("a\n" * 25000)
        self.assertEqual(len(capped.splitlines()), R._OUTPUT_LINES_MAX + 1)
        self.assertTrue(capped.endswith("\n...\n"))
        for value in (None, b"\x1b", 37, Unprintable()):
            self.assertIsNone(R._last_object(value))
            self.assertTrue(R.render_output(value).isascii())
            self.assertNotIn("\x1b", R.render_output(value))

    def test_parallel_answers_have_independent_budgets(self):
        cycle = []
        cycle.append(cycle)
        barrier = threading.Barrier(6, timeout=10)

        def render(i):
            barrier.wait()
            answer = {"a": [str(i)] * 30, "b": cycle}
            for _ in range(40):
                text = R.render_answer(answer)
                self.assertEqual(text.count(f"- {i}\n"), 30)
                self.assertEqual(text.count("<cycle>"), 1)

        with ThreadPoolExecutor(6) as pool:
            list(pool.map(render, range(6)))


class HarnessCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name)
        self.h = E.CleanroomHarness(self.out, None, sys.executable, "sandbox", "progress", False, "off", None)
        self.addCleanup(shutil.rmtree, self.h.root, True)
        self.h.env = {"HOME": str(self.out), "XDG_RUNTIME_DIR": str(self.out / "runtime")}
        self.h.platform = "linux"
        self.h.python_info["free_threaded"] = False
        self.steps = []
        self.h.step = lambda name, **data: self.steps.append((name, data))

    def failed(self, cid, code):
        row = self.h.results[cid]
        self.assertEqual((row["verdict"], row["code"]), ("FAIL", code))


class InputTests(HarnessCase):
    def test_elapsed_time_is_identical_in_checks_and_steps(self):
        cap = 9007199254740991
        bad = (True, False, None, -1, "10", [], {}, float("nan"), float("inf"), float("-inf"))
        for ms, want in [(v, 0) for v in bad] + [(1.9, 1), (cap, cap), (1 << 4000, cap), (1e300, cap)]:
            self.h.record("A1.1", "PASS", "ok", ms)
            saved = self.h.results["A1.1"]["ms"]
            self.assertIs(type(saved), int)
            self.assertEqual((saved, self.steps[-1][1]["ms"]), (want, want))

    def test_malformed_verdict_is_red(self):
        for bad in (None, 2, {}, {"verdict": "pass"}, {"verdict": []}, {"verdict": "OTHER"}):
            totals, color = E.verdict_of([{"verdict": "PASS"}, bad], "progress", "disposable_host", [])
            self.assertEqual((totals["pass"], totals["fail"], color), (1, 1, "red"))
        self.assertEqual(E.verdict_of([], "progress", "disposable_host", [])[1], "red")

    def test_helper_pid_must_be_a_positive_integer_even_when_nested(self):
        path = self.h.state_dir / "runs" / "one" / "stdout.jsonl"
        path.parent.mkdir(parents=True)
        for pid in (True, False, 0, -99, 1.5, "3", 123):
            row = {"subtype": "stand_in_helper", "helper_pid": pid}
            for data in (row, {"outer": [row]}):
                path.write_text(json.dumps(data) + "\n", encoding="utf-8")
                self.assertEqual(self.h.helper_pid("one"), 123 if pid == 123 else None)
        self.assertIsNone(E.answer_of("[" * 4000 + "]" * 4000))

    def test_bad_net_rows_do_not_hide_a_later_peer(self):
        host = "0100000A" if sys.byteorder == "little" else "0A000001"
        endpoints = ["bad", "xx:80", "0:01BB", "F" * 32 + ":00FF", "G" * 8 + ":0009",
                     host + ":FF", host + ":0000:", host + ":+007", host + ":000G", host + ":01BB"]
        table = "header\n" + "\n".join(f"0: - {peer} 01 0 0 0 0 0 7" for peer in endpoints)
        self.assertEqual(E.outside_peers({"tcp": table}, {"7"}), [("tcp", "10.0.0.1", 443)])
        for value in (None, "X" * 8, "1234", "+1234567", "0" * 31):
            self.assertIsNone(E._endpoint(value))

    def test_pid_tree_is_finite_and_skips_broken_records(self):
        rows = {"1": "1 (a) S 2 0 1", "2": "2 (b) S 1 0 1", "3": "3 (c) S 3 0 3",
                "4": "truncated", "5": "5 (e) S bad 0 2", "6": "6 (f) S 1 0 1"}

        def fake_path(path):
            return SimpleNamespace(read_text=lambda: rows[path.split("/")[2]])

        with mock.patch.object(E, "os", SimpleNamespace(listdir=lambda _: list(rows))), \
                mock.patch.object(E, "Path", fake_path):
            for bad in (0, True, -1, 1.0, [], "1"):
                self.assertEqual(E.descendants(bad), [])
            self.assertCountEqual(E.descendants(1), [1, 2, 6])
            self.assertEqual(E.descendants(3), [3])
            self.assertEqual(E.session_members(1), [1, 2, 6])

    def test_cli_refuses_bad_paths_before_construction(self):
        path = str(self.out / "tool")
        base = ["--out", str(self.out / "out"), "--python", sys.executable, "--wheel", path]
        cases = []
        for flag in ("--out", "--python", "--wheel", "--uv", "--wheelhouse", "--sqlite-bad-python"):
            cases.append([flag, path + "\0bad"])
        for engine in ("x", "", " ", "a b", "x\0y", "=none"):
            cases.append(["--engine-binary", engine if engine == "x" else engine + "=" + path])
        cases.append(["--engine-binary", "x=" + path + "\0"])
        cases.append(["--engine-binary", "x=" + path, "--engine-binary", "x=" + path])
        with mock.patch.object(E, "CleanroomHarness", side_effect=AssertionError("invalid arguments")):
            for args in cases:
                with self.subTest(args=args), redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(E.main(base + args), 2)
                    self.assertEqual(json.loads(out.getvalue())["code"], "usage")
        self.assertFalse((self.out / "out").exists())


class ProcessTests(HarnessCase):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(E, "free_port", return_value=5000))
        self.enterContext(mock.patch.object(E.signal, "SIGKILL", 9, create=True))
        self.kill = self.enterContext(mock.patch.object(E.os, "killpg", create=True, side_effect=ProcessLookupError))
        def tracked(*args):
            return self.enterContext(open(*args))

        self.enterContext(mock.patch.object(E, "open", tracked, create=True))
        self.spawn = self.enterContext(mock.patch.object(E.subprocess, "Popen"))
        self.child = self.spawn.return_value
        self.child.pid = 8000
        self.child.stdout = self.enterContext(io.BytesIO())
        self.timeout = subprocess.TimeoutExpired("test", 1)

    def test_parent_log_lifetime_on_success_and_spawn_error(self):
        handles = []

        def capture(*args, **kw):
            log = kw["stderr"]
            self.assertTrue(log.writable())
            handles.append(log)
            if len(handles) % 2 == 0:
                raise OSError("no process")
            return self.child

        def reply(**kw):
            with self.assertRaises(ValueError):
                handles[-1].fileno()
            return b"{}", None

        self.spawn.side_effect = capture
        self.child.communicate.side_effect = reply
        with mock.patch.object(E.time, "sleep"), mock.patch.object(E, "session_members", return_value=[]):
            for start in (self.h.daemon_start_s, self.h.a2_2):
                for error in (False, True):
                    with self.subTest(start=start.__name__, error=error):
                        if error:
                            with self.assertRaises(OSError):
                                start()
                        else:
                            start()
                        with self.assertRaises(ValueError):
                            handles[-1].fileno()

    def test_group_exit_after_each_timeout_still_reaps(self):
        self.child.wait.side_effect = [self.timeout, 0, self.timeout, 0, 0]
        self.child.communicate.side_effect = self.timeout
        self.assertFalse(self.h.daemon_stop_s(self.child))
        self.assertEqual(self.child.wait.call_count, 2)
        self.h.a3_7()
        self.failed("A3.7", "second_daemon_started")
        self.h.a2_2()
        self.failed("A2.2", "serve_exec_on_unsupported_build")
        self.assertEqual(self.child.wait.call_count, 5)
        self.assertEqual(self.kill.call_count, 4)
        with self.assertRaises(ValueError):
            self.child.stdout.read()

    def test_interrupt_during_start_logging_or_communication_reaps(self):
        self.h.step = mock.Mock(side_effect=KeyboardInterrupt)
        with self.assertRaises(KeyboardInterrupt):
            self.h.daemon_start_s()
        self.child.wait.assert_called_once_with()
        self.child.communicate.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.h.a2_2()
        self.assertEqual(self.child.wait.call_count, 2)
        self.h.step = lambda *a, **kw: None
        self.child.wait.side_effect = [KeyboardInterrupt, 0]
        with self.assertRaises(KeyboardInterrupt):
            self.h.a3_7()
        self.assertEqual(self.child.wait.call_count, 4)

    def _terminal(self, reads):
        fd = 4097
        fake = mock.Mock(WNOHANG=1)
        fake.read.side_effect = reads
        fake.WIFEXITED.side_effect = lambda status: status == 0
        fake.WEXITSTATUS.return_value = 0
        poller = mock.Mock()
        poller.poll.return_value = [(fd, 1)]
        mux = SimpleNamespace(poll=lambda: poller, POLLIN=1, select=mock.Mock(side_effect=ValueError("high fd")))
        self.enterContext(mock.patch.dict(sys.modules, {"pty": SimpleNamespace(fork=lambda: (42, fd)), "select": mux}))
        self.enterContext(mock.patch.object(E, "os", fake))
        return fake, poller, fd

    def test_high_terminal_descriptor_and_final_drain(self):
        fake, poller, fd = self._terminal([E.ALT_SCREEN_ON, b"ok", E.ALT_SCREEN_OFF, b""])
        fake.waitpid.return_value = (42, 0)
        self.h.a5_3()
        poller.register.assert_called_once_with(fd, 1)
        fake.write.assert_called_once_with(fd, b"q")
        self.assertEqual(sum(call.args == (fd,) for call in fake.method_calls), 1)
        self.assertEqual(self.h.results["A5.3"]["verdict"], "PASS")
        self.assertEqual((self.out / "tui-pty.bin").read_bytes(), E.ALT_SCREEN_ON + b"ok" + E.ALT_SCREEN_OFF)

    def test_interrupted_poll_and_already_reaped_child_release_fd(self):
        fake, poller, fd = self._terminal([])
        poller.poll.side_effect = KeyboardInterrupt
        fake.kill.side_effect = ProcessLookupError
        fake.waitpid.side_effect = ChildProcessError
        with self.assertRaises(KeyboardInterrupt):
            self.h.a5_3()
        fake.waitpid.assert_called_once_with(42, 0)
        self.assertEqual(sum(call.args == (fd,) for call in fake.method_calls), 1)

    def test_terminal_output_has_a_memory_limit(self):
        fake, _, fd = self._terminal([b"x" * 65536] * 66)
        fake.waitpid.return_value = (0, 0)
        with self.assertRaisesRegex(ValueError, "excessive"):
            self.h.a5_3()
        self.assertEqual(sum(call.args == (fd,) for call in fake.method_calls), 1)
        fake.kill.assert_called_once_with(42, 9)

    def test_vanished_child_is_never_signalled_again(self):
        fake, _, fd = self._terminal([E.ALT_SCREEN_ON, E.ALT_SCREEN_OFF, b""])
        fake.waitpid.side_effect = ChildProcessError
        self.h.a5_3()
        self.failed("A5.3", "tui_hang")
        fake.kill.assert_not_called()
        self.assertEqual(sum(call.args == (fd,) for call in fake.method_calls), 1)


class CleanupTests(HarnessCase):
    def test_sandbox_is_removed_on_receipt_refusal_and_interrupts(self):
        args = ["--out", str(self.out), "--python", sys.executable, "--wheel", str(self.out / "test.whl")]
        for failure in ("schema", "main", "finish", "stop_leftovers"):
            with self.subTest(failure=failure), mock.patch.object(E, "CleanroomHarness") as create:
                h = create.return_value
                h.root = self.out / failure
                h.root.mkdir()
                (h.root / "scratch").touch()
                h.finish.return_value = 1
                if failure == "schema":
                    self.assertEqual(E.main(args), 1)
                else:
                    getattr(h, failure).side_effect = KeyboardInterrupt
                    with self.assertRaises(KeyboardInterrupt):
                        E.main(args)
                h.stop_leftovers.assert_called_once_with()
                self.assertFalse(h.root.exists())


class WatchTests(HarnessCase):
    def setUp(self):
        super().setUp()
        self.h.ran_daemon = True
        self.done = threading.Event()
        self.addCleanup(self.end_watch)

    def end_watch(self):
        self.done.set()
        self.h.watching = False
        self.h.watcher.join(10)
        self.assertFalse(self.h.watcher.is_alive())

    def test_reporting_waits_for_inflight_peers(self):
        entered = threading.Event()
        peer = ("tcp", "192.0.2.2", 443)

        def peers(*args):
            entered.set()
            if not self.done.wait(10):
                raise TimeoutError
            return [peer]

        fake = SimpleNamespace(listdir=lambda _: [], readlink=lambda _: "")
        self.enterContext(mock.patch.object(E, "os", fake))
        self.enterContext(mock.patch.object(E, "Path", lambda p: SimpleNamespace(read_text=lambda: "")))
        self.enterContext(mock.patch.object(E, "outside_peers", peers))
        self.h.monitored_pids = lambda: [7]
        self.h.net_watch()
        self.assertTrue(entered.wait(10))
        thread = self.h.watcher
        join = thread.join

        def release():
            self.done.set()
            join(10)
            self.assertFalse(thread.is_alive())

        with mock.patch.object(thread, "join", release):
            self.h.a7_4()
        self.assertFalse(thread.is_alive())
        self.assertEqual(self.steps[0][1]["outside_peers"], [peer])
        self.failed("A7.4", "outside_peer")

    def test_sampler_error_cannot_give_a_green_check(self):
        self.h.monitored_pids = mock.Mock(side_effect=ValueError("bad sample"))
        with mock.patch.object(threading, "excepthook"):
            self.h.net_watch()
            self.h.watcher.join(10)
        self.h.a7_4()
        self.failed("A7.4", "network_watch_failed")

    def test_parallel_watch_start_and_step_recording(self):
        del self.h.step
        self.h.monitored_pids = lambda: []
        barrier = threading.Barrier(8, timeout=10)
        watched = []
        writes = self.h.steps
        original = E.e2e.Harness.step
        active = threading.Lock()

        def checked(h, *args, **kwargs):
            self.assertTrue(active.acquire(blocking=False), "overlapping writes")
            try:
                return original(h, *args, **kwargs)
            finally:
                active.release()

        def work(i):
            barrier.wait()
            self.h.net_watch()
            watched.append(self.h.watcher)
            for n in range(60):
                self.h.step("observed", source=i, n=n)

        with mock.patch.object(E.e2e.Harness, "step", checked), redirect_stdout(io.StringIO()):
            with ThreadPoolExecutor(8) as pool:
                list(pool.map(work, range(8)))
            self.h.stop_leftovers()
        self.assertEqual(len(set(watched)), 1)
        self.assertFalse(self.h.watcher.is_alive())
        self.assertCountEqual([(s["source"], s["n"]) for s in writes], [(i, n) for i in range(8) for n in range(60)])


def info(kind, mode, uid=7, dev=1, inode=43):
    return SimpleNamespace(st_mode=kind | mode, st_uid=uid, st_dev=dev, st_ino=inode)


class FileTests(HarnessCase):
    def setUp(self):
        super().setUp()
        self.h.bring_up = lambda: True
        self.h.ctl = lambda *args: SimpleNamespace(returncode=0, stdout='{"code":"ok","approvals":[]}', ms=1)
        self.folder = info(stat.S_IFDIR, 0o700)
        self.file = info(stat.S_IFREG, 0o600)
        self.link = info(stat.S_IFLNK, 0o700)
        self.enterContext(mock.patch.object(E.os, "getuid", return_value=7, create=True))

    def test_socket_parent_must_be_a_real_directory(self):
        for bad in (self.link, info(stat.S_IFREG, 0o700), info(stat.S_IFDIR, 0o700, uid=9)):
            with mock.patch.object(E.os, "stat", return_value=self.folder), \
                    mock.patch.object(E.os, "lstat", return_value=bad):
                self.h.a3_2()
            self.failed("A3.2", "socket_dir_mode")
            self.assertFalse(self.h.daemon_ok)

    def test_store_identity_includes_device_and_rechecks_parent_and_mode(self):
        store = self.h.state_dir / "events.sqlite3"

        def inspect(path):
            return actual[path]

        for parent, item in ((self.link, self.file), (self.folder, info(stat.S_IFLNK, 0o600)),
                             (info(stat.S_IFDIR, 0o700, uid=9), self.file),
                             (self.folder, info(stat.S_IFREG, 0o600, dev=9)),
                             (self.folder, info(stat.S_IFREG, 0o666))):
            actual = {store: self.file, store.parent: self.folder}
            with mock.patch.object(E.os, "lstat", inspect), \
                    mock.patch.object(E.os, "stat", lambda path: self.file if path == store else self.folder):
                self.h.a4_5()
                self.assertEqual(self.h.results["A4.5"]["verdict"], "PASS")
                self.h.a4_6()
                self.assertEqual(self.h.results["A4.6"]["verdict"], "PASS")
                actual.update({store: item, store.parent: parent})
                self.h.a4_6()
                self.failed("A4.6", "approval_store_replaced")
                if item.st_dev == 1:
                    self.h.a4_5()
                    self.failed("A4.5", "event_store_mode")

    def test_store_replaced_during_approval_read_fails(self):
        store = self.h.state_dir / "events.sqlite3"
        actual = {store: self.file, store.parent: self.folder}

        def replace(*args):
            actual[store] = info(stat.S_IFREG, 0o600, dev=2)
            return SimpleNamespace(returncode=0, stdout='{"code":"ok","approvals":[]}', ms=1)

        self.h.ctl = replace
        with mock.patch.object(E.os, "stat", side_effect=actual.__getitem__), \
                mock.patch.object(E.os, "lstat", side_effect=actual.__getitem__):
            self.h.a4_5()
            self.h.a4_6()
        self.failed("A4.6", "approval_store_replaced")

    def test_store_parent_change_during_inspection_is_rejected(self):
        other = info(stat.S_IFDIR, 0o700, inode=71)
        with mock.patch.object(E.os, "lstat", side_effect=[self.folder, self.file, other]), \
                mock.patch.object(E.os, "stat", side_effect=[self.file, self.folder]):
            self.h.a4_5()
        self.failed("A4.5", "event_store_mode")

    def test_tree_roots_are_checked_before_visiting_children(self):
        self.h.state_dir.mkdir(parents=True)
        for bad in (self.link, info(stat.S_IFDIR, 0o777), info(stat.S_IFDIR, 0o700, uid=8), self.file):
            with mock.patch.object(E.os, "lstat", return_value=bad), \
                    mock.patch.object(E.os, "fwalk", create=True) as walk:
                self.h.a7_7()
                self.failed("A7.7", "state_mode_open")
                walk.assert_not_called()

    def test_tree_checks_entry_ownership_and_rejects_failed_or_swapped_walks(self):
        root = self.h.state_dir
        root.mkdir(parents=True)
        (root / "row").touch()

        def inspect(path, *, dir_fd=None):
            if dir_fd is not None:
                self.assertEqual((path, dir_fd), ("row", 18))
                return child
            if path == root:
                return self.folder
            if Path(path) == root / "row":
                return child
            raise FileNotFoundError

        def walk(top, onerror):
            if case == "error":
                onerror(PermissionError())
            if case != "empty":
                yield str(top), [], ["row"], 18

        for case in ("owner", "swap", "error", "empty", "ok"):
            child = info(stat.S_IFREG, 0o600, uid=9 if case == "owner" else 7)
            actual = info(stat.S_IFDIR, 0o700, inode=900) if case == "swap" else self.folder
            with mock.patch.object(E.os, "lstat", inspect), mock.patch.object(E.os, "fwalk", walk, create=True), \
                    mock.patch.object(E.os, "fstat", return_value=actual):
                self.h.a7_7()
            if case == "ok":
                self.assertEqual(self.h.results["A7.7"]["verdict"], "PASS")
            else:
                self.failed("A7.7", "state_mode_open")

    def test_missing_package_copies_and_entry_points_are_typed(self):
        self.h.wheel = self.out / "test.whl"
        self.h.checkout = self.out
        (self.out / "pyproject.toml").write_text("[project.scripts]\ntool='module:main'\n", encoding="ascii")
        for missing in ("LICENSE", "NOTICE"):
            with zipfile.ZipFile(self.h.wheel, "w") as wheel:
                wheel.writestr("pkg.dist-info/METADATA", "License-Expression: Apache-2.0\n")
                for name in ("LICENSE", "NOTICE"):
                    (self.out / name).write_bytes(b"terms")
                    wheel.writestr("pkg.dist-info/licenses/" + name, b"terms")
                    if missing != name:
                        wheel.writestr("recursion_core/" + name, b"terms")
            self.h.a1_5()
            self.failed("A1.5", "license_files_missing")
            self.h.a1_6()
            self.failed("A1.6", "entry_points_drift")

    def test_archive_status_and_tar_errors_stop_the_build(self):
        self.h.run = mock.Mock(side_effect=AssertionError("unusable source"))
        with mock.patch.object(E.subprocess, "run") as run:
            for rc, data in ((1, b"bad"), (0, b""), (0, b"not a tar"), (0, bytes(10240))):
                run.return_value = SimpleNamespace(returncode=rc, stdout=data)
                self.h.a1_1()
                self.failed("A1.1", "archive_failed")
                (self.h.root / "src").rmdir()
            run.return_value = SimpleNamespace(returncode=0, stdout=b"placeholder")
            with mock.patch.object(E.tarfile, "open") as tar:
                opened = tar.return_value.__enter__.return_value
                opened.extractall.side_effect = tarfile.ExtractError
                self.h.a1_1()
                self.failed("A1.1", "archive_failed")
                opened.extractall.assert_called_once_with(self.h.root / "src", filter="data")

    def test_unsuccessful_build_cannot_use_a_leftover_wheel(self):
        dist = self.h.root / "dist"
        dist.mkdir()
        (dist / "csl_recursion-1-py3-none-any.whl").touch()
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as tar:
            tar.addfile(tarfile.TarInfo("file"))
        self.h.run = lambda *a, **kw: SimpleNamespace(returncode=1)
        result = SimpleNamespace(returncode=0, stdout=archive.getvalue())
        with mock.patch.object(E.subprocess, "run", return_value=result):
            self.h.a1_1()
        self.failed("A1.1", "build_failed")
        self.assertIsNone(self.h.wheel)

    def test_probe_path_must_be_absolute_and_strictly_inside_the_environment(self):
        self.h.wheel = "test.whl"
        folder = self.h.venv
        self.h.checkout = folder / "checkout"
        for path, code in ((str(folder / "a") + "\0", "install_failed"), ("relative", "install_failed"),
                           (str(folder) + "2", "imported_from_checkout"),
                           (str(self.h.checkout), "imported_from_checkout"),
                           (str(self.h.checkout / "module"), "imported_from_checkout"),
                           (str(folder / "checkout2" / "module"), "ok")):
            self.h.run = lambda *a, **kw: SimpleNamespace(returncode=0, stdout=path + "\n1.0\n")
            self.h.a1_2()
            self.assertEqual(self.h.results["A1.2"]["code"], code)


if __name__ == "__main__":
    unittest.main()
