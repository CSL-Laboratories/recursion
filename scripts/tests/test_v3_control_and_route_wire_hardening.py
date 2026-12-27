"""Offline checks for v3 control API and route contract wire boundaries."""

import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from email.message import Message
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest import mock

ROOT = Path(__file__).absolute().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.v3.route_adapter import credentials
from scripts.v3.route_contract import argv, executor, health, transport

try:
    import jsonschema
except ModuleNotFoundError as exc:
    if exc.name != "jsonschema":
        raise
    # These cases do not call make_validator. Keep the optional import local.
    import scripts.v3
    with mock.patch.dict(sys.modules, {"jsonschema": ModuleType("jsonschema")}):
        from scripts.v3.control_api import client, http_server, mcp_server, service
    del scripts.v3.control_api
else:
    from scripts.v3.control_api import client, http_server, mcp_server, service


def _proc_stat_state(text: str) -> str:
    end = text.rfind(")")
    if end == -1:
        return ""
    fields = text[end + 1:].split(maxsplit=1)
    return fields[0] if fields else ""


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _descendant_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True

    # Unreaped zombies still pass the signal probe but cannot hold stdin open.
    if sys.platform.startswith("linux"):
        try:
            stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
        except FileNotFoundError:
            return _pid_exists(pid)
        except OSError:
            return True
        state = _proc_stat_state(stat_text)
        return state not in ("Z", "X", "x")

    try:
        result = subprocess.run(
            ["ps", "-o", "stat=", "-p", str(pid)],
            capture_output=True, text=True, timeout=5.0, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return _pid_exists(pid)
    stat_text = result.stdout.strip()
    if result.returncode != 0 or not stat_text:
        return _pid_exists(pid)
    return not stat_text.startswith(("Z", "X", "x"))


class HttpTests(unittest.TestCase):
    def check_request(self, lengths, status, data=b"{}"):
        headers = Message()
        headers["Content-Type"] = "application/json"
        for length in lengths:
            headers["Content-Length"] = length
        handler = mock.Mock(path="/v1/rpc", headers=headers, rfile=io.BytesIO(data))
        http_server._Handler.do_POST(handler)
        handler._plain.assert_called_once()
        self.assertEqual(handler._plain.call_args.args[0], status)
        handler._send_rpc.assert_not_called()

    def test_ambiguous_or_absent_length(self):
        self.check_request([], 411)
        for lengths in (["2", "2"], ["2", "3"], ["\u0662"], ["+2"], ["2, 2"]):
            with self.subTest(lengths=lengths):
                self.check_request(lengths, 400)

    def test_decimal_beyond_integer_parser_limit(self):
        self.check_request(["9" * 6000], 413)

    def test_short_body_never_dispatches(self):
        self.check_request(["3"], 400)

    def test_id_access_is_synchronized_and_exchange_runs_outside_lock(self):
        guard = threading.Lock()
        checks = []

        class Client(client.ControlClient):
            @property
            def _next_id(self):
                checks.append(guard.locked())
                return self.number

            @_next_id.setter
            def _next_id(self, value):
                if hasattr(self, "number"):
                    checks.append(guard.locked())
                self.number = value

            def request(self, method, path, body):
                checks.append(not guard.locked())
                return 200, {}, body

        with mock.patch.object(threading, "Lock", return_value=guard):
            api = Client("http://localhost:1234", None)
        self.assertEqual([api.exchange("ping")[1]["id"] for _ in range(2)], [1, 2])
        self.assertEqual(len(checks), 8)
        self.assertTrue(all(checks), checks)


class McpTests(unittest.TestCase):
    def setUp(self):
        self.dispatch = mock.Mock(return_value={"result": {}})
        self.server = mcp_server.ControlMcpServer(self.dispatch)
        self.ping = '{"jsonrpc":"2.0","id":7,"method":"ping"}'

    def test_bad_ids_never_reach_dispatch(self):
        for value in (True, False, [], {}, 1.0, None):
            with self.subTest(value=value):
                response = self.server.handle({"jsonrpc": "2.0", "id": value, "method": "tools/call",
                                               "params": {"name": "recursion_service_info"}})
                self.assertIsNone(response["id"])
                self.assertEqual(response["error"]["code"], -32600)
        self.dispatch.assert_not_called()

    def check_recovery(self, frame):
        sink = io.StringIO()
        self.server.serve(io.StringIO(frame + "\n" + self.ping + "\n"), sink)
        first, second = map(json.loads, sink.getvalue().splitlines())
        self.assertIn("error", first)
        self.assertIsNone(first["id"])
        self.assertEqual(second, {"id": 7, "result": {}, "jsonrpc": "2.0"})

    def test_oversize_line_is_discarded_once_by_byte_count(self):
        cap = getattr(mcp_server, "MAX_LINE_BYTES", 65536)
        self.check_recovery(self.ping[:-1] + ',"text":"' + "\u20ac" * (cap // 2) + '"}')
        self.check_recovery(" " * (3 * cap) + self.ping)

    def test_deep_json_error_keeps_loop_alive(self):
        # Decoder stack limits differ by build. Exercise the same error on every runtime.
        decode = json.loads

        def limited(text, **kwargs):
            if text.startswith("["):
                raise RecursionError()
            return decode(text, **kwargs)

        with mock.patch.object(mcp_server.json, "loads", limited):
            self.check_recovery("[" * 5000 + "0" + "]" * 5000)

    def test_nonfinite_json_constants_and_overflow_rejected(self):
        for bad in (
            '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":NaN}}',
            '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":Infinity}}',
            '{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":1e999}}',
        ):
            with self.subTest(bad=bad):
                self.check_recovery(bad)


class ServiceTests(unittest.TestCase):
    def test_bad_outcomes_end_the_run_before_state_changes(self):
        actor = SimpleNamespace(tenant="test")
        adapter = mock.Mock(engine_id="demo")
        adapter.support.return_value = {}
        api = service.ControlService(adapters={"demo": adapter}, tokens=mock.Mock(), output_schema={},
                                     credential_provider="local", credential_name="name", cli_model="model")
        params = {"engine": "demo", "session": "one"}
        api._session_open(actor, params)
        outcome = adapter.execute.return_value
        outcome.events = ()
        outcome.to_record.side_effect = [ValueError("conversion"), {"status": "ok", "output_digest": None}]
        for _ in range(2):
            with self.subTest(), self.assertRaises((ValueError, TypeError, KeyError)):
                api._session_run(actor, dict(params, prompt="hello"))
        bad_records = [
            {"status": 123, "output_digest": None, "error": None, "repaired": False},
            {"status": "ok", "output_digest": 42, "error": None, "repaired": False},
            {"status": "ok", "output_digest": None, "error": 99, "repaired": False},
            {"status": "ok", "output_digest": None, "error": None, "repaired": 1},
        ]
        outcome.to_record.side_effect = bad_records
        for rec in bad_records:
            with self.subTest(rec=rec), self.assertRaisesRegex(ValueError, "^invalid route result$"):
                api._session_run(actor, dict(params, prompt="hello"))
        events = api.journal.poll("test", 0)["events"]
        self.assertEqual([e["kind"] for e in events],
                         ["session.opened"] + ["run.started", "run.failed"] * 6)
        self.assertEqual(api._session_get(actor, params)["runs"], 0)

    def test_handle_rejects_nonfinite_constants_and_overflow(self):
        adapter = mock.Mock(engine_id="demo")
        adapter.support.return_value = {}
        tokens = mock.Mock()
        api = service.ControlService(adapters={"demo": adapter}, tokens=tokens, output_schema={},
                                     credential_provider="local", credential_name="name", cli_model="model")
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e999", b"-1e999"):
            with self.subTest(token=token):
                payload = b'{"jsonrpc":"2.0","id":1,"method":"service.info","params":{"x":' + token + b"}}"
                resp = api.handle(payload, "Bearer tok")
                self.assertEqual(resp["error"]["code"], -32700)


class RouteTests(unittest.TestCase):
    def test_unicode_inside_events_is_data(self):
        body = "left\u2028quota\u2029right"
        stream = '{"thread_id":"one"}\r\n' + json.dumps(
            {"item": {"type": "agent_message", "text": body}}, ensure_ascii=False)
        self.assertEqual(executor._parse_codex(stream, None)[1:], ("one", body))
        self.assertFalse(health.limit_signal(stream, ""))

    def test_overflow_is_not_valid_json_output(self):
        text = '{"quota":1e999}'
        self.assertIsNone(executor._parse_output(text, "claude", None)[0])
        self.assertIsNone(executor._parse_codex(text, None)[0])
        self.assertTrue(health.limit_signal(text, ""))

    def test_profile_tokens_must_be_strings_without_nul(self):
        for bad in ("a\x00b", 123):
            for key in ("cli_model", "schema_path"):
                with self.subTest(key=key, token=bad), self.assertRaises(argv.ToolPolicyRefused):
                    argv.build_argv("codex", **{"cli_model": "m", key: bad})
            tokens = argv.build_argv("claude", cli_model="model")
            tokens[tokens.index("model")] = bad
            with self.assertRaises(argv.ToolPolicyRefused):
                argv.inspect_argv(tokens)

    def test_completed_child_wins_over_elapsed_deadline(self):
        proc = mock.Mock(stdin=None, stdout=io.BytesIO(b"ok"), stderr=io.BytesIO())
        proc.poll.return_value = proc.wait.return_value = 3

        class InlineThread:
            def __init__(self, *, target, args=(), daemon):
                self.start = lambda: target(*args)

            def is_alive(self):
                return False

            def join(self, timeout=None):
                pass

        with (mock.patch.object(transport.threading, "Thread", InlineThread),
              mock.patch.object(transport, "kill_tree") as kill):
            result = transport._communicate_bounded(proc, "", 0, 10, None)
        self.assertEqual((result.returncode, result.timed_out, result.stdout), (3, False, "ok"))
        kill.assert_not_called()

    def test_stdin_writer_closes_on_broken_pipe_and_never_blocks_close_past_timeout(self):
        class BrokenPipeStdin:
            def __init__(self):
                self.closed = False

            def write(self, _data):
                raise BrokenPipeError("gone")

            def flush(self):
                pass

            def close(self):
                self.closed = True

        stdin_broken = BrokenPipeStdin()
        proc_broken = mock.Mock(stdin=stdin_broken, stdout=io.BytesIO(b"ok"), stderr=io.BytesIO())
        proc_broken.poll.return_value = proc_broken.wait.return_value = 0
        res = transport._communicate_bounded(proc_broken, "payload", 2.0, 1024, None)
        self.assertEqual((res.returncode, res.timed_out, stdin_broken.closed), (0, False, True))

        wrote_started, release = threading.Event(), threading.Event()
        buf_lock = threading.Lock()
        close_called = threading.Event()

        class LockedBlockingStdin:
            def write(self, data):
                with buf_lock:
                    wrote_started.set()
                    release.wait(10.0)
                    return len(data)

            def flush(self):
                pass

            def close(self):
                close_called.set()
                with buf_lock:
                    pass

        proc_stuck = mock.Mock(stdin=LockedBlockingStdin(), stdout=io.BytesIO(b"ok"), stderr=io.BytesIO())
        proc_stuck.poll.side_effect = lambda: 0 if wrote_started.is_set() else None
        proc_stuck.wait.return_value = 0
        start = time.monotonic()
        try:
            res_stuck = transport._communicate_bounded(proc_stuck, "payload", 0.4, 1024, None)
            elapsed = time.monotonic() - start
            self.assertEqual((res_stuck.returncode, res_stuck.timed_out), (0, False))
            self.assertTrue(wrote_started.is_set())
            self.assertLess(elapsed, 1.5)
            self.assertFalse(close_called.is_set())
        finally:
            release.set()

    def test_exited_child_with_blocked_stdin_kills_tree_and_joins_writer(self):
        writing, released = threading.Event(), threading.Event()

        class BlockedStdin(io.BytesIO):
            def write(self, data):
                self.writer = threading.current_thread()
                writing.set()
                released.wait(5.0)
                raise BrokenPipeError("reader exited")

        stdin = BlockedStdin()
        proc = mock.Mock(stdin=stdin, stdout=io.BytesIO(b"ok"), stderr=io.BytesIO(b"note"))
        proc.poll.side_effect = lambda: 3 if writing.is_set() else None
        proc.wait.return_value = 3

        def kill_tree(proc, pgid):
            self.assertTrue(stdin.writer.is_alive())
            self.assertFalse(stdin.closed)
            stdin.writer.join = mock.Mock(wraps=stdin.writer.join)
            released.set()

        start = time.monotonic()
        try:
            with mock.patch.object(transport, "kill_tree", side_effect=kill_tree) as kill:
                result = transport._communicate_bounded(proc, "payload", 3.0, 1024, 4242)
            self.assertLess(time.monotonic() - start, 1.5)
            kill.assert_called_once_with(proc, pgid=4242)
            stdin.writer.join.assert_called_once()
            self.assertFalse(stdin.writer.is_alive())
            self.assertTrue(stdin.closed)
            self.assertEqual((result.returncode, result.timed_out), (3, False))
            self.assertEqual((result.stdout, result.stderr, result.raw_output_bytes), ("ok", "note", 6))
        finally:
            released.set()

    def test_descendant_liveness_distinguishes_zombies_from_active_processes(self):
        self.assertEqual(_proc_stat_state("42 (a (b) c) S 1 2"), "S")
        self.assertEqual(_proc_stat_state("42 (unfinished Z 1 2"), "")
        self.assertEqual(_proc_stat_state("42 (a)"), "")

        with (mock.patch.object(sys, "platform", "linux"),
              mock.patch.object(os, "kill") as kill,
              mock.patch.object(Path, "read_text") as read_stat):
            kill.side_effect = ProcessLookupError
            self.assertFalse(_descendant_alive(42))
            kill.side_effect = PermissionError
            self.assertTrue(_descendant_alive(42))
            kill.side_effect = None
            for state, alive in (("Z", False), ("X", False), ("x", False), ("S", True), ("R", True)):
                with self.subTest(state=state):
                    read_stat.return_value = f"42 (a (b) c) {state} 1 2"
                    self.assertEqual(_descendant_alive(42), alive)
            read_stat.side_effect = FileNotFoundError
            kill.side_effect = [None, None]
            self.assertTrue(_descendant_alive(42))
            kill.side_effect = [None, ProcessLookupError]
            self.assertFalse(_descendant_alive(42))
            kill.side_effect = None
            read_stat.side_effect = OSError
            self.assertTrue(_descendant_alive(42))

        with (mock.patch.object(sys, "platform", "darwin"),
              mock.patch.object(os, "kill") as kill,
              mock.patch.object(subprocess, "run") as ps):
            for code, output, alive in (
                (0, "Z+\n", False), (0, "X\n", False), (0, "S+\n", True), (0, "R\n", True),
            ):
                with self.subTest(code=code, output=output):
                    ps.return_value = SimpleNamespace(returncode=code, stdout=output)
                    self.assertEqual(_descendant_alive(42), alive)
            for outcome in (
                SimpleNamespace(returncode=1, stdout="R\n"),
                SimpleNamespace(returncode=0, stdout=""),
                subprocess.TimeoutExpired("ps", 5.0),
                OSError,
            ):
                with self.subTest(outcome=outcome):
                    ps.side_effect = [outcome, outcome]
                    kill.side_effect = [None, None]
                    self.assertTrue(_descendant_alive(42))
                    kill.side_effect = [None, ProcessLookupError]
                    self.assertFalse(_descendant_alive(42))

    @unittest.skipUnless(os.name == "posix", "POSIX process-group cleanup")
    def test_exited_child_does_not_leave_descendant_holding_stdin(self):
        helper = textwrap.dedent("""
            import subprocess, sys
            from pathlib import Path

            child = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            Path(sys.argv[1]).write_text(str(child.pid), encoding="ascii")
            print("ok")
        """)
        with tempfile.NamedTemporaryFile() as pid_file:
            try:
                start = time.monotonic()
                result = transport.SubprocessTransport().run(
                    [sys.executable, "-c", helper, pid_file.name], "p" * (2 * 1024 * 1024), 10.0, None
                )
                self.assertLess(time.monotonic() - start, 5.0)
                self.assertEqual((result.returncode, result.timed_out), (0, False))
                self.assertEqual((result.stdout, result.stderr), ("ok\n", ""))
            finally:
                recorded_pid = pid_file.read()
                if recorded_pid:
                    pid = int(recorded_pid)
                    deadline = time.monotonic() + 1.0
                    while _descendant_alive(pid):
                        if time.monotonic() >= deadline:
                            try:
                                os.kill(pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            self.fail(f"descendant {pid} survived the transport")
                        time.sleep(0.02)
            self.assertTrue(recorded_pid, "helper did not record a descendant PID")

    def test_public_refs_uses_a_snapshot_during_registration(self):
        vault = credentials.LocalCredentialResolver()
        make = credentials.CredentialRef
        first, second = make("a", "b", "one"), make("a", "b", "two")
        vault.register(first, "one")

        def during_copy(**fields):
            vault.register(second, "two")
            return make(**fields)

        with mock.patch.object(credentials, "CredentialRef", during_copy):
            self.assertEqual(vault.public_refs(), (first,))
        self.assertEqual(vault.public_refs(), (first, second))


if __name__ == "__main__":
    unittest.main()
