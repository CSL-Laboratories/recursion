"""Offline checks for v3 control API and route contract wire boundaries."""

import io
import json
import sys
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
