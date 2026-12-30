"""Boundary contracts of the Control MCP server and of the environment its engine children get.

Each test states one refusal boundary with its positive control beside it, so a check that refuses
everything, or one that refuses nothing, fails here. Expected names, codes and causes are written out
and never read back from the module under test.

Everything runs in this process on made-up values: no socket, no network, no child process, no file.
Both hosts' ``child_env`` rules run on every host, since ``policy`` reads the host only through its ``os``
name: ``_nt`` gives it ``ntpath`` alone (a file-system call there is an ``AttributeError``), and ``_posix``
gives it ``posixpath`` over a file tree held in a dict.
"""

from __future__ import annotations

import contextlib
import io
import ntpath
import posixpath
import stat
import threading
import types
import unittest
from pathlib import PurePosixPath
from unittest import mock

from recursion_core.child_env import launch, policy
from recursion_core.child_env.policy import ChildRoute, EnvRefused, ValidatedEnv, build_child_env
from recursion_core.control.mcp import _ext_dispatch, extension_tools, framing, server, stdio, tools

CANARY = "fake-canary-not-a-key"
ROUTE_KEY = "fake-route-key-not-a-credential"
INIT = (b'{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-06-18",'
        b'"capabilities":{},"clientInfo":{"name":"t","version":"0"}}}\n')


class RecordingAPI:
    def __init__(self) -> None:
        self.calls = []

    def call(self, method, params=None):
        self.calls.append((method, params))
        return {"code": "ok"}


def _session(**kwargs):
    """``(session, answers, api)``, in process: the reader's own answers are written before ``receive`` returns."""

    answers, api = [], RecordingAPI()
    return server.LegacySession(api, answers.append, **kwargs), answers, api


def _feed(session, data: bytes) -> None:
    for frame in framing.read_frames(io.BytesIO(data)):
        session.receive(frame)


def _request(method: str, params=None, request_id=1) -> bytes:
    message = {"jsonrpc": "2.0", "id": request_id, "method": method}
    return framing.encode(message if params is None else {**message, "params": params})


def _codes(answers) -> list:
    return [(a["id"], a["error"]["code"]) if "error" in a else (a["id"], "result") for a in answers]


class FramingContracts(unittest.TestCase):
    def test_an_oversized_line_is_drained_in_bounded_reads_and_never_eats_its_neighbour(self) -> None:
        limit = 32
        for extra in (0, 1, 2, limit, 200_000):
            line = b'"' + b"x" * (limit - 3 + extra) + b'"\n'  # limit + extra bytes, newline included
            first = framing.Frame(error="too_large") if extra else framing.Frame(message="x" * (limit - 3))
            source, asked = io.BytesIO(line + b'{"n":1}\n'), []
            metered = types.SimpleNamespace(readline=lambda most=-1, s=source, a=asked: a.append(most) or s.readline(most))
            with self.subTest(extra=extra):
                self.assertEqual([first, framing.Frame(message={"n": 1})], list(framing.read_frames(metered, max_bytes=limit)))
                self.assertTrue(all(0 < most <= 64 * 1024 for most in asked), "an unbounded read")

    def test_frames_do_not_depend_on_how_the_descriptor_splits_its_bytes(self) -> None:
        data = b'{"a":1}\r\n\n"' + b"y" * 40 + b'"\n"\xc3\xa9"\n\xff\n{"z":2}'
        want = [framing.Frame(message={"a": 1}), framing.Frame(error="too_large"), framing.Frame(message="\u00e9"),
                framing.Frame(error="not_utf8"), framing.Frame(message={"z": 2})]
        for size in (1, 2, 7, 31, 32, 33, len(data)):
            source = io.BytesIO(data)
            fake_os = types.SimpleNamespace(read=lambda fd, count, source=source, size=size: source.read(min(count, size)))
            with self.subTest(size=size), mock.patch.object(stdio, "os", fake_os):
                self.assertEqual(want, list(framing.read_frames(stdio.FdReader(0), max_bytes=32)))

    def test_the_integer_bound_does_not_depend_on_the_interpreter_or_the_decoder(self) -> None:
        top = 10 ** 4300 - 1
        # (line, error, value): 4300 digits are read, 4301 are refused by name, and a sign is not a digit.
        cases = ((b"9" * 4300, None, top), (b"-" + b"9" * 4300, None, -top), (b"9" * 4301, "number_too_long", None),
                 (b"-" + b"9" * 4301, "number_too_long", None), (b" " * 4400 + b"7", None, 7),
                 (b" " * 4400 + b"{", "not_json", None))
        for getter in (framing._GET_INT_MAX_STR_DIGITS, None, lambda: 0):
            with mock.patch.object(framing, "_GET_INT_MAX_STR_DIGITS", getter):
                for line, error, value in cases:
                    for name, frame in (("plain", framing.decode_line(line)),
                                        ("finite", framing.decode_line_with_finite(line)[0])):
                        with self.subTest(getter=getter, decoder=name, line=line[:3], size=len(line)):
                            self.assertEqual(error, frame.error)
                            self.assertTrue(frame.message == value, "the integer was read as another value")

    def test_a_number_that_overflows_is_reported_and_does_not_mark_the_next_line(self) -> None:
        pad = b"0," * 3000  # past the 4300 characters the short path takes
        overflowing = (b"1e999", b"-1e999", b'{"a":[{"b":1e400}]}', b"[1e999,1.5]", b"[" + pad + b"1e999]")
        finite = (b"1.7976931348623157e308", b"-0.0", b"5e-324", b"1e-999", b'"1e999"', b"[" + pad + b"1.5]")
        for getter in (framing._GET_INT_MAX_STR_DIGITS, None):
            with mock.patch.object(framing, "_GET_INT_MAX_STR_DIGITS", getter):
                for bad in overflowing:
                    for good in finite:
                        with self.subTest(getter=getter, bad=bad[:12], good=good[:12]):
                            self.assertIs(False, framing.decode_line_with_finite(bad)[1])
                            frame, is_finite = framing.decode_line_with_finite(good)
                            self.assertEqual((None, True), (frame.error, is_finite))
        for constant in (b"NaN", b"[Infinity]", b'{"a":-Infinity}'):  # not JSON at all: refused, never a value
            self.assertEqual(framing.Frame(error="not_json"), framing.decode_line_with_finite(constant)[0])
        for value in (float("nan"), float("inf"), float("-inf")):  # nor is one ever written
            with self.assertRaises(ValueError):
                framing.encode({"a": [{"b": value}]})

    def test_an_overflow_on_another_thread_mid_decode_never_marks_this_message(self) -> None:
        real, seen = framing.math.isfinite, []

        def isfinite(value):
            if value == 1.5:  # this thread is inside its own decode: let another thread meet an infinity now
                other = threading.Thread(target=lambda: seen.append(framing.decode_line_with_finite(b"1e999")[1]))
                other.start()
                other.join(30)
            return real(value)

        with mock.patch.object(framing, "math", types.SimpleNamespace(isfinite=isfinite)):
            frame, is_finite = framing.decode_line_with_finite(b"[1.5]")
        self.assertEqual([False], seen)
        self.assertEqual((framing.Frame(message=[1.5]), True), (frame, is_finite))


class SessionContracts(unittest.TestCase):
    def test_every_refused_line_has_its_own_code_and_echoes_only_a_readable_id(self) -> None:
        v2 = b'{"jsonrpc":"2.0",'
        cases = (
            (b"\xff", None, -32700), (b"{nope", None, -32700), (b'{"id":1,"x":NaN}', None, -32700),
            (b'{"id":' + b"9" * 4301 + b"}", None, -32600), (b"x" * (2 * 1024 * 1024 + 1), None, -32600),
            (b"[" + v2 + b'"id":1,"method":"ping"}]', None, -32600), (b"7", None, -32600),
            (b'{"id":1,"method":"ping"}', 1, -32600), (b'{"jsonrpc":2.0,"id":"a","method":"ping"}', "a", -32600),
            (v2 + b'"id":2}', 2, -32600), (v2 + b'"id":3,"method":""}', 3, -32600), (v2 + b'"id":null,"method":"ping"}', None, -32600),
            (v2 + b'"id":true,"method":"ping"}', None, -32600), (v2 + b'"id":1.0,"method":"ping"}', None, -32600),
            (v2 + b'"id":4,"method":"ping","params":[]}', 4, -32602), (v2 + b'"id":5,"method":"initialize","params":{}}', 5, -32602),
            (v2 + b'"id":6,"method":"tools/list"}', 6, -32600), (v2 + b'"id":7,"method":"nope"}', 7, -32601),
            (v2 + b'"id":8,"method":"ping"}', 8, "result"),
        )
        for line, request_id, code in cases:
            session, answers, api = _session()
            with self.subTest(line=line[:60]):
                _feed(session, line + b"\n")
                self.assertEqual([(request_id, code)], _codes(answers))
                if len(line) > 4000:  # one code, two limits: the text says which
                    self.assertIn("digits" if line[:1] == b"{" else "too large", answers[0]["error"]["message"])
                self.assertEqual([], api.calls)

    def test_only_the_served_methods_answer_and_no_control_method_is_reachable_by_name(self) -> None:
        foreign = ("run.stop", "run.start", "ext.mcp.call", "TOOLS/CALL", "tools/call ", "tools/", "tools/list\n",
                   "tool/call", "resources/list", "server/discover", "notifications/initialized", "__class__")
        call = {"name": "recursion_run_stop", "arguments": {"run_id": "r"}}
        session, answers, api = _session()
        unknown = [_request(method, call) for method in foreign]
        # Before initialize, and after one that was refused, the tools stay shut; ping is always answered.
        for data in (*unknown, _request("tools/call", call), INIT.replace(b'"capabilities":{}', b'"capabilities":[]'),
                     _request("tools/call", call), _request("tools/list"), _request("ping")):
            _feed(session, data)
        self.assertEqual([*[(1, -32601)] * len(foreign), (1, -32600), ("init", -32602), (1, -32600), (1, -32600), (1, "result")],
                         _codes(answers))
        answers.clear()
        for data in (INIT, INIT, *unknown, _request("tools/list", {"cursor": None})):
            _feed(session, data)
        self.assertEqual([("init", "result"), ("init", -32600), *[(1, -32601)] * len(foreign), (1, -32602)], _codes(answers))
        self.assertEqual("2025-06-18", answers[0]["result"]["protocolVersion"])
        answers.clear()
        for method in ("tools/call", "tools/list", "run.stop"):  # no id: a notification, never answered or acted on
            _feed(session, framing.encode({"jsonrpc": "2.0", "method": method, "params": call}))
        session.close()
        self.assertEqual(([], []), (answers, api.calls))

    def test_a_session_calls_only_the_tools_it_was_given_with_arguments_they_advertise(self) -> None:
        name = "recursion_run_status"
        session, answers, api = _session(tools=[tool for tool in tools.tool_table() if tool.name == name])
        _feed(session, INIT)
        answers.clear()
        good = {"name": name, "arguments": {"run_id": "r"}}
        refused = [{**good, "name": other} for other in ("recursion_run_stop", "run.status", name.upper(), [name], None)]
        refused += [{**good, "arguments": bad} for bad in ({}, None, [], {"run_id": ""}, {"run_id": 1}, {"run_id": "r", "force": True})]
        for params in (*refused, {"name": name}):
            _feed(session, _request("tools/call", params))
        self.assertEqual([(1, -32602)] * (len(refused) + 1), _codes(answers))
        self.assertEqual([], api.calls)
        answers.clear()
        _feed(session, _request("tools/call", good, "go"))
        session.close()
        self.assertEqual([("go", "result")], _codes(answers))
        self.assertEqual([("run.status", {"run_id": "r"})], api.calls)

    def test_the_pre_encoded_tool_list_is_byte_for_byte_the_encoded_answer(self) -> None:
        for request_id in (0, -7, 2 ** 70, "", 'q"\\\n', "\u00e9\u2028\U0001f600", "\ud800"):
            sent: list = []
            fast, _, _ = _session(reply_encoded=lambda data, sent=sent: sent.append(data) or True)
            slow, answers, _ = _session()
            for session in (fast, slow):
                _feed(session, INIT)
                session.receive(framing.Frame(message={"jsonrpc": "2.0", "id": request_id, "method": "tools/list"}))
            with self.subTest(request_id=ascii(request_id)):
                self.assertEqual([framing.encode(answers[-1])], sent)


class ToolSurfaceContracts(unittest.TestCase):
    @staticmethod
    def _probes(schema: dict) -> list:
        """``(value, accepted)`` on both sides of every bound the schema states; the first is accepted."""

        if schema["type"] == "object":
            return [({}, True), ([], False), (None, False)]
        text = schema["type"] == "string"
        low, high = ("minLength", "maxLength") if text else ("minimum", "maximum")
        make, least = "x".__mul__ if text else int, schema.get(low, 1)
        probes = [(make(least), True), (1 if text else "1", False), (True, False), (None, False), (float(least), False)]
        for key, step in ((low, -1), (high, 1)):
            if key in schema:
                probes += [(make(schema[key]), True), (make(schema[key] + step), False)]
        return probes

    def test_every_advertised_bound_is_enforced_on_both_sides_for_every_tool(self) -> None:
        table = extension_tools.composed_extension_tool_table(include_host_tools=True, environ={})
        self.assertLessEqual({"recursion_run_stop", "recursion_mcp_client_call", "recursion_ext_computer_use"},
                             {tool.name for tool in table})
        counts = {True: 0, False: 0}
        for tool in table:
            schema = tool.input_schema
            base = {name: self._probes(schema["properties"][name])[0][0] for name in schema.get("required", ())}
            self.assertIsNone(tools.check_arguments(schema, base), tool.name)
            self.assertEqual("arguments.zz is not a known argument", tools.check_arguments(schema, {**base, "zz": 1}), tool.name)
            for name in base:
                missing = {key: value for key, value in base.items() if key != name}
                self.assertEqual(f"arguments.{name} is required", tools.check_arguments(schema, missing), tool.name)
            for name, sub in schema["properties"].items():
                for value, accepted in self._probes(sub):
                    problem = tools.check_arguments(schema, {**base, name: value})
                    with self.subTest(tool=tool.name, name=name, value=repr(value)[:20]):
                        self.assertEqual(accepted, problem is None, problem)
                        self.assertTrue(accepted or problem.startswith(f"arguments.{name} must be a"), problem)
                    counts[accepted] += 1
        self.assertGreater(counts[True], 50)
        self.assertGreater(counts[False], 150)

    def test_a_plugin_cannot_shadow_a_reserved_tool_or_name_its_own_method(self) -> None:
        plain = {"type": "object", "properties": {"q": {"type": "string"}, "approval_id": {"type": "string"}},
                 "additionalProperties": False}
        pattern = {"type": "object", "properties": {"q": {"type": "string", "pattern": "a"}}}
        base = [tool.name for tool in extension_tools.composed_extension_tool_table(include_host_tools=False)]
        reserved = [*base, "recursion_ext_computer_use", "recursion_ext_host_persistence"]
        exported = [{"name": name, "description": CANARY, "inputSchema": plain} for name in reserved]
        exported += [
            {"name": "plug_pattern", "inputSchema": pattern}, {"name": "plug_string", "inputSchema": {"type": "string"}},
            {"name": "plug_open", "inputSchema": {"type": "object", "additionalProperties": True}}, {"name": "plug_none"},
            {"name": 7, "inputSchema": plain}, "plug_text",
            {"name": "plug_ok", "method": "run.stop", "description": "d", "inputSchema": plain},
        ]
        table = extension_tools.composed_extension_tool_table(plugin_tools=exported, include_host_tools=False)
        self.assertEqual([*base, "plug_ok"], [tool.name for tool in table])
        self.assertEqual("ext.plugin.call", table[-1].method)
        self.assertNotIn(CANARY, repr(table))
        api = RecordingAPI()
        call = extension_tools.make_dispatcher(api, tools=table)
        for name, arguments, code in (("plug_pattern", {}, "method_unknown"), ("recursion_ext_computer_use", {}, "method_unknown"),
                                      ("plug_ok", {"run_id": "r"}, "request_invalid")):
            answer = call(api, name, arguments)
            self.assertEqual((code, True), (answer["structuredContent"]["code"], answer["isError"]))
        self.assertEqual([], api.calls)
        self.assertIs(False, call(api, "plug_ok", {"q": "v", "approval_id": "a"})["isError"])
        self.assertEqual([("ext.plugin.call", {"mcp_name": "plug_ok", "approval_id": "a", "arguments": {"q": "v"}})], api.calls)

    def test_only_allowlisted_servers_and_tools_open_a_transport(self) -> None:
        opened: list = []

        def factory():
            opened.append(1)
            raise OSError("made up")

        bridge = _ext_dispatch.ExternalMcpBridge([_ext_dispatch.AllowlistedMcpServer(
            "ext", "pipe", stream_factory=factory, allowed_tools=frozenset({"read"}))])
        allowed = {"server_id": "ext", "tool_name": "read"}
        refused = {
            ("address_refused", "unsafe_transport"): ({"command": ["x"]}, {"url": None}, {"transport": "pipe"}),
            ("address_refused", "server_not_allowlisted"): ({"server_id": "EXT"},),
            ("address_refused", "tool_not_allowlisted"): ({"tool_name": "write"}, {"tool_name": "Read"}),
            ("request_invalid", None): ({"action": "shell"}, {"arguments": []}, {"deadline_ms": True}, {"deadline_ms": 49},
                                        {"deadline_ms": 60_001}),
        }
        for want, changes in refused.items():
            for change in changes:
                with self.subTest(change=change):
                    answer = bridge.call({**allowed, **change})
                    self.assertEqual((*want, []), (answer["code"], answer.get("reason"), opened))
        answer = bridge.call(allowed)
        self.assertEqual(("protocol_error", "transport_failed", [1]), (answer["code"], answer["reason"], opened))

    def test_a_started_server_inherits_the_named_variables_only(self) -> None:
        started: list = []

        def popen(argv, **kwargs):
            started.append((argv, kwargs))
            raise OSError("made up")

        keep = {"PATH": "/usr/bin", "SystemRoot": "C:\\Windows", "LANG": "C", "home": "/data/me"}
        secrets = ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "AWS_SECRET_ACCESS_KEY", "LD_PRELOAD", "HTTPS_PROXY", "PATH_X")
        host = types.SimpleNamespace(path=posixpath, environ={**keep, **dict.fromkeys(secrets, CANARY)})
        process = types.SimpleNamespace(Popen=popen, PIPE=-1, DEVNULL=-3)
        with mock.patch.object(_ext_dispatch, "os", host), mock.patch.object(_ext_dispatch, "subprocess", process):
            bridge = _ext_dispatch.ExternalMcpBridge([_ext_dispatch.AllowlistedMcpServer(
                "ext", "stdio", command=("/opt/server", "--x"), env_overrides={"MODE": "ro"})])
            self.assertEqual("transport_failed", bridge.call({"server_id": "ext", "action": "list_tools"})["reason"])
        ((argv, kwargs),) = started
        self.assertEqual((["/opt/server", "--x"], False), (argv, kwargs["shell"]))
        self.assertEqual({**keep, "MODE": "ro"}, kwargs["env"])


ME, OTHER = 1000, 2000
DIR, REG, LNK = stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK
TREE = {  # path: (mode, owner, link target)
    "/": (DIR | 0o755, 0), "/usr": (DIR | 0o755, 0), "/usr/bin": (DIR | 0o755, 0), "/usr/bin/git": (REG | 0o755, 0),
    "/usr/bin/engine": (REG | 0o755, 0), "/usr/bin/data": (REG | 0o644, 0), "/bad": (DIR | 0o755, 0),
    "/bad/git": (REG | 0o777, 0), "/etc": (DIR | 0o755, 0), "/etc/ca.pem": (REG | 0o644, 0), "/etc/shared.pem": (REG | 0o664, 0),
    "/etc/foreign.pem": (REG | 0o644, OTHER), "/etc/ok": (LNK | 0o777, 0, "ca.pem"), "/etc/theirs": (LNK | 0o777, OTHER, "ca.pem"),
    "/etc/fd": (LNK | 0o777, 0, "/proc/self/environ"), "/etc/hidden": (LNK | 0o777, 0, "/etc/fd"),
    "/etc/loop": (LNK | 0o777, 0, "loop"), "/etc/via": (LNK | 0o777, 0, "/open/ca.pem"),
    "/open": (DIR | 0o777, ME), "/open/ca.pem": (REG | 0o644, ME), "/open/route": (DIR | 0o700, ME),
    "/tmp": (DIR | 0o1777, 0), "/tmp/route": (DIR | 0o700, ME), "/data": (DIR | 0o755, 0), "/data/me": (DIR | 0o755, ME),
    "/data/me/route": (DIR | 0o700, ME), "/data/me/group": (DIR | 0o750, ME), "/data/me/link": (LNK | 0o777, ME, "route"),
    "/data/me/foreign": (DIR | 0o700, OTHER), "/data/me/file": (REG | 0o600, ME), "/root": (DIR | 0o700, 0),
}


@contextlib.contextmanager
def _posix():
    """``policy`` and ``launch`` on a POSIX host whose whole file system is ``TREE``."""
    def lstat(path):
        if path not in TREE:
            raise FileNotFoundError(path)
        return types.SimpleNamespace(st_mode=TREE[path][0], st_uid=TREE[path][1])

    def which(name, mode=1, path=""):
        return next((found for found in (posixpath.join(part, name) for part in path.split(":")) if found in TREE), None)

    path = types.SimpleNamespace(join=posixpath.join, dirname=posixpath.dirname, basename=posixpath.basename,
                                 isabs=posixpath.isabs, lexists=TREE.__contains__)
    host = types.SimpleNamespace(name="posix", sep="/", pathsep=":", defpath="/usr/bin", X_OK=1, environ={}, path=path,
                                 geteuid=lambda: ME, lstat=lstat, readlink=lambda link: TREE[link][2],
                                 access=lambda name, mode: bool(TREE[name][0] & 0o111))
    with mock.patch.object(policy, "os", host), mock.patch.object(launch, "os", host), \
            mock.patch.object(policy, "Path", PurePosixPath), mock.patch("shutil.which", which), \
            mock.patch.object(policy, "_route_tmp", lambda: "/private/route-tmp"):
        yield host


@contextlib.contextmanager
def _nt():
    host = types.SimpleNamespace(name="nt", path=ntpath, environ={})
    with mock.patch.object(policy, "os", host), mock.patch.object(launch, "os", host):
        yield host


HOMES = {_posix: "/data/me/route", _nt: "C:\\route\\home"}
KEY_NAMES = {"claude_code": "ANTHROPIC_API_KEY", "codex": "CODEX_API_KEY", "grok": "XAI_API_KEY", "gemini_cli": "GEMINI_API_KEY"}
SECRETS = (
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CONFIG_DIR",
    "CODEX_API_KEY", "OPENAI_API_KEY", "OPENAI_BASE_URL", "CODEX_HOME", "XAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "LD_PRELOAD", "NODE_OPTIONS", "PYTHONPATH",
)


def _modes(engine: str):
    """``(auth mode, route, what the route adds)`` for each mode the engine has."""
    yield "subscription", None, {}
    yield "api_key", ChildRoute(api_key=ROUTE_KEY), {KEY_NAMES[engine]: ROUTE_KEY}
    if engine == "claude_code":
        yield "cloud_provider", ChildRoute(provider_switches=("CLAUDE_CODE_USE_VERTEX",)), {"CLAUDE_CODE_USE_VERTEX": "1"}


class ChildEnvContracts(unittest.TestCase):
    def _cause(self, engine="claude_code", *, home, mode="subscription", secret=CANARY, **kwargs):
        """``(name, cause)`` of the refusal, or None; the refusal's text never holds ``secret``."""
        try:
            build_child_env(engine, home=home, auth_mode=mode, **{"parent": {}, **kwargs})
        except EnvRefused as exc:
            self.assertNotIn(secret, str(exc) + repr(exc))
            return exc.name, exc.cause
        return None

    def _assert_children(self, host, parent, want, lost, sign_in) -> None:
        """Every engine and mode gets exactly ``want``, its route's names and, for Claude Code, ``sign_in``."""
        host.environ.update(parent)
        for engine in KEY_NAMES:
            own = sign_in if engine == "claude_code" else {}
            for mode, route, extra in _modes(engine):
                for source in (parent, None):  # given, or read from the process
                    with self.subTest(engine=engine, mode=mode, given=source is not None):
                        home = want.get("HOME") or want["USERPROFILE"]
                        self.assertIsNone(self._cause(engine, home=home, mode=mode, route=route, parent=source))
                        env = build_child_env(engine, home=home, auth_mode=mode, route=route, parent=source)
                        self.assertEqual({**want, **own, **extra}, env.to_dict())
                        self.assertEqual(tuple(sorted({*lost} - own.keys())), env.dropped)
                        self.assertNotIn(CANARY, repr(env))

    def test_a_windows_child_gets_eight_parent_names_its_own_home_and_the_route_only(self) -> None:
        copied = {"SystemRoot": "C:\\Windows", "windir": "C:\\Windows", "PATHEXT": ".EXE", "ComSpec": "C:\\cmd.exe",
                  "TEMP": "C:\\T1", "TMP": "C:\\T2", "NUMBER_OF_PROCESSORS": "4", "PROCESSOR_ARCHITECTURE": "AMD64"}
        home = {"USERPROFILE": "C:\\route\\home", "APPDATA": "C:\\route\\home\\AppData\\Roaming",
                "LOCALAPPDATA": "C:\\route\\home\\AppData\\Local"}
        lost = [name.title() for name in (*SECRETS, "CLAUDE_CODE_OAUTH_TOKEN", "PATH", "HOME", "HTTPS_PROXY", "SSL_CERT_FILE")]
        # Names arrive in any case and leave in the one spelling above.
        parent = {name.swapcase(): value for name, value in copied.items()}
        parent.update(dict.fromkeys((*lost, "UserProfile", "AppData"), CANARY))
        with _nt() as host:
            self._assert_children(host, parent, {**copied, **home}, lost, {})

    def test_windows_names_are_one_name_in_any_case(self) -> None:
        cases = (
            ("parent", {"Path": CANARY, "PATH": "b"}, "PATH", "env_name_ambiguous"),
            ("parent", {"temp": CANARY, "TEMP": "b"}, "TEMP", "env_name_ambiguous"),
            ("overrides", {"tmp": CANARY, "TMP": "b"}, "TMP", "env_name_ambiguous"),
            ("parent", {"A=B": CANARY}, None, "value_malformed"), ("parent", {"TEMP": CANARY + "\0"}, "TEMP", "value_malformed"),
            ("overrides", {"TEMP": 1}, None, "override_malformed"), ("overrides", {"Lang": CANARY}, "Lang", "override_not_allowed"),
            *(("overrides", {name: CANARY}, name, "override_denied")
              for name in ("path", "Home", "appdata", "claude_code_oauth_token", "Claude_Config_Dir")),
        )
        with _nt():
            for source, values, name, cause in cases:
                with self.subTest(source=source, values=values):
                    self.assertEqual((name, cause), self._cause(home=HOMES[_nt], **{source: values}))
            env = build_child_env("codex", home=HOMES[_nt], auth_mode="subscription", parent={"Temp": "a", "tmp": "a"},
                                  overrides={"temp": "b"})
            self.assertEqual(("b", "a", 5), (env["TEMP"], env["TMP"], len(env)))

    def test_the_route_home_must_be_a_private_folder_of_its_own_on_either_host(self) -> None:
        cases = {
            _nt: (("C:\\route", "C:/route/home/", "C:\\route\\.\\home", "\\\\host\\share\\route"),
                  ("", "route", "C:route", "C:\\", "C:/", "C:\\route\\..", "C:\\a\\..\\b", "C:/a/../b", "C:\\a\0b", None)),
            _posix: (("/data/me/route", "/data/me/route/", "/tmp/route", "/data/me/./route"),
                     ("", "route", "/", "/tmp", "/root", "/data/me/group", "/data/me/link", "/data/me/link/", "/data/me/foreign",
                      "/data/me/file", "/data/me/absent", "/data/me/route/..", "/open/route", "/data/me/route\0", None)),
        }
        for host, (safe, unsafe) in cases.items():
            with host():
                for want, homes in ((None, safe), (("HOME", "home_unsafe"), unsafe)):
                    for home in homes:
                        with self.subTest(host=host.__name__, home=home):
                            self.assertEqual(want, self._cause(home=home))

    def test_a_posix_child_gets_the_allowed_names_private_temp_and_only_its_own_sign_in(self) -> None:
        kept = {"PATH": "/usr/bin", "LANG": "C", "SSL_CERT_FILE": "/etc/ca.pem", "HTTPS_PROXY": "http://proxy.example:8080"}
        sign_in = {"CLAUDE_CODE_OAUTH_TOKEN": "sign-in-" + CANARY}
        parent = {**kept, **sign_in, "HOME": "/data/me", "TMPDIR": "/open", "TEMP": "/open", **dict.fromkeys((*SECRETS, "path"), CANARY)}
        want = {**kept, "HOME": "/data/me/route", "TMPDIR": "/private/route-tmp", "TEMP": "/private/route-tmp"}
        with _posix() as host:
            self._assert_children(host, parent, want, (*SECRETS, "path", *sign_in), sign_in)

    def test_an_inherited_or_overridden_path_is_refused_where_someone_else_could_redirect_it(self) -> None:
        files = {value: cause for cause, values in {
            None: ("/etc/ca.pem", "/etc/ok", "/etc/absent.pem", ""), "value_missing": ("/open/absent.pem",),
            "value_chain_unsafe": ("/open/ca.pem", "/etc/via", "/etc/theirs", "/open/../etc/ca.pem"),
            "value_file_unsafe": ("/etc/shared.pem", "/etc/foreign.pem", "/etc", "/etc/ca.pem/"),
            "value_perspective": ("/etc/fd", "/etc/hidden", "/dev/fd/3", "/etc/../proc/self/environ"),
            "value_unreadable": ("/etc/ca.pem/x",), "value_link_loop": ("/etc/loop",), "value_relative": ("ca.pem",),
        }.items() for value in values}
        paths = {"/usr/bin": None, "": "path_empty_entry", "/usr/bin:": "path_empty_entry", "/usr/bin::/etc": "path_empty_entry",
                 "/usr/bin:/open": "value_chain_unsafe", "/tmp": "value_chain_unsafe", "/usr/bin:bin": "value_relative",
                 "/usr/bin/git": "value_dir_unsafe", "/usr/bin:/bad": None, "/bad:/usr/bin": "path_tool_value_file_unsafe"}
        proxies = {"http://proxy.example:8080": None, f"http://u:{CANARY}@proxy.example": "proxy_userinfo",
                   "socks5://proxy.example": "proxy_malformed", "http://proxy.example:0": "proxy_malformed"}
        with _posix():
            for name, table in (("SSL_CERT_FILE", files), ("PATH", paths), ("HTTPS_PROXY", proxies)):
                for value, cause in table.items():
                    for source in ("parent",) if name == "PATH" else ("parent", "overrides"):
                        with self.subTest(name=name, value=value, source=source):
                            self.assertEqual(cause and (name, cause), self._cause(home="/data/me/route", **{source: {name: value}}))
            for name, cause in (("PATH", "override_denied"), ("CLAUDE_CODE_CLIENT_KEY", "override_denied"),
                                ("CLAUDE_CODE_CLIENT_CERT", "override_denied"), ("LD_PRELOAD", "override_not_allowed")):
                self.assertEqual((name, cause), self._cause(home="/data/me/route", overrides={name: "/etc/ca.pem"}))

    def test_route_and_sign_in_rules_are_the_same_on_either_host(self) -> None:
        url, other = "ANTHROPIC_BASE_URL", "https://gateway.example"
        untrusted, malformed = (url, "route_base_url_untrusted"), (url, "base_url_malformed")
        cases = [("subscription", ChildRoute(base_url=base), want) for base, want in (
            ("https://api.anthropic.com", None), ("https://API.anthropic.com:443/v1", None), (other, untrusted),
            ("http://api.anthropic.com", untrusted), ("https://api.anthropic.com:8443", untrusted),
            ("https://api.anthropic.com.gateway.example", untrusted), ("https://api.anthropic.com.", untrusted),
            ("https://u:gateway@api.anthropic.com", (url, "base_url_userinfo")),
            ("https://api.anthropic.com?gateway", malformed), ("https://api.anthropic.com/a/../b", malformed),
        )]
        cases += [
            (None, None, (None, "auth_mode_missing")), ("oauth", None, (None, "auth_mode_unknown")),
            ("subscription", ChildRoute(base_url=other, trusted_base_urls=("https://GATEWAY.example:443/",)), None),
            ("subscription", ChildRoute(base_url=other, trusted_base_urls=(other + "/a",)), (None, "route_trusted_base_urls_malformed")),
            ("subscription", ChildRoute(base_url=other, full_access_acknowledged=True), None),
            ("subscription", ChildRoute(base_url=other, full_access_acknowledged=1), (None, "route_full_access_malformed")),
            ("subscription", ChildRoute(api_key="gateway"), ("ANTHROPIC_API_KEY", "route_key_not_allowed")),
            ("subscription", ChildRoute(provider_switches=("CLAUDE_CODE_USE_VERTEX",)), (None, "route_provider_not_allowed")),
            ("api_key", None, ("ANTHROPIC_API_KEY", "route_key_missing")), ("api_key", ChildRoute(api_key="k", base_url=other), None),
            ("cloud_provider", None, (None, "route_provider_missing")),
            ("cloud_provider", ChildRoute(provider_switches=("ANTHROPIC_API_KEY",)), (None, "route_provider_unknown")),
        ]
        for host, home in HOMES.items():
            with host():
                for mode, route, want in cases:
                    with self.subTest(host=host.__name__, mode=mode, route=route and route.base_url):
                        self.assertEqual(want, self._cause(home=home, mode=mode, route=route, secret="gateway"))
                self.assertEqual((None, "unknown_engine"), self._cause("claude_code --x", home=home))

    def test_only_a_built_environment_reaches_a_child_and_only_where_owners_can_be_checked(self) -> None:
        started: list = []
        popen = lambda argv, **kwargs: started.append((argv, kwargs))  # noqa: E731
        with self.assertRaises(TypeError):
            ValidatedEnv({"PATH": "/usr/bin"}, "codex", ())
        with _posix() as host:
            env = build_child_env("codex", home="/data/me/route", auth_mode="subscription", parent={"PATH": "/usr/bin"})
            env.to_dict()["ANTHROPIC_API_KEY"] = CANARY  # a copy: the sealed environment does not change
            with self.assertRaises(TypeError):
                launch.spawn(["engine"], {"PATH": "/usr/bin"}, popen=popen)
            for argv, kwargs, cause in (
                (["absent"], {}, "argv0_not_found"), (["./engine"], {}, "argv0_relative"), (["data"], {}, "argv0_not_executable"),
                (["/bad/git"], {}, "argv0_value_file_unsafe"), ("engine", {}, "argv_malformed"), (["engine", "a\0"], {}, "argv_malformed"),
                *((["engine"], {option: False}, f"launch_option_denied:{option}") for option in ("shell", "close_fds", "start_new_session")),
            ):
                with self.subTest(argv=argv, kwargs=kwargs):
                    with self.assertRaises(EnvRefused) as caught:
                        launch.spawn(argv, env, popen=popen, **kwargs)
                    self.assertEqual(cause, caught.exception.cause)
            self.assertEqual([], started)
            launch.spawn(["engine", "-x"], env, popen=popen)
            self.assertEqual([(["/usr/bin/engine", "-x"], {
                "env": {"PATH": "/usr/bin", "HOME": "/data/me/route"}, "cwd": None, "close_fds": True, "shell": False,
                "start_new_session": True})], started)
            del host.geteuid  # neither Windows nor a host that can say who owns a file
            self.assertEqual((None, "platform_unsupported"), self._cause(home="/data/me/route"))
            for unsupported in (contextlib.nullcontext(), _nt()):
                with unsupported, self.assertRaisesRegex(EnvRefused, "platform_unsupported"):
                    launch.spawn(["/usr/bin/engine"], env, popen=popen)
        self.assertEqual(1, len(started))


if __name__ == "__main__":
    unittest.main()
