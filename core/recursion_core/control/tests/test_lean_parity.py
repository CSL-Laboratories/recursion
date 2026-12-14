"""The lean CLI path answers ``status``, ``stop`` and ``ping`` as ``cli.run`` would, and nothing else (CSL-238).

Every comparison runs ``_lean.try_run`` and ``cli.run`` (with ``SocketAPI``) against one in-memory daemon on
every platform; on Linux they also run against the real ``UnixControlServer``. The values ``_lean`` restates
from ``client.py``, ``hostos``, ``peercred`` and ``unix.py`` are each held to their original here.
"""

from __future__ import annotations

import ast
import contextlib
import errno
import io
import json
import os
import pathlib
import shutil
import socket
import sys
import tempfile
import unittest
import uuid
from unittest import mock

from recursion_core.control import __main__ as entry
from recursion_core.control import _lean, cli, client
from recursion_core.control.client import UNAVAILABLE, SocketAPI
from recursion_core.control.tests.test_resident import REAL_ONLY, REAL_UNIX, FakeDaemon, SocketClient
from recursion_core.control_transport import peercred, unix
from recursion_core.control_transport.framing import encode_frame

CONTROL = pathlib.Path(_lean.__file__).resolve().parent
RUNTIME = "/run/user/1000"
PATH = RUNTIME + "/recursion/control.sock"
ALLOWED_IMPORTS = {"sys", "os", "socket", "struct", "errno", "recursion_core.control_transport.framing"}


class FakeHost(_lean.Host):
    """A POSIX machine in front of a FakeDaemon (None: nothing listens)."""

    def __init__(self, daemon: FakeDaemon | None, environ=None, platform="linux", uid=1000) -> None:
        self.environ = {"XDG_RUNTIME_DIR": RUNTIME} if environ is None else environ
        self.platform, self.posix, self.uid, self.daemon = platform, True, uid, daemon
        self.paths: list[str] = []

    def getuid(self):
        return self.uid

    def geteuid(self):
        return self.uid

    def has_unix_transport(self):
        return True

    def connect(self, path, timeout_s):
        self.paths.append(path)
        if self.daemon is None:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory")
        return self.daemon.connect(path, timeout_s=timeout_s)

    def peer_uid(self, sock):
        return self.daemon.uid


def lean(argv, host) -> tuple[int | None, str]:
    out = io.StringIO()
    code = _lean.try_run(list(argv), host=host, out=out, timeout_s=5.0)
    return code, out.getvalue()


def through_cli(argv, daemon: FakeDaemon | None) -> tuple[int, str, str]:
    """``cli.run`` as the entry runs it, with SocketAPI on the same daemon (None: nothing listens)."""

    def connect(path, *, timeout_s):
        if daemon is None:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory")
        return SocketClient(daemon)

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.run(list(argv), lambda: SocketAPI(PATH, timeout_s=5.0, connect=connect),
                       commands=cli.shipped_commands)
    return code, out.getvalue(), err.getvalue()


def runs(state="running"):
    return {"run_id": "r1", "state": state}


def daemon_for(table: dict) -> FakeDaemon:
    """A daemon whose answer is ``table[(method, run_id)]``, else run_unknown."""

    def handler(message):
        if message.get("op") == "ping":
            return {"ok": True, "op": "pong"}
        key = (message.get("method"), (message.get("params") or {}).get("run_id"))
        if key in table:
            return table[key]
        return {"ok": True, "result": {"code": "run_unknown", "run_id": key[1]}}

    return FakeDaemon(handler)


TABLE = {
    ("run.status", "r1"): {"ok": True, "result": {"code": "ok", "run": runs()}},
    ("run.stop", "r1"): {"ok": True, "result": {"code": "stopped", "run_id": "r1"}},
    ("run.stop", "slow"): {"ok": True, "result": {"code": "pending", "run_id": "slow"}},
    ("run.status", "refused"): {"ok": False, "error": {"code": "scope_refused"}},
    ("run.status", "odd"): {"ok": True, "result": ["not", "an", "object"]},
    ("run.status", "started"): {"ok": True, "result": {"code": "started", "run_id": "started"}},
    ("run.status", "weird"): {"ok": True, "result": {"code": "engine_error"}},
}


def walk(value, seen=None):
    """Every object reachable from ``value`` through dicts, lists, tuples, sets and frozensets."""
    seen = set() if seen is None else seen
    if id(value) in seen:
        return
    seen.add(id(value))
    yield value
    if isinstance(value, dict):
        for key, item in value.items():
            yield from walk(key, seen)
            yield from walk(item, seen)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from walk(item, seen)


class LeanParityTests(unittest.TestCase):
    maxDiff = None

    def test_lean_daemon_down_unavailable(self) -> None:
        for argv in (["status", "r1"], ["stop", "r1"], ["ping"]):
            for error in (FileNotFoundError(errno.ENOENT, "missing"), ConnectionRefusedError(errno.ECONNREFUSED, "no"),
                          PermissionError(errno.EACCES, "denied"), TimeoutError("timed out")):
                host = FakeHost(FakeDaemon())
                host.daemon.connect_errors.append(error)
                with self.subTest(argv=argv, error=type(error).__name__):
                    code, out = lean(argv, host)
                    self.assertEqual(code, cli.EXIT_ERROR)
                    self.assertEqual(json.loads(out), {"code": UNAVAILABLE, "delivered": False,
                                                       "detail": f"connect:{type(error).__name__}"})
                    self.assertEqual(out, json.dumps(json.loads(out), sort_keys=True) + "\n")
                    self.assertEqual(host.daemon.seen, [])
        # This machine as it is: no daemon listens under a runtime folder that does not exist.
        with tempfile.TemporaryDirectory() as td:
            missing = os.path.join(td, "missing")
            for argv in (["status", "r1"], ["stop", "r1"], ["ping"]):
                with self.subTest(argv=argv, host="real"):
                    out, err = io.StringIO(), io.StringIO()
                    with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": missing}), \
                            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        code = entry.main(list(argv))
                    self.assertEqual((code, err.getvalue()), (1, ""))
                    answer = json.loads(out.getvalue())
                    self.assertEqual((answer["code"], answer["delivered"]), (UNAVAILABLE, False))
                    if os.name == "nt" or not hasattr(os, "getuid"):
                        self.assertEqual(answer["detail"], "platform_unsupported")
                    elif argv != ["ping"]:
                        self.assertEqual(out.getvalue(), through_real_cli(argv, missing))

    def test_lean_no_argv_retention(self) -> None:
        token = "r-" + uuid.uuid4().hex
        argvs = [["status", token], ["stop", token + "s"], ["ping"], ["start", "--tenant", token + "t"],
                 ["status", "--json", token + "j"]]
        before = {name: value for name, value in vars(_lean).items()}
        for argv in argvs:
            for host in (FakeHost(daemon_for(TABLE)), FakeHost(None)):
                lean(argv, host)
        self.assertEqual(sorted(vars(_lean)), sorted(before))  # no name was added to the module
        for name, value in vars(_lean).items():
            if isinstance(value, type(sys)) or callable(value):
                continue
            for item in walk(value):
                with self.subTest(name=name):
                    self.assertFalse(any(item is argv for argv in argvs))
                    self.assertFalse(isinstance(item, str) and token in item)
        # The module's own source keeps no argv either: no global statement, no module-level argv name.
        tree = ast.parse(pathlib.Path(_lean.__file__).read_text(encoding="utf-8"))
        self.assertEqual([node for node in ast.walk(tree) if isinstance(node, ast.Global)], [])
        top = {target.id for node in tree.body if isinstance(node, ast.Assign) for target in node.targets
               if isinstance(target, ast.Name)}
        self.assertFalse({name for name in top if "argv" in name.lower()})

    def test_lean_exit_table(self) -> None:
        self.assertEqual(_lean.EXIT, cli._EXIT)
        self.assertEqual((_lean.EXIT_OK, _lean.EXIT_ERROR, _lean.EXIT_PENDING, _lean.EXIT_UNKNOWN),
                         (cli.EXIT_OK, cli.EXIT_ERROR, cli.EXIT_PENDING, cli.EXIT_UNKNOWN))
        expected = {("status", "r1"): 0, ("stop", "r1"): 0, ("stop", "slow"): 3, ("status", "gone"): 4,
                    ("status", "started"): 0, ("status", "refused"): 1, ("status", "odd"): 1, ("status", "weird"): 1}
        for (verb, run_id), status in expected.items():
            with self.subTest(verb=verb, run_id=run_id):
                code, out = lean([verb, run_id], FakeHost(daemon_for(TABLE)))
                self.assertEqual(code, status)
                self.assertEqual(code, cli._EXIT.get(json.loads(out)["code"], cli.EXIT_ERROR))
        self.assertEqual(lean(["ping"], FakeHost(daemon_for(TABLE)))[0], 0)
        self.assertEqual(lean(["ping"], FakeHost(None))[0], 1)
        self.assertEqual(lean(["ping"], FakeHost(FakeDaemon(lambda m: {"ok": True, "op": "health"})))[0], 1)

    def test_lean_frame_has_no_environment(self) -> None:
        secret_name, secret_value = "CSL_LEAN_SENTINEL_" + uuid.uuid4().hex[:8], "v-" + uuid.uuid4().hex
        environ = {"XDG_RUNTIME_DIR": RUNTIME, secret_name: secret_value, "HOME": "/home/" + secret_value}
        for argv, frame in ((["status", "r1"], {"op": "control", "method": "run.status", "params": {"run_id": "r1"}}),
                            (["stop", "r1"], {"op": "control", "method": "run.stop", "params": {"run_id": "r1"}}),
                            (["ping"], {"op": "ping"})):
            daemon = daemon_for(TABLE)
            host = FakeHost(daemon, environ=environ)
            with self.subTest(argv=argv), mock.patch.dict(os.environ, {secret_name: secret_value}):
                lean(argv, host)
                self.assertEqual(len(daemon.conns), 1)
                self.assertEqual(daemon.seen, [frame])
                self.assertEqual(daemon.bytes_in, len(encode_frame(frame)))
                self.assertEqual(daemon.conns[0].received, [frame])
                wire = json.dumps(daemon.seen)
                self.assertNotIn(secret_name, wire)
                self.assertNotIn(secret_value, wire)
                self.assertEqual(host.paths, [PATH])

    def test_lean_only_three_verbs(self) -> None:
        budget = json.loads((CONTROL / "IMPORT-BUDGET.json").read_text(encoding="utf-8"))
        self.assertEqual(_lean.LEAN_VERBS, ("status", "ping", "stop"))
        self.assertEqual(list(_lean.LEAN_VERBS), budget["lean_verbs"])
        others = [[], ["list"], ["conditions"], ["start", "r1"], ["start", "--tenant", "t", "--engine", "e",
                  "--prompt", "p"], ["run.start", "r1"], ["approval", "list"], ["status"], ["stop"],
                  ["status", "a", "b"], ["stop", "-x"], ["status", "--json", "r1"], ["status", "r1", "--json"],
                  ["status", ""], ["ping", "x"], ["ping", "--json"], ["--version"], ["-h"], ["status", "-h"],
                  ["STATUS", "r1"], ["status r1"], ["pong"], ["tui"], ["stop", "--", "r1"]]
        for argv in others:
            host = FakeHost(daemon_for(TABLE))
            with self.subTest(argv=argv):
                self.assertEqual(lean(argv, host), (None, ""))
                self.assertEqual((host.paths, host.daemon.seen), ([], []))
        sent = []
        for argv in (["status", "r1"], ["stop", "r1"], ["ping"], ["status", "x-1"], ["stop", "run.start"]):
            daemon = daemon_for(TABLE)
            lean(argv, FakeHost(daemon))
            sent += [message.get("method", message.get("op")) for message in daemon.seen]
        self.assertEqual(set(sent), {"run.status", "run.stop", "ping"})
        # Its imports, as written: these names and nothing else, all at the top.
        tree = ast.parse(pathlib.Path(_lean.__file__).read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                names |= {f"{node.module}.{alias.name}" for alias in node.names}
            elif isinstance(node, ast.Call) and getattr(node.func, "id", None) in ("__import__", "exec", "eval"):
                names.add(f"<dynamic {node.func.id}>")
        self.assertLessEqual(names, ALLOWED_IMPORTS)

    def test_lean_parity_with_cli_run(self) -> None:
        cases = [["status", "r1"], ["stop", "r1"], ["stop", "slow"], ["status", "gone"], ["status", "refused"],
                 ["status", "odd"], ["status", "started"], ["status", "weird"]]
        for argv in cases:
            with self.subTest(argv=argv, daemon="up"):
                code, out = lean(argv, FakeHost(daemon_for(TABLE)))
                self.assertEqual((code, out, ""), through_cli(argv, daemon_for(TABLE)))
            with self.subTest(argv=argv, daemon="down"):
                code, out = lean(argv, FakeHost(None))
                self.assertEqual((code, out, ""), through_cli(argv, None))
        # --json: cli.run has no such flag, so the lean path takes none of these and cli.run answers each.
        for argv in (["status", "--json", "r1"], ["stop", "r1", "--json"], ["ping", "--json"]):
            with self.subTest(argv=argv, flag="--json"):
                self.assertEqual(lean(argv, FakeHost(daemon_for(TABLE))), (None, ""))
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = entry.main(list(argv))
                self.assertEqual((code, out.getvalue(), err.getvalue()), through_cli(argv, daemon_for(TABLE)))
                self.assertEqual(code, cli.EXIT_USAGE)
        # A busy server, one that did not admit this peer, a hang-up, a foreign uid: SocketAPI's answers.
        refusals = {
            "busy": {"ok": False, "error": {"code": "busy", "layer": "transport", "delivered": False,
                                            "retryable": True}},
            "daemon:scope_refused": {"ok": False, "error": {"code": "scope_refused", "layer": "transport",
                                                            "delivered": False, "retryable": False}},
        }
        for detail, frame in refusals.items():
            with self.subTest(refusal=detail):
                code, out = lean(["stop", "r1"], FakeHost(FakeDaemon(lambda message, frame=frame: frame)))
                self.assertEqual((code, json.loads(out)), (1, {"code": UNAVAILABLE, "delivered": False,
                                                               "detail": detail}))
        code, out = lean(["stop", "r1"], FakeHost(FakeDaemon(lambda message: None)))
        self.assertEqual(json.loads(out), {"code": UNAVAILABLE, "delivered": "unknown",
                                           "detail": "request:ConnectionError"})
        foreign = FakeDaemon(uid=1001)
        code, out = lean(["stop", "r1"], FakeHost(foreign))
        self.assertEqual(json.loads(out), {"code": UNAVAILABLE, "delivered": False, "detail": "connect:PeerRefused"})
        self.assertEqual(foreign.bytes_in, 0)
        # Paths SocketAPI's transport refuses before connecting: relative and too long.
        for environ, detail in (({"XDG_RUNTIME_DIR": "relative/dir"}, "connect:InsecureSocketPath"),
                                ({"XDG_RUNTIME_DIR": "/" + "d" * 120}, "connect:InsecureSocketPath")):
            host = FakeHost(daemon_for(TABLE), environ=environ)
            with self.subTest(environ=environ):
                self.assertEqual(json.loads(lean(["status", "r1"], host)[1])["detail"], detail)
                self.assertEqual(host.paths, [])
        # This machine: the entry and cli.run print the same thing, with no daemon.
        if os.name == "nt" or not hasattr(os, "getuid"):
            for argv in (["status", "r1"], ["stop", "r1"]):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = entry.main(list(argv))
                expected_out, expected_err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(expected_out), contextlib.redirect_stderr(expected_err):
                    expected = cli.run(list(argv), SocketAPI, commands=cli.shipped_commands)
                self.assertEqual((code, out.getvalue(), err.getvalue()),
                                 (expected, expected_out.getvalue(), expected_err.getvalue()))


def through_real_cli(argv, runtime) -> str:
    out = io.StringIO()
    with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": runtime}), contextlib.redirect_stdout(out):
        cli.run(list(argv), SocketAPI, commands=cli.shipped_commands)
    return out.getvalue()


class RestatedValueTests(unittest.TestCase):
    """What ``_lean`` copies is what its originals hold."""

    def test_constants_match_their_originals(self) -> None:
        self.assertEqual(_lean.DEFAULT_TIMEOUT_S, client.DEFAULT_TIMEOUT_S)
        self.assertEqual(_lean.UNAVAILABLE, client.UNAVAILABLE)
        self.assertEqual(_lean.SOCKET_DIR, client.SOCKET_DIR)
        self.assertEqual(_lean.SOCKET_NAME, unix.DEFAULT_SOCKET_NAME)
        self.assertEqual(_lean.MAX_SUN_PATH, unix._MAX_SUN_PATH)
        self.assertEqual(_lean.BUSY_MESSAGE, unix._BUSY_MESSAGE)
        self.assertEqual(_lean.NOT_ADMITTED_MESSAGE, unix._NOT_ADMITTED_MESSAGE)
        self.assertEqual(_lean.BUSY_REASONS, (*unix.SHARE_REASONS, *unix.READING_REASONS))
        self.assertEqual(_lean.UCRED.format, peercred._UCRED.format)
        self.assertEqual(_lean.XUCRED_PREFIX.format, peercred._XUCRED_PREFIX.format)
        self.assertEqual((_lean.XUCRED_SIZE, _lean.XUCRED_VERSION, _lean.SOL_LOCAL, _lean.LOCAL_PEERCRED),
                         (peercred._XUCRED_SIZE, peercred.XUCRED_VERSION, peercred._SOL_LOCAL,
                          peercred._LOCAL_PEERCRED))

    def test_transport_refusals_match(self) -> None:
        share = {"ok": False, "error": {"code": "busy", "layer": "transport", "delivered": False,
                                        "reason": "peer_share_in_use", "detail": "share in use"}}
        replies = [unix._BUSY_MESSAGE, unix._NOT_ADMITTED_MESSAGE, share, {**share, "id": 1},
                   {"ok": False, "error": {**share["error"], "reason": "other"}},
                   {"ok": False, "error": {**share["error"], "layer": "handler", "delivered": True}},
                   {"ok": False, "error": {"code": "busy", "layer": "transport", "delivered": 0, "retryable": 1}},
                   {"ok": True, "result": {"code": "ok"}}, {}]
        for reply in replies:
            with self.subTest(reply=reply):
                theirs, ours = unix._transport_refusal(reply), _lean._transport_refusal(reply)
                self.assertEqual(theirs is None, ours is None)
                if theirs is not None:
                    expected = "daemon:scope_refused" if isinstance(theirs, unix.PeerNotAdmitted) else "busy"
                    self.assertEqual(ours.answer["detail"], expected)

    def test_joined_is_pathlib_posix(self) -> None:
        for base in ("/run/user/1000", "/run/user/1000/", "//share/x", "///x", "/a//b/./c", "rel", "./rel",
                     "/", "", "x/.", "/tmp/recursion-501"):
            with self.subTest(base=base):
                self.assertEqual(_lean.joined(base, "recursion"), str(pathlib.PurePosixPath(base) / "recursion"))

    @unittest.skipUnless(os.name != "nt" and hasattr(os, "getuid"), "the POSIX socket location")
    def test_socket_path_matches_the_client(self) -> None:
        for environ in ({"XDG_RUNTIME_DIR": "/run/user/1000"}, {"XDG_RUNTIME_DIR": "/run/user/1000/"},
                        {"XDG_RUNTIME_DIR": ""}, {}, {"XDG_RUNTIME_DIR": "rel/x"}, {"XDG_RUNTIME_DIR": "//x//y"}):
            with self.subTest(environ=environ):
                if sys.platform == "darwin":
                    continue  # the darwin case is the next test's, with its own folders
                self.assertEqual(_lean.socket_path(_lean.Host(environ=environ)), client.socket_path(environ))

    @unittest.skipUnless(os.name != "nt" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "getuid"),
                         "the macOS runtime folder check reads POSIX modes")
    def test_darwin_runtime_folder_matches_hostos(self) -> None:
        from recursion_core.hostos import RuntimeDirRefused, select

        base = tempfile.mkdtemp(prefix="rc-lean-darwin-")
        self.addCleanup(shutil.rmtree, base, True)
        private, open_, link = (os.path.join(base, name) for name in ("private", "open", "link"))
        os.mkdir(private, 0o700)
        os.chmod(private, 0o700)
        os.mkdir(open_, 0o755)
        os.chmod(open_, 0o755)
        os.symlink(private, link)
        for chosen in (private, private + "/", open_, link, os.path.join(base, "missing"), "relative", "/",
                       private + "/../private", ""):
            environ = {"XDG_RUNTIME_DIR": chosen}
            with self.subTest(chosen=chosen):
                try:
                    theirs = select("darwin").runtime_dir(environ, create=False)
                except RuntimeDirRefused:
                    theirs = "runtime_dir_refused"
                try:
                    ours = _lean.runtime_dir(_lean.Host(environ=environ, platform="darwin"))
                except _lean._Unavailable as refused:
                    ours = refused.answer["detail"]
                self.assertEqual(ours, theirs)

    @unittest.skipUnless(REAL_UNIX, REAL_ONLY)
    def test_peer_uid_matches_peercred(self) -> None:
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with a, b:
            self.assertEqual(_lean.Host().peer_uid(a), peercred.get_peer_cred(a).uid)


@unittest.skipUnless(REAL_UNIX, REAL_ONLY)
class RealDaemonParityTests(unittest.TestCase):
    def setUp(self) -> None:
        from recursion_core.control_transport import UnixControlServer, with_ping_health

        self.runtime = tempfile.mkdtemp(prefix="rc-lean-")
        os.chmod(self.runtime, 0o700)
        self.addCleanup(shutil.rmtree, self.runtime, True)
        self.server = UnixControlServer(os.path.join(self.runtime, "recursion"), with_ping_health(self.handle))
        self.server.start()
        self.addCleanup(self.server.close)

    def handle(self, message, conn):
        key = (message.get("method"), (message.get("params") or {}).get("run_id"))
        return TABLE.get(key, {"ok": True, "result": {"code": "run_unknown", "run_id": key[1]}})

    def test_lean_and_cli_print_the_same(self) -> None:
        for argv in (["status", "r1"], ["stop", "r1"], ["stop", "slow"], ["status", "gone"], ["status", "refused"]):
            with self.subTest(argv=argv):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.runtime}), \
                        contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = entry.main(list(argv))
                expected_out = io.StringIO()
                with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.runtime}), \
                        contextlib.redirect_stdout(expected_out):
                    expected = cli.run(list(argv), SocketAPI, commands=cli.shipped_commands)
                self.assertEqual((code, out.getvalue(), err.getvalue()), (expected, expected_out.getvalue(), ""))
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": self.runtime}), contextlib.redirect_stdout(out):
            self.assertEqual(entry.main(["ping"]), 0)
        self.assertEqual(json.loads(out.getvalue()), {"code": "ok", "op": "pong"})


if __name__ == "__main__":
    unittest.main()
