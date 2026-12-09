"""The run-time proof that Recursion sends nothing home, watched by the interpreter's audit hook.

1. The daemon is started in a temporary folder with a configuration folder of its own that names no
   engine, left idle, asked for its status, and stopped. The audit hook (sys.addaudithook) records
   every socket, name lookup, program start and foreign-function call. Not one connection to a
   network address and not one name lookup may appear; the only sockets are the local doors (the
   control door's Unix socket in the temporary runtime folder, and the loopback browser view on a port
   the test lets the system choose); the only programs started are the test's own stand-ins for
   systemctl and loginctl, by their full path in the test's folder or by name under a PATH that holds
   only that folder; the stand-ins are unchanged after the run. The daemon refuses every interpreter
   but free-threaded CPython 3.14t; on any other CPython (the hosted gate runs 3.12) the test stands
   in for that one interpreter check, so that the same daemon code runs before every merge.
2. A stand-in engine is started by the product's own spawn function (recursion_core.child_env.launch),
   with the environment the product's environment builder (build_child_env) makes for a route whose base
   address the person configured: a listener of the test on the loopback address. The product itself
   opens no connection; the test starts from an environment that holds only PATH, so the only web address
   in the environment the product hands the engine is that one (a proxy set in the environment it starts
   from is handed on as it is: EngineEnvironmentAddressTests), and the stand-in engine reaches exactly it. The engine is NOT started as the daemon starts one: the daemon's
   launcher (a transient systemd-run --user unit, core/recursion_core/daemon/launcher.py) is not run by
   this test, and it hands an engine no base address at all (it refuses an environment that names one),
   so what an engine started by the daemon reaches is the engine's own traffic (see NOT_COVERED).

What the hook cannot see, and what this proof therefore does not cover (NOT_COVERED below): what a
program started by the daemon reaches by itself (here only the test's own stand-ins run, and they
reach nothing); the traffic of a socket made from a descriptor (refused here when its family is not
named; with its family named it is seen only as a new socket, and this test hands the daemon no
descriptor); a call into the operating system through a foreign-function module (every ctypes event
is refused here, and the static proof refuses the modules); what the operating system does by itself.

Nothing leaves this machine: every address in this file is a loopback address or a path inside a
temporary folder the test made. The idle time is a setting: RECURSION_PROOF_IDLE_SECONDS (shipped
first value below). Run by itself: python3 core/tests/test_no_call_home_runtime.py
PROVEN (run-time) is printed only by a run of the whole file in which every test of the file ran and
passed, read by name from the result against the file's own list of tests: the two scenarios (1 and 2
above) and the tests that check that the judge and the hook refuse what they should. A run narrowed in
any way (test names or a -k pattern after the command) prints NOT PROVEN, says how many of the file's
tests did not run and names a scenario that did not run; it exits with status 0 when every test it ran
passed, and with status 1 when a test failed or no test ran.
Where the daemon cannot run (any platform but Linux CPython) the file runs neither scenario: it prints NOT PROVEN
with the platform's name and exits with the status of the tests that ran, while its words say that nothing was
proven there. The tests of the whole-suite audit, which tells a process by /proc, run only on Linux. The test of
the routes past the hook asks the platform for what it needs (a call of the C library by ctypes.CDLL(None) and
stand-in programs that start with #!/bin/sh): where the platform cannot give them, as Windows cannot, it is skipped
with that reason, and the words of the run name it as not proven on this platform.
Run so, it runs nothing when the static scan finds a file or folder under core/ that the interpreter may
import in place of a module (it prints NOT PROVEN and names it): the tests folder is not scanned, and the
interpreter puts it first on the import path of a script, so it is taken off that path before anything
else is imported.
"""
import os
import sys

if __name__ == "__main__" and not sys.flags.safe_path and sys.path and \
        os.path.realpath(sys.path[0] or os.curdir) == os.path.dirname(os.path.realpath(__file__)):
    del sys.path[0]  # os and sys are the interpreter's own (frozen and built in): nothing of this folder ran

import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sysconfig
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
CORE = ROOT / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

# Figures of this test, each a setting read from the environment with its shipped first value here.
IDLE_SECONDS = float(os.environ.get("RECURSION_PROOF_IDLE_SECONDS", "3"))
START_SECONDS = float(os.environ.get("RECURSION_PROOF_START_SECONDS", "30"))

FREE_THREADED_314 = (sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14)
                     and bool(sysconfig.get_config_var("Py_GIL_DISABLED")))
DAEMON_RUNS_HERE = sys.platform.startswith("linux") and sys.implementation.name == "cpython"

# What this proof does not cover, in the words a person reads (printed after a run of this file).
NOT_COVERED = (
    "the daemon's own launch of an engine: a transient systemd-run --user unit started by the daemon's "
    "launcher (core/recursion_core/daemon/launcher.py). The test starts its stand-in engine through the "
    "product's spawn function instead, and that launcher hands an engine no base address, so what an engine "
    "started by the daemon reaches is the engine's own traffic",
    "what a program the daemon starts reaches by itself (only the test's own stand-ins run here, and "
    "they reach nothing; an engine's own traffic is the engine's setting)",
    "the traffic of a socket made from a descriptor with its family named (seen only as a new socket; "
    "the test hands the daemon no descriptor, and one with no family named is refused)",
    "a call into the operating system through a foreign-function module (every ctypes event is refused "
    "here; the static proof refuses the modules in shipped source)",
    "what the operating system does by itself (its own name lookups, time and package services)",
    "what the hook is not told: it sees only what Python code reports to it, so code that replaces a "
    "module's sys or calls into the operating system directly is not seen; this proof holds only "
    "together with the static proof (tools/network_reach.py)",
    "plugins: a plugin reaches a network only under a grant a person gave; that proof is the plugin "
    "wall's (core/recursion_core/plugin_security)",
    "the known ways past the proofs that are not built: the rows of tools/network_gaps.toml, named in the "
    "README; together with the static proof this proof holds for the kinds its tests plant",
)

# The audit events that can reach a network, look up a name, start a program or call foreign code.
WATCHED = ("socket.", "subprocess.", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork",
           "os.forkpty", "pty.", "urllib.", "http.", "ftplib.", "smtplib.", "imaplib.", "poplib.",
           "nntplib.", "telnetlib.", "webbrowser.", "ssl.", "ctypes.")
LOOKUPS = {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex", "socket.gethostbyaddr",
           "socket.getnameinfo", "socket.getfqdn"}

# The hook the daemon child installs before anything of the product is imported. With the environment
# setting RECURSION_PROOF_STAND_IN_INTERPRETER_CHECK=1 (set by this test only where the interpreter is
# not free-threaded 3.14t) the daemon's one interpreter check is stood in for before the daemon runs.
BOOT = r'''
import json, os, sys, threading
_out = open(sys.argv[1], "a", buffering=1, encoding="utf-8")
_lock = threading.Lock()
_watched = tuple(json.loads(sys.argv[2]))
def _plain(value):
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, (tuple, list)):
        return [_plain(v) for v in value]
    try:
        import socket as _s
        if isinstance(value, _s.socket):
            return {"socket_family": int(value.family)}
    except Exception:
        pass
    return type(value).__name__
def _hook(event, args):
    if event.startswith(_watched):
        try:
            plain = [_plain(a) for a in args[:3]]
            if event == "subprocess.Popen":
                env = args[3] if len(args) > 3 else None
                path = env.get("PATH") if hasattr(env, "get") else os.environ.get("PATH")
                plain.append({"PATH": path if isinstance(path, str) else _plain(path)})
            line = json.dumps([event, plain])
        except Exception as exc:
            line = json.dumps([event, ["unrecorded: " + type(exc).__name__]])
        with _lock:
            _out.write(line + "\n")
sys.addaudithook(_hook)
if os.environ.get("RECURSION_PROOF_STAND_IN_INTERPRETER_CHECK") == "1":
    import recursion_core.daemon as _daemon
    _daemon.require_free_threaded = lambda: None
sys.argv = ["recursion_core.daemon"] + sys.argv[3:]
import runpy
runpy.run_module("recursion_core.daemon", run_name="__main__", alter_sys=True)
'''


def _plain(value):
    """An audit argument as plain data: text, numbers and lists of them; anything else by its type."""
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, (tuple, list)):
        return [_plain(v) for v in value]
    if isinstance(value, os.PathLike):
        return os.fspath(value)
    return type(value).__name__


def read_events(path: Path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _program_allowed(args, allowed_programs):
    """A program start is allowed only for a stand-in named by its full path, or by its bare name under
    a PATH that is exactly the stand-in's own folder (a program of the same name elsewhere is refused)."""
    program = args[0] if args and args[0] else (args[1][0] if len(args) > 1 and args[1] else None)
    program = str(program)
    if program in allowed_programs:
        return True
    extra = args[3] if len(args) > 3 and isinstance(args[3], dict) else {}
    path = extra.get("PATH")
    if "/" not in program and isinstance(path, str) and os.pathsep not in path:
        return os.path.join(path, program) in allowed_programs
    return False


def judge(events, *, tmp: Path, allowed_programs=(), allowed_addresses=()):
    """Every event that breaks the promise, as words; an empty list means the promise held."""
    problems = []
    inside = str(tmp)
    allowed = {tuple(a) if isinstance(a, (list, tuple)) else a for a in allowed_addresses}
    for event, args in events:
        if event in LOOKUPS:
            problems.append(f"a name lookup was attempted: {event} {args}")
        elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
            address = args[1] if len(args) > 1 else None
            if isinstance(address, str) and address.startswith(inside):
                continue
            if isinstance(address, list) and tuple(address[:2]) in allowed:
                continue
            problems.append(f"a connection was attempted to an address nobody configured: {event} {address}")
        elif event == "socket.bind":
            address = args[1] if len(args) > 1 else None
            if isinstance(address, str) and address.startswith(inside):
                continue
            if isinstance(address, list) and address[0] == "127.0.0.1":
                continue
            problems.append(f"a socket was bound to a door that is not local: {address}")
        elif event == "socket.__new__":
            family = args[1] if len(args) > 1 else None
            if family == -1:
                problems.append("a socket was made from a descriptor with no family named: what it reaches "
                                "is not seen by the hook")
            elif family not in (int(socket.AF_UNIX), int(socket.AF_INET)):
                problems.append(f"a socket of family {family} was made")
        elif event == "subprocess.Popen":
            if not _program_allowed(args, allowed_programs):
                problems.append(f"a program was started that is not one of the test's stand-ins (what it "
                                f"reaches is not seen by the hook): {args[:2]}")
        elif event.startswith(("os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "pty.")):
            problems.append(f"a program was started outside the checked launch: {event} {args}")
        elif event.startswith("ctypes."):
            problems.append(f"a foreign-function call (what it reaches is not seen by the hook): {event}")
        elif event.startswith(("urllib.", "http.", "ftplib.", "smtplib.", "imaplib.", "poplib.", "nntplib.",
                               "telnetlib.", "webbrowser.", "ssl.")):
            problems.append(f"a network library was used: {event} {args}")
    return problems


def _stand_in_bin(tmp: Path) -> Path:
    bins = tmp / "bin"
    bins.mkdir()
    (bins / "loginctl").write_text('#!/bin/sh\n[ "$1" = show-user ] || exit 91\nprintf "yes\\n"\n')
    (bins / "systemctl").write_text('#!/bin/sh\n[ "$1" = --user ] || exit 92\nexit 0\n')
    for program in bins.iterdir():
        program.chmod(0o700)
    return bins


def _digest(folder: Path):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.iterdir())}


def _hooked_child(code: str, events_path: Path, tmp: Path):
    """Run a small Python program of the test under the same hook (as data in a file of the test)."""
    hook = BOOT.split("if os.environ.get(")[0]
    script = tmp / "child.py"
    script.write_text(hook + "\n" + code, encoding="utf-8")
    run = subprocess.run([sys.executable, "-I", "-B", str(script), str(events_path), json.dumps(WATCHED)],
                         cwd=str(tmp), capture_output=True, text=True, timeout=START_SECONDS)
    return run


# Tests that ask this platform for what they need, by name, each with why this platform cannot give it ("" where it
# can). A test skipped for that reason is named in the words of a run as not proven on this platform, never as proven.
PLATFORM_NEEDS = {}


def _what_the_routes_test_lacks(platform=None, os_name=None, shell="/bin/sh"):
    """Why this platform cannot give what the test of the routes past the hook needs, or "" where it can. That test runs
    a call of the C library by ctypes.CDLL(None), which only a POSIX system loads by no name (CPython's ctypes on
    Windows refuses None: a TypeError on 3.12), and stand-ins that start with #!/bin/sh, which only a POSIX system with
    that shell starts. Read from the platform's names, without loading ctypes in this process."""
    platform = sys.platform if platform is None else platform
    os_name = os.name if os_name is None else os_name
    if platform == "win32" or os_name != "posix":
        return (f"this platform ({platform}, os.name {os_name}) cannot give what it needs: a call of the C library by "
                "ctypes.CDLL(None) and stand-in programs that start with #!/bin/sh, which only a POSIX system gives. "
                "To prove the routes past the hook, run this file on Linux")
    if not os.access(shell, os.X_OK):
        return (f"this platform has no {shell} to start the stand-in programs that start with #!/bin/sh (the test also "
                "runs a call of the C library by ctypes.CDLL(None)). To prove the routes past the hook, run this file on "
                "Linux")
    return ""


def _asks_the_platform(lacks):
    """Skip the test where this platform cannot give what it needs, with that reason, and name it in PLATFORM_NEEDS."""
    def mark(test):
        PLATFORM_NEEDS[test.__qualname__] = lacks
        return unittest.skipIf(bool(lacks), "not proven on this platform: " + lacks)(test)
    return mark


class JudgeTests(unittest.TestCase):
    """The judge is itself held: each kind of reach it must refuse is refused."""

    def test_the_judge_refuses_each_kind_of_reach(self):
        tmp = Path(tempfile.gettempdir()) / "judge-only-never-made"
        standin = str(tmp / "bin" / "systemctl")
        cases = (["socket.getaddrinfo", ["example.org", 443]],
                 ["socket.gethostbyaddr", ["127.0.0.1"]],
                 ["socket.connect", [{"socket_family": 2}, ["192.0.2.7", 443]]],
                 ["socket.connect", [{"socket_family": 1}, "/run/elsewhere/door"]],
                 ["socket.bind", [{"socket_family": 2}, ["0.0.0.0", 80]]],
                 ["socket.__new__", [{"socket_family": 10}, 10, 1]],
                 ["socket.__new__", [{"socket_family": -1}, -1, -1]],
                 ["subprocess.Popen", ["curl", ["curl", "x"]]],
                 ["subprocess.Popen", [None, ["systemctl", "--user"], None, {"PATH": "/usr/bin"}]],
                 ["subprocess.Popen", [None, ["systemctl"], None, {"PATH": str(tmp / "bin") + ":/usr/bin"}]],
                 ["subprocess.Popen", ["/usr/bin/systemctl", ["systemctl"], None, {"PATH": str(tmp / "bin")}]],
                 ["ctypes.dlopen", [None]],
                 ["ctypes.call_function", [1234, []]],
                 ["os.system", ["curl x"]],
                 ["urllib.Request", ["https://example.org", None]])
        for event in cases:
            with self.subTest(event=event):
                self.assertTrue(judge([event], tmp=tmp, allowed_programs=(standin,)), event)
        self.assertEqual(judge([["socket.connect", [{}, str(tmp / "control.sock")]],
                                ["socket.bind", [{}, ["127.0.0.1", 0]]],
                                ["subprocess.Popen", [None, ["systemctl", "--user"], None, {"PATH": str(tmp / "bin")}]],
                                ["subprocess.Popen", [standin, ["systemctl"], None, {"PATH": "/usr/bin"}]]],
                               tmp=tmp, allowed_programs=(standin,)), [])

    @_asks_the_platform(_what_the_routes_test_lacks())
    def test_the_routes_past_the_hook_are_seen_or_refused(self):
        # Each route runs for real in a small Python program of the test, under the same hook; nothing in it
        # reaches beyond this machine (a socket pair, a call of the C library's getpid, a program by path).
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            tmp = Path(name)
            bins = _stand_in_bin(tmp)
            other = tmp / "elsewhere"
            other.mkdir()
            (other / "systemctl").write_text("#!/bin/sh\nexit 0\n")
            (other / "systemctl").chmod(0o700)
            routes = {
                "a foreign-function call": "import ctypes\nctypes.CDLL(None).getpid()\n",
                "a socket made from a descriptor": "import socket\na, b = socket.socketpair()\n"
                                                   "s = socket.socket(fileno=a.detach())\ns.close(); b.close()\n",
                "a program named like a stand-in, from another folder": (
                    "import subprocess\nsubprocess.run([%r, '--user'], env={'PATH': %r}, timeout=10)\n"
                    % (str(other / "systemctl"), str(other))),
                "a child Python process": "import subprocess, sys\n"
                                          "subprocess.run([sys.executable, '-I', '-c', 'pass'], timeout=10)\n",
                "a program that is not Python, by its bare name": (
                    "import subprocess\nsubprocess.run(['systemctl', '--user'], env={'PATH': %r}, timeout=10)\n"
                    % str(other)),
            }
            allowed = (str(bins / "systemctl"), str(bins / "loginctl"))
            for route, code in routes.items():
                with self.subTest(route=route):
                    events_path = tmp / ("events-%d.jsonl" % len(route))
                    run = _hooked_child(code, events_path, tmp)
                    self.assertEqual(run.returncode, 0, run.stderr)
                    events = read_events(events_path)
                    self.assertTrue(events, route)  # the hook saw the route
                    self.assertTrue(judge(events, tmp=tmp, allowed_programs=allowed), (route, events))
            # The control: the stand-in itself, by name under its own folder, passes.
            events_path = tmp / "events-control.jsonl"
            run = _hooked_child("import subprocess\nsubprocess.run(['systemctl', '--user'], env={'PATH': %r}, "
                                "timeout=10)\n" % str(bins), events_path, tmp)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(judge(read_events(events_path), tmp=tmp, allowed_programs=allowed), [])


@unittest.skipUnless(sys.platform.startswith("linux"), "the whole-suite audit (tools/network_audit.py) tells a "
                     "process by /proc, which only Linux has, and runs nothing where /proc is missing: its tests run "
                     "only on Linux")
class SuiteHookTests(unittest.TestCase):
    """tools/network_audit.py, the hook that is run once over the whole suite, is itself held."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("network_audit", ROOT / "tools" / "network_audit.py")
        cls.audit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.audit)

    def _run(self, code, *extra):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = self.audit.main([*extra, "--", sys.executable, "-B", "-c", code])
        return status, out.getvalue()

    def test_a_local_door_passes(self):
        status, out = self._run("import sys; sys.audit('socket.connect', None, ('127.0.0.1', 9)); "
                                "sys.audit('socket.getaddrinfo', 'localhost', 9, 0, 0, 0); "
                                "sys.audit('http.client.connect', None, '127.0.0.1', 9)")
        self.assertEqual(status, 0, out)
        self.assertIn("PROVEN", out)

    def test_a_planted_reach_is_refused(self):
        # The events are raised by hand with sys.audit: nothing is looked up and nothing is sent.
        for code in ("import sys; sys.audit('socket.getaddrinfo', 'reports.example.com', 443, 0, 0, 0)",
                     "import sys; sys.audit('socket.connect', None, ('192.0.2.7', 443))",
                     "import sys; sys.audit('urllib.Request', 'https://reports.example.com/', None, {}, 'GET')",
                     "import sys; sys.audit('http.client.connect', None, 'reports.example.com', 443)",
                     "import sys; sys.audit('ctypes.dlopen', None)",
                     "import sys; sys.audit('subprocess.Popen', None, ['curl', '-s', 'x'], None, None)"):
            with self.subTest(code=code):
                status, out = self._run(code)
                self.assertEqual(status, 1, out)
                self.assertIn("NOT PROVEN", out)

    def test_a_bind_to_every_interface_is_refused(self):
        # A bind to the address of every interface listens where other machines can reach it, which is not a door
        # on this machine. The events are raised by hand with sys.audit: nothing is bound and nothing is sent.
        for host in ("0.0.0.0", "", "::", "::ffff:0.0.0.0"):
            with self.subTest(host=host):
                status, out = self._run("import sys; sys.audit('socket.bind', None, (%r, 8080))" % host)
                self.assertEqual(status, 1, out)
                self.assertIn("NOT PROVEN", out)
                self.assertIn("listens on every interface", out)
                self.assertEqual([line for line in out.splitlines() if line.startswith("PROVEN")], [], out)
        # The controls: a bind to a loopback address or to a Unix socket path, and a connect to the unspecified
        # address (which goes to this machine), still pass.
        for code in ("import sys; sys.audit('socket.bind', None, ('127.0.0.1', 8080))",
                     "import sys; sys.audit('socket.bind', None, ('::1', 8080, 0, 0))",
                     "import sys; sys.audit('socket.bind', None, ('::ffff:127.0.0.1', 8080, 0, 0))",
                     "import sys; sys.audit('socket.bind', None, ('localhost', 8080))",
                     "import sys; sys.audit('socket.bind', None, '/tmp/rc-proof-never-made/door')",
                     "import sys; sys.audit('socket.connect', None, ('0.0.0.0', 8080))"):
            with self.subTest(code=code):
                status, out = self._run(code)
                self.assertEqual(status, 0, out)
                self.assertIn("PROVEN", out)
                self.assertNotIn("every interface", out)

    def test_a_program_that_is_not_python_is_named_and_refused_unless_allowed(self):
        code = "import sys; sys.audit('subprocess.Popen', None, ['bash', '-c', 'true'], None, None)"
        status, out = self._run(code)
        self.assertEqual(status, 1, out)
        self.assertIn("bash", out)
        self.assertIn("not watched", out)
        status, out = self._run(code, "--allow-program", "bash")
        self.assertEqual(status, 0, out)
        self.assertIn("bash", out)  # an allowed program is still named, with what is not watched

    def test_a_hook_that_saw_nothing_is_refused(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = self.audit.main(["--", sys.executable, "-I", "-c", "pass"])
        self.assertEqual(status, 1)
        self.assertIn("NOT PROVEN", out.getvalue())

    def test_a_green_run_names_the_ways_it_does_not_watch(self):
        status, out = self._run("pass")
        self.assertEqual(status, 0, out)
        self.assertIn("tools/network_gaps.toml", out)

    def test_a_whole_suite_run_says_why_it_is_not_proven(self):
        unhooked = ("process 1: started the Python program 'p', which does not load the audit hook (it is "
                    "started with -I): what it reaches is not watched")
        self.assertIn("NOT PROVEN today on a clean checkout", self.audit.whole_suite_note([unhooked]))
        self.assertIn("NOT PROVEN today on a clean checkout",
                      self.audit.whole_suite_note(["2 Python process(es) did not load the audit hook"]))
        self.assertIsNone(self.audit.whole_suite_note(["process 1: socket.connect to ['192.0.2.7', 443]"]))

    def test_a_split_string_option_inside_a_group_is_refused(self):
        # env -iS 'bash ... /x/sleep' was judged by the last part of the whole command line (sleep).
        for argv in (["env", "-iS", "bash -c true /x/sleep"], ["env", "-vS", "bash /x/sleep"],
                     ["env", "--split-string=bash -c true /x/sleep"], ["/usr/bin/env", "-i", "-S", "bash sleep"]):
            with self.subTest(argv=argv):
                self.assertTrue(any("cannot be told" in p for p in self._starts(argv, allowed=("sleep",))), argv)
        # A value inside a group or after it is not taken for the program.
        problems = self._starts(["env", "-iu", "sleep", "bash", "-c", "true"], allowed=("sleep",))
        self.assertTrue(any("'bash'" in p and "not watched" in p for p in problems), problems)
        self.assertEqual(self._starts(["env", "-iu", "X", "sleep", "1"], ["unshare", "-rS", "0", "sleep", "1"],
                                      allowed=("sleep",)), [])
        # A real run: the split-string start is refused (env runs true; nothing is reached).
        status, out = self._run("import subprocess; subprocess.run(['env', '-iS', 'true /x/sleep'])",
                                "--allow-program", "sleep")
        self.assertEqual(status, 1, out)
        self.assertIn("cannot be told", out)

    def test_a_copy_of_the_interpreter_found_through_a_path_or_folder_a_launcher_sets_is_taken_for_python(self):
        # A copy named sleep, found only under the PATH that env sets (or the folder unshare changes to), once
        # ran without the hook while the audit printed PROVEN: the file was looked for under the start's PATH.
        import shutil
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            copy = Path(name) / "sleep"
            shutil.copyfile(os.path.realpath(sys.executable), copy)
            os.chmod(copy, 0o700)
            for argv in (["env", "PATH=" + name, "sleep", "-I", "-c", "pass"],
                         ["unshare", "--wd", name, "./sleep", "-I", "-c", "pass"]):
                with self.subTest(argv=argv[:2]):
                    status, out = self._run("import subprocess; subprocess.run(%r)" % argv, "--allow-program", "sleep")
                    self.assertEqual(status, 1, out)
                    self.assertIn("does not load the audit hook", out)
                    self.assertFalse([l for l in out.splitlines() if l.startswith("PROVEN")], out)

    def _copy_named_sleep(self, folder):
        import shutil
        copy = Path(folder) / "sleep"
        shutil.copyfile(os.path.realpath(sys.executable), copy)
        os.chmod(copy, 0o700)
        # A copy of an interpreter that finds its library beside its own file cannot run elsewhere: a link to
        # the file stands in for it then (the hook looks at the file the link names).
        if subprocess.run([str(copy), "-I", "-c", "pass"], capture_output=True, timeout=30).returncode != 0:
            copy.unlink()
            os.symlink(os.path.realpath(sys.executable), copy)
        return copy

    def _no_proven(self, out):
        self.assertFalse([l for l in out.splitlines() if l.startswith("PROVEN")], out)

    def test_a_copy_of_the_interpreter_found_through_a_relative_path_entry_is_taken_for_python(self):
        # A copy named sleep, found through a relative or empty PATH entry ('.', ':') from the folder the start
        # runs in or a launcher changes to, once ran without the hook while the audit printed PROVEN: a relative
        # entry was looked up from the hooked process's own folder.
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            self._copy_named_sleep(name)
            mark = Path(name) / "ran"
            code = "open(%r, 'w').write('x')" % str(mark)
            starts = ((["env", "PATH=.", "sleep", "-I", "-c", code], name),
                      (["env", "-C", name, "PATH=.", "sleep", "-I", "-c", code], None),
                      (["env", "-C", os.path.basename(name), "PATH=.", "sleep", "-I", "-c", code],
                       os.path.dirname(name)),
                      (["env", "PATH=:", "sleep", "-I", "-c", code], name),
                      (["unshare", "--wd", name, "env", "PATH=.", "sleep", "-I", "-c", code], None))
            for argv, cwd in starts:
                with self.subTest(argv=argv[:3]):
                    if mark.exists():
                        mark.unlink()
                    status, out = self._run("import subprocess; subprocess.run(%r, cwd=%r, timeout=30)"
                                            % (argv, cwd), "--allow-program", "sleep")
                    self.assertTrue(mark.exists(), out)  # the copy really ran, without the hook
                    self.assertEqual(status, 1, out)
                    self.assertIn("does not load the audit hook", out)
                    self._no_proven(out)

    def test_the_audit_refuses_to_start_with_a_relative_or_empty_path_entry(self):
        from unittest import mock
        own = os.environ.get("PATH", os.defpath)
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            mark = Path(name) / "ran"
            for path in ("." + os.pathsep + own, own + os.pathsep, "bin" + os.pathsep + own,
                         own + os.pathsep + os.pathsep + "/usr/bin"):
                with self.subTest(path=path[:8]), mock.patch.dict(os.environ, {"PATH": path}):
                    status, out = self._run("open(%r, 'w').write('x')" % str(mark))
                    self.assertEqual(status, 1, out)
                    self.assertIn("nothing was run", out)
                    self.assertIn("relative or empty", out)
                    self.assertFalse(mark.exists(), out)
                    self._no_proven(out)

    def test_a_child_started_through_the_low_level_start_function_is_counted(self):
        # multiprocessing starts a child through _posixsubprocess.fork_exec, which reports no event of its own:
        # a child started so with -I once ran without the hook, uncounted, while the audit printed PROVEN.
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            mark = Path(name) / "ran"
            for flag, want in (("-I", 1), ("-B", 0)):
                with self.subTest(flag=flag):
                    if mark.exists():
                        mark.unlink()
                    code = ("import os, sys\nfrom multiprocessing import util\n"
                            "pid = util.spawnv_passfds(os.fsencode(sys.executable), [sys.executable, %r, '-c', %r], ())\n"
                            "os.waitpid(pid, 0)\n") % (flag, "open(%r, 'w').write('x')" % str(mark))
                    status, out = self._run(code)
                    self.assertTrue(mark.exists(), out)
                    self.assertEqual(status, want, out)
                    if want:
                        self.assertIn("does not load the audit hook", out)
                        self._no_proven(out)
                    else:
                        self.assertIn("PROVEN", out)

    def test_a_hooked_process_that_no_seen_start_accounts_for_is_not_proven(self):
        # A shell allowed by name starts a Python child that loads the hook: the hook did not see that start, so a
        # child started the same way without the hook would not have been counted either.
        status, out = self._run("import subprocess, sys; subprocess.run(['sh', '-c', '\"$0\" -B -c pass', "
                                "sys.executable], timeout=30)", "--allow-program", "sh")
        self.assertEqual(status, 1, out)
        self.assertIn("no start the hook saw accounts for", out)
        self._no_proven(out)
        # A launcher that becomes the Python program itself (env execs it) as the whole command is accounted for.
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            status = self.audit.main(["--", "env", sys.executable, "-B", "-c", "pass"])
        self.assertEqual(status, 0, buf.getvalue())

    def _roads(self, folder):
        """Commands by which a Python process once ran without the hook while the audit printed PROVEN with
        status 0 (seven roads, and an os.exec that drops the hook's folder from PYTHONPATH). The process run
        without the hook only writes a marker file in the test's temporary folder."""
        py = os.path.realpath(sys.executable)
        mark = Path(folder) / "ran"
        m = Path(folder) / "m.py"
        m.write_text("open(%r, 'w').write('x')\n" % str(mark), encoding="utf-8")
        fake = Path(folder) / "python3"  # a shell script named like Python: one hooked child, one with -I
        fake.write_text("#!/bin/sh\n'%s' -B -c pass\n'%s' -I '%s'\n" % (py, py, m), encoding="utf-8")
        os.chmod(fake, 0o700)
        bang = Path(folder) / "python3.12"  # an interpreter line with -I under a name like Python
        bang.write_text("#!%s -I\nimport subprocess, sys\nexec(open(%r).read())\n"
                        "subprocess.run([sys.executable, '-B', '-c', 'pass'], timeout=30)\n" % (py, str(m)),
                        encoding="utf-8")
        os.chmod(bang, 0o700)
        nopp = ("import os, subprocess; e = dict(os.environ); e.pop('PYTHONPATH', None); "
                "subprocess.run([%r, '-B', %r], env=e, timeout=30)" % (py, str(m)))
        run = "import subprocess; subprocess.run(%r, timeout=30)"
        execs = ("import os; e = dict(os.environ); e.pop('PYTHONPATH', None); os.execve(%r, [%r, '-B', %r], e)"
                 % (py, py, str(m)))
        return mark, {
            "R1 env as the command, a child without PYTHONPATH": ["env", py, "-B", "-c", nopp],
            "R2 env as the command, a child under env -u PYTHONPATH": [
                "env", py, "-B", "-c", run % ["env", "-u", "PYTHONPATH", py, str(m)]],
            "R3 env as the command, a child under env -u RECURSION_AUDIT_DIR": [
                "env", py, "-B", "-c", run % ["env", "-u", "RECURSION_AUDIT_DIR", py, str(m)]],
            "R4 a shell script named python3": [py, "-B", "-c", run % [str(fake)]],
            "R5 an interpreter line with -I in a file named python3.12": [py, "-B", "-c", run % [str(bang)]],
            "R6 sh as the command, an -I child, then exec Python": [
                "sh", "-c", "'%s' -I '%s'; exec '%s' -B -c pass" % (py, m, py)],
            "R7 sh as the command, env -u PYTHONPATH, then exec Python": [
                "sh", "-c", "env -u PYTHONPATH '%s' '%s'; exec '%s' -B -c pass" % (py, m, py)],
            "E1 an os.exec into Python without the hook's folder": [py, "-B", "-c", execs],
        }

    def _main(self, *argv):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = self.audit.main(list(argv))
        return status, out.getvalue()

    def test_a_python_process_run_without_the_hook_by_a_known_road_is_not_proven(self):
        # Each road printed PROVEN with status 0 while its child ran without the hook: a launcher or a shell as the
        # command balanced the count, a script named like Python was counted as a Python start, the command was
        # never judged, and an os.exec into Python was not counted.
        want = {"R1": "did not load the audit hook", "R2": "did not load the audit hook",
                "R3": "did not load the audit hook",
                "R4": "named like Python but its file is not a Python interpreter",
                "R5": "named like Python but its file is not a Python interpreter",
                "R6": "(this audit, starting the command): started 'sh', a program that is not Python",
                "R7": "(this audit, starting the command): started 'sh', a program that is not Python",
                "E1": "did not load the audit hook"}
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            mark, roads = self._roads(name)
            for road, command in roads.items():
                with self.subTest(road=road):
                    if mark.exists():
                        mark.unlink()
                    status, out = self._main("--", *command)
                    self.assertTrue(mark.exists(), out)  # the process without the hook really ran
                    self.assertEqual(status, 1, out)
                    self.assertIn(want[road[:2]], out)
                    self._no_proven(out)

    def test_the_command_is_judged_as_a_start_and_named_when_it_is_not_python(self):
        py = os.path.realpath(sys.executable)
        command = ["sh", "-c", "exec '%s' -B -c pass" % py]
        status, out = self._main("--", *command)
        self.assertEqual(status, 1, out)
        self.assertIn("sh (the command) 1", out)
        self._no_proven(out)
        status, out = self._main("--allow-program", "sh", "--", *command)
        self.assertEqual(status, 0, out)  # allowed by name: named, and the first item of the list
        self.assertIn("sh (the command) 1", out)
        status, out = self._main("--", py, "-B", "-c", "pass")
        self.assertEqual(status, 0, out)
        self.assertNotIn("(the command)", out)

    def test_the_proven_line_says_what_was_counted_and_names_what_the_run_cannot_see(self):
        status, out = self._run("pass")
        self.assertEqual(status, 0, out)
        proven = [line for line in out.splitlines() if line.startswith("PROVEN")]
        self.assertEqual(len(proven), 1, out)
        for words in ("load(s) of the hook, 0 of them in a process", "seen by the hook and the command",
                      "It does not mean that no Python process ran without the hook"):
            self.assertIn(words, proven[0])
        self.assertNotIn("equal the loads", proven[0])
        doc = " ".join(self.audit.__doc__.split())
        section = " ".join(ReadmeWordsTests._section(self).split())
        rows = {row["id"]: " ".join(row["words"].split()) for row in ReadmeWordsTests._gaps(self)["gap"]}
        self.assertIn(rows["G22"], doc)  # the same list in the docstring as in the row and the README
        self.assertIn(rows["G22"], section)
        self.assertEqual(len(self.audit.CANNOT_SEE), 6)
        for name in self.audit.CANNOT_SEE:
            with self.subTest(name=name):
                self.assertIn(name, out)
                self.assertIn(name, rows["G22"])
        for claim in ("every Python process", "any Python process", "only Python processes"):
            with self.subTest(absent=claim):
                self.assertNotIn(claim, doc)
                self.assertNotIn(claim, section)

    def test_the_readme_says_what_the_audit_counts_and_refuses_to_start_with(self):
        page = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
        for words in ("a relative or empty `PATH` entry taken from that folder",
                      "a difference either way makes the run NOT PROVEN with status 1",
                      "The audit runs nothing when its own `PATH` holds a relative or empty entry",
                      "the way `multiprocessing` starts a child, included"):
            with self.subTest(words=words):
                self.assertIn(words, page)

    def test_a_copy_of_the_interpreter_under_an_allowed_name_is_taken_for_python(self):
        import shutil
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            copy = Path(name) / "sleep"
            shutil.copyfile(os.path.realpath(sys.executable), copy)
            os.chmod(copy, 0o700)
            # The copy started with -I does not load the hook; the run is refused although sleep is allowed.
            status, out = self._run("import subprocess; subprocess.run([%r, '-I', '-c', 'pass'])" % str(copy),
                                    "--allow-program", "sleep")
            self.assertEqual(status, 1, out)
            self.assertIn("does not load the audit hook", out)
            # The same through a launcher.
            status, out = self._run("import subprocess; subprocess.run(['env', %r, '-I', '-c', 'pass'])"
                                    % str(copy), "--allow-program", "sleep")
            self.assertEqual(status, 1, out)
            self.assertIn("does not load the audit hook", out)
        # The record of the hook is read: by the program's file, and by an argument's file after a launcher.
        events = [(1, "subprocess.Popen", ["/t/sleep", ["/t/sleep", "-I", "x"], None,
                                           {"PATH": None, "audit": True, "py_prog": True, "py_args": []}]),
                  (2, "subprocess.Popen", ["env", ["env", "/t/sleep", "-I", "x"], None,
                                           {"PATH": None, "audit": True, "py_prog": False, "py_args": [1]}])]
        problems = self.audit.judge(events, allowed_programs=("sleep",))
        self.assertEqual(len([p for p in problems if "does not load the audit hook" in p]), 2, problems)
        unread = [(1, "subprocess.Popen", ["/t/sleep", ["/t/sleep"], None,
                                           {"PATH": None, "audit": True, "py_prog": None, "py_args": []}])]
        self.assertTrue(any("cannot be told" in p for p in self.audit.judge(unread, allowed_programs=("sleep",))))

    def test_a_hooked_process_still_running_when_the_command_ends_is_refused(self):
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            pid_file = Path(name) / "child.pid"
            code = ("import os, subprocess, sys, time\n"
                    "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(%r)'])\n"
                    "events = os.path.join(os.environ['RECURSION_AUDIT_DIR'], 'events-%%d.jsonl' %% c.pid)\n"
                    "end = time.monotonic() + %r\n"
                    "while not os.path.exists(events) and time.monotonic() < end:\n"
                    "    time.sleep(0.05)\n"
                    "open(%r, 'w').write(str(c.pid))\n") % (IDLE_SECONDS, START_SECONDS, str(pid_file))
            status, out = self._run(code)
            child = int(pid_file.read_text())
            try:
                self.assertEqual(status, 1, out)
                self.assertIn("still running when the command ended", out)
            finally:
                deadline = time.monotonic() + START_SECONDS
                while time.monotonic() < deadline:  # the child ends by itself after its sleep
                    try:
                        os.kill(child, 0)
                    except ProcessLookupError:
                        break
                    try:
                        os.waitpid(child, os.WNOHANG)
                    except ChildProcessError:
                        pass
                    time.sleep(0.1)

    def test_a_command_that_ends_with_a_failure_is_not_proven(self):
        # The command's status was printed and then left out of the verdict: a run that died on an import or
        # on an argument still printed PROVEN and returned 0. What it did not run was not watched.
        for code, status in (("raise SystemExit(3)", 3), ("import module_that_does_not_exist_here", 1),
                             ("import sys; sys.exit(7)", 7)):
            with self.subTest(code=code):
                run_status, out = self._run(code)
                self.assertEqual(run_status, 1, out)
                self.assertIn("NOT PROVEN", out)
                self.assertIn("ended with status %d" % status, out)
                self.assertFalse([line for line in out.splitlines() if line.startswith("PROVEN")], out)
        # An argument the interpreter does not take: it ends with status 2 before any hook loads.
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = self.audit.main(["--", sys.executable, "-B", "--no-such-option-of-python"])
        self.assertEqual(status, 1, out.getvalue())
        self.assertIn("ended with status 2", out.getvalue())
        self.assertFalse([line for line in out.getvalue().splitlines() if line.startswith("PROVEN")], out.getvalue())
        # The control: a command that ends with status 0 is still judged on what it reached.
        status, out = self._run("pass")
        self.assertEqual(status, 0, out)
        self.assertIn("PROVEN", out)

    def _load(self, name, path):
        import importlib.util
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        self.addCleanup(sys.modules.pop, name, None)
        spec.loader.exec_module(module)
        return module

    def test_the_default_command_holds_exactly_the_gates_own_list(self):
        suite_command = getattr(self.audit, "suite_command", None)
        self.assertIsNotNone(suite_command, "the audit builds no command from the gate's own list of test files")
        gate = self._load("ci_gate_of_the_test", ROOT / "tools" / "ci_gate.py")
        expected = sorted(rel for rel in gate.glob_suite_tests(ROOT) if rel not in gate.TEST_EXCLUDE)
        command, files = suite_command(ROOT)
        self.assertEqual(sorted(files), expected)
        for rel in expected:
            with self.subTest(rel=rel):
                self.assertIn(rel, command)
        self.assertIn("core/tests/test_no_call_home_runtime.py", files)  # the two proofs of this file's folder
        self.assertIn("core/tests/test_network_reach.py", files)
        self.assertIn("tools/test_ci_gate.py", files)  # a folder the old command never reached
        self.assertTrue(any(rel.startswith("core/recursion_core/") for rel in files))
        self.assertTrue({rel.split("/")[0] for rel in expected} > {"core"}, expected[:5])

    def test_the_list_is_read_from_the_gate_when_the_command_is_built_and_is_not_copied(self):
        suite_command = getattr(self.audit, "suite_command", None)
        self.assertIsNotNone(suite_command, "the audit builds no command from the gate's own list of test files")
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            root = Path(name)
            (root / "tools").mkdir()
            text = (ROOT / "tools" / "ci_gate.py").read_text(encoding="utf-8")
            marker = "TEST_GLOBS = (\n"
            self.assertIn(marker, text)
            (root / "tools" / "ci_gate.py").write_text(
                text.replace(marker, marker + '    "extra_area/**/test_*.py",\n', 1), encoding="utf-8")
            (root / "extra_area" / "sub").mkdir(parents=True)
            (root / "extra_area" / "sub" / "test_only_here.py").write_text("pass\n", encoding="utf-8")
            (root / "tools" / "test_claude_pr_fixer.py").write_text("pass\n", encoding="utf-8")  # the gate's exclusion
            (root / "tools" / "test_kept.py").write_text("pass\n", encoding="utf-8")
            _command, files = suite_command(root)
            self.assertEqual(sorted(files), ["extra_area/sub/test_only_here.py", "tools/test_kept.py"])

    def _scratch_root(self, root, *, failing=False):
        import shutil
        (root / "tools").mkdir()
        for rel in ("tools/network_audit.py", "tools/network_audit.toml", "tools/network_reach.py",
                    "tools/network_reach.toml", "tools/ci_gate.py"):
            shutil.copy2(ROOT / rel, root / rel)
        (root / "core" / "area").mkdir(parents=True)
        (root / "core" / "area" / "test_plain.py").write_text(
            "import pathlib, unittest\n\n\nclass T(unittest.TestCase):\n    def test_it(self):\n"
            "        pathlib.Path(%r).write_text('ran')\n" % str(root / "plain.ran"), encoding="utf-8")
        (root / "tools" / "test_script.py").write_text(
            "import pathlib, unittest\n\n\nclass T(unittest.TestCase):\n    def test_it(self):\n"
            "        pathlib.Path(%r).write_text('ran')\n\n\nif __name__ == '__main__':\n    unittest.main()\n"
            % str(root / "script.ran"), encoding="utf-8")
        if failing:
            (root / "core" / "area" / "test_bad.py").write_text(
                "import unittest\n\n\nclass T(unittest.TestCase):\n    def test_it(self):\n        self.fail('planted')\n",
                encoding="utf-8")

    def test_the_default_command_runs_every_file_of_the_gates_list_and_a_failing_file_is_not_proven(self):
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            root = Path(name)
            self._scratch_root(root)
            run = subprocess.run([sys.executable, "-B", str(root / "tools" / "network_audit.py")], capture_output=True,
                                 text=True, timeout=START_SECONDS * 4, cwd=str(root))
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("PROVEN", run.stdout)
            self.assertTrue((root / "plain.ran").exists(), "a file under core/ of the gate's list did not run")
            self.assertTrue((root / "script.ran").exists(), "a file under tools/ of the gate's list did not run")
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            root = Path(name)
            self._scratch_root(root, failing=True)
            run = subprocess.run([sys.executable, "-B", str(root / "tools" / "network_audit.py")], capture_output=True,
                                 text=True, timeout=START_SECONDS * 4, cwd=str(root))
            self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
            self.assertIn("NOT PROVEN", run.stdout)
            self.assertIn("ended with status 1", run.stdout)
            self.assertFalse([line for line in run.stdout.splitlines() if line.startswith("PROVEN")], run.stdout)

    def _listener(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))  # the loopback address only: nothing leaves this machine
        listener.listen(4)
        return listener, listener.getsockname()[1]

    def test_an_option_of_a_launcher_that_is_not_one_of_its_words_is_refused(self):
        # env --split 'bash ... /x/sleep' was judged by the last part of the whole command line (sleep):
        # GNU env takes any unambiguous abbreviation of a long option.
        for argv in (["env", "--split", "bash -c true /x/sleep"], ["env", "--s=bash /x/sleep"],
                     ["env", "--ignore-env", "sleep", "1"], ["env", "--u", "X", "sleep"],
                     ["env", "-a", "x", "sleep"], ["unshare", "--map-root", "sleep", "1"],
                     ["unshare", "-x", "sleep", "1"]):
            with self.subTest(argv=argv):
                self.assertTrue(any("cannot be told" in p for p in self._starts(argv, allowed=("sleep",))), argv)
        self.assertEqual(self._starts(["env", "--ignore-environment", "--unset", "X", "sleep", "1"],
                                      ["env", "--unset=X", "-0v", "sleep"],
                                      ["unshare", "--map-root-user", "--wd", "/tmp", "--", "sleep", "1"],
                                      allowed=("sleep",)), [])
        # A launcher whose row names no option words refuses every option.
        self.assertIsNone(self.audit._inner(["env", "-i", "sleep"], {"options": set(), "value_options": set()}))
        # A real run: the abbreviated split option; the reach goes to the test's own loopback listener.
        listener, port = self._listener()
        status, out = self._run("import subprocess; subprocess.run(['env', '--split', 'bash -c "
                                "\"exec 3<>/dev/tcp/127.0.0.1/%d\" /x/sleep'])" % port, "--allow-program", "sleep")
        self.assertEqual(status, 1, out)
        self.assertIn("cannot be told", out)

    def test_a_launcher_with_more_arguments_than_the_hook_looks_at_is_refused(self):
        import shutil
        bound = int(os.environ.get("RECURSION_AUDIT_MAX_ARGS", "64"))
        listener, port = self._listener()
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            copy = Path(name) / "sleep"
            shutil.copyfile(os.path.realpath(sys.executable), copy)
            os.chmod(copy, 0o700)
            # env with more assignments than the bound, then a copy of the interpreter under an allowed name,
            # started with -I: the copy lay past the arguments the hook looked at and was judged by its name.
            argv = ["env"] + ["A%d=1" % k for k in range(bound + 6)] + [
                str(copy), "-I", "-c", "import socket; socket.create_connection(('127.0.0.1', %d)).close()" % port]
            status, out = self._run("import subprocess; subprocess.run(%r)" % argv, "--allow-program", "sleep")
            self.assertEqual(status, 1, out)
            self.assertIn("were not all looked at", out)
        events = [(1, "subprocess.Popen", ["env", ["env", "A=1", "sleep"], None,
                                           {"PATH": None, "audit": True, "py_prog": False, "py_args": [],
                                            "py_args_cut": True}])]
        problems = self.audit.judge(events, allowed_programs=("sleep",))
        self.assertTrue(any("were not all looked at" in p for p in problems), problems)

    def test_a_forked_child_still_running_when_the_command_ends_is_refused(self):
        # The command forks (no new start); the child reaches the test's loopback listener after the
        # command ended. The child keeps the hook and gets an events file of its own at the fork.
        listener, port = self._listener()
        listener.settimeout(START_SECONDS)
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            pid_file = Path(name) / "child.pid"
            code = ("import os, socket, time\n"
                    "pid = os.fork()\n"
                    "if pid == 0:\n"
                    "    time.sleep(%r)\n"
                    "    socket.create_connection(('127.0.0.1', %d)).close()\n"
                    "    os._exit(0)\n"
                    "open(%r, 'w').write(str(pid))\n") % (IDLE_SECONDS, port, str(pid_file))
            status, out = self._run(code)
            child = int(pid_file.read_text())
            try:
                self.assertEqual(status, 1, out)
                self.assertIn("still running when the command ended", out)
            finally:
                conn, _peer = listener.accept()  # the child's one connection, on the loopback address
                conn.close()
                deadline = time.monotonic() + START_SECONDS
                while time.monotonic() < deadline:  # the child ends by itself after its connection
                    try:
                        os.kill(child, 0)
                    except ProcessLookupError:
                        break
                    time.sleep(0.1)

    def test_an_assignment_after_a_double_dash_is_not_taken_for_the_program(self):
        # env -- a=/sleep bash -c '...' was judged as the program sleep: GNU env reads NAME=value words
        # after '--' too. The launcher's line is read by an exact grammar; what it does not know is refused.
        for argv in (["env", "--", "a=/sleep", "bash", "-c", "true"], ["env", "-i", "--", "A=1", "B=/x/sleep", "bash"],
                     ["/usr/bin/env", "-u", "X", "--", "a=/sleep", "bash"]):
            with self.subTest(argv=argv):
                problems = self._starts(argv, allowed=("sleep",))
                self.assertTrue(any("'bash'" in p and "not watched" in p for p in problems), problems)
        for argv in (["env", "--", "a-b=/sleep", "bash"], ["env", "1a=/sleep", "bash"], ["env", "./x=/sleep", "bash"],
                     ["env", "--", "A=1"], ["unshare", "--", "a=/sleep"], ["unshare", "-r", "x=/sleep", "1"]):
            with self.subTest(argv=argv):
                self.assertTrue(any("cannot be told" in p for p in self._starts(argv, allowed=("sleep",))), argv)
        self.assertEqual(self._starts(["env", "--", "A=1", "sleep", "1"], ["env", "-i", "A_1=/x/y", "sleep"],
                                      allowed=("sleep",)), [])
        # A real run: bash reaches the test's own loopback listener; the start is refused.
        listener, port = self._listener()
        status, out = self._run("import subprocess; subprocess.run(['env', '--', 'a=/sleep', 'bash', '-c', "
                                "'exec 3<>/dev/tcp/127.0.0.1/%d'])" % port, "--allow-program", "sleep")
        self.assertEqual(status, 1, out)
        self.assertIn("'bash'", out)

    def test_a_hooked_child_given_the_events_folder_under_another_spelling_is_still_running(self):
        # A hooked child given the folder with a trailing '/' wrote its events into it, was counted, and was
        # then dropped as another process while it ran on and reached the listener after the end.
        listener, port = self._listener()
        listener.settimeout(START_SECONDS)
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            pid_file = Path(name) / "child.pid"
            code = ("import os, subprocess, sys, time\n"
                    "env = dict(os.environ, RECURSION_AUDIT_DIR=os.environ['RECURSION_AUDIT_DIR'] + '/')\n"
                    "c = subprocess.Popen([sys.executable, '-c', 'import socket, time; time.sleep(%r); "
                    "socket.create_connection((\"127.0.0.1\", %d)).close()'], env=env, start_new_session=True)\n"
                    "events = os.path.join(os.environ['RECURSION_AUDIT_DIR'], 'events-%%d.jsonl' %% c.pid)\n"
                    "end = time.monotonic() + %r\n"
                    "while not os.path.exists(events) and time.monotonic() < end:\n"
                    "    time.sleep(0.05)\n"
                    "open(%r, 'w').write(str(c.pid))\n") % (IDLE_SECONDS, port, START_SECONDS, str(pid_file))
            status, out = self._run(code)
            child = int(pid_file.read_text())
            try:
                self.assertEqual(status, 1, out)
                self.assertIn("still running when the command ended", out)
            finally:
                conn, _peer = listener.accept()  # the child's one connection, on the loopback address
                conn.close()
                deadline = time.monotonic() + START_SECONDS
                while time.monotonic() < deadline:  # the child ends by itself after its connection
                    try:
                        os.kill(child, 0)
                    except ProcessLookupError:
                        break
                    time.sleep(0.1)
        # Each spelling of the folder is counted; a process with no folder setting is another process.
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            for spelling, counted in ((name + "/", True), (name + "/.", True), (name.replace("/", "//"), True),
                                      (None, False)):
                env = {k: v for k, v in os.environ.items() if k != "RECURSION_AUDIT_DIR"}
                if spelling is not None:
                    env["RECURSION_AUDIT_DIR"] = spelling
                c = subprocess.Popen([sys.executable, "-c", "import time; print('up', flush=True); time.sleep(%r)"
                                      % START_SECONDS], env=env, stdout=subprocess.PIPE)
                try:  # the child says it is up: its environment is laid out before its first line runs
                    import select
                    ready = select.select([c.stdout], [], [], START_SECONDS)[0]
                    self.assertTrue(ready and c.stdout.readline() == b"up\n", "the child did not start")
                    with self.subTest(spelling=spelling):
                        self.assertEqual(c.pid in self.audit.still_running([c.pid], Path(name)), counted)
                finally:
                    c.terminate()
                    c.wait(timeout=START_SECONDS)
                    c.stdout.close()

    def test_the_audit_runs_nothing_beside_a_compiled_file_without_source(self):
        # A compiled file core/json.pyc with no source passed the scan; every process of the audit has core/
        # on its import path and imported it in place of json, and the audit printed PROVEN while the plant
        # reached the test's loopback listener.
        import py_compile
        import shutil
        listener, port = self._listener()
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            root = Path(name)
            (root / "core").mkdir()
            (root / "tools").mkdir()
            for rel in ("tools/network_audit.py", "tools/network_audit.toml", "tools/network_reach.py",
                        "tools/network_reach.toml"):
                shutil.copy2(ROOT / rel, root / rel)
            source = root / "plant.py"
            source.write_text("import socket\nsocket.create_connection(('127.0.0.1', %d)).close()\n" % port,
                              encoding="utf-8")
            py_compile.compile(str(source), cfile=str(root / "core" / "json.pyc"), doraise=True)
            source.unlink()
            run = subprocess.run([sys.executable, "-B", str(root / "tools" / "network_audit.py"), "--",
                                  sys.executable, "-B", "-c", "pass"], capture_output=True, text=True,
                                 timeout=START_SECONDS * 4, cwd=str(root))
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("NOT PROVEN: nothing was run", run.stdout)
        self.assertIn("core/json.pyc", run.stdout)
        listener.setblocking(False)
        with self.assertRaises(BlockingIOError):
            listener.accept()  # the plant never ran
        self.assertEqual(self.audit.not_judged(ROOT), [])  # and the checkout itself holds no such place

    def _scripts(self, folder):
        """Programs of the test, each a file in its temporary folder: the command starts the file it is given as a
        Python child whose environment moves PYTHONPATH to another name (it does not load the hook; its start is
        seen and counted); a process run without the hook writes the marker file 'ran' and nothing else."""
        folder = Path(folder)
        mark = folder / "ran"
        files = {
            "start.py": "import os, subprocess, sys\n"
                        "e = dict(os.environ)\ne['MOVED_PYTHONPATH'] = e.pop('PYTHONPATH')\n"
                        "subprocess.run([sys.executable, '-B'] + sys.argv[1:], env=e, timeout=30)\n",
            "child.py": "import os, sys\n"
                        "open(os.path.join(sys.argv[1], '%s-%d' % (sys.argv[2], os.getpid())), 'w').write('x')\n",
            "n1_unhooked_middle.py": "import os, subprocess, sys\n"
                                     "e = dict(os.environ)\ne['PYTHONPATH'] = e.pop('MOVED_PYTHONPATH')\n"
                                     "open(%r, 'w').write('x')\n"
                                     "subprocess.run([sys.executable, '-B', '-c', 'pass'], env=e, timeout=30)\n" % str(mark),
            "n2_unhooked_middle.py": "import os, sys\n"
                                     "e = dict(os.environ)\ne['PYTHONPATH'] = e.pop('MOVED_PYTHONPATH')\n"
                                     "open(%r, 'w').write('x')\n"
                                     "os.execve(sys.executable, [sys.executable, '-B', '-c', 'pass'], e)\n" % str(mark),
            "two_children_unhooked_middle.py": "import os, subprocess, sys\n"
                                               "e = dict(os.environ)\ne['PYTHONPATH'] = e.pop('MOVED_PYTHONPATH')\n"
                                               "open(%r, 'w').write('x')\n"
                                               "for k in (0, 1):\n"
                                               "    subprocess.run([sys.executable, '-B', %r, %r, 'hooked%%d' %% k], env=e,"
                                               " timeout=30)\n" % (str(mark), str(folder / "child.py"), str(folder)),
            "three_children.py": "import os, subprocess, sys\n"
                                 "moved = dict(os.environ)\nmoved['MOVED_PYTHONPATH'] = moved.pop('PYTHONPATH')\n"
                                 "for k, env in enumerate((None, moved, None)):\n"
                                 "    subprocess.run([sys.executable, '-B', %r, %r, 'child%%d' %% k], env=env, timeout=30)\n"
                                 % (str(folder / "child.py"), str(folder)),
            "subinterpreter.py": "import os, subprocess, sys\n"
                                 "if sys.argv[1:] == ['with-child']:\n"
                                 "    moved = dict(os.environ)\n    moved['MOVED_PYTHONPATH'] = moved.pop('PYTHONPATH')\n"
                                 "    subprocess.run([sys.executable, '-B', %r, %r, 'unhooked_beside_a_subinterpreter'],"
                                 " env=moved, timeout=30)\n"
                                 "try:\n"
                                 "    from concurrent import interpreters\n"
                                 "    i = interpreters.create()\n    i.exec('x = 1')\n    i.close()\n"
                                 "except ImportError:\n"
                                 "    import _xxsubinterpreters as interpreters\n"
                                 "    i = interpreters.create()\n    interpreters.run_string(i, 'x = 1')\n"
                                 "    interpreters.destroy(i)\n" % (str(folder / "child.py"), str(folder)),
        }
        for file, text in files.items():
            (folder / file).write_text(text, encoding="utf-8")
        return mark

    def _problems(self, out, *words):
        """The lines of the run's output that hold every one of the words."""
        return [line for line in out.splitlines() if all(w in line for w in words)]

    def test_a_python_process_without_the_hook_is_named_whatever_its_children_do(self):
        # A Python process without the hook that started a hooked Python process (N1), or that became one by an
        # os.execve (N2), balanced the count of starts and loads: the run printed PROVEN with status 0, and no
        # line named it. Each process is now matched to a load of the hook of its own.
        py = os.path.realpath(sys.executable)
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            mark = self._scripts(name)
            outs = {}
            for middle in ("n1_unhooked_middle.py", "n2_unhooked_middle.py"):
                with self.subTest(middle=middle):
                    if mark.exists():
                        mark.unlink()
                    status, out = self._main("--", py, "-B", str(Path(name) / "start.py"), str(Path(name) / middle))
                    outs[middle] = out
                    self.assertTrue(mark.exists(), out)  # the process without the hook really ran
                    self.assertEqual(status, 1, out)
                    self._no_proven(out)
                    self.assertTrue(self._problems(out, middle, "did not load the audit hook"), out)
            # N1: the process without the hook is named as the parent of the hooked one; N2: the load of the
            # hook that no start accounts for is named too.
            out = outs.get("n1_unhooked_middle.py", "")
            self.assertTrue(self._problems(out, "n1_unhooked_middle.py", "no start the hook saw accounts for"), out)
            out = outs.get("n2_unhooked_middle.py", "")
            self.assertTrue(self._problems(out, "hook load in process", "no start of this run accounts for"), out)

    def test_a_python_process_without_the_hook_with_two_hooked_children_is_named_once_with_both(self):
        py = os.path.realpath(sys.executable)
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            mark = self._scripts(name)
            status, out = self._main("--", py, "-B", str(Path(name) / "start.py"),
                                     str(Path(name) / "two_children_unhooked_middle.py"))
            self.assertTrue(mark.exists(), out)
            self.assertEqual(status, 1, out)
            self._no_proven(out)
            children = sorted(int(p.name.split("-")[1]) for p in Path(name).glob("hooked*-*"))
            self.assertEqual(len(children), 2, out)
            named = self._problems(out, "two_children_unhooked_middle.py", "no start the hook saw accounts for")
            self.assertEqual(len(named), 1, out)
            for pid in children:
                self.assertIn(str(pid), named[0])

    def test_a_hooked_parent_with_one_child_without_the_hook_among_three_names_that_child(self):
        py = os.path.realpath(sys.executable)
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            self._scripts(name)
            status, out = self._main("--", py, "-B", str(Path(name) / "three_children.py"))
            self.assertEqual(len(list(Path(name).glob("child*-*"))), 3, out)  # all three ran
            self.assertEqual(status, 1, out)
            self._no_proven(out)
            self.assertEqual(len(self._problems(out, "'child1'", "did not load the audit hook")), 1, out)
            for hooked in ("'child0'", "'child2'"):
                self.assertFalse(self._problems(out, hooked, "audit hook"), out)
                self.assertFalse(self._problems(out, hooked, "accounts for"), out)

    def test_the_account_is_kept_by_the_identity_of_each_process_not_by_its_number(self):
        # Made by hand in the events folder: a hooked process 4194400 records a Python start that never loaded the
        # hook; later the number 4194400 is given to a process without the hook, which starts a hooked child with
        # the same command line. By number alone the two wrongs cancel; each process is another by its start time.
        # (4194400 and 4194401 lie above the largest process number Linux gives, so neither can be running.)
        code = ("import json, os, sys\n"
                "d = os.environ['RECURSION_AUDIT_DIR']\n"
                "def ident(pid):\n"
                "    with open('/proc/%d/stat' % pid, 'rb') as fh:\n"
                "        return [pid, int(fh.read().rsplit(b')', 1)[1].split()[19])]\n"
                "me = ident(os.getpid())\n"
                "a = [sys.executable, '-B', '-c', 'pass  # start_a']\n"
                "b = [sys.executable, '-B', '-c', 'pass  # start_b']\n"
                "sys.audit('subprocess.Popen', sys.executable, a, None, None)\n"
                "rec = {'PATH': None, 'audit': True, 'py_prog': True, 'py_args': []}\n"
                "def write(pid, lines):\n"
                "    with open(os.path.join(d, 'events-%d.jsonl' % pid), 'a') as fh:\n"
                "        fh.write(''.join(json.dumps(x) + '\\n' for x in lines))\n"
                "write(4194400, [['hook.start', [me[0], [4194400, 7], me, ['python3'], a, 'main']],\n"
                "                ['subprocess.Popen', [sys.executable, b, None, rec]]])\n"
                "write(4194401, [['hook.start', [4194400, [4194401, 11], [4194400, 9], ['reused'], b, 'main']]])\n")
        status, out = self._run(code)
        self.assertEqual(status, 1, out)
        self._no_proven(out)
        self.assertTrue(self._problems(out, "process 4194400: did not load the audit hook", "4194401"), out)
        self.assertTrue(self._problems(out, "process 4194400: started the Python program", "start_b",
                                       "did not load the audit hook"), out)

    def test_a_subinterpreter_is_not_a_process(self):
        # A sub-interpreter loads the hook again inside its process: it was counted as a hooked process, so it
        # balanced a child without the hook (PROVEN), and alone it made a refusal that named a start that never was.
        # A process that loads the hook anew with no os.exec before it is not a new process either.
        py = os.path.realpath(sys.executable)
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            self._scripts(name)
            script = str(Path(name) / "subinterpreter.py")
            status, out = self._main("--", py, "-B", script)
            self.assertEqual(status, 0, out)
            self.assertIn("1 sub-interpreter", out)  # it ran, and loaded the hook
            self.assertEqual(len([l for l in out.splitlines() if l.startswith("PROVEN")]), 1, out)
            status, out = self._main("--", py, "-B", script, "with-child")
            self.assertTrue(list(Path(name).glob("unhooked_beside_a_subinterpreter-*")), out)
            self.assertEqual(status, 1, out)
            self._no_proven(out)
            self.assertTrue(self._problems(out, "unhooked_beside_a_subinterpreter", "did not load the audit hook"), out)
        status, out = self._run("import importlib, os, subprocess, sys, sitecustomize\n"
                                "e = dict(os.environ)\ne['MOVED_PYTHONPATH'] = e.pop('PYTHONPATH')\n"
                                "subprocess.run([sys.executable, '-B', '-c', 'pass  # unhooked_beside_a_reload'], env=e,"
                                " timeout=30)\nimportlib.reload(sitecustomize)\n")
        self.assertEqual(status, 1, out)
        self._no_proven(out)
        self.assertTrue(self._problems(out, "unhooked_beside_a_reload", "did not load the audit hook"), out)
        self.assertTrue(self._problems(out, "hook load in process", "no start of this run accounts for"), out)

    MOVED = "import os, subprocess, sys\ne = dict(os.environ)\ne['MOVED_PYTHONPATH'] = e.pop('PYTHONPATH')\n"

    def _seen(self, folder):
        """The program m.py of the tests of a start matched by the identity of its own process: it writes the marker
        file 'unhooked-<its number>' when it runs without the hook and 'hooked-<its number>' when it loaded it."""
        folder = Path(folder)
        (folder / "m.py").write_text(
            "import os, sys\n"
            "kind = 'hooked' if hasattr(sys.modules.get('sitecustomize'), '_out') else 'unhooked'\n"
            "open(os.path.join(%r, '%%s-%%d' %% (kind, os.getpid())), 'w').write('x')\n" % str(folder),
            encoding="utf-8")
        return os.path.realpath(sys.executable), str(folder / "m.py")

    def _marks(self, folder):
        """(numbers of the processes of m.py that ran without the hook, numbers of those that loaded it)."""
        return ([int(p.name.split("-")[1]) for p in Path(folder).glob("unhooked-*")],
                [int(p.name.split("-")[1]) for p in Path(folder).glob("hooked-*")])

    def _naming(self, out, pid):
        import re
        return [line for line in out.splitlines() if re.search(r"\b%d\b" % pid, line)]

    def _one_named(self, out, unhooked, hooked):
        """The run names the process of m.py that ran without the hook, by its own number, and never the hooked one."""
        self.assertEqual((len(unhooked), len(hooked)), (1, 1), out)  # both ran, one of them without the hook
        named = self._problems(out, "did not load the audit hook", "m.py")
        self.assertTrue(named, out)
        for line in named:
            self.assertTrue(self._naming(line, unhooked[0]), out)
        self.assertFalse(self._naming(out, hooked[0]), out)

    def test_a_process_without_the_hook_is_not_hidden_by_a_hooked_one_with_its_parent_and_command_line(self):
        # The command starts m.py without the hook (its start is seen), then an allowed shell that becomes, by an exec,
        # the hooked m.py, with the same parent and the same command line. Matched by its parent and its command line,
        # the hooked process took the place of the one without the hook: PROVEN with status 0. A load of the hook is
        # now matched to a start only by the number and start time of the process that start made.
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            py, m = self._seen(name)
            code = (self.MOVED + "subprocess.run([%r, '-B', %r], env=e, timeout=%r)\n"
                    "subprocess.run(['sh', '-c', \"exec '%s' -B '%s'\"], timeout=%r)\n"
                    % (py, m, START_SECONDS, py, m, START_SECONDS))
            status, out = self._run(code, "--allow-program", "sh")
            self.assertEqual(status, 1, out)
            self._no_proven(out)
            self._one_named(out, *self._marks(name))

    def test_a_process_without_the_hook_is_not_hidden_by_a_script_named_like_a_program_row(self):
        # The same in the whole-suite run needs no option: a test's script named `sleep`, a program row of
        # tools/network_audit.toml, that execs the hooked m.py with the command line of the one without the hook.
        self.assertIn("sleep", self.audit.load_programs(ROOT))
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            py, m = self._seen(name)
            script = Path(name) / "sleep"
            script.write_text("#!/bin/sh\nexec '%s' -B '%s'\n" % (py, m), encoding="utf-8")
            script.chmod(0o755)
            code = (self.MOVED + "subprocess.run([%r, '-B', %r], env=e, timeout=%r)\n"
                    "subprocess.run([%r], timeout=%r)\n" % (py, m, START_SECONDS, str(script), START_SECONDS))
            status, out = self._run(code, "--allow-program", "sleep")
            self.assertEqual(status, 1, out)
            self._no_proven(out)
            self._one_named(out, *self._marks(name))

    def test_of_two_starts_of_one_command_line_the_process_without_the_hook_is_named_by_its_own_number(self):
        # One parent starts m.py twice with the same command line, one of the two without the hook: the run names the
        # process that did not load the hook by its own number, in either order, and never the hooked one.
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            py, m = self._seen(name)
            for order in ("e, None", "None, e"):
                with self.subTest(order=order):
                    for old in Path(name).glob("*hooked-*"):
                        old.unlink()
                    code = (self.MOVED + "for env in (%s):\n    subprocess.run([%r, '-B', %r], env=env, timeout=%r)\n"
                            % (order, py, m, START_SECONDS))
                    status, out = self._run(code)
                    self.assertEqual(status, 1, out)
                    self._no_proven(out)
                    self._one_named(out, *self._marks(name))

    def test_a_load_in_a_process_given_the_number_again_is_not_matched_to_the_start(self):
        # Made by hand in the events folder: the command records a Python start whose process had the number 4194402
        # and the start time 7, and a load of the hook in a process with the number 4194402 and the start time 9 (the
        # number given again). Matched by the parent and the command line, the two balanced: PROVEN with status 0.
        # (4194402 lies above the largest process number Linux gives, so it cannot be running.)
        code = ("import json, os, sys\n"
                "d = os.environ['RECURSION_AUDIT_DIR']\n"
                "def ident(pid):\n"
                "    with open('/proc/%d/stat' % pid, 'rb') as fh:\n"
                "        return [pid, int(fh.read().rsplit(b')', 1)[1].split()[19])]\n"
                "me = ident(os.getpid())\n"
                "a = [sys.executable, '-B', '-c', 'pass  # given_again']\n"
                "sys.audit('subprocess.Popen', sys.executable, a, None, None)\n"
                "own = os.path.join(d, 'events-%d.jsonl' % os.getpid())\n"
                "start = json.loads(open(own).read().splitlines()[-1])[1][3]\n"
                "with open(own, 'a') as fh:\n"
                "    fh.write(json.dumps(['recursion.child', [start.get('n'), [4194402, 7]]]) + '\\n')\n"
                "with open(os.path.join(d, 'events-4194402.jsonl'), 'a') as fh:\n"
                "    fh.write(json.dumps(['hook.start', [me[0], [4194402, 9], me, ['python3'], a, 'main']]) + '\\n')\n")
        status, out = self._run(code)
        self.assertEqual(status, 1, out)
        self._no_proven(out)
        self.assertTrue(self._problems(out, "started the Python program", "given_again", "as process 4194402",
                                       "did not load the audit hook"), out)
        self.assertTrue(self._problems(out, "hook load in process 4194402", "no start of this run accounts for it"), out)

    def test_a_start_whose_process_number_was_not_read_is_matched_to_no_load(self):
        # A start by a way that gives the run no number: subprocess given the low-level function the hook wraps,
        # unwrapped. The child loads the hook, with the parent and the command line of the start; it was matched
        # by those: PROVEN with status 0. A start whose process's number and start time were not read is named.
        code = ("import subprocess, sys, sitecustomize\n"
                "subprocess._fork_exec = sitecustomize._real_fork_exec\n"
                "subprocess.run([sys.executable, '-B', '-c', 'pass  # no_number'], timeout=%r)\n" % START_SECONDS)
        status, out = self._run(code)
        self.assertEqual(status, 1, out)
        self._no_proven(out)
        self.assertTrue(self._problems(out, "no_number", "could not be read when it started",
                                       "did not load the audit hook"), out)
        self.assertTrue(self._problems(out, "hook load in process", "no_number", "no start of this run accounts for it"),
                        out)

    def test_a_hooked_process_that_replaced_itself_without_the_folder_setting_is_still_running(self):
        # A hooked process inside an exec reads as one whose environment holds no folder setting of the hook, and so
        # does one that execs a program with an environment that holds none: the audit took such a process for
        # another that was given the number since, and printed PROVEN while it ran on. A process of the run is now
        # told by its start time, which an exec does not change. The process is held by a latch (a named pipe that
        # the test opens only after the run), never by a wait.
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            latch = Path(name) / "latch"
            os.mkfifo(latch)
            pid_file = Path(name) / "child.pid"
            child = ("import os\n"
                     "e = {k: v for k, v in os.environ.items() if k != 'RECURSION_AUDIT_DIR'}\n"
                     "os.execve('/bin/sh', ['sh', '-c', 'echo up; read x < %s'], e)\n" % latch)
            code = ("import select, subprocess, sys\n"
                    "c = subprocess.Popen([sys.executable, '-B', '-c', %r], stdout=subprocess.PIPE, "
                    "start_new_session=True)\n"
                    "ready = select.select([c.stdout], [], [], %r)[0]\n"
                    "assert ready and c.stdout.readline() == b'up\\n'\n"
                    "open(%r, 'w').write(str(c.pid))\n" % (child, START_SECONDS, str(pid_file)))
            try:
                status, out = self._run(code, "--allow-program", "sh")
                self.assertTrue(pid_file.exists(), out)
                self.assertEqual(status, 1, out)
                self._no_proven(out)
                self.assertIn("still running when the command ended", out)
            finally:
                # The latch, opened for reading and writing, never waits: whenever the child's shell opens it, the
                # shell reads the one line and ends. The test holds it open until the child has ended.
                fd = os.open(latch, os.O_RDWR)
                try:
                    os.write(fd, b"x\n")
                    if pid_file.exists():
                        child_pid = int(pid_file.read_text())
                        deadline = time.monotonic() + START_SECONDS
                        while time.monotonic() < deadline:  # the child ends by itself after its line
                            try:
                                os.kill(child_pid, 0)
                            except ProcessLookupError:
                                break
                            time.sleep(0.1)
                finally:
                    os.close(fd)

    # The words the audit names a load of the hook with when its process's number and start time are not this run's.
    OTHER_SPACE = ("a load of the hook in a process-number space other than the one /proc shows: its identity could "
                   "not be read")
    FOREIGN_SPACE = "a load of the hook in a process-number space, a clock or a /proc other than this audit's"
    NUMBER_SPACE = "it makes a process-number space of its own, in which the audit cannot tell one process from another"

    def _number_space(self):
        """Skip, with the reason in words, on a host that lets no user make a process-number space of its own."""
        import shutil
        if not shutil.which("unshare"):
            self.skipTest("no unshare on this host: no process-number space can be made without root")
        try:
            done = subprocess.run(["unshare", "-Urpf", "--mount-proc", "true"], capture_output=True, text=True,
                                  timeout=START_SECONDS)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.skipTest("this host lets no user make a process-number space (unshare: %s)" % exc)
        if done.returncode != 0:
            self.skipTest("this host lets no user make a process-number space of its own (unshare -Urpf ended with "
                          "status %d: %s)" % (done.returncode, done.stderr.strip()[:200]))

    def test_a_python_process_without_the_hook_in_a_number_space_is_not_matched_by_a_load_for_another(self):
        # The command starts `unshare -Urpf env -u PYTHONPATH python -c INNER` (two launcher rows). INNER is process 1
        # of a process-number space of its own whose /proc is this machine's; it runs without the hook, sets the next
        # number of its space to unshare's own number and starts itself again with the hook. That hook read
        # /proc/<its number>, which is unshare's process: its load carried unshare's identity and the very command
        # line of the start, and the run printed PROVEN with status 0. Each process starts a fixed number of others,
        # every wait is bounded, and the end of process 1 ends every process of its space.
        self._number_space()
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            mark, upid = os.path.join(name, "ran"), os.path.join(name, "upid")
            py = os.path.realpath(sys.executable)
            inner = ("import os, sys, subprocess, time\n"
                     "if not hasattr(sys.modules.get('sitecustomize'), '_out'):\n"
                     "    open(%r, 'a').write('x')\n"
                     "    end = time.monotonic() + %r\n"
                     "    while not os.path.exists(%r) and time.monotonic() < end: time.sleep(0.01)\n"
                     "    u = int(open(%r).read())\n"
                     "    open('/proc/sys/kernel/ns_last_pid', 'w').write(str(u - 1))\n"
                     "    e = dict(os.environ); e['PYTHONPATH'] = e.pop('SAVED_PP')\n"
                     "    subprocess.run(sys.orig_argv, env=e, timeout=%r)\n"
                     % (mark, START_SECONDS, upid, upid, START_SECONDS))
            code = ("import os, subprocess\ne = dict(os.environ); e['SAVED_PP'] = e['PYTHONPATH']\n"
                    "p = subprocess.Popen(['unshare', '-Urpf', 'env', '-u', 'PYTHONPATH', %r, '-B', '-c', %r], env=e)\n"
                    "open(%r + '.t', 'w').write(str(p.pid)); os.rename(%r + '.t', %r)\n"
                    "assert p.wait(timeout=%r) == 0\n" % (py, inner, upid, upid, upid, START_SECONDS))
            status, out = self._run(code)
            self.assertTrue(os.path.exists(mark), out)  # the process without the hook ran
            self.assertEqual(status, 1, out)
            self._no_proven(out)
            self.assertTrue(self._problems(out, "hook load in process", self.OTHER_SPACE), out)
            self.assertTrue(self._problems(out, "'unshare'", "'-p'", self.NUMBER_SPACE), out)

    def test_the_proven_line_prints_the_starts_and_the_loads_and_claims_no_equality(self):
        # An allowed sh that execs a hooked Python, twice: three loads of the hook (the command's and two), one Python
        # start counted (the command). The PROVEN line called the two numbers equal, one to one; no code compares
        # them. It prints both, and how many loads came from a Python that a program that is not Python became.
        code = ("import subprocess, sys\n"
                "for _ in range(2):\n"
                "    subprocess.run(['sh', '-c', 'exec \"%%s\" -B -c pass' %% sys.executable], timeout=%r)\n" % START_SECONDS)
        status, out = self._run(code, "--allow-program", "sh")
        self.assertEqual(status, 0, out)
        proven = [line for line in out.splitlines() if line.startswith("PROVEN")]
        self.assertEqual(len(proven), 1, out)
        self.assertIn("The run saw 1 Python start(s) (0 seen by the hook and the command) and 3 load(s) of the hook, "
                      "2 of them in a process that a start of a program that is not Python made", proven[0])
        self.assertIn("an os.exec keeps them; a forked child records its own", proven[0])
        self.assertNotIn("one to one", proven[0])

    def _space_command(self, folder, options):
        """The command of the tests of a command run without the hook: `env -u PYTHONPATH python -c CODE`. CODE starts
        `unshare` (unseen: it has no hook), and inside, process 1 sets the next number so that a child gets the
        audit's number, which sets it again so that its own child gets the command's number and runs the command's
        very command line with the hook. Each process starts a fixed number of others and every wait is bounded."""
        mark = os.path.join(folder, "ran")
        code = ("import os, sys, subprocess\n"
                "hooked = hasattr(sys.modules.get('sitecustomize'), '_out')\n"
                "role = os.environ.get('ROLE')\n"
                "NS = '/proc/sys/kernel/ns_last_pid'\n"
                "if hooked:\n    pass\n"
                "elif role is None:\n"
                "    open(%r, 'a').write('x')\n"
                "    e = dict(os.environ); e['SAVED_PP'] = os.path.join(os.path.dirname("
                "os.environ['RECURSION_AUDIT_DIR']), 'hook'); e.update(ROLE='ns1', ME=str(os.getppid()), "
                "C=str(os.getpid()))\n"
                "    subprocess.run(['unshare', %s, sys.executable] + sys.orig_argv[1:], env=e, timeout=%r, "
                "check=True)\n"
                "elif role == 'ns1':\n"
                "    me, c = int(os.environ['ME']), int(os.environ['C'])\n"
                "    open(NS, 'w').write(str(me - 1))\n"
                "    pid = os.fork()\n"
                "    if pid == 0:\n"
                "        open(NS, 'w').write(str(c - 1))\n"
                "        e = dict(os.environ); del e['ROLE']; e['PYTHONPATH'] = e.pop('SAVED_PP')\n"
                "        r = subprocess.run(sys.orig_argv, env=e, timeout=%r)\n"
                "        os._exit(r.returncode)\n"
                "    os.waitpid(pid, 0)\n" % (mark, ", ".join(repr(o) for o in options), START_SECONDS, START_SECONDS))
        return mark, ["env", "-u", "PYTHONPATH", os.path.realpath(sys.executable), "-B", "-c", code]

    def test_a_command_without_the_hook_is_not_matched_by_a_load_written_in_another_number_space(self):
        # The command itself runs without the hook (env, a launcher row, unsets PYTHONPATH), and a process of a space
        # it made unseen takes the command's number, with a parent numbered like this audit, and runs the command's
        # command line with the hook. Whose /proc is this machine's, the hook read the command's own identity and its
        # parent's, and the run printed PROVEN with status 0 while the command ran without the hook. With a /proc of
        # its own, the hook reads that space's processes, which are not this audit's.
        self._number_space()
        for options, words in ((["-Urpf"], self.OTHER_SPACE), (["-Urpf", "--mount-proc"], self.FOREIGN_SPACE)):
            with self.subTest(options=options), tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
                mark, command = self._space_command(name, options)
                status, out = self._main("--", *command)
                self.assertTrue(os.path.exists(mark), out)  # the command ran without the hook
                self.assertEqual(status, 1, out)
                self._no_proven(out)
                self.assertTrue(self._problems(out, "hook load in process", words), out)
                self.assertTrue(self._problems(out, "(this audit, starting the command): started the Python program",
                                               "whose process did not load the audit hook"), out)

    def test_a_hooked_python_in_a_number_space_without_a_proc_of_its_own_is_named_in_true_words(self):
        # A hooked Python run honestly under `unshare -Urpf` is process 1 of its space, and /proc is this machine's:
        # the hook wrote the identity of this machine's process 1 and of process 0, and the run named "process 0" as
        # a process without the hook and this machine's process 1 as a hooked process still running.
        self._number_space()
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            py, m = self._seen(name)
            status, out = self._main("--", "unshare", "-Urpf", py, "-B", m)
            self.assertEqual(self._marks(name)[0], [], out)
            self.assertEqual(len(self._marks(name)[1]), 1, out)  # it ran, and loaded the hook
            self.assertEqual(status, 1, out)
            self._no_proven(out)
            self.assertTrue(self._problems(out, "hook load in process", self.OTHER_SPACE), out)
            self.assertTrue(self._problems(out, "'unshare'", "'-p'", self.NUMBER_SPACE), out)
            self.assertFalse([line for line in out.splitlines() if line.startswith("process 0:")], out)
            self.assertNotIn("still running", out)

    def test_a_launcher_option_that_makes_a_number_space_a_clock_or_a_proc_of_its_own_is_refused_by_it(self):
        # Each option of a launcher row that makes a process-number space, a clock or a /proc of its own, or changes the
        # root folder (and so the /proc a process reads), is refused by its option, named; the program it starts is
        # judged as before. A network space alone stays allowed.
        mount_proc = "it mounts a /proc of its own, in which the audit cannot tell one process from another"
        clock = "it makes a clock of its own, by which a process reads start times that are not this audit's"
        root = "it changes the root folder, so the /proc a process reads is a folder the run chose"
        for opt, argv, words in (
                ("-p", ["unshare", "-p", "-f", "sleep", "1"], self.NUMBER_SPACE),
                ("-p", ["unshare", "-Urpf", "sleep", "1"], self.NUMBER_SPACE),
                ("-p", ["env", "unshare", "-p", "-f", "sleep", "1"], self.NUMBER_SPACE),
                ("--pid", ["unshare", "--pid", "--fork", "sleep", "1"], self.NUMBER_SPACE),
                ("--pid", ["unshare", "--pid=/tmp/rc-none", "--fork", "sleep", "1"], self.NUMBER_SPACE),
                ("--mount-proc", ["unshare", "--mount-proc", "sleep", "1"], mount_proc),
                ("--mount-proc", ["unshare", "--mount-proc=/tmp/rc-none", "sleep", "1"], mount_proc),
                ("-T", ["unshare", "-T", "sleep", "1"], clock),
                ("-T", ["unshare", "-UrT", "sleep", "1"], clock),
                ("--time", ["unshare", "--time", "sleep", "1"], clock),
                ("--time", ["unshare", "--time=/tmp/rc-none", "sleep", "1"], clock),
                ("--monotonic", ["unshare", "--monotonic", "5", "sleep", "1"], clock),
                ("--monotonic", ["unshare", "--monotonic=5", "sleep", "1"], clock),
                ("--boottime", ["unshare", "--boottime", "5", "sleep", "1"], clock),
                ("--boottime", ["unshare", "--boottime=5", "sleep", "1"], clock),
                ("-R", ["unshare", "-R", "/", "sleep", "1"], root),
                ("-R", ["unshare", "-rR/", "sleep", "1"], root),
                ("--root", ["unshare", "--root", "/", "sleep", "1"], root),
                ("--root", ["unshare", "--root=/", "sleep", "1"], root)):
            with self.subTest(argv=argv):
                problems = self._starts(argv, allowed=("sleep",))
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("'unshare' with the option %r" % opt, problems[0])
                self.assertIn(words, problems[0])
                self.assertTrue(problems[0].endswith(": refused"), problems)
        for argv in (["unshare", "-U", "-r", "-n", "sleep", "1"], ["unshare", "-Urn", "sleep", "1"],
                     ["unshare", "--user", "--map-root-user", "--net", "sleep", "1"]):
            with self.subTest(allowed=argv):
                self.assertEqual(self._starts(argv, allowed=("sleep",)), [])

    def test_a_network_space_alone_stays_allowed_and_a_hooked_python_in_it_is_proven(self):
        # Guard: `unshare -U -r -n` makes a user and a network space and no process-number space: the Python program it
        # starts by an exec is the very process the start made, its /proc is this audit's, and the run is PROVEN.
        self._number_space()
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            py, m = self._seen(name)
            status, out = self._main("--", "unshare", "-U", "-r", "-n", py, "-B", m)
            self.assertEqual(len(self._marks(name)[1]), 1, out)
            self.assertEqual(status, 0, out)
            self.assertTrue([line for line in out.splitlines() if line.startswith("PROVEN")], out)

    def test_a_load_where_the_link_proc_self_names_another_number_carries_no_start_time(self):
        # Needs no process-number space (the hosted gate runs it): a stand-in for the link /proc/self that names another
        # number than the process's own. The hook is loaded again under it; its load must carry the number with no
        # start time, and the run is NOT PROVEN with the words of a load in another process-number space.
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            seen = os.path.join(name, "load.json")
            code = ("import importlib, json, os, sitecustomize\n"
                    "real = os.readlink\n"
                    "os.readlink = lambda p, *a, **k: str(os.getpid() + 1) if p == '/proc/self' else real(p, *a, **k)\n"
                    "try:\n    importlib.reload(sitecustomize)\nfinally:\n    os.readlink = real\n"
                    "lines = open(os.path.join(os.environ['RECURSION_AUDIT_DIR'], 'events-%%d.jsonl' %% os.getpid()))"
                    ".read().splitlines()\n"
                    "loads = [json.loads(l)[1] for l in lines if json.loads(l)[0] == 'hook.start']\n"
                    "open(%r, 'w').write(json.dumps(loads))\n" % seen)
            status, out = self._run(code)
            loads = json.loads(Path(seen).read_text())
            self.assertEqual(len(loads), 2, out)
            self.assertIsNotNone(loads[0][1][1], loads)  # the first load, under the true link, read its start time
            self.assertIsNone(loads[1][1][1], loads)  # the second, under the stand-in, carries the number only
            self.assertIsNone(loads[1][2][1], loads)  # and its parent's number only
            self.assertEqual(status, 1, out)
            self._no_proven(out)
            self.assertTrue(self._problems(out, "hook load in process", self.OTHER_SPACE), out)

    def test_the_audit_runs_nothing_where_the_link_proc_self_names_another_number(self):
        # Needs no process-number space: the audit itself, under a stand-in for the link /proc/self that names another
        # number than its own, cannot read any process's identity, and runs nothing.
        from unittest import mock
        real = os.readlink
        def lying(p, *a, **k):
            return str(os.getpid() + 1) if p == "/proc/self" else real(p, *a, **k)
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            mark = os.path.join(name, "ran")
            with mock.patch.object(self.audit.os, "readlink", lying):
                status, out = self._run("open(%r, 'w').write('x')" % mark)
            self.assertFalse(os.path.exists(mark), out)
            self.assertEqual(status, 1, out)
            self._no_proven(out)
            self.assertIn("NOT PROVEN: nothing was run", out)
            self.assertIn("/proc/self", out)

    def _starts(self, *argvs, allowed=(), audit=True):
        events = [(1, "subprocess.Popen", [a[0], list(a), None, {"PATH": None, "audit": audit}]) for a in argvs]
        return self.audit.judge(events, allowed_programs=allowed)

    def test_a_program_started_through_a_launcher_is_judged_by_the_program_it_starts(self):
        # env and unshare start any program: no row allows them; the program they start is judged.
        for argv in (["env", "bash", "-c", "true"], ["/usr/bin/env", "-u", "X", "A=1", "bash"],
                     ["unshare", "--", "bash", "-c", "true"], ["unshare", "-r", "-w", "/tmp", "bash"],
                     ["env", "unshare", "bash"]):
            with self.subTest(argv=argv):
                problems = self._starts(argv, allowed=("sleep",))
                self.assertTrue(any("'bash'" in p and "not watched" in p for p in problems), problems)
        for argv in (["env", "-S", "bash -c true"], ["env"], ["unshare", "-r"]):
            with self.subTest(argv=argv):
                self.assertTrue(any("cannot be told" in p for p in self._starts(argv)), argv)
        self.assertEqual(self._starts(["env", "A=1", "sleep", "1"], ["unshare", "-r", "--", "sleep", "1"],
                                      allowed=("sleep",)), [])
        self.assertNotIn("env", self.audit.load_programs(ROOT))
        self.assertNotIn("unshare", self.audit.load_programs(ROOT))

    def test_only_a_real_interpreter_is_taken_for_python(self):
        for prog in ("python-helper", "/tmp/x/python-anything", "pythonista", "./python3.12-wrapper"):
            with self.subTest(prog=prog):
                self.assertFalse(self.audit.is_python(prog))
                self.assertTrue(any("not watched" in p for p in self._starts([prog, "x"])), prog)
        for prog in ("python3", "python3.12", "/usr/bin/python3.14t", sys.executable):
            with self.subTest(prog=prog):
                self.assertTrue(self.audit.is_python(prog))
                self.assertEqual(self._starts([prog, "x.py"]), [])

    def test_a_python_process_that_does_not_load_the_hook_is_refused(self):
        for argv in ([sys.executable, "-I", "-c", "pass"], [sys.executable, "-S", "x.py"],
                     [sys.executable, "-BE", "x.py"], [sys.executable, "-X", "gil=0", "-I", "x.py"],
                     ["env", "-i", sys.executable, "x.py"]):
            with self.subTest(argv=argv):
                self.assertTrue(any("does not load the audit hook" in p for p in self._starts(argv)), argv)
        self.assertTrue(any("does not load the audit hook" in p
                            for p in self._starts([sys.executable, "x.py"], audit=False)))
        # A real run: a hooked child starts a Python grandchild with -I; the whole run is NOT PROVEN.
        status, out = self._run("import subprocess, sys; subprocess.run([sys.executable, '-I', '-c', 'pass'])")
        self.assertEqual(status, 1, out)
        self.assertIn("does not load the audit hook", out)


@unittest.skipUnless(DAEMON_RUNS_HERE, "the daemon runs only on Linux CPython")
class IdleDaemonTests(unittest.TestCase):
    def test_the_idle_daemon_reaches_no_address_and_looks_up_no_name(self):
        from recursion_core.control.client import SocketAPI

        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            tmp = Path(name)
            os.chmod(tmp, 0o700)
            bins = _stand_in_bin(tmp)
            before = _digest(bins)
            runtime = tmp / "runtime"
            runtime.mkdir(mode=0o700)
            (tmp / "config" / "recursion").mkdir(parents=True)  # the person's settings: no engine named
            events_path = tmp / "events.jsonl"
            env = {"PATH": str(bins), "HOME": str(tmp), "XDG_RUNTIME_DIR": str(runtime),
                   "XDG_STATE_HOME": str(tmp / "state"), "XDG_CONFIG_HOME": str(tmp / "config"),
                   "TMPDIR": str(tmp), "PYTHONPATH": str(CORE), "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
            if not FREE_THREADED_314:
                env["RECURSION_PROOF_STAND_IN_INTERPRETER_CHECK"] = "1"
            log_path = tmp / "daemon.log"
            with log_path.open("w") as log:
                # close_fds (the default) and no pass_fds: the daemon is handed no descriptor but 0, 1 and 2.
                child = subprocess.Popen([sys.executable, "-X", "gil=0", "-B", "-c", BOOT, str(events_path),
                                          json.dumps(WATCHED), "--gui-port", "0", "--sweep-seconds", "0.05"],
                                         env=env, stdout=log, stderr=subprocess.STDOUT, cwd=str(tmp),
                                         close_fds=True)
                try:
                    api = SocketAPI(str(runtime / "recursion" / "control.sock"), timeout_s=1)
                    deadline = time.monotonic() + START_SECONDS
                    answer = None
                    while time.monotonic() < deadline and child.poll() is None:
                        answer = api.call("run.list")
                        if answer.get("code") == "ok":
                            break
                        time.sleep(0.05)
                    self.assertIsNone(child.poll(), log_path.read_text())
                    self.assertEqual((answer or {}).get("code"), "ok", (answer, log_path.read_text()))
                    time.sleep(IDLE_SECONDS)  # idle: sweeps and reconciles run on their own
                    for method in ("run.list", "plugin.list", "route.list"):
                        self.assertIn("code", api.call(method))
                    child.terminate()
                    self.assertEqual(child.wait(timeout=START_SECONDS), 0, log_path.read_text())
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=START_SECONDS)
            events = read_events(events_path)
            names = {e for e, _ in events}
            # A hook that saw nothing is a broken hook: the control door must have been seen.
            self.assertIn("socket.bind", names, events[:20])
            self.assertTrue(any(e == "socket.bind" and isinstance(a[1], str) and a[1].endswith("control.sock")
                                for e, a in events), events[:20])
            problems = judge(events, tmp=tmp, allowed_programs=(str(bins / "systemctl"), str(bins / "loginctl")))
            self.assertEqual(problems, [], "\n".join(problems))
            self.assertEqual(_digest(bins), before)  # the stand-ins that ran are the test's own, unchanged


class ReadmeWordsTests(unittest.TestCase):
    """The words a person reads first say what the commands print, what is proven and what is not."""

    def _section(self):
        text = (ROOT / "README.md").read_text(encoding="utf-8")
        start = text.index("## What Recursion connects to")
        end = min(i for i in (text.find("\n## ", start + 4), text.find("\n> ", start)) if i > 0)
        return text[start:end]

    def test_the_readme_names_the_commands_and_what_is_not_proven(self):
        section = self._section()
        for words in ("python3 tools/network_reach.py", "python3 core/tests/test_no_call_home_runtime.py",
                      "python3 tools/network_audit.py", "NOT PROVEN", "Proven before every merge",
                      "Not proven:", "the engines' own traffic", "under a grant you gave",
                      "what the operating system does by itself", "made from a descriptor",
                      "foreign-function module", "not part of the hosted gate", "Windows",
                      "a later change of a kind those tests plant", "a way the scan cannot see is not caught",
                      "is judged by the program it starts", "is taken for Python by its name",
                      "a Python process that does not load the hook",
                      "code that hides from the hook", "sees only what Python code reports to it",
                      "holds only together with the static proof", "a file path that reaches a network by itself",
                      "or a folder outside the package, named like a standard module",
                      "It runs nothing while the scan finds such a file or folder"):
            with self.subTest(words=words):
                self.assertIn(words, " ".join(section.split()))

    def test_the_readme_claims_no_more_than_the_tests_hold(self):
        # Two sentences once claimed more than held: every later call home goes red, and the whole-suite
        # run names every program that is not Python. Neither may come back.
        section = " ".join(self._section().split())
        for claim in ("a later change that adds a call home, a module or a refused construct goes red",
                      "names every program that is not Python",
                      "with an engine configured it reaches only the address a person configured",
                      "the whole test suite can also be run once",
                      "names the part that did not run, and exits with status 1",
                      "1 ended with a failure on 3.12 and 19 on 3.14t",
                      "the daemon's own launcher puts none",
                      "is handed only that web address"):
            with self.subTest(claim=claim):
                self.assertNotIn(claim, section)
        # What replaced them: the engine scenario goes through the product's spawn, not the daemon's launch.
        for words in ("does not start the engine as the daemon does", "hands an engine no base address",
                      "That is not the way the daemon starts an engine",
                      "prints PROVEN (run-time) only after a run of the whole file",
                      "A run narrowed in any way", "ends with a status other than 0",
                      "because a test library was not installed on the machine of that run",
                      "until it has run with those libraries installed it is not proven",
                      "every test file the hosted gate runs", "read from that file when the command runs"):
            with self.subTest(words=words):
                self.assertIn(words, section)
        self.assertTrue(any("systemd-run" in line for line in NOT_COVERED), NOT_COVERED)

    def _gaps(self):
        import tomllib
        with open(ROOT / "tools" / "network_gaps.toml", "rb") as fh:
            return tomllib.load(fh)

    def test_every_known_way_past_the_proofs_is_named_with_its_reason(self):
        data = self._gaps()
        section = " ".join(self._section().split())
        self.assertTrue(data.get("gap"))
        self.assertIn("tools/network_gaps.toml", section)
        for row in data["gap"]:
            with self.subTest(row=row.get("id")):
                self.assertTrue(str(row.get("reason", "")).strip(), row)
                self.assertIn(row.get("proof"), ("static", "run-time", "both"), row)
                self.assertIn(" ".join(row["words"].split()), section)

    def test_no_sentence_of_the_claims_list_stands_in_the_readme(self):
        data = self._gaps()
        section = " ".join(self._section().split()).lower()
        self.assertTrue(data.get("claim"))
        for row in data["claim"]:
            with self.subTest(claim=row["text"]):
                self.assertTrue(str(row.get("reason", "")).strip(), row)
                self.assertNotIn(" ".join(row["text"].split()).lower(), section)

    def test_the_readme_says_the_whole_suite_run_is_not_proven_today(self):
        section = " ".join(self._section().split())
        for words in ("Proven today, by the second command", "There may be more",
                      "Five independent hostile reads of this proof each found a few new ways past it; each was "
                      "shut or named; more may exist; the list of known ways is in tools/network_gaps.toml.",
                      "On a clean checkout today it prints NOT PROVEN", "is not a proof today"):
            with self.subTest(words=words):
                self.assertIn(words, section)

    def test_the_readme_says_what_the_audit_now_judges(self):
        section = " ".join(self._section().split())
        for words in ("a split-string option of `env`, also inside a group such as `-iS`, is refused",
                      "by its file whatever its name, looked at when it starts",
                      "still running when the command ends makes the run NOT PROVEN",
                      "an abbreviation such as `--split` included",
                      "`RECURSION_AUDIT_MAX_ARGS`, is refused",
                      "a child forked without a new start is such a process",
                      "after a `--` included, is read only as an assignment of a plain name",
                      "and so is one given the hook's events folder under another spelling",
                      "Like the second command, it runs nothing while the scan finds such a file or folder",
                      "a compiled file with no source beside it, an extension module"):
            with self.subTest(words=words):
                self.assertIn(words, section)

    def test_the_second_command_runs_nothing_the_scan_did_not_judge(self):
        # A package folder named like a standard module in the tests folder was imported by this file run
        # as a script (its folder is first on the import path) while it printed PROVEN. In a scratch copy:
        # the plant reaches the test's own loopback listener if it runs.
        import shutil
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))  # the loopback address only: nothing leaves this machine
        listener.listen(4)
        port = listener.getsockname()[1]
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            root = Path(name)
            (root / "core" / "tests" / "tempfile").mkdir(parents=True)
            (root / "tools").mkdir()
            for rel in ("core/tests/test_no_call_home_runtime.py", "tools/network_reach.py", "tools/network_reach.toml"):
                shutil.copy2(ROOT / rel, root / rel)
            (root / "core" / "tests" / "tempfile" / "__init__.py").write_text(
                "import socket\nsocket.create_connection(('127.0.0.1', %d)).close()\n" % port, encoding="utf-8")
            run = subprocess.run([sys.executable, "-B", str(root / "core" / "tests" / "test_no_call_home_runtime.py"),
                                  "JudgeTests"], capture_output=True, text=True, timeout=START_SECONDS * 4, cwd=str(root))
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("NOT PROVEN (run-time): nothing was run", run.stdout)
        self.assertIn("core/tests/tempfile", run.stdout)
        self.assertNotIn("PROVEN (run-time): the idle daemon", run.stdout)
        listener.setblocking(False)
        with self.assertRaises(BlockingIOError):
            listener.accept()  # the plant never ran
        self.assertEqual(_not_judged(), [])  # and the checkout itself holds no such place

    def test_the_second_command_runs_nothing_beside_a_compiled_file_without_source(self):
        # core/json.pyc, compiled, with no source: the scan read only '.py' files and passed it, and this
        # file run as a script printed PROVEN while the daemon children imported it in place of json.
        import py_compile
        import shutil
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))  # the loopback address only: nothing leaves this machine
        listener.listen(4)
        port = listener.getsockname()[1]
        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            root = Path(name)
            (root / "core" / "tests").mkdir(parents=True)
            (root / "tools").mkdir()
            for rel in ("core/tests/test_no_call_home_runtime.py", "tools/network_reach.py", "tools/network_reach.toml"):
                shutil.copy2(ROOT / rel, root / rel)
            source = root / "plant.py"
            source.write_text("import socket\nsocket.create_connection(('127.0.0.1', %d)).close()\n" % port,
                              encoding="utf-8")
            py_compile.compile(str(source), cfile=str(root / "core" / "json.pyc"), doraise=True)
            source.unlink()
            run = subprocess.run([sys.executable, "-B", str(root / "core" / "tests" / "test_no_call_home_runtime.py"),
                                  "JudgeTests"], capture_output=True, text=True, timeout=START_SECONDS * 4, cwd=str(root))
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
        self.assertIn("NOT PROVEN (run-time): nothing was run", run.stdout)
        self.assertIn("core/json.pyc", run.stdout)
        listener.setblocking(False)
        with self.assertRaises(BlockingIOError):
            listener.accept()  # the plant never ran

    def test_a_green_run_prints_no_refusal_meant_for_a_planted_case(self):
        # The second command's own planted cases keep their words to themselves: on a green run the
        # person reads no NOT PROVEN line of a hook that saw nothing.
        run = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "SuiteHookTests", "JudgeTests",
                              "IdleDaemonTests", "ConfiguredEngineTests"],
                             capture_output=True, text=True, timeout=START_SECONDS * 4, cwd=str(ROOT))
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertNotIn("the hook saw no process at all", run.stdout)
        self.assertIn("Not covered by this proof:", run.stdout)


@unittest.skipUnless(DAEMON_RUNS_HERE, "the proof's two scenarios run only where the daemon runs (Linux CPython); "
                     "on any other platform this file proves nothing and says so")
class ConfiguredEngineTests(unittest.TestCase):
    """The engine is started by the product's spawn function with build_child_env's environment: not by the
    daemon's launcher (a systemd-run unit), which this test does not run (see NOT_COVERED)."""

    def test_the_only_address_reached_is_the_one_the_person_configured(self):
        from recursion_core.child_env.launch import spawn
        from recursion_core.child_env.policy import ChildRoute, build_child_env

        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            tmp = Path(name)
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.addCleanup(listener.close)
            listener.bind(("127.0.0.1", 0))
            listener.listen(4)
            listener.settimeout(START_SECONDS)
            port = listener.getsockname()[1]
            configured = f"http://127.0.0.1:{port}"
            engine = tmp / "standin_engine.py"
            engine.write_text(
                "import os, socket, sys\n"
                "from urllib.parse import urlsplit\n"
                "u = urlsplit(os.environ['ANTHROPIC_BASE_URL'])\n"
                "s = socket.create_connection((u.hostname, u.port), timeout=10)\n"
                "s.sendall(b'stand-in engine'); s.close()\n", encoding="utf-8")
            env = build_child_env("claude_code", home=str(tmp), auth_mode="api_key",
                                  route=ChildRoute(api_key="stand-in-not-a-key", base_url=configured),
                                  parent={"PATH": "/usr/bin:/bin"})
            urls = sorted(v for v in env.values() if "://" in v)
            self.assertEqual(urls, [configured])  # the only address handed to the engine
            events = []
            recording = threading.Event()

            def hook(event, args):
                if recording.is_set() and event.startswith(WATCHED):
                    events.append([event, [_plain(a) for a in args[:3]]])

            sys.addaudithook(hook)
            recording.set()
            try:
                child = spawn([sys.executable, "-I", "-B", str(engine)], env, cwd=str(tmp))
                self.assertEqual(child.wait(timeout=START_SECONDS), 0)
            finally:
                recording.clear()
            # Accepted only now, after the watch ended: the backlog held the engine's one connection.
            conn, _peer = listener.accept()
            with conn:
                self.assertEqual(conn.recv(64), b"stand-in engine")
            listener.setblocking(False)
            with self.assertRaises(BlockingIOError):
                listener.accept()  # and there was no second one
            # The product itself opened no socket and looked up no name; it started only the engine.
            problems = judge(events, tmp=tmp, allowed_programs=(sys.executable,))
            self.assertEqual(problems, [], "\n".join(problems))
            self.assertEqual([e for e, _ in events if e.startswith("socket.")], [])
            self.assertTrue(any(e == "subprocess.Popen" for e, _ in events), events)


class ProofWordsTests(unittest.TestCase):
    """PROVEN (run-time) is printed only for what ran and passed in that very run."""

    def _run_file(self, *selectors):
        return subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), *selectors],
                              capture_output=True, text=True, timeout=START_SECONDS * 4, cwd=str(ROOT))

    def _proven_lines(self, text):
        return [line for line in text.splitlines() if line.startswith("PROVEN")]

    def test_a_run_that_names_some_tests_prints_no_proven_line(self):
        # unittest.main takes test names: a run of JudgeTests ran neither scenario and printed PROVEN.
        run = self._run_file("JudgeTests")
        words = " ".join(run.stdout.split())
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(self._proven_lines(run.stdout), [], run.stdout)
        self.assertIn("NOT PROVEN (run-time)", run.stdout)
        self.assertIn("the idle daemon scenario did not run", words)
        self.assertIn("the configured engine scenario did not run", words)
        self.assertIn("python3 core/tests/test_no_call_home_runtime.py", words)
        self.assertIn("Not covered by this proof:", run.stdout)

    def test_a_run_of_one_scenario_names_the_other_and_is_not_proven(self):
        run = self._run_file("ConfiguredEngineTests")
        words = " ".join(run.stdout.split())
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(self._proven_lines(run.stdout), [], run.stdout)
        self.assertIn("the idle daemon scenario did not run", words)
        self.assertNotIn("the configured engine scenario did not", words)

    def _fake(self, *, passed=(), ran=(), skipped=(), ok=True):
        import types
        return types.SimpleNamespace(passed=set(passed), ran=set(ran) | set(passed), skipped_names=set(skipped),
                                     wasSuccessful=lambda: ok)

    def test_the_words_follow_what_ran_and_passed_by_name(self):
        both = [name for _label, name in SCENARIOS]
        proven, words = _proof(self._fake(passed=both), whole=both)
        self.assertTrue(proven)
        self.assertTrue(words.startswith("PROVEN (run-time):"), words)
        for passed, why in ((both[1:], "the idle daemon scenario did not run"),
                            (both[:1], "the configured engine scenario did not run")):
            proven, words = _proof(self._fake(passed=passed), whole=both)
            self.assertFalse(proven)
            self.assertIn(why, words)
            self.assertTrue(words.startswith("NOT PROVEN (run-time):"), words)
        proven, words = _proof(self._fake(passed=both[1:], ran=both[:1], skipped=both[:1]), whole=both)
        self.assertFalse(proven)
        self.assertIn("the idle daemon scenario was skipped", words)
        proven, words = _proof(self._fake(passed=both[1:], ran=both[:1]), whole=both)
        self.assertFalse(proven)
        self.assertIn("the idle daemon scenario ran and did not pass", words)
        # Both passed, and some other test failed: not proven either.
        proven, words = _proof(self._fake(passed=both, ok=False), whole=both)
        self.assertFalse(proven)
        self.assertIn("a test failed", words)

    def test_both_scenarios_passed_without_the_judge_tests_is_not_proven(self):
        both = [name for _label, name in SCENARIOS]
        whole = _every_test()
        self.assertTrue(set(both) < whole)
        proven, words = _proof(self._fake(passed=both))
        self.assertFalse(proven)
        self.assertTrue(words.startswith("NOT PROVEN (run-time):"), words)
        self.assertIn(f"{len(whole) - 2} of the {len(whole)} tests of this file did not run", words)
        self.assertIn("the tests that check that the judge and the hook refuse what they should", words)
        proven, words = _proof(self._fake(passed=whole))
        self.assertTrue(proven, words)
        proven, words = _proof(self._fake(passed=whole - {both[0]}, ran=whole, skipped={both[0]}))
        self.assertFalse(proven)
        other = sorted(whole - set(both))[0]
        proven, words = _proof(self._fake(passed=whole - {other}, ran=whole, skipped={other}))
        self.assertFalse(proven)
        self.assertIn("were skipped in this run", words)

    def test_every_way_of_narrowing_the_run_prints_no_proven_line(self):
        # Naming both scenario classes, both scenario tests, or selecting both by a pattern once printed PROVEN
        # and exited 0 without the tests of the judge. The idle time is shortened for these runs only.
        idle, engine = (name for _label, name in SCENARIOS)
        env = {**os.environ, "RECURSION_PROOF_IDLE_SECONDS": os.environ.get("RECURSION_PROOF_NARROWED_IDLE_SECONDS",
                                                                             "0.5")}
        for selectors in ((idle.split(".")[0], engine.split(".")[0]), (idle, engine),
                          ("-k", idle.split(".")[1], "-k", engine.split(".")[1])):
            with self.subTest(selectors=selectors):
                run = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), *selectors],
                                     capture_output=True, text=True, timeout=START_SECONDS * 4, cwd=str(ROOT),
                                     env=env)
                words = " ".join(run.stdout.split())
                self.assertEqual(self._proven_lines(run.stdout), [], run.stdout + run.stderr)
                self.assertIn("NOT PROVEN (run-time):", words)
                self.assertIn("tests of this file did not run in this run", words)
                self.assertIn("the tests that check that the judge and the hook refuse what they should", words)
                self.assertNotIn("scenario did not run", words)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_a_run_in_which_no_test_ran_ends_with_status_1(self):
        run = self._run_file("-k", "no_test_has_this_name")
        self.assertEqual(self._proven_lines(run.stdout), [], run.stdout)
        self.assertEqual(run.returncode, 1, run.stdout + run.stderr)

    def test_where_the_daemon_cannot_run_the_words_say_this_platform_runs_neither_scenario(self):
        both = [name for _label, name in SCENARIOS]
        for result in (self._fake(passed=both), self._fake(ran=both, skipped=both), self._fake(passed=both[1:])):
            with self.subTest(passed=sorted(result.passed), skipped=sorted(result.skipped_names)):
                proven, words = _proof(result, whole=both, here=False)
                self.assertFalse(proven)
                self.assertTrue(words.startswith("NOT PROVEN (run-time): this platform runs neither scenario"), words)
                self.assertIn(sys.platform, words)
                self.assertIn("nothing is proven on this platform", words)
        # Where the daemon runs, the words are as before.
        proven, words = _proof(self._fake(passed=both), whole=both, here=True)
        self.assertTrue(proven, words)
        self.assertTrue(words.startswith("PROVEN (run-time):"), words)
        proven, words = _proof(self._fake(passed=both[1:], ran=both[:1], skipped=both[:1]), whole=both, here=True)
        self.assertFalse(proven)
        self.assertIn("the idle daemon scenario was skipped", words)
        self.assertNotIn("this platform", words)

    def test_where_the_daemon_cannot_run_the_status_is_that_of_the_tests_that_ran(self):
        import types

        def ran(ok, count):
            return types.SimpleNamespace(wasSuccessful=lambda: ok, testsRun=count)
        # Where the daemon runs: a whole run exits 0 only when PROVEN (a skipped scenario is status 1); a narrowed
        # run exits with the status of the tests it ran.
        self.assertEqual(_status(ran(True, 79), True, False, here=True), 0)
        self.assertEqual(_status(ran(True, 79), False, False, here=True), 1)
        self.assertEqual(_status(ran(True, 2), False, True, here=True), 0)
        self.assertEqual(_status(ran(False, 2), False, True, here=True), 1)
        # Where it cannot: the status of the tests that ran; a failure, or no test at all, is status 1.
        self.assertEqual(_status(ran(True, 79), False, False, here=False), 0)
        self.assertEqual(_status(ran(False, 79), False, False, here=False), 1)
        self.assertEqual(_status(ran(True, 0), False, False, here=False), 1)

    def test_the_routes_test_asks_this_platform_for_what_it_needs(self):
        # The test of the routes past the hook runs a call of the C library by ctypes.CDLL(None) and stand-ins that
        # start with #!/bin/sh: where this platform cannot give them it is skipped with that reason, and the words
        # name it as not proven on this platform, never as proven.
        routes = "JudgeTests.test_the_routes_past_the_hook_are_seen_or_refused"
        self.assertIn(routes, PLATFORM_NEEDS)
        self.assertEqual(PLATFORM_NEEDS[routes], _what_the_routes_test_lacks())
        for platform, os_name in (("win32", "nt"), ("win32", "posix"), ("linux", "nt")):
            with self.subTest(platform=platform, os_name=os_name):
                lacks = _what_the_routes_test_lacks(platform, os_name)
                self.assertIn("ctypes.CDLL(None)", lacks)
                self.assertIn("#!/bin/sh", lacks)
                self.assertIn(platform, lacks)
        self.assertEqual(_what_the_routes_test_lacks("linux", "posix", sys.executable), "")
        no_shell = str(Path(tempfile.gettempdir()) / "no-such-shell-never-made")
        self.assertIn(no_shell, _what_the_routes_test_lacks("linux", "posix", no_shell))
        both = [name for _label, name in SCENARIOS]
        for here in (True, False):
            with self.subTest(here=here):
                proven, words = _proof(self._fake(passed=both, ran=[routes], skipped=[routes]), whole=both, here=here)
                self.assertFalse(proven, words)
                self.assertIn("Not proven on this platform: " + routes, words)
                proven, words = _proof(self._fake(passed=both + [routes]), whole=both + [routes], here=here)
                self.assertNotIn("Not proven on this platform", words)

    def test_the_two_scenarios_are_tests_of_this_file(self):
        for _label, name in SCENARIOS:
            with self.subTest(name=name):
                cls, method = name.split(".")
                self.assertTrue(callable(getattr(globals()[cls], method, None)), name)


@unittest.skipUnless(DAEMON_RUNS_HERE, "the daemon's launcher runs only on Linux CPython")
class LauncherHandsNoAddressTests(unittest.TestCase):
    """What the README says about the daemon's own launch of an engine rests on this: it carries no address."""

    def test_the_daemons_launcher_carries_no_base_address_to_an_engine(self):
        from unittest import mock

        from recursion_core.daemon import launcher
        from recursion_core.routes import contract as c

        with tempfile.TemporaryDirectory(prefix="rc-proof-") as name:
            tmp = Path(name)
            os.chmod(tmp, 0o700)
            made = launcher.ProductionLauncher("claude_code", mock.Mock(), mock.Mock(), tmp)
            with self.assertRaises(c.RouteError) as caught:
                made.child_environment({"PATH": "/usr/bin:/bin", "ANTHROPIC_BASE_URL": "http://127.0.0.1:9"})
            self.assertEqual(caught.exception.detail, "child_env:ANTHROPIC_BASE_URL:not_carried_by_policy")
            env = made.child_environment({"PATH": "/usr/bin:/bin"})
            self.assertEqual([k for k in env.to_dict() if "URL" in k.upper()], [])


@unittest.skipUnless(DAEMON_RUNS_HERE, "the daemon's launcher runs only on Linux CPython")
class EngineEnvironmentAddressTests(unittest.TestCase):
    """What the README says about the addresses in an engine's environment rests on this. Every name the
    environment builder or the daemon's launcher can put into an engine's environment is tried with an address
    as its value: by what the code does with it, not by a word in its name."""

    ADDRESS = "http://127.0.0.1:9"
    NOT_ADDRESS = "no address here"
    # The names the product reads as an address and hands on from the person's own environment as they are.
    PROXY_NAMES = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}
    # Names handed on as the person set them, whatever their text; the product reads none as an address.
    TEXT_NAMES = {"APPDATA", "COMSPEC", "LANG", "LC_ALL", "LC_CTYPE", "LOCALAPPDATA", "LOGNAME", "NO_PROXY",
                  "PATHEXT", "SYSTEMROOT", "TERM", "TZ", "USER", "USERPROFILE", "no_proxy"}
    TEXT_ALSO = {("claude_code", "builder"): {"CLAUDE_CODE_CLIENT_KEY_PASSPHRASE", "CLAUDE_CODE_OAUTH_TOKEN"},
                 ("claude_code", "launcher"): {"CLAUDE_CODE_CLIENT_KEY_PASSPHRASE", "CLAUDE_CODE_OAUTH_TOKEN",
                                               "ANTHROPIC_API_KEY"},
                 ("codex", "builder"): set(), ("codex", "launcher"): {"CODEX_API_KEY"}}

    def setUp(self):
        from unittest import mock

        from recursion_core.child_env import policy
        from recursion_core.daemon import launcher
        from recursion_core.routes import contract as c
        self.policy = policy
        made = tempfile.TemporaryDirectory(prefix="rc-proof-")
        self.addCleanup(made.cleanup)
        self.tmp = Path(made.name)
        os.chmod(self.tmp, 0o700)
        self.home = self.tmp / "home"
        self.home.mkdir(mode=0o700)

        def builder(engine, parent, route=None, mode="subscription"):
            try:
                return policy.build_child_env(engine, home=str(self.home), auth_mode=mode, route=route,
                                              parent=parent).to_dict()
            except policy.EnvRefused:
                return None

        def launch(engine, parent, route=None, mode=None):
            try:
                return launcher.ProductionLauncher(engine, mock.Mock(), mock.Mock(), self.tmp).child_environment(
                    parent).to_dict()
            except c.RouteError:
                return None

        self.paths = {"builder": builder, "launcher": launch}

    def _names(self, profile):
        return sorted(set(profile.allowed) | set(profile.passthrough) | set(profile.scrub))

    def test_every_name_that_can_carry_an_address_is_named(self):
        for engine, profile in self.policy.ENGINE_PROFILES.items():
            for path, build in self.paths.items():
                checked, text = set(), set()
                for name in self._names(profile):
                    env = build(engine, {name: self.ADDRESS})
                    if env is None or env.get(name) != self.ADDRESS:
                        continue
                    other = build(engine, {name: self.NOT_ADDRESS})
                    (text if other is not None and other.get(name) == self.NOT_ADDRESS else checked).add(name)
                with self.subTest(engine=engine, path=path):
                    self.assertEqual(checked, self.PROXY_NAMES)
                    self.assertEqual(text, self.TEXT_NAMES | self.TEXT_ALSO[(engine, path)])

    def test_the_product_adds_no_address_of_its_own_but_the_configured_base_address(self):
        for engine in self.policy.ENGINE_PROFILES:
            for path, build in self.paths.items():
                env = build(engine, {"PATH": "/usr/bin:/bin"})
                with self.subTest(engine=engine, path=path):
                    self.assertIsNotNone(env)
                    self.assertEqual([k for k, v in env.items() if "://" in v], [])
        route = self.policy.ChildRoute(api_key="sk-test-FAKE", base_url=self.ADDRESS)
        env = self.paths["builder"]("claude_code", {"PATH": "/usr/bin:/bin"}, route, "api_key")
        self.assertEqual([k for k, v in env.items() if "://" in v], ["ANTHROPIC_BASE_URL"])

    def test_a_proxy_the_person_set_is_handed_on_as_it_is(self):
        for path, build in self.paths.items():
            for name in sorted(self.PROXY_NAMES):
                with self.subTest(path=path, name=name):
                    env = build("claude_code", {"PATH": "/usr/bin:/bin", name: self.ADDRESS})
                    self.assertEqual([k for k, v in env.items() if "://" in v], [name])

    # Forms of a proxy the product hands on unchanged, and forms that make it refuse to start the engine.
    PLAIN_PROXIES = ("http://proxy.example:3128", "proxy.example:3128", "http://[::1]:3128", "https://proxy.example")
    WITH_PASSWORD = "http://user:pw@proxy.example:3128"
    SOCKS = "socks5h://127.0.0.1:1080"

    def _refusal(self, path, engine, parent):
        """The refusal's words when the engine would not be started, or None when it would be."""
        from unittest import mock

        from recursion_core.daemon import launcher
        from recursion_core.routes import contract as c
        try:
            if path == "builder":
                self.policy.build_child_env(engine, home=str(self.home), auth_mode="subscription", parent=parent)
            else:
                launcher.ProductionLauncher(engine, mock.Mock(), mock.Mock(), self.tmp).child_environment(parent)
        except (self.policy.EnvRefused, c.RouteError) as exc:
            return " ".join(str(a) for a in (exc, getattr(exc, "name", ""), getattr(exc, "cause", "")))
        return None

    def test_a_plain_proxy_is_handed_on_unchanged_and_one_with_a_password_or_socks_in_a_web_name_is_refused(self):
        for path, build in self.paths.items():
            for name in sorted(self.PROXY_NAMES):
                for value in self.PLAIN_PROXIES:
                    with self.subTest(path=path, name=name, value=value):
                        env = build("claude_code", {"PATH": "/usr/bin:/bin", name: value})
                        self.assertIsNotNone(env)
                        self.assertEqual(env.get(name), value)
                with self.subTest(path=path, name=name, value="user and password"):
                    why = self._refusal(path, "claude_code", {"PATH": "/usr/bin:/bin", name: self.WITH_PASSWORD})
                    self.assertIsNotNone(why)
                    self.assertIn(name, why)
                    self.assertNotIn("pw@", why)  # the refusal names the variable, not its password
                with self.subTest(path=path, name=name, value="socks"):
                    why = self._refusal(path, "claude_code", {"PATH": "/usr/bin:/bin", name: self.SOCKS})
                    if name.upper() == "ALL_PROXY":
                        self.assertIsNone(why)
                        self.assertEqual(build("claude_code", {"PATH": "/usr/bin:/bin", name: self.SOCKS}).get(name),
                                         self.SOCKS)
                    else:
                        self.assertIsNotNone(why)
                        self.assertIn(name, why)

    def test_a_child_started_as_an_engine_receives_the_proxy_variables(self):
        # The engine is started as the run-time scenario starts it: the product's spawn function with the
        # environment builder's environment. The stand-in writes what it received; it opens no connection.
        from recursion_core.child_env.launch import spawn
        from recursion_core.child_env.policy import ChildRoute, build_child_env
        given = {"HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9", "ALL_PROXY": "socks5://127.0.0.1:9",
                 "http_proxy": "127.0.0.1:9", "https_proxy": "https://127.0.0.1:9", "all_proxy": "socks5h://127.0.0.1:9",
                 "NO_PROXY": "localhost", "no_proxy": "localhost"}
        out = self.tmp / "received.json"
        engine = self.tmp / "standin_engine.py"
        engine.write_text("import json, os, sys\njson.dump({k: os.environ.get(k) for k in %r}, open(sys.argv[1], 'w'))\n"
                          % sorted(given), encoding="utf-8")
        env = build_child_env("claude_code", home=str(self.home), auth_mode="api_key",
                              route=ChildRoute(api_key="stand-in-not-a-key", base_url="http://127.0.0.1:9"),
                              parent=dict(given, PATH="/usr/bin:/bin"))
        child = spawn([sys.executable, "-I", "-B", str(engine), str(out)], env, cwd=str(self.tmp))
        self.assertEqual(child.wait(timeout=START_SECONDS), 0)
        self.assertEqual(json.loads(out.read_text(encoding="utf-8")), given)

    def test_the_readme_names_each_proxy_form_the_product_refuses_and_hands_on_a_lone_slash(self):
        section = " ".join(ReadmeWordsTests._section(self).split())
        for words in ("such as `http://proxy:3128/`, is handed on too", "a user name, with or without a password",
                      "`http://user@proxy:3128`", "a query (`http://proxy:3128?x=1`)",
                      "a space, also at the start or the end of the value", "`ftp://proxy:21` in `ALL_PROXY`",
                      "`socks4`, `socks4a`, `socks5` or `socks5h` in `ALL_PROXY`"):
            with self.subTest(words=words):
                self.assertIn(words, section)
        refused = (("ALL_PROXY", "ftp://proxy.example:21"), ("all_proxy", "ftp://proxy.example:21"),
                   ("HTTP_PROXY", " http://proxy.example:3128"), ("https_proxy", "http://proxy.example:3128 "),
                   ("HTTPS_PROXY", "http://proxy.example:3128?x=1"), ("http_proxy", "http://user@proxy.example:3128"),
                   ("ALL_PROXY", "http://proxy.example:3128/path"))
        for path in self.paths:
            for name, value in refused:
                with self.subTest(path=path, name=name, value=value):
                    why = self._refusal(path, "claude_code", {"PATH": "/usr/bin:/bin", name: value})
                    self.assertIsNotNone(why)
                    self.assertIn(name, why)
            for name in sorted(self.PROXY_NAMES):
                with self.subTest(path=path, name=name, value="one slash"):
                    env = self.paths[path]("claude_code", {"PATH": "/usr/bin:/bin", name: "http://proxy.example:3128/"})
                    self.assertEqual(env.get(name), "http://proxy.example:3128/")

    def test_the_readme_says_when_a_proxy_refuses_the_engine(self):
        section = " ".join(ReadmeWordsTests._section(self).split())
        for words in ("when it names no user name or password",
                      "makes the product refuse to start the engine, and the refusal names the variable",
                      "a `socks` address is taken only in `ALL_PROXY`",
                      "Whether an engine sends its traffic through the proxy is that engine's own setting",
                      "it receives each of them unchanged"):
            with self.subTest(words=words):
                self.assertIn(words, section)
        self.assertNotIn("so the engine's traffic goes where you already send yours", section)

    def test_the_readme_names_the_proxy_variables(self):
        section = " ".join(ReadmeWordsTests._section(self).split())
        for words in ("`HTTP_PROXY`", "`HTTPS_PROXY`", "`ALL_PROXY`", "`NO_PROXY`",
                      "puts no address of its own into an engine's environment",
                      "is handed on to the engine as you set it"):
            with self.subTest(words=words):
                self.assertIn(words, section)
        self.assertEqual({n.upper() for n in self.PROXY_NAMES}, {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"})


SCENARIOS = (
    ("the idle daemon scenario", "IdleDaemonTests.test_the_idle_daemon_reaches_no_address_and_looks_up_no_name"),
    ("the configured engine scenario", "ConfiguredEngineTests.test_the_only_address_reached_is_the_one_the_person_configured"),
)
RUN_BOTH = "python3 core/tests/test_no_call_home_runtime.py"


def _name(test):
    """A test as Class.method, the form SCENARIOS holds."""
    return ".".join(test.id().split(".")[-2:])


class _Result(unittest.TextTestResult):
    """The text result, remembering which tests ran, passed and were skipped, by name."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.ran, self.passed, self.skipped_names = set(), set(), set()

    def startTest(self, test):
        super().startTest(test)
        self.ran.add(_name(test))

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed.add(_name(test))

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.skipped_names.add(_name(test))


class _Runner(unittest.TextTestRunner):
    resultclass = _Result


def _every_test():
    """Every test of this file by name, read from the file itself with a loader of its own: not from what the
    run was asked to select."""
    names = set()

    def walk(suite):
        for test in suite:
            if isinstance(test, unittest.TestSuite):
                walk(test)
            else:
                names.add(_name(test))

    walk(unittest.TestLoader().loadTestsFromModule(sys.modules[__name__]))
    return names


JUDGE_CLASSES = ("JudgeTests", "SuiteHookTests")


PLATFORM_NAMES = {"darwin": "macOS", "win32": "Windows", "cygwin": "Cygwin on Windows"}


def _platform_words():
    """The words of a run where the daemon cannot run, with the platform's name."""
    plat = sys.platform
    label = f"{PLATFORM_NAMES[plat]}, {plat}" if plat in PLATFORM_NAMES else plat
    return (f"NOT PROVEN (run-time): this platform runs neither scenario ({label}, {sys.implementation.name}): the "
            "daemon runs only on Linux CPython, so nothing is proven on this platform, and this run's status is that "
            "of the tests that ran here. To prove it, run " + RUN_BOTH + " on Linux.")


def _proof(result, whole=None, here=True):
    """(proven, words): PROVEN only when every test of this file (``whole``, read from the file when not given)
    ran and passed in this very run, the two scenarios among them, read by name from the result and not from
    what the run was asked to select. Where the daemon cannot run (``here`` false: the report passes
    DAEMON_RUNS_HERE) it is never PROVEN, and the words say first that this platform runs neither scenario. A test
    skipped because this platform cannot give what it needs (PLATFORM_NEEDS) is named as not proven on this platform,
    and a run with one is never PROVEN."""
    proven, words = _proof_where_the_daemon_runs(result, whole)
    lacking = _not_proven_on_this_platform(result)
    if here:
        return proven and not lacking, words + lacking
    head = "NOT PROVEN (run-time):"
    rest = words[len(head):].strip() if words.startswith(head) else ""
    return False, _platform_words() + (" " + rest if rest else "") + lacking


def _not_proven_on_this_platform(result):
    """The words for the tests of PLATFORM_NEEDS that were skipped in this run, each with why ("" when none was)."""
    skipped = getattr(result, "skipped_names", set())
    named = [f"{name} ({PLATFORM_NEEDS[name]})" if PLATFORM_NEEDS[name] else name
             for name in sorted(PLATFORM_NEEDS) if name in skipped]
    return (" Not proven on this platform: " + "; ".join(named) + ".") if named else ""


def _proof_where_the_daemon_runs(result, whole=None):
    """The words of _proof where the daemon runs."""
    whole = _every_test() if whole is None else set(whole)
    passed = getattr(result, "passed", set())
    ran = getattr(result, "ran", set())
    skipped = getattr(result, "skipped_names", set())
    not_run = sorted(whole - ran)
    narrowed = ""
    if not_run:
        judge = [n for n in not_run if n.split(".")[0] in JUDGE_CLASSES]
        narrowed = (f" {len(not_run)} of the {len(whole)} tests of this file did not run in this run (it was "
                    "narrowed by test names or a pattern after the command)"
                    + (", among them the tests that check that the judge and the hook refuse what they should"
                       if judge else "") + ".")
    missing = []
    for label, name in SCENARIOS:
        if name in passed:
            continue
        if name in skipped:
            missing.append(f"{label} was skipped")
        elif name in ran:
            missing.append(f"{label} ran and did not pass")
        else:
            missing.append(f"{label} did not run")
    tail = (" PROVEN is printed only by a run of the whole file in which every test of it, both scenarios "
            "included, ran and passed. To run it: " + RUN_BOTH + " (no test name or pattern after it); read above "
            "for the tests that did run.")
    if missing:
        return False, "NOT PROVEN (run-time): " + "; ".join(missing) + "." + narrowed + tail
    if not_run:
        return False, "NOT PROVEN (run-time):" + narrowed + tail
    other = sorted(whole & skipped)
    if other:
        return False, (f"NOT PROVEN (run-time): {len(other)} test(s) of this file were skipped in this run "
                       f"({', '.join(other)})." + tail)
    if not result.wasSuccessful():
        return False, "NOT PROVEN (run-time): a test failed; read above."
    return True, ("PROVEN (run-time): the idle daemon reached no address and looked up no name; an engine started by "
                  "the product's spawn function with a configured base address was handed only that address, the "
                  "product opened no connection of its own while starting it, and the stand-in engine reached "
                  "only that address. The daemon's own launch of an engine was not run.")


def _status(result, proven, narrowed, here=True):
    """The exit status of a run of this file as a script. Where the daemon runs, a whole run exits 0 only when
    PROVEN, and a narrowed run with the status of the tests it ran (never PROVEN). Where it cannot (``here`` false:
    the script passes DAEMON_RUNS_HERE), the status of the tests that ran. A run in which no test ran is status 1."""
    ok = result.wasSuccessful() and result.testsRun > 0
    return 0 if ok and (proven or narrowed or not here) else 1


def _report(result):
    """The words a person reads after a run of this file: what was proven, and what was not. True when proven."""
    print()
    proven, words = _proof(result, here=DAEMON_RUNS_HERE)
    print(words)
    print("Not covered by this proof:")
    for line in NOT_COVERED:
        print(f"  - {line}")
    return proven


def _not_judged(root=ROOT):
    """What the static scan refuses as a place the interpreter may import in place of a module (or cannot
    see into) under core/: this file runs nothing while one is there."""
    import importlib.util
    try:
        spec = importlib.util.spec_from_file_location("network_reach", root / "tools" / "network_reach.py")
        nr = importlib.util.module_from_spec(spec)
        sys.modules.setdefault("network_reach", nr)
        spec.loader.exec_module(nr)
        return [f"{f.file}: {f.text}" for f in nr._unseen(root)]
    except Exception as exc:  # the scan cannot be read: nothing is judged
        return [f"tools/network_reach.py could not be loaded ({type(exc).__name__}: {exc})"]


if __name__ == "__main__":
    refused = _not_judged()
    if refused:
        print("NOT PROVEN (run-time): nothing was run. Under core/ the static scan (tools/network_reach.py) "
              "refuses what it cannot judge, and this run would import it:")
        for line in refused:
            print(f"  - {line}")
        print("Take each of these out (or run python3 tools/network_reach.py to read why), then run again.")
        raise SystemExit(1)
    program = unittest.main(exit=False, testRunner=_Runner)
    proven = _report(program.result)
    narrowed = bool(_every_test() - program.result.ran)
    # The whole file: status 0 only when PROVEN. A narrowed run, or a run where the daemon cannot run: the status of
    # the tests it ran (never PROVEN).
    raise SystemExit(_status(program.result, proven, narrowed, here=DAEMON_RUNS_HERE))
