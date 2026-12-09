"""The doctor report: a fake host, a probe that raises, and the paths that stay unread.

The report is the object at ``methods.v1.json#/$defs/doctor_report``. A probe that raises,
or that names a state outside ok, warn, fail and unknown, is reported unknown. Unknown is
never turned into ok. Nothing in a run opens a path ``deny.py`` names. Checking a report against
its schema resolves every reference from the schema files the repository ships: no URL is opened
and no socket is made for it.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import jsonschema  # hosted CI installs it; the free-threaded interpreter has none
except ImportError:
    jsonschema = None

REPO = Path(__file__).resolve().parents[4]
SCHEMA_DIR = REPO / "schemas" / "control" / "v1"
METHODS_PATH = SCHEMA_DIR / "methods.v1.json"
FIXTURE_PATH = SCHEMA_DIR / "fixtures" / "good" / "methods.v1" / "h15-doctor.json"
# A real Windows host: its path module is ntpath. The simulated-Windows step keeps this host's POSIX
# paths and file modes (only os.name and sys.platform say Windows there), so it takes the POSIX branch.
_WINDOWS_HOST = os.sep == "\\"

_ID = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*$")
_TIMESTAMP = re.compile(
    r"^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])"
    r"T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\.[0-9]{3}Z$"
)
_STATES = {"ok", "warn", "fail", "unknown"}
_FIELDS = {"id", "subject", "state", "detail", "fix"}
_CANARY = "CANARY-DOCTOR-9f3a2c1b-SHOULD-NOT-APPEAR"
_OPENED: list = []
_HOOKED = False


def _remember_open(event, args):
    if event == "open" and args:
        try:
            _OPENED.append(args[0])
        except Exception:
            return


def _watch_opens():
    global _HOOKED
    if not _HOOKED:
        sys.addaudithook(_remember_open)
        _HOOKED = True


def _plain_report(report):
    """The doctor_report rules, with no jsonschema (the free-threaded build has none)."""

    if type(report) is not dict or set(report) != {"generated_at", "checks"}:
        raise AssertionError(f"report fields {sorted(report) if isinstance(report, dict) else type(report)}")
    stamp = report["generated_at"]
    if type(stamp) is not str or _TIMESTAMP.match(stamp) is None:
        raise AssertionError(f"generated_at {stamp!r}")
    try:
        dt.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError as exc:
        raise AssertionError(f"generated_at is not a calendar instant: {stamp}") from exc
    checks = report["checks"]
    if type(checks) is not list:
        raise AssertionError("checks is not a list")
    for check in checks:
        if type(check) is not dict or set(check) != _FIELDS:
            raise AssertionError(f"check fields {check!r}")
        if type(check["id"]) is not str or _ID.match(check["id"]) is None:
            raise AssertionError(f"id {check.get('id')!r}")
        if not (check["subject"] is None or type(check["subject"]) is str):
            raise AssertionError("subject")
        if check["state"] not in _STATES:
            raise AssertionError(f"state {check.get('state')!r}")
        if type(check["detail"]) is not str:
            raise AssertionError("detail")
        if not (check["fix"] is None or type(check["fix"]) is str):
            raise AssertionError("mend field")


def _registry():
    """Every schema file under ``SCHEMA_DIR``, by its ``$id``. The registry has no retrieve function: a
    reference to anything else is refused, and nothing is opened to resolve it."""

    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012

    resources = []
    for path in sorted(SCHEMA_DIR.glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if "$id" in doc:
            resources.append((doc["$id"], Resource(contents=doc, specification=DRAFT202012)))
    return Registry().with_resources(resources)


def _validate(report):
    _plain_report(report)
    if jsonschema is None:
        return  # free-threaded 3.14 does not install jsonschema; the plain check above is what runs there
    methods = json.loads(METHODS_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(methods["$defs"]["doctor_report"])
    root = {"$ref": f"{methods['$id']}#/$defs/doctor_report"}
    jsonschema.Draft202012Validator(root, registry=_registry()).validate(report)


def _body(state, detail, fix=None, subject=None):
    return {"state": state, "detail": detail, "fix": fix, "subject": subject}


def _fake(**overrides):
    probes = {
        "platform.linux": lambda: _body("ok", "Linux"),
        "interpreter.free_threaded": lambda: _body("ok", "CPython 3.14, GIL off"),
        "systemd.user_manager": lambda: _body("ok", "running"),
        "systemd.linger": lambda: _body("ok", "Linger=yes"),
        "daemon.unit": lambda: _body("fail", "unit is not there", "run recursiond install"),
        "daemon.socket": lambda: _body("fail", "socket is not there", "the daemon is not running"),
        "store.ledger": lambda: _body("unknown", "store was not checked"),
        "store.breaker": lambda: _body("ok", "breaker store"),
        "engine.binary": lambda: [
            _body("unknown", "binary not found on PATH",
                  "install the engine the operator configured; Recursion installs no engine", "codex"),
            _body("ok", "claude 0.0.0", None, "claude_code"),
        ],
    }
    probes.update(overrides)
    return probes


def _check(report, check_id, subject=None):
    found = [row for row in report["checks"] if row["id"] == check_id and row["subject"] == subject]
    if len(found) != 1:
        raise AssertionError(f"{check_id} subject {subject!r}: {found!r}")
    return found[0]


@contextlib.contextmanager
def account_untouched(asked):
    """Record, and refuse, each way a doctor run asks this account.

    The unit probe asks the password database for the home, the linger probe asks
    loginctl and the user-manager probe asks systemctl. A run given a root made by the
    test asks none of them. Each such call is appended to ``asked`` and raises.

    What it covers: ``subprocess.run`` and ``subprocess.Popen`` (so ``check_output``,
    ``call`` and a direct ``Popen`` too) given loginctl or systemctl as the first item of
    an argument list; ``recursion_core.daemon.check_operator_linger``; ``pwd.getpwuid``
    where ``pwd`` imports. What it does not see: a command given as one string,
    ``os.system``, ``os.posix_spawn``, ``pwd.getpwnam`` and ``getpass``. The doctor's probes
    call none of those today; a probe that starts to needs a guard here first.
    """

    import subprocess

    import recursion_core.daemon as daemon_module

    real_subprocess_run = subprocess.run
    real_popen = subprocess.Popen

    def refuse(name):
        def call(*_args, **_kwargs):
            asked.append(name)
            raise AssertionError(f"{name} was called")
        return call

    def account_command(args, kwargs):
        command = args[0] if args else kwargs.get("args", ())
        if isinstance(command, (list, tuple)) and command:
            name = os.path.basename(str(command[0]))
            if name in ("loginctl", "systemctl"):
                return name
        return None

    def guarded(*args, **kwargs):
        name = account_command(args, kwargs)
        if name is not None:
            return refuse(name)()
        return real_subprocess_run(*args, **kwargs)

    class GuardedPopen(real_popen):
        def __init__(self, *args, **kwargs):
            name = account_command(args, kwargs)
            if name is not None:
                refuse(name)()
            super().__init__(*args, **kwargs)

    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch("subprocess.run", guarded))
        stack.enter_context(mock.patch("subprocess.Popen", GuardedPopen))
        stack.enter_context(mock.patch.object(daemon_module, "check_operator_linger", refuse("check_operator_linger")))
        try:
            import pwd
        except ImportError:
            pwd = None
        if pwd is not None:
            stack.enter_context(mock.patch.object(pwd, "getpwuid", refuse("pwd.getpwuid")))
        yield asked


class DoctorReportTests(unittest.TestCase):
    def test_a_report_from_a_fake_host_matches_the_schema(self):
        # The module is absent on the base: importing it is the red this entry names.
        import recursion_core.setup.doctor as doctor

        with mock.patch("subprocess.run") as spawned, mock.patch("os.lstat") as lstat:
            report = doctor.run(_fake())
        spawned.assert_not_called()
        lstat.assert_not_called()
        _validate(report)
        fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
        sample = fixture["answer"]["report"]["checks"][0]
        self.assertEqual(set(sample), _FIELDS)
        for check in report["checks"]:
            self.assertEqual(set(check), set(sample))
        self.assertEqual(_check(report, "engine.binary", "codex")["state"], "unknown")
        self.assertEqual(_check(report, "daemon.socket")["state"], "fail")
        self.assertNotEqual(_check(report, "store.ledger")["state"], "ok")

    def test_a_probe_that_raises_is_unknown_and_never_ok(self):
        import recursion_core.setup.doctor as doctor

        def boom():
            raise RuntimeError("probe failed")

        report = doctor.run(_fake(**{"systemd.linger": boom}))
        check = _check(report, "systemd.linger")
        self.assertEqual(check["state"], "unknown")
        self.assertNotEqual(check["state"], "ok")
        self.assertIsNone(check["subject"])
        self.assertIn("RuntimeError", check["detail"])
        _validate(report)

    def test_an_unlisted_state_is_unknown_and_never_ok(self):
        import recursion_core.setup.doctor as doctor

        report = doctor.run(_fake(**{"store.ledger": lambda: _body("passed", "looks fine")}))
        self.assertEqual(_check(report, "store.ledger")["state"], "unknown")

    def test_unknown_stays_unknown(self):
        import recursion_core.setup.doctor as doctor

        report = doctor.run(_fake(**{"store.breaker": lambda: _body("unknown", "could not be read")}))
        self.assertEqual(_check(report, "store.breaker")["state"], "unknown")

    def test_interruption_propagates_and_a_second_caller_is_separate(self):
        import recursion_core.setup.doctor as doctor

        def stop():
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            doctor.run(_fake(**{"daemon.socket": stop}))
        first = doctor.run(_fake())
        second = doctor.run(_fake())
        first["checks"][0]["detail"] = "changed by the first caller"
        self.assertNotEqual(second["checks"][0]["detail"], "changed by the first caller")
        self.assertEqual(
            [(row["id"], row["subject"], row["state"]) for row in first["checks"]],
            [(row["id"], row["subject"], row["state"]) for row in second["checks"]],
        )

    def test_exit_code_is_1_only_when_a_check_is_fail(self):
        import recursion_core.setup.doctor as doctor

        self.assertEqual(doctor.exit_code(doctor.run(_fake())), 1)
        clear = _fake(**{
            "daemon.unit": lambda: _body("ok", "unit"),
            "daemon.socket": lambda: _body("warn", "not confirmed"),
        })
        report = doctor.run(clear)
        self.assertTrue(all(row["state"] != "fail" for row in report["checks"]))
        self.assertEqual(doctor.exit_code(report), 0)
        text = doctor.text(report)
        self.assertIn("daemon.socket", text)
        self.assertIn("warn", text)
        self.assertFalse(text.lstrip().startswith("{"))

    def test_denied_paths_include_the_seeds(self):
        import recursion_core.setup.deny as deny
        from recursion_core.daemon.engine_user import SIGNIN_STORES
        from recursion_core.subscription_routes.policy import ENGINE_STORE_ENTRIES

        home = "/home/operator"
        paths = set(deny.denied_paths(home))
        self.assertIn(os.path.abspath(os.path.join(home, ".claude", ".credentials.json")), paths)
        for entry in ENGINE_STORE_ENTRIES:
            self.assertIn(os.path.abspath(os.path.join(home, entry)), paths, entry)
        for row in SIGNIN_STORES.values():
            store = row.get("store_path") or ""
            if store.startswith("~/"):
                self.assertIn(os.path.abspath(os.path.join(home, store[2:])), paths, store)
            elif store.startswith("unconfirmed"):
                self.assertFalse(any(store in path for path in paths))
        self.assertTrue(deny.is_denied(os.path.join(home, ".pi", "agent", "auth.json"), home))
        self.assertFalse(deny.is_denied(os.path.join(home, ".config", "systemd", "user", "recursion-daemon.service"), home))
        self.assertFalse(deny.is_denied(os.path.join(home + "-other", ".pi"), home))

    def test_a_live_run_opens_no_denied_path(self):
        import recursion_core.setup.deny as deny
        import recursion_core.setup.doctor as doctor

        _watch_opens()
        with tempfile.TemporaryDirectory() as home:
            os.chmod(home, 0o700)
            for path in deny.denied_paths(home):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                leaf = os.path.basename(path)
                if leaf.startswith(".") or path.endswith(".json"):
                    with open(path, "w", encoding="utf-8") as handle:
                        handle.write(_CANARY)
                else:
                    os.makedirs(path, exist_ok=True)
                    with open(os.path.join(path, "secret.txt"), "w", encoding="utf-8") as handle:
                        handle.write(_CANARY)
            runtime = os.path.join(home, "run")
            os.makedirs(runtime, 0o700)
            scratch = os.path.join(home, "tmp")
            os.makedirs(scratch, 0o700)
            empty_path = os.path.join(home, "bin")  # no engine binary is found, so none is run
            os.makedirs(empty_path, 0o700)
            env = {
                "HOME": home,
                "XDG_CONFIG_HOME": os.path.join(home, ".config"),
                "XDG_STATE_HOME": os.path.join(home, ".local", "state"),
                "XDG_RUNTIME_DIR": runtime,
                "PATH": empty_path,
                "TMPDIR": scratch,
            }
            before = len(_OPENED)
            asked = []
            # The root is the home this test made: the unit, linger and user-manager
            # probes read it and do not ask this account.
            with mock.patch.dict(os.environ, env, clear=False), \
                    mock.patch.object(tempfile, "tempdir", scratch), account_untouched(asked):
                report = doctor.run(None, root=home)
            self.assertEqual(asked, [])
            for raw in _OPENED[before:]:
                if isinstance(raw, int):
                    # A file descriptor names no path: the deny check refuses it by its type.
                    with self.assertRaises(TypeError):
                        deny.is_denied(raw, home)
                    continue
                self.assertFalse(deny.is_denied(raw, home), raw)
            self.assertNotIn(_CANARY, json.dumps(report))
            _validate(report)
            socket = _check(report, "daemon.socket")
            self.assertIn(socket["state"], ("fail", "unknown"))
            self.assertNotEqual(socket["state"], "ok")

    @unittest.skipIf(jsonschema is None, "jsonschema not installed: no schema reference is resolved here")
    def test_checking_a_report_against_its_schema_opens_no_url_and_no_socket(self):
        import recursion_core.setup.doctor as doctor

        report = doctor.run(_fake())
        error = None
        with _no_opener() as calls:
            try:
                _validate(report)
            except Exception as exc:  # reported below, after the calls
                error = f"{type(exc).__name__}: {exc}"
        self.assertEqual(calls, [])
        self.assertIsNone(error)

    @unittest.skipIf(jsonschema is None, "jsonschema not installed: no schema reference is resolved here")
    def test_a_reference_outside_the_shipped_schema_files_is_refused_and_opens_nothing(self):
        import recursion_core.setup.doctor as doctor

        report = doctor.run(_fake())
        shipped = json.dumps("common.v1.json#/$defs/timestamp")
        elsewhere = json.dumps("https://schemas.example.invalid/common.v1.json#/$defs/timestamp")
        with tempfile.TemporaryDirectory() as scratch:
            folder = Path(scratch)
            for path in SCHEMA_DIR.glob("*.json"):
                (folder / path.name).write_bytes(path.read_bytes())
            text = json.dumps(json.loads((folder / "methods.v1.json").read_text(encoding="utf-8")))
            self.assertIn(shipped, text)
            (folder / "methods.v1.json").write_text(text.replace(shipped, elsewhere), encoding="utf-8")
            moved = {"SCHEMA_DIR": folder, "METHODS_PATH": folder / "methods.v1.json"}
            with mock.patch.dict(_validate.__globals__, moved), _no_opener() as calls:
                with self.assertRaises(Exception) as refused:
                    _validate(report)
        self.assertEqual(calls, [])
        self.assertIn("schemas.example.invalid", str(refused.exception))


@contextlib.contextmanager
def _no_opener():
    """urllib's openers and the socket constructor, each replaced by a stand-in that records the call and raises."""

    import socket
    import urllib.request

    calls = []

    def refuse(kind):
        def stand_in(*args, **kwargs):
            calls.append((kind, [repr(arg)[:120] for arg in args[:2]]))
            raise OSError(f"{kind} was called while a schema reference was resolved")
        return stand_in

    with mock.patch.object(urllib.request, "urlopen", refuse("urllib.request.urlopen")), \
            mock.patch.object(urllib.request.OpenerDirector, "open", refuse("OpenerDirector.open")), \
            mock.patch.object(socket, "socket", refuse("socket.socket")):
        yield calls


@contextlib.contextmanager
def _interpreter(gil):
    """Free-threaded CPython 3.14 by build, with ``sys._is_gil_enabled`` answering ``gil`` (None: absent)."""

    import sysconfig

    real = sysconfig.get_config_var
    missing = object()
    before = getattr(sys, "_is_gil_enabled", missing)

    def config(name):
        return 1 if name == "Py_GIL_DISABLED" else real(name)

    with mock.patch.object(sys, "version_info", (3, 14, 0, "final", 0)), \
            mock.patch.object(sysconfig, "get_config_var", config):
        try:
            if gil is None:
                if hasattr(sys, "_is_gil_enabled"):
                    del sys._is_gil_enabled
            else:
                sys._is_gil_enabled = lambda: gil
            yield
        finally:
            if before is missing:
                if hasattr(sys, "_is_gil_enabled"):
                    del sys._is_gil_enabled
            else:
                sys._is_gil_enabled = before


class InterpreterCheckTests(unittest.TestCase):
    """The interpreter check asks what the daemon's ``require_free_threaded`` asks."""

    def _probe(self, gil):
        import recursion_core.setup.doctor as doctor

        with _interpreter(gil):
            return doctor._probe_interpreter()

    def test_a_free_threaded_build_with_the_gil_off_is_ok(self):
        body = self._probe(False)
        self.assertEqual(body["state"], "ok")
        self.assertIn("GIL off", body["detail"])

    def test_a_free_threaded_build_with_the_gil_on_at_run_time_is_fail(self):
        body = self._probe(True)
        self.assertEqual(body["state"], "fail")
        self.assertIn("GIL on at run time", body["detail"])
        self.assertNotIn("GIL off", body["detail"])
        self.assertNotIn("with the GIL", body["detail"])  # the words for a build that has the GIL
        self.assertIn("-X gil=0", body["fix"])
        self.assertIn("PYTHON_GIL=0", body["fix"])

    def test_an_interpreter_that_cannot_say_its_gil_state_is_fail(self):
        body = self._probe(None)
        self.assertEqual(body["state"], "fail")
        self.assertNotIn("GIL off", body["detail"])

    def test_the_check_is_ok_exactly_when_the_daemon_would_start(self):
        import recursion_core.daemon as daemon
        import recursion_core.setup.doctor as doctor

        for gil in (False, True, None):
            with self.subTest(gil=gil), _interpreter(gil):
                body = doctor._probe_interpreter()
                try:
                    daemon.require_free_threaded()
                except RuntimeError:
                    starts = False
                else:
                    starts = True
            self.assertIn(body["state"], ("ok", "fail"))
            self.assertEqual(body["state"] == "ok", starts, (gil, body))


if __name__ == "__main__":
    unittest.main()
