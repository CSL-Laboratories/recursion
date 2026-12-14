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
import importlib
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


_STATE = object()  # in ``StoreGroundTests._live(mounts=...)``: the run's own state folder
_BASE = object()  # in ``StoreGroundTests._live(mounts=...)``: the directory the run made
# The tests that read a Linux mountinfo table, a WSL automount root or POSIX path resolution. On another
# system a real folder is no mountinfo mount point (a Windows path starts with a drive letter, not a
# slash), so they run on Linux only; the SQLite rows, an unreadable mountinfo and a raised probe run
# everywhere.
_LINUX_ONLY = unittest.skipUnless(sys.platform.startswith("linux"), "mountinfo filesystem checks are Linux-only")
# The installer's module: store.filesystem reads the disk through its ``store_ground``, so a test points that
# module's own table (``_MOUNTINFO``) and mount id reader (``_mount_id``) at its stand-ins.
GROUND = importlib.import_module("recursion_core.daemon_install.install")


def _mount_line(number, point, kind, device=None):
    """One ``/proc/self/mountinfo`` line; a space in the mount point is written as the kernel writes it.

    ``device`` is the line's major:minor (by default ``0:<number>``)."""

    shown = point.replace("\\", "\\134").replace(" ", "\\040")
    device = device or f"0:{number}"
    return f"{number} 1 {device} / {shown} rw,relatime shared:{number} - {kind} source{number} rw\n"


def _mount_bytes(number, point, kind):
    """The same line as bytes, with ``point`` (bytes) written as given: escaped by the caller or raw."""

    return b"%d 1 0:%d / %s rw,relatime shared:%d - %s source%d rw\n" % (
        number, number, point, number, kind.encode("ascii"), number)


class StoreGroundTests(unittest.TestCase):
    """``store.sqlite`` and ``store.filesystem``: the event store's ground. They report and refuse nothing.

    Each live run reads a home, a state folder and a mountinfo file that the test made, and the
    account probes take that home as their root.
    """

    def _live(self, mounts=(), sqlite_version="3.51.3", mountinfo=None, automount=None, mount_id=None,
              installer=None):
        """``(report, state_folder, opened)`` from ``doctor.run(None, root=home)`` in a directory this test made.

        ``mounts`` is a list of ``(mount point, type)`` written after a ``/`` on ext4 (mount ID 21);
        the mounts take IDs 22, 23 and so on in their turn. A mount point may be ``_STATE`` (the
        run's state folder) or ``_BASE`` (the directory the run made). ``mountinfo`` replaces the
        path of the written file. ``automount`` is the WSL automount root the doctor reads
        (``_BASE`` allowed); by default a folder in the run's directory. ``mount_id`` is the
        kernel mount ID the installer's reader is given for the state folder; None (no ID) leaves the
        longest mount point to decide, since the real ID of a folder is never in the written file. With
        an ID, every line carries the state folder's own device, as the kernel's line of its mount does.
        ``installer`` is a list: the installer's own reading of the state folder (``store_ground``),
        under the same table, is appended to it.
        """

        import recursion_core.setup.doctor as doctor

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        base = os.path.realpath(folder.name)
        home = os.path.join(base, "home")
        runtime = os.path.join(base, "runtime")
        scratch = os.path.join(base, "tmp")
        empty_path = os.path.join(base, "bin")
        for path in (home, runtime, scratch, empty_path):
            os.mkdir(path, 0o700)
        state = os.path.join(home, ".local", "state")
        state_folder = os.path.join(state, "recursion")
        os.makedirs(state_folder, 0o700)
        named = {id(_STATE): state_folder, id(_BASE): base}
        written = os.path.join(base, "mountinfo")
        device = None
        if mount_id is not None and hasattr(os, "major"):
            found = os.stat(state_folder).st_dev
            device = f"{os.major(found)}:{os.minor(found)}"
        with open(written, "w", encoding="utf-8") as handle:
            handle.write(_mount_line(21, "/", "ext4", device))
            for number, (point, kind) in enumerate(mounts, start=22):
                handle.write(_mount_line(number, named.get(id(point), point), kind, device))
        if automount is None:
            automount = os.path.join(base, "automount") + "/"
        elif automount is _BASE:
            automount = base + "/"
        if mountinfo is _BASE:
            mountinfo = os.path.join(base, "no-mountinfo")
        env = {
            "HOME": home,
            "PATH": empty_path,
            "XDG_CONFIG_HOME": os.path.join(home, ".config"),
            "XDG_STATE_HOME": state,
            "XDG_RUNTIME_DIR": runtime,
            "TMPDIR": scratch,
        }
        _watch_opens()
        asked = []
        before = len(_OPENED)
        with mock.patch.dict(os.environ, env), mock.patch.object(tempfile, "tempdir", scratch), \
                mock.patch.object(GROUND, "_MOUNTINFO", mountinfo or written), \
                mock.patch.object(doctor, "_WSL_AUTOMOUNT", automount), \
                mock.patch.object(GROUND, "_mount_id", lambda fd: mount_id), \
                mock.patch("sqlite3.sqlite_version", sqlite_version), account_untouched(asked):
            report = doctor.run(None, root=home)
            if installer is not None:
                installer.append(GROUND.store_ground(os.path.join(state_folder, "plugin-security")))
        self.assertEqual(asked, [])
        _validate(report)
        return report, state_folder, [raw for raw in _OPENED[before:] if isinstance(raw, str)]

    def test_a_sqlite_below_the_floor_is_fail_in_one_sentence(self):
        # Red on the base: the report has no store.sqlite row.
        report, state_folder, opened = self._live(sqlite_version="3.51.2")
        row = _check(report, "store.sqlite")
        self.assertEqual(row["state"], "fail")
        self.assertIn("3.51.2", row["detail"])
        self.assertIn("3.51.3", row["detail"])
        self.assertNotIn(". ", row["detail"])
        # The report opens no file in the state folder: not a store, not the event store.
        self.assertEqual([raw for raw in opened if raw.startswith(state_folder + os.sep)], [])

    def test_a_sqlite_at_or_above_the_floor_is_ok(self):
        for version in ("3.51.3", "3.53.1"):
            with self.subTest(version=version):
                report, _state, _opened = self._live(sqlite_version=version)
                row = _check(report, "store.sqlite")
                self.assertEqual(row["state"], "ok")
                self.assertIn(version, row["detail"])

    def _sqlite_row(self, version):
        report, _state, _opened = self._live(sqlite_version=version)
        return _check(report, "store.sqlite")

    def test_the_3_50_backport_of_the_repair_is_ok(self):
        # SQLite's own pages name 3.50.7 as a backport of the WAL reset repair: never fail.
        row = self._sqlite_row("3.50.7")
        self.assertEqual(row["state"], "ok")
        self.assertEqual(row["detail"], "SQLite 3.50.7 is loaded")

    def test_the_3_44_backport_of_the_repair_is_ok(self):
        # SQLite's own pages name 3.44.6 as a backport of the WAL reset repair: never fail.
        for version in ("3.44.6", "3.44.7"):
            with self.subTest(version=version):
                row = self._sqlite_row(version)
                self.assertEqual(row["state"], "ok")
                self.assertEqual(row["detail"], f"SQLite {version} is loaded")

    def test_a_sqlite_with_the_wal_reset_bug_is_fail_naming_every_repaired_version(self):
        for version in ("3.44.5", "3.50.6", "3.45.1", "3.46.1", "3.51.2"):
            with self.subTest(version=version):
                row = self._sqlite_row(version)
                self.assertEqual(row["state"], "fail")
                self.assertEqual(
                    row["detail"],
                    f"SQLite {version} is loaded and has the WAL reset bug; the event store needs 3.51.3 or "
                    "later, 3.50.7 or later in 3.50, or 3.44.6 or later in 3.44")
                self.assertNotIn(". ", row["detail"])
                self.assertEqual(
                    row["fix"],
                    "run recursiond on an interpreter built with SQLite 3.51.3 or later, or with 3.50.7 or 3.44.6")

    def test_the_withdrawn_3_52_0_is_fail(self):
        # 3.52.0 was withdrawn; SQLite's pages do not say it carries the repair, so it is treated as affected.
        row = self._sqlite_row("3.52.0")
        self.assertEqual(row["state"], "fail")
        self.assertIn("SQLite 3.52.0 is loaded and is a withdrawn release that SQLite's pages do not say is repaired;",
                      row["detail"])
        self.assertNotIn(". ", row["detail"])

    # The versions that pass, as the store.sqlite row names them where no range may hold the version found.
    _ONLY_PASSING = "3.53.0 or later, 3.51.3 or later in 3.51, 3.50.7 or later in 3.50, or 3.44.6 or later in 3.44"

    def _assert_the_way_out_names_only_versions_that_pass(self, version, row):
        way_out = row["detail"].split("; the event store needs ", 1)[1]
        self.assertEqual(row["fix"], "run recursiond on an interpreter built with SQLite " + way_out)
        found = tuple(int(part) for part in version.split("."))
        ranges = re.findall(r"(\d+\.\d+\.\d+) or later(?: in (\d+\.\d+))?", way_out)
        self.assertTrue(ranges)
        for start, within in ranges:
            with self.subTest(version=version, named=start):
                self.assertEqual(self._sqlite_row(start)["state"], "ok")
                begins = tuple(int(part) for part in start.split("."))
                holds = found >= begins and (not within or found[:2] == begins[:2])
                self.assertFalse(holds, f"{start} or later {within} holds {version}")

    def test_the_withdrawn_3_52_0_names_only_versions_that_pass(self):
        # "3.51.3 or later" would hold 3.52.0 itself: the way out names only versions that pass.
        row = self._sqlite_row("3.52.0")
        self.assertEqual(row["state"], "fail")
        self.assertEqual(
            row["detail"],
            "SQLite 3.52.0 is loaded and is a withdrawn release that SQLite's pages do not say is repaired; "
            "the event store needs " + self._ONLY_PASSING)
        self.assertNotIn("WAL reset bug", row["detail"])
        self.assertNotIn(". ", row["detail"])
        self._assert_the_way_out_names_only_versions_that_pass("3.52.0", row)

    def test_a_sqlite_older_than_wal_is_fail_without_the_wal_reset_sentence(self):
        # WAL first came in 3.7.0, so an older SQLite cannot have the WAL reset bug; it still fails.
        for version in ("3.6.0", "3.6.23"):
            with self.subTest(version=version):
                row = self._sqlite_row(version)
                self.assertEqual(row["state"], "fail")
                self.assertEqual(
                    row["detail"],
                    f"SQLite {version} is loaded and is older than the first SQLite with WAL (3.7.0) and older "
                    "than every version SQLite names as unaffected; the event store needs " + self._ONLY_PASSING)
                self.assertNotIn("WAL reset bug", row["detail"])
                self.assertNotIn(". ", row["detail"])
                self._assert_the_way_out_names_only_versions_that_pass(version, row)

    def test_the_first_sqlite_with_wal_keeps_the_wal_reset_sentence(self):
        row = self._sqlite_row("3.7.0")
        self.assertEqual(row["state"], "fail")
        self.assertEqual(
            row["detail"],
            "SQLite 3.7.0 is loaded and has the WAL reset bug; the event store needs 3.51.3 or later, "
            "3.50.7 or later in 3.50, or 3.44.6 or later in 3.44")
        self.assertEqual(
            row["fix"], "run recursiond on an interpreter built with SQLite 3.51.3 or later, or with 3.50.7 or 3.44.6")

    @_LINUX_ONLY
    def test_a_9p_or_overlay_mount_under_the_state_folder_is_fail(self):
        for point, kind in ((_STATE, "9p"), (_STATE, "overlay"), (_BASE, "9p"), (_BASE, "overlay")):
            with self.subTest(kind=kind, at="state folder" if point is _STATE else "its parent"):
                report, state_folder, _opened = self._live(mounts=[(point, kind)])
                row = _check(report, "store.filesystem")
                self.assertEqual(row["state"], "fail")
                self.assertIn(kind, row["detail"])
                self.assertIn(state_folder, row["detail"])

    @_LINUX_ONLY
    def test_the_longest_mount_point_decides(self):
        # "/" and the run's directory are overlay; the state folder itself is mounted ext4: it is ok.
        report, state_folder, _opened = self._live(mounts=[("/", "overlay"), (_BASE, "overlay"), (_STATE, "ext4")])
        row = _check(report, "store.filesystem")
        self.assertEqual(row["state"], "ok", row["detail"])
        self.assertIn("ext4", row["detail"])
        self.assertIn(state_folder, row["detail"])

    def test_an_unreadable_mountinfo_is_unknown_and_never_ok(self):
        report, _state, _opened = self._live(mountinfo=_BASE)
        row = _check(report, "store.filesystem")
        self.assertEqual(row["state"], "unknown")
        self.assertNotEqual(row["state"], "ok")

    @_LINUX_ONLY
    def test_a_state_folder_under_the_wsl_automount_root_is_fail(self):
        report, state_folder, _opened = self._live(automount=_BASE)
        row = _check(report, "store.filesystem")
        self.assertEqual(row["state"], "fail")
        self.assertIn(state_folder, row["detail"])
        self.assertIn("ext4", row["detail"])

    def test_a_raised_ground_probe_is_unknown_and_a_probe_map_without_them_is_unchanged(self):
        import recursion_core.setup.doctor as doctor

        def boom():
            raise RuntimeError("probe failed")

        report = doctor.run(_fake(**{"store.sqlite": boom, "store.filesystem": boom}))
        for check_id in ("store.sqlite", "store.filesystem"):
            row = _check(report, check_id)
            self.assertEqual(row["state"], "unknown")
            self.assertIn("RuntimeError", row["detail"])
        ids = [row["id"] for row in doctor.run(_fake())["checks"]]
        self.assertNotIn("store.sqlite", ids)
        self.assertNotIn("store.filesystem", ids)
        self.assertEqual(len(ids), len(_fake()) + 1)  # engine.binary gives two rows

    # ---- the visible mount, mountinfo as bytes, strict path resolution, the way out ----

    _WAY_OUT = ("set XDG_STATE_HOME to a folder on a local Linux file system such as ext4 and run recursiond "
                "install (or upgrade)")

    def _tree(self):
        """A directory this test made, links resolved."""

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        return os.path.realpath(folder.name)

    def _ground(self, store_dir, table, mount_id=None):
        """The ``store.filesystem`` body for the store folder ``store_dir``, against the mountinfo bytes ``table``."""

        import recursion_core.setup.doctor as doctor

        scratch = self._tree()
        written = os.path.join(scratch, "mountinfo")
        with open(written, "wb") as handle:
            handle.write(table)
        with mock.patch.object(doctor, "_state_store_dir", lambda: store_dir), \
                mock.patch.object(GROUND, "_MOUNTINFO", written), \
                mock.patch.object(doctor, "_WSL_AUTOMOUNT", os.path.join(scratch, "automount") + "/"), \
                mock.patch.object(GROUND, "_mount_id", lambda fd: mount_id):
            return doctor._probe_filesystem()

    @_LINUX_ONLY
    def test_a_mount_hidden_under_a_later_mount_on_its_parent_is_judged_by_the_visible_one(self):
        # Red on the base: the longest mount point decides, so the hidden mount's type is reported.
        # ext4 on the state folder (22), then overlay on its parent (23) on top: the folder shows overlay.
        report, state_folder, _opened = self._live(mounts=[(_STATE, "ext4"), (_BASE, "overlay")], mount_id=23)
        row = _check(report, "store.filesystem")
        self.assertEqual(row["state"], "fail", row["detail"])
        self.assertEqual(row["detail"], f"{state_folder} is on overlay")
        # overlay on the state folder (22), then ext4 on its parent (23) on top: the folder shows ext4.
        report, state_folder, _opened = self._live(mounts=[(_STATE, "overlay"), (_BASE, "ext4")], mount_id=23)
        row = _check(report, "store.filesystem")
        self.assertEqual(row["state"], "ok", row["detail"])
        self.assertEqual(row["detail"], f"{state_folder} is on ext4")

    @_LINUX_ONLY
    def test_a_mount_id_the_table_does_not_name_gives_the_installers_own_answer(self):
        # One reading of the ground: where the table names no line with the folder's mount id, the row says what
        # recursiond install would judge for the same folder (the longest mount point that holds it), never another.
        for mounts, kind in (([(_BASE, "ext4")], "ext4"), ([(_BASE, "9p")], "9p")):
            with self.subTest(kind=kind):
                read = []
                report, state_folder, _opened = self._live(mounts=mounts, mount_id=999999, installer=read)
                row = _check(report, "store.filesystem")
                self.assertEqual(read[0].kind, kind)
                self.assertEqual(row["detail"], f"{state_folder} is on {kind}")
                self.assertEqual(row["state"], "ok" if kind == "ext4" else "fail")
        report, _state, _opened = self._live(mountinfo=_BASE, mount_id=21)
        self.assertEqual(_check(report, "store.filesystem")["state"], "unknown")

    @_LINUX_ONLY
    def test_the_row_reads_the_real_ground_through_the_installers_store_ground(self):
        # No stand-in table: the row and the installer's own reading of a real folder name one type.
        import recursion_core.setup.doctor as doctor

        self.assertEqual(GROUND._MOUNTINFO, "/proc/self/mountinfo")
        base = self._tree()
        store = os.path.join(base, "recursion", "plugin-security")
        descriptors = Path("/proc/self/fd")
        before = len(os.listdir(descriptors))
        with mock.patch.object(doctor, "_state_store_dir", lambda: store), \
                mock.patch.object(GROUND, "store_ground", wraps=GROUND.store_ground) as read:
            row = doctor._probe_filesystem()
        self.assertEqual(len(os.listdir(descriptors)), before, "a descriptor was left open")
        read.assert_called_once_with(os.path.dirname(store))
        kind = GROUND.store_ground(os.path.dirname(store)).kind
        self.assertIsNotNone(kind)
        self.assertIn(kind, row["detail"])
        # A sign-in path is never opened: the row is unknown and the walk never starts.
        with mock.patch.object(doctor, "_state_store_dir", lambda: store), \
                mock.patch.object(doctor, "_denied", lambda path: True), \
                mock.patch.object(GROUND, "store_ground", side_effect=AssertionError("a denied path was walked")):
            row = doctor._probe_filesystem()
        self.assertEqual(row["state"], "unknown", row["detail"])

    @_LINUX_ONLY
    def test_mountinfo_is_read_as_bytes_split_only_on_lf_with_octal_escapes_as_bytes(self):
        # Red on the base: text decoding replaced the byte 0xe9, and splitlines broke the line at the CR. The
        # installer's walk reads the nearest folder that is there, so each mount point is a real folder; the
        # escapes are the ones the kernel writes (space, tab).
        base = self._tree()
        raw = os.fsencode(base)
        self.assertFalse(set(raw) & set(b" \t\n\\"), base)
        table = (_mount_bytes(21, b"/", "ext4") + _mount_bytes(22, raw + b"/donn\xe9es", "nfs4")
                 + _mount_bytes(23, raw + b"/a\rb", "nfs4") + _mount_bytes(24, raw + b"/with\\040space", "9p")
                 + _mount_bytes(25, raw + b"/with\\011tab", "cifs"))
        for leaf in ("donn\udce9es", "a\rb", "with space", "with\ttab", "donnees"):
            os.mkdir(os.path.join(base, leaf))
        for leaf, kind in (("donn\udce9es", "nfs4"), ("a\rb", "nfs4"), ("with space", "9p"), ("with\ttab", "cifs")):
            folder = os.path.join(base, leaf, "recursion")
            with self.subTest(leaf=leaf):
                row = self._ground(os.path.join(folder, "plugin-security"), table)
                self.assertEqual(row["state"], "fail", row["detail"])
                self.assertEqual(row["detail"], f"{folder} is on {kind}")
                self.assertEqual(row["fix"], self._WAY_OUT)
        # A name that only looks alike is not under those mount points.
        row = self._ground(os.path.join(base, "donnees", "recursion", "plugin-security"), table)
        self.assertEqual(row["state"], "ok", row["detail"])

    @_LINUX_ONLY
    def test_a_missing_state_folder_is_judged_by_the_mount_that_would_hold_it(self):
        base = self._tree()
        os.mkdir(os.path.join(base, "home"))
        folder = os.path.join(base, "home", "missing", "recursion")
        store = os.path.join(folder, "plugin-security")
        row = self._ground(store, _mount_bytes(21, b"/", "ext4"))
        self.assertEqual((row["state"], row["detail"]), ("ok", f"{folder} is on ext4"))
        row = self._ground(store, _mount_bytes(21, b"/", "ext4") + _mount_bytes(22, os.fsencode(base), "9p"))
        self.assertEqual((row["state"], row["detail"]), ("fail", f"{folder} is on 9p"))

    @_LINUX_ONLY
    def test_a_state_folder_path_that_cannot_be_resolved_is_unknown_and_never_ok(self):
        # Red on the base: a lenient resolution walked past each of these and the "/" mount said ok. The row
        # gives the installer's own words for a ground it cannot tell (store_ground_undecided).
        base = self._tree()
        locked = os.path.join(base, "locked")
        os.makedirs(os.path.join(locked, "state"))
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o700)   # before the folder's own cleanup
        os.symlink(os.path.join(base, "b"), os.path.join(base, "a"))
        os.symlink(os.path.join(base, "a"), os.path.join(base, "b"))
        with open(os.path.join(base, "file"), "w", encoding="utf-8"):
            pass
        root = getattr(os, "geteuid", lambda: -1)() == 0
        for case, parent, error in (("unsearchable", os.path.join(locked, "state"), "cannot be searched (EACCES)"),
                                    ("link loop", os.path.join(base, "a"), "links on the way"),
                                    ("file as folder", os.path.join(base, "file"), "is not a folder")):
            with self.subTest(case=case):
                if case == "unsearchable" and root:
                    self.skipTest("the superuser searches any folder")
                row = self._ground(os.path.join(parent, "recursion", "plugin-security"), _mount_bytes(21, b"/", "ext4"))
                self.assertEqual(row["state"], "unknown", row["detail"])
                self.assertTrue(row["detail"].startswith("Recursion cannot tell which disk "), row["detail"])
                self.assertIn(error, row["detail"])

    @_LINUX_ONLY
    def test_the_path_is_never_resolved_by_text(self):
        # The walk of store_ground resolves the folder from opened folders; no text resolver is asked, so a
        # Python build without ALLOW_MISSING reads the same ground. (The sign-in guard, ``_denied``, matches text
        # by design and is stood in for here: only the reading of the ground is under test.)
        import recursion_core.setup.doctor as doctor

        base = self._tree()
        store = os.path.join(base, "recursion", "plugin-security")
        written = os.path.join(base, "mountinfo")
        with open(written, "wb") as handle:
            handle.write(_mount_bytes(21, b"/", "ext4"))
        with mock.patch.object(doctor, "_state_store_dir", lambda: store), \
                mock.patch.object(GROUND, "_MOUNTINFO", written), \
                mock.patch.object(doctor, "_WSL_AUTOMOUNT", os.path.join(base, "automount") + "/"), \
                mock.patch.object(GROUND, "_mount_id", lambda fd: None), \
                mock.patch.object(doctor, "_denied", lambda path: False), \
                mock.patch.object(os.path, "ALLOW_MISSING", None, create=True), \
                mock.patch.object(os.path, "realpath", side_effect=AssertionError("resolved by text")), \
                mock.patch.object(os.path, "abspath", side_effect=AssertionError("resolved by text")):
            row = doctor._probe_filesystem()
        self.assertEqual((row["state"], row["detail"]), ("ok", f"{os.path.dirname(store)} is on ext4"))

    def test_a_folder_the_installer_cannot_walk_is_unknown_and_never_ok(self):
        # Off Linux too: a state folder the installer's walk refuses (here not a POSIX absolute path) is unknown.
        row = self._ground("C:\\state\\recursion\\plugin-security" if os.name == "nt" else "relative/recursion/x",
                           _mount_bytes(21, b"/", "ext4"))
        self.assertEqual(row["state"], "unknown", row["detail"])

    @_LINUX_ONLY
    def test_the_way_out_names_xdg_state_home_and_install_or_upgrade(self):
        report, _state, _opened = self._live(mounts=[(_STATE, "9p")])
        self.assertEqual(_check(report, "store.filesystem")["fix"], self._WAY_OUT)
        report, _state, _opened = self._live(automount=_BASE)
        self.assertEqual(_check(report, "store.filesystem")["fix"], self._WAY_OUT)


if __name__ == "__main__":
    unittest.main()
