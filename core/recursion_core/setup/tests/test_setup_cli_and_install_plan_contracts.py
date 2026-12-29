"""Offline recursiond contracts. Import is the dry run. Install returns a plan after writing.

Run each case in a fresh interpreter so audit hooks, lazy backend selection, environment
and platform simulation cannot affect another test. The parent owns all cleanup.
"""

from __future__ import annotations

import contextlib
import datetime
import functools
import importlib
import io
import json
import os
from pathlib import Path
import plistlib
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from urllib.parse import unquote, urlsplit


_HERE = Path(__file__).resolve()
_WORKER = __name__ == "__main__" and sys.argv[1:2] == ["--worker"]
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
_UNIT = "recursion-daemon.service"
_PYTHON = "/opt/recursion%test/bin/python3.14t"
_PROJECT = "/work/caf\u00e9/\u96ea"


def _environment(root):
    home = root / "home"
    dirs = {
        "HOME": home, "USERPROFILE": home, "APPDATA": home / "Roaming",
        "LOCALAPPDATA": home / "Local", "XDG_CONFIG_HOME": home / ".config",
        "XDG_CACHE_HOME": home / "cache", "XDG_DATA_HOME": home / "data",
        "XDG_STATE_HOME": root / "state 50%", "XDG_RUNTIME_DIR": root / "runtime",
        "TEMP": root / "tmp", "TMP": root / "tmp", "TMPDIR": root / "tmp",
    }
    for folder in dirs.values():
        folder.mkdir(mode=0o700, exist_ok=True)
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR") if k in os.environ}
    env.update({key: str(path) for key, path in dirs.items()})
    return dict(env, PATH="", NO_COLOR="1")


class _Effects:
    """Reject even transient mutations and record attempts even when a probe catches them."""

    def __init__(self, root):
        self.root = root
        self.writable = None
        self.violations = []
        sys.addaudithook(self.audit)

    def deny(self, event):
        self.violations.append(event)
        raise AssertionError(event)

    def check(self, path, directory=-1):
        # The Linux installer uses descriptor-relative operations.
        if self.writable is None:
            self.deny(f"unexpected write: {path!r}")
        if isinstance(path, int):
            path = os.readlink(f"/proc/self/fd/{path}")
        name = Path(os.fsdecode(path))
        if directory not in (-1, None):
            name = Path(os.readlink(f"/proc/self/fd/{directory}")) / name
        if not name.resolve().is_relative_to(self.writable):
            self.deny(f"outside sandbox: {name!r}")

    def audit(self, event, args):
        if event.startswith(("socket.", "subprocess.", "os.exec", "os.spawn", "os.posix_spawn",
                             "os.system", "os.fork", "os.startfile", "os.symlink", "os.chdir")):
            self.deny(event)
        elif event == "open" and args[2] & _WRITE_FLAGS:
            self.check(args[0])
        elif event in ("os.rename", "os.link"):
            self.check(args[0], args[2])
            self.check(args[1], args[3])
        elif event in ("os.remove", "os.mkdir", "os.rmdir", "os.chmod", "os.chown", "os.utime"):
            self.check(args[0], args[-1])
        elif event in ("os.truncate", "os.setxattr", "os.removexattr", "os.chflags"):
            self.check(args[0])
        elif event == "sqlite3.connect":
            path = os.fsdecode(args[0])
            self.check(unquote(urlsplit(path).path) if path.startswith("file:") else path)

    @contextlib.contextmanager
    def allow_writes(self, folder=None):
        # CPython's open audit event omits dir_fd. Check the actual parent as well.
        original = os.open

        def checked(path, flags, mode=0o777, *, dir_fd=None):
            if dir_fd is not None and flags & _WRITE_FLAGS:
                self.check(path, dir_fd)
            return original(path, flags, mode, dir_fd=dir_fd)

        self.writable = folder or self.root
        try:
            with mock.patch.object(os, "open", checked):
                yield
        finally:
            self.writable = None


def _sandbox(method=None, *, narrow=False):
    if method is None:
        return functools.partial(_sandbox, narrow=narrow)

    @functools.wraps(method)
    def run(self):
        if _WORKER:
            if narrow:
                self.assertEqual(sys.flags.utf8_mode, 0)
            self.root = Path.cwd().resolve()
            self.home = Path(os.environ["HOME"])
            self.state = Path(os.environ["XDG_STATE_HOME"])
            self.assertEqual(self.home, self.root / "home")
            tempfile.tempdir = os.environ["TMPDIR"]
            self.effects = _Effects(self.root)
            self.addCleanup(self.assertEqual, self.effects.violations, [])
            from recursion_core import _entrypoints
            self.cli = _entrypoints
            method(self)
            return

        with tempfile.TemporaryDirectory(prefix="setup-cli-") as tmp:
            root = Path(tmp).resolve()
            mode = 0 if narrow else sys.flags.utf8_mode
            done = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-X", f"utf8={mode}", str(_HERE),
                 "--worker", self._testMethodName],
                cwd=root, env=_environment(root), capture_output=True, timeout=8,
            )
        self.assertFalse(root.exists())
        self.assertEqual(done.returncode, 0, (done.stdout + done.stderr).decode("ascii", "replace"))
        self.assertEqual(done.stdout, b"")
        self.assertIn(b"Ran 1 test", done.stderr)
        self.assertNotIn(b"skipped=", done.stderr)
    return run


class SetupContracts(unittest.TestCase):
    def command(self, *args, status=0, usage=False, invoke=None):
        with (io.TextIOWrapper(io.BytesIO(), "ascii", errors="strict") as out,
              io.TextIOWrapper(io.BytesIO(), "ascii", errors="strict") as err,
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            code = (invoke or self.cli.main)(list(args))
            out.flush()
            err.flush()
            stdout = out.buffer.getvalue().decode("ascii").replace("\r\n", "\n")
            stderr = err.buffer.getvalue().decode("ascii").replace("\r\n", "\n")
        self.assertEqual(code, status, (args, stdout, stderr))
        if usage:
            self.assertEqual(stdout, "")
            self.assertTrue(stderr.startswith("usage error: "), stderr)
            return stderr
        self.assertEqual(stderr, "")
        self.assertTrue(stdout.endswith("\n"), args)
        return stdout

    def answer(self, *args, status=0, invoke=None):
        raw = self.command(*args, status=status, invoke=invoke)
        answer = json.loads(raw)
        self.assertIs(type(answer), dict)
        self.assertEqual(raw, json.dumps(answer, sort_keys=True, allow_nan=False) + "\n")
        return answer

    def fixture(self, path, data):
        with self.effects.allow_writes():
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o600)

    def trusted_parents(self):
        # Some containers map root-owned ancestors to nobody. Model root ownership
        # above the temporary directory only. Keep real modes, owners below it and FDs.
        parents = {str(p) for p in self.root.parents}
        original = os.lstat

        def metadata(path, **kwargs):
            info = original(path, **kwargs)
            if str(path) in parents and info.st_uid == 65534 and info.st_uid != os.geteuid():
                fields = list(info)
                fields[stat.ST_UID] = 0
                return os.stat_result(fields)
            return info

        self.enterContext(mock.patch.object(os, "lstat", metadata))

    def local_host(self):
        from recursion_core.daemon import crossos_runtime

        self.enterContext(mock.patch.object(sqlite3, "sqlite_version", "3.53.1"))
        self.enterContext(mock.patch.object(sqlite3, "sqlite_version_info", (3, 53, 1)))
        desktop = self.enterContext(mock.patch.object(crossos_runtime, "HostDesktopBackend"))
        desktop.return_value.capabilities.return_value = {
            "display_available": False, "desktop_backend": "headless",
        }

    def confined_doctor(self):
        from recursion_core.setup import doctor

        self.enterContext(mock.patch.object(self.cli, "_linux", return_value=True))
        self.enterContext(mock.patch.object(doctor, "run", functools.partial(doctor.run, root=str(self.home))))

    def rows(self, report, *, local=False):
        stamp = report["generated_at"]
        self.assertRegex(stamp, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
        datetime.datetime.fromisoformat(stamp)
        self.assertIs(type(report["checks"]), list)
        self.assertTrue(report["checks"])
        rows = {}
        for row in report["checks"]:
            key = row["id"] if local else (row["id"], row["subject"])
            self.assertNotIn(key, rows)
            rows[key] = row
            self.assertIs(type(row["detail"]), str)
            self.assertTrue(row["detail"])
            self.assertIn(row["state"], ("ok", "warn", "fail", "unknown"))
            if local:
                self.assertEqual(set(row), {"id", "state", "detail", "data"})
                self.assertIs(type(row["data"]), dict)
            else:
                self.assertEqual(set(row), {"id", "state", "detail", "subject", "fix"})
                for field in ("subject", "fix"):
                    self.assertIsInstance(row[field], (str, type(None)))
        if local:
            self.assertEqual(set(report), {"schema", "generated_at", "platform", "ok", "checks"})
            self.assertEqual(report["schema"], "recursion.crossos_doctor.v1")
            self.assertEqual(set(rows), {"platform.host", "runtime.python", "storage.sqlite",
                                         "host.persistence", "transport.local_control", "host.desktop",
                                         "storage.event_store"})
            self.assertEqual(report["platform"], rows["platform.host"]["data"])
            self.assertIs(report["ok"], all(r["state"] != "fail" for r in rows.values()))
        return rows

    @_sandbox
    def test_offline_manager_plans(self):
        from recursion_core.daemon_install import InstallRefused, plan_commands
        from recursion_core.daemon_install.launchd import plan_commands_darwin
        from recursion_core.hostos.persistence import PersistenceRefused, persistence_for

        target = str(self.home / "Library" / "LaunchAgents" / "recursiond.plist")
        # A lexical Windows projection of the private profile also works on POSIX.
        local = "C:\\" + self.root.name + r"\home\Local"
        windows = persistence_for("win32")
        sid = "S-1-5-21-123-456-789-1001"
        load = ("launchctl", "bootstrap", "gui/501", target)
        unload = ("launchctl", "bootout", "gui/501/recursiond")
        reload_unit = ("systemctl", "--user", "daemon-reload")
        for action, verb, mac in (("install", "enable", (load,)), ("upgrade", "try-restart", (unload, load)),
                                  ("uninstall", "stop", (unload,))):
            with self.subTest(action=action):
                change = ("systemctl", "--user", verb, _UNIT)
                linux = (change, reload_unit) if action == "uninstall" else (reload_unit, change)
                self.assertEqual(plan_commands(action), linux)
                self.assertEqual(plan_commands_darwin(action, 501, "recursiond", plist=target), mac)
                for platform, commands in (("linux", linux), ("darwin", mac), ("win32", ())):
                    host = persistence_for(platform)
                    plan = host.plan_service(action, plist=target, local_appdata=local, user_sid=sid)
                    wire = json.loads(json.dumps(plan.to_dict()))
                    self.assertEqual((wire["action"], wire["platform"]), (action, platform))
                    self.assertEqual(wire["commands"], [list(command) for command in commands])
                    separator = "\\" if platform == "win32" else "/"
                    self.assertEqual(plan.lock_path, plan.state_dir + separator + "recursion-daemon.lock")
                    if platform == "win32":
                        self.assertEqual(plan.state_dir, local + r"\Recursion")
                        self.assertEqual(plan.artifact_kind, "win32_state_dacl")
                        self.assertEqual(plan.artifact_text, f"O:{sid}G:{sid}D:P(A;;FA;;;{sid})")
        with self.assertRaises(PersistenceRefused) as invalid:
            windows.plan_service(local_appdata="relative", user_sid=sid)
        self.assertEqual(invalid.exception.reason, "path_refused")
        for planner, args in ((plan_commands, ()), (plan_commands_darwin, (501, "recursiond"))):
            with self.assertRaises(InstallRefused) as refused:
                planner("start", *args)
            self.assertEqual(refused.exception.kind, "action")

    @unittest.skipUnless(os.name == "posix", "POSIX daemon paths")
    @_sandbox
    def test_renderers_agree_on_literal_interpreter_and_chosen_state(self):
        from recursion_core.daemon_install import daemon_exec_args, render_unit, service_fields
        from recursion_core.daemon_install.launchd import render_plist
        from recursion_core.daemon_install.unit import state_elsewhere

        args = daemon_exec_args(_PYTHON)
        chosen = str(self.state / "A&B")
        unit = render_unit(args, chosen)
        fields = service_fields(unit)
        agent = plistlib.loads(render_plist(args, "recursiond", state_home=chosen))
        expected = [_PYTHON, "-I", "-X", "gil=0", "-m", "recursion_core.daemon"]
        self.assertEqual(agent["ProgramArguments"], expected)
        self.assertEqual(fields["Service.ExecStart"], " ".join(expected).replace("%", "%%"))
        self.assertEqual(agent["EnvironmentVariables"]["XDG_STATE_HOME"], chosen)
        self.assertIsNone(state_elsewhere(unit.encode(), str(self.home), chosen))
        self.assertIsNotNone(state_elsewhere(unit.encode(), str(self.home), str(self.state)))
        self.assertEqual(fields["Service.UnsetEnvironment"], "PYTHONPATH PYTHONHOME")
        self.assertEqual(fields["Service.UMask"], "0077")

    def install_host(self):
        import recursion_core
        from recursion_core.control.commands import setup

        self.trusted_parents()
        self.local_host()
        installer = importlib.import_module("recursion_core.daemon_install.install")
        mounts = self.root / "mountinfo"
        self.fixture(mounts, b"20 1 0:20 / / rw - ext4 local rw\n")
        self.enterContext(mock.patch.object(installer, "_MOUNTINFO", str(mounts)))
        self.enterContext(mock.patch.object(setup, "default_roots", return_value=setup.Roots(str(self.home))))
        self.enterContext(mock.patch.object(sys, "executable", _PYTHON))
        probe = self.enterContext(mock.patch.object(setup, "probe_interpreter", return_value={
            "implementation": "cpython", "version": [3, 14], "free_threaded_build": True,
            "package": recursion_core.__file__,
        }))
        return installer, mounts, probe

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux installer")
    @_sandbox
    def test_install_plan_matches_published_files_without_optional_backend(self):
        from recursion_core.daemon_install import daemon_exec_args
        from recursion_core.hostos.persistence import persistence_for

        _, mounts, probe = self.install_host()
        sys.modules["cryptography"] = None
        preview = persistence_for("linux").plan_service(exec_args=daemon_exec_args(_PYTHON),
                                                        state_home=str(self.state))
        with self.effects.allow_writes():
            plan = self.answer("install")
        probe.assert_called_once_with(_PYTHON)
        unit = self.home / ".config" / "systemd" / "user" / _UNIT
        state = self.state / "recursion"
        stores = state / "plugin-security"
        self.assertEqual((plan["code"], plan["action"], plan["interpreter"]), ("ok", "install", _PYTHON))
        self.assertIs(plan["changed"], True)
        self.assertEqual((plan["unit"], plan["state"]), (str(unit), str(state)))
        self.assertEqual((preview.state_dir, preview.to_dict()["commands"]), (plan["state"], plan["next"]))
        self.assertEqual(preview.artifact_text.encode(), unit.read_bytes())
        self.assertEqual(plan["next"], [["systemctl", "--user", "daemon-reload"],
                                        ["systemctl", "--user", "enable", _UNIT]])
        self.assertIn('Environment="XDG_STATE_HOME=' + str(self.state).replace("%", "%%") + '"',
                      unit.read_text(encoding="utf-8").splitlines())
        self.assertTrue((state / "homes").is_dir())
        self.assertEqual(plan["stores"], [
            {"kind": kind, "path": str(stores / file), "created": True}
            for kind, file in (("breaker_store", "breaker.sqlite3"), ("revocation_store", "revoked.sqlite3"))
        ])
        self.assertIs(plan["ledger"]["created"], False)
        self.assertIn("cryptography", plan["ledger"]["detail"])
        self.assertEqual({p for p in self.root.rglob("*") if p.is_file()},
                         {mounts, unit, stores / "breaker.sqlite3", stores / "revoked.sqlite3"})
        self.assertEqual(list((self.root / "tmp").iterdir()), [])
        self.confined_doctor()
        # Revocation validation works on a disposable copy. Only scratch may change.
        with self.effects.allow_writes(self.root / "tmp"):
            report = self.rows(self.answer("doctor", "--json", status=1))
        self.assertEqual(list((self.root / "tmp").iterdir()), [])
        self.assertEqual(report["plugin.revocation", None]["state"], "ok")
        self.assertEqual(report["daemon.unit", None]["state"], "ok")
        self.assertEqual(report["store.breaker", None]["state"], "ok")
        self.assertEqual(report["backend.cryptography", None]["state"], "fail")

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux installer")
    @_sandbox
    def test_install_refuses_damaged_profile_before_publishing_anything(self):
        installer, _, probe = self.install_host()
        profile = self.home / ".config" / "recursion" / "plugins" / "install.json"
        # Reach the real profile parser regardless of installed extras. No key is needed.
        with mock.patch.object(installer, "_ed25519", return_value=object()):
            for raw in (b'{"trusted_keys":{"private-marker":', b'{"authority_anchor":42}', b'\xff'):
                with self.subTest(raw=raw):
                    self.fixture(profile, raw)
                    answer = self.answer("install", status=1)
                    self.assertEqual(set(answer), {"action", "code", "detail"})
                    self.assertEqual(answer["code"], "plugin_install_config_invalid")
                    self.assertIn("install.json", answer["detail"])
                    self.assertNotIn("private-marker", answer["detail"])
                    self.assertEqual(profile.read_bytes(), raw)
        self.assertEqual(probe.call_count, 3)
        self.assertEqual(list(self.state.iterdir()), [])

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux installer")
    @_sandbox(narrow=True)
    def test_ascii_usage_and_preflight_refusals_never_start_install(self):
        _, _, probe = self.install_host()
        for option in ("--dry-run", "--offline"):
            self.assertIn(option, self.command("install", option, status=2, usage=True))
        os.environ["XDG_STATE_HOME"] = "relative-state"
        for action in ("install", "upgrade"):
            refusal = self.answer(action, status=1)
            self.assertEqual((refusal["action"], refusal["code"]), (action, "state_home_relative"))
            self.assertIn("relative-state", refusal["detail"])
        probe.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "settings require descriptor-relative opens")
    @_sandbox(narrow=True)
    def test_ascii_dry_run_and_diagnostics_recover_from_broken_settings(self):
        self.confined_doctor()
        path = self.home / ".claude" / "settings.json"
        good = json.dumps({"model": "sonnet-4", "projects": {_PROJECT: {"trust": "trusted"}},
                           "env": {"DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
                                   "private": "never-copy-this"}}, ensure_ascii=False).encode()
        base = {"default_engine": "claude_code", "folder_trust": "user_choice"}
        full = dict(base, model="sonnet-4", folders=[{"path": _PROJECT, "trust": "user_choice"}])
        argv = ("import", "--from", "claude")
        self.assertEqual(self.answer(*argv, status=1)["code"], "dry_run_required")
        for raw in (good, good[:-1], good + b"\xff", b'["not a mapping"]', good):
            with self.subTest(raw=raw):
                self.fixture(path, raw)
                valid = raw == good
                plan = self.answer(*argv, "--dry-run")
                self.assertEqual(plan, {"action": "import", "code": "ok", "from": "claude",
                                        "dry_run": True, "wrote": False, "proposal": full if valid else base})
                report = self.answer("doctor", "--json", "--show-remediation", status=1)
                self.assertNotIn("never-copy-this", json.dumps(report))
                check = self.rows(report)["adapter.telemetry", "claude"]
                self.assertEqual(check["state"], "ok" if valid else "unknown")
                self.assertIn("posture hardened" if valid else "posture unparseable", check["detail"])
                fixes = report["remediation"]["adapters"]
                self.assertEqual([(f["adapter"], f["status"]) for f in fixes],
                                 [] if valid else [("claude", "unparseable")])
                self.assertEqual(path.read_bytes(), raw)
        human = self.command("--human", *argv, "--dry-run")
        self.assertIn(r"/work/caf\u00e9/\u96ea", human)
        self.assertNotIn("never-copy-this", human)

    @_sandbox(narrow=True)
    def test_ascii_doctor_missing_backend_blocks_up_but_native_is_optional(self):
        self.local_host()
        self.home = self.home / "caf\u00e9"
        self.confined_doctor()
        sys.modules["cryptography"] = sys.modules["csl_recursion_native"] = None
        report = self.answer("doctor", "--json", "--show-native", "--show-local", status=1)
        self.assertEqual(set(report), {"generated_at", "checks", "native", "local"})
        self.assertIs(report["native"]["loaded"], False)
        self.assertIs(report["native"]["disabled"], False)
        self.rows(report["local"], local=True)
        self.assertIs(report["local"]["ok"], True)
        rows = self.rows(report)
        self.assertIn("caf\u00e9", rows["daemon.unit", None]["detail"])
        backend = rows["backend.cryptography", None]
        self.assertEqual(backend["state"], "fail")
        self.assertIn("signature_backend_unavailable", backend["detail"])
        self.assertIn("pip install", backend["fix"])
        self.assertIn("cryptography", backend["fix"])
        self.assertEqual(rows["systemd.user_manager", None]["state"], "unknown")
        self.assertEqual(rows["systemd.linger", None]["state"], "unknown")
        engines = [r for (key, _), r in rows.items() if key == "engine.binary"]
        self.assertIn("codex", [r["subject"] for r in engines])
        self.assertEqual({r["state"] for r in engines}, {"unknown"})
        text = self.command("--human", "doctor", "--show-native", "--show-local", status=1)
        self.assertIn(r"caf\u00e9", text)
        self.assertIn(r"caf\u00e9", self.command("--human", "doctor", "--json", status=1))
        for line in ("backend.cryptography: fail", "native.accelerator: fallback", "local.runtime.python: ok"):
            self.assertIn(line, text)
        if sys.platform.startswith("linux"):
            blocked = self.answer("up", status=1)
            self.assertEqual(blocked["code"], "doctor_failed")
            self.assertEqual(blocked["failed"], [row["id"] for row in report["checks"]
                                                 if row["state"] == "fail" and row["id"] != "daemon.socket"])

    @_sandbox(narrow=True)
    def test_ascii_plain_doctor_and_json_agree_on_nonblocking_findings(self):
        from recursion_core.setup import doctor

        # Exercise the real collection, normalization, exit decision and both renderers.
        probes = {key: lambda: {"state": "ok", "detail": "ready"} for key in doctor._IDS}
        probes["systemd.linger"] = lambda: {"state": "warn", "detail": "off", "fix": "enable linger"}
        probes["engine.binary"] = lambda: [{"subject": "codex", "state": "unknown", "detail": "missing"}]
        collect = doctor.run
        with (mock.patch.object(self.cli, "_linux", return_value=True),
              mock.patch.object(doctor, "run", lambda _: collect(probes))):
            report = self.answer("doctor", "--json")
            text = self.command("doctor")
        self.assertEqual(set(report), {"generated_at", "checks"})
        rows = self.rows(report)
        self.assertEqual(rows["systemd.linger", None]["state"], "warn")
        self.assertEqual(rows["engine.binary", "codex"]["state"], "unknown")
        self.assertIn("systemd.linger: warn  off\n  next: enable linger\n", text)
        self.assertIn("engine.binary (codex): unknown  missing\n", text)
        self.assertEqual(len(text.splitlines()), len(rows) + 1)

    @_sandbox(narrow=True)
    def test_ascii_local_diagnostics_and_exit_status(self):
        self.local_host()
        for version, code in (("3.53.1", 0), ("3.51.2", 1)):
            with self.subTest(version=version), mock.patch.object(sqlite3, "sqlite_version", version):
                report = self.answer("local-doctor", "--json", status=code)
                rows = self.rows(report, local=True)
                self.assertIs(report["ok"], code == 0)
                self.assertEqual(report["platform"]["sys_platform"], sys.platform)
                self.assertEqual(rows["storage.sqlite"]["data"]["sqlite_version"], version)
                for key in ("storage.sqlite", "storage.event_store"):
                    self.assertEqual(rows[key]["state"], "fail" if code else "ok")
                text = self.command("local-doctor", status=code)
                self.assertEqual(text.splitlines(), [f"{r['id']}: {r['state']}  {r['detail']}"
                                                     for r in report["checks"]])
        self.assertIn("--bad-option", self.command("local-doctor", "--bad-option", status=2, usage=True))

    @unittest.skipUnless(os.name == "posix", "owner-only endpoint file through real POSIX reader")
    @_sandbox
    def test_corrupt_runtime_json_fails_closed_until_repaired(self):
        from recursion_core.daemon.crossos_runtime import run_local_doctor_cli

        self.local_host()
        self.trusted_parents()
        endpoint = Path(os.environ["XDG_RUNTIME_DIR"]) / "control.endpoint.json"
        invoke = functools.partial(run_local_doctor_cli, environ={"RECURSION_LOCAL_ENDPOINT": str(endpoint)})
        marker = "ab" * 32
        good = json.dumps({"v": 1, "transport": "loopback_auth", "host": "127.0.0.1", "port": 8765,
                           "token": marker, "pid": 7, "started_ns": 123}).encode("ascii")
        for raw in (good, good[:-1], good + b"\xff", good[:-1] + b',"port":8765}', b"{}", good):
            with self.subTest(raw=raw):
                self.fixture(endpoint, raw)
                valid = raw == good
                report = self.answer("--json", invoke=invoke, status=0 if valid else 1)
                self.assertNotIn(marker, json.dumps(report))
                row = self.rows(report, local=True)["transport.local_control"]
                self.assertEqual(row["state"], "ok" if valid else "fail")
                self.assertIs(row["data"]["endpoint_verified"], valid)
                self.assertEqual(row["data"]["endpoint_path"], str(endpoint))
                if valid:
                    self.assertEqual(row["data"]["endpoint_transport"], "loopback_auth")
                else:
                    self.assertIn("endpoint refused", row["detail"])
                    self.assertNotIn("endpoint_transport", row["data"])
                self.assertEqual(endpoint.read_bytes(), raw)

    @_sandbox
    def test_windows_and_macos_refuse_linux_commands_before_dispatch(self):
        for platform in ("win32", "darwin"):
            with self.subTest(platform=platform), mock.patch.object(sys, "platform", platform):
                for action in ("install", "upgrade", "uninstall", "provision", "import"):
                    refusal = self.answer(action, status=1)
                    self.assertEqual(refusal["code"], "platform_unsupported")
                    self.assertIn(platform, refusal["detail"])
                    self.assertIn("local-doctor", refusal["detail"])
                self.assertNotIn("recursion_core.control.commands.setup", sys.modules)
                self.assertNotIn("recursion_core.setup.import_", sys.modules)

    @_sandbox
    def test_windows_defaults_and_doctor_do_not_assume_native_windows(self):
        import sysconfig
        from recursion_core.daemon._crossos_cli import default_local_dirs

        self.local_host()
        sysconfig.get_config_vars()
        native = hasattr(sys, "getwindowsversion")
        base = Path(os.environ["LOCALAPPDATA"]) / "Recursion"
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(os, "name", "nt"):
            self.assertEqual(default_local_dirs(), (str(base / "state"), str(base / "runtime")))
            report = self.answer("doctor", "--json")
        rows = self.rows(report, local=True)
        self.assertEqual(report["platform"]["normalized"], "win32")
        self.assertIs(report["platform"]["native_win32"], native)
        transport = rows["transport.local_control"]
        self.assertEqual(transport["data"]["selected_transport"], "loopback_auth")
        self.assertIs(transport["data"]["backend_ready"], native)
        self.assertIs(rows["host.persistence"]["data"]["ready"], native)
        for key in ("transport.local_control", "host.persistence", "platform.host"):
            self.assertEqual(rows[key]["state"], "ok" if native else "warn")


if __name__ == "__main__":
    if _WORKER:
        sys.path.insert(0, str(_HERE.parents[3]))
        unittest.main(argv=[sys.argv[0], "SetupContracts." + sys.argv[2]])
    else:
        unittest.main()
