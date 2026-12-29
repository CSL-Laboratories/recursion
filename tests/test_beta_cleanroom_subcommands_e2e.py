"""Offline contracts for the three console scripts in the 0.1.0b1 wheel."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from itertools import product
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import tomllib
import unittest
import zipfile


ROOT = Path(__file__).absolute().parents[1]
VERSION = "0.1.0b1"
DAEMONS = ("recursion", "recursiond")
CONTROL = "recursion-control"
SCRIPTS = (*DAEMONS, CONTROL)
LINUX = sys.platform.startswith("linux")
WINDOWS = sys.platform == "win32"
FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
DAEMON_BUILD = FREE_THREADED and sys.version_info[:2] == (3, 14) and sys.implementation.name == "cpython"
LINUX_ONLY = ("install", "upgrade", "uninstall", "config-view", "observe", "import",
              "provision", "up", "explain")
COMMANDS = (*LINUX_ONLY, "doctor", "local-doctor", "local-serve", "serve", "tui")
CONTROL_COMMANDS = ("list", "status", "stop", "start", "conditions", "approval")


# A .pth import runs once per interpreter even when site visits the directory twice.
# Write violations immediately so catching an exception cannot hide an attempt.
PROBE = r'''
import atexit
import faulthandler
import json
import os
import sys

log = os.environ["PROBE_LOG"]
endpoint = os.environ.get("PROBE_SOCKET")


def record(value):
    with open(log, "a", encoding="ascii") as stream:
        stream.write(json.dumps(value) + "\n")


def audit(event, args):
    if event == "cleanroom.ready":
        record(["ready", sys.flags.utf8_mode, sys.stdout.encoding, sys.flags.no_user_site,
                sys.dont_write_bytecode, getattr(sys, "_is_gil_enabled", lambda: True)()])
        return
    if event.startswith("socket."):
        # Only the absent control socket inside this test's private runtime is local.
        if endpoint:
            import _socket
            if event == "socket.__new__" and args[1] == _socket.AF_UNIX:
                return
            if event == "socket.connect" and args[0].family == _socket.AF_UNIX and args[1] == endpoint:
                record("local connect")
                return
    elif event == "os.exec" and os.environ.get("PROBE_EXEC"):
        if args[0] == sys.executable and list(args[1]) == [
            sys.executable, "-X", "gil=0", "-m", "recursion_core.daemon", "--help"
        ]:
            return
    elif event not in ("subprocess.Popen", "_winapi.CreateProcess", "os.system", "os.fork",
                       "os.forkpty", "os.exec", "os.posix_spawn", "os.spawn", "os.startfile"):
        return
    record(["blocked", event])
    os._exit(97)


@atexit.register
def finished():
    record(["done", sys.modules["recursion_core"].__file__])


sys.addaudithook(audit)
sys.audit("cleanroom.ready")
# Bound the interpreter itself too, including behind a Windows launcher.
faulthandler.dump_traceback_later(45, exit=True)
'''


def runtime_dir(tmp):
    return tmp / "r"


def control_socket(tmp):
    return runtime_dir(tmp) / "recursion" / "control.sock"


def clean_environment(tmp):
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "SYSTEMDRIVE"}}
    home = tmp / "home"
    home.mkdir(mode=0o700)
    env.update(
        HOME=str(home), USERPROFILE=str(home), LOCALAPPDATA=str(home / "local"),
        APPDATA=str(home / "appdata"), XDG_CONFIG_HOME=str(home / "config"),
        XDG_CACHE_HOME=str(home / "cache"), XDG_DATA_HOME=str(home / "data"),
        XDG_STATE_HOME=str(home / "state"), XDG_RUNTIME_DIR=str(runtime_dir(tmp)),
        TMP=str(tmp), TEMP=str(tmp), TMPDIR=str(tmp), UV_CACHE_DIR=str(tmp / "cache"),
        PIP_CONFIG_FILE=os.devnull, PIP_DISABLE_PIP_VERSION_CHECK="1",
        PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1", NO_COLOR="1",
        PYTHONUTF8="1", COLUMNS="100", LC_ALL="C",
    )
    if FREE_THREADED:
        env["PYTHON_GIL"] = "0"
    return env


def diagnostic(data):
    return data.decode("utf-8", "replace") if isinstance(data, bytes) else data or ""


@contextmanager
def report_timeouts():
    try:
        yield
    except subprocess.TimeoutExpired as exc:
        raise AssertionError(
            f"{exc}\nstdout: {diagnostic(exc.stdout)}\nstderr: {diagnostic(exc.stderr)}"
        ) from exc


def run_process(argv, cwd, env):
    with report_timeouts():
        return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=60)


def prepare(argv, tmp, env):
    result = run_process(argv, tmp, env)
    if result.returncode:
        raise AssertionError((argv, result.returncode, result.stdout, result.stderr))
    return result.stdout


def build_wheel(tmp, env, packaging):
    dist = tmp / "dist"
    config = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))
    uv = os.environ.get("RECURSION_PACKAGING_UV") or shutil.which("uv")
    if packaging["_compatible_uv"](uv, config):
        prepare([uv, "build", "--offline", "--no-config", "--wheel", "--out-dir", dist, ROOT], tmp, env)
    else:
        packaging["build_stdlib"](ROOT, dist, config)
    stem = f"csl_recursion-{VERSION}"
    wheel = dist / f"{stem}-py3-none-any.whl"
    with zipfile.ZipFile(wheel) as archive:
        packaging["_check_wheel"](archive, ROOT, config, stem + ".dist-info")
    return wheel


def run_case(check, script, args, utf8):
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory), script, args, utf8)


class BetaCleanroomSubcommands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.room = tempfile.TemporaryDirectory()
        # unittest also runs class cleanups when setup fails before teardown.
        cls.addClassCleanup(cls.room.cleanup)
        tmp = Path(cls.room.name)
        if Path(os.path.realpath(tmp)).is_relative_to(os.path.realpath(ROOT)):
            raise AssertionError("cleanroom requires a temp directory outside the checkout")
        env = clean_environment(tmp)
        packaging = runpy.run_path(str(ROOT / "tools" / "check_beta_packaging.py"))
        wheel = build_wheel(tmp, env, packaging)
        # The offline installer targets a pip-free venv with host pip when available.
        with report_timeouts():
            packaging["_install"](wheel, tmp, tmp, env)
        venv = tmp / "venv"
        cls.bin_dir = venv / ("Scripts" if WINDOWS else "bin")
        cls.ext = ".exe" if WINDOWS else ""
        python = cls.bin_dir / ("python" + cls.ext)
        query = "import sysconfig; print(sysconfig.get_path('purelib'))"
        site = Path(prepare([python, "-B", "-c", query], tmp, env).decode("utf-8").strip())
        if not site.is_relative_to(venv):
            raise AssertionError(site)
        cls.package = site / "recursion_core" / "__init__.py"
        (site / "_beta_probe.py").write_text(PROBE, encoding="ascii", newline="\n")
        (site / "00_beta.pth").write_bytes(b"import _beta_probe\n")

    @classmethod
    def tearDownClass(cls):
        cls.room.cleanup()
        if Path(cls.room.name).exists():
            raise AssertionError(cls.room.name)

    def run_cases(self, scripts, commands, check):
        # Only the runner thread enters subTest or updates the unittest result.
        with ThreadPoolExecutor(max_workers=min(12, (os.cpu_count() or 1) + 4)) as pool:
            jobs = [(script, args, utf8, pool.submit(run_case, check, script, args, utf8))
                    for script, args, utf8 in product(scripts, commands, (0, 1))]
            self.assertTrue(jobs)
            for script, args, utf8, job in jobs:
                with self.subTest(script=script, args=args, utf8=utf8):
                    job.result()

    def invoke(self, tmp, script, args, utf8, *, control_call=False):
        # Console launchers take interpreter settings through the environment.
        encoding = "utf-8" if utf8 else "ascii"
        log = tmp / "audit"
        cwd = tmp / "empty"
        cwd.mkdir()
        env = dict(clean_environment(tmp), PYTHONUTF8=str(utf8), PYTHONIOENCODING=encoding + ":strict",
                   PROBE_LOG=str(log))
        reexec = LINUX and DAEMON_BUILD and args == ("serve", "--help")
        if reexec:
            env["PROBE_EXEC"] = "1"
        endpoint = control_socket(tmp)
        local = control_call and not WINDOWS and len(os.fsencode(endpoint)) <= 107
        if local:
            env["PROBE_SOCKET"] = str(endpoint)
        self.assertEqual(list(cwd.iterdir()), [])
        result = run_process([self.bin_dir / (script + self.ext), *args], cwd, env)
        self.assertEqual(list(cwd.iterdir()), [])
        self.assertFalse(runtime_dir(tmp).exists())
        self.assertTrue(log.is_file(), result)
        events = [json.loads(line) for line in log.read_text("ascii").splitlines()]
        ready = ["ready", utf8, encoding, 1, True, not FREE_THREADED]
        expected = [ready] * (2 if reexec else 1)
        if local:
            expected.append("local connect")
        expected.append(["done", str(self.package)])
        self.assertEqual(events, expected, result)
        streams = []
        for data in (result.stdout, result.stderr):
            value = data.decode("ascii").replace("\r\n", "\n")
            self.assertNotRegex(value, r"(?i)traceback|unicodeencodeerror|[\x00-\x08\x0b-\x1f\x7f]")
            if value:
                self.assertTrue(value.endswith("\n"), value)
            streams.append(value)
        return result.returncode, *streams

    def success(self, tmp, script, args, utf8):
        rc, out, err = self.invoke(tmp, script, args, utf8)
        self.assertEqual((rc, err), (0, ""), out)
        return out

    def document(self, tmp, script, args, utf8, *, control_call=False):
        rc, out, err = self.invoke(tmp, script, args, utf8, control_call=control_call)
        self.assertEqual(err, "")
        self.assertEqual(len(out.splitlines()), 1, out)
        body = json.loads(out)
        self.assertIsInstance(body, dict)
        return rc, body

    def test_version_and_command_inventory(self):
        def check(tmp, script, args, utf8):
            out = self.success(tmp, script, args, utf8)
            if args == ("--version",):
                self.assertEqual(out, VERSION + "\n")
                return
            self.assertTrue(out.startswith(f"usage: {script} "), out)
            self.assertIn("--version", out)
            if script == CONTROL:
                self.assertIn("{" + ",".join(CONTROL_COMMANDS) + "}", out)
                self.assertIn("recursion-control ping", out)
            else:
                names = re.findall(r"^    ([a-z-]+)\s+", out, re.MULTILINE)
                self.assertCountEqual(names, COMMANDS)

        self.run_cases(SCRIPTS, [("--version",), ("--help",)], check)

    def platform_refusal(self, tmp, script, args, utf8):
        rc, body = self.document(tmp, script, args, utf8)
        self.assertEqual(rc, 1)
        self.assertEqual(set(body), {"code", "detail"})
        self.assertEqual(body["code"], "platform_unsupported")
        for hint in (sys.platform, f"{script} local-doctor", f"{script} local-serve --with-gui"):
            self.assertIn(hint, body["detail"])

    def test_daemon_subcommand_help(self):
        def check(tmp, script, args, utf8):
            command = args[0]
            if not LINUX and command in LINUX_ONLY:
                self.platform_refusal(tmp, script, args, utf8)
            elif LINUX and command == "serve" and not DAEMON_BUILD:
                rc, body = self.document(tmp, script, args, utf8)
                self.assertEqual((rc, body["code"]), (1, "build_not_free_threaded"))
                self.assertIn("free-threaded CPython 3.14", body["detail"])
            else:
                out = self.success(tmp, script, args, utf8)
                if command == "tui":
                    self.assertTrue(out.startswith("usage: recursion-tui "), out)
                    self.assertIn("--plain", out)
                    return
                if LINUX and command == "serve":
                    self.assertTrue(out.startswith("usage: "), out)
                    self.assertIn("--sweep-seconds", out)
                else:
                    self.assertTrue(out.startswith(f"usage: {script} {command} "), out)
                if command in {"serve", "local-serve"}:
                    self.assertIn("--gui-port", out)
                else:
                    self.assertIn("--help", out)
                if command == "observe":
                    self.assertIn("--json", out)
                    self.assertNotIn("--gui-port", out)

        self.run_cases(DAEMONS, [(name, "--help") for name in COMMANDS], check)

    def test_control_subcommand_help(self):
        def check(tmp, script, args, utf8):
            name = " ".join(args[:-1])
            out = self.success(tmp, script, args, utf8)
            self.assertTrue(out.startswith(f"usage: {CONTROL} {name} "), out)
            self.assertIn("--help", out)

        names = (*CONTROL_COMMANDS, "approval list", "approval open", "approval answer")
        self.run_cases([CONTROL], [(*name.split(), "--help") for name in names], check)

    def usage_cases(self, scripts, cases):
        def check(tmp, script, args, utf8):
            rc, out, err = self.invoke(tmp, script, args, utf8)
            self.assertEqual((rc, out), (2, ""), err)
            lines = err.splitlines()
            if not args and script in DAEMONS:
                self.assertTrue(lines.pop(0).startswith(f"usage: {script} "))
            self.assertEqual(len(lines), 1, err)
            self.assertTrue(lines[0].startswith("usage error: "), err)
            self.assertIn(cases[args], lines[0])

        self.run_cases(scripts, cases, check)

    def test_daemon_usage_errors(self):
        cases = {
            (): "a command is required",
            ("version",): "invalid choice",
            ("--version", "extra"): "--version takes no other arguments",
            ("--bogus", "install", "--help"): "unrecognized option --bogus",
            ("local-doctor", "--runtime-dir"): "expected one argument",
            ("local-doctor", "--bogus"): "unrecognized arguments: --bogus",
            ("local-serve", "--transport", "tcp"): "invalid choice",
            ("local-serve", "--gui-port", "bad"): "invalid int value",
            ("local-serve", "--gui-port=65536"): "between 0 and 65535",
            ("--human", "serve"): "--human does not apply to serve",
        }
        if LINUX:
            cases.update({("import",): "--from", ("explain",): "code"})
        else:
            cases[("serve", "--gui-port", "-1")] = "between 0 and 65535"
        self.usage_cases(DAEMONS, cases)

    def test_control_usage_errors(self):
        self.usage_cases([CONTROL], {
            (): "required",
            ("unknown-command",): "invalid choice",
            ("--bogus",): "unrecognized arguments: --bogus",
            ("list", "--bogus"): "unrecognized arguments: --bogus",
            ("status",): "run_id",
            ("stop",): "run_id",
            ("start",): "--tenant",
            ("start", "--tenant", " "): "must not be empty",
            ("approval", "list", "--state", "bad"): "invalid choice",
            ("approval", "answer", "a", "deny", "--revision", "0", "--digest", "d"):
                "revision must be positive",
        })

    def test_doctor_without_daemon(self):
        def check(tmp, script, args, utf8):
            args = (*args, "--runtime-dir", str(runtime_dir(tmp)))
            rc, report = self.document(tmp, script, args, utf8)
            self.assertEqual(report["schema"], "recursion.crossos_doctor.v1")
            self.assertEqual(report["platform"]["sys_platform"], sys.platform)
            self.assertIs(report["platform"]["native_win32"], WINDOWS)
            rows = {row["id"]: row for row in report["checks"]}
            self.assertIs(report["ok"], all(row["state"] != "fail" for row in rows.values()))
            self.assertEqual(rc, 0 if report["ok"] else 1)
            self.assertIs(report["native"]["loaded"], False)
            self.assertEqual(rows["native.accelerator"]["state"], "fallback")
            self.assertIs(rows["runtime.python"]["data"]["gil_enabled"], not FREE_THREADED)
            transport = rows["transport.local_control"]
            self.assertEqual(transport["state"], "warn", transport)
            self.assertIn("no daemon endpoint present", transport["detail"])
            self.assertIs(transport["data"]["endpoint_verified"], False)
            kind = "loopback_auth" if WINDOWS else "unix"
            self.assertEqual(transport["data"]["selected_transport"], kind)

        names = ("local-doctor",) if LINUX else ("local-doctor", "doctor")
        self.run_cases(DAEMONS, [(name, "--json", "--show-native") for name in names], check)

    def test_daemon_refusal(self):
        def check(tmp, script, args, utf8):
            if LINUX:
                self.assertEqual(self.document(tmp, script, args, utf8), (1, {
                    "code": "control_api_unavailable", "detail": "linux_requires_unix_peercred_transport",
                }))
            else:
                self.platform_refusal(tmp, script, args, utf8)

        args = ("local-serve", "--once", "--transport", "loopback_auth") if LINUX else ("up",)
        self.run_cases(DAEMONS, [args], check)

    def test_control_without_daemon(self):
        def check(tmp, script, args, utf8):
            detail = "platform_unsupported" if WINDOWS else "connect:FileNotFoundError"
            if not WINDOWS and len(os.fsencode(control_socket(tmp))) > 107:
                detail = "connect:InsecureSocketPath"
            rc, answer = self.document(tmp, script, args, utf8, control_call=True)
            self.assertEqual(rc, 1)
            self.assertEqual(answer, {"code": "control_api_unavailable", "delivered": False,
                                      "detail": detail})
            self.assertIs(answer["delivered"], False)

        commands = [("ping",), ("status", "absent"), ("stop", "absent"), ("list",), ("approval", "list")]
        self.run_cases([CONTROL], commands, check)


if __name__ == "__main__":
    unittest.main()
