#!/usr/bin/env python3
"""Verify a single beta wheel offline under both UTF-8 modes of each Python.

Use --wheel PATH [--python EXE ...] [--json]. The optional --require-built-wheel
turns a missing input into a verification failure for release automation.
Only the artifact supplied by the caller is ever installed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import zipfile
from contextlib import contextmanager, suppress
from email import policy
from email.parser import BytesParser
from pathlib import Path

if __package__:
    from . import check_beta_packaging as beta
else:
    import check_beta_packaging as beta


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inspect_wheel(wheel, config):
    project = config["project"]
    stem = beta._stem(project)
    require((project["name"], project["version"]) == ("csl-recursion", "0.1.0b1"),
            "unexpected beta project or version")
    require(wheel.name == stem + "-py3-none-any.whl", "incorrect wheel name, version or tag")
    info = stem + ".dist-info"
    with zipfile.ZipFile(wheel) as archive:
        # Includes the manifest, exclusions, binary scan, WHEEL and script targets.
        beta._check_wheel(archive, beta.REPO, config, info)
        raw = archive.read(info + "/METADATA")
    headers = BytesParser(policy=policy.default).parsebytes(raw, headersonly=True)
    require(not headers.defects and headers.get_unixfrom() is None, "invalid METADATA headers")
    extras = project["optional-dependencies"]
    expected = {
        "Name": [project["name"]],
        "Version": [project["version"]],
        "Requires-Python": [project["requires-python"]],
        "License-Expression": [project["license"]],
        "Provides-Extra": list(extras),
        "Requires-Dist": project["dependencies"] + [
            f"{dep}; extra == '{extra}'" for extra, deps in extras.items() for dep in deps
        ],
    }
    for key, values in expected.items():
        normalize = beta._requirement if key == "Requires-Dist" else str
        actual = [normalize(value.strip()) for value in headers.get_all(key, [])]
        require(sorted(actual) == sorted(map(normalize, values)), f"incorrect METADATA {key}")


def real(path):
    return Path(os.path.realpath(path, strict=True))


class _Cleanroom(tempfile.TemporaryDirectory):
    """On Windows a folder can be held for a moment after its process was killed. The removal then fails, which
    would replace the reason of the failure, or it is accepted and the folder stays until the holder is gone."""

    def cleanup(self):
        for delay in (0.05, 0.1, 0.2, 0.4, 0.8):
            with suppress(PermissionError):
                super().cleanup()
                if not os.path.lexists(self.name):
                    return
            time.sleep(delay)
        super().cleanup()


@contextmanager
def _output_file():
    """A temporary file that is gone on return, although a killed child can keep its handle for a moment."""
    try:
        with tempfile.TemporaryFile() as stream:
            yield stream
    finally:
        for delay in (0.005, 0.01, 0.05, 0.1, 0.2, 0.4):
            if not isinstance(stream.name, str) or not os.path.lexists(stream.name):
                break
            time.sleep(delay)


def cleanroom():
    base = real(tempfile.gettempdir())
    require(not base.is_relative_to(beta.REPO), "temporary directory inside checkout")
    return _Cleanroom(dir=base)


def _posix_run(argv, cwd, env, timeout):
    proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            start_new_session=True, encoding="utf-8", errors="replace")
    try:
        out, err = proc.communicate(timeout=timeout)
    except BaseException:
        # The group may still own the pipes after its leader has exited.
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        with suppress(subprocess.TimeoutExpired):
            proc.communicate(timeout=0.5)
        with suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=0.5)
        raise
    else:
        # Like the Windows job object: nothing the command left in the background outlives it.
        with suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, signal.SIGKILL)
    finally:
        proc.stdout.close()
        proc.stderr.close()
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)


if os.name == "nt":
    import ctypes
    from ctypes.wintypes import DWORD, HANDLE

    class _BasicLimits(ctypes.Structure):
        _fields_ = [
            ("time_limits", ctypes.c_int64 * 2), ("flags", DWORD),
            ("working_set", ctypes.c_size_t * 2), ("process_limit", DWORD),
            ("affinity", ctypes.c_size_t), ("priority", DWORD), ("scheduling", DWORD),
        ]

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = [("basic", _BasicLimits), ("io", ctypes.c_uint64 * 6),
                    ("memory", ctypes.c_size_t * 4)]

    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel.CreateJobObjectW.restype = HANDLE
    _kernel.SetInformationJobObject.argtypes = (HANDLE, ctypes.c_int, ctypes.c_void_p, DWORD)
    _kernel.AssignProcessToJobObject.argtypes = (HANDLE, HANDLE)
    _kernel.CloseHandle.argtypes = (HANDLE,)
    _resume = ctypes.WinDLL("ntdll").NtResumeProcess
    _resume.argtypes = (HANDLE,)

    def _windows_run(argv, cwd, env, timeout):
        # File handles avoid pipe reader threads waiting for EOF from a descendant.
        with _output_file() as out, _output_file() as err:
            job = _kernel.CreateJobObjectW(None, None)
            if not job:
                raise ctypes.WinError(ctypes.get_last_error())
            proc = None
            try:
                limits = _ExtendedLimits()
                limits.basic.flags = 0x2000  # Terminate members on last handle release.
                if not _kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
                    raise ctypes.WinError(ctypes.get_last_error())
                # CREATE_SUSPENDED prevents a race with the first grandchild.
                proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                        stdout=out, stderr=err, creationflags=0x4)
                if not _kernel.AssignProcessToJobObject(job, int(proc._handle)):
                    raise ctypes.WinError(ctypes.get_last_error())
                if _resume(int(proc._handle)) != 0:
                    raise OSError("could not resume job")
                proc.wait(timeout=timeout)
            finally:
                _kernel.CloseHandle(job)
                if proc is not None and proc.poll() is None:
                    with suppress(OSError):
                        proc.kill()
                    with suppress(subprocess.TimeoutExpired):
                        proc.wait(timeout=1)
            out.seek(0)
            err.seek(0)
            return subprocess.CompletedProcess(argv, proc.returncode, _text(out), _text(err))

    def _text(stream):
        return stream.read().decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def run(argv, cwd, env, label, expected=0, *, timeout=90):
    try:
        runner = _windows_run if os.name == "nt" else _posix_run
        result = runner(argv, cwd, env, timeout)
    except subprocess.TimeoutExpired:
        raise ValueError(f"{label} timed out") from None
    except OSError as exc:
        raise ValueError(f"{label} could not start ({type(exc).__name__})") from None
    require("Traceback" not in result.stdout + result.stderr, f"{label} produced a traceback")
    allowed = expected if isinstance(expected, tuple) else (expected,)
    require(result.returncode in allowed, f"{label} exited {result.returncode}, expected {expected}")
    return result


def unpack(wheel, library, scripts, python):
    """Install only the already validated, purelib-only layout of this project."""
    with zipfile.ZipFile(wheel) as archive:
        archive.extractall(library)
    for name, target in beta.SCRIPTS.items():
        module, function = target.split(":")
        path = scripts / name
        body = (f"#!{python}\nfrom {module} import {function}\n"
                f"raise SystemExit({function}())\n")
        path.write_text(body, encoding="utf-8", newline="\n")
        path.chmod(0o755)


def install(exe, flags, wheel, tmp, cwd, env):
    # Use pip's --python support as in the packaging smoke test. The target
    # environment itself never needs pip, ensurepip or network access.
    host = [exe, *flags]
    run([*host, "-m", "venv", "--without-pip", tmp / "venv"], cwd, env, "venv")
    python = beta._executable(tmp, "python")
    has_pip = run([*host, "-c", "from importlib.util import find_spec; print(find_spec('pip') is not None)"],
                  cwd, env, "pip discovery").stdout.strip()
    if has_pip == "True":
        run([*host, "-m", "pip", "--python", python, "install", "--no-index",
             "--no-deps", "--no-cache-dir", "--no-compile", "-q", wheel], cwd, env, "pip install")
        return "pip"
    require(has_pip == "False", "unexpected pip discovery output")
    query = "import json, sysconfig; print(json.dumps(sysconfig.get_path('purelib')))"
    library = real(json.loads(run([python, *flags, "-c", query], cwd, env, "purelib").stdout))
    require(real(tmp / "venv") in library.parents, "purelib outside venv")
    unpack(wheel, library, python.parent, python)
    return "stdlib"


PROBE = """
import sys

blocked = []
def offline(event, args):
    if event in ("socket.connect", "socket.create_connection", "urllib.Request",
                 "urllib.request", "socket.getaddrinfo", "socket.gethostbyname",
                 "socket.gethostbyaddr", "socket.getnameinfo", "socket.sendto", "socket.sendmsg"):
        blocked.append(event)
        raise RuntimeError("blocked outbound " + event)

sys.addaudithook(offline)

import importlib.metadata as metadata
import importlib.util
import json
import os
import platform
import sysconfig
import recursion_core

print(json.dumps(dict(
    platform=sys.platform,
    python_version=platform.python_version(),
    utf8_mode=sys.flags.utf8_mode,
    gil_enabled=getattr(sys, "_is_gil_enabled", lambda: True)(),
    daemon_build=(sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14)
                  and bool(sysconfig.get_config_var("Py_GIL_DISABLED"))),
    optional_extras_absent=importlib.util.find_spec("cryptography") is None,
    version=metadata.version("csl-recursion"),
    origin=recursion_core.__file__,
    library=sysconfig.get_path("purelib"),
    isolated=(not os.listdir() and sys.flags.no_user_site and
              "PYTHONPATH" not in os.environ and "PYTHONUTF8" not in os.environ),
)))
if blocked:
    raise SystemExit("outbound attempt in runtime probe")
"""


PROBE_FIELDS = {"platform", "python_version", "utf8_mode", "gil_enabled", "daemon_build", "optional_extras_absent",
                "version", "origin", "library", "isolated"}


def receipt(text):
    """Decode the probe's one object. The probed package can print too, so take exactly its fields, once each."""
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs), "runtime probe repeated a field")
        return dict(pairs)

    data = json.loads(text, object_pairs_hook=unique)
    require(isinstance(data, dict) and data.keys() == PROBE_FIELDS, "unexpected runtime probe fields")
    return data


def probe(command, tmp, cwd, env, mode, version, cell):
    data = receipt(run([*command, "-c", PROBE], cwd, env, "runtime probe").stdout)
    origin = real(data.pop("origin"))
    library = real(data.pop("library"))
    isolated = data.pop("isolated")
    daemon_build = data.pop("daemon_build")
    require(data["utf8_mode"] == mode, "wrong UTF-8 mode")
    cell.update(data)
    require(isolated, "unexpected working directory or Python environment")
    require(real(tmp / "venv") in library.parents and library in origin.parents
            and not origin.is_relative_to(beta.REPO), "import outside cleanroom")
    cell["import_in_venv"] = True
    require(cell["version"] == version, "installed version mismatch")
    require(cell["optional_extras_absent"], "unexpected plugins extra")
    if not cell["platform"].startswith("linux"):
        return "local_runtime"
    return "linux_free_threaded" if daemon_build else "build_not_free_threaded"


def script_path(command, tmp, cell, name):
    return beta._executable(tmp, name) if cell["install_method"] == "pip" else command[0].parent / name


def check_native_doctor(command, script, tmp, cwd, env):
    """Without the optional native wheel, the doctor still answers valid JSON and opens no outside connection."""
    guard = tmp / "doctor-guard"
    loaded = beta.write_network_guard(guard, guard / "blocked.log")
    env = {k: v for k, v in env.items() if not k.upper().startswith("RECURSION_")} | {"PYTHONPATH": str(guard)}
    result = run([*command, script, "local-doctor", "--show-native", "--json", "--state-dir", tmp / "s",
                  "--runtime-dir", tmp / "r"], cwd, env, "recursion local-doctor", (0, 1))
    require(loaded.is_file() and not (guard / "blocked.log").stat().st_size, "local-doctor network guard failed")
    report = json.loads(result.stdout)
    native = report["native"]
    require(native["module"] == "csl_recursion_native" and native["loaded"] is False and native["disabled"] is False,
            "unexpected native status without the optional wheel")
    # The only accepted refusal is a host SQLite that is unsafe in WAL mode. That is no fault of the wheel.
    failed = {row["id"] for row in report["checks"] if row["state"] == "fail"}
    refused = "storage.sqlite" in failed and failed <= {"storage.sqlite", "storage.event_store"}
    require(report["ok"] is (result.returncode == 0) and (refused if result.returncode else not failed),
            f"local-doctor exited {result.returncode} with failed checks {sorted(failed)}")


def check_scripts(command, tmp, cwd, env, cell):
    def invoke(name, *args, expected=0):
        script = script_path(command, tmp, cell, name)
        require(script.is_file() and os.access(script, os.X_OK), f"missing script {name}")
        # Windows pip launchers contain a runnable Python zip. Passing the
        # installed script to Python keeps -X in force on both platforms.
        return run([*command, script, *args], cwd, env, " ".join((name, *args)), expected)

    for name in beta.SCRIPTS:
        version = invoke(name, "--version")
        require(version.stdout == cell["version"] + "\n" and not version.stderr, f"bad {name} version")
        help_text = invoke(name, "--help").stdout
        require(f"usage: {name} " in help_text, f"bad {name} help")
        invalid = invoke(name, "--bad-flag", expected=2)
        require("usage" in invalid.stderr.lower(), f"missing usage error from {name}")
        cell["scripts"][name] = {"help": 0, "version": 0, "invalid": 2}

    contract = cell["daemon_contract"]
    if contract == "build_not_free_threaded":
        refusal = invoke("recursiond", "serve", "--help", expected=1)
        require(json.loads(refusal.stdout)["code"] == contract, "unexpected daemon refusal")
    else:
        help_text = invoke("recursiond", "serve", "--help").stdout
        option = "--plugin" if contract == "linux_free_threaded" else "--transport"
        require(option in help_text, "unexpected daemon help")


def check_cell(exe, mode, wheel, version):
    cell = dict(python=exe, utf8_mode=mode, ok=False, error=None, scripts={},
                platform=None, python_version=None, gil_enabled=None, install_method=None,
                daemon_contract=None, optional_extras_absent=None, version=None, import_in_venv=False)
    try:
        program = shutil.which(exe)
        require(program, "interpreter not found")
        flags = ["-B", "-X", "utf8" if mode else "utf8=0"]
        env = dict(beta._clean_env(), PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1",
                   NO_COLOR="1", PIP_DISABLE_PIP_VERSION_CHECK="1")
        env.pop("VIRTUAL_ENV", None)
        with cleanroom() as directory:
            tmp = Path(directory)
            cwd = tmp / "empty"
            cwd.mkdir()
            cell["install_method"] = install(os.path.abspath(program), flags, wheel, tmp, cwd, env)
            command = [beta._executable(tmp, "python"), *flags]
            cell["daemon_contract"] = probe(command, tmp, cwd, env, mode, version, cell)
            check_scripts(command, tmp, cwd, env, cell)
            check_native_doctor(command, script_path(command, tmp, cell, "recursion"), tmp, cwd, env)
            require(not any(cwd.iterdir()), "console command wrote to empty directory")
        cell["ok"] = True
    except Exception as exc:
        # Keep the other cells runnable even on a broken interpreter or install.
        cell["error"] = str(exc)
    return cell


def verify(wheel, interpreters):
    report = dict(ok=False, wheel=wheel.name if wheel else None, sha256=None,
                  version=None, error=None, cells=[])
    try:
        require(wheel and wheel.is_file(), "built wheel required")
        with (beta.REPO / "pyproject.toml").open("rb") as stream:
            config = tomllib.load(stream)
        report["version"] = config["project"]["version"]
        with cleanroom() as directory:
            # Freeze the input once so every cell uses the exact bytes inspected.
            snapshot = Path(directory) / wheel.name
            shutil.copyfile(wheel, snapshot)
            with snapshot.open("rb") as stream:
                report["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
            inspect_wheel(snapshot, config)
            for exe in interpreters or [sys.executable]:
                for mode in (1, 0):
                    report["cells"].append(check_cell(exe, mode, snapshot, report["version"]))
        report["ok"] = all(cell["ok"] for cell in report["cells"])
    except Exception as exc:
        report["error"] = str(exc)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--wheel", type=Path, action="append", help="one prebuilt beta wheel")
    parser.add_argument("--python", action="append", help="Python executable (repeatable)")
    parser.add_argument("--json", action="store_true", help="emit the complete matrix as JSON")
    parser.add_argument("--require-built-wheel", action="store_true",
                        help="report missing input as a failed verification")
    args = parser.parse_args(argv)
    if (not args.wheel and not args.require_built_wheel) or len(args.wheel or []) > 1:
        parser.error("supply exactly one --wheel")
    report = verify(args.wheel[0] if args.wheel else None, args.python)
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        lines = [report["error"] or f'{report["wheel"]} sha256={report["sha256"]}']
        for cell in report["cells"]:
            status = "PASS" if cell["ok"] else "FAIL " + cell["error"]
            lines.append(f'{cell["python"]} utf8={cell["utf8_mode"]} {status}')
        print("\n".join(lines).encode("ascii", "backslashreplace").decode("ascii"))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
