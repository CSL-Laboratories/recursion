"""Clean-room Day-1 acceptance of an INSTALLED wheel, on Linux, macOS and Windows.

Drives the installed console scripts and the venv interpreter as child processes in a blank HOME, XDG
folders and PATH, and writes receipt.json (day1_cleanroom_receipt.v1), steps.jsonl, daemon.log and
evidence.md. Stage A checks run on every commit; Stage B hooks (A55) join when their surface is declared and
their flag below is True. A skip is never green: green needs a disposable host, no stub, no fail, no not_run.
Lane disposable_host writes to this account's real ~/.config and state folder, so it refuses without
--disposable-host. Nothing here ships: pyproject.toml leaves daemon/evidence_* out of the wheel and the sdist.
"""
from __future__ import annotations

import argparse
from contextlib import suppress
import datetime
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import zipfile

HERE = Path(__file__).resolve().parent
CHECKOUT = HERE.parents[2]

HARNESS_VERSION = "1.0.0"
TENANT = "cleanroom"
BUDGET_MS = {"version": 3000, "doctor": 10000, "socket": 30000, "shutdown": 10000, "second_daemon": 10000,
             "stream": 10000, "stop": 10000, "tui": 5000}
# Every id a live `recursiond doctor` report carries: setup/doctor.py's _IDS, then its _LIVE_ONLY_IDS (the
# backend, plugin and posture rows). A test holds this set equal to that module's, so a new row cannot drift out.
DOCTOR_IDS = frozenset({"platform.linux", "interpreter.free_threaded", "systemd.user_manager", "systemd.linger",
                        "daemon.unit", "daemon.socket", "store.filesystem", "store.sqlite", "store.ledger",
                        "store.breaker", "engine.binary", "backend.cryptography", "plugin.config",
                        "plugin.revocation", "plugin.installed", "adapter.telemetry"})
MANDATORY_METHODS = frozenset({"run.start", "run.status", "run.list", "run.stop", "route.list", "plugin.list",
                               "methods.list"})
# Flipped to True only by the PR that lands the pillar (H-3); --gate ga is red while any is False.
A55 = {
    "R1_dual_runtime": False,        # W4c (D30)
    "C4_macos_daemon": False,        # #549, #565, #567
    "C4_windows_daemon": False,      # #559 and the Windows run manager
    "W3b_wheel_hygiene": False,      # A1.4, A1.5 expectations do not change; recorded for the burndown
    "UX_init_human_explain": False,  # B1
    "EVRF_events_read_follow": False,  # B2
    "APPROVAL_producer": False,      # B3
    "D49_wal_reset": False,          # B4
    "D50_walled_plugins": False,     # B5
    "KEYS_BYOK_loop": False,         # B6
    "QUOTA_BILLING": False,          # B7
    "R7_nine_engines": False,        # B8
}
# (check id, platform) -> the one code a NOT_APPLICABLE may carry there (H-2).
PLATFORM_CAPS = {
    **{(c, p): "platform_unsupported_by_design" for p in ("darwin", "win32")
       for c in ("A2.1", "A2.2", "A3.1", "A3.2", "A3.3", "A3.4", "A3.5", "A3.6", "A3.7", "A3.8",
                 "A4.1", "A4.2", "A4.3", "A4.4", "A4.5", "A4.6", "A5.2", "A5.3", "A5.4",
                 "A6.1", "A6.2", "A6.3", "A6.4", "A6.5", "A6.6", "A7.1", "A7.2", "A7.3", "A7.4", "A7.7")},
    **{("A2.3", "linux"): "linux_host"},
    **{("A5.3", "win32"): "no_pty_on_platform"},
}

# The Stage A catalogue (spec section 1.4), in its order: 41 checks.
CHECK_IDS = ("A1.1", "A1.2", "A1.3", "A1.4", "A1.5", "A1.6", "A1.7",
             "A2.1", "A2.2", "A2.3",
             "A3.1", "A3.2", "A3.3", "A3.4", "A3.5", "A3.6", "A3.7", "A3.8",
             "A4.1", "A4.2", "A4.3", "A4.4", "A4.5", "A4.6",
             "A5.1", "A5.2", "A5.3", "A5.4",
             "A6.1", "A6.2", "A6.3", "A6.4", "A6.5", "A6.6",
             "A7.1", "A7.2", "A7.3", "A7.4", "A7.5", "A7.6", "A7.7")
# The Stage B hooks (spec section 1.7): the A55 flag, the check ids, and whether this runner holds the checks yet.
HOOKS = {
    "B1": ("UX_init_human_explain", ("B1.1", "B1.2", "B1.3", "B1.4", "B1.5")),
    "B2": ("EVRF_events_read_follow", ("B2.1", "B2.2", "B2.3", "B2.4")),
    "B3": ("APPROVAL_producer", ("B3.1", "B3.2", "B3.3", "B3.4", "B3.5", "B3.6")),
    "B4": ("D49_wal_reset", ("B4.1", "B4.2", "B4.3")),
    "B5": ("D50_walled_plugins", ("B5.1", "B5.2", "B5.3", "B5.4", "B5.5", "B5.6", "B5.7")),
    "B6": ("KEYS_BYOK_loop", ("B6.1", "B6.2", "B6.3", "B6.4")),
    "B7": ("QUOTA_BILLING", ("B7.1", "B7.2", "B7.3")),
    "B8": ("R7_nine_engines", ("B8.1", "B8.2", "B8.3", "B8.4")),
}
# Hooks whose detector reads the running daemon; the others read the installed console scripts.
UP_HOOKS = ("B2", "B3", "B5", "B6", "B8")
UP_HOOK_CHECKS = tuple(c for hook in UP_HOOKS for c in HOOKS[hook][1])
VERDICTS = ("PASS", "FAIL", "NOT_RUN", "NOT_APPLICABLE")
CODE_SHAPE = "^[a-z][a-z0-9_]{0,63}$"
EXIT = {"green": 0, "red": 1, "refused": 2, "incomplete": 3}
# Environment names a child never gets (spec section 1.2 step 3).
SECRET_PREFIXES = ("PYTHON", "DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "GH_", "AWS_", "GOOGLE_", "ANTHROPIC_",
                   "OPENAI_", "XAI_")
SECRET_SUFFIXES = ("_API_KEY", "_TOKEN")
UNSERVED = ("unsupported", "not_implemented", "method_unknown")
# A4.3's digest: approvals/model.py params_refusal() holds a digest to [0-9a-f]{64} before the handler looks
# the approval up, so a shorter one is refused request_invalid (detail digest) and never reaches approval_unknown.
UNKNOWN_DIGEST = "0" * 64
ALT_SCREEN_ON, ALT_SCREEN_OFF = b"\x1b[?1049h", b"\x1b[?25h\x1b[?1049l"

RECEIPT_SCHEMA_TEXT = r'''{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "day1_cleanroom_receipt.v1.json",
  "title": "day1_cleanroom_receipt.v1",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema","harness_version","recursion_commit","wheel_sha256","gate","lane","platform","python","started_at_utc","ended_at_utc","host_fact_stubs","checks","totals","verdict"],
  "properties": {
    "schema": {"const":"day1_cleanroom_receipt.v1"},
    "harness_version": {"type":"string","pattern":"^[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}$","maxLength":11},
    "recursion_commit": {"type":"string","pattern":"^[0-9a-f]{40}$","minLength":40,"maxLength":40},
    "wheel_sha256": {"$ref":"#/$defs/sha256"},
    "gate": {"enum":["progress","ga"]},
    "lane": {"enum":["sandbox","disposable_host"]},
    "platform": {"enum":["linux","darwin","win32"]},
    "python": {"type":"object","additionalProperties":false,"required":["tag","free_threaded","gil_enabled"],"properties":{"tag":{"enum":["cp312","cp313","cp314","cp314t"]},"free_threaded":{"type":"boolean"},"gil_enabled":{"type":"boolean"}}},
    "started_at_utc": {"$ref":"#/$defs/ts"},
    "ended_at_utc": {"$ref":"#/$defs/ts"},
    "host_fact_stubs": {"type":"array","uniqueItems":true,"maxItems":1,"items":{"enum":["loginctl.linger"]}},
    "checks": {"type":"array","minItems":1,"maxItems":256,"items":{"$ref":"#/$defs/check"}},
    "totals": {"type":"object","additionalProperties":false,"required":["pass","fail","not_run","not_applicable"],"properties":{"pass":{"$ref":"#/$defs/count"},"fail":{"$ref":"#/$defs/count"},"not_run":{"$ref":"#/$defs/count"},"not_applicable":{"$ref":"#/$defs/count"}}},
    "verdict": {"enum":["green","red","incomplete"]}
  },
  "allOf": [
    {"if":{"properties":{"lane":{"const":"disposable_host"}},"required":["lane"]},"then":{"properties":{"host_fact_stubs":{"maxItems":0}}}},
    {"if":{"properties":{"totals":{"properties":{"fail":{"minimum":1}},"required":["fail"]}},"required":["totals"]},"then":{"properties":{"verdict":{"const":"red"}}}},
    {"if":{"properties":{"verdict":{"const":"green"}},"required":["verdict"]},"then":{"properties":{"totals":{"properties":{"fail":{"maximum":0},"not_run":{"maximum":0}}},"host_fact_stubs":{"maxItems":0},"lane":{"const":"disposable_host"}}}},
    {"if":{"properties":{"gate":{"const":"ga"}},"required":["gate"]},"then":{"properties":{"verdict":{"enum":["green","red"]}}}}
  ],
  "$defs": {
    "sha256": {"type":"string","pattern":"^[0-9a-f]{64}$","minLength":64,"maxLength":64},
    "ts": {"type":"string","x-instant":true,"pattern":"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\\.[0-9]{3}Z$","minLength":24,"maxLength":24},
    "count": {"type":"integer","minimum":0,"maximum":256},
    "check": {"type":"object","additionalProperties":false,"required":["id","verdict","code","ms"],"properties":{"id":{"type":"string","pattern":"^[AB][0-9]{1,2}[.][0-9]{1,2}$","maxLength":5},"verdict":{"enum":["PASS","FAIL","NOT_RUN","NOT_APPLICABLE"]},"code":{"type":"string","pattern":"^[a-z][a-z0-9_]{0,63}$","maxLength":64},"ms":{"type":"integer","minimum":0,"maximum":9007199254740991}}}
  }
}
'''
RECEIPT_SCHEMA = json.loads(RECEIPT_SCHEMA_TEXT)

def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The recording, unit, cgroup and process helpers are evidence_e2e's, loaded by path as evidence_installed does.
e2e = _load("recursion_cleanroom_e2e", HERE / "evidence_e2e.py")
SOCKET_CALL_WITH_PARAMS = e2e.SOCKET_CALL.replace("{}", "json.loads(sys.argv[2])")

def ga_ready():
    """Every pillar landed: the only state in which --gate ga can be green."""
    return all(A55.values())

def sandbox_env(root, venv_bin, user, stub_dir=None):
    home = f"{root}/home"
    env = {"LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC", "TERM": "dumb", "USER": user, "LOGNAME": user,
           "HOME": home, "XDG_CONFIG_HOME": f"{home}/.config", "XDG_STATE_HOME": f"{home}/.local/state",
           "XDG_CACHE_HOME": f"{home}/.cache", "XDG_DATA_HOME": f"{home}/.local/share",
           "XDG_RUNTIME_DIR": f"{root}/run"}
    env["PATH"] = os.pathsep.join(p for p in (stub_dir, venv_bin, *(() if os.name == "nt" else ("/usr/bin", "/bin")))
                                  if p)
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", r"C:\Windows")
    return env

def host_env(environ, venv_bin):
    """Lane disposable_host: the real runtime folder and user bus, no PYTHON* or secret name, and no chosen
    XDG_CONFIG_HOME or XDG_STATE_HOME (recursiond install refuses a chosen config home)."""
    env = {key: value for key, value in environ.items()
           if key in ("HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")}
    env.update(LANG="C.UTF-8", LC_ALL="C.UTF-8", TZ="UTC", TERM="dumb",
               PATH=os.pathsep.join((venv_bin, "/usr/bin", "/bin")))
    return env

def runtime_dir(environ):
    """Match LinuxHooks' unset/empty fallback; Windows has no user-id API."""
    return Path(environ.get("XDG_RUNTIME_DIR") or f"/run/user/{getattr(os, 'getuid', lambda: 0)()}")

def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]

def lock_free(path):
    import fcntl
    try:
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)

def _endpoint(hexhost):
    if type(hexhost) is not str or len(hexhost) not in (8, 32) or not re.fullmatch("[0-9a-fA-F]+", hexhost):
        return None
    raw = b"".join(struct.pack("=I", int(hexhost[i:i + 8], 16)) for i in range(0, len(hexhost), 8))
    ip = ipaddress.ip_address(raw)
    return (ip.ipv4_mapped or ip) if ip.version == 6 else ip

def outside_peers(tables, inodes):
    """Connected non-loopback peers from the matching /proc socket rows."""
    found = []
    for name in ("tcp", "tcp6", "udp", "udp6"):
        for line in tables.get(name, "").splitlines()[1:]:
            fields = line.split()
            if len(fields) < 10 or fields[9] not in inodes:
                continue
            host, _, port = fields[2].partition(":")
            if len(host) != (32 if name.endswith("6") else 8) or not re.fullmatch("[0-9a-fA-F]{4}", port):
                continue
            peer = _endpoint(host)
            if peer is not None and not peer.is_loopback and int(port, 16):
                found.append((name, str(peer), int(port, 16)))
    return found

def verdict_of(checks, gate, lane, stubs):
    totals = {v.lower(): 0 for v in VERDICTS}
    for check in checks or ():
        verdict = check.get("verdict") if type(check) is dict else None
        totals[verdict.lower() if type(verdict) is str and verdict in VERDICTS else "fail"] += 1
    if totals["fail"] or not any(totals.values()):
        return totals, "red"
    if not totals["not_run"] and not stubs and lane == "disposable_host":
        return totals, "green"
    return totals, "red" if gate == "ga" else "incomplete"

def outside_connects(trace_text):
    found = []
    for line in trace_text.splitlines():
        for match in re.finditer(r'inet_addr\("([0-9.]+)"\)|inet_pton\(AF_INET6, "([0-9a-fA-F:.]+)"', line):
            text = match.group(1) or match.group(2)
            try:
                ip = ipaddress.ip_address(text)
            except ValueError:
                continue
            if ip.version == 6 and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if not (ip.is_loopback or ip.is_unspecified):
                found.append(str(ip))
    return found

def _deep_get(value, key):
    """The first ``key`` anywhere in a decoded JSON value, else None."""
    todo = [value]
    while todo:
        item = todo.pop()
        if type(item) is dict:
            if key in item:
                return item[key]
            todo.extend(reversed(item.values()))
        elif type(item) is list:
            todo.extend(reversed(item))

def utc_stamp(moment=None):
    moment = moment or datetime.datetime.now(datetime.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"

def answer_of(text):
    """The one JSON object ``text`` is, else None."""
    try:
        value = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return None
    return value if isinstance(value, dict) else None

def last_object(text):
    for line in reversed((text or "").splitlines()):
        value = answer_of(line.strip())
        if value is not None:
            return value
    return None

def _processes():
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                fields = Path(f"/proc/{entry}/stat").read_text().rsplit(")", 1)[1].split()
                yield int(entry), fields[0], int(fields[1]), int(fields[3])
            except (OSError, ValueError, IndexError):
                continue

def descendants(root_pid):
    """Each pid once, even across /proc snapshots with recycled pids."""
    if type(root_pid) is not int or root_pid <= 0:
        return []
    children = {}
    for pid, _, parent, _ in _processes():
        children.setdefault(parent, []).append(pid)
    visited, out, todo = set(), [], [root_pid]
    while todo:
        pid = todo.pop()
        if pid not in visited:
            visited.add(pid)
            out.append(pid)
            todo.extend(children.get(pid, ()))
    return out

def session_members(sid):
    return [pid for pid, state, _, session in _processes() if session == sid and state not in ("Z", "X")]

def _reap(child):
    with suppress(ProcessLookupError):
        os.killpg(child.pid, signal.SIGKILL)
    child.wait()

def _private(info, mode):
    expected = stat.S_ISDIR if mode == 0o700 else stat.S_ISREG
    return expected(info.st_mode) and stat.S_IMODE(info.st_mode) == mode and info.st_uid == os.getuid()

def inventory(paths):
    """{path: (mtime_ns, size)} of every entry at the top level of each folder in ``paths`` this uid owns."""
    seen = {}
    uid = os.getuid() if hasattr(os, "getuid") else None
    for folder in paths:
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for name in names:
            path = os.path.join(folder, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            if uid is None or info.st_uid == uid:
                seen[path] = (info.st_mtime_ns, info.st_size)
    return seen


class CleanroomHarness(e2e.Harness):
    def __init__(self, out, wheel, python, lane, gate, stub_linger, strace, wheelhouse, checkout=CHECKOUT, *,
                 build_uv=None, sqlite_bad_python=None, engine_binaries=None):
        self.root = Path(tempfile.mkdtemp(prefix="cleanroom-"))
        os.chmod(self.root, 0o700)
        self.venv = self.root / "venv"
        self.venv_bin = self.venv / ("Scripts" if os.name == "nt" else "bin")
        suffix = ".exe" if os.name == "nt" else ""
        self.venv_python = str(self.venv_bin / ("python" + suffix))
        super().__init__(out, self.venv_python, linger_stubbed=stub_linger, exec_dir=self.root / "exec")
        self.out = Path(out)
        self.recursiond = str(self.venv_bin / ("recursiond" + suffix))
        self.control = str(self.venv_bin / ("recursion-control" + suffix))
        self.wheel, self.base_python, self.lane, self.gate = wheel, python, lane, gate
        self.strace_mode, self.wheelhouse, self.checkout = strace, wheelhouse, Path(checkout)
        self.build_uv, self.sqlite_bad_python = build_uv, sqlite_bad_python
        self.engine_binaries = dict(engine_binaries or {})
        self.platform = "win32" if sys.platform.startswith("win") else ("darwin" if sys.platform == "darwin"
                                                                          else "linux")
        self.results, self.started_at = {}, utc_stamp()
        self.stubs = ["loginctl.linger"] if stub_linger else []
        self.wheel_sha256, self.version = "0" * 64, None
        self.python_info = {"tag": "cp314t", "free_threaded": True, "gil_enabled": False}
        self.daemon_pgid, self.daemon_log = None, self.out / "daemon.log"
        self.peers, self.connects, self.watching = set(), [], False
        self.lock, self.watch_stop = threading.Lock(), threading.Event()
        self.watcher, self.watch_error = None, False
        self.use_strace, self.net_traces = False, []
        self.ran_daemon, self.daemon_ok = False, False
        self.host_started = False  # host lane: install or up ran, and no stop of the unit has succeeded since
        self.unavailable = None   # why the daemon checks did not run (a NOT_RUN code), when they did not
        self.before_outside, self.home = {}, Path(os.path.expanduser("~"))
        self.workdir = self.root / "work"
        self.env, self.event_inode = None, None
        self.tui_up_ok, self.tui_up_ms = False, 0
    # -- recording ---------------------------------------------------------------------------------
    def step(self, name, **observed):
        with self.lock:  # systemctl in the watcher also records steps
            return super().step(name, **observed)

    def record(self, cid, verdict, code, ms=0):
        """One check's verdict. H-2: a NOT_APPLICABLE not in PLATFORM_CAPS is a FAIL. H-5: a code is a snake word."""
        if type(verdict) is not str or verdict not in VERDICTS:
            verdict, code = "FAIL", "verdict_unknown"
        if verdict == "NOT_APPLICABLE":
            allowed = PLATFORM_CAPS.get((cid, self.platform))
            free_threaded_a22 = (cid, code) == ("A2.2", "daemon_build_is_free_threaded") and \
                self.python_info["free_threaded"]
            if allowed != code and not free_threaded_a22:
                verdict, code = "FAIL", "not_applicable_unlisted"
        if not isinstance(code, str) or not re.fullmatch(CODE_SHAPE, code):
            verdict, code = "FAIL", "code_not_a_snake_word"
        ms = int(min(ms, 9007199254740991)) if type(ms) in (int, float) and 0 < ms < float("inf") else 0
        self.results[cid] = {"id": cid, "verdict": verdict, "code": code, "ms": ms}
        self.step("check " + cid, verdict=verdict, code=code, ms=ms)

    def passed(self, cid, ms=0):
        self.record(cid, "PASS", "ok", ms)

    def failed(self, cid, code, ms=0):
        self.record(cid, "FAIL", code, ms)

    def not_run(self, cids, code):
        for cid in cids:
            if cid not in self.results:
                self.record(cid, "NOT_RUN", code)

    def guarded(self, cids, action):
        """Run ``action``; an exception fails each of ``cids`` it did not record (``harness_exception``)."""
        try:
            action()
        except Exception as exc:  # noqa: BLE001 - a harness crash is a failed check, never a pass
            self.step("harness_exception", cids=list(cids), error=f"{type(exc).__name__}: {exc}"[:400])
            for cid in cids:
                if cid not in self.results:
                    self.failed(cid, "harness_exception")
    # -- processes ---------------------------------------------------------------------------------
    def run(self, argv, **kwargs):
        """One child process; the argv, exit, time and the tail of both streams go to steps.jsonl."""
        kwargs.setdefault("env", self.env)
        kwargs.setdefault("cwd", str(self.workdir) if self.workdir.is_dir() else None)
        timeout = kwargs.pop("timeout", 120)
        began = time.monotonic()
        try:
            done = subprocess.run([str(a) for a in argv], text=True, capture_output=True, timeout=timeout,
                                  stdin=None if "input" in kwargs else subprocess.DEVNULL, **kwargs)
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            done = subprocess.CompletedProcess(argv, None, out, err)
        except OSError as exc:
            done = subprocess.CompletedProcess(argv, None, "", f"{type(exc).__name__}: {exc}")
        done.ms = int((time.monotonic() - began) * 1000)
        self.step("run", argv=[str(a) for a in argv][:12], rc=done.returncode, ms=done.ms,
                  stdout=done.stdout[-2000:], stderr=done.stderr[-2000:])
        return done

    def rd(self, *argv, **kwargs):
        return self.run([self.recursiond, *argv], **kwargs)

    def ctl(self, *argv, **kwargs):
        return self.run([self.control, *argv], **kwargs)

    def status(self, run_id):
        return (answer_of(self.ctl("status", run_id).stdout) or {}).get("run") or {}

    def sock(self, method, params=None):
        done = self.run([self.venv_python, "-I", "-c", SOCKET_CALL_WITH_PARAMS, method, json.dumps(params or {})])
        return answer_of(done.stdout) or {"code": "unparsed", "rc": done.returncode}

    @property
    def runtime(self):
        return runtime_dir(self.env)

    @property
    def sock_path(self):
        return self.runtime / "recursion" / "control.sock"

    @property
    def state_dir(self):
        base = self.env.get("XDG_STATE_HOME") or os.path.join(self.env["HOME"], ".local", "state")
        return Path(base) / "recursion"

    @property
    def config_dir(self):
        base = self.env.get("XDG_CONFIG_HOME") or os.path.join(self.env["HOME"], ".config")
        return Path(base) / "recursion"
    # -- preparing the clean room ------------------------------------------------------------------
    def interpreter_facts(self, python):
        probe = ("import json, sys, sysconfig; print(json.dumps({'v': list(sys.version_info[:2]), "
                 "'ft': bool(sysconfig.get_config_var('Py_GIL_DISABLED')), "
                 "'gil': bool(getattr(sys, '_is_gil_enabled', lambda: True)()), "
                 "'sqlite': __import__('sqlite3').sqlite_version}))")
        done = subprocess.run([python, "-I", "-c", probe], capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL)
        facts = json.loads(done.stdout)
        tag = "cp%d%d%s" % (facts["v"][0], facts["v"][1], "t" if facts["ft"] else "")
        return tag, facts

    def prepare(self):
        for name in ("home", "run", "work", "exec/bin", "out"):
            (self.root / name).mkdir(parents=True, mode=0o700, exist_ok=True)
        tag, facts = self.interpreter_facts(self.base_python)
        self.python_info = {"tag": tag, "free_threaded": facts["ft"], "gil_enabled": facts["gil"]}
        user = os.environ.get("USER") or os.environ.get("LOGNAME") or "cleanroom"
        stub_dir = None
        if self.linger_stubbed:
            stub_dir = self.root / "exec" / "stub"
            stub_dir.mkdir(mode=0o700)
            stub = stub_dir / "loginctl"
            stub.write_text('#!/bin/sh\n# HARNESS STUB (not product code): this box has no logind.\n'
                            '# Answers operator Linger only; every other call fails.\n'
                            'case "$*" in *show-user*Linger*) echo yes;; *) exit 1;; esac\n')
            os.chmod(stub, 0o700)
        if self.lane == "sandbox":
            self.env = sandbox_env(str(self.root), str(self.venv_bin), user, stub_dir and str(stub_dir))
        else:
            self.env = host_env(os.environ, str(self.venv_bin))
        engine = self.root / "exec" / "bin" / "claude"
        shutil.copyfile(e2e.STANDIN, engine)
        os.chmod(engine, 0o700)
        self.engine = engine
        outside = [tempfile.gettempdir(), str(self.home / ".config" / "recursion"),
                   str(self.home / ".local" / "state" / "recursion"), str(self.home / ".cache")]
        if hasattr(os, "getuid"):
            outside.append(f"/run/user/{os.getuid()}")
        self.outside = outside
        self.before_outside = self._outside_now()
        systemd = self.run(["systemctl", "--version"]) if self.platform == "linux" else None
        self.step("preconditions", interpreter=self.base_python, tag=tag, py_gil_disabled=facts["ft"],
                  gil_enabled=facts["gil"], sqlite=facts["sqlite"], lane=self.lane, gate=self.gate,
                  root=str(self.root), host_fact_stubs=self.stubs,
                  systemd=(systemd.stdout.splitlines() or [""])[0] if systemd else None,
                  harness_cgroup=Path("/proc/self/cgroup").read_text().strip() if self.platform == "linux" else None,
                  kernel=os.uname().release if hasattr(os, "uname") else sys.platform,
                  engine="STAND-IN ENGINE (evidence_standin_engine.py installed as exec/bin/claude)")

    def _allowed_outside(self):
        """Paths this lane is authorized to write; anything else in ``self.outside`` is an A7.6 failure."""
        mine = {os.path.normpath(str(self.root)), os.path.normpath(str(self.out))}
        if self.lane == "disposable_host" and self.env:
            mine.add(os.path.normpath(str(self.config_dir)))
            mine.add(os.path.normpath(str(self.state_dir)))
            mine.add(os.path.normpath(str(self.runtime / "recursion")))
            mine.add(os.path.normpath(str(self.runtime / "recursion-daemon.lock")))
        return mine

    def _outside_now(self):
        seen = inventory(self.outside)
        mine = self._allowed_outside()
        return {path: info for path, info in seen.items()
                if not any(os.path.normpath(path) == m or os.path.normpath(path).startswith(m + os.sep)
                           for m in mine)}
    # -- A1 package and install --------------------------------------------------------------------
    def stage_a1(self):
        self.guarded(("A1.1",), self.a1_1)
        self.guarded(("A1.2",), self.a1_2)
        if self.results.get("A1.2", {}).get("verdict") != "PASS":
            self.not_run(("A1.3", "A1.4", "A1.5", "A1.6", "A1.7"), "install_failed")
            return
        for n, action in enumerate((self.a1_3, self.a1_4, self.a1_5, self.a1_6, self.a1_7), 3):
            self.guarded((f"A1.{n}",), action)

    def a1_1(self):
        began = time.monotonic()
        if self.wheel is None:
            src, dist = self.root / "src", self.root / "dist"
            src.mkdir(mode=0o700)
            archive = subprocess.run(["git", "-C", str(self.checkout), "archive", "HEAD"], capture_output=True,
                                     timeout=300, stdin=subprocess.DEVNULL)
            if archive.returncode != 0 or not archive.stdout:
                return self.failed("A1.1", "archive_failed")
            try:
                with tarfile.open(fileobj=io.BytesIO(archive.stdout), errorlevel=2) as tar:
                    if not tar.firstmember:
                        return self.failed("A1.1", "archive_failed")
                    tar.extractall(src, filter="data")
            except (tarfile.TarError, OSError, ValueError, EOFError):
                return self.failed("A1.1", "archive_failed")
            env = dict(self.env, UV_CACHE_DIR=str(self.root / "uv-cache"), UV_NO_CONFIG="1")
            built = self.run([self.build_uv, "build", "--offline", "--no-config", "--out-dir", str(dist)],
                             env=env, cwd=str(src), timeout=600)
            if built.returncode != 0:
                return self.failed("A1.1", "build_failed")
            wheels = sorted(dist.glob("*.whl"))
            if len(wheels) != 1:
                return self.failed("A1.1", "wheel_missing", (time.monotonic() - began) * 1000)
            self.wheel = str(wheels[0])
        name = os.path.basename(self.wheel)
        if not os.path.isfile(self.wheel):
            return self.failed("A1.1", "wheel_missing")
        if not re.fullmatch(r"csl_recursion-[0-9][0-9A-Za-z.+!_]*-py3-none-any\.whl", name):
            return self.failed("A1.1", "wheel_name_unexpected")
        with open(self.wheel, "rb") as handle:
            self.wheel_sha256 = hashlib.sha256(handle.read()).hexdigest()
        self.step("wheel", wheel=name, sha256=self.wheel_sha256)
        self.passed("A1.1", (time.monotonic() - began) * 1000)

    def a1_2(self):
        began = time.monotonic()
        made = self.run([self.base_python, "-m", "venv", str(self.venv)], timeout=300)
        if made.returncode != 0 or self.wheel is None:
            return self.failed("A1.2", "install_failed", (time.monotonic() - began) * 1000)
        argv = [self.venv_python, "-I", "-m", "pip", "install", "--no-index", "--no-cache-dir", "-q"]
        if self.wheelhouse:  # the plugin pillar: cryptography from the hash-pinned wheelhouse, offline
            argv += ["--find-links", self.wheelhouse, self.wheel, "cryptography"]
        else:
            argv += ["--no-deps", self.wheel]
        installed = self.run(argv, timeout=600)
        if installed.returncode != 0:
            return self.failed("A1.2", "install_failed", (time.monotonic() - began) * 1000)
        probe = self.run([self.venv_python, "-I", "-c", "import recursion_core, importlib.metadata as m; "
                          "print(recursion_core.__file__); print(m.version('csl-recursion'))"])
        lines = probe.stdout.splitlines()
        ms = (time.monotonic() - began) * 1000
        if probe.returncode != 0 or len(lines) < 2 or "\0" in lines[0] or not os.path.isabs(lines[0]):
            return self.failed("A1.2", "install_failed", ms)
        where, venv, checkout = (Path(os.path.realpath(p)) for p in (lines[0], self.venv, self.checkout))
        if venv not in where.parents or where == checkout or checkout in where.parents:
            return self.failed("A1.2", "imported_from_checkout", ms)
        self.version = lines[1].strip()
        self.passed("A1.2", ms)

    def a1_3(self):
        worst = 0
        for tool in (self.recursiond, self.control):
            done = self.run([tool, "--version"])
            worst = max(worst, done.ms)
            if done.returncode != 0 or done.stderr:
                broken = any(word in done.stderr for word in ("ImportError", "ModuleNotFoundError", "AttributeError"))
                return self.failed("A1.3", "entrypoint_unimportable" if broken else "version_mismatch", worst)
            if not re.fullmatch(r"[0-9][0-9A-Za-z.+!-]*\n", done.stdout) or done.stdout.strip() != self.version:
                return self.failed("A1.3", "version_mismatch", worst)
        if worst > BUDGET_MS["version"]:
            return self.failed("A1.3", "slow_version", worst)
        self.passed("A1.3", worst)

    def wheel_names(self):
        with zipfile.ZipFile(self.wheel) as wheel:
            return wheel.namelist()

    def a1_4(self):
        names = self.wheel_names()
        fixtures = [n for n in names if n.startswith(("recursion_core/routes/engines/fixtures/",
                                                      "recursion_core/routes/tools/"))]
        tests = [n for n in names if "/tests/" in n or "/test_" in n]
        evidence = [n for n in names if "evidence_" in n]
        docs = [n for n in names if n.endswith(".md") and ".dist-info/" not in n]
        reqs = [n for n in names if n.endswith("requirements.txt")]
        self.step("wheel_names", fixtures=len(fixtures), tests=len(tests), evidence=len(evidence), docs=len(docs),
                  requirements=len(reqs))
        if fixtures or docs or reqs:
            return self.failed("A1.4", "wheel_ships_fixtures")
        if tests:
            return self.failed("A1.4", "wheel_ships_tests")
        if evidence:
            return self.failed("A1.4", "wheel_ships_evidence")
        self.passed("A1.4")

    def a1_5(self):
        with zipfile.ZipFile(self.wheel) as wheel:
            names = wheel.namelist()
            meta = next((n for n in names if n.endswith(".dist-info/METADATA")), None)
            text = wheel.read(meta).decode("utf-8", "replace") if meta else ""
            if "License-Expression: Apache-2.0" not in text.splitlines():
                return self.failed("A1.5", "license_expression_missing")
            licenses = {n.rsplit("/", 1)[1]: n for n in names if ".dist-info/licenses/" in n}
            if any(n not in licenses or f"recursion_core/{n}" not in names for n in ("LICENSE", "NOTICE")):
                return self.failed("A1.5", "license_files_missing")
            for name in ("LICENSE", "NOTICE"):
                root_copy = (self.checkout / name).read_bytes()
                if wheel.read(licenses[name]) != root_copy or wheel.read(f"recursion_core/{name}") != root_copy:
                    return self.failed("A1.5", "license_copy_differs")
        self.passed("A1.5")

    def a1_6(self):
        import tomllib
        scripts = tomllib.loads((self.checkout / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
        with zipfile.ZipFile(self.wheel) as wheel:
            name = next((n for n in wheel.namelist() if n.endswith(".dist-info/entry_points.txt")), None)
            if not name:
                return self.failed("A1.6", "entry_points_drift")
            text = wheel.read(name).decode("utf-8")
        shipped, section = {}, None
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("["):
                section = line.strip("[]")
            elif "=" in line and section == "console_scripts":
                key, value = (part.strip() for part in line.split("=", 1))
                shipped[key] = value
        if shipped != scripts:
            return self.failed("A1.6", "entry_points_drift")
        self.passed("A1.6")

    def a1_7(self):
        worst = 0
        for tool in (self.recursiond, self.control):
            done = self.run([tool, "--help"])
            worst = max(worst, done.ms)
            if done.returncode != 0 or "Traceback" in done.stdout + done.stderr:
                return self.failed("A1.7", "help_failed", worst)
        self.passed("A1.7", worst)
    # -- A2 runtime and platform honesty -----------------------------------------------------------
    def stage_a2(self):
        if self.platform == "linux":
            self.guarded(("A2.1",), self.a2_1)
            self.guarded(("A2.2",), self.a2_2)
            self.record("A2.3", "NOT_APPLICABLE", "linux_host")
        else:
            for cid in ("A2.1", "A2.2"):
                self.record(cid, "NOT_APPLICABLE", "platform_unsupported_by_design")
            self.guarded(("A2.3",), self.a2_3)

    def a2_1(self):
        done = self.rd("doctor", "--json", timeout=60)
        if "Traceback" in done.stdout + done.stderr:
            return self.failed("A2.1", "doctor_traceback", done.ms)
        report = answer_of(done.stdout)
        if done.returncode not in (0, 1) or report is None or not isinstance(report.get("checks"), list):
            return self.failed("A2.1", "doctor_shape", done.ms)
        for check in report["checks"]:
            if not isinstance(check, dict) or check.get("state") not in ("ok", "warn", "fail", "unknown"):
                return self.failed("A2.1", "doctor_shape", done.ms)
            if check.get("id") not in DOCTOR_IDS:
                return self.failed("A2.1", "doctor_id_unknown", done.ms)
        if done.ms > BUDGET_MS["doctor"]:
            return self.failed("A2.1", "slow_doctor", done.ms)
        self.passed("A2.1", done.ms)

    def a2_2(self):
        if self.python_info["free_threaded"]:
            return self.record("A2.2", "NOT_APPLICABLE", "daemon_build_is_free_threaded")
        if A55["R1_dual_runtime"]:  # the W4c PR: a GIL build serves; A3 then runs on this interpreter
            return self.passed("A2.2")
        began = time.monotonic()
        with open(self.out / "serve-gil.log", "ab") as log:
            child = subprocess.Popen([self.recursiond, "serve", "--gui-port", str(free_port())], env=self.env,
                                     cwd=str(self.workdir), stdout=subprocess.PIPE, stderr=log,
                                     stdin=subprocess.DEVNULL, start_new_session=True)
        with child.stdout:
            try:
                out, _ = child.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                _reap(child)
                return self.failed("A2.2", "serve_exec_on_unsupported_build", (time.monotonic() - began) * 1000)
            except BaseException:
                _reap(child)
                raise
        ms = (time.monotonic() - began) * 1000
        time.sleep(2)
        answer = answer_of(out.decode("utf-8", "replace"))
        left = session_members(child.pid)
        if child.returncode != 1 or not answer or answer.get("code") != "build_not_free_threaded":
            return self.failed("A2.2", "serve_dishonest", ms)
        if self.sock_path.exists() or left:
            return self.failed("A2.2", "serve_exec_on_unsupported_build", ms)
        self.passed("A2.2", ms)

    def a2_3(self):
        doctor, listed = self.rd("doctor"), self.ctl("list")
        mine, theirs = answer_of(doctor.stdout) or {}, answer_of(listed.stdout) or {}
        ok = (doctor.returncode == 1 and mine.get("code") == "platform_unsupported" and listed.returncode == 1
              and theirs.get("code") == "control_api_unavailable" and theirs.get("delivered") is False
              and theirs.get("detail") == "platform_unsupported"
              and "Traceback" not in doctor.stderr + listed.stderr)
        if not ok:
            return self.failed("A2.3", "platform_refusal_missing", doctor.ms + listed.ms)
        self.passed("A2.3", doctor.ms + listed.ms)
    # -- the daemon (Lane S: serve; Lane H: install + up) ------------------------------------------
    def daemon_runs_here(self):
        """None when this interpreter and platform run the daemon; else the NOT_RUN or NOT_APPLICABLE reason."""
        if self.platform != "linux":
            return "platform_unsupported_by_design"
        if not self.python_info["free_threaded"] and not A55["R1_dual_runtime"]:
            return "pre_d30_runtime"
        return None

    def strace_ready(self):
        if self.strace_mode == "off" or self.lane != "sandbox" or shutil.which("strace") is None:
            return False
        probe = subprocess.run(["strace", "-f", "-qq", "-e", "trace=connect", "-o", os.devnull, "true"],
                               capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
        return probe.returncode == 0

    def daemon_start_s(self, env=None, log_path=None, trace=False):
        env = env or self.env
        argv = [self.recursiond, "serve", "--gui-port", str(free_port()), "--sweep-seconds", "1"]
        if trace:
            # A4.6 starts a second traced daemon: each launch gets its own file, so none truncates another's.
            name = "net.trace" if not self.net_traces else f"net.{len(self.net_traces) + 1}.trace"
            self.net_traces.append(self.out / name)
            argv = ["strace", "-f", "-qq", "-e", "trace=connect,sendto,sendmsg", "-o", str(self.out / name),
                    *argv]
        with open(log_path or self.daemon_log, "ab") as log:
            child = subprocess.Popen(argv, env=env, cwd=str(self.workdir), stdout=log, stderr=log,
                                     stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            self.step("daemon_start", argv=argv[:8], pid=child.pid)
        except BaseException:
            _reap(child)
            raise
        return child

    def daemon_stop_s(self, child):
        with suppress(ProcessLookupError):
            os.killpg(child.pid, signal.SIGTERM)
        try:
            child.wait(timeout=BUDGET_MS["shutdown"] / 1000)
            return True
        except subprocess.TimeoutExpired:
            _reap(child)
            return False

    def ensure_standin_routes(self):
        """Write the stand-in engine route before the daemon starts; the daemon loads routes once at startup."""
        config = self.config_dir / "routes.json"
        if config.exists():
            return config
        installed = _load("recursion_cleanroom_installed", HERE / "evidence_installed.py")
        installed.make_private(self.config_dir.parent, self.config_dir)
        os.chmod(self.config_dir, 0o700)
        config.write_text(json.dumps(installed.routes_for(self.engine, "stand-in-model"), indent=2),
                          encoding="utf-8")
        os.chmod(config, 0o600)
        return config

    def daemon_start_h(self):
        self.ensure_standin_routes()
        self.host_started = True  # before install: a failed install, up or socket wait may leave the unit running
        for argv in (("install",), ("up",)):
            done = self.rd(*argv, timeout=180)
            if done.returncode != 0:
                return False
        return True

    def daemon_stop_h(self):
        return self.run(["systemctl", "--user", "stop", "recursion-daemon.service"], timeout=60).returncode == 0

    def daemon_pids(self):
        if self.lane == "sandbox":
            child = self.daemon
            return descendants(child.pid) if child is not None and child.poll() is None else []
        main = self.unit_props("recursion-daemon.service").get("MainPID", "0")
        return descendants(int(main)) if main.isdigit() and int(main) else []

    def run_service_pids(self):
        """Include independent run units and their trees. Units can vanish between any two reads."""
        if self.lane != "disposable_host":
            return []
        try:
            listed = self.systemctl("list-units", "--all", "--plain", "--no-legend", "recursion-run-*.service")
            units = sorted({found.group(0) for found in
                            re.finditer(r"recursion-run-[a-zA-Z0-9_-]{1,64}[.]service", listed or "")})
            if not units:
                return []
            shown = self.systemctl("show", "--property=ControlGroup,MainPID", "--", *units)
        except (OSError, ValueError, subprocess.SubprocessError):
            return []
        pids = set()
        for block in (shown or "").split("\n\n"):
            props = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
            group, main = props.get("ControlGroup", "").strip(), props.get("MainPID", "0").strip()
            if group:
                try:
                    pids.update(self.cgroup_pids(group) or ())
                except (OSError, ValueError):
                    pass
            if main.isdigit() and int(main):
                try:
                    pids.update(descendants(int(main)))
                except (OSError, ValueError):
                    pass
        return sorted(pids)

    def monitored_pids(self):
        """What A7.4's watch samples: the daemon's process tree and, on the host lane, every run service's."""
        return sorted(set(self.daemon_pids()) | set(self.run_service_pids()))

    def wait_socket(self, child=None, seconds=None):
        deadline = time.monotonic() + (seconds or BUDGET_MS["socket"] / 1000)
        while time.monotonic() < deadline:
            if child is not None and child.poll() is not None:
                return False
            if self.sock_path.exists() and self.ctl("list", timeout=30).returncode == 0:
                return True
            time.sleep(0.2)
        return False

    def bring_up(self):
        if self.lane == "sandbox":
            self.daemon = self.daemon_start_s(trace=self.use_strace)
            self.daemon_pgid = self.daemon.pid
            return self.wait_socket(self.daemon)
        return self.daemon_start_h() and self.wait_socket()

    def take_down(self):
        if self.lane == "sandbox":
            return self.daemon_stop_s(self.daemon) if self.daemon is not None else True
        stopped = self.daemon_stop_h()
        if stopped:
            self.host_started = False
        return stopped

    def take_down_host(self):
        """Stop a host unit after install or up without masking an earlier failure."""
        if not self.host_started:
            return True
        try:
            stopped = bool(self.take_down())
        except Exception as exc:  # noqa: BLE001 - the earlier failure is the verdict; this stop only logs
            self.step("host_take_down", ok=False, error=f"{type(exc).__name__}: {exc}"[:400])
            return False
        self.step("host_take_down", ok=stopped)
        return stopped

    def stop_leftovers(self):
        """main()'s last word: stop a sandbox daemon still running and a host unit no stop has ended yet."""
        try:
            if self.daemon is not None and self.daemon.poll() is None:
                self.daemon_stop_s(self.daemon)
        finally:
            self._stop_watch()
            self.take_down_host()

    def systemd_reachable(self):
        return self.run(["systemctl", "--user", "is-system-running"], timeout=30).returncode in (0, 1) and \
            "Failed to connect" not in self.run(["systemctl", "--user", "show-environment"], timeout=30).stderr
    # -- A3 lifecycle ------------------------------------------------------------------------------
    def stage_a3(self):
        self.guarded(("A3.1",), self.a3_1)
        self.use_strace = self.strace_ready()
        self.guarded(("A3.2",), self.a3_2)
        if not self.daemon_ok:
            return
        self.net_watch()
        for n, action in enumerate((self.a3_3, self.a3_4, self.a3_5, self.a3_6, self.a3_7), 3):
            self.guarded((f"A3.{n}",), action)

    def a3_1(self):
        done = self.ctl("list")
        answer = answer_of(done.stdout) or {}
        if done.returncode != 1 or answer.get("code") != "control_api_unavailable" or \
                answer.get("delivered") is not False or done.stderr:
            return self.failed("A3.1", "daemon_down_untyped", done.ms)
        self.passed("A3.1", done.ms)

    def a3_2(self):
        began = time.monotonic()
        up = self.bring_up()
        ms = (time.monotonic() - began) * 1000
        self.ran_daemon = True
        if not up:
            tail = self.daemon_log.read_text(errors="replace")[-4000:] if self.daemon_log.exists() else ""
            if self.lane == "sandbox" and any(word in tail for word in ("systemctl", "systemd", "D-Bus")) and \
                    not self.systemd_reachable():
                self.unavailable = "systemd_user_unavailable"
                return self.record("A3.2", "NOT_RUN", "systemd_user_unavailable", ms)
            return self.failed("A3.2", "daemon_no_socket", ms)
        if not _private(os.lstat(self.sock_path.parent), 0o700):
            return self.failed("A3.2", "socket_dir_mode", ms)
        self.daemon_ok = True
        if self.python_info["free_threaded"]:
            cmdlines = []
            for pid in self.daemon_pids():
                try:
                    cmdlines.append(Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0"))
                except OSError:
                    pass
            gil_off = any(b"recursion_core.daemon" in parts and b"gil=0" in parts for parts in cmdlines)
            if not gil_off:
                return self.failed("A3.2", "daemon_gil_on", ms)
        self.passed("A3.2", ms)

    def a3_3(self):
        done = self.ctl("list")
        if done.returncode != 0 or (answer_of(done.stdout) or {}).get("code") != "ok":
            return self.failed("A3.3", "list_failed", done.ms)
        self.passed("A3.3", done.ms)

    def a3_4(self):
        answer = self.sock("methods.list")
        named = {row.get("name") for row in answer.get("methods", [])
                 if isinstance(row, dict) and row.get("implemented")}
        if answer.get("code") != "ok" or not MANDATORY_METHODS <= named:
            return self.failed("A3.4", "methods_list_missing")
        self.passed("A3.4")

    def a3_5(self):
        answer = self.sock("doctor")
        if answer.get("code") != "ok" or not isinstance(answer.get("checks"), list):
            return self.failed("A3.5", "doctor_method_unserved")
        self.passed("A3.5")

    def a3_6(self):
        done = self.ctl("status", "run-cleanroom-unknown")
        if done.returncode != 4 or (answer_of(done.stdout) or {}).get("code") != "run_unknown":
            return self.failed("A3.6", "status_unknown_untyped", done.ms)
        self.passed("A3.6", done.ms)

    def a3_7(self):
        began = time.monotonic()
        if self.lane == "sandbox":
            second = self.daemon_start_s(log_path=self.out / "daemon-second.log")
        else:
            second = subprocess.Popen([self.venv_python, "-m", "recursion_core.daemon"], env=self.env,
                                      cwd=str(self.workdir), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      stdin=subprocess.DEVNULL, start_new_session=True)
        try:
            second.wait(timeout=BUDGET_MS["second_daemon"] / 1000)
        except subprocess.TimeoutExpired:
            _reap(second)
            return self.failed("A3.7", "second_daemon_started", (time.monotonic() - began) * 1000)
        except BaseException:
            _reap(second)
            raise
        ms = (time.monotonic() - began) * 1000
        if second.returncode == 0 or self.ctl("list").returncode != 0:
            return self.failed("A3.7", "second_daemon_started", ms)
        self.passed("A3.7", ms)

    def a3_8(self):
        """Stop the daemon: it ends in time, takes its socket with it, holds no lock and leaves no process."""
        sid = self.daemon_pgid
        began = time.monotonic()
        stopped = self.take_down()
        ms = (time.monotonic() - began) * 1000
        if not stopped or ms > BUDGET_MS["shutdown"]:
            return self.failed("A3.8", "slow_shutdown", ms)
        if self.sock_path.exists():
            return self.failed("A3.8", "socket_left_behind", ms)
        if not lock_free(str(self.runtime / "recursion-daemon.lock")):
            return self.failed("A3.8", "lock_still_held", ms)
        if sid is not None and session_members(sid):
            return self.failed("A3.8", "orphan_after_shutdown", ms)
        self.passed("A3.8", ms)
    # -- A4 approvals (#720) -----------------------------------------------------------------------
    def stage_a4(self):
        self.guarded(("A4.1",), self.a4_1)
        self.guarded(("A4.2",), lambda: self.a4_unknown("A4.2", ("open", "apr-cleanroom-unknown"),
                                                        "approval_open_untyped"))
        self.guarded(("A4.3",), lambda: self.a4_unknown("A4.3", ("answer", "apr-cleanroom-unknown", "deny",
                                                                 "--revision", "1", "--digest", UNKNOWN_DIGEST),
                                                        "approval_answer_untyped"))
        self.guarded(("A4.4",), self.a4_4)
        self.guarded(("A4.5",), self.a4_5)

    def approval_list_verdict(self, cid):
        done = self.ctl("approval", "list")
        if done.returncode == 2 and "invalid choice" in done.stderr:
            return self.failed(cid, "usage_error", done.ms)
        answer = answer_of(done.stdout) or {}
        if answer.get("code") in UNSERVED or answer.get("detail") in UNSERVED:
            return self.failed(cid, "method_unknown", done.ms)
        if done.returncode != 0 or answer != {"approvals": [], "code": "ok"}:
            return self.failed(cid, "approval_list_failed" if cid == "A4.1" else "approval_store_replaced", done.ms)
        self.passed(cid, done.ms)

    def a4_1(self):
        self.approval_list_verdict("A4.1")

    def a4_unknown(self, cid, argv, untyped):
        done = self.ctl("approval", *argv)
        refusal = last_object(done.stderr) or last_object(done.stdout) or {}
        if done.returncode != 1 or refusal.get("code") != "approval_unknown":
            return self.failed(cid, "usage_error" if done.returncode == 2 else untyped, done.ms)
        self.passed(cid, done.ms)

    def a4_4(self):
        for verb in ("show", "allow"):
            done = self.ctl("approval", verb, "apr-x")
            if done.returncode != 2:
                return self.failed("A4.4", "phantom_verb", done.ms)
            if f"'{verb}'" not in done.stderr:
                return self.failed("A4.4", "usage_error", done.ms)
        self.passed("A4.4")

    def _store_id(self):
        store = self.state_dir / "events.sqlite3"
        parent = os.lstat(store.parent)
        if not _private(parent, 0o700):
            return None
        info = os.lstat(store)
        if _private(info, 0o600) and os.path.samestat(parent, os.lstat(store.parent)):
            return info.st_dev, info.st_ino

    def a4_5(self):
        self.event_inode = None
        try:
            self.event_inode = self._store_id()
        except OSError:
            return self.failed("A4.5", "event_store_missing")
        if self.event_inode is None:
            return self.failed("A4.5", "event_store_mode")
        self.passed("A4.5")

    def a4_6(self):
        if self.bring_up() and self.event_inode is not None:
            with suppress(OSError):
                if self._store_id() == self.event_inode:
                    self.approval_list_verdict("A4.6")
                    if self._store_id() == self.event_inode:
                        return
        self.failed("A4.6", "approval_store_replaced")
    # -- A5 TUI (#721) -----------------------------------------------------------------------------
    def stage_a5(self):
        self.guarded(("A5.1",), self.a5_1)
        if self.platform != "linux":
            for cid in ("A5.2", "A5.3", "A5.4"):
                self.record(cid, "NOT_APPLICABLE",
                            PLATFORM_CAPS.get((cid, self.platform), "platform_unsupported_by_design"))
            return
        self.guarded(("A5.2",), self.a5_2_up)
        self.guarded(("A5.3",), self.a5_3)
        self.guarded(("A5.4",), self.a5_4)

    def a5_1(self):
        # `recursiond tui --help` and `tui --version` print on every system (the entry point answers them before
        # its platform refusal); off Linux a TUI session is then refused platform_unsupported (an A2.3 row here).
        helped, versioned = self.rd("tui", "--help"), self.rd("tui", "--version")
        ms = helped.ms + versioned.ms
        if helped.returncode == 2 and "invalid choice" in helped.stderr:
            return self.failed("A5.1", "usage_error", helped.ms)
        if helped.returncode != 0 or not helped.stdout.startswith("usage: recursion-tui") or \
                versioned.returncode != 0 or versioned.stdout.strip() != self.version:
            return self.failed("A5.1", "tui_help_failed", ms)
        if self.platform != "linux":
            opened = self.rd("tui", "--plain", input="q\n", timeout=60)
            ms += opened.ms
            if opened.returncode != 1 or (answer_of(opened.stdout) or {}).get("code") != "platform_unsupported" or \
                    "Traceback" in opened.stderr:
                return self.failed("A5.1", "platform_refusal_missing", ms)
        self.passed("A5.1", ms)

    def tui_plain(self):
        return self.rd("tui", "--plain", input="list\nq\n", timeout=60)

    def a5_2_up(self):
        done = self.tui_plain()
        self.tui_up_ok = done.returncode == 0 and not done.stderr and "Traceback" not in done.stdout
        self.tui_up_ms = done.ms
        if done.returncode == 2 and "invalid choice" in done.stderr:
            self.failed("A5.2", "usage_error", done.ms)

    def a5_2_down(self):
        if "A5.2" in self.results:
            return
        done = self.tui_plain()
        down_ok = (done.returncode == 0 and not done.stderr and "Traceback" not in done.stdout
                   and ("status=control_api_unavailable" in done.stdout or "UNAVAILABLE" in done.stdout))
        if not (self.tui_up_ok and down_ok):
            return self.failed("A5.2", "tui_plain_failed", done.ms)
        self.passed("A5.2", self.tui_up_ms + done.ms)

    def a5_3(self):
        import pty
        import select
        env = dict(self.env, TERM="xterm-256color")  # TERM=dumb would choose the line mode on purpose
        budget = BUDGET_MS["tui"] / 1000
        began = time.monotonic()
        pid, fd = pty.fork()
        if pid == 0:  # the child: the installed TUI on the pty
            try:
                os.chdir(str(self.workdir))
                os.execve(self.recursiond, [self.recursiond, "tui"], env)
            finally:
                os._exit(127)
        seen, status, eof = bytearray(), None, False

        def pump(until, opening=False, drain=False):
            nonlocal status, eof
            while time.monotonic() < until and (not eof if drain else status is None):
                if eof:
                    time.sleep(0.02)
                else:
                    if poller.poll(200 if drain else 50):
                        try:
                            chunk = os.read(fd, 65536)
                        except OSError:  # EIO: the child closed its side
                            chunk = b""
                        seen.extend(chunk)
                        eof = not chunk
                        if len(seen) > 4 * 1024 * 1024:
                            raise ValueError("excessive terminal output")
                    elif drain:
                        return
                    if opening and ALT_SCREEN_ON in seen:
                        return
                if drain:
                    continue
                try:
                    done_pid, code = os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    status = -1
                    return
                if done_pid:
                    status = code
        try:
            try:
                poller = select.poll()
                poller.register(fd, select.POLLIN)
                pump(began + budget, opening=True)
                verdict = "tui_no_alt_screen"
                if ALT_SCREEN_ON in seen:
                    if status is None:
                        with suppress(OSError):
                            os.write(fd, b"q")
                    pump(time.monotonic() + budget)
                    verdict = None if status is not None else "tui_hang"
            finally:
                if status is None:
                    with suppress(ProcessLookupError):
                        os.kill(pid, signal.SIGKILL)
                    with suppress(ChildProcessError):
                        os.waitpid(pid, 0)
            pump(time.monotonic() + 1, drain=True)
        finally:
            os.close(fd)
        ms = (time.monotonic() - began) * 1000
        (self.out / "tui-pty.bin").write_bytes(bytes(seen[-65536:]))
        if b"Traceback" in seen and verdict is None:
            verdict = "tui_hang"
        if verdict is None and not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
            verdict = "tui_hang"
        if verdict is None and ALT_SCREEN_OFF not in seen:
            verdict = "terminal_not_restored"
        return self.failed("A5.3", verdict, ms) if verdict else self.passed("A5.3", ms)

    def a5_4(self):
        done = self.rd("tui", "--bogus")
        if done.returncode == 2 and "invalid choice" in done.stderr:
            return self.failed("A5.4", "usage_error", done.ms)
        if done.returncode != 2 or "--bogus" not in done.stderr or "usage: recursion-tui" not in done.stderr or \
                "Traceback" in done.stderr:
            return self.failed("A5.4", "tui_bad_flag_untyped", done.ms)
        self.passed("A5.4", done.ms)
    # -- A6 Stop under load (Lane H) ---------------------------------------------------------------
    def stage_a6(self):
        if self.lane != "disposable_host":
            return self.not_run(("A6.1", "A6.2", "A6.3", "A6.4", "A6.5", "A6.6"), "systemd_user_unavailable")
        self.guarded(("A6.1", "A6.2", "A6.3", "A6.4", "A6.5", "A6.6"), self.a6)

    def a6(self):
        """Always stop each run whose start supplied an id, even on a failed check."""
        started = []
        try:
            self.a6_checks(started)
        finally:
            self.stop_started(started)

    def stop_started(self, run_ids):
        """Independent units outlive the daemon. Repeat Stop is safe and one error never skips later runs."""
        for run_id in run_ids:
            try:
                done = self.ctl("stop", run_id, timeout=60)
                self.step("a6_tear_down", run_id=run_id, rc=done.returncode)
            except Exception as exc:  # noqa: BLE001 - one run's failed stop never skips the next run's
                try:
                    self.step("a6_tear_down", run_id=run_id, error=f"{type(exc).__name__}: {exc}"[:400])
                except Exception:  # noqa: BLE001 - the tear-down never masks what ended A6
                    pass

    def a6_checks(self, started):
        installed = _load("recursion_cleanroom_installed", HERE / "evidence_installed.py")
        tag = installed.new_run_tag()
        runs = []
        for n in range(4):
            done = self.ctl("start", "--tenant", TENANT, "--engine", "claude_code", "--prompt",
                            "stream until stopped fast=1", "--client-key", f"cleanroom-{tag}-{n}")
            run = (answer_of(done.stdout) or {}).get("run") or {}
            run_id = run.get("run_id") if isinstance(run, dict) else None
            if isinstance(run_id, str) and run_id and run_id not in started:
                started.append(run_id)
            if done.returncode != 0 or (answer_of(done.stdout) or {}).get("code") != "started" or \
                    run.get("state") != "running":
                return self.failed("A6.1", "start_failed", done.ms)
            daemon_group = self.unit_props("recursion-daemon.service").get("ControlGroup", "")
            group = run.get("cgroup") or ""
            if not group.endswith(f"recursion-run-{run.get('run_id')}.service") or \
                    (daemon_group and group.startswith(daemon_group.rstrip("/") + "/")):
                return self.failed("A6.1", "run_inside_daemon_cgroup", done.ms)
            runs.append(run)
        self.passed("A6.1")
        began = time.monotonic()
        for run in runs:
            streaming = self.wait_for(lambda run=run: ((self.status(run["run_id"]).get("output") or {})
                                                       .get("bytes") or 0) > 0, BUDGET_MS["stream"] / 1000)
            if not streaming:
                return self.failed("A6.2", "not_streaming", (time.monotonic() - began) * 1000)
        helpers = {}
        for run in runs:
            # Bytes alone do not show a run under load: the engine prints its init line before it reads stdin. Wait
            # for tick lines past a first sample and a live helper, so each Stop meets a busy tree, not an idle one.
            base = self.stream_ticks(run["run_id"])
            self.wait_for(lambda run=run, base=base: self.engine_load(run["run_id"], base)[0] == "ok",
                          BUDGET_MS["stream"] / 1000)
            code, helpers[run["run_id"]] = self.engine_load(run["run_id"], base)
            if code != "ok":
                return self.failed("A6.2", code, (time.monotonic() - began) * 1000)
        self.passed("A6.2", (time.monotonic() - began) * 1000)
        stop_ms, empty_ms = [], []
        for run in runs:
            helper = helpers[run["run_id"]]
            t0 = time.monotonic()
            done = self.ctl("stop", run["run_id"])
            t1 = time.monotonic()
            receipt = answer_of(done.stdout) or {}
            if done.returncode == 3:
                return self.failed("A6.3", "stop_not_confirmed", (t1 - t0) * 1000)
            if done.returncode != 0 or receipt.get("code") != "stopped":
                return self.failed("A6.3", "attestation_wrong", (t1 - t0) * 1000)
            after = self.status(run["run_id"])
            attestation = after.get("stop_attestation")
            if not isinstance(attestation, dict):
                attestation = {}
            if after.get("state") != "stopped" or \
                    attestation.get("proof") not in ("empty", "removed") or attestation.get("cgroup") != run["cgroup"]:
                return self.failed("A6.3", "attestation_wrong", (t1 - t0) * 1000)
            emptied = self.wait_for(lambda run=run: not self.cgroup_pids(run["cgroup"]), BUDGET_MS["stop"] / 1000)
            empty_ms.append((time.monotonic() - t0) * 1000)
            if not emptied:
                return self.failed("A6.3", "tree_not_empty", (t1 - t0) * 1000)
            if self.pid_exists(helper):
                return self.failed("A6.3", "helper_survived", (t1 - t0) * 1000)
            stop_ms.append((t1 - t0) * 1000)
        if max(empty_ms) > BUDGET_MS["stop"]:
            return self.failed("A6.3", "slow_stop", max(stop_ms))
        self.passed("A6.3", max(stop_ms))
        for run in runs:
            done = self.ctl("stop", run["run_id"])
            receipt = answer_of(done.stdout) or {}
            view = self.cleanup_view(run["run_id"], run["cgroup"], [])
            if done.returncode != 0 or not receipt.get("repeat") or not self.is_clean(view):
                return self.failed("A6.4", "stop_repeat_not_idempotent", done.ms)
        self.passed("A6.4")
        units = self.systemctl("list-units", "--all", "--plain", "--no-legend", "recursion-run-*.service")
        if any(" active " in f" {line} " for line in units.splitlines()):
            return self.failed("A6.5", "run_unit_left")
        engine = str(self.engine).encode()
        for entry in os.listdir("/proc"):
            if entry.isdigit():
                try:
                    if engine in Path(f"/proc/{entry}/cmdline").read_bytes():
                        return self.failed("A6.5", "orphan_process")
                except OSError:
                    pass
        self.passed("A6.5")
        ordered = sorted(stop_ms)
        self.step("stop_times", p50=ordered[len(ordered) // 2], max=ordered[-1], tree_empty_max=max(empty_ms))
        if max(max(stop_ms), max(empty_ms)) > BUDGET_MS["stop"]:
            return self.failed("A6.6", "stop_budget_exceeded", max(empty_ms))
        self.passed("A6.6", max(empty_ms))

    def helper_pid(self, run_id):
        for line in self._output_lines(run_id):
            if "stand_in_helper" in line:
                value = _deep_get(answer_of(line), "helper_pid")
                return value if type(value) is int and value > 0 else None

    def _output_lines(self, run_id):
        path = self.state_dir / "runs" / run_id / "stdout.jsonl"
        with suppress(OSError):
            return path.read_text(encoding="utf-8", errors="replace").splitlines()
        return ()

    def stream_ticks(self, run_id):
        """Count assistant lines after stdin EOF."""
        ticks, eof = 0, False
        for line in self._output_lines(run_id):
            value = answer_of(line) or {}
            if value.get("subtype") == "stand_in_stdin_eof":
                eof = True
            elif eof and value.get("type") == "assistant":
                ticks += 1
        return ticks

    def engine_load(self, run_id, base):
        """Require both fresh ticks and a live helper before Stop."""
        if self.stream_ticks(run_id) <= base:
            return "output_not_growing", None
        helper = self.helper_pid(run_id)
        if type(helper) is not int or helper <= 0 or not self.pid_exists(helper):
            return "helper_not_live", None
        return "ok", helper
    # -- A7 security and privacy -------------------------------------------------------------------
    def net_watch(self):
        with self.lock:
            if self.platform == "linux" and self.watcher is None and not self.watch_stop.is_set():
                self.watching = True
                watcher = threading.Thread(target=self._sample, daemon=True)
                watcher.start()
                self.watcher = watcher

    def _sample(self):
        try:
            while self.watching and not self.watch_stop.is_set():
                for pid in self.monitored_pids():
                    try:
                        inodes = {link[8:-1] for link in (os.readlink(f"/proc/{pid}/fd/{fd}")
                                                          for fd in os.listdir(f"/proc/{pid}/fd"))
                                  if link.startswith("socket:[")}
                        tables = {name: Path(f"/proc/{pid}/net/{name}").read_text()
                                  for name in ("tcp", "tcp6", "udp", "udp6")}
                    except OSError:
                        continue
                    peers = outside_peers(tables, inodes)
                    with self.lock:
                        self.peers.update(peers)
                self.watch_stop.wait(0.1)
        except Exception:
            self.watch_error = True

    def _stop_watch(self):
        with self.lock:
            self.watch_stop.set()
            self.watching, watcher = False, self.watcher
        if watcher is not None:
            watcher.join()

    def stage_a7_sandboxes(self):
        """A7.1 to A7.3, each in a fresh sandbox of its own whose daemon is started with ``serve``."""
        self.guarded(("A7.1",), lambda: self.a7_parent("A7.1", "daemon_started_under_writable_parent", False))
        self.guarded(("A7.2",), lambda: self.a7_parent("A7.2", "symlink_dotdot_parent_accepted", True))
        self.guarded(("A7.3",), self.a7_3)

    def fresh_sandbox(self, name):
        root = self.root / name
        root.mkdir(mode=0o700)
        for sub in ("home", "work"):
            (root / sub).mkdir(mode=0o700)
        env = sandbox_env(str(root), str(self.venv_bin), self.env.get("USER", "cleanroom"),
                          self.env["PATH"].split(os.pathsep)[0] if self.linger_stubbed else None)
        return root, env

    def a7_parent(self, cid, code, dotdot):
        root, env = self.fresh_sandbox("s" + cid.replace(".", ""))
        if dotdot:
            (root / "w" / "sub").mkdir(parents=True)
            os.chmod(root / "w", 0o777)
            os.symlink(root / "w" / "sub", root / "link")
            (root / "run").mkdir(mode=0o700)
            env["XDG_RUNTIME_DIR"] = str(root / "link" / ".." / "run")
        else:
            (root / "g777" / "run").mkdir(parents=True, mode=0o700)
            os.chmod(root / "g777", 0o777)
            env["XDG_RUNTIME_DIR"] = str(root / "g777" / "run")
        log = self.out / f"daemon-{cid}.log"
        began = time.monotonic()
        child = self.daemon_start_s(env=env, log_path=log)
        try:
            child.wait(timeout=BUDGET_MS["shutdown"] / 1000)
            exited = child.returncode != 0
        except subprocess.TimeoutExpired:
            exited = False
            self.daemon_stop_s(child)
        ms = (time.monotonic() - began) * 1000
        sockets = [p for p in root.rglob("control.sock")]
        named = "InsecureSocketPath" in log.read_text(errors="replace") if log.exists() else False
        if not exited or sockets or not named:
            return self.failed(cid, code, ms)
        self.passed(cid, ms)

    def a7_3(self):
        root, env = self.fresh_sandbox("sA73")
        state = Path(env["XDG_STATE_HOME"]) / "recursion"
        state.mkdir(parents=True, mode=0o700)
        os.chmod(state.parent, 0o700)
        bait = root / "bait"
        bait.write_bytes(b"cleanroom bait\n")
        digest = hashlib.sha256(bait.read_bytes()).hexdigest()
        os.symlink(bait, state / "events.sqlite3-journal")
        saved, self.env = self.env, env
        child = None
        try:
            child = self.daemon_start_s(env=env, log_path=self.out / "daemon-A7.3.log")
            if not self.wait_socket(child):
                return self.failed("A7.3", "store_opened_with_bad_sidecar")
            done = self.ctl("approval", "list")
            answer = answer_of(done.stdout) or last_object(done.stderr) or {}
            followed = hashlib.sha256(bait.read_bytes()).hexdigest() != digest
            through = (state / "events.sqlite3").exists() and os.path.islink(state / "events.sqlite3")
            if followed or through:
                return self.failed("A7.3", "journal_symlink_followed", done.ms)
            if done.returncode == 2 and "invalid choice" in done.stderr:
                return self.failed("A7.3", "usage_error", done.ms)
            if answer.get("code") != "unavailable" or answer.get("detail") != "store_absent":
                return self.failed("A7.3", "store_opened_with_bad_sidecar", done.ms)
            self.passed("A7.3", done.ms)
        finally:
            self.env = saved
            if child is not None:
                self.daemon_stop_s(child)

    def a7_4(self):
        self._stop_watch()
        if not self.ran_daemon or self.unavailable:
            return self.not_run(("A7.4",), self.unavailable or self.daemon_runs_here() or "daemon_not_started")
        traces = [trace for trace in self.net_traces if trace.exists()]
        if self.use_strace and traces:
            self.connects = [ip for trace in traces for ip in outside_connects(trace.read_text(errors="replace"))]
        self.step("network", outside_peers=sorted(self.peers), outside_connects=self.connects,
                  strace=self.use_strace)
        if self.peers:
            return self.failed("A7.4", "outside_peer")
        if self.connects:
            return self.failed("A7.4", "outside_connect_attempt")
        if self.watch_error:
            return self.failed("A7.4", "network_watch_failed")
        if self.strace_mode == "required" and not self.use_strace:
            return self.failed("A7.4", "strace_unavailable")
        self.passed("A7.4")

    def a7_5(self):
        scanner = self.checkout / "tools" / "network_reach.py"
        if not scanner.exists():
            return self.record("A7.5", "NOT_RUN", "d48_scanner_absent")
        done = self.run([sys.executable, "-B", str(scanner)], cwd=str(self.checkout), env=None, timeout=600)
        if "PROVEN" not in done.stdout or "NOT PROVEN" in done.stdout:
            return self.failed("A7.5", "d48_not_proven", done.ms)
        self.passed("A7.5", done.ms)

    def a7_6(self):
        after = self._outside_now()
        changed = sorted(p for p in set(after) | set(self.before_outside)
                         if after.get(p) != self.before_outside.get(p))
        self.step("outside_inventory", changed=changed[:50])
        if changed:
            return self.failed("A7.6", "write_outside_sandbox")
        self.passed("A7.6")

    def a7_7(self):
        def check(info):
            if stat.S_ISLNK(info.st_mode) or info.st_mode & 0o022 or info.st_uid != os.getuid():
                raise PermissionError

        def report(error):
            raise error

        try:
            for top in (self.state_dir, self.config_dir, self.runtime / "recursion"):
                try:
                    root = os.lstat(top)
                except FileNotFoundError:
                    continue
                check(root)
                if not stat.S_ISDIR(root.st_mode):
                    raise PermissionError
                visited = False
                for _, dirs, files, fd in os.fwalk(top, onerror=report):
                    current = os.fstat(fd)
                    check(current)
                    if not visited and not os.path.samestat(root, current):
                        raise PermissionError
                    visited = True
                    for name in [*dirs, *files]:
                        check(os.lstat(name, dir_fd=fd))
                if not visited:
                    raise PermissionError
        except OSError:
            return self.failed("A7.7", "state_mode_open")
        self.passed("A7.7")
    # -- Stage B hooks (A55) -----------------------------------------------------------------------
    def help_text(self):
        if not hasattr(self, "_help"):
            self._help = self.rd("--help").stdout if os.path.exists(self.recursiond) else ""
        return self._help

    def detect(self, hook):
        """Whether the hook's declared surface is there (H-3); reads only a declared surface."""
        if hook == "B1":
            return " explain " in self.help_text() or "\n    explain" in self.help_text()
        if hook == "B4":
            done = self.run([self.venv_python, "-I", "-m", "recursion_core.settings"]) \
                if os.path.exists(self.venv_python) else None
            return bool(done and "accept_risk.sqlite_wal_bug" in done.stdout)
        if hook == "B7":
            done = self.run([self.venv_python, "-I", "-m", "recursion_core.settings"]) \
                if os.path.exists(self.venv_python) else None
            return bool(done and "quota." in done.stdout)
        if not self.daemon_ok or self.platform != "linux":
            return False
        if hook == "B2":
            return self.sock("events.read").get("code") not in UNSERVED + ("unparsed",) and \
                self.sock("events.read").get("detail") not in UNSERVED
        if hook == "B3":
            return A55["APPROVAL_producer"]
        if hook == "B5":
            listed = self.sock("plugin.list")
            return "host_mode" in json.dumps(listed)
        if hook == "B6":
            answer = self.sock("key.list")
            return answer.get("code") not in UNSERVED + ("unparsed",) and answer.get("detail") not in UNSERVED
        if hook == "B8":
            return '"maturity"' in json.dumps(self.sock("route.list"))
        return False

    def stage_b(self, phase):
        """``phase`` 'up' runs the hooks that read the running daemon; 'down' the rest (B1 needs it down)."""
        for hook, (flag, cids) in HOOKS.items():
            if (hook in UP_HOOKS) != (phase == "up") or all(c in self.results for c in cids):
                continue
            declared = self.detect(hook)
            if not declared:
                if A55[flag]:
                    for cid in cids:
                        self.failed(cid, "pillar_declared_but_absent")
                else:
                    self.not_run(cids, "pillar_absent")
                continue
            self.step("hook", hook=hook, flag=A55[flag], early=not A55[flag])
            if hook == "B1":
                self.guarded(cids, self.b1)
            # The other hooks' checks are pinned by the PR that lands each pillar (spec section 1.7).
            self.not_run(cids, "pillar_checks_pending")

    def b1(self):
        done = self.rd("explain", "control_api_unavailable")
        answer = answer_of(done.stdout) or {}
        steps = answer.get("next_steps")
        if done.returncode != 0 or answer.get("code") != "ok" or not isinstance(steps, list) or not steps:
            self.failed("B1.1", "explain_failed", done.ms)
        else:
            self.passed("B1.1", done.ms)
        listed = self.ctl("list")
        human = self.rd("--human", "explain", "-", input=listed.stdout)
        text = human.stdout
        if human.returncode != 0 or any(line.startswith("{") for line in text.splitlines()) or \
                "recursiond up" not in text:
            self.failed("B1.2", "human_explain_failed", human.ms)
        else:
            self.passed("B1.2", human.ms)
        self.not_run(("B1.3",), "no_pre_pr_reference")
        if " init " not in self.help_text() and "\n    init" not in self.help_text():
            return self.not_run(("B1.4", "B1.5"), "pillar_absent")
        before = sorted(str(p) for p in Path(self.env["HOME"]).rglob("*"))
        plan = self.rd("init", "--dry-run", "--json")
        after = sorted(str(p) for p in Path(self.env["HOME"]).rglob("*"))
        if plan.returncode != 0 or answer_of(plan.stdout) is None or before != after:
            self.failed("B1.4", "init_plan_failed", plan.ms)
        else:
            self.passed("B1.4", plan.ms)
        self.not_run(("B1.5",), "pillar_checks_pending")
    # -- the run -----------------------------------------------------------------------------------
    def main(self):
        self.prepare()
        self.stage_a1()
        if self.results.get("A1.2", {}).get("verdict") != "PASS":
            self.not_run(CHECK_IDS, "install_failed")
            for _, (_, cids) in HOOKS.items():
                self.not_run(cids, "install_failed")
            return
        self.stage_a2()
        reason = self.daemon_runs_here()
        if reason is not None:
            daemon_checks = [c for c in CHECK_IDS if c[:2] in ("A3", "A4", "A6") or c in ("A5.2", "A5.3", "A5.4")
                             or c in ("A7.1", "A7.2", "A7.3", "A7.4")
                             or (c == "A7.7" and reason == "platform_unsupported_by_design")]
            if reason == "platform_unsupported_by_design":
                for cid in daemon_checks:
                    self.record(cid, "NOT_APPLICABLE", PLATFORM_CAPS.get((cid, self.platform), reason))
            self.guarded(("A5.1",), self.a5_1)
            self.not_run(daemon_checks, reason)
            self.not_run(UP_HOOK_CHECKS, reason)
            if reason != "platform_unsupported_by_design":
                self.guarded(("A7.7",), self.a7_7)
        else:
            self.stage_a3()
            if self.daemon_ok:
                self.stage_a4()
                self.stage_a5()
                self.stage_b("up")
                self.stage_a6()
                self.guarded(("A3.8",), self.a3_8)
                self.guarded(("A4.6",), self.a4_6)
                self.take_down()
                self.guarded(("A5.2",), self.a5_2_down)
            else:
                self.take_down_host()  # install and up may have run though A3.2 failed; the down checks follow
                code = self.unavailable or "daemon_not_started"
                self.guarded(("A5.1",), self.a5_1)
                self.not_run([c for c in CHECK_IDS if c[:2] in ("A3", "A4", "A5", "A6")], code)
                self.not_run(UP_HOOK_CHECKS, code)
            self.guarded(("A7.4",), self.a7_4)
            if self.daemon_ok:
                self.stage_a7_sandboxes()
            else:
                self.not_run(("A7.1", "A7.2", "A7.3"), self.unavailable or "daemon_not_started")
            self.guarded(("A7.7",), self.a7_7)
        self.guarded(("A7.5",), self.a7_5)
        self.stage_b("down")
        self.guarded(("A7.6",), self.a7_6)

    def receipt(self):
        order = list(CHECK_IDS) + [c for _, (_, cids) in HOOKS.items() for c in cids]
        checks = [self.results[c] for c in order if c in self.results]
        totals, verdict = verdict_of(checks, self.gate, self.lane, self.stubs)
        commit = subprocess.run(["git", "-C", str(self.checkout), "rev-parse", "HEAD"], capture_output=True,
                                text=True, stdin=subprocess.DEVNULL).stdout.strip()
        return {"schema": "day1_cleanroom_receipt.v1", "harness_version": HARNESS_VERSION,
                "recursion_commit": commit if len(commit) == 40 else "0" * 40, "wheel_sha256": self.wheel_sha256,
                "gate": self.gate, "lane": self.lane, "platform": self.platform, "python": self.python_info,
                "started_at_utc": self.started_at, "ended_at_utc": utc_stamp(), "host_fact_stubs": self.stubs,
                "checks": checks, "totals": totals, "verdict": verdict}

    def finish(self):
        self._stop_watch()
        receipt = self.receipt()
        with open(self.out / "steps.jsonl", "w", encoding="utf-8") as handle:
            for step in self.steps:
                handle.write(json.dumps(step, sort_keys=True, default=str) + "\n")
        rules = _load("recursion_cleanroom_rules", self.checkout / "conformance" / "rules.py")
        if not rules.fits("day1_cleanroom_receipt.v1.json", receipt,
                          {"day1_cleanroom_receipt.v1.json": RECEIPT_SCHEMA}):
            print(json.dumps({"code": "receipt_refused", "detail": "the receipt does not fit its schema"}))
            return EXIT["red"]
        (self.out / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        lines = [f"# Clean-room Day-1 receipt: {receipt['verdict']}", "",
                 f"- lane: {self.lane}; gate: {self.gate}; platform: {self.platform}; "
                 f"python: {self.python_info['tag']}",
                 f"- wheel sha256: {self.wheel_sha256}", f"- host fact stubs: {self.stubs or 'none'}",
                 f"- totals: {json.dumps(receipt['totals'], sort_keys=True)}", "",
                 "| check | verdict | code | ms |", "|:-|:-|:-|-:|"]
        lines += [f"| {c['id']} | {c['verdict']} | {c['code']} | {c['ms']} |" for c in receipt["checks"]]
        (self.out / "evidence.md").write_text("\n".join(lines) + "\n")
        return EXIT[receipt["verdict"]]

def refuse(code, detail):
    print(json.dumps({"code": code, "detail": detail}))
    return EXIT["refused"]

def blank_home_problems(environ):
    home = Path(os.path.expanduser("~"))
    runtime = runtime_dir(environ)
    names = [home / ".config" / "recursion", home / ".local" / "state" / "recursion",
             Path(runtime) / "recursion", home / ".config" / "systemd" / "user" / "recursion-daemon.service"]
    return [str(p) for p in names if os.path.lexists(p)]

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True)
    parser.add_argument("--python", required=True)
    parser.add_argument("--wheel")
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--uv")
    parser.add_argument("--lane", choices=("sandbox", "disposable_host"), default="sandbox")
    parser.add_argument("--disposable-host", action="store_true")
    parser.add_argument("--gate", choices=("progress", "ga"), default="progress")
    parser.add_argument("--stub-linger", action="store_true")
    parser.add_argument("--strace", choices=("auto", "required", "off"), default="auto")
    parser.add_argument("--wheelhouse")
    parser.add_argument("--sqlite-bad-python")
    parser.add_argument("--engine-binary", action="append", default=[], metavar="ENGINE=ABS_PATH")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT["refused"] if exc.code else 0
    for name in ("out", "python", "wheel", "uv", "wheelhouse", "sqlite_bad_python"):
        value = getattr(args, name)
        if value is not None and ("\0" in value or not os.path.isabs(value)):
            return refuse("usage", f"--{name.replace('_', '-')} must be an absolute path")
    engines = {}
    for item in args.engine_binary:
        engine, sep, path = item.partition("=")
        if (not sep or not re.fullmatch(r"[^\s\0]+", engine) or engine in engines or
                "\0" in path or not os.path.isabs(path)):
            return refuse("usage", "--engine-binary is ENGINE=ABS_PATH")
        engines[engine] = path
    if (args.wheel is None) == (not args.build) or (args.build and args.uv is None):
        return refuse("usage", "give --wheel, or --build with --uv")
    if args.lane == "disposable_host":
        if not args.disposable_host:
            return refuse("disposable_host_required", "lane disposable_host writes to this account's real "
                          "~/.config and state folder; pass --disposable-host on a throwaway host only")
        if args.stub_linger:
            return refuse("usage", "a disposable host is never stubbed")
        found = blank_home_problems(os.environ)
        if found:
            return refuse("not_blank_home", f"{len(found)} Recursion folder or unit already present")
    Path(args.out).mkdir(parents=True, exist_ok=True)
    harness = CleanroomHarness(args.out, args.wheel, args.python, args.lane, args.gate, args.stub_linger,
                               args.strace, args.wheelhouse, build_uv=args.uv,
                               sqlite_bad_python=args.sqlite_bad_python, engine_binaries=engines)
    try:
        return _run_harness(harness)
    finally:
        if args.lane == "sandbox":
            shutil.rmtree(harness.root, ignore_errors=True)

def _run_harness(harness):
    try:
        harness.main()
    except Exception as exc:  # noqa: BLE001 - a harness crash fails every check not yet recorded
        harness.step("harness_exception", error=f"{type(exc).__name__}: {exc}"[:400])
        for cid in CHECK_IDS:
            if cid not in harness.results:
                harness.failed(cid, "harness_exception")
    finally:
        harness.stop_leftovers()
    return harness.finish()


if __name__ == "__main__":
    sys.exit(main())
