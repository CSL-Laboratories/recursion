"""A machine-readable report of this machine, with no daemon required.

``run(probes)`` returns a ``doctor_report``: ``generated_at`` and ``checks``. Each check is
``id``, ``subject``, ``state`` (ok, warn, fail or unknown), ``detail`` and ``fix``. Unknown
is never reported as ok. A probe that raises is unknown. ``KeyboardInterrupt`` and
``SystemExit`` propagate. A second caller gets its own report.

``probes`` is a mapping of check id to a callable, or None for the live host. A callable
returns one check body, or a list of them (``engine.binary``, one per engine). A body is
``{"state", "detail", "fix", "subject"}``. The live checks are ``platform.linux``,
``interpreter.free_threaded``, ``systemd.user_manager``, ``systemd.linger`` (via
``daemon.check_operator_linger``), ``daemon.unit``, ``daemon.socket``, ``store.ledger``,
``store.breaker`` (via ``plugin_security.stores.check_store``, which does not open the
file) and ``engine.binary`` (``shutil.which`` and ``--version`` with a timeout, no model
call, and an empty home so the command is not pointed at a sign-in file).

Two checks report the event store's ground. ``store.sqlite`` is the SQLite library this
interpreter loaded (``sqlite3.sqlite_version``): fail on a version with the WAL reset bug, as
SQLite's own pages name it (3.51.2 and older, except 3.44.6 and later in 3.44 and 3.50.7 and
later in 3.50, and the withdrawn 3.52.0), ok on every other. ``store.filesystem`` is
the file-system type of the state folder (after ``XDG_STATE_HOME``), read through the
installer's one reading of the disk, ``daemon_install.install.store_ground``: the folder is
walked as the kernel resolves it to its nearest folder that is there, and the type is the one
``recursiond install`` would judge for it, so the row and the install never give two answers
for one folder. Fail on a kind the installer refuses (``REFUSED_FILESYSTEMS``: 9p, v9fs,
drvfs, overlay, nfs, nfs4, cifs, smb3), or when the folder lies under the WSL automount root
``/mnt/``; unknown when the disk cannot be told (the installer's own words name why) or the
type cannot be read. They run on the live host, and under a probe map only when the map
names them. They report; nothing is refused because of them.

On the live host only, three more checks run. ``plugin.config`` is the plugin config
folder. ``plugin.revocation`` is the revocation store (``check_store``, which does not
open it). ``plugin.installed`` is one row per installed plugin: its id, version, trust,
key id, registry label and the loader's developer checks (``PluginLoader.doctor``).
No plugin code runs. A plugin config folder that is not the operator's, or that group
or world can write, reports every plugin refused. A revocation store is reported lost
only when a side file of ``revoked.sqlite3`` remains; the breaker directory alone is
not that signal, and this report does not create a replacement store. A legacy
revocation store is reported ``revocation_store_legacy`` and is not rewritten. A
symlinked ``plugin-security`` directory, or one that is not a directory, is refused. A
revocation store that cannot be inspected (a denied or relative ``XDG_STATE_HOME``, a
directory that cannot be searched, an unexpected error while checking it) is not taken
as empty: each installed plugin's trust is reported unknown. The report adds no key to
``install.json`` and no manifest field, and it does not change the daemon.

On the live host only, ``adapter.telemetry`` is one row per engine CLI adapter
(``claude``, ``codex``, ``gemini``, ``opencode``): its local telemetry posture, read by
``adapter_posture`` from the documented opt-out environment variables and one settings
file per adapter. No adapter runs, nothing is written and no sign-in path is opened.
Besides those switches only ``PATH`` (to find the commands) and the home folder are read. Its state is ok (hardened), warn (partial or default_enabled) or
unknown (not_detected or unparseable), never fail, so it never changes the exit code.

Recursion installs no engine. A missing engine binary is unknown, not ok.
"""

from __future__ import annotations

import contextvars
import datetime as dt
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
import threading
from pathlib import Path

# None: today's account probes. A string: those probes read this directory and
# do not ask the password database, loginctl or systemctl.
_ROOT = contextvars.ContextVar("recursion_doctor_root", default=None)

_IDS = (
    "platform.linux",
    "interpreter.free_threaded",
    "systemd.user_manager",
    "systemd.linger",
    "daemon.unit",
    "daemon.socket",
    "store.ledger",
    "store.breaker",
    "engine.binary",
)
# The event store's ground. Live (first of ``_LIVE_ONLY_IDS``, so a live report keeps them right after
# ``_IDS``), and under a probe map only when the map names them, so a map written for ``_IDS`` gives the
# report it gave before and never invents them.
_GROUND_IDS = ("store.sqlite", "store.filesystem")
_STATES = ("ok", "warn", "fail", "unknown")
# The WAL reset bug, as SQLite's own pages describe it: present from 3.7.0 to 3.51.2, repaired
# in 3.51.3 and later and in the backports 3.44.6 and 3.50.7. Per line (major, minor): the first
# patch release that carries the repair, or None when no release of that line is said to carry
# it; a line newer than every row carries it, any other line has the bug. Append-only: a later
# backport is a new row.
_SQLITE_WAL_RESET_REPAIRED = {
    (3, 44): 6,
    (3, 50): 7,
    (3, 51): 3,
    # 3.52.0 was withdrawn; SQLite's pages do not say it carries the repair (3.53.0 lists it).
    (3, 52): None,
}
# The first SQLite with WAL mode. An older one cannot have the WAL reset bug, and SQLite's pages
# name none of them unaffected.
_SQLITE_FIRST_WAL = (3, 7, 0)
# The WSL automount root. The base has no WSL probe module to read it from.
_WSL_AUTOMOUNT = "/mnt/"
_GROUND_STEP = ("set XDG_STATE_HOME to a folder on a local Linux file system such as ext4 and run recursiond "
                "install (or upgrade)")
# Terminal text to drop: CSI, OSC/DCS/SOS/PM/APC up to its BEL or ST (ECMA-48 allows 0x08-0x0d inside one), other
# ESC sequences, and each C0/C1 control that is not a line break or tab (``_one_line`` makes those a space).
_TERMINAL = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
                       r"|(?:\x1b[]PX^_]|[\x90\x98\x9d-\x9f])[^\x00-\x07\x0e-\x1f\x7f-\x9f]*(?:\x07|\x1b\\|\x9c)"
                       r"|\x1b[ -/]*[0-~]|[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f]")
_UNIT_NAME = "recursion-daemon.service"
_STORE_DIR = "plugin-security"
_LEDGER_FILE = "ledger.sqlite3"
_BREAKER_FILE = "breaker.sqlite3"
_MANAGER_TIMEOUT_S = 5
_VERSION_TIMEOUT_S = 3
# Command names for the engines in routes.contract.ENGINES. An engine with no name
# is reported unknown, so a later engine is not silently treated as present.
_COMMANDS = {
    "claude_code": "claude",
    "codex": "codex",
    "pi": "pi",
    "hermes": "hermes",
    "opencode": "opencode",
}
_ENGINE_NEXT = "install the engine the operator configured; Recursion installs no engine"
# Live host only. A probe map stands in for ``_IDS`` and does not invent plugin or backend rows.
_PLUGIN_IDS = ("plugin.config", "plugin.revocation", "plugin.installed")
# Live host only, after the plugin rows. Its rows are never fail.
_POSTURE_IDS = ("adapter.telemetry",)
_LIVE_ONLY_IDS = _GROUND_IDS + ("backend.cryptography",) + _PLUGIN_IDS + _POSTURE_IDS
_TRUST_CODES = frozenset({
    "signature_valid_trusted_key",
    "signature_invalid",
    "signer_not_on_trusted_list",
    "signer_key_revoked",
    "signer_key_id_collision",
})
_FOLDER_STEP = "run `chmod go-w` on the plugin config folder"
_FILE_STEP = "the plugin file must be this user's regular file and not writable by group or world"
_STORE_STEP = "restore the revocation store; a missing store after install refuses every plugin"
_STORE_BUSY_STEP = "retry `recursiond doctor`; the revocation store changed while reading"


def _store_step(code: str) -> str:
    return _STORE_BUSY_STEP if code == "revocation_store_busy" else _STORE_STEP
_VERIFY_STEP = "install the signature backend named in plugin_security/README.md"


def run(probes=None, *, root=None) -> dict:
    """Build a doctor report. ``probes`` replaces every live check; None runs them.

    The plugin checks run only when ``probes`` is None. They report the live host and
    do not run plugin code.

    An absolute ``root`` confines the unit, linger and user manager probes to that
    directory. None selects the current account even in a context copied from a
    confined run.
    """

    token = _ROOT.set(root)
    try:
        return _collect(probes)
    finally:
        _ROOT.reset(token)


# The live probes that wait on a child process (systemctl, loginctl and each engine's --version). They read
# nothing another probe writes and import nothing another imports, so they run at once; rows keep _IDS order.
_AT_ONCE = ("systemd.user_manager", "systemd.linger", "engine.binary")


def _collect(probes) -> dict:
    early = {}
    if probes is None:  # injected probes run one after another, in _IDS order, as before
        early = dict(zip(_AT_ONCE, _at_once([lambda check_id=check_id: _invoke(check_id, None)
                                             for check_id in _AT_ONCE])))
    checks = []
    for check_id in _IDS:
        checks.extend(early[check_id] if check_id in early else _invoke(check_id, probes))
    if probes is None:
        for check_id in _LIVE_ONLY_IDS:
            checks.extend(_invoke(check_id, None))
    else:  # a probe map gets a ground row only when it names it
        for check_id in _GROUND_IDS:
            if check_id in probes:
                checks.extend(_invoke(check_id, probes))
    return {"generated_at": _now(), "checks": checks}


def _at_once(calls) -> list:
    """Each zero-argument call of ``calls`` on its own thread; their results in the order given.

    Every call runs in its own copy of the caller's context, so the doctor root ``run`` set (``_ROOT``) is the
    root each probe reads. A thread does not carry it by itself: a new thread starts with an empty context on
    CPython 3.12 and 3.13 and with a copy only where threads inherit it (the free-threaded 3.14 default), so
    without the copy a confined run would ask this account on one interpreter and not on the other. What a call
    raises (any exception, an interrupt too) is raised here once the calls before it have finished, the first
    in the given order, as running them in turn would raise it. The threads are daemon threads, so an interrupt
    of the caller does not wait out a probe's child timeout. Where no thread can be started, the rest run here.
    """
    if len(calls) < 2:
        return [call() for call in calls]
    results = [None] * len(calls)
    raised = [None] * len(calls)

    def run_one(index, context, call):
        try:
            results[index] = context.run(call)
        except BaseException as exc:  # noqa: BLE001 - raised again by the caller, in order
            raised[index] = exc

    threads = []
    for index, call in enumerate(calls):
        thread = threading.Thread(target=run_one, args=(index, contextvars.copy_context(), call),
                                  name=f"recursion-doctor-{index}", daemon=True)
        try:
            thread.start()
        except RuntimeError:  # no thread to be had: this call and the rest run here, in turn
            break
        threads.append(thread)
    for index, call in enumerate(calls):
        if index < len(threads):
            threads[index].join()
        else:
            run_one(index, contextvars.copy_context(), call)
        if raised[index] is not None:
            raise raised[index]
    return results


def _injected_home():
    """``(asked, home)``. ``asked`` is true when ``run`` was given a root.

    A root that is not an absolute path does not fall through to the account.
    """

    root = _ROOT.get()
    if root is None:
        return False, None
    if type(root) is not str or not os.path.isabs(root):
        return True, None
    return True, root


def exit_code(report: dict) -> int:
    """1 when any check is fail, otherwise 0. Unknown and warn do not by themselves."""

    checks = report.get("checks") if isinstance(report, dict) else None
    if type(checks) is not list:
        return 1
    for check in checks:
        if isinstance(check, dict) and check.get("state") == "fail":
            return 1
    return 0


def text(report: dict) -> str:
    """One human line per check, plus a ``next:`` line when the check names a step."""

    lines = []
    checks = report.get("checks") if isinstance(report, dict) else None
    for check in checks or []:
        if not isinstance(check, dict):
            continue
        subject = check.get("subject")
        name = check.get("id", "")
        if isinstance(subject, str) and (shown := _one_line(subject, None)).strip():
            name = f"{name} ({shown})"
        # The report keeps a probe's own text as it is; what is printed adds no line and no control sequence.
        lines.append(f"{name}: {check.get('state')}  {_one_line(str(check.get('detail')), None)}")
        step = check.get("fix")
        if isinstance(step, str) and (shown := _one_line(step, None)).strip():
            lines.append(f"  next: {shown}")
    return "".join(f"{line}\n" for line in lines)


def _invoke(check_id: str, probes) -> list:
    try:
        raw = (_LIVE if probes is None else probes)[check_id]()
    except Exception as exc:
        return [_row(check_id, "unknown", _one_line(f"{type(exc).__name__}: {exc}", None), None, None)]
    return [_coerce(check_id, item) for item in (raw if type(raw) is list else [raw])]


def _coerce(check_id: str, item) -> dict:
    if type(item) is not dict:
        return _row(check_id, "unknown", "the probe returned no check", None, None)
    state = item.get("state")
    detail = item.get("detail")
    subject = item.get("subject", None)
    step = item.get("fix", None)
    if type(detail) is not str:
        state = "unknown"
        detail = "the probe returned no detail"
    if subject is not None and type(subject) is not str:
        state = "unknown"
        subject = None
    if step is not None and type(step) is not str:
        state = "unknown"
        step = None
    return _row(check_id, state, detail, subject, step)


def _row(check_id: str, state: str, detail: str, subject, step) -> dict:
    if state not in _STATES:
        state = "unknown"
    return {"id": check_id, "subject": subject, "state": state, "detail": detail, "fix": step}


def _body(state: str, detail: str, step=None, subject=None) -> dict:
    return {"state": state, "detail": detail, "fix": step, "subject": subject}


def _now() -> str:
    moment = dt.datetime.now(dt.timezone.utc)
    millis = moment.microsecond // 1000
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{millis:03d}Z"


def _one_line(text: str, limit: int | None = 200) -> str:
    # Printable spaces stay as they are: ``/srv/a  b`` and ``/srv/a b`` are two paths.
    return " ".join(filter(None, re.split(r"[\t-\r\x1c-\x1f\x85\u2028\u2029]+", _TERMINAL.sub("", text))))[:limit]


def _probe_linux():
    if sys.platform.startswith("linux"):
        return _body("ok", f"sys.platform is {sys.platform}")
    return _body("fail", f"this system is {sys.platform}", "recursiond runs on Linux")


def _probe_interpreter():
    # The three questions daemon.require_free_threaded asks, in its order: the build, whether the
    # running interpreter can say its GIL state, and that state. A free-threaded build started with
    # PYTHON_GIL=1 or -X gil=1 is refused by the daemon, so it is a fail here, never "GIL off".
    build = (sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14)
             and bool(sysconfig.get_config_var("Py_GIL_DISABLED")))
    shown = f"{sys.implementation.name} {sys.version_info[0]}.{sys.version_info[1]}"
    if not build:
        return _body("fail", f"{shown} with the GIL",
                     "install free-threaded CPython 3.14 (python3.14t) and run its recursiond")
    check = getattr(sys, "_is_gil_enabled", None)
    if check is None:
        return _body("fail", f"{shown} free-threaded build that cannot say whether its GIL is on",
                     "install free-threaded CPython 3.14 (python3.14t) and run its recursiond")
    if check():
        return _body("fail", f"{shown} free-threaded build, GIL on at run time",
                     "start it with `-X gil=0` or `PYTHON_GIL=0`")
    return _body("ok", f"{shown} GIL off")


def _probe_user_manager():
    asked, home = _injected_home()
    if asked:
        if home is None:
            return _body("unknown", "the doctor root is not an absolute path")
        path = os.path.join(home, ".config", "systemd", "user")
        try:
            os.lstat(path)
        except FileNotFoundError:
            return _body("unknown", "systemd user manager is not in the doctor root")
        except OSError as exc:
            return _body("unknown", f"{type(exc).__name__}: {exc}")
        return _body("unknown", "systemd user manager was not asked; the doctor root is set")
    try:
        done = subprocess.run(
            ["systemctl", "--user", "is-system-running"],
            capture_output=True, text=True, timeout=_MANAGER_TIMEOUT_S,
            stdin=subprocess.DEVNULL, check=False,
            env={**os.environ, "PATH": _absolute_path(os.environ.get("PATH", os.defpath))},
        )
    except FileNotFoundError:
        return _body("fail", "systemctl is not on PATH", "install systemd and start a user manager")
    except subprocess.TimeoutExpired:
        return _body("unknown", "systemctl --user is-system-running timed out")
    except OSError as exc:
        return _body("unknown", f"{type(exc).__name__}: {exc}")
    lines = _TERMINAL.sub("", done.stdout or "").strip().splitlines()
    word = lines[0].strip() if lines else ""
    if word == "running":
        return _body("ok", "systemd user manager is running")
    if word == "degraded":
        return _body("warn", "systemd user manager is degraded", "see `systemctl --user --failed`")
    if word in ("maintenance", "stopping", "offline"):
        return _body("fail", f"systemd user manager is {word}",
                     "start a user session; `loginctl enable-linger` keeps the user manager")
    if word in ("initializing", "starting"):
        return _body("unknown", f"systemd user manager is {word}")
    err = _TERMINAL.sub("", done.stderr or "").strip().splitlines()
    shown = word or (err[0] if err else "no answer")
    return _body("unknown", f"systemd user manager: {_one_line(shown)}")


def _probe_linger():
    asked, home = _injected_home()
    if asked:
        if home is None:
            return _body("unknown", "the doctor root is not an absolute path")
        try:
            os.lstat(home)
        except OSError as exc:
            return _body("unknown", f"{type(exc).__name__}: {exc}")
        return _body("unknown", "linger was not asked; the doctor root is set")
    if not sys.platform.startswith("linux"):
        return _body("unknown", f"linger is Linux-only (this system is {sys.platform})")
    import getpass

    from recursion_core.daemon import check_operator_linger

    try:
        user = getpass.getuser()
    except Exception as exc:
        return _body("unknown", f"{type(exc).__name__}: {exc}")
    try:
        check_operator_linger(user)
    except RuntimeError as exc:
        text = str(exc)
        if "linger probe failed" in text:
            return _body("unknown", _one_line(text))
        return _body("fail", _one_line(text), f"run `loginctl enable-linger {user}`")
    except Exception as exc:
        return _body("unknown", f"{type(exc).__name__}: {exc}")
    return _body("ok", f"Linger=yes for {user}")


def _account_home():
    try:
        import pwd
    except ImportError:
        return None
    if not hasattr(os, "geteuid"):
        return None
    try:
        home = pwd.getpwuid(os.geteuid()).pw_dir
    except (KeyError, OSError):
        return None
    if type(home) is not str or not os.path.isabs(home):
        return None
    return home


def _probe_unit():
    asked, home = _injected_home()
    if asked:
        if home is None:
            return _body("unknown", "the doctor root is not an absolute path")
    else:
        home = _account_home()
        if home is None:
            return _body("unknown", "the password database gives no home for this user")
    path = os.path.join(home, ".config", "systemd", "user", _UNIT_NAME)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return _body("fail", f"{path} is not there",
                     "run `recursiond install`, then the systemctl --user commands it prints")
    except OSError as exc:
        return _body("unknown", f"{type(exc).__name__}: {exc}")
    if stat.S_ISLNK(info.st_mode):
        return _body("fail", f"{path} is a symlink", "replace it with the unit `recursiond install` writes")
    if not stat.S_ISREG(info.st_mode):
        return _body("fail", f"{path} is not a regular file",
                     "replace it with the unit `recursiond install` writes")
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        return _body("fail", f"{path} is owned by another user", "run `recursiond install` as this user")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return _body("fail", f"{path} is writable by group or world", "run `chmod go-w` on the unit")
    return _body("ok", path)


def _probe_socket():
    if not sys.platform.startswith("linux"):
        return _body("fail", f"no control socket on {sys.platform}", "recursiond runs on Linux")
    try:
        from recursion_core.control.client import socket_path
        path = socket_path(os.environ)
    except Exception as exc:
        return _body("unknown", f"{type(exc).__name__}: {exc}")
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return _body("fail", f"{path} is not there",
                     "the daemon is not running; its control socket appears when it is")
    except OSError as exc:
        return _body("unknown", f"{type(exc).__name__}: {exc}")
    if not stat.S_ISSOCK(info.st_mode):
        return _body("fail", f"{path} is not a socket", "remove it and start the daemon")
    import socket
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        try:
            sock.connect(path)
        except BlockingIOError:
            return _body("unknown", f"{path} did not answer")
        except (ConnectionRefusedError, FileNotFoundError):
            return _body("fail", f"nothing is listening at {path}", "the daemon is not running")
        except OSError as exc:
            return _body("unknown", f"{type(exc).__name__}: {exc}")
    finally:
        sock.close()
    return _body("ok", path)


def _state_store_dir():
    raw = os.environ.get("XDG_STATE_HOME") or ""
    if raw:
        if not os.path.isabs(raw):
            return None
        base = raw
    else:
        base = str(Path.home() / ".local" / "state")
    return os.path.join(base, "recursion", _STORE_DIR)


def _probe_store(filename: str, magic: str):
    folder = _state_store_dir()
    if folder is None:
        return _body("unknown", "XDG_STATE_HOME is not an absolute path")
    path = os.path.join(folder, filename)
    if _denied(folder) or _denied(path) or any(_denied(path + side) for side in ("-wal", "-shm", "-journal")):
        return _body("unknown", "the store is not read: its path is a sign-in path")
    from recursion_core.plugin_security.errors import Refused
    from recursion_core.plugin_security.stores import check_store
    try:
        check_store(path, magic)
    except Refused as exc:
        step = "the installer creates this store; run `recursiond install`"
        if filename == _LEDGER_FILE and exc.code == "ledger_missing":
            from recursion_core.plugin_security.signing import backend_available, unavailable_reason

            if not backend_available():
                other = unavailable_reason()
                step = (
                    'install cryptography into the Python that runs recursiond '
                    '(`python3 -m pip install "cryptography>=50.0.2"`), '
                    "then run `recursiond install`"
                    if other is None
                    else "check crypto.verifier_backend in settings.toml, then run `recursiond install`"
                )
        return _body("fail", f"{exc.code}: {exc.detail}", step)
    except Exception as exc:
        return _body("unknown", f"{type(exc).__name__}: {exc}")
    return _body("ok", path)


def _probe_ledger():
    from recursion_core.plugin_security.stores import LEDGER_MAGIC
    return _probe_store(_LEDGER_FILE, LEDGER_MAGIC)


def _probe_breaker():
    from recursion_core.plugin_security.stores import BREAKER_MAGIC
    return _probe_store(_BREAKER_FILE, BREAKER_MAGIC)


def _probe_sqlite():
    import sqlite3

    found = sqlite3.sqlite_version
    try:
        version = tuple(int(part) for part in found.split("."))
    except (AttributeError, TypeError, ValueError):
        return _body("unknown", f"the SQLite version {found!r} could not be read")
    line, patch = version[:2], (version + (0, 0))[2]
    if line in _SQLITE_WAL_RESET_REPAIRED:
        first = _SQLITE_WAL_RESET_REPAIRED[line]
        repaired = first is not None and patch >= first
    else:
        repaired = line > max(_SQLITE_WAL_RESET_REPAIRED)
    if repaired:
        return _body("ok", f"SQLite {found} is loaded")
    withdrawn = _SQLITE_WAL_RESET_REPAIRED.get(line, 0) is None
    before_wal = line + (patch,) < _SQLITE_FIRST_WAL
    if withdrawn or before_wal:
        # Only versions that pass, named from the table: the lines newer than every row, then each
        # line's first repaired release; no range that holds a version this row fails.
        top = max(_SQLITE_WAL_RESET_REPAIRED)
        passing = [f"{top[0]}.{top[1] + 1}.0 or later"] + [
            f"{major}.{minor}.{first} or later in {major}.{minor}"
            for (major, minor), first in sorted(_SQLITE_WAL_RESET_REPAIRED.items(), reverse=True)
            if first is not None]
        way_out = f"{', '.join(passing[:-1])}, or {passing[-1]}"
        if withdrawn:
            reason = "a withdrawn release that SQLite's pages do not say is repaired"
        else:
            reason = (f"older than the first SQLite with WAL ({'.'.join(map(str, _SQLITE_FIRST_WAL))}) and older "
                      "than every version SQLite names as unaffected")
        return _body("fail", f"SQLite {found} is loaded and is {reason}; the event store needs {way_out}",
                     f"run recursiond on an interpreter built with SQLite {way_out}")
    # Every repaired version, named from the table: the newest line first, then each backport.
    rows = sorted((line + (first,) for line, first in _SQLITE_WAL_RESET_REPAIRED.items() if first is not None),
                  reverse=True)
    newest, backports = ".".join(map(str, rows[0])), [".".join(map(str, row)) for row in rows[1:]]
    needs = [f"{newest} or later"] + [f"{name} or later in {name.rsplit('.', 1)[0]}" for name in backports]
    return _body("fail",
                 f"SQLite {found} is loaded and has the WAL reset bug; the event store needs "
                 f"{', '.join(needs[:-1])}, or {needs[-1]}",
                 f"run recursiond on an interpreter built with SQLite {newest} or later, or with "
                 + " or ".join(backports))


def _probe_filesystem():
    store = _state_store_dir()
    if store is None:
        return _body("unknown", "XDG_STATE_HOME is not an absolute path")
    if _denied(store):
        return _body("unknown", f"{store} is a sign-in path this report does not open")
    from recursion_core.daemon_install import InstallRefused
    from recursion_core.daemon_install.install import REFUSED_FILESYSTEMS, store_ground

    # A store can be a separate mount. Only an absent store inherits the state folder's disk.
    try:
        os.lstat(store)
    except FileNotFoundError:
        store = os.path.dirname(store)
    except OSError:
        pass  # Let the installer's walk explain an inaccessible path.
    try:
        ground = store_ground(store)
    except InstallRefused as exc:
        return _body("unknown", _one_line(exc.detail, 2000))
    except OSError as exc:
        return _body("unknown", f"the disk under {store} could not be told: {type(exc).__name__}")
    reached = os.path.join(ground.where, *ground.below)
    kind = ground.kind
    shown = kind if kind else "a type that could not be read"
    automount = _WSL_AUTOMOUNT.rstrip("/") + "/"
    if reached.startswith(automount):
        return _body("fail", f"{reached} lies under the WSL automount root {automount} ({shown})", _GROUND_STEP)
    if kind is None:
        return _body("unknown", f"the file-system type of {reached} could not be read")
    if kind in REFUSED_FILESYSTEMS:
        return _body("fail", f"{reached} is on {kind}", _GROUND_STEP)
    return _body("ok", f"{reached} is on {kind}")


def _denied(path) -> bool:
    """True when ``path`` is a sign-in path this report must not open."""

    if type(path) is not str:
        return False
    try:
        home = str(Path.home())
    except (OSError, RuntimeError):
        return True
    from recursion_core.setup.deny import is_denied

    return is_denied(path, home)


def _config_root():
    raw = os.environ.get("XDG_CONFIG_HOME") or ""
    if raw:
        if not os.path.isabs(raw):
            return None
        return raw
    try:
        base = str(Path.home() / ".config")
    except (OSError, RuntimeError):
        return None
    if not os.path.isabs(base):
        return None
    return base


def _child_names(folder):
    """Directory and link names in ``folder``, or None when the folder cannot be listed.

    Symlinks are names only. Their targets are not opened.
    """

    names = []
    try:
        with os.scandir(folder) as scan:
            for entry in scan:
                try:
                    directory = entry.is_dir(follow_symlinks=False)
                    link = entry.is_symlink()
                except OSError:
                    continue
                if directory or link:
                    names.append(entry.name)
    except OSError:
        return None
    names.sort()
    return names


def _folder_status():
    """The plugin config folder: absent, ok, bad (untrusted) or unknown.

    Returns ``(kind, path, detail, step, names)``. ``names`` is the plugin directory
    names when the folder itself could be listed, and None when it could not.
    """

    root = _config_root()
    if root is None:
        return "unknown", None, "the plugin config folder could not be named", None, None
    folder = os.path.join(root, "recursion", "plugins")
    if _denied(folder):
        return "unknown", folder, "the plugin config folder is not read", None, None
    try:
        info = os.lstat(folder)
    except FileNotFoundError:
        return "absent", folder, "no plugin config folder; no plugin is installed", None, None
    except OSError as exc:
        return "unknown", folder, f"{type(exc).__name__}: {exc}", None, None
    if stat.S_ISLNK(info.st_mode):
        return ("bad", folder, "plugin_directory_untrusted: the plugin config folder is a symlink",
                _FOLDER_STEP, None)
    if not stat.S_ISDIR(info.st_mode):
        return ("bad", folder, "plugin_directory_untrusted: the plugin config folder is not a directory",
                _FOLDER_STEP, None)
    names = _child_names(folder)
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        return ("bad", folder, "plugin_directory_untrusted: the plugin config folder is owned by another user",
                _FOLDER_STEP, names)
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return ("bad", folder,
                "plugin_directory_untrusted: the plugin config folder is writable by group or world",
                _FOLDER_STEP, names)
    if names is None:
        return "unknown", folder, "the plugin config folder could not be listed", None, None
    return "ok", folder, folder, None, names


_REVOCATION_FILE = "revoked.sqlite3"
# The same suffixes ``stores._SIDE_FILES`` checks beside a store. A leftover one is
# evidence the revocation file itself existed. ``breaker.sqlite3`` is not.
_REVOCATION_SIDES = ("-wal", "-shm", "-journal")


def _revocation_side_status(folder):
    """``("present", None)``, ``("absent", None)`` or ``("unknown", detail)`` for the side files.

    ``os.lstat`` and not ``os.path.lexists``: only ``FileNotFoundError`` is absent. Any other
    error leaves the side file unread, which is not the same as no side file.
    """

    for suffix in _REVOCATION_SIDES:
        side = os.path.join(folder, _REVOCATION_FILE + suffix)
        try:
            os.lstat(side)
        except FileNotFoundError:
            continue
        except OSError as exc:
            return "unknown", f"{type(exc).__name__}: {exc}"
        return "present", None
    return "absent", None


def _store_refusal(path):
    """Any typed refusal from a read-only open of the revocation store, or None.

    Read-only snapshot validation. Propagates ``revocation_store_legacy``,
    ``revocation_store_invalid``, ``revocation_store_missing``, and any other
    ``Refused`` error. This never migrates, never creates, and never writes to
    the live store directory.
    """

    from recursion_core.plugin_security.errors import Refused
    from recursion_core.plugin_security.manifest import TrustStore

    try:
        trust = TrustStore({}, revocation_store=path, read_only=True)
    except Refused as exc:
        return exc
    trust.close()
    return None


def _revocation():
    """``(path or None, kind, detail, step)`` for the revocation store.

    ``kind`` is ``ok``, ``absent``, ``unknown`` or ``fail``. ``path`` is set only for
    ``ok``. ``fail`` means every installed plugin is reported refused: the directory is
    a symlink or not a directory, a side file shows the revocation file is gone,
    ``check_store`` refused it, or a read-only snapshot open refused it (such as
    ``revocation_store_legacy`` or ``revocation_store_invalid``). ``absent`` means the
    store is confirmed not there yet: the directory, or the file in a directory that
    could be searched, is not there and no side file of it is. ``unknown`` means the
    store could not be inspected: a denied or relative ``XDG_STATE_HOME``, a denied store
    file or side file of it (``_REVOCATION_SIDES``, a hard link to a sign-in file among
    them), a directory that cannot be searched, or an unexpected error while checking it.
    An uninspectable store is never taken as an empty one. The doctor does not create a
    store and does not migrate one.
    """

    folder = _state_store_dir()
    if folder is None:
        return None, "unknown", "XDG_STATE_HOME is not an absolute path", None
    path = os.path.join(folder, _REVOCATION_FILE)
    # The side files are checked before any lstat, check_store or snapshot open: a read-only
    # snapshot copies them, so a denied one is never opened through the store.
    sides = tuple(path + suffix for suffix in _REVOCATION_SIDES)
    if _denied(folder) or _denied(path) or any(_denied(side) for side in sides):
        return None, "unknown", "the revocation store is not read", None
    try:
        info = os.lstat(folder)
    except FileNotFoundError:
        return None, "absent", "revocation store is not there yet", None
    except OSError as exc:
        return None, "unknown", f"{type(exc).__name__}: {exc}", None
    if stat.S_ISLNK(info.st_mode):
        return (None, "fail",
                "revocation_store_untrusted: plugin-security is a symlink",
                _STORE_STEP)
    if not stat.S_ISDIR(info.st_mode):
        return (None, "fail",
                "revocation_store_untrusted: plugin-security is not a folder",
                _STORE_STEP)
    try:
        os.lstat(path)
    except FileNotFoundError:
        side, side_detail = _revocation_side_status(folder)
        if side == "present":
            return (None, "fail",
                    "revocation_store_missing: revoked.sqlite3 is gone and a side file of it remains",
                    _STORE_STEP)
        if side == "unknown":
            return None, "unknown", side_detail, None
        return None, "absent", "revocation store is not there yet", None
    except OSError as exc:
        return None, "unknown", f"{type(exc).__name__}: {exc}", None
    from recursion_core.plugin_security.errors import Refused
    from recursion_core.plugin_security.stores import REVOCATION_MAGIC, check_store

    try:
        check_store(path, REVOCATION_MAGIC)
        refusal = _store_refusal(path)
    except Refused as exc:
        detail = exc.code if not exc.detail else f"{exc.code}: {exc.detail}"
        return None, "fail", detail, _store_step(exc.code)
    except Exception as exc:
        return None, "unknown", f"{type(exc).__name__}: {exc}", None
    if refusal is not None:
        detail = refusal.code if not refusal.detail else f"{refusal.code}: {refusal.detail}"
        return None, "fail", detail, _store_step(refusal.code)
    return path, "ok", path, None


def _refused_rows(names, text, step):
    if not names:
        return [_body("fail", text, step, None)]
    return [_body("fail", text, step, name) for name in names]


def _unknown_rows(names, text, step):
    if not names:
        return [_body("unknown", text, step, None)]
    return [_body("unknown", text, step, name) for name in names]


_PLUGIN_ENVELOPE_FILES = ("manifest.json", "plugin.py", "manifest.sig")


def _contains_denied_file(source):
    """True when ``source`` or any item inside it is denied (including hard links).

    Does not follow symlinks and opens no files.
    """

    if _denied(source):
        return True
    for name in _PLUGIN_ENVELOPE_FILES:
        if _denied(os.path.join(source, name)):
            return True
    for dirpath, dirnames, filenames in os.walk(source, followlinks=False):
        for item in dirnames:
            if _denied(os.path.join(dirpath, item)):
                return True
        for item in filenames:
            if _denied(os.path.join(dirpath, item)):
                return True
    return False


def _peek_plugin(source, plugins, parse_manifest, refused):
    """Plugin id and version from the manifest bytes, or the directory name. No code runs."""

    name = os.path.basename(source)
    try:
        if _denied(source) or _denied(os.path.join(source, "manifest.json")):
            return name, "unknown"
        if plugins.plugin_directory_verdict(source) is not None:
            return name, "unknown"
        raw = plugins._read_owned(Path(source) / "manifest.json", plugins.MAX_MANIFEST_BYTES)
        parsed = parse_manifest(raw)
    except (OSError, refused, plugins.PluginRefused, ValueError, TypeError):
        return name, "unknown"
    return parsed.plugin_id, parsed.version


def _one_plugin(loader, source, plugins, parse_manifest, refused, key_id, labels):
    name = os.path.basename(source)
    directory = None
    try:
        refusal = plugins.plugin_directory_verdict(source)
        if refusal is not None:
            raise refusal
        if _denied(source):
            return _body("unknown", "the plugin directory is not read", None, name)
        if _contains_denied_file(source):
            return _body("unknown", "a plugin file is not read", None, name)
        directory = plugins._read_owned(Path(source), plugins.OPEN_DIRECTORY)
        if _denied(os.path.join(source, "manifest.json")):
            return _body("unknown", "a plugin file is not read", None, name)
        manifest = plugins._read_owned(Path(source) / "manifest.json", plugins.MAX_MANIFEST_BYTES, within=directory)
        if _denied(os.path.join(source, "plugin.py")):
            return _body("unknown", "a plugin file is not read", None, name)
        artifact = plugins._read_owned(
            Path(source) / "plugin.py", plugins.MAX_ARTIFACT_BYTES, missing_ok=True, within=directory,
        )
        if _denied(os.path.join(source, "manifest.sig")):
            return _body("unknown", "a plugin file is not read", None, name)
        signature = plugins._read_owned(Path(source) / "manifest.sig", 4096, missing_ok=True, within=directory)
        signature = None if signature is None else signature.decode("ascii", "replace").strip()
        registry_label = labels.get(hashlib.sha256(manifest).hexdigest())
        findings = loader.doctor(manifest, signature, artifact, registry_label, package_dir=directory.fd)
    except plugins.PluginRefused as exc:
        step = _FOLDER_STEP if exc.code == "plugin_directory_untrusted" else _FILE_STEP
        detail = exc.code if not exc.detail else f"{exc.code}: {exc.detail}"
        return _body("fail", f"refused: {detail}", step, name)
    finally:
        if directory is not None:
            directory.close()
    version = "unknown"
    plugin_id = name
    developer_key = None
    try:
        parsed = parse_manifest(manifest)
    except refused:
        parsed = None
    else:
        version = parsed.version
        plugin_id = parsed.plugin_id
        developer_key = parsed.developer_key
    trust = "unknown"
    label = "unlisted"
    codes = []
    refused_code = ""
    warned = False
    for finding in findings:
        if type(finding) is not dict:
            continue
        code = finding.get("code")
        if type(code) is str:
            codes.append(code)
        severity = finding.get("severity")
        if severity == "refuse" and type(code) is str:
            refused_code = code
        elif severity == "warn":
            warned = True
        if code == "registry_label":
            shown = finding.get("detail")
            if type(shown) is str and shown:
                label = shown.split(" ", 1)[0]
        if code in _TRUST_CODES:
            shown = finding.get("detail")
            if type(shown) is str and shown:
                trust = shown
    key = "none"
    if trust == "signed" and type(developer_key) is str:
        try:
            key = key_id(developer_key)
        except refused:
            key = "none"
    state = "fail" if refused_code else "warn" if warned else "ok"
    detail = f"version {version}; trust {trust}; key_id {key}; label {label}; checks {','.join(codes)}"
    step = None
    if refused_code:
        detail = f"refused: {refused_code}; {detail}"
        step = "the loader's checks refused this plugin; no plugin code ran"
    return _body(state, _one_line(detail, 500), step, plugin_id)


def _probe_crypto_backend():
    from recursion_core.plugin_security.signing import backend_available, unavailable_reason

    if backend_available():
        return _body("ok", "signature backend available (cryptography)")
    other = unavailable_reason()
    if other is None:
        return _body(
            "fail",
            "signature_backend_unavailable: cryptography package is not installed",
            'install cryptography into the Python that runs recursiond: '
            '`python3 -m pip install "cryptography>=50.0.2"`',
        )
    return _body(
        "fail",
        f"signature_backend_unavailable: {other}; see crypto.verifier_backend",
        "check crypto.verifier_backend in settings.toml",
    )


def _probe_plugin_config():
    kind, _path, detail, step, _names = _folder_status()
    if kind in ("absent", "ok"):
        return _body("ok", detail)
    if kind == "bad":
        return _body("fail", detail, step)
    return _body("unknown", detail, step)


def _probe_revocation():
    _path, kind, detail, step = _revocation()
    # A store confirmed not there yet is reported unknown, as before.
    state = "unknown" if kind == "absent" else kind
    return _body(state, detail, step)


def _probe_plugins():
    """One row per installed plugin. Reads manifests and calls ``PluginLoader.doctor``.

    Plugin code is not run. An untrusted config folder, or a revocation store that does
    not pass, reports every plugin refused and does not read the plugin files. A
    revocation store that cannot be inspected reports every plugin's trust unknown: no
    plugin is classified against an empty revoked set unless the store is confirmed not
    there yet. The revocation store is opened read-only.
    """

    kind, folder, detail, step, names = _folder_status()
    if kind in ("absent", "unknown"):
        return []
    if kind == "bad":
        return _refused_rows(names, f"refused: {detail}", step)
    if not names:
        return []
    import recursion_core.daemon.plugins as plugins
    from recursion_core.plugin_security import CoreHealth, PluginLoader, Refused, TrustStore, parse_manifest
    from recursion_core.plugin_security.signing import backend_available, key_id, unavailable_reason

    rev_path, rev_kind, rev_detail, rev_step = _revocation()
    if rev_kind == "fail":
        return _refused_rows(names, f"refused: {rev_detail}", rev_step)
    sources = [os.path.join(folder, name) for name in names]
    if not backend_available():
        other = unavailable_reason()
        why = plugins.CRYPTOGRAPHY_MISSING if other is None else f"{other}; see crypto.verifier_backend"
        rows = []
        for source in sources:
            plugin_id, version = _peek_plugin(source, plugins, parse_manifest, Refused)
            rows.append(_body(
                "fail",
                "refused: plugin_verification_unavailable: "
                f"{why}; version {version}",
                _VERIFY_STEP if other is None else "check crypto.verifier_backend in settings.toml",
                plugin_id,
            ))
        return rows
    if _denied(os.path.join(folder, "install.json")):
        return _unknown_rows(names, "the install configuration is not read", None)
    try:
        install = plugins.read_install(folder)
    except plugins.PluginRefused as exc:
        shown = exc.code if not exc.detail else f"{exc.code}: {exc.detail}"
        return _refused_rows(names, f"refused: {shown}", _FILE_STEP)
    if rev_kind not in ("ok", "absent") or (rev_kind == "ok" and rev_path is None):
        return _unknown_rows(names, _one_line(f"trust unknown: {rev_detail}", 500), rev_step)
    try:
        trust = TrustStore(install["trusted_keys"], revocation_store=rev_path, read_only=True)
    except Refused as exc:
        shown = exc.code if not exc.detail else f"{exc.code}: {exc.detail}"
        return _refused_rows(names, f"refused: {shown}", _store_step(exc.code))
    labels = install["registry_labels"]
    loader = PluginLoader(trust, install["grants"], install["reserved"], CoreHealth())
    try:
        rows = []
        for source in sources:
            try:
                rows.append(_one_plugin(loader, source, plugins, parse_manifest, Refused, key_id, labels))
            except Exception as exc:
                rows.append(_body("unknown", f"{type(exc).__name__}: {exc}", None, os.path.basename(source)))
        return rows
    finally:
        trust.close()


def _windows_paths() -> bool:
    """True when this host reads Windows paths: drives, ``PATHEXT`` and backslash separators.

    ``os.name`` alone is not enough: the simulated-Windows tests set it to ``"nt"`` on a POSIX
    host, whose paths stay POSIX (``/usr/bin`` has no drive there and is still absolute).
    """
    return os.name == "nt" and os.sep == "\\"


def _is_trusted_path_entry(entry: str) -> bool:
    if not entry or "\x00" in entry:
        return False
    if _windows_paths():
        drive, _ = os.path.splitdrive(entry)
        return bool(drive) and os.path.isabs(entry)
    return os.path.isabs(entry)


def _absolute_path(value: str) -> str:
    """PATH without empty, relative, or drive-relative entries."""
    return os.pathsep.join(entry for entry in value.split(os.pathsep) if _is_trusted_path_entry(entry))


def _which_no_cwd(command: str, search: str) -> str | None:
    """Locate ``command`` strictly inside ``search`` without searching the current folder."""
    if not command or not search or os.path.dirname(command):
        return None
    if _windows_paths():
        exts = [ext for ext in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if ext]
        lower_cmd = command.lower()
        names = [command] if any(lower_cmd.endswith(ext.lower()) for ext in exts) else [command + ext for ext in exts]
    else:
        names = [command]
    mode = os.F_OK | os.X_OK
    for folder in search.split(os.pathsep):
        if not _is_trusted_path_entry(folder):
            continue
        for name in names:
            candidate = os.path.join(folder, name)
            if os.path.isfile(candidate) and os.access(candidate, mode):
                return candidate
    return None


def _probe_engines():
    from recursion_core.routes.contract import ENGINES

    rows = []
    for engine in ENGINES:
        command = _COMMANDS.get(engine)
        if command is None:
            rows.append(_body("unknown", "no command name is known for this engine", None, engine))
            continue
        search = _absolute_path(os.environ.get("PATH", os.defpath))
        found = _which_no_cwd(command, search) if search else None
        if not found or not _is_trusted_path_entry(found):
            rows.append(_body("unknown", "binary not found on PATH", _ENGINE_NEXT, engine))
            continue
        rows.append(lambda engine=engine, found=found: _version(engine, found))
    # Every --version runs at once with the others (one child process each); rows keep ENGINES order.
    versions = iter(_at_once([row for row in rows if callable(row)]))
    return [next(versions) if callable(row) else row for row in rows]


def _version(engine: str, binary: str):
    scratch = tempfile.mkdtemp(prefix="recursion-doctor-")
    try:
        os.chmod(scratch, 0o700)
        env = {
            "PATH": _absolute_path(os.environ.get("PATH", "")),
            "HOME": scratch,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
        if os.name == "nt":
            env["NoDefaultCurrentDirectoryInExePath"] = "1"
            pathext = os.environ.get("PATHEXT")
            if pathext:
                env["PATHEXT"] = pathext
        try:
            done = subprocess.run(
                [binary, "--version"],
                capture_output=True, text=True, timeout=_VERSION_TIMEOUT_S,
                stdin=subprocess.DEVNULL, cwd=scratch, env=env, check=False,
            )
        except subprocess.TimeoutExpired:
            return _body("unknown", f"{binary} --version timed out", _ENGINE_NEXT, engine)
        except UnicodeDecodeError:
            return _body("unknown", f"{binary} --version output is unreadable", _ENGINE_NEXT, engine)
        except OSError as exc:
            return _body("unknown", f"{type(exc).__name__}: {exc}", None, engine)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if done.returncode != 0:
        return _body("unknown", f"{binary} --version exited {done.returncode}", _ENGINE_NEXT, engine)
    lines = _TERMINAL.sub("", done.stdout or done.stderr or "").strip().splitlines()
    shown = _one_line(lines[0].rstrip()) if lines else "no version text"
    return _body("ok", shown or "no version text", None, engine)


def _probe_adapter_telemetry():
    """One row per engine CLI adapter: its local telemetry posture. Nothing runs or is written.

    A doctor root is the home read, as for the account probes. ``shutil.which`` looks
    only at the absolute ``PATH`` entries.
    """

    import recursion_core.setup.adapter_posture as adapter_posture

    asked, home = _injected_home()
    if not asked:
        try:
            home = str(Path.home())
        except (OSError, RuntimeError):
            home = None
    search = _absolute_path(os.environ.get("PATH", os.defpath))

    def which(command):
        return shutil.which(command, path=search) if search else None

    return adapter_posture.rows(adapter_posture.inspect(home, os.environ, which))


_LIVE = {
    "platform.linux": _probe_linux,
    "interpreter.free_threaded": _probe_interpreter,
    "systemd.user_manager": _probe_user_manager,
    "systemd.linger": _probe_linger,
    "daemon.unit": _probe_unit,
    "daemon.socket": _probe_socket,
    "store.ledger": _probe_ledger,
    "store.breaker": _probe_breaker,
    "engine.binary": _probe_engines,
    "store.sqlite": _probe_sqlite,
    "store.filesystem": _probe_filesystem,
    "backend.cryptography": _probe_crypto_backend,
    "plugin.config": _probe_plugin_config,
    "plugin.revocation": _probe_revocation,
    "plugin.installed": _probe_plugins,
    "adapter.telemetry": _probe_adapter_telemetry,
}
