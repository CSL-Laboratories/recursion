"""Executable CLI helpers for ``recursiond local-serve``, ``recursiond local-doctor``, and ``python -m recursion_core.daemon.crossos_runtime``."""

from __future__ import annotations

import contextlib
import gc
import json
import os
import posixpath
import signal
import socket
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from types import SimpleNamespace

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control.hooks import HookError
from recursion_core.control.registry import StopUnattested
from recursion_core.control_transport.errors import (
    InsecureSocketPath, PlatformNotSupported, RemoteBindRefused, TransportRefused,
)
from recursion_core.daemon._crossos_stdin import (
    STDIN_JOIN_TIMEOUT_S as _STDIN_JOIN_TIMEOUT_S,
    classify_stdin as _classify_stdin,
    start_clean_context_thread as _start_clean_context_thread,
    stdin_is_pipe as _stdin_is_pipe,
    stdin_pipe_fd as _stdin_pipe_fd,
    watch_stdin_eof as _watch_stdin_eof,
)
from recursion_core.daemon._local_transport import (
    TRANSPORT_LOOPBACK_AUTH, check_local_endpoint, local_endpoint_path, select_transport_kind,
)
from recursion_core.daemon._win32_qos import opt_out_win32_ecoqos
from recursion_core.events import db as events_db
from recursion_core.events.db import StoreError
from recursion_core.hostos.persistence import PersistenceRefused, is_native_win32

EXIT_OK, EXIT_REFUSED, EXIT_USAGE = 0, 1, 2
_SERVE_POLL_INTERVAL_S = 0.05


class _OutputWriteError(Exception):
    pass


def _write_text(stream: Any, text: str) -> None:
    """Write ``text`` to ``stream``, falling back to ``backslashreplace`` only on ``UnicodeEncodeError``."""
    try:
        stream.write(text)
        return
    except UnicodeEncodeError:
        pass
    encoding = getattr(stream, "encoding", None)
    if isinstance(encoding, str) and encoding:
        try:
            safe = text.encode(encoding, errors="backslashreplace").decode(encoding, errors="replace")
        except LookupError:
            safe = text.encode("ascii", errors="backslashreplace").decode("ascii")
        try:
            stream.write(safe)
            return
        except UnicodeEncodeError:
            pass
    stream.write(text.encode("ascii", errors="backslashreplace").decode("ascii"))


def _emit_text(stream: Any, text: str, *, flush: bool = True) -> None:
    """Write and optionally flush ``text``, wrapping transport ``OSError`` separately from runtime errors."""
    try:
        _write_text(stream, text)
        if flush:
            stream.flush()
    except OSError as exc:
        raise _OutputWriteError(type(exc).__name__) from exc


class _CliUsage(Exception):
    pass


def _make_cli_parser(prog: str, description: str, *, out: Any = None) -> Any:
    import argparse

    class _CliParser(argparse.ArgumentParser):
        def error(self, message: str) -> None:
            raise _CliUsage(message)

        def _print_message(self, message: str, file: Any = None) -> None:
            if not message:
                return
            if file is None:
                target = sys.stderr if out is None else out
            elif file is sys.stdout and out is not None:
                target = out
            else:
                target = file
            _emit_text(target, message)

    return _CliParser(prog=prog, description=description)


_SERVE_VALUES = {
    "--routes": "routes_config", "--config-dir": "config_dir", "--state-dir": "state_dir",
    "--runtime-dir": "runtime_dir", "--transport": "transport", "--gui-port": "gui_port",
}
_TRANSPORTS = ("auto", "unix", "loopback_auth")


def _fast_parse_local_serve(argv: Sequence[str]) -> SimpleNamespace | None:
    """Handle exact options only. Leave ambiguous tokens and all diagnostics to argparse."""
    args = SimpleNamespace(routes_config=None, config_dir=None, state_dir=None, runtime_dir=None,
                           transport="auto", with_gui=False, gui_port=0, once=False)
    tokens = iter(argv)
    for token in tokens:
        if token == "--once":
            args.once = True
            continue
        if token == "--with-gui":
            args.with_gui = True
            continue
        flag, inline, value = token.partition("=")
        dest = _SERVE_VALUES.get(flag)
        if dest is None:
            return None
        if not inline:
            value = next(tokens, None)
            if value is None or (value.startswith("-") and value != "-" and not value[1:].isdecimal()):
                return None
        if flag == "--transport" and value not in _TRANSPORTS:
            return None
        if flag == "--gui-port":
            try:
                args.gui_port = int(value)
            except ValueError:
                return None
        else:
            setattr(args, dest, value)
    return args


def default_local_dirs(environ: Mapping[str, str] | None = None) -> tuple[str, str]:
    """Return non-overlapping default ``(state_dir, runtime_dir)`` for Windows, macOS, or Linux."""
    env = os.environ if environ is None else environ
    state_env = (env.get("RECURSION_STATE_DIR") or "").strip()
    runtime_env = (env.get("RECURSION_RUNTIME_DIR") or "").strip()
    if sys.platform == "win32" or os.name == "nt":
        base = (env.get("LOCALAPPDATA") or "").strip() or os.path.join(os.path.expanduser("~"), "AppData", "Local")
        root = os.path.join(base, "Recursion")
        return state_env or os.path.join(root, "state"), runtime_env or os.path.join(root, "runtime")
    if sys.platform == "darwin":
        home = (env.get("HOME") or "").strip() or os.path.expanduser("~")
        base = posixpath.join(home, "Library", "Application Support", "Recursion")
        xdg_state = (env.get("XDG_STATE_HOME") or "").strip()
        xdg_rt = (env.get("XDG_RUNTIME_DIR") or "").strip()
        sdir = state_env or (posixpath.join(xdg_state, "recursion") if xdg_state else posixpath.join(base, "state"))
        rdir = runtime_env or (posixpath.join(xdg_rt, "recursion") if xdg_rt else posixpath.join(base, "runtime"))
        return sdir, rdir
    xdg_state = (env.get("XDG_STATE_HOME") or "").strip() or os.path.join(os.path.expanduser("~"), ".local", "state")
    xdg_rt = (env.get("XDG_RUNTIME_DIR") or "").strip()
    sdir = state_env or os.path.join(xdg_state, "recursion")
    if runtime_env or xdg_rt:
        return sdir, runtime_env or os.path.join(xdg_rt, "recursion")
    import tempfile

    uid = os.geteuid() if hasattr(os, "geteuid") else 0
    return sdir, os.path.join(tempfile.gettempdir(), f"recursion-runtime-{uid}")


def format_doctor_text(report: Mapping[str, Any], *, prefix: str = "") -> str:
    """Format a ``run_crossos_doctor`` report as plain one-line-per-check text."""
    lines: list[str] = []
    for row in report.get("checks") or ():
        cid = str(row.get("id", "unknown"))
        state = str(row.get("state", "unknown"))
        detail = str(row.get("detail", ""))
        lines.append(f"{prefix}{cid}: {state}  {detail}\n")
    return "".join(lines)


def check_row(check_id: str, state: str, detail: str, data: dict[str, Any]) -> dict[str, Any]:
    return {"id": check_id, "state": state, "detail": detail, "data": data}


def doctor_python() -> dict[str, Any]:
    import sysconfig

    major, minor, micro = sys.version_info[:3]
    ft_build = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
    gil_enabled = bool(sys._is_gil_enabled()) if hasattr(sys, "_is_gil_enabled") else True
    mode = "free-threaded (GIL off)" if (ft_build and not gil_enabled) else ("free-threaded (GIL on)" if ft_build else "standard GIL")
    return check_row(
        "runtime.python", "ok" if (major, minor) >= (3, 12) else "fail",
        f"{sys.implementation.name} {major}.{minor}.{micro} ({mode})",
        {"implementation": sys.implementation.name, "version": f"{major}.{minor}.{micro}",
         "free_threaded_build": ft_build, "gil_enabled": gil_enabled},
    )


def doctor_sqlite() -> dict[str, Any]:
    ver = events_db.sqlite3.sqlite_version
    ver_info = events_db.sqlite3.sqlite_version_info
    wal_affected = events_db.sqlite_wal_affected(ver)
    wal_supported = ver_info >= (3, 7, 0) and not wal_affected
    refusal = events_db.sqlite_wal_refusal() if wal_affected else None
    detail = f"SQLite {ver} WAL-safe" if wal_supported else (refusal or f"SQLite {ver} lacks safe WAL")
    return check_row(
        "storage.sqlite", "ok" if wal_supported else "fail", detail,
        {"sqlite_version": ver, "wal_affected": wal_affected, "wal_supported": wal_supported},
    )


def doctor_persistence(state_dir: str | os.PathLike[str] | None, *, native_win32: bool) -> dict[str, Any]:
    from recursion_core.hostos.persistence import persistence_for
    backend = persistence_for(sys.platform)
    desc = backend.describe_host()
    native_ok = native_win32 if desc["platform"] == "win32" else (hasattr(os, "geteuid") and events_db.fcntl is not None)
    data: dict[str, Any] = {**desc, "ready": native_ok}
    if not native_ok:
        return check_row("host.persistence", "warn", f"{desc['supervisor']} unavailable on simulated host", data)
    if state_dir is None:
        return check_row("host.persistence", "ok", f"{desc['supervisor']} ({desc['lock_backend']}) ready", data)
    target = os.path.abspath(os.fspath(state_dir))
    data["checked_path"] = target
    try:
        checked = backend.verify_state_root(target, create=False, repair=False)
        data.update(state_root_verified=checked.verified, resolved_state_dir=checked.path)
        return check_row("host.persistence", "ok", f"state root verified at {checked.path}", data)
    except PersistenceRefused as exc:
        data.update(state_root_verified=False, reason=exc.reason)
        if exc.reason in ("state_dir_missing", "localappdata_missing"):
            return check_row("host.persistence", "warn", f"state root not initialized ({exc.reason})", data)
        data["ready"] = False
        return check_row("host.persistence", "fail", f"state root check refused ({exc.reason})", data)


def doctor_event_store(state_dir: str | os.PathLike[str] | None, *, native_win32: bool) -> dict[str, Any]:
    from recursion_core.events import hooks as events_hooks
    wal_affected = events_db.sqlite_wal_affected(events_db.sqlite3.sqlite_version)
    lock_ready = events_db.fcntl is not None or native_win32
    lock_backend = "posix_flock" if events_db.fcntl is not None else ("win32_lockfile_ex" if native_win32 else "none")
    data: dict[str, Any] = {"sqlite_wal_safe": not wal_affected, "lock_backend": lock_backend, "ready": (not wal_affected) and lock_ready}
    if wal_affected: return check_row("storage.event_store", "fail", "SQLite WAL bug prevents opening EventStore", data)
    if not lock_ready: return check_row("storage.event_store", "warn", "OS file lock backend unavailable on simulated host", data)
    if state_dir is None: return check_row("storage.event_store", "ok", f"EventStore ready ({lock_backend})", data)
    folder = os.path.abspath(os.fspath(state_dir))
    if native_win32 and os.path.basename(folder.rstrip("\\/")).casefold() != "recursion":
        candidate = os.path.join(folder, "Recursion", events_hooks.STORE_FILE)
    else: candidate = os.path.join(folder, events_hooks.STORE_FILE)
    data["store_path"] = candidate
    try:
        st = os.lstat(candidate)
    except FileNotFoundError:
        data["exists"] = False
        return check_row("storage.event_store", "ok", "EventStore ready (will initialize on boot)", data)
    except OSError as exc:
        data["ready"] = False
        return check_row("storage.event_store", "fail", f"EventStore path unreadable ({type(exc).__name__})", data)
    data["exists"] = True
    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_reparse_tag", 0) != 0 or not stat.S_ISREG(st.st_mode):
        data["ready"] = False
        return check_row("storage.event_store", "fail", "EventStore path is not a regular file", data)
    return check_row("storage.event_store", "ok", "EventStore file present and ready", data)


def doctor_transport(
    runtime_dir: str | os.PathLike[str] | None,
    *,
    native_win32: bool,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    kind = select_transport_kind("auto")
    ready = native_win32 if kind == TRANSPORT_LOOPBACK_AUTH else (hasattr(os, "geteuid") and hasattr(socket, "AF_UNIX"))
    data: dict[str, Any] = {"selected_transport": kind, "backend_ready": ready}
    if not ready:
        return check_row("transport.local_control", "warn", f"{kind} ACL backend unavailable on simulated host", data)
    env_ep = (environ.get("RECURSION_LOCAL_ENDPOINT") or "").strip() if environ is not None else ""
    if runtime_dir is None and not env_ep:
        return check_row("transport.local_control", "ok", f"{kind} local control transport ready", data)
    try:
        ep = local_endpoint_path(os.path.abspath(os.fspath(runtime_dir)), transport=kind) if runtime_dir is not None else env_ep
        data["endpoint_path"] = ep
        info = check_local_endpoint(ep)
        data.update(endpoint_verified=True, endpoint_transport=info["transport"])
        noun = "endpoint descriptor" if info["transport"] == TRANSPORT_LOOPBACK_AUTH else "endpoint socket"
        return check_row("transport.local_control", "ok", f"verified {noun} ({info['transport']})", data)
    except (RemoteBindRefused, PlatformNotSupported) as exc:
        data["endpoint_verified"] = False
        return check_row("transport.local_control", "fail", str(exc), data)
    except InsecureSocketPath as exc:
        data["endpoint_verified"] = False
        reason = str(exc)
        if reason in ("endpoint_dir_missing", "endpoint_missing", "socket_missing"):
            return check_row("transport.local_control", "warn", f"no daemon endpoint present ({reason})", data)
        return check_row("transport.local_control", "fail", f"endpoint refused ({reason})", data)
    except (TransportRefused, OSError) as exc:
        data["endpoint_verified"] = False
        return check_row("transport.local_control", "fail", f"{type(exc).__name__}: {exc}", data)


def configure_local_doctor_parser(parser: Any) -> None:
    parser.add_argument("--json", action="store_true", help="print one JSON doctor report")
    parser.add_argument("--show-native", action="store_true",
                        help="also report optional native accelerator probe status and ABI tag")
    parser.add_argument("--state-dir", dest="state_dir", default=None, help="optional state directory to inspect")
    parser.add_argument("--runtime-dir", dest="runtime_dir", default=None, help="optional runtime directory to inspect")


def configure_local_serve_parser(parser: Any) -> None:
    parser.add_argument("--routes", dest="routes_config", default=None, help="owner-only TOML or JSON routes file")
    parser.add_argument("--config-dir", dest="config_dir", default=None,
                        help="plugin config directory (default: $XDG_CONFIG_HOME/recursion or ~/.config/recursion)")
    parser.add_argument("--state-dir", dest="state_dir", default=None, help="durable state directory path")
    parser.add_argument("--runtime-dir", dest="runtime_dir", default=None, help="owner-only runtime directory path")
    parser.add_argument("--transport", default="auto", choices=_TRANSPORTS,
                        help="local control transport mode (default: auto)")
    parser.add_argument("--with-gui", dest="with_gui", action="store_true", help="also serve the loopback GUI")
    parser.add_argument("--gui-port", dest="gui_port", type=int, default=0, help="loopback GUI port (default: ephemeral 0)")
    parser.add_argument("--once", action="store_true", help="boot, emit JSON status line, shut down cleanly, and exit 0")


def run_local_doctor_cli(
    argv: Sequence[str],
    *,
    prog: str = "recursiond local-doctor",
    stdout: Any = None,
    stderr: Any = None,
    environ: Mapping[str, str] | None = None,
) -> int:
    from recursion_core.daemon.crossos_runtime import run_crossos_doctor

    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    parser = _make_cli_parser(prog, "Read-only cross-OS local runtime readiness check.", out=out)
    configure_local_doctor_parser(parser)
    try:
        args = parser.parse_args(list(argv))
    except _OutputWriteError:
        return EXIT_REFUSED
    except _CliUsage as exc:
        with contextlib.suppress(OSError):
            _write_text(err, f"usage error: {exc}\n")
        return EXIT_USAGE
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_USAGE

    report = run_crossos_doctor(args.state_dir, args.runtime_dir, environ=environ)
    if args.show_native:
        import recursion_core._native as native_probe

        loaded = native_probe.probe() is not None
        native = {
            "build_tag": native_probe.build_tag(),
            "disabled": os.environ.get(native_probe.SWITCH) == "0",
            "free_threaded_build": native_probe.free_threaded_build(),
            "loaded": loaded,
            "module": native_probe.MODULE,
        }
        report["native"] = native
        report["checks"].append(check_row(
            "native.accelerator", "ok" if native["loaded"] else "fallback",
            f"module={native['module']} build_tag={native['build_tag']}", native,
        ))
    payload = json.dumps(report, sort_keys=True) + "\n" if args.json else format_doctor_text(report)
    try:
        _emit_text(out, payload)
    except _OutputWriteError:
        return EXIT_REFUSED
    return EXIT_OK if report.get("ok") else EXIT_REFUSED


def _ensure_parent_exists(path: str) -> None:
    parent = os.path.dirname(path.rstrip("/\\"))
    if not parent or os.path.exists(parent) or os.path.islink(parent):
        return
    if is_native_win32():
        os.makedirs(parent, exist_ok=True)
    else:
        os.makedirs(parent, mode=0o700, exist_ok=True)


def _refusal_code_for(exc: BaseException) -> str:
    if type(exc).__name__ == "RoutesUnreadable":
        return "routes_unreadable"
    if isinstance(exc, PlatformNotSupported):
        return "unsupported_platform"
    if isinstance(exc, StoreError):
        return exc.code if exc.code in ("store_unavailable", "store_in_use", "state_dir_not_a_folder",
                                        "unsupported_platform", "store_sqlite_wal_bug", "store_corrupt") else "store_unavailable"
    if isinstance(exc, TransportRefused):
        return "control_api_unavailable"
    if isinstance(exc, PersistenceRefused):
        return "store_unavailable"
    return "unavailable"


def run_local_serve_cli(
    argv: Iterable[str],
    *,
    prog: str = "recursiond local-serve",
    stdout: Any = None,
    stderr: Any = None,
    stdin: Any = None,
    environ: Mapping[str, str] | None = None,
) -> int:
    opt_out_win32_ecoqos()
    from recursion_core.daemon.crossos_runtime import compose_local_runtime
    from recursion_core.daemon.control_adapter import RoutesUnreadable

    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    inp = sys.stdin if stdin is None else stdin
    argv = list(argv)
    args = _fast_parse_local_serve(argv)
    if args is None:
        parser = _make_cli_parser(prog, "Run the cross-OS local Recursion daemon in the foreground.", out=out)
        configure_local_serve_parser(parser)
        try:
            args = parser.parse_args(argv)
        except _OutputWriteError:
            return EXIT_REFUSED
        except _CliUsage as exc:
            with contextlib.suppress(OSError):
                _write_text(err, f"usage error: {exc}\n")
            return EXIT_USAGE
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else EXIT_USAGE

    if not (0 <= int(args.gui_port) <= 65535):
        with contextlib.suppress(OSError):
            _write_text(err, "usage error: --gui-port must be between 0 and 65535\n")
        return EXIT_USAGE
    state_dir, runtime_dir = args.state_dir, args.runtime_dir
    if not state_dir or not runtime_dir:
        def_state, def_rt = default_local_dirs(environ)
        state_dir, runtime_dir = state_dir or def_state, runtime_dir or def_rt
    state_dir, runtime_dir = os.path.abspath(state_dir), os.path.abspath(runtime_dir)

    output_failed = False
    try:
        if sys.platform.startswith("linux") and select_transport_kind(args.transport) == TRANSPORT_LOOPBACK_AUTH:
            raise TransportRefused("linux_requires_unix_peercred_transport")
        _ensure_parent_exists(state_dir)
        _ensure_parent_exists(runtime_dir)
        signal_received = False
        stop_event = threading.Event()
        prev_handlers: list[tuple[int, Any]] = []
        main_thread = threading.current_thread() is threading.main_thread()
        try:
            if not args.once and main_thread:
                def _on_signal(_signum: int, _frame: Any) -> None:
                    nonlocal signal_received
                    signal_received = True

                for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
                    sig_val = getattr(signal, sig_name, None)
                    if sig_val is None:
                        continue
                    try:
                        current = signal.getsignal(sig_val)
                    except (OSError, ValueError):
                        continue
                    if current is None:
                        continue
                    try:
                        prev = signal.signal(sig_val, _on_signal)
                    except (OSError, ValueError):
                        continue
                    if prev is not None:
                        prev_handlers.append((sig_val, prev))
            with compose_local_runtime(
                state_dir, runtime_dir, environ=environ, routes_config=args.routes_config, config_dir=args.config_dir,
                transport=args.transport, with_gui=bool(args.with_gui), gui_port=int(args.gui_port),
            ) as rt:
                status_doc: dict[str, Any] = {
                    "code": "ok",
                    "gil_enabled": bool(getattr(sys, "_is_gil_enabled", lambda: True)()),
                    "endpoint_path": rt.server.path,
                    "transport": rt.transport_kind,
                    "state_dir": str(rt.state_dir),
                    "runtime_dir": str(rt.runtime_dir),
                }
                if rt.gui is not None and rt.gui.server is not None:
                    from recursion_core.shown_address import shown_address

                    status_doc["gui_url"] = shown_address(
                        f"http://127.0.0.1:{int(rt.gui.server.server_port)}", schemes=("http",),
                    )
                    if rt.gui_token_path is not None:
                        status_doc["gui_token_path"] = rt.gui_token_path
                try:
                    _emit_text(out, json.dumps(status_doc, sort_keys=True) + "\n")
                except _OutputWriteError:
                    output_failed = True
                    raise
                if args.once:
                    return EXIT_OK
                froze_gc = False
                watcher_errors: list[str] = []
                stdin_watcher: threading.Thread | None = None
                try:
                    stdin_plan = None if signal_received else _classify_stdin(inp)
                    if stdin_plan is not None:
                        native_win = is_native_win32()
                        stdin_watcher = _start_clean_context_thread(
                            lambda: _watch_stdin_eof(
                                stdin_plan, stop_event, lambda: signal_received, watcher_errors,
                                native_win32=native_win,
                            ),
                            name="crossos-stdin-eof",
                        )
                    # Leave the first requests free of a process-wide collection pause.
                    freeze_at = time.monotonic() + 0.5 if main_thread and stdout is None and stdin is None else None
                    while not signal_received and not stop_event.is_set():
                        if stop_event.wait(_SERVE_POLL_INTERVAL_S) or signal_received:
                            break
                        if freeze_at is not None and time.monotonic() >= freeze_at:
                            freeze_at = None
                            gc.collect()
                            if hasattr(gc, "freeze"):
                                gc.freeze()
                                froze_gc = True
                finally:
                    try:
                        stop_event.set()
                        if stdin_watcher is not None:
                            stdin_watcher.join(timeout=_STDIN_JOIN_TIMEOUT_S)
                            if stdin_watcher.is_alive():
                                watcher_errors.append("stdin_watcher_teardown_timeout")
                    finally:
                        if froze_gc and hasattr(gc, "unfreeze"):
                            gc.unfreeze()
                if watcher_errors:
                    with contextlib.suppress(OSError):
                        _write_text(err, f"stdin watcher error: {watcher_errors[0]}\n")
                        err.flush()
                    return EXIT_REFUSED
                return EXIT_OK
        finally:
            for sig_val, prev in reversed(prev_handlers):
                with contextlib.suppress(OSError, ValueError, TypeError):
                    signal.signal(sig_val, prev)
    except _OutputWriteError:
        return EXIT_REFUSED
    except (RoutesUnreadable, PersistenceRefused, StoreError, TransportRefused, HookError, StopUnattested, ValueError, OSError) as exc:
        if output_failed:
            return EXIT_REFUSED
        code = _refusal_code_for(exc)
        detail = getattr(exc, "reason", None) or getattr(exc, "detail", None)
        if not detail and isinstance(exc, TransportRefused):
            msg = str(exc).strip()
            if msg and "/" not in msg and "\\" not in msg and ":" not in msg:
                detail = msg
        detail = detail or type(exc).__name__
        with contextlib.suppress(_OutputWriteError):
            _emit_text(out, json.dumps({"code": code, "detail": str(detail)}, sort_keys=True) + "\n")
        return EXIT_REFUSED


def cli_main(argv: Sequence[str] | None = None) -> int:
    """Entry point for ``python -m recursion_core.daemon.crossos_runtime``."""
    opt_out_win32_ecoqos()
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        try:
            _emit_text(
                sys.stdout,
                "usage: python -m recursion_core.daemon.crossos_runtime {local-doctor,local-serve} [options]\n",
            )
        except _OutputWriteError:
            return EXIT_REFUSED
        return EXIT_OK
    cmd, rest = args[0], args[1:]
    if cmd in ("local-doctor", "doctor"):
        return run_local_doctor_cli(rest, prog="crossos_runtime local-doctor")
    if cmd in ("local-serve", "serve"):
        return run_local_serve_cli(rest, prog="crossos_runtime local-serve")
    with contextlib.suppress(OSError):
        _write_text(sys.stderr, f"usage error: unknown command {cmd!r}\n")
    return EXIT_USAGE


__all__ = [
    "cli_main",
    "configure_local_doctor_parser",
    "configure_local_serve_parser",
    "default_local_dirs",
    "format_doctor_text",
    "run_local_doctor_cli",
    "run_local_serve_cli",
]
