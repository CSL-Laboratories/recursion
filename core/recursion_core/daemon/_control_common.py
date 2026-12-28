"""Shared constants, lazy loaders, summary helpers, and durable run registry for daemon control."""
from __future__ import annotations

import errno
import importlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control.registry import InMemoryRunRegistry
from recursion_core.control_transport.framing import MAX_FRAME_BYTES
from recursion_core.control_transport.unix import UNNAMED_PEER

from ._frame_scalar import _SURROGATE
from ._frame_scalar import _frame_scalar as _frame_scalar_impl
from ._summary_cache import (
    _LIST_CACHE_BYTES,
    _LIST_CACHE_ENTRIES,
    _LIST_RESULT_KEYS,
    _STATUS_CACHE_BYTES,
    _STATUS_CACHE_ENTRIES,
    _STATUS_RESULT_KEYS,
    SummaryCache as _SummaryCache,
    clone_json_value as _clone_json_value,
    copy_summary as _copy_summary,
    drop_if_that_fits as _drop_if_that_fits_impl,
    fit_prefix as _fit_prefix_impl,
    list_result as _list_result,
    observe_cached_result as _observe_cached_result,
    result_sig as _result_sig,
    status_result as _status_result_impl,
    text_prefix as _text_prefix,
    wire_size as _wire_size,
)

_FACADE_NAME = 'recursion_core.daemon.control_adapter'

# The cross-OS runtime shares the control classes without composing the installed Linux daemon.
_LAZY_IMPORTS: dict[str, tuple[str, str | None]] = {
    name: (module, name)
    for module, names in (
        ('recursion_core.control.api', ('ControlAPI',)),
        ('recursion_core.control.client', ('socket_directory',)),
        ('recursion_core.settings', ('owner_only_file',)),
        ('recursion_core.control_transport', ('UnixControlServer', 'with_ping_health')),
        ('recursion_core.gui.client', ('ControlClient',)),
        ('recursion_core.plugin_security', ('Refused',)),
        ('recursion_core.routes', ('ClaudeCodeAdapter', 'CodexAdapter', 'ConnectionBreaker', 'RouteService')),
        ('recursion_core.daemon._compose_lifecycle', ('control_host_persistence_status', 'start_composition_locks',
                                                     'start_composition_runtime', 'teardown_composition')),
        ('recursion_core.daemon._mcp_endpoint', ('prepare_route_mcp_request',)),
        ('recursion_core.daemon._fleet_compose', ('build_engine_adapters', 'make_fleet_launcher',
                                                 'parse_routes_data', 'wired_engines_for')),
        ('recursion_core.daemon.breaker', ('DurableRouteBreaker', 'open_breaker_store', 'store_path',
                                          'store_probe_lease_s')),
        ('recursion_core.daemon._run_context', ('RunContext', 'bound_run')),
        ('recursion_core.daemon.launcher', ('EngineUnitManager', 'GuardedProductionLauncher', 'ProductionLauncher',
                                           'UnitKillTree', 'private_dir', 'require_launcher_platform')),
        ('recursion_core.daemon.plugins', ('LEDGER_FILE', 'REVOCATION_FILE', 'PluginHost')),
    )
    for name in names
}
_LAZY_IMPORTS['settings_file'] = ('recursion_core.settings', None)
_LAZY_IMPORTS['route_contract'] = ('recursion_core.routes.contract', None)
_MISSING = object()


def _facade_globals():
    mod = sys.modules.get(_FACADE_NAME)
    return mod.__dict__ if mod is not None else globals()


def _facade(name, default):
    """Read a patchable attribute from the control_adapter facade when loaded."""
    return _facade_globals().get(name, default)


def _lazy(name):
    """Honor patched globals on internal calls as well as external attribute access."""
    ns = _facade_globals()
    val = ns.get(name, _MISSING)
    if val is not _MISSING:
        return val
    module, attr = _LAZY_IMPORTS[name]
    source = importlib.import_module(module)
    value = source if attr is None else getattr(source, attr)
    return ns.setdefault(name, value)


log = lazy_logger(_FACADE_NAME)

DEVICE_TOKEN_FILE = 'gui-device-token'
DEVICE_COOKIE = 'recursion_device'
ROUTES_FILE = 'routes.json'         # $XDG_CONFIG_HOME/recursion/routes.json
OUTPUT_TAIL_BYTES = 64 * 1024
OUTPUT_TAIL_LINES = 50
ENDED, LOST_REBOOT = 'ended', 'lost_reboot'
WIRED_ENGINES = ('claude_code', 'codex')  # the engines compose_control builds an adapter and a launcher for
NO_BAR_EVIDENCE = 'no bar evidence is recorded by the daemon'
# reconcile() doubles the delay between Stop retries up to the cap (ADV1-6).
STOP_RETRY_BASE_S, STOP_RETRY_MAX_S = 30.0, 600.0
# Reserved run.stop connections (ADV1-4), total, local-only and per paired key.
STOP_RESERVE_ROWS = ('daemon.stop_reserved_connections', 'daemon.stop_reserved_local',
                     'daemon.stop_reserved_per_peer')
# Connections hold no ordinary or reserved slot until the first request is read in full.
STOP_SILENT_ROW = 'daemon.stop_reserved_silent_ms'
CONTROL_IDLE_ROW = 'daemon.control_idle_ms'
READING_FRAME_ROW = 'daemon.control_reading_frame_bytes'
READING_MAX_ROW = 'daemon.control_reading_max'
LISTEN_BACKLOG_ROW = 'daemon.control_listen_backlog'
# Cap READING_MAX_ROW below the soft descriptor limit to leave room for the daemon's own files.
DESCRIPTOR_MARGIN = 64
# The member of a control request by which a relay names the paired key it forwards the request for. A request
# without it is this machine's. Its value has the shape of the relay's key names (device-<id>, label-<label>):
# a letter or digit, then letters, digits, dots, underscores or hyphens, 128 in all at most (part of the request's
# form, not a setting).
RELAYED_FOR = 'relayed_for'
_RELAYED_FOR_SHAPE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
# What a request is counted under when it carries relayed_for but not a key id: a paired key, never this machine.
RELAYED_FOR_UNREADABLE = UNNAMED_PEER
# handle()'s principal for a request a relay forwards for a paired key (relayed_for present): it reaches no method
# of the method table until the REMOTE lane gives each key a principal and a scope of its own (O34).
RELAYED_PEER = object()
# The most bytes a run.list answer may take: the socket's frame, less room for the reply envelope
# ({"ok":true,"result":...} and next_after). The request's own "id" is counted per call (ADV1-5).
LIST_ENVELOPE_BYTES = 4096
LIST_REPLY_BYTES = MAX_FRAME_BYTES - LIST_ENVELOPE_BYTES
# The most bytes the route result of a run.status answer may take. The output tail and the run record share
# the frame with it, so a result past this is shortened until the answer fits (E18). Every member that can
# be large is shortened, not only text: a large detail alone used to fail the whole answer.
RESULT_STATUS_BYTES = MAX_FRAME_BYTES // 4


def _frame_scalar(value):
    return _frame_scalar_impl(value, surrogate=_facade('_SURROGATE', _SURROGATE))


def _fit_prefix(short, key, kind, empty, *, force=False):
    """Keep the longest prefix that fits. Unless forced, preserve a value if even emptying it cannot help."""
    return _fit_prefix_impl(
        short, key, kind, empty,
        budget=_facade('RESULT_STATUS_BYTES', RESULT_STATUS_BYTES),
        wire_size_fn=_facade('_wire_size', _wire_size),
        text_prefix_fn=_facade('_text_prefix', _text_prefix),
        force=force,
    )


def _fit_chars(short, key, *, force=False):
    _fit_prefix(short, key, str, '', force=force)


def _fit_items(short, key, *, force=False):
    _fit_prefix(short, key, list, [], force=force)


def _drop_if_that_fits(short, key):
    return _drop_if_that_fits_impl(
        short, key,
        budget=_facade('RESULT_STATUS_BYTES', RESULT_STATUS_BYTES),
        wire_size_fn=_facade('_wire_size', _wire_size),
    )


def _status_result(result):
    return _status_result_impl(
        result,
        budget=_facade('RESULT_STATUS_BYTES', RESULT_STATUS_BYTES),
        wire_size_fn=_facade('_wire_size', _wire_size),
        fit_chars=_fit_chars,
        fit_items=_fit_items,
        drop=_drop_if_that_fits,
    )


def _live_summary(result, full):
    framed = _facade('_frame_scalar', _frame_scalar)(result)
    status_fn = _facade('_status_result', _status_result)
    return _copy_summary(status_fn(framed) if full else _list_result(framed))


def _read_result(path, sig):
    """Check the opened file before reading and never cache an unstable or anonymous identity."""
    os_mod = _facade('os', os)
    with _facade('_open_regular', _open_regular)(path) as handle:
        opened = _result_sig(os_mod.fstat(handle.fileno()))
        if opened != sig or not hasattr(os_mod, 'O_NOFOLLOW'):
            current = _result_sig(os_mod.lstat(path))
            if opened is not None and current is not None and current != opened:
                raise OSError(errno.EINVAL, 'result file changed')
            if current is None:
                sig = None
        raw = handle.read()
        if _result_sig(os_mod.fstat(handle.fileno())) != opened:
            raise OSError(errno.EINVAL, 'result changed during read')
    return json.loads(raw.decode('utf-8')), opened if sig is not None else None


def _read_summaries(path, sig):
    data, opened = _read_result(path, sig)
    if not isinstance(data, dict):
        return None, None, None
    framed = _facade('_frame_scalar', _frame_scalar)(data)
    wire_fn = _facade('_wire_size', _wire_size)
    brief = _list_result(framed)
    status = _facade('_status_result', _status_result)(framed)
    return opened, (brief, wire_fn(brief)), (status, wire_fn(status))


def _open_regular(path):
    """``path`` open for reading, or ``OSError`` when it is not a regular file.

    Opened ``O_NONBLOCK``: the open of a FIFO that has no writer waits for one, and a status or list
    call waited with it (E19). ``O_NOFOLLOW`` refuses a symlink, including one whose target is a
    regular file.
    """
    # A host that lacks a flag (the simulated Windows run of the suites) opens without it.
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, 'not a regular file')
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def _clear_result_temp(tmp):
    """Remove a stale or planted ``result.json.tmp`` so the result can be written beside it.

    A file, a FIFO or a symlink is unlinked. An empty directory is removed too: this name is never
    a directory the daemon created, and ``unlink`` refuses one. A directory that still has entries
    is left in place, and the caller keeps the result in memory. The result is durable only when
    the write that follows this succeeds.
    """
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        return
    except OSError:
        info = os.lstat(tmp)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise
        os.rmdir(tmp)


def _discard_opened_result_temp(tmp):
    """Remove a result temp this write opened, after that write failed.

    Leave directories and their contents intact. Cleanup is best-effort so it
    cannot mask the publication error or interrupt.
    """
    try:
        info = os.lstat(tmp)
    except OSError:
        return
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
        return
    try:
        os.unlink(tmp)
    except OSError:
        return


class ControlRecordInvalid(ValueError):
    """A stored control record is not a JSON object for the run it is filed under."""


class DurableRunRegistry(InMemoryRunRegistry):
    """The control API's registry, with every stored record written to the daemon registry first.

    The compare-and-swap, the attested-Stop rule and the start-key index are the reviewed
    ``InMemoryRunRegistry`` code; this class only makes ``_store`` durable and loads what an
    earlier daemon stored. A write that cannot be made durable raises, the in-memory copy is
    left as it was, and the control API answers ``registry_unavailable`` or ``recorded: false``.
    A stored ``stopped`` record that fails the attestation check at load is refused with
    ``StopUnattested``, and a row that is not a JSON object carrying the run id it is filed under
    with ``ControlRecordInvalid`` (ADV1-7: a non-string ``run_id`` used to load and then break every
    list and reconcile). The daemon does not start on a registry it cannot trust.
    """

    def __init__(self, store, *, processes=None):
        self._durable = None
        records = []
        for run_id, text in store.control_all():
            rec = json.loads(text)
            if not isinstance(rec, dict) or rec.get('run_id') != run_id:
                raise ControlRecordInvalid(f'control record filed under {run_id!r} is not a record of that run')
            records.append(rec)
        super().__init__(records, processes=processes)
        self._durable = store

    def _new_marker(self):
        return f'cg-{uuid.uuid4().hex}'  # unique across restarts; a counter would repeat

    def _store(self, rec):
        if self._durable is not None:
            self._durable.control_put(rec['run_id'], json.dumps(rec, sort_keys=True))
        super()._store(rec)


def pid_alive(manager):
    """``pid -> bool`` for the registry: only a positive "gone" is not alive."""
    return lambda pid: manager.pid_alive(pid) is not False


def relayed_for(message):
    """The paired key a request was forwarded for (its ``relayed_for``), or None for a request of this machine (no
    such member). A member that is there but is not a key id gives ``RELAYED_FOR_UNREADABLE``: never this machine."""
    if RELAYED_FOR not in message:
        return None
    value = message[RELAYED_FOR]
    if type(value) is str and _RELAYED_FOR_SHAPE.fullmatch(value):
        return value
    return RELAYED_FOR_UNREADABLE


def peer_is_engine(pid):
    """True when the peer is inside a ``recursion-run-*`` unit, or its cgroup cannot be read."""
    if not isinstance(pid, int) or pid <= 0:
        return True
    try:
        text = Path(f'/proc/{pid}/cgroup').read_text()
    except OSError:
        return True
    return any('recursion-run-' in part for line in text.splitlines() for part in line.split('/'))
