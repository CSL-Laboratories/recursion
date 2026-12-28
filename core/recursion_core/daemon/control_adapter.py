"""The daemon's control API for the owner-only Unix socket, CLI and loopback GUI (CSL-738).

``compose_control`` ties the durable run registry (CSL-798) to RouteService and the launchers.
Every surface uses DaemonControl.call. UnitKillTree reports a successful Stop only after
Daemon.stop attests to it (#916, CSLR-D-012 section 3.4). The socket reserves connections
for Stop, limits each relayed key and bounds the first request's wait (ADV1-4).

Reads combine stored records and observed unit state without writing. A run that ended
on its own, was lost at reboot or cannot be observed keeps its old state in recorded_state.
run.status includes the output tail and route result. run.list pages at the frame limit
via next_after (ADV1-5). The durable breaker preserves trips, bindings and faults across
restarts. Route and plugin inventories report unavailable sources explicitly.

Routes remain beta. Credential custody, O7 interventions, additional socket scopes and
the Control MCP transport are outside this adapter. See route_unsupported for refusals.
"""
from __future__ import annotations

import binascii
import errno
import importlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import threading
import time
import uuid

from recursion_core.control import hooks as control_hooks
from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control.registry import InMemoryRunRegistry, StaleGeneration
from recursion_core.control_transport.framing import MAX_FRAME_BYTES
from recursion_core.control_transport.unix import UNNAMED_PEER

from . import RUN_ID, TERMINAL
from ._control_common import (
    CONTROL_IDLE_ROW,
    DESCRIPTOR_MARGIN,
    DEVICE_COOKIE,
    DEVICE_TOKEN_FILE,
    ENDED,
    LIST_ENVELOPE_BYTES,
    LIST_REPLY_BYTES,
    LISTEN_BACKLOG_ROW,
    LOST_REBOOT,
    NO_BAR_EVIDENCE,
    OUTPUT_TAIL_BYTES,
    OUTPUT_TAIL_LINES,
    READING_FRAME_ROW,
    READING_MAX_ROW,
    RELAYED_FOR,
    RELAYED_FOR_UNREADABLE,
    RELAYED_PEER,
    RESULT_STATUS_BYTES,
    ROUTES_FILE,
    STOP_RESERVE_ROWS,
    STOP_RETRY_BASE_S,
    STOP_RETRY_MAX_S,
    STOP_SILENT_ROW,
    ControlRecordInvalid,
    DurableRunRegistry,
    _LAZY_IMPORTS,
    _LIST_CACHE_BYTES,
    _LIST_CACHE_ENTRIES,
    _LIST_RESULT_KEYS,
    _MISSING,
    _RELAYED_FOR_SHAPE,
    _STATUS_CACHE_BYTES,
    _STATUS_CACHE_ENTRIES,
    _STATUS_RESULT_KEYS,
    _SURROGATE,
    _SummaryCache,
    _clear_result_temp,
    _clone_json_value,
    _copy_summary,
    _discard_opened_result_temp,
    _drop_if_that_fits,
    _fit_chars,
    _fit_items,
    _fit_prefix,
    _frame_scalar,
    _lazy,
    _list_result,
    _live_summary,
    _observe_cached_result,
    _open_regular,
    _read_result,
    _read_summaries,
    _result_sig,
    _status_result,
    _text_prefix,
    _wire_size,
    log,
    peer_is_engine,
    pid_alive,
    relayed_for,
)
from ._control_routes import (
    RouteStarter,
    RoutesUnreadable,
    StartRefused,
    _json_object,
    _no_custody,
    load_routes,
    no_custody,
    route_connection,
    route_unsupported,
)
from ._control_surface import DaemonControl
from ._flight_bridge import (
    PreStartObserverRegistry,
    ResultObserverRegistry,
    ServiceControlRegistry,
    current_start_workspace,
    dispatch_run_api,
    resolve_launch_workspace,
)
from ._run_observers import (
    RunObserverRegistry,
    _UNIT_MARKER_MAX,
    _candidate_homes,
    _installed_profile_store_refusal,
    _unit_bytes,
    observe_run_record,
)


WIRED_ENGINES = ('claude_code', 'codex')  # the engines compose_control builds an adapter and a launcher for


def route_unbindable(entry, breaker):
    """Why no run on a loaded route entry could be bound in the breaker store: ``(code, detail)``, or None.

    A run is bound in the breaker store to its connection and its model before its engine starts,
    and a binding the store refuses stops the launch. Two things about a route make every binding
    fail. One is a connection id the store cannot key (``breaker_connection_unrepresentable``); a
    limit on such a connection could not be kept across a restart either. The other is a model the
    store cannot record (``breaker_model_unrepresentable``): one longer than 128 characters, or one
    with a space, a control character or a non-ASCII character in it. The start is refused for either
    before the route service is asked, and ``route.list`` names the same refusal as the route's
    blocker. Both read this one function, so they cannot differ. A model that is missing, empty or
    not text is not refused here: the route validator answers ``request_invalid`` for it, as before.

    As in ``route_unsupported``, the routes of a ``limits.fallback`` list count only when the daemon
    would launch from the list (``on_limit: fallback``). A list that is only shown to the user
    (``ask``, ``wait``) never refuses the entry. Every connection id that counts is looked at before
    any model, and a model in the list is named by its place in it.
    """
    route = entry.get('route') if isinstance(entry, dict) else None
    if breaker is None or not isinstance(route, dict):
        return None
    limits = route.get('limits')
    fallbacks = (limits.get('fallback', ()) if isinstance(limits, dict)
                 and limits.get('on_limit') == 'fallback'
                 and isinstance(limits.get('fallback'), list) else ())
    for candidate in (route, *fallbacks):
        if isinstance(candidate, dict):
            conn = route_connection({'route': candidate})
            if conn is not None and not breaker.representable(conn):
                # A limit on this connection could never be kept across a restart: refuse, do not run unfenced.
                return 'breaker_connection_unrepresentable', 'connection id'
    model = route.get('model')
    if isinstance(model, str) and model and not breaker.model_representable(model):
        return 'breaker_model_unrepresentable', 'model'
    for place, other in enumerate(fallbacks, 1):
        model = other.get('model') if isinstance(other, dict) else None
        if isinstance(model, str) and model and not breaker.model_representable(model):
            return 'breaker_model_unrepresentable', f'fallback {place}: model'
    return None


def __getattr__(name):
    if name not in _LAZY_IMPORTS:
        raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
    return _lazy(name)


def __dir__():
    return sorted(set(globals()) | set(_LAZY_IMPORTS))


def admit_peer(cred):
    """Asked by the socket at accept, before a slot: a peer inside a run unit is closed at once (ADV1-4)."""
    return not peer_is_engine(cred.pid)


def is_stop_request(message):
    return message.get('op') == 'control' and message.get('method') == 'run.stop'


def control_server(directory, handler, loaded):
    """The owner-only control socket as the daemon serves it, its Stop connections set by the settings in force
    (``loaded``, from ``settings.load``): ``STOP_RESERVE_ROWS`` in all, of those some only for this machine's Stop,
    and at most so many at once for one paired key, named by ``relayed_for``. No connection holds a slot before
    its whole first request is read: it must be whole within ``STOP_SILENT_ROW``, a first request larger than
    ``READING_FRAME_ROW`` is read on an ordinary slot, and between requests a connection may wait
    ``CONTROL_IDLE_ROW``. The reading stage holds at most ``READING_MAX_ROW`` connections; a value above the soft
    descriptor limit less ``DESCRIPTOR_MARGIN`` is refused here, with words naming the row and the limit."""
    reading_max = _in_force(loaded, READING_MAX_ROW)
    soft = _soft_descriptor_limit()
    if soft is not None and reading_max > soft - DESCRIPTOR_MARGIN:
        raise ValueError(f"{READING_MAX_ROW} = {reading_max} is more than this daemon may hold open: its soft limit of "
                         f"open descriptors is {soft}, and {DESCRIPTOR_MARGIN} of them are kept for its own files; "
                         f"set {READING_MAX_ROW} to {max(soft - DESCRIPTOR_MARGIN, 0)} or less in the settings file, "
                         f"or raise the limit (ulimit -n) before the daemon starts; the daemon does not start")
    total, local, per_peer = (loaded[name] for name in STOP_RESERVE_ROWS)
    return _lazy('UnixControlServer')(
        directory, handler, admit=admit_peer, priority=is_stop_request, peer_of=relayed_for,
        reserved_connections=total, reserved_local=local, reserved_per_peer=per_peer,
        reserved_names=STOP_RESERVE_ROWS, reserved_timeout_s=loaded[STOP_SILENT_ROW] / 1000,
        first_request_timeout_s=loaded[STOP_SILENT_ROW] / 1000, idle_timeout_s=_in_force(loaded, CONTROL_IDLE_ROW) / 1000,
        reading_frame_bytes=_in_force(loaded, READING_FRAME_ROW), reading_max=reading_max,
        reading_max_name=READING_MAX_ROW, listen_backlog=_in_force(loaded, LISTEN_BACKLOG_ROW))


def _soft_descriptor_limit():
    """This process's soft limit of open descriptors, or None where it has none or it cannot be read."""
    try:
        import resource
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except (ImportError, OSError, ValueError):
        return None
    return None if soft == resource.RLIM_INFINITY or soft < 0 else soft


def _in_force(loaded, name):
    """The value in force of the row ``name``; a mapping handed past the settings reader without it gets the row's
    shipped first value."""
    try:
        return loaded[name]
    except KeyError:
        return _lazy('settings_file').DECLARED[name].default


def door_directory(directory):
    """Create the door's directory at 0700, or check the one that is there.

    Like the transport (``ensure_private_dir``), an existing directory that is a symlink, is not
    ours, or grants any group or other bit is refused, not repaired: the door runs before the
    transport's check, and a chmod here would hide a wrong place from it (ADV1-13).
    """
    path = Path(directory)
    if not path.exists() and not path.is_symlink():
        return _lazy('private_dir')(path)
    _lazy('require_launcher_platform')()
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise PermissionError(f'{path} must be an operator-owned directory')
    if info.st_mode & 0o077:
        raise PermissionError(f'{path} has mode {stat.S_IMODE(info.st_mode):04o}, want 0700')
    return path


class DeviceDoor:
    """The GUI's device door: a per-daemon-start secret in an owner-only runtime file.

    A request passes only with ``Authorization: Bearer <token>`` or the ``recursion_device`` cookie
    carrying the exact token (constant-time compare). The token is made new at every daemon start,
    lives only in ``$XDG_RUNTIME_DIR/recursion/gui-device-token`` (0600 in a 0700 directory) and is
    never logged. There is no pairing page and no remote path: holding the token means being able
    to read the operator's runtime directory on this machine.

    ``publish=False`` makes the door without writing the file; ``publish()`` writes it. The composition
    publishes only once the control socket is its own, and ``close`` removes only the file this door
    wrote, so a composition that loses the socket lock leaves the live daemon's token file alone (ADV1-12).
    """

    def __init__(self, directory, *, publish=True):
        door_directory(directory)
        self.path = Path(directory) / DEVICE_TOKEN_FILE
        self._token = (binascii.b2a_base64(os.urandom(32), newline=False)
                       .rstrip(b"=").replace(b"+", b"-").replace(b"/", b"_").decode("ascii"))
        self._published = None  # (device, inode) of the token file this door wrote
        if publish:
            self.publish()

    def publish(self):
        tmp = self.path.with_name(DEVICE_TOKEN_FILE + '.tmp')
        fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, self._token.encode() + b'\n')
            info = os.fstat(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        self._published = (info.st_dev, info.st_ino)

    def __call__(self, env):
        offered = []
        header = env.get('HTTP_AUTHORIZATION')
        if isinstance(header, str) and header.startswith('Bearer '):
            offered.append(header[len('Bearer '):])
        cookie = env.get('HTTP_COOKIE')
        if isinstance(cookie, str):
            for part in cookie.split(';'):
                name, _, value = part.strip().partition('=')
                if name == DEVICE_COOKIE:
                    offered.append(value)
        import hmac
        return any(hmac.compare_digest(value.encode('utf-8', 'replace'), self._token.encode())
                   for value in offered)

    def close(self):
        published, self._published = self._published, None
        try:
            info = os.lstat(self.path)
            if published == (info.st_dev, info.st_ino):  # never a file another door wrote
                os.unlink(self.path)
        except OSError:
            pass


class Composition:
    """What ``compose_control`` built, and how to stop it. Closing never stops a run."""

    def __init__(self, control, server, door, plugins=None, breaker=None, hooks=None, context=None, hostos_svc=None,
                 mcp_server=None):
        self.control, self.server, self.door = control, server, door
        self.plugins, self.breaker, self.hooks, self.context = plugins, breaker, hooks, context
        self._hostos_svc, self.mcp_server = hostos_svc, mcp_server
        self.engine_mcp_socket = getattr(mcp_server, 'path', None)
        self.client = _lazy('ControlClient')(control.gui_transport)

    def close(self):
        _lazy('teardown_composition')(hooks=self.hooks, context=self.context, server=self.server,
                                      mcp_server=self.mcp_server, door=self.door, plugins=self.plugins,
                                      breaker=self.breaker, hostos_svc=self._hostos_svc)


def compose_control(daemon, state_dir, *, environ=None, routes=None, clock=time.monotonic,
                    confirm_timeout_s=5.0, plugin_dirs=(), plugin_options=None, loaded_settings=None, hooks=None):
    """Build the control API over ``daemon`` and serve it on the owner-only socket.

    ``daemon.manager`` must be an ``EngineUnitManager``. ``routes`` overrides the operator's
    route file (tests). A route file that cannot be trusted leaves every start refused
    (``route_not_configured``) and is logged; reads and Stop still work. The same holds for a
    breaker store that exists and cannot be opened (``breaker_store_unavailable``). An installed
    profile (the installer's unit is present for this state folder) refuses to start, one line of
    text and no traceback, when the breaker store or the authority ledger is missing, and does not
    create either. Any other state folder still opens a missing breaker store by creating it. A loaded route
    the daemon has no credential custody for (``route_unsupported``) is logged here and refused
    ``launch_refused`` at each start; the other routes are not affected.

    Both ``compose_control()`` and ``compose_local_runtime()`` enforce ``REQUIRE_SIGNED``. No ``plugin_options`` can weaken ``require_signed``.
    Operator plugins under ``$XDG_CONFIG_HOME/recursion/plugins`` and in ``plugin_dirs`` are
    loaded through ``plugins.PluginHost``; one that is refused is kept in the inventory with its
    finding and the daemon runs without it. ``plugin_options`` are ``PluginHost`` keyword
    arguments for tests (a simulated GIL probe on a GIL build, a missing verification backend).
    ``loaded_settings`` are the person's settings (``settings.load``); without them they are read from
    ``environ``, and the Stop connections the socket keeps are logged with the rows that set them.
    ``hooks`` are the composition's ``control.hooks`` (tests); without them ``control.hooks.compose()`` loads every
    installed registrant once, before any store is opened. The event store (``events.sqlite3`` in ``state_dir``)
    is opened and the services are started before the socket serves; a store that cannot be opened is logged and
    its methods answer ``store_absent``, while reads and Stop still work.
    """
    _lazy('require_launcher_platform')()  # Refuse before creating a socket, token file or state on Windows.
    environ = dict(os.environ if environ is None else environ)
    manager = daemon.manager
    if not isinstance(manager, _lazy('EngineUnitManager')):
        raise TypeError('compose_control needs an EngineUnitManager')
    state_dir = Path(state_dir)
    config_dir = Path(environ.get('XDG_CONFIG_HOME') or str(Path.home() / '.config')) / 'recursion'
    registry = DurableRunRegistry(daemon.registry, processes=pid_alive(manager))
    # Before any store is opened. SystemExit is not an Exception, so the open below does not catch it,
    # and nothing in this function creates the missing file.
    refusal = _installed_profile_store_refusal(state_dir, environ)
    if refusal:
        raise SystemExit(refusal)
    # Every installed lane's registrant registers once and the tables freeze, before any store is opened. A registrant
    # that fails stops the start (HookError); nothing has been opened yet.
    hooks = control_hooks.compose() if hooks is None else hooks
    if routes is None:
        config = config_dir / ROUTES_FILE
        try:
            routes = load_routes(config, wired_engines=hooks.engines.names())
        except RoutesUnreadable as exc:
            log.error('no route can start: %s', exc)
            routes = {}
    for engine, entry in sorted(routes.items()):
        unsupported = route_unsupported(entry)
        if unsupported is not None:
            log.error('route %s cannot start (%s): %s', engine, _lazy('route_contract').LAUNCH_REFUSED, unsupported)
    stored = breaker = breaker_unavailable = None
    route_breaker = _lazy('ConnectionBreaker')(clock)
    refusal_type = _lazy('Refused')
    try:
        lease = _lazy('store_probe_lease_s')(routes, route_breaker)
        stored, created = _lazy('open_breaker_store')(state_dir, clock=clock, probe_lease_seconds=lease)
    except (refusal_type, OSError, sqlite3.Error) as exc:
        breaker_unavailable = exc.code if isinstance(exc, refusal_type) else type(exc).__name__
        log.error('breaker store cannot be opened (%s): every start is refused; reads and Stop still work',
                  breaker_unavailable)
    else:
        breaker = _lazy('DurableRouteBreaker')(route_breaker, stored)
        if created and registry.list():
            log.warning('the breaker store was missing and was created empty while run records exist: '
                        'earlier trips, run bindings and faults are not known to this daemon')
    plugins = _lazy('PluginHost')(config_dir, state_dir, stored, plugin_dirs=plugin_dirs,
                                  **{**(plugin_options or {}), 'require_signed': True})
    launcher_factory = _lazy('make_fleet_launcher')(daemon, manager, state_dir, _lazy('ProductionLauncher'),
                                                    _lazy('GuardedProductionLauncher'))
    adapters = _lazy('build_engine_adapters')(hooks, routes, launcher_factory, clock, no_custody, environ)
    service = _lazy('RouteService')(adapters, breaker if breaker is not None else route_breaker, clock)
    starter = RouteStarter(service, routes, daemon, state_dir, breaker=breaker,
                           breaker_unavailable=breaker_unavailable, environ=environ)
    api = _lazy('ControlAPI')(registry, _lazy('UnitKillTree')(daemon), starter, time.time,
                              confirm_timeout_s=confirm_timeout_s)
    control = DaemonControl(api, registry, daemon, starter, state_dir, routes=routes, plugins=plugins,
                            breaker=breaker, breaker_store='durable' if breaker is not None
                            else f'unavailable: {breaker_unavailable}', hooks=hooks,
                            wired_engines=hooks.engines.names())
    directory = _lazy('socket_directory')(environ)
    door = DeviceDoor(directory, publish=False)
    if loaded_settings is None:
        loaded_settings = _lazy('settings_file').load(environ)
    server = control_server(directory, _lazy('with_ping_health')(control.handle), loaded_settings)
    log.info('connections kept for Stop: %s', ', '.join(f'{name} = {loaded_settings[name]}'
                                                         for name in (*STOP_RESERVE_ROWS, STOP_SILENT_ROW)))
    context = control_hooks.ServiceContext(daemon=daemon, registry=daemon.registry, control_registry=registry,
                                           control=control, store=None, state_dir=state_dir, clock=clock,
                                           closing=hooks.closing)

    hostos_svc, mcp_server = _lazy('start_composition_runtime')(
        hooks=hooks, context=context, server=server, door=door, plugins=plugins, breaker=breaker,
        control=control, starter=starter, runtime_dir=directory, state_dir=state_dir, log=log)
    return Composition(control, server, door, plugins, breaker, hooks=hooks, context=context,
                       hostos_svc=hostos_svc, mcp_server=mcp_server)
