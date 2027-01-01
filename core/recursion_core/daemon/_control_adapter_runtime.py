"""Durable control registry, GUI device door and installed daemon composition."""

from __future__ import annotations

import time

from recursion_core.control.registry import InMemoryRunRegistry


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
            rec = adapter.json.loads(text)
            if not isinstance(rec, dict) or rec.get('run_id') != run_id:
                raise adapter.ControlRecordInvalid(f'control record filed under {run_id!r} is not a record of that run')
            records.append(rec)
        super().__init__(records, processes=processes)
        self._durable = store

    def _new_marker(self):
        return f'cg-{adapter.uuid.uuid4().hex}'  # unique across restarts; a counter would repeat

    def _store(self, rec):
        if self._durable is not None:
            self._durable.control_put(rec['run_id'], adapter.json.dumps(rec, sort_keys=True))
        super()._store(rec)


def pid_alive(manager):
    """``pid -> bool`` for the registry: only a positive "gone" is not alive."""
    return lambda pid: manager.pid_alive(pid) is not False


def door_directory(directory):
    """Create the door's directory at 0700, or check the one that is there.

    Like the transport (``ensure_private_dir``), an existing directory that is a symlink, is not
    ours, or grants any group or other bit is refused, not repaired: the door runs before the
    transport's check, and a chmod here would hide a wrong place from it (ADV1-13).
    """
    path = adapter.Path(directory)
    if not path.exists() and not path.is_symlink():
        return adapter._lazy('private_dir')(path)
    adapter._lazy('require_launcher_platform')()
    info = adapter.os.lstat(path)
    if (adapter.stat.S_ISLNK(info.st_mode) or not adapter.stat.S_ISDIR(info.st_mode)
            or info.st_uid != adapter.os.geteuid()):
        raise PermissionError(f'{path} must be an operator-owned directory')
    if info.st_mode & 0o077:
        raise PermissionError(f'{path} has mode {adapter.stat.S_IMODE(info.st_mode):04o}, want 0700')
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
        adapter.door_directory(directory)
        self.path = adapter.Path(directory) / adapter.DEVICE_TOKEN_FILE
        token = adapter.binascii.b2a_base64(adapter.os.urandom(32), newline=False)
        self._token = token.rstrip(b"=").replace(b"+", b"-").replace(b"/", b"_").decode("ascii")
        self._published = None  # (device, inode) of the token file this door wrote
        if publish:
            self.publish()

    def publish(self):
        os = adapter.os
        tmp = self.path.with_name(adapter.DEVICE_TOKEN_FILE + '.tmp')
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
                if name == adapter.DEVICE_COOKIE:
                    offered.append(value)
        import hmac
        return any(hmac.compare_digest(value.encode('utf-8', 'replace'), self._token.encode())
                   for value in offered)

    def close(self):
        published, self._published = self._published, None
        try:
            info = adapter.os.lstat(self.path)
            if published == (info.st_dev, info.st_ino):  # never a file another door wrote
                adapter.os.unlink(self.path)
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
        self.client = adapter._lazy('ControlClient')(control.gui_transport)

    def close(self):
        adapter._lazy('teardown_composition')(
            hooks=self.hooks, context=self.context, server=self.server, mcp_server=self.mcp_server,
            door=self.door, plugins=self.plugins, breaker=self.breaker, hostos_svc=self._hostos_svc)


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
    adapter._lazy('require_launcher_platform')()  # Refuse before creating a socket, token file or state on Windows.
    environ = dict(adapter.os.environ if environ is None else environ)
    manager = daemon.manager
    if not isinstance(manager, adapter._lazy('EngineUnitManager')):
        raise TypeError('compose_control needs an EngineUnitManager')
    state_dir = adapter.Path(state_dir)
    config_dir = adapter.Path(environ.get('XDG_CONFIG_HOME') or str(adapter.Path.home() / '.config')) / 'recursion'
    registry = adapter.DurableRunRegistry(daemon.registry, processes=adapter.pid_alive(manager))
    # Before any store is opened. SystemExit is not an Exception, so the open below does not catch it,
    # and nothing in this function creates the missing file.
    refusal = adapter._installed_profile_store_refusal(state_dir, environ)
    if refusal:
        raise SystemExit(refusal)
    # Every installed lane's registrant registers once and the tables freeze, before any store is opened. A registrant
    # that fails stops the start (HookError); nothing has been opened yet.
    hooks = adapter.control_hooks.compose() if hooks is None else hooks
    if routes is None:
        config = config_dir / adapter.ROUTES_FILE
        try:
            routes = adapter.load_routes(config, wired_engines=hooks.engines.names())
        except adapter.RoutesUnreadable as exc:
            adapter.log.error('no route can start: %s', exc)
            routes = {}
    for engine, entry in sorted(routes.items()):
        unsupported = adapter.route_unsupported(entry)
        if unsupported is not None:
            adapter.log.error('route %s cannot start (%s): %s', engine,
                              adapter._lazy('route_contract').LAUNCH_REFUSED, unsupported)
    stored = breaker = breaker_unavailable = None
    route_breaker = adapter._lazy('ConnectionBreaker')(clock)
    refusal_type = adapter._lazy('Refused')
    try:
        lease = adapter._lazy('store_probe_lease_s')(routes, route_breaker)
        stored, created = adapter._lazy('open_breaker_store')(state_dir, clock=clock, probe_lease_seconds=lease)
    except (refusal_type, OSError, adapter.sqlite3.Error) as exc:
        breaker_unavailable = exc.code if isinstance(exc, refusal_type) else type(exc).__name__
        adapter.log.error('breaker store cannot be opened (%s): every start is refused; reads and Stop still work',
                          breaker_unavailable)
    else:
        breaker = adapter._lazy('DurableRouteBreaker')(route_breaker, stored)
        if created and registry.list():
            adapter.log.warning('the breaker store was missing and was created empty while run records exist: '
                                'earlier trips, run bindings and faults are not known to this daemon')
    plugins = adapter._lazy('PluginHost')(
        config_dir, state_dir, stored, plugin_dirs=plugin_dirs, **{**(plugin_options or {}), 'require_signed': True})
    launcher_factory = adapter._lazy('make_fleet_launcher')(
        daemon, manager, state_dir, adapter._lazy('ProductionLauncher'), adapter._lazy('GuardedProductionLauncher'))
    adapters = adapter._lazy('build_engine_adapters')(
        hooks, routes, launcher_factory, clock, adapter.no_custody, environ)
    service = adapter._lazy('RouteService')(adapters, breaker if breaker is not None else route_breaker, clock)
    starter = adapter.RouteStarter(service, routes, daemon, state_dir, breaker=breaker,
                                   breaker_unavailable=breaker_unavailable, environ=environ)
    api = adapter._lazy('ControlAPI')(registry, adapter._lazy('UnitKillTree')(daemon), starter, adapter.time.time,
                                      confirm_timeout_s=confirm_timeout_s)
    control = adapter.DaemonControl(
        api, registry, daemon, starter, state_dir, routes=routes, plugins=plugins, breaker=breaker,
        breaker_store='durable' if breaker is not None else f'unavailable: {breaker_unavailable}',
        hooks=hooks, wired_engines=hooks.engines.names())
    directory = adapter._lazy('socket_directory')(environ)
    door = adapter.DeviceDoor(directory, publish=False)
    if loaded_settings is None:
        loaded_settings = adapter._lazy('settings_file').load(environ)
    server = adapter.control_server(directory, adapter._lazy('with_ping_health')(control.handle), loaded_settings)
    stop_rows = (*adapter.STOP_RESERVE_ROWS, adapter.STOP_SILENT_ROW)
    adapter.log.info('connections kept for Stop: %s', ', '.join(f'{name} = {loaded_settings[name]}' for name in stop_rows))
    context = adapter.control_hooks.ServiceContext(
        daemon=daemon, registry=daemon.registry, control_registry=registry, control=control,
        store=None, state_dir=state_dir, clock=clock, closing=hooks.closing)

    hostos_svc, mcp_server = adapter._lazy('start_composition_runtime')(
        hooks=hooks, context=context, server=server, door=door, plugins=plugins, breaker=breaker,
        control=control, starter=starter, runtime_dir=directory, state_dir=state_dir, log=adapter.log)
    return adapter.Composition(control, server, door, plugins, breaker, hooks=hooks, context=context,
                               hostos_svc=hostos_svc, mcp_server=mcp_server)


# Resolve collaborators through the adapter at call time, including lazy and patched bindings.
from . import control_adapter as adapter
