"""User-service composition root: lifecycle, sweep, control socket and loopback GUI.

With no injected ``client``/``door`` the daemon composes its own control adapter
(``control_adapter.compose_control``): the control API over the durable registry, served
on the owner-only Unix socket under ``$XDG_RUNTIME_DIR/recursion/``, with the same object
behind the loopback GUI. An injected pair replaces that adapter (tests, embedding).

Operator plugins are never imported by name. The composition loads each installed plugin
(``$XDG_CONFIG_HOME/recursion/plugins/<name>/`` and every ``--plugin DIR``) through
``plugin_security.PluginLoader`` (``plugins.PluginHost``); a plugin that is refused is listed
with its finding and the daemon runs without it.
"""
import argparse
import getpass
import logging
import os
from pathlib import Path
import signal
import sys
import threading

from recursion_core import settings
from recursion_core.control import accept_risk
from . import (AlreadyRunning, Daemon, PlatformUnsupported, Registry, SystemdUserManager, UserLock,
               check_operator_linger, refuse_engine_user, require_free_threaded, require_posix)

from .control_adapter import compose_control
from .gui import LoopbackGUI
from .launcher import EngineUnitManager
from recursion_core.hostos import select
from recursion_core.gui.hooks import bind_page

log = logging.getLogger('recursion_core.daemon')


def state_dir(environ):
    """The daemon's state folder, from the installer's one resolver (``daemon_install.layout.state_folder``):
    ``$XDG_STATE_HOME/recursion``, or ``~/.local/state/recursion`` when it is unset or empty. A relative
    value is refused before any lock, state, socket or GUI: one line, ``state_home_relative``."""
    from recursion_core.daemon_install import InstallRefused
    from recursion_core.daemon_install.layout import state_folder

    try:
        return Path(state_folder(str(Path.home()), environ.get('XDG_STATE_HOME')))
    except InstallRefused as exc:
        raise SystemExit(f'recursion daemon refused to start: {exc.kind}: {exc.detail}') from None


def main(*, client=None, door=None, plugins=(), plugin_dirs=(), port=8765, sweep_seconds=5):
    """``plugins`` are plain registries an embedding caller already holds (tests); ``plugin_dirs``
    are installed plugin directories, which only the composed daemon loads, through the loader."""
    from contextlib import ExitStack

    require_posix()  # Windows: typed PlatformUnsupported before any lock, state, socket or GUI
    require_free_threaded()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(process)d] %(levelname)s %(name)s: %(message)s')
    refuse_engine_user(os.environ)
    check_operator_linger(getpass.getuser())
    runtime = Path(select().runtime_dir())
    state = state_dir(os.environ)
    stopped = threading.Event()
    with ExitStack() as stack:
        for number in (signal.SIGTERM, signal.SIGINT):
            previous = signal.signal(number, lambda *_: stopped.set())
            if previous is not None:
                stack.callback(signal.signal, number, previous)
        stack.enter_context(UserLock(runtime))
        # Read at daemon start in this build; a later reload may call settings.load again. Nothing at this
        # head uses the values before the lock, so they are read and recorded only by the daemon that holds
        # it: a start refused with AlreadyRunning leaves no record of a file no running daemon holds.
        loaded = settings.load(os.environ)
        log.info('settings file: %s', loaded.path or 'none')
        for line in settings.lines(loaded):
            (log.warning if line.startswith(settings.WARNED) else log.info)('settings: %s', line)
        for line in accept_risk.start_lines(loaded, os.environ):  # a locked or ignored policy, the line while on
            (log.warning if line.startswith(settings.WARNED) else log.info)('settings: %s', line)
        for line in settings.tier_lines(loaded):  # who may change each row, after every `settings: ` line
            log.info('%s', line)
        injected = client is not None or door is not None
        daemon = Daemon(Registry(state), SystemdUserManager() if injected else EngineUnitManager())
        gui = composed = None
        try:
            daemon.sweep()
            if not injected:
                # After the startup sweep: recovered runs are re-observed before any surface can ask.
                composed = compose_control(daemon, state, plugin_dirs=tuple(plugin_dirs))
                client, door = composed.client, composed.door
                # The workspace's page methods (seam S11, gui.hooks): attached once, before the page is served.
                bind_page(client, composed.control, composed.hooks)
                plugins = (*plugins, *composed.plugins.registries)
                composed.control.reconcile()
                log.info('control API on %s', composed.server.path)
            gui = _start_gui(client, door, plugins, port, announced=False)
            announced = gui is None
            while not stopped.wait(sweep_seconds):
                require_free_threaded()
                daemon.sweep()
                if composed is not None:
                    composed.control.reconcile()
                if gui is None:
                    gui = _start_gui(client, door, plugins, port, announced=announced)
                    announced = gui is None
        finally:
            try:
                if gui is not None:
                    gui.__exit__(None, None, None)
            finally:
                try:
                    if composed is not None:
                        composed.close()
                finally:
                    daemon.close()  # Deliberately do not stop independent run services.


def _start_gui(client, door, plugins, port, *, announced):
    """Bind the loopback GUI, or return None so reconciliation keeps running.

    Only a bind failure (OSError, e.g. another listener on the port) is tolerated
    and retried on the next sweep; a bad plugin registry still raises.
    """
    gui = LoopbackGUI(client, door, plugins=plugins, port=port)
    try:
        gui.__enter__()
    except OSError as exc:
        if not announced:
            log.warning('GUI unavailable: cannot bind 127.0.0.1:%d (%s); '
                        'reconciliation continues and the bind is retried every sweep', port, exc)
        return None
    if announced:
        log.info('GUI available again on 127.0.0.1:%d', port)
    return gui


def _cli_refuse(code: str, detail: str, *, reason: str | None = None) -> None:
    import json

    answer = {"code": code, "detail": detail}
    if reason is not None:
        answer["reason"] = reason
    print(json.dumps(answer, sort_keys=True), flush=True)
    if sys.stderr is not None:
        print(detail, file=sys.stderr, flush=True)
    raise SystemExit(1)


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gui-port", type=int, default=8765)
    parser.add_argument("--sweep-seconds", type=float, default=None,
                        help="seconds between registry sweeps (default 5)")
    parser.add_argument("--plugin", action="append", default=[], metavar="DIR",
                        help="an installed plugin directory (manifest.json, manifest.sig, plugin.py) to load "
                             "through the plugin loader, besides $XDG_CONFIG_HOME/recursion/plugins/*/")
    args = parser.parse_args()
    if not 0 <= args.gui_port <= 65535:
        parser.error("--gui-port must be between 0 and 65535")
    extra = {}
    if args.sweep_seconds is not None:
        if not 0 < args.sweep_seconds <= threading.TIMEOUT_MAX:
            parser.error("--sweep-seconds must be positive and at most %d" % threading.TIMEOUT_MAX)
        extra["sweep_seconds"] = args.sweep_seconds
    try:
        require_free_threaded()
    except RuntimeError as exc:
        _cli_refuse("build_not_free_threaded", str(exc))
    for value in args.plugin:
        if not os.path.isabs(value):
            parser.error("--plugin must be an absolute directory path")
    # Nothing is imported here: plugin code first runs inside the loader, after its checks.
    try:
        main(plugin_dirs=tuple(args.plugin), port=args.gui_port, **extra)
    except PlatformUnsupported as exc:
        _cli_refuse("platform_unsupported", str(exc))
    except AlreadyRunning as exc:
        _cli_refuse("conflict", str(exc), reason="already_running")


if __name__ == '__main__':
    cli()
