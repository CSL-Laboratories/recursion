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
import _thread
import argparse
import contextlib
import functools
import getpass
import logging
import os
from pathlib import Path
import signal
import socket
import sys
import threading
import time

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


class _StopRequest:
    """A SIGTERM/SIGINT stop request whose Python handler takes no ``threading`` lock.

    CPython runs a signal handler on the main thread between two bytecodes, also while that thread is inside
    ``Event.wait()`` holding the Event's own non-reentrant lock; an ``Event.set()`` there waits for itself for
    ever. So the handler stores a flag and sends one byte on a non-blocking socket. A small thread reads the
    byte and sets the Event, where waiting for its lock is safe.

    ``signal.set_wakeup_fd`` also points at that socket when nobody else holds it, so a signal the system
    delivers to another thread wakes the wait too. A wakeup fd already in use stays with its owner.
    The reader is a ``_thread`` thread: ``threading.Thread`` waits on an Event of its own to start.

    ``__exit__`` does not run when ``__enter__`` raises, and until the SIGINT handler is in place a Ctrl-C can
    raise ``KeyboardInterrupt`` after any call in there. So each step is noted on ``self`` before it is taken,
    and ``__enter__`` undoes the noted ones itself. The SIGINT handler is the last step: past it no Ctrl-C raises.
    """
    POLL_S = 0.25  # without the socket or its thread, one wait lasts at most this long and the flag is read again
    JOIN_S = 5.0  # the reader ends at once when its socket does; a teardown never waits longer than this for it

    def __init__(self, stopped):
        self.requested = False
        self._stopped = stopped
        self._reader = self._writer = self._ended = None
        self._watching = False  # the reader thread may be running
        self._wakeup_fd = None  # our fd, while it may be the one in place
        self._earlier = []  # the one wakeup fd that was in place before ours
        self._handlers = {}  # number: the handler before ours

    def handler(self, *_):
        self.requested = True
        writer = self._writer
        if writer is not None:
            try:
                writer.send(b'\0')
            except OSError:
                pass  # full (a wakeup is already queued) or closed; the flag is set either way

    def wait(self, seconds):
        """True once a stop was requested, False after ``seconds`` without one."""
        if self._writer is not None:
            return self.requested or self._stopped.wait(seconds) or self.requested
        deadline = time.monotonic() + seconds
        while not self.requested:
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            self._stopped.wait(min(left, self.POLL_S))
        return True

    def _watch(self, reader, ended, stop_bytes):
        try:
            while data := reader.recv(64):
                if not stop_bytes.isdisjoint(data):  # the wakeup fd reports every handled signal, by number
                    self._stopped.set()
        except OSError:
            pass
        finally:
            self._watching = False
            ended.release()

    def __enter__(self):
        try:
            self._set_up()  # one call: 3.14 leaves the branch instructions of a try block out of its handler
        except BaseException:
            self._cleanup()
            raise
        return self

    def __exit__(self, *_):
        self._cleanup()

    def _set_up(self):
        if self._open_sockets():
            self._take_wakeup_fd()
        for number in (signal.SIGTERM, signal.SIGINT):
            self._handlers[number] = signal.getsignal(number)  # stands when an interrupt hides the answer below
            self._handlers[number] = signal.signal(number, self.handler)

    def _open_sockets(self):
        """The socket pair and its reader thread; False when this host gives no pair or no thread."""
        try:
            self._reader, self._writer = socket.socketpair()  # not a pipe: Windows takes only a socket as wakeup fd
        except OSError:
            return False
        self._reader.setblocking(True)
        self._writer.setblocking(False)
        self._ended = _thread.allocate_lock()
        self._ended.acquire()
        args = (self._reader, self._ended, frozenset((0, signal.SIGTERM, signal.SIGINT)))
        self._watching = True  # before the start: an interrupt right after it would lose the news
        try:
            _thread.start_new_thread(self._watch, args)
        except RuntimeError:  # no thread to be had
            self._watching = False
            self._close_sockets()
            return False
        return True

    def _take_wakeup_fd(self):
        ours = self._writer.fileno()
        take = functools.partial(signal.set_wakeup_fd, warn_on_full_buffer=False)
        self._wakeup_fd = ours
        try:
            # extend(map()) stores the answer inside one C call. With a plain assignment, an interrupt between
            # the call and the store would lose the earlier fd, and nothing else in Python can tell it.
            self._earlier.extend(map(take, (ours,)))
        except (ValueError, OSError):  # not the main thread
            self._wakeup_fd = None
            return
        earlier, = self._earlier
        if earlier != -1:
            try:
                signal.set_wakeup_fd(earlier)
                self._wakeup_fd = None
            except (ValueError, OSError):
                self._earlier[:] = [-1]  # the earlier fd is closed, so nobody reads it; ours is still in place

    def _cleanup(self):
        try:
            self._undo()
        finally:
            self._undo()  # does only what an interrupt cut short: the SIGINT handler goes first, so one can come

    def _undo(self):
        """Undo the noted steps, the last one first. A step that fails does not keep the others from running."""
        try:
            for number, previous in reversed(self._handlers.items()):
                if previous is not None and signal.getsignal(number) != previous:  # None: not set from Python
                    signal.signal(number, previous)
        finally:
            try:
                self._release_wakeup_fd()
            finally:
                self._close_sockets()

    def _release_wakeup_fd(self):
        if self._wakeup_fd is None:
            return
        if not self._earlier:  # set_wakeup_fd itself was cut short: whose fd is in place is not known
            found = signal.set_wakeup_fd(-1)
            self._earlier.append(-1 if found == self._wakeup_fd else found)
        try:
            signal.set_wakeup_fd(self._earlier[0])
        except (ValueError, OSError):  # closed since
            signal.set_wakeup_fd(-1)
        self._wakeup_fd = None

    def _close_sockets(self):
        """End the reader thread and close both sockets. A socket error here is of no use to anyone."""
        if self._writer is not None:
            with contextlib.suppress(OSError):
                self._writer.shutdown(socket.SHUT_RDWR)  # ends the thread's read
            with contextlib.suppress(OSError):
                self._writer.close()  # so does this, when the shutdown was refused
        if self._watching:
            self._ended.acquire(timeout=self.JOIN_S)
        if self._reader is not None:
            with contextlib.suppress(OSError):
                self._reader.close()
        self._reader = self._writer = None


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
        stop = stack.enter_context(_StopRequest(stopped))  # first, so its handlers are in place until the end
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
            while not stop.wait(sweep_seconds):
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
