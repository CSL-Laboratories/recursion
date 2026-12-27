"""Thread-safe daemon run observer registry and unit-file probe helpers."""

from __future__ import annotations

import os
import stat
import threading
from collections.abc import Mapping
from pathlib import Path

from recursion_core.control._lazy_log import lazy_logger
log = lazy_logger(__name__)

# The installer's unit is a short regular file. A larger file at that name is not treated as one.
_UNIT_MARKER_MAX = 16384


class RunObserverRegistry:
    """Thread-safe registry of non-throwing run-lifecycle observers on DaemonControl."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._observers: list = []
        self._version = 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._observers)

    def _snapshot(self) -> tuple[tuple, int]:
        # Assign the new snapshot in the caller, so even a retry drops old
        # references (and may run destructors) only after releasing the lock.
        with self._lock:
            return tuple(self._observers), self._version

    def add(self, observer) -> None:
        while True:
            observers, version = self._snapshot()
            present = observer in observers
            with self._lock:
                if self._version != version:
                    continue
                if not present:
                    self._observers.append(observer)
                    self._version += 1
                return

    def remove(self, observer) -> None:
        while True:
            observers, version = self._snapshot()
            remaining = [item for item in observers if item != observer]
            with self._lock:
                if self._version != version:
                    continue
                if len(remaining) != len(observers):
                    self._observers = remaining
                    self._version += 1
                return

    def notify(self, method: str, params, answer) -> None:
        with self._lock:
            observers = tuple(self._observers)
        for observer in observers:
            try:
                observer(method, params, answer)
            except Exception:  # noqa: BLE001 - an observer failure never breaks control replies
                log.exception('run observer failed on %s', method)


def observe_run_record(control, record, *, full: bool = True) -> dict | None:
    """Return a copy of a control run record enriched with DaemonControl's live observation."""

    if not isinstance(record, Mapping):
        return None
    copy_rec = dict(record)
    observe = getattr(control, '_observe', None) if control is not None else None
    if callable(observe):
        try:
            observe(copy_rec, full=full)
        except Exception:  # noqa: BLE001 - observation errors never break reads
            log.debug('daemon run observation failed', exc_info=True)
    return copy_rec


def _candidate_homes(environ):
    """Deduplicated absolute home paths: the password-database account home (systemd %h) and HOME."""

    env = os.environ if environ is None else environ
    raw = []
    if hasattr(os, 'geteuid'):
        try:
            import pwd
            pw_dir = pwd.getpwuid(os.geteuid()).pw_dir
            if pw_dir:
                raw.append(pw_dir)
        except (ImportError, KeyError, OSError):
            pass
    env_home = env.get('HOME')
    if env_home:
        raw.append(env_home)
    elif not raw:
        raw.append(str(Path.home()))
    candidates = []
    seen = set()
    for entry in raw:
        path = Path(entry)
        if not path.is_absolute():
            continue
        real = os.path.realpath(str(path))
        if real in seen:
            continue
        seen.add(real)
        candidates.append(path)
    return candidates


def _unit_bytes(path):
    """The bytes of a regular file of at most ``_UNIT_MARKER_MAX`` bytes, opened with ``O_NOFOLLOW``; None
    for anything else (a symlink, a larger file, an error)."""
    nofollow = getattr(os, 'O_NOFOLLOW', None)
    if nofollow is None:
        return None
    try:
        fd = os.open(path, os.O_RDONLY | nofollow | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _UNIT_MARKER_MAX or info.st_size < 0:
            return None
        data = os.read(fd, _UNIT_MARKER_MAX + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    return data if len(data) <= _UNIT_MARKER_MAX else None


def _installed_profile_store_refusal(state_dir, environ=None):
    """One line when an installed profile is missing the breaker store, the revocation store or the authority ledger.

    Installed means a user unit ``<home>/.config/systemd/user/recursion-daemon.service`` under
    either the password-database account home (systemd ``%h``) or ``HOME`` is a regular file whose
    first line is the installer's marker, and ``daemon_install.unit.state_elsewhere`` confirms that
    unit names ``state_dir`` (uniformly for both default and chosen state folders). This prevents a
    drop-in overriding ``HOME`` from bypassing missing-store refusal and keeps a custom-state unit
    from marking the default folder as installed. The unit is opened with ``O_NOFOLLOW``. A symlink,
    an unreadable file, a file larger than ``_UNIT_MARKER_MAX`` or any other first line is not an
    installed profile, and the caller creates a missing breaker store as it always has. A store that
    is present, including as a symlink, is not missing.
    """

    from recursion_core.daemon.breaker import store_path
    from recursion_core.daemon.plugins import LEDGER_FILE, REVOCATION_FILE
    from recursion_core.daemon_install.layout import STATE_FOLDER
    from recursion_core.daemon_install.unit import MARKER, UNIT_NAME, state_elsewhere

    state = Path(state_dir)
    if state.name != STATE_FOLDER:
        return None
    marker_bytes = MARKER.encode()
    installed = False
    for candidate_home in _candidate_homes(environ):
        unit = candidate_home / '.config' / 'systemd' / 'user' / UNIT_NAME
        data = _unit_bytes(unit)
        if (data is not None
                and data.split(b'\n', 1)[0] == marker_bytes
                and state_elsewhere(data, str(candidate_home), str(state.parent)) is None):
            installed = True
            break
    if not installed:
        return None
    breaker = store_path(state)
    ledger = breaker.parent / LEDGER_FILE
    revocation = breaker.parent / REVOCATION_FILE
    missing = []
    tails = []
    if not os.path.lexists(breaker):
        missing.append(f'the breaker store is missing ({breaker})')
        tails.append('`recursiond install` creates the breaker store')
    if not os.path.lexists(revocation):
        missing.append(f'the revocation store is missing ({revocation})')
        tails.append('`recursiond install` creates the revocation store')
    if not os.path.lexists(ledger):
        missing.append(f'the authority ledger is missing ({ledger})')
        tails.append('the ledger needs the anchor key, which recursiond install makes')
    if not missing:
        return None
    return (f"recursion daemon refused to start: {' and '.join(missing)}. "
            f"An installed profile does not create them. {' and '.join(tails)}.")
