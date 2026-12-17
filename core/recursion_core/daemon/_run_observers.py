"""Thread-safe daemon run observer registry and unit-file probe helpers."""

from __future__ import annotations

import logging
import os
import stat
import threading
from collections.abc import Mapping
from pathlib import Path

log = logging.getLogger(__name__)

# The installer's unit is a short regular file. A larger file at that name is not treated as one.
_UNIT_MARKER_MAX = 16384


class RunObserverRegistry:
    """Thread-safe registry of non-throwing run-lifecycle observers on DaemonControl."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._observers: list = []

    def __len__(self) -> int:
        with self._lock:
            return len(self._observers)

    def add(self, observer) -> None:
        with self._lock:
            if observer not in self._observers:
                self._observers.append(observer)

    def remove(self, observer) -> None:
        with self._lock:
            self._observers = [item for item in self._observers if item != observer]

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
