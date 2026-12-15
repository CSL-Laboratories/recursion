"""Shared fixture of the turn-log tests: a temporary folder whose cleanup first proves nothing under it is open.

The fixture registers ``tmp.cleanup`` BEFORE ``log.close``, so unittest's last-in-first-out cleanups close the
log first and remove the folder after. ``CheckedTmp.cleanup`` looks before it removes: a turn log still open,
a tracked connection under the folder still open, a ``-wal`` or ``-shm`` file left beside a log, or a log file
that cannot be renamed (Windows refuses while any handle is open) is a test failure. It then closes what was
left open and removes the folder, so the failure is reported as an assertion, never as a removal error.
"""

from __future__ import annotations

import base64
import hashlib
import os
import tempfile

from recursion_core.events import turnlog as T


def outcome(fn):
    """('ok', value), ('refused', reason) or ('raised', 'Type: text'), so a test asserts on any result
    outside every exception handler."""
    try:
        return 'ok', fn()
    except T.TurnLogRefusal as exc:
        return 'refused', exc.reason
    except Exception as exc:                  # noqa: BLE001 - reported to the assertion as text
        return 'raised', f'{type(exc).__name__}: {exc}'


def big_text(size: int, seed: str = 'turnlog') -> str:
    """``size`` ASCII characters that zlib cannot shrink much (base64 of a SHA-256 stream)."""
    out = bytearray()
    block = seed.encode('ascii')
    while len(out) * 4 // 3 < size + 64:
        block = hashlib.sha256(block).digest()
        out += block
    return base64.b64encode(bytes(out)).decode('ascii')[:size]


def turn(turn_id: str, kind: str = 'turn', **payload) -> dict:
    return {'turn_id': turn_id, 'kind': kind, 'payload': payload}


def _under(path: str, folder: str) -> bool:
    folder = os.path.abspath(folder)
    return os.path.abspath(path).startswith(folder + os.sep)


def inspect(folder: str, logs) -> list:
    """What is still held under ``folder``: the problems, as text; changes nothing that is not restored."""
    problems = []
    for log in logs:
        if not log._closed:
            problems.append(f'turn log still open: {os.path.basename(log.path)}')
    with T._OPEN_LOCK:
        held = [handle for handle in T._OPEN if _under(handle.path, folder)]
    if held:
        problems.append(f'{len(held)} tracked connection(s) still open')
    for log in logs:
        for suffix in ('-wal', '-shm'):
            if os.path.exists(log.path + suffix):
                problems.append(f'{os.path.basename(log.path)}{suffix} left behind')
        if os.path.exists(log.path):
            moved = log.path + '.moved'
            try:
                os.replace(log.path, moved)
            except OSError as exc:
                problems.append(f'rename refused: {type(exc).__name__}')
            else:
                os.replace(moved, log.path)
    return problems


def rescue(folder: str, logs) -> None:
    """Close whatever is still open under ``folder`` (after a failure was recorded)."""
    for log in logs:
        log.close()
    with T._OPEN_LOCK:
        held = [handle for handle in T._OPEN if _under(handle.path, folder)]
    for handle in held:
        handle.close()


class CheckedTmp:
    def __init__(self, case) -> None:
        self._case = case
        self._tmp = tempfile.TemporaryDirectory(prefix='turnlog-')
        self.name = self._tmp.name
        self.logs: list = []

    def cleanup(self) -> None:
        problems = inspect(self.name, self.logs)
        rescue(self.name, self.logs)
        self._tmp.cleanup()
        if problems:
            self._case.fail('open before cleanup: ' + '; '.join(problems))


def new_tmp(case) -> CheckedTmp:
    tmp = CheckedTmp(case)
    case.addCleanup(tmp.cleanup)
    return tmp


def open_log(case, name: str = 'log.db', **options):
    """A turn log in a checked temporary folder; returns (log, tmp)."""
    tmp = CheckedTmp(case)
    try:
        log = T.TurnLog(os.path.join(tmp.name, name), **options)
    except BaseException:
        tmp.cleanup()
        raise
    tmp.logs.append(log)
    case.addCleanup(tmp.cleanup)
    case.addCleanup(log.close)
    return log, tmp


def reopen(case, tmp: CheckedTmp, name: str = 'log.db', **options):
    """Another turn log in ``tmp`` (its folder's cleanup is registered already, so this log closes first)."""
    log = T.TurnLog(os.path.join(tmp.name, name), **options)
    tmp.logs.append(log)
    case.addCleanup(log.close)
    return log


def reader(path: str):
    """A tracked connection that only reads (``query_only``). It is not ``mode=ro``: a read-only connection
    that is the last one on a WAL file cannot remove the ``-wal`` and ``-shm`` files when it closes, so a
    check made after the log closed would itself leave them behind."""
    handle = T._open_conn(path)
    try:
        handle.execute('PRAGMA query_only=ON')
    except BaseException:
        handle.close()
        raise
    return handle


def count(path: str, sql: str, params=()):
    """One value read on a tracked connection of its own, closed in this thread."""
    reader_handle = reader(path)
    try:
        return reader_handle.execute(sql, params).fetchall()[0][0]
    finally:
        reader_handle.close()


def write_raw(path: str, sql: str, params=()) -> None:
    """One statement on a tracked read-write connection of its own (a stand-in for damage from outside)."""
    writer = T._open_conn(path)
    try:
        writer.execute(sql, params)
    finally:
        writer.close()
