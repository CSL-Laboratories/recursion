"""W4c-2: an EventStore opened with a relative path keeps reading the same database after os.chdir().

Reader connections are opened lazily per thread on first read. Capturing the canonical absolute path at open time
ensures a later directory change or parent symlink move never directs a new reader thread at another directory's
database or fails with a missing file error.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from unittest import skipIf
from pathlib import Path

from recursion_core.events import db as D

BOUND_S = 30.0
READ_EVENTS = 'SELECT event FROM event_log ORDER BY position'


def event(origin: str) -> dict:
    return {'session_id': 'run:w4c2-chdir', 'run_id': 'w4c2-chdir', 'turn_id': None, 'type': 'stop.requested',
            'source': 'core', 'trust': 'trusted', 'payload': {'origin': origin}}


def on_thread(fn):
    out: dict = {}

    def run():
        try:
            out['value'] = fn()
        except BaseException as exc:  # noqa: BLE001 - raised again on the caller's thread
            out['error'] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(BOUND_S)
    if thread.is_alive():
        raise AssertionError('the reader thread did not end')
    if 'error' in out:
        raise out['error']
    return out['value']


@skipIf(D.fcntl is None, 'EventStore requires POSIX flock')
class ReaderPathAfterChdirTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old_cwd = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory(prefix='w4c2-chdir-')
        self.addCleanup(self._restore_cwd_and_clean)
        self.root = Path(self._tmp.name)

    def _restore_cwd_and_clean(self) -> None:
        os.chdir(self._old_cwd)
        self._tmp.cleanup()

    def test_reader_thread_after_chdir_reads_original_store_not_other_dir_store(self) -> None:
        dir_a = self.root / 'a'
        dir_b = self.root / 'b'
        dir_a.mkdir()
        dir_b.mkdir()

        store_b = D.EventStore(dir_b / 'events.db')
        try:
            with store_b.transaction() as tx:
                tx.append(event('b'))
        finally:
            store_b.close()

        os.chdir(dir_a)
        store_a = D.EventStore('events.db')
        try:
            with store_a.transaction() as tx:
                tx.append(event('a'))
            os.chdir(dir_b)
            rows = on_thread(lambda: store_a.read(READ_EVENTS))
            self.assertEqual([json.loads(r[0])['payload'] for r in rows], [{'origin': 'a'}])
        finally:
            store_a.close()

    def test_reader_thread_after_chdir_succeeds_when_new_cwd_has_no_db(self) -> None:
        dir_a = self.root / 'a'
        dir_b = self.root / 'b'
        dir_a.mkdir()
        dir_b.mkdir()

        os.chdir(dir_a)
        store_a = D.EventStore('events.db')
        try:
            with store_a.transaction() as tx:
                tx.append(event('a_only'))
            os.chdir(dir_b)
            self.assertFalse((dir_b / 'events.db').exists())
            rows = on_thread(lambda: store_a.read(READ_EVENTS))
            self.assertEqual([json.loads(r[0])['payload'] for r in rows], [{'origin': 'a_only'}])
        finally:
            store_a.close()

    def test_reader_thread_survives_parent_symlink_repoint_after_init(self) -> None:
        real_a = self.root / 'real_a'
        real_b = self.root / 'real_b'
        real_a.mkdir()
        real_b.mkdir()

        store_b = D.EventStore(real_b / 'events.db')
        try:
            with store_b.transaction() as tx:
                tx.append(event('real_b'))
        finally:
            store_b.close()

        link = self.root / 'cur'
        link.symlink_to(real_a)
        store_a = D.EventStore(link / 'events.db')
        try:
            with store_a.transaction() as tx:
                tx.append(event('real_a'))
            tmp_link = self.root / 'cur_next'
            tmp_link.symlink_to(real_b)
            os.replace(tmp_link, link)
            rows = on_thread(lambda: store_a.read(READ_EVENTS))
            self.assertEqual([json.loads(r[0])['payload'] for r in rows], [{'origin': 'real_a'}])
        finally:
            store_a.close()



from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == '__main__':
    unittest.main()
