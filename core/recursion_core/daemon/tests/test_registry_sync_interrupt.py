import threading
import unittest
from unittest.mock import MagicMock, patch

from recursion_core import daemon


class SyncTest(unittest.TestCase):
    def test_next_read_retries_sync(self):
        reg = object.__new__(daemon.Registry)
        reg.lock = threading.RLock()
        reg.closed, reg._dir_durable = False, True
        reg.directory, reg.db = ".", MagicMock()
        reg._open_temp = lambda: ("tmp", MagicMock())
        reg._require_intact = reg._publish = lambda arg: None
        reg._checkpoint_and_drop_journals = lambda: None
        with patch.object(daemon, "_sync_directory", side_effect=[KeyboardInterrupt, None]) as sync:
            with self.assertRaises(KeyboardInterrupt):
                with reg._write():
                    pass
            reg.all()
            self.assertEqual(sync.call_count, 2)
