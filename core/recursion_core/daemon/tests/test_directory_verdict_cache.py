import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from recursion_core.daemon import plugins


class VerdictTest(unittest.TestCase):
    def test_first_unlock_publishes_verdict(self):
        host = object.__new__(plugins.PluginHost)
        host._install_dir = None
        host._judged, host._ways, host._refused_dirs = {}, {}, {}
        lock = threading.Lock()

        class Handoff:
            def __enter__(self):
                lock.acquire()

            def __exit__(self, *exc):
                lock.release()
                host._dirs_lock = lock
                pool.submit(host._directory_refusal, "p").result(timeout=3)

        host._dirs_lock = Handoff()
        with patch.object(plugins, "plugin_directory_verdict", return_value=None) as probe:
            with ThreadPoolExecutor(1) as pool:
                host._directory_refusal("p")
            probe.assert_called_once()
