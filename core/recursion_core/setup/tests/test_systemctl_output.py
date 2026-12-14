import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

from recursion_core.setup import up


class SystemctlOutput(unittest.TestCase):
    def test_binary_stderr_is_ignored(self):
        run = subprocess.run

        def emit(argv, **kwargs):
            if kwargs.get("text"):
                kwargs.setdefault("encoding", "utf-8")
            code = "import sys; sys.stderr.buffer.write(b'\\xff'); sys.exit(3)"
            return run([sys.executable, "-I", "-B", "-c", code], **kwargs)

        with patch.object(subprocess, "run", emit), patch.object(threading, "excepthook") as errors:
            self.assertEqual(up.run_systemctl(up.RELOAD), 3)
        errors.assert_not_called()
