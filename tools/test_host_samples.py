import io
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tools import host_measure as host


class HostSamples(unittest.TestCase):
    def test_memory_survives_non_utf8_process_name(self):
        def status(path, mode, **kwargs):
            raw = b"Name:\tapp\xff\nVmRSS:\t40 kB\nVmHWM:\t60 kB\n"
            return io.TextIOWrapper(io.BytesIO(raw), **kwargs)

        with patch.object(Path, "open", status):
            self.assertEqual(host.read_memory(7, Path("proc")), (40, 60))

    def test_queued_line_after_deadline_is_late(self):
        child = Mock(stdout=io.BytesIO())
        output = Mock()
        output.read1.side_effect = [b"ready\n", b""]

        class Reader(threading.Thread):
            def start(self):
                super().start()
                self.join(5)

        with (
            patch.object(host, "platform_supported", return_value=True),
            patch.object(host, "start_host", return_value=child),
            patch.object(host, "stop_host") as stop,
            patch.object(host, "PipeOutput", return_value=output),
            patch.object(host.threading, "Thread", Reader),
            patch.object(host, "time") as clock,
            patch.object(host, "read_memory", return_value=(40, 60)),
        ):
            clock.monotonic.side_effect = [0, 2, 2]
            result = host.measure_once(["app"], proc_root=".", ready_timeout_s=1)
        stop.assert_called_once_with(child)
        with self.assertRaises(ValueError):
            child.stdout.read()
        self.assertEqual(result, (None, None, None, "no ready line within 1 seconds"))
