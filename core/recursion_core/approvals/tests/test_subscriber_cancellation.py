import asyncio
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock

from recursion_core.approvals.queue import ApprovalQueue


class SubscriberCancellation(unittest.TestCase):
    def test_later_subscriber_receives_answer(self):
        q = ApprovalQueue()
        seen = Mock()
        q.subscribe_answered(Mock(side_effect=asyncio.CancelledError))
        q.subscribe_answered(seen)
        record = {"approval_id": "apr-a", "state": "expired"}
        with self.assertLogs("recursion_core.approvals.queue", "ERROR"):
            q._resolved(record, None)
        seen.assert_called_once_with(record, None)

    def test_keyboard_interrupt_and_system_exit_propagate(self):
        for exc_cls in (KeyboardInterrupt, SystemExit):
            with self.subTest(exc=exc_cls.__name__):
                q = ApprovalQueue()
                seen = Mock()
                q.subscribe_answered(Mock(side_effect=exc_cls))
                q.subscribe_answered(seen)
                with self.assertRaises(exc_cls):
                    q._resolved({"approval_id": "apr-a", "state": "expired"}, None)
                seen.assert_not_called()

    def test_queue_module_does_not_eagerly_import_asyncio(self):
        flags = ["-X", "gil=0"] if getattr(sys, "_is_gil_enabled", lambda: True)() is False else []
        code = "import sys, recursion_core.approvals.queue; assert 'asyncio' not in sys.modules"
        run = subprocess.run(
            [sys.executable, "-E", "-B", "-S", *flags, "-c", code],
            cwd=Path(__file__).resolve().parents[3],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
