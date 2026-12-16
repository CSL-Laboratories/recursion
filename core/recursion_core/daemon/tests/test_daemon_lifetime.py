"""Check startup and helper lifetimes without running services."""

import io
import unittest
from unittest.mock import Mock, patch

from recursion_core.daemon import __main__ as entry
from recursion_core.daemon import evidence_standin_engine as engine


class DaemonLifetimeTests(unittest.TestCase):
    def test_handlers_after_lock_failure(self):
        signals = Mock(SIGTERM=15, SIGINT=2)
        original = {15: object(), 2: object()}
        handlers = original.copy()

        def install(number, handler):
            previous, handlers[number] = handlers[number], handler
            return previous

        signals.signal.side_effect = install
        platform = Mock()
        platform.return_value.runtime_dir.return_value = '.'
        lock = Mock()
        lock.return_value.__enter__ = Mock(side_effect=BlockingIOError)
        lock.return_value.__exit__ = Mock(return_value=False)
        with patch.multiple(entry, signal=signals, logging=Mock(), require_posix=Mock(),
                            require_free_threaded=Mock(), refuse_engine_user=Mock(),
                            check_operator_linger=Mock(), getpass=Mock(), select=platform,
                            state_dir=Mock(), UserLock=lock):
            with self.assertRaises(BlockingIOError):
                entry.main()
        self.assertEqual(handlers, original)

    def test_helper_reaped_after_output_error(self):
        def write(**fields):
            if fields.get('subtype') == 'stand_in_helper':
                raise BrokenPipeError()

        message = '{"message":{"content":[{"text":"ticks=0"}]}}\n'
        with patch.object(engine, 'signal'), patch.object(engine, 'emit', write), \
                patch.object(engine.sys, 'stdin', io.StringIO(message)), \
                patch.object(engine.subprocess, 'Popen') as spawn:
            with self.assertRaises(BrokenPipeError):
                engine.main()
        spawn.return_value.kill.assert_called_once_with()
        spawn.return_value.wait.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
