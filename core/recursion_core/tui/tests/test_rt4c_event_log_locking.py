"""RT4-C tests for EventLog lock safety under concurrent appends and atomic LogReader cursor advance."""

from __future__ import annotations

import threading
import unittest
from unittest import mock

from recursion_core.tui import term
from recursion_core.tui.events import EventLog
from recursion_core.tui.tests.test_event_log import new_app


class EventLogLockingTests(unittest.TestCase):
    def test_iteration_under_concurrent_appends_never_raises(self) -> None:
        log = EventLog(cap=200)
        errors: list[BaseException] = []
        done = threading.Event()
        per_writer = 10000

        def writer(wid: int) -> None:
            try:
                for i in range(per_writer):
                    log.append(i, "output", "engine", "live", f"w{wid}-{i}", "", "runs")
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(w,)) for w in range(2)]
        for t in threads:
            t.start()
        try:
            while any(t.is_alive() for t in threads):
                _ = log.since(0)
                _ = log.latest("output")
                _ = list(log)
                _ = len(log)
            done.set()
        except BaseException as exc:
            errors.append(exc)
        finally:
            for t in threads:
                t.join(timeout=30)
        self.assertTrue(done.is_set())
        self.assertEqual(errors, [])
        self.assertEqual(log.last_seq, 2 * per_writer)

    def test_log_reader_never_skips_an_event_appended_during_its_read(self) -> None:
        app, _api, _clock = new_app()
        reader = term.LogReader(app)
        app.log.append(1, "notice", "recursion", "live", "first-line", "first-line", "runs")
        first_batch = reader.new_lines()
        self.assertIn("first-line", first_batch)

        app.log.append(2, "notice", "recursion", "live", "second-line", "second-line", "runs")
        injected = False
        has_cursor = hasattr(EventLog, "since_cursor")
        attr = "since_cursor" if has_cursor else "since"
        real_method = getattr(EventLog, attr)

        def racing(self_log, seq):
            nonlocal injected
            res = real_method(self_log, seq)
            if not injected:
                injected = True
                # Event lands after the reader's snapshot, before LogReader stores self.seq.
                self_log.append(3, "notice", "recursion", "live", "racing-event", "racing-event", "runs")
            return res

        with mock.patch.object(EventLog, attr, racing):
            batch_a = reader.new_lines()
        self.assertIn("second-line", batch_a)
        batch_b = reader.new_lines()
        self.assertIn("racing-event", batch_b)


if __name__ == "__main__":
    unittest.main()
