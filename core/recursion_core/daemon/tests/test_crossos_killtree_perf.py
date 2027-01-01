"""Bounded scans and ordered process-tree cleanup with no live OS handles."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.control.registry import EMPTY, UNKNOWN
from recursion_core.daemon import _crossos_killtree as kt


class _CountedRuns(dict):
    visits = 0

    def count(self, rows):
        for row in rows:
            self.visits += 1
            yield row

    def __iter__(self):
        return self.count(super().__iter__())

    def items(self):
        return self.count(super().items())

    def values(self):
        return self.count(super().values())


class KillTreeWorkTests(unittest.TestCase):
    def test_adopted_leader_falls_back_only_for_suppressed_os_errors(self):
        entry = kt.TrackedRun("r", "g", pgid=51, create_time="old", adopted_posix=True)
        mixed = ExceptionGroup("lookup", [ProcessLookupError(), ValueError("invalid identity")])
        with (patch.object(kt, "read_process_create_time", return_value="old"),
              patch.object(kt, "read_process_zombie_create_time", return_value=None) as zombie,
              patch.object(kt.os, "getpgid", create=True, side_effect=[ProcessLookupError(), mixed])):
            self.assertEqual(kt._adopted_posix_matches(entry), (False, True))
            with self.assertRaises(ExceptionGroup) as raised:
                kt._adopted_posix_matches(entry)
        self.assertEqual(raised.exception.exceptions, mixed.exceptions[1:])
        self.assertIs(raised.exception.__context__, mixed)
        zombie.assert_called_once_with(51)

    def test_poll_suppresses_plain_errors_and_whole_exception_groups(self):
        tree = kt.CrossOSKillTree()
        for name in ("bad", "group", "good"):
            tree.register(kt.TrackedRun(name, name))
        group = ExceptionGroup("poll", [OSError(), ValueError()])
        mixed = BaseExceptionGroup("interrupted", [group, KeyboardInterrupt()])
        with (patch.object(group, "split", wraps=group.split) as split,
              patch.object(tree, "poll_entry_exit", side_effect=[RuntimeError(), group, (True, 7), mixed])):
            self.assertEqual(tree.poll_all_natural_exits(), [("good", "good", 7)])
            split.assert_not_called()
            with self.assertRaises(BaseExceptionGroup) as raised:
                tree.poll_all_natural_exits()
        self.assertEqual(raised.exception.exceptions, mixed.exceptions[1:])
        self.assertIs(raised.exception.__context__, mixed)

    def test_full_registry_stops_at_first_reusable_slot_after_pruning(self):
        tree = kt.CrossOSKillTree()
        size = 512
        for i in range(size):
            tree.register(kt.TrackedRun(str(i), str(i), confirmed_empty=i != 0, is_alive_fn=lambda: True))
        tree._runs = _CountedRuns(tree._runs)
        with patch.object(kt, "_MAX_TRACKED_RUNS", size):
            tree.register(kt.TrackedRun("new", "new"))
        self.assertLessEqual(tree._runs.visits, size + 2)
        self.assertEqual(len(tree._runs), size)
        self.assertIn("0", tree._runs)
        self.assertNotIn("1", tree._runs)
        self.assertIn("2", tree._runs)
        self.assertTrue(tree.is_retired_cgroup("1", "new"))
        with self.assertRaisesRegex(ValueError, "^duplicate_cgroup:1$"):
            tree.register(kt.TrackedRun("new", "1"))

    def test_reduced_limit_evicts_only_as_many_completed_runs_as_needed(self):
        tree = kt.CrossOSKillTree()
        for name in "abcde":
            tree.register(kt.TrackedRun(name, name, confirmed_empty=name != "b"))
        with patch.object(kt, "_MAX_TRACKED_RUNS", 3):
            tree.register(kt.TrackedRun("f", "f"))
        self.assertEqual(list(tree._runs), ["b", "e", "f"])

    def test_large_handle_set_reads_late_leader_once_even_with_an_active_member(self):
        handles = list(range(1, 1025))
        entry = kt.TrackedRun("r", "g", job_handle=5000, adopted_win32_handles=handles,
                              adopted_leader_handle=handles[-1])
        calls = []

        def query(h):
            calls.append(h)
            if h == 1:
                return True, None
            return (False, 259) if h == 1024 else (None, None)

        def job(h):
            calls.append(h)
            return None

        with patch.object(kt, "win32_handle_exit_code", query), patch.object(kt, "_win32_job_active_processes", job):
            self.assertIsNone(kt._win32_or_cb_alive(entry))
        self.assertEqual(calls, [*handles, 5000])
        self.assertEqual(entry.exit_code, 259)

    def test_last_still_live_failure_wins_after_attempting_remaining_handles(self):
        entry = kt.TrackedRun("r", "g", job_handle=10, crash_unverified_tree=True,
                              adopted_win32_handles=[11, 12, 13, 14, 15])
        calls, attempted = [], []

        def query(h):
            calls.append(("probe", h))
            if h == 12 or (h == 14 and h in attempted):
                return False, 0
            return None, None

        def terminate(h, status):
            calls.append(("end", h, status))
            attempted.append(h)
            return h == 15

        def error():
            calls.append(("error", attempted[-1]))
            return attempted[-1]

        apis = SimpleNamespace(TerminateProcess=terminate), None, SimpleNamespace(get_last_error=error)
        with (
            patch.object(kt, "_win32_apis", lambda: apis),
            patch.object(kt, "terminate_win32_job", lambda h: calls.append(("job", h))),
            patch.object(kt, "win32_handle_exit_code", query),
            self.assertRaises(OSError) as raised,
        ):
            kt._terminate_tree(entry, force=True)
        self.assertEqual(raised.exception.args, (13, "TerminateProcess failed"))
        self.assertEqual(calls, [
            ("job", 10), ("probe", 11), ("end", 11, 1), ("error", 11), ("probe", 11),
            ("probe", 12), ("probe", 13), ("end", 13, 1), ("error", 13), ("probe", 13),
            ("probe", 14), ("end", 14, 1), ("error", 14), ("probe", 14), ("probe", 15), ("end", 15, 1),
        ])

    def test_shutdown_and_finalization_close_a_stable_snapshot_once(self):
        for shutdown in (True, False):
            with self.subTest(shutdown=shutdown):
                tree, proc, handles, closed = kt.CrossOSKillTree(), object(), [11, 0, 12], []
                entry = kt.TrackedRun("r", "g", process=proc, job_handle=10, adopted_win32_handles=handles,
                                      adopted_leader_handle=11, on_exit=lambda: closed.append("exit"))
                tree.register(entry)

                def close(h):
                    self.assertIsNone(entry.job_handle)
                    self.assertIsNone(entry.adopted_leader_handle)
                    self.assertEqual(entry.adopted_win32_handles, [])
                    handles[:] = [99]
                    closed.append(h)

                with patch.object(kt, "close_win32_job", close):
                    if shutdown:
                        tree.close()
                    else:
                        tree._finalize_empty(entry)
                    tree.close()
                self.assertIs(entry.process, proc if shutdown else None)
                self.assertEqual(closed, [10, 11, 12] if shutdown else [10, 11, 12, "exit"])

    def test_stop_rechecks_leader_before_signalling_and_reaps_before_group_probe(self):
        for pending in (True, False):
            with self.subTest(pending=pending):
                tree, calls = kt.CrossOSKillTree(), []
                entry = kt.TrackedRun("r", "g", pgid=51, adopted_posix=True, create_time="old",
                                      stop_requested=True, stop_verified_group=True)
                tree.register(entry)

                def record(name, result):
                    def check(*args):
                        calls.append(name)
                        return result
                    return check

                with (
                    patch.object(kt, "_adopted_posix_matches", record("identity", (False, True))),
                    patch.object(kt, "_adopted_posix_can_signal_descendants", record("members", True)),
                    patch.object(kt, "_posix_killpg", record("kill", True)),
                    patch.object(kt, "_reap_own_posix_zombie", record("reap", False)),
                    patch.object(kt, "_posix_pgroup_alive", record("alive", False)),
                ):
                    if pending:
                        self.assertEqual(tree.poll_pending_stop("g"), (True, None))
                    else:
                        self.assertEqual(tree.confirm("g", 0), EMPTY)
                expected = ["identity", "members", "kill", "reap", "alive"]
                self.assertEqual(calls, expected if pending else [*expected, "reap"])

    def test_owned_leader_stays_pinned_until_signal_succeeds(self):
        tree = kt.CrossOSKillTree()
        proc = SimpleNamespace(returncode=None)
        entry = kt.TrackedRun("r", "g", pgid=51, process=proc, stop_requested=True)
        tree.register(entry)
        with (
            patch.object(kt, "_posix_leader_exited_nowait", return_value=True),
            patch.object(kt, "_posix_killpg", side_effect=[False, True]) as signal,
            patch.object(proc, "poll", create=True, return_value=17) as poll,
            patch.object(kt, "_posix_pgroup_alive", side_effect=[None, False]),
        ):
            self.assertEqual(tree.poll_pending_stop("g"), (False, None))
            poll.assert_not_called()
            self.assertEqual(tree.confirm("g", 0), UNKNOWN)
            self.assertEqual(tree.confirm("g", 0), EMPTY)
        self.assertEqual(signal.call_count, 2)
        poll.assert_called_once_with()
        self.assertEqual(entry.exit_code, 17)
