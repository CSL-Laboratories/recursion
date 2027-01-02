"""Security closure S1-W4: inherited Windows values, the DNS lookup cap and the approval start race.

* ``build_child_env`` on Windows copied ``ComSpec``, ``SystemRoot``, ``windir``, ``TEMP``, ``TMP``, ``PATHEXT``,
  ``NUMBER_OF_PROCESSORS`` and ``PROCESSOR_ARCHITECTURE`` after a text check only, so a share, a traversal or a
  relative program path reached the child. The cases run on every host: ``policy`` reads ``os`` as Windows has it.
* A DNS lookup that stalls outlives its caller's timeout on its own thread, and each call started one more.
* ``ApprovalQueue.start`` skips its backlog when recovery read an empty table and no insert came since. Over a store
  that runs two transactions at once, a request that committed just after that read was never offered.

No name is looked up, no socket is opened and no process is started.
"""

from __future__ import annotations

import contextlib
import threading
import unittest
from unittest import mock

from recursion_core.approvals import store as rows
from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.child_env import EnvRefused, build_child_env, policy
from recursion_core.child_env import egress_broker as eb
from recursion_core.child_env.tests import test_windows_env as windows_env
from recursion_core.control.tests.test_seams import FakeStore

HOME = "C:\\route\\home"
PATH_NAMES = ("SystemRoot", "windir", "ComSpec", "TEMP", "TMP")
URL = "https://api.openai.com/v1/chat/completions"
PUBLIC_IP = "93.184.216.34"
LOOKUP_THREAD = "recursion-dns-lookup"
LIMIT = 32
BOUND_S = 20.0  # far past any step here; reached only when a test is about to fail
EFFECT = {"kind": "engine_tool", "engine": "claude_code", "session_id": "ses-7f3a9c2e51d04b6a",
          "run_id": "run-5b1f0c2d9a7e4f36b8c1d2e3f4a5b6c7", "tool": "Bash", "cwd": "/home/dev/projects/atlas",
          "input": {"command": "make"}}


class WindowsValueTests(unittest.TestCase):
    def setUp(self) -> None:
        patcher = mock.patch.object(policy, "os", windows_env._windows_os())
        patcher.start()
        self.addCleanup(patcher.stop)

    def build(self, overrides: dict | None = None, **changes: str) -> policy.ValidatedEnv:
        changed = {name.upper() for name in changes}
        parent = {name: value for name, value in windows_env._parent().items() if name.upper() not in changed}
        return build_child_env("codex", home=HOME, auth_mode="subscription", parent={**parent, **changes},
                               overrides=overrides)

    def refused(self, name: str, value: str, *, override: bool = False) -> None:
        with self.subTest(name=name, value=ascii(value), override=override):
            with self.assertRaises(EnvRefused) as caught:
                self.build({name: value}) if override else self.build(**{name: value})
            self.assertEqual((name, "value_malformed"), (caught.exception.name, caught.exception.cause))
            self.assertEqual(f"{name}: value_malformed", str(caught.exception))  # never the value

    def test_a_path_that_is_not_local_and_plain_is_refused(self) -> None:
        bad = (
            "\\\\attacker\\share\\cmd.exe", "//attacker/share/cmd.exe", "\\\\?\\C:\\Windows", "\\\\.\\C:\\Windows",
            "\\\\?\\UNC\\attacker\\share", "\\??\\C:\\Windows",
            "C:\\Windows\\..\\Users\\Public", "C:\\..\\x", "C:\\Windows\\..", "C:\\Windows\\.\\x",
            "C:\\Windows/../Users", "C:/Windows",  # a forward slash separates too, so none is let through
            "cmd.exe", "System32\\cmd.exe", ".\\cmd.exe", "..\\cmd.exe", "\\Windows", "C:", "C:Windows",
            "/\\attacker\\share", "\\/attacker/share", "/", "/..", "/Windows/../Users", "/Windows/con", "/Windows:x",
            "%SystemRoot%\\System32\\cmd.exe", "", " C:\\Windows", "1:\\Windows", "\u0421:\\Windows",
            "C:\\Win\ndows", "C:\\Windows\r", "C:\\Win\x7fdows", "C:\\Windows\n", "C:\\Win\0dows",
            "C:\\Windows:stream", "C:\\Windows\\cmd.exe::$DATA", "C:\\C:\\Windows",
            "C:\\NUL", "C:\\Windows\\con", "C:\\aux.txt\\x", "C:\\Com1", "C:\\LPT\u00b9.log", "C:\\CONIN$", "C:\\nul .x",
            "C:\\Windows ", "C:\\Windows.", "C:\\Windows \\x", "C:\\Windows.\\x", "C:\\Windows\\...",
            "C:\\Win|dows", "C:\\Win*", "C:\\a?b", "C:\\<x>", "C:\\\"x\"",
        )
        for name in PATH_NAMES:
            for value in bad:
                self.refused(name, value)
            if name != "SystemRoot":  # test_child_env.py holds that one to passing a rooted name through
                self.refused(name, "/Windows")

    def test_the_other_values_are_held_to_their_own_shapes(self) -> None:
        bad = {
            "PATHEXT": ("", ";", "EXE", ".EXE;BAT", ".EXE;;.BAT", ".EXE;..\\x", ".EXE;.B T", ".EXE;.", "\\\\a\\b",
                        ".EXE\n", ".EXE;.\u0395XE", ".EXE,.BAT"),
            "NUMBER_OF_PROCESSORS": ("", "0", "-1", "+4", "4.0", " 4", "4\n", "0x4", "\u0664", "four"),
            "PROCESSOR_ARCHITECTURE": ("", "AMD 64", "AMD64\n", "..\\AMD64", "AMD-64", "\uff21MD64"),
        }
        for name, values in bad.items():
            for value in values:
                self.refused(name, value)

    def test_an_override_meets_the_same_rules(self) -> None:
        # One difference, pinned by test_nt_override_snapshot.py: the core may set a relative TEMP or TMP.
        for name in PATH_NAMES:
            for value in ("\\\\attacker\\share", "//attacker/share", "C:\\a\\..\\b", "..\\a", "\\a", "C:a", "C:\\NUL",
                          "C:\\a:b", "C:\\a ", "a\n", ""):
                self.refused(name, value, override=True)
        for name in ("SystemRoot", "windir", "ComSpec"):
            self.refused(name, "cmd.exe", override=True)
        self.refused("PATHEXT", "EXE", override=True)
        self.refused("NUMBER_OF_PROCESSORS", "0", override=True)

    def test_an_override_replaces_a_bad_parent_value(self) -> None:
        env = self.build({"comspec": "D:\\tools\\cmd.exe"}, ComSpec="\\\\attacker\\share\\cmd.exe")
        self.assertEqual("D:\\tools\\cmd.exe", env["ComSpec"])

    def test_the_values_a_windows_host_has_are_kept_as_they_are(self) -> None:
        good = {
            "SystemRoot": ("C:\\WINDOWS", "d:\\Windows"),
            "ComSpec": ("C:\\WINDOWS\\system32\\cmd.exe",),
            "TEMP": ("C:\\Users\\RUNNER~1\\AppData\\Local\\Temp", "C:\\Users\\Jos\u00e9 P. Doe\\Temp", "D:\\Temp\\",
                     "D:\\\\Temp", "R:\\", "C:\\console\\nullable", "C:\\a..b\\.cache"),
            "PATHEXT": (".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.PY;.PYW", ".EXE", ".exe;.7z;"),
            "NUMBER_OF_PROCESSORS": ("1", "128"),
            "PROCESSOR_ARCHITECTURE": ("x86", "ARM64", "IA64"),
        }
        for name, values in good.items():
            for value in values:
                with self.subTest(name=name, value=ascii(value)):
                    self.assertEqual(value, self.build(**{name: value})[name])

    def test_a_value_the_parent_lacks_stays_absent(self) -> None:
        env = build_child_env("codex", home=HOME, auth_mode="subscription", parent={})
        self.assertEqual(set(policy.NT_HOME_NAMES), set(env))


class DnsLookupCapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.answer = threading.Event()  # a stalled lookup returns once this is set
        self.before = set(threading.enumerate())
        self.addCleanup(self.drain)

    def lookups(self) -> list:
        return [thread for thread in threading.enumerate()
                if thread.name == LOOKUP_THREAD and thread not in self.before]

    def drain(self) -> None:
        self.answer.set()
        for thread in self.lookups():
            thread.join(BOUND_S)
        self.assertEqual([], self.lookups())

    def stalled(self, _host: str, _port: int) -> tuple[str, ...]:
        self.answer.wait(BOUND_S)
        return (PUBLIC_IP,)

    def fill(self, calls: int) -> int:
        """Time out this many stalled lookups in turn; the most lookup threads seen alive."""
        most = 0
        for _ in range(calls):
            with self.assertRaisesRegex(eb.EgressTimeout, r"\Aegress dns timeout\Z"):
                eb.validate_egress(URL, resolver=self.stalled, timeout_s=0.02)
            most = max(most, len(self.lookups()))
        return most

    def test_stalled_lookups_never_hold_more_than_the_limit(self) -> None:
        self.assertEqual(LIMIT, self.fill(2 * LIMIT))
        # No slot is open: neither a deadline nor a cancellation reaches the resolver.
        resolver, cancel = mock.Mock(return_value=(PUBLIC_IP,)), threading.Event()
        timer = threading.Timer(0.05, cancel.set)
        timer.start()
        self.addCleanup(timer.join)
        with self.assertRaises(eb.EgressCancelled):
            eb.validate_egress(URL, resolver=resolver, cancel_event=cancel)
        with self.assertRaises(eb.EgressTimeout):
            eb.validate_egress(URL, resolver=resolver, timeout_s=0.02)
        resolver.assert_not_called()
        # Once the stalled lookups end, every slot is open again.
        self.drain()
        self.answer.clear()
        self.assertEqual(LIMIT, self.fill(LIMIT))

    def test_a_waiting_lookup_runs_when_a_slot_opens_before_its_deadline(self) -> None:
        self.assertEqual(LIMIT, self.fill(LIMIT + 1))
        timer = threading.Timer(0.1, self.answer.set)
        timer.start()
        self.addCleanup(timer.join)
        target = eb.validate_egress(URL, resolver=lambda _host, _port: (PUBLIC_IP,), timeout_s=BOUND_S)
        self.assertEqual((PUBLIC_IP,), target.resolved_ips)

    def test_a_lookup_that_fails_or_cannot_start_gives_its_slot_back(self) -> None:
        def broken(_host: str, _port: int) -> tuple[str, ...]:
            raise LookupError("made up")

        for _ in range(LIMIT + 1):
            with self.assertRaises(LookupError):
                eb.validate_egress(URL, resolver=broken, timeout_s=BOUND_S)
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            for _ in range(LIMIT + 1):
                with self.assertRaisesRegex(RuntimeError, "start new thread"):
                    eb.validate_egress(URL, resolver=broken, timeout_s=BOUND_S)
        target = eb.validate_egress(URL, resolver=lambda _host, _port: (PUBLIC_IP,), timeout_s=BOUND_S)
        self.assertEqual((PUBLIC_IP,), target.resolved_ips)


class _Unknown(RuntimeError):
    """A COMMIT that raised although the store kept what it wrote."""


class _WatchedTx:
    """A transaction of the store that says when recovery has read whether anything is pending."""

    def __init__(self, tx, after_read) -> None:
        self._tx, self._after_read = tx, after_read

    def execute(self, sql, params=()):
        found = self._tx.execute(sql, params)
        if sql.startswith("SELECT 1 FROM approvals_records"):
            self._after_read(list(found))
        return found

    def append(self, event):
        return self._tx.append(event)


class ApprovalStartRaceTests(unittest.TestCase):
    """``start`` on this thread and one request on another, over a store that gives each transaction a snapshot."""

    def setUp(self) -> None:
        self.store = FakeStore(serial=False)
        self.addCleanup(self.store.close)
        # Held open, so no transaction's connection is the last to close: SQLite locks the file for that moment.
        anchor = self.store._connect()
        self.addCleanup(anchor.close)
        anchor.execute("SELECT count(*) FROM events").fetchone()
        self.queue = ApprovalQueue(clock=lambda: 1_789_000_000.0)
        self.queue.attach(self.store)
        self.addCleanup(self.queue.stop)
        self.drawn: list = []
        self.queue.subscribe_requested(lambda record: self.drawn.append(record["approval_id"]))
        self.reads: list = []
        self.asked: list = []
        self.commit_unknown = False
        self.requester = threading.Thread(target=self._request, daemon=True)
        self.inserted, self.commit = threading.Event(), threading.Event()
        self.addCleanup(self.commit.set)
        real = self.store.transaction

        @contextlib.contextmanager
        def transaction():
            with real() as tx:
                yield _WatchedTx(tx, self._after_read)
                if threading.current_thread() is self.requester and not self.inserted.is_set():
                    self.inserted.set()  # written, not committed yet
                    self.commit.wait(BOUND_S)
            if threading.current_thread() is self.requester and self.commit_unknown:
                raise _Unknown("made up")

        patcher = mock.patch.object(self.store, "transaction", transaction)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _request(self) -> None:
        try:
            self.asked.append(self.queue.request("engine_tool", EFFECT, session_id=EFFECT["session_id"],
                                                 run_id=EFFECT["run_id"], engine_request_id="toolu_1"))
        except _Unknown:
            self.asked.append("unknown")

    def _after_read(self, found: list) -> None:
        """Recovery has read and holds its snapshot: the request commits now and returns to its caller."""
        self.reads.append(found)
        if self.requester.ident is None:
            self.requester.start()
        self.commit.set()
        self.requester.join(BOUND_S)
        self.assertFalse(self.requester.is_alive())

    def start_and_expect_the_request(self) -> None:
        answer = self.queue.start(mock.Mock(store=self.store))
        self.assertEqual("started", answer["code"])
        self.assertEqual([[]], self.reads)  # recovery saw an empty table, once
        pending = [approval_id for table, approval_id in self.store.rows if table == "approvals_records"]
        self.assertEqual(1, len(pending))
        self.assertEqual(pending, self.drawn)
        with self.store.transaction() as tx:
            self.assertEqual([], rows.unshown(tx))

    def test_a_request_made_after_recovery_read_is_offered(self) -> None:
        self.start_and_expect_the_request()
        self.assertEqual(self.asked, self.drawn)

    def test_a_request_written_before_recovery_read_and_committed_after_it_is_offered(self) -> None:
        self.requester.start()
        self.assertTrue(self.inserted.wait(BOUND_S))
        self.start_and_expect_the_request()
        self.assertEqual(self.asked, self.drawn)

    def test_a_request_whose_commit_outcome_is_unknown_is_offered_if_it_was_written(self) -> None:
        self.commit_unknown = True
        with mock.patch("recursion_core.approvals.queue._OUTCOME_UNKNOWN", (_Unknown,)):
            self.requester.start()
            self.assertTrue(self.inserted.wait(BOUND_S))
            self.start_and_expect_the_request()
        self.assertEqual(["unknown"], self.asked)

    def test_an_empty_start_reads_no_backlog(self) -> None:
        self.requester = mock.Mock(ident=1, is_alive=lambda: False)
        with mock.patch.object(self.queue, "_offer_backlog", wraps=self.queue._offer_backlog) as offer, \
                mock.patch("recursion_core.approvals.queue._standard_recovery", return_value=True):
            self.queue.start(mock.Mock(store=self.store))
        offer.assert_not_called()
        self.assertEqual([[]], self.reads)


if __name__ == "__main__":
    unittest.main()
