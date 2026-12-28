"""Deterministic interleavings at approval, store and socket boundaries."""
import array
import os
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

from recursion_core.control.tests.test_seams import FakeStore
from recursion_core.plugin_security import Refused, approval, breaker, handover as ho, install, manifest, stores
from recursion_core.plugin_security.protocol import CommitFence
from recursion_core.plugin_security.tests.support import OPERATOR_TOKEN, Clock, authenticate, effect, temp_dir
from recursion_core.plugin_security.tests.test_rt4a_commit_fence_interrupt import _Trip

BAD_TIMES = (float("nan"), float("inf"), 10**500)


class PluginTests(unittest.TestCase):
    def test_approval_uses_validated_bytes(self):
        check = approval.check_effect

        def mutate(value):
            raw = check(value)
            value.update(run_id="other", payload={})
            return raw

        store = FakeStore()
        self.addCleanup(store.close)
        for backend in (None, store):
            with self.subTest(kept=backend is not None), patch.object(approval, "check_effect", mutate):
                gate = approval.ApprovalGate(lambda *a: None, authenticate, Clock(), store=backend)
                ident, digest = gate.request(effect())
                self.assertIsNone(gate.run_state("other"))
                self.assertEqual(gate.run_state("run-1")["approval_id"], ident)
                self.assertEqual(gate.decide(ident, digest, OPERATOR_TOKEN, True), "approved")

    def test_deadline_is_whole_seconds(self):
        for bad in (True, 0, -1, 1.5, *BAD_TIMES[:2]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                approval.ApprovalGate(None, authenticate, Clock(), ttl_seconds=bad)

    def handles(self):
        path = os.path.join(temp_dir(self), "breaker.db")
        breaker.create_breaker_store(path)
        clock = Clock()
        a, b = (breaker.ConnectionBreaker(path, clock=clock) for _ in range(2))
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.report("c", "plan_limit")
        return a, b, clock

    def test_probe_exclusion_and_expiry(self):
        a, b, clock = self.handles()
        old = a.begin_probe("c")
        with self.assertRaises(Refused) as caught:
            b.begin_probe("c")
        self.assertEqual(caught.exception.code, "probe_lease_held")
        clock.now += 301
        fresh = b.begin_probe("c")
        self.assertFalse(a.reset_after_probe("c", old, True))
        self.assertTrue(b.reset_after_probe("c", fresh, True))

    def test_repeated_trip_invalidates_remote_probe(self):
        a, b, _ = self.handles()
        old = a.begin_probe("c")
        b.report("c", "plan_limit")
        self.assertFalse(a.reset_after_probe("c", old, True))
        self.assertTrue(b.tripped("c"))
        fresh = b.begin_probe("c")
        a.close()
        self.assertTrue(b.reset_after_probe("c", fresh, True))

    def test_probe_duration_precedes_open(self):
        with patch.object(breaker, "open_store") as opened:
            for bad in (False, 0, -1, *BAD_TIMES):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    breaker.ConnectionBreaker("missing", probe_lease_seconds=bad)
            opened.assert_not_called()

    def test_non_ascii_probe_is_not_spent(self):
        a, _, _ = self.handles()
        lease = a.begin_probe("c")
        self.assertFalse(a.reset_after_probe("c", "\xe9", True))
        self.assertTrue(a.reset_after_probe("c", lease, True))

    def test_probe_survives_failed_commit_and_invalid_clock(self):
        a, b, clock = self.handles()
        lease = a.begin_probe("c")
        a._db.set_authorizer(lambda op, arg, *_: sqlite3.SQLITE_DENY if arg == "COMMIT" else sqlite3.SQLITE_OK)
        self.assertRaises(sqlite3.Error, a.report, "c", "plan_limit")
        self.assertRaises(sqlite3.Error, a.reset_after_probe, "c", lease, True)
        a._db.set_authorizer(None)
        now = clock.now
        for clock.now in (True, *BAD_TIMES):
            with self.assertRaises(ValueError):
                a.reset_after_probe("c", lease, True)
        clock.now = now
        self.assertTrue(a.reset_after_probe("c", lease, True))
        a.report("c", "plan_limit")
        a.begin_probe("c")
        a._leases.clear()
        a.close()
        a.close()
        self.assertTrue(b.begin_probe("c"))

    def test_event_must_be_plain_text(self):
        a, _, _ = self.handles()
        with self.assertRaises(Refused):
            a.report("c", [])

    def test_failed_first_store_leaves_name_free(self):
        path = Path(temp_dir(self)) / "first.db"
        with (patch.object(install, "_make_profile_dirs"), patch.object(install, "os", wraps=os) as ops,
              patch.object(install, "stat", wraps=install.stat) as modes,
              patch.object(sqlite3, "connect", side_effect=sqlite3.OperationalError) as connect):
            ops.geteuid = Mock(return_value=path.parent.stat().st_uid)
            modes.S_IMODE.return_value = 0o700
            with self.assertRaises(install.InstallRefused):
                install._create_first_store(path)
            connect.assert_called_once()
        self.assertFalse(path.exists())

    def test_first_store_preserves_refusal_code_and_detail(self):
        path = Path(temp_dir(self)) / "first.db"
        with (patch.object(install, "_make_profile_dirs"), patch.object(install, "os", wraps=os) as ops,
              patch.object(install, "stat", wraps=install.stat) as modes):
            ops.geteuid = Mock(return_value=path.parent.stat().st_uid)
            ops.access.return_value = True
            modes.S_IMODE.return_value = 0o700
            for code in ("store_sqlite_wal_bug", "revocation_store_exists", "revocation_store_untrusted"):
                refusal = Refused(code, "store creation refused")
                with self.subTest(code=code), patch.object(stores, "create_revocation_store", side_effect=refusal):
                    with self.assertRaises(install.InstallRefused) as caught:
                        install._create_first_store(path)
                    self.assertEqual(caught.exception.code, code)
                    self.assertEqual(caught.exception.detail, refusal.detail)
            with patch.object(sqlite3, "sqlite_version", "3.49.1"), self.assertRaises(install.InstallRefused) as caught:
                install._create_first_store(path)
            self.assertEqual(caught.exception.code, "store_sqlite_wal_bug")
            self.assertIn("3.49.1", caught.exception.detail)
        self.assertEqual(list(path.parent.iterdir()), [])

    def test_legacy_check_and_alter_hold_write_transaction(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        db.execute("CREATE TABLE revoked(key_id TEXT PRIMARY KEY)")
        seen = []
        db.set_trace_callback(lambda sql: seen.append((sql.upper(), db.in_transaction)))
        with patch.object(manifest, "open_store", return_value=db):
            manifest.TrustStore({}, revocation_store="legacy")
        self.assertEqual([held for sql, held in seen if "TABLE_INFO" in sql or "ALTER TABLE" in sql],
                         [False, True, True])
        self.assertFalse(db.in_transaction)
        db.execute("INSERT INTO revoked VALUES ('key', 4)")
        db.execute("PRAGMA query_only=ON")
        with patch.object(manifest, "open_store", return_value=db):
            self.assertEqual(manifest.TrustStore({}, revocation_store="current").generation("key"), 4)

    def test_no_torn_publication_during_set_creation(self):
        trust = manifest.TrustStore({})
        kid = "ed25519:" + "ab" * 16

        def observe(keys):
            self.assertEqual(trust.generation(kid) is not None, kid in trust.revoked)
            return frozenset(keys)

        with patch.object(manifest, "frozenset", observe, create=True), self.assertRaises(Refused):
            trust.revoke(kid)
        self.assertIn(kid, trust.revoked)

    def test_interrupt_after_acquire(self):
        fence = CommitFence()
        lock = fence._lock

        def interrupt():
            lock.acquire()
            raise KeyboardInterrupt

        fence._lock = Mock(wraps=lock)
        fence._lock.acquire.side_effect = interrupt
        with self.assertRaises(KeyboardInterrupt):
            fence.__enter__()
        fence._lock.release.assert_called_once_with()
        self.assertIsNone(fence._holder)

    def test_interrupt_clearing_holder(self):
        fence = _Trip()
        self.addCleanup(setattr, _Trip, "arm", None)
        with self.assertRaises(KeyboardInterrupt), fence:
            _Trip.arm = "exit"
        self.assertIsNone(fence._holder)
        with self.assertRaises(RuntimeError):
            fence._lock.release()


class HandoverTests(unittest.TestCase):
    def setUp(self):
        self.table = ho.HandoverTable()
        self.table._hosts["h"] = {1: 7, 2: 8, 3: 9}
        self.sock = Mock(spec=ho.socket.socket)
        self.sock.fileno.return_value = 7

    def test_cut_all_after_fault(self):
        with patch.object(ho, "_cut_fd", side_effect=[OSError("first"), ValueError(), None]) as cut:
            with self.assertRaisesRegex(OSError, "first"):
                self.table.cut_host("h")
            self.assertEqual(cut.call_args_list, [call(7), call(8), call(9)])

    def test_handle_aliases(self):
        with patch.object(ho, "_cut_fd") as cut:
            for bad in (True, 1.0):
                self.assertFalse(self.table.cut("h", bad))
            cut.assert_not_called()

    def test_validate_before_handover(self):
        with patch.object(ho, "require_handover_platform", side_effect=AssertionError):
            for bad in BAD_TIMES:
                with self.subTest(seconds=bad), self.assertRaises(TypeError):
                    self.table.hand_over("h", self.sock, self.sock, b"x", host_pidfd=7, send_timeout_s=bad)
                with self.subTest(seconds=bad), self.assertRaises(TypeError):
                    ho.receive_handover(self.sock, 1, timeout=bad)

    def test_received_socket_closed_on_mode_failure(self):
        with patch.object(ho, "require_handover_platform"), patch.object(ho, "socket") as mod:
            channel = Mock()
            channel.recvmsg.return_value = (b"x", [(mod.SOL_SOCKET, mod.SCM_RIGHTS,
                                                   array.array("i", [7]).tobytes())], 0, None)
            mod.MSG_CTRUNC = 1
            mod.socket.return_value.settimeout.side_effect = OSError
            with self.assertRaises(OSError):
                ho.receive_handover(channel, 1, timeout=1)
            mod.socket.return_value.close.assert_called_once_with()

    def send(self, sender):
        with patch.object(ho, "socket", MSG_DONTWAIT=1, SCM_RIGHTS=2, SOL_SOCKET=3, MSG_NOSIGNAL=0):
            return self.table._send(sender, sender, self.sock, b"x", 1)

    def test_wait_spent_deadline(self):
        sender = Mock()
        sender.sendmsg.side_effect = [BlockingIOError, 1]
        with patch.object(ho, "_wait_writable"), patch.object(ho.time, "monotonic", side_effect=[0, 0, 2]):
            self.assertEqual(self.send(sender), ho.HOST_SLOW)
        sender.sendmsg.assert_called_once()

    def test_no_continuation_without_descriptor(self):
        sender = Mock()
        sender.sendmsg.return_value = 0
        sender.send.return_value = 1
        with patch.object(ho, "_cut_fd"), self.assertRaises(Refused):
            self.send(sender)
        sender.send.assert_not_called()


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == "__main__":
    unittest.main()
