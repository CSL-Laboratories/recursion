"""Contracts of the post-431 audit: exact canonical types, foreign ring pins, remote numbers, fixed rights."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.plugin_host import _ring_host_bridge as bridge
from recursion_core.plugin_host import shm_ring as wire
from recursion_core.plugin_security import Refused, approval
from recursion_core.plugin_security.canonical import MAX_INT, canonical, check_value
from recursion_core.plugin_security.tests.support import OPERATOR_TOKEN, Clock, authenticate, effect
from recursion_core.remote import pairing, rights
from recursion_core.remote.device_state import DeviceBook

HUGE = 10**400
REGION = wire.DATA_OFF + wire.MIN_DATA_LEN
PINS_LIVE, PINS_PREV = 200, 204


class _EqualsEverything(type):
    """A metaclass whose classes compare equal to ``list``, ``tuple`` and every other type."""

    def __eq__(cls, other):
        return True

    def __hash__(cls):
        return id(cls)


class SpoofObject(metaclass=_EqualsEverything):
    def __iter__(self):
        return iter(())


class SpoofFloat(float, metaclass=_EqualsEverything):
    def __iter__(self):
        return iter(())


class SpoofInt(int, metaclass=_EqualsEverything):
    def __iter__(self):
        return iter(())


class SpoofSchema(str, metaclass=_EqualsEverything):
    """Encodes as its own text, and answers that it equals any schema it is compared with."""

    def __iter__(self):
        return iter(())

    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False

    __hash__ = str.__hash__


class SpoofDict(dict, metaclass=_EqualsEverything):
    """Hands the encoder one key twice."""

    def __iter__(self):
        return iter(())

    def items(self):
        return [("limit", 1), ("limit", 2)]


def spoofed_effects():
    schema = effect()
    schema["schema"] = SpoofSchema("csl-effect/other")
    return {
        "schema": schema,
        "float": effect(payload={"price": SpoofFloat(1.5)}),
        "integer": effect(payload={"quantity": SpoofInt(MAX_INT + 2)}),
        "duplicate keys": effect(payload={"order": SpoofDict(limit=1)}),
        "nested in a list": effect(payload={"legs": [SpoofFloat(1.5)]}),
        "object": effect(payload={"order": SpoofObject()}),
    }


class CanonicalExactTypeTests(unittest.TestCase):
    def refused(self, code, call, *args):
        with self.assertRaises(Refused) as caught:
            call(*args)
        self.assertEqual(caught.exception.code, code)

    def test_the_spoof_beats_a_membership_check(self):
        # The premise: ``in`` falls back to ``==``, which the metaclass answers; ``is`` does not.
        self.assertTrue(SpoofFloat in (list, tuple))
        self.assertFalse(SpoofFloat is list or SpoofFloat is tuple)

    def test_check_value_and_canonical_refuse_a_spoofed_type(self):
        for value in (SpoofObject(), SpoofFloat(1.5), SpoofInt(MAX_INT + 2), SpoofSchema("x"), SpoofDict(a=1)):
            for shaped in (value, [value], (value,), {"k": value}):
                with self.subTest(kind=type(value).__name__, outer=type(shaped).__name__):
                    self.refused("noncanonical_value", check_value, shaped)
                    self.refused("noncanonical_value", canonical, shaped)

    def test_exact_containers_are_still_accepted(self):
        self.assertEqual(canonical([1, (2, "a"), {"b": None, "a": True}]), b'[1,[2,"a"],{"a":true,"b":null}]')
        for value in ([], (), {}, [[()]]):
            check_value(value)
        self.assertEqual(canonical("text"), b'"text"')

    def test_check_effect_refuses_every_spoof(self):
        for name, spoof in spoofed_effects().items():
            with self.subTest(spoof=name):
                self.refused("effect_noncanonical", approval.check_effect, spoof)

    def test_gate_request_refuses_every_spoof_and_draws_nothing(self):
        for name, spoof in spoofed_effects().items():
            with self.subTest(spoof=name):
                draw = mock.Mock()
                gate = approval.ApprovalGate(draw, authenticate, Clock())
                self.refused("effect_noncanonical", gate.request, spoof)
                draw.assert_not_called()

    def test_gate_take_refuses_every_spoof_and_keeps_the_approval(self):
        gate = approval.ApprovalGate(mock.Mock(), authenticate, Clock())
        ident, digest = gate.request(effect())
        self.assertEqual(gate.decide(ident, digest, OPERATOR_TOKEN, True), "approved")
        for name, spoof in spoofed_effects().items():
            with self.subTest(spoof=name):
                self.refused("effect_noncanonical", gate.take, ident, spoof)
        gate.take(ident, effect())  # the approval was not spent by a refused take


class RingBridgePinTests(unittest.TestCase):
    def lease(self):
        return SimpleNamespace(release=mock.Mock(), revoke=mock.Mock())

    def attach(self, host, lease, **options):
        return bridge.attach(host, lease_provider=lambda *a, **kw: lease, **options)

    def refused_attach(self, host, lease, **options):
        with self.assertRaises(bridge.RingHostBridgeError) as caught:
            self.attach(host, lease, **options)
        self.assertEqual(caught.exception.code, bridge.E_RING_LEASE_REFUSED)
        self.assertIn("region holds foreign pins", str(caught.exception))

    def assert_fresh_attach(self, host):
        lease = self.lease()
        link = self.attach(host, lease)
        self.assertEqual(link.state, bridge.ATTACHED)
        link.push(1, b"fresh")
        self.assertEqual(link.pop().payload, b"fresh")
        bridge.detach(host)
        lease.release.assert_called_once_with()

    def used_region(self):
        buf = bytearray(REGION)
        link = bridge.attach(None, buf=buf)
        link.push(1, b"kept")
        link.detach()
        return buf, link.descriptor

    def test_a_stale_pin_word_is_refused_at_attach(self):
        for offset in (PINS_LIVE, PINS_PREV, PINS_PREV + 3):
            for described in (False, True):
                with self.subTest(offset=offset, described=described):
                    buf, descriptor = self.used_region()
                    buf[offset] = 1
                    before = bytes(buf[:wire.CTRL_LEN])
                    host, lease = SimpleNamespace(plugin_id="stale"), self.lease()
                    self.refused_attach(host, lease, buf=buf, descriptor=descriptor if described else None)
                    self.assertEqual(bytes(buf[:wire.CTRL_LEN]), before)
                    lease.release.assert_called_once_with()
                    self.assert_fresh_attach(host)

    def test_a_stale_pin_word_falls_back_to_the_pipe_when_asked(self):
        buf, _ = self.used_region()
        buf[PINS_LIVE] = 1
        host, lease = SimpleNamespace(plugin_id="pipe"), self.lease()
        link = self.attach(host, lease, buf=buf, fallback_to_pipe=True)
        self.assertEqual((link.state, link.fallback_transport, link.reason),
                         (bridge.DETACHED, "CSLIPC01", bridge.E_RING_LEASE_REFUSED))
        lease.release.assert_called_once_with()

    def test_a_region_without_pins_is_still_attached(self):
        buf, _ = self.used_region()
        link = bridge.attach(None, buf=buf)
        self.addCleanup(link.detach)
        self.assertEqual(link.pop().payload, b"kept")

    def test_a_tampered_pin_word_does_not_keep_the_lease_at_detach(self):
        for offset in (PINS_LIVE, PINS_PREV):
            with self.subTest(offset=offset):
                buf, host, lease = bytearray(REGION), SimpleNamespace(plugin_id="tampered"), self.lease()
                link = self.attach(host, lease, buf=buf)
                buf[offset] = 7
                with self.assertLogs(bridge.__name__, "WARNING") as logs:
                    bridge.detach(host)
                self.assertEqual(len(logs.output), 1)
                self.assertIn("E_RING_PIN_LEAK", logs.output[0])
                self.assertIn("tampered", logs.output[0])
                lease.release.assert_called_once_with()
                self.assertEqual((link.state, link.ring, link.lease), (bridge.DETACHED, None, None))
                self.assertIsNone(host._ring_bridge)
                self.refused_attach(host, self.lease(), buf=buf)
                self.assert_fresh_attach(host)

    def test_a_dropped_ring_holds_no_view_of_the_region(self):
        buf = bytearray(REGION)
        link = self.attach(None, self.lease(), buf=buf)
        buf[PINS_LIVE] = 7
        with self.assertLogs(bridge.__name__, "WARNING"):
            link.detach()
        buf.clear()  # BufferError while a view is still exported

    def test_a_tampered_pin_word_does_not_keep_the_lease_at_a_fence(self):
        buf, host, lease = bytearray(REGION), SimpleNamespace(plugin_id="fenced"), self.lease()
        link = self.attach(host, lease, buf=buf)
        buf[PINS_LIVE] = 7
        with self.assertLogs(bridge.__name__, "WARNING"):
            link.fence("peer_died")
        self.assertEqual((link.state, link.ring, link.lease), (bridge.FENCED, None, None))
        lease.revoke.assert_called_once_with()
        bridge.detach(host)
        self.assertEqual((lease.revoke.call_count, lease.release.call_count), (1, 0))
        self.assert_fresh_attach(host)

    def test_a_held_pin_that_reports_the_leak_does_not_keep_the_lease(self):
        # A native lease refuses every later release once the pin word is wrong, so no retry can succeed.
        host, lease = SimpleNamespace(plugin_id="held"), self.lease()
        link = self.attach(host, lease)
        pin = mock.Mock(data=b"")
        pin.release.side_effect = wire.ShmRingError("E_RING_PIN_LEAK", "native")
        link._pins.add(pin)
        with self.assertLogs(bridge.__name__, "WARNING"):
            bridge.detach(host)
        self.assertEqual((link._pins, link.ring), (set(), None))
        lease.release.assert_called_once_with()
        self.assert_fresh_attach(host)

    def test_a_real_held_pin_is_released_when_the_word_is_tampered(self):
        buf, host, lease = bytearray(REGION), SimpleNamespace(plugin_id="real"), self.lease()
        link = self.attach(host, lease, buf=buf)
        if link.ring.mode is not wire.ExecutionMode.PY_TSO:
            bridge.detach(host)
            self.skipTest("pure Python leases only")
        link.push(1, b"pinned")
        pin = link.pop_lease()
        buf[PINS_LIVE] = 9
        with self.assertLogs(bridge.__name__, "WARNING"):
            bridge.detach(host)
        self.assertIsNone(pin.data)
        lease.release.assert_called_once_with()
        self.assert_fresh_attach(host)

    def test_another_close_failure_still_raises_and_keeps_the_lease(self):
        host, lease = SimpleNamespace(plugin_id="busy"), self.lease()
        link = self.attach(host, lease)
        with mock.patch.object(link.ring, "close", side_effect=OSError("busy")):
            with self.assertNoLogs(bridge.__name__, "WARNING"), self.assertRaisesRegex(OSError, "busy"):
                bridge.detach(host)
        self.assertIsNotNone(link.ring)
        lease.release.assert_not_called()
        bridge.detach(host)
        lease.release.assert_called_once_with()


class RemoteNumberTests(unittest.TestCase):
    def grant(self):
        return pairing.PairingGrant("offer", "dev_one", "phone", pairing.DEVICE_SCOPES, 0.0)

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(pairing.PairingRefused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_a_keep_no_float_can_hold_is_a_typed_refusal(self):
        for name, keep in (("huge", HUGE), ("-huge", -HUGE), ("nan", float("nan")), ("-inf", float("-inf"))):
            with self.subTest(keep=name):
                self.refused("setting_invalid", DeviceBook, revoked_connection_keep_s=keep)
        # Infinity keeps its meaning here: never forget.
        self.assertEqual(DeviceBook(revoked_connection_keep_s=float("inf")).revoked_connection_keep_s, float("inf"))

    def test_an_expiry_no_float_can_hold_is_a_typed_refusal(self):
        book = DeviceBook(clock=lambda: 0.0)
        bad = (("huge", HUGE), ("-huge", -HUGE), ("nan", float("nan")), ("inf", float("inf")), ("bool", True),
               ("text", "60"))
        for name, expires_at in bad:
            with self.subTest(expires_at=name):
                self.refused("expiry_invalid", book.add, self.grant(), expires_at=expires_at)
        self.assertEqual(book.list(), [])
        self.assertEqual(book.add(self.grant(), expires_at=60).expires_at, 60.0)

    def test_a_window_that_never_ends_is_refused(self):
        bad = (("nan", float("nan")), ("inf", float("inf")), ("-inf", float("-inf")), ("huge", HUGE), ("zero", 0),
               ("negative", -1.0), ("text", "60"), ("none", None))
        for name, window_s in bad:
            with self.subTest(window_s=name), self.assertRaises(ValueError):
                pairing.AttemptLimiter(window_s=window_s)

    def test_failures_leave_a_finite_window(self):
        limiter = pairing.AttemptLimiter(per_source=1, overall=1, window_s=10)
        limiter.record_failure("phone", 100.0)
        self.assertFalse(limiter.allow("phone", 109.0))
        self.assertTrue(limiter.allow("phone", 110.0))


class MethodRightsTests(unittest.TestCase):
    def test_the_table_cannot_be_changed(self):
        table, before = rights.METHOD_RIGHTS, dict(rights.METHOD_RIGHTS)

        def restore():
            if type(table) is dict:
                table.clear()
                table.update(before)

        self.addCleanup(restore)
        with self.assertRaises(TypeError):
            table["run.start"] = "read"
        with self.assertRaises(TypeError):
            del table["run.start"]
        for name in ("clear", "pop", "popitem", "setdefault", "update"):
            self.assertFalse(hasattr(table, name), name)
        self.assertEqual(dict(table), before)


if __name__ == "__main__":
    unittest.main()
