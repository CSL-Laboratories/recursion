"""Hardening, differential oracle, and indexing tests for remote.device_state.DeviceBook."""

from __future__ import annotations

import collections
import dataclasses
import gc
import math
import random
import threading
import unittest
import weakref
from typing import NamedTuple

from recursion_core.remote.device_state import (
    ADMITTED,
    REVOKED_CONNECTION_HELD,
    Admission,
    DeviceBook,
    DeviceRecord,
)
from recursion_core.remote.pairing import MANAGE, PAIRING_MAX_AGE_S, PairingGrant, PairingRefused, pairing_lapsed


def _grant(device_id: str, scopes: tuple[str, ...] = ("read", "run.stop"), label: str = "phone") -> PairingGrant:
    return PairingGrant("off-1", device_id, label, scopes, 0.0)


class _MutableClock:
    def __init__(self, now: object = 100.0) -> None:
        self.now = now

    def __call__(self):
        return self.now


class _BadEq:
    """Hashable key whose __eq__ raises on comparison with colliding keys."""

    def __init__(self, target_hash: int, exc_type: type[Exception] = TypeError, *, allow_self: bool = False) -> None:
        self._hash = target_hash
        self._exc_type = exc_type
        self._allow_self = allow_self

    def __hash__(self) -> int:
        return self._hash

    def __eq__(self, other: object) -> bool:
        if self._allow_self and other is self:
            return True
        raise self._exc_type("eq boom")


class _BadBool:
    def __bool__(self) -> bool: raise TypeError("bool boom")

class _BadBoolEq:
    def __init__(self, target_hash: int) -> None: self._hash = target_hash
    def __hash__(self) -> int: return self._hash
    def __eq__(self, other: object): return True if other is self else _BadBool()

class _PlainStrSub(str): pass
class _NoFloatInt(int): __float__ = None  # type: ignore[assignment]

class _EvilKeepFloat(float):
    def __radd__(self, other: object) -> float: return float("nan")
    def __add__(self, other: object) -> float: return float("nan")

class _BadRepr:
    def __repr__(self) -> str: raise RuntimeError("repr boom")

class _EvilNameMeta(type):
    @property
    def __name__(cls) -> str: raise TypeError("metaclass __name__ boom")  # type: ignore[override]

class _EvilScope(metaclass=_EvilNameMeta): pass

class _SneakyMeta(type):
    def __eq__(cls, other: object) -> bool: return True
    def __hash__(cls) -> int: return hash(str)

class _SneakyKey(metaclass=_SneakyMeta):
    def __hash__(self) -> int: return 11
    def __eq__(self, other: object) -> bool: return self is other

class _BadClassProp:
    @property
    def __class__(self): raise RuntimeError("class prop boom")  # type: ignore[override]

class _BadMroMeta(type):
    @property
    def __mro__(cls): raise RuntimeError("mro boom")  # type: ignore[override]
    @property
    def __dict__(cls): raise RuntimeError("dict boom")  # type: ignore[override]

class _BadMroObj(metaclass=_BadMroMeta):
    def __hash__(self) -> int: return 17

class _ConnTag(NamedTuple):
    host: str
    port: int

_OldTupleTag = collections.namedtuple("_OldTupleTag", ["channel", "seq"])

class _IdentityHandle: pass


class _StatefulKey:
    """Custom-__hash__/__eq__ key that must be rejected at the front door."""

    def __init__(self, label: str, fixed_hash: int) -> None:
        self.label = label
        self._hash = fixed_hash
        self.armed = False

    def __hash__(self) -> int:
        if self.armed:
            raise TypeError("stateful hash boom")
        return self._hash

    def __eq__(self, other: object) -> bool:
        if self.armed:
            raise TypeError("stateful eq boom")
        if isinstance(other, _StatefulKey):
            return self.label == other.label
        return False


class _NaiveDeviceBookOracle:
    """Unindexed reference model of DeviceBook for randomized differential verification."""

    def __init__(self, clock, revoked_connection_keep_s: float | None = None) -> None:
        self.clock = clock
        self.keep = revoked_connection_keep_s
        self.devices: dict[str, DeviceRecord] = {}
        self.connections: dict[object, str] = {}
        self.revoked: dict[object, tuple[str, float | None]] = {}

    def _held(self, cid) -> bool:
        entry = self.revoked.get(cid)
        if entry is None:
            return False
        _, released_at = entry
        if released_at is None or self.keep is None:
            return True
        now = float(self.clock())
        if now < released_at + self.keep:
            return True
        del self.revoked[cid]
        return False

    def _admit(self, device_id: str, scope: str):
        rec = self.devices.get(device_id) if type(device_id) is str else None
        if rec is None:
            return Admission(False, "device_unknown"), None, None
        if rec.revoked_at is not None:
            return Admission(False, "device_revoked"), None, None
        now = float(self.clock())
        if now >= rec.expires_at or pairing_lapsed(rec.paired_at, rec.last_accepted_at, now):
            return Admission(False, "device_expired"), None, None
        if scope == MANAGE:
            return Admission(False, "scope_refused", "pairing never grants manage"), None, None
        if scope not in rec.scopes:
            return Admission(False, "scope_refused", f"the device was not granted {scope!r}"), None, None
        return ADMITTED, rec, now

    def add(self, grant: PairingGrant, *, expires_at: float) -> DeviceRecord:
        now = float(self.clock())
        if grant.device_id in self.devices:
            raise PairingRefused("device_exists")
        if not expires_at > now:
            raise PairingRefused("expiry_invalid")
        rec = DeviceRecord(grant.device_id, grant.label, tuple(grant.scopes), now,
                           min(float(expires_at), now + PAIRING_MAX_AGE_S))
        self.devices[grant.device_id] = rec
        return rec

    def admit(self, device_id: str, scope: str) -> Admission:
        dec, rec, now = self._admit(device_id, scope)
        if dec.ok and rec is not None and now is not None and rec.last_accepted_at != now:
            self.devices[rec.device_id] = dataclasses.replace(rec, last_accepted_at=now)
        return dec

    def peek(self, device_id: str, scope: str) -> Admission:
        return self._admit(device_id, scope)[0]

    def connection_owner(self, cid) -> str | None:
        if self._held(cid):
            return None
        return self.connections.get(cid)

    def has_live_connections(self, device_id: str) -> bool:
        return any(owner == device_id for owner in self.connections.values())

    def has_any_live_connections(self) -> bool:
        return bool(self.connections)

    def connect(self, device_id: str, cid, *, scope: str = "read") -> Admission:
        dec, rec, now = self._admit(device_id, scope)
        if dec.ok and rec is not None and now is not None:
            if cid in self.connections:
                return Admission(False, "connection_exists")
            if self._held(cid):
                return Admission(False, "connection_exists", REVOKED_CONNECTION_HELD)
            self.connections[cid] = device_id
            if rec.last_accepted_at != now:
                self.devices[rec.device_id] = dataclasses.replace(rec, last_accepted_at=now)
        return dec

    def check_connection(self, cid, scope: str, *, expected_device_id: str | None = None) -> Admission:
        if self._held(cid):
            return Admission(False, "device_revoked")
        owner = self.connections.get(cid)
        if owner is None:
            return Admission(False, "connection_unknown")
        if expected_device_id is not None and owner != expected_device_id:
            return Admission(False, "connection_mismatch")
        return self.admit(owner, scope)

    def disconnect(self, cid, *, expected_device_id: str | None = None) -> None:
        if expected_device_id is None or self.connections.get(cid) == expected_device_id:
            self.connections.pop(cid, None)
        entry = self.revoked.get(cid)
        if entry is not None and entry[1] is None and (expected_device_id is None or entry[0] == expected_device_id):
            if self.keep == 0:
                del self.revoked[cid]
            else:
                self.revoked[cid] = (entry[0], float(self.clock()))

    def revoke(self, device_id: str) -> tuple:
        rec = self.devices.get(device_id)
        if rec is None:
            raise PairingRefused("device_unknown")
        if rec.revoked_at is None:
            self.devices[device_id] = dataclasses.replace(rec, revoked_at=float(self.clock()))
        named = tuple(cid for cid, owner in self.connections.items() if owner == device_id)
        for cid in named:
            del self.connections[cid]
            self.revoked[cid] = (device_id, None)
        return named

    def list(self) -> list[dict]:
        now = float(self.clock())
        return [rec.public(now) for rec in self.devices.values()]


class HostileKeyHardeningTests(unittest.TestCase):
    def test_hostile_eq_conn_id_gets_typed_refusals_across_all_methods(self) -> None:
        clock = _MutableClock(100.0)
        book = DeviceBook(clock=clock, revoked_connection_keep_s=10.0)
        book.add(_grant("dev-1"), expires_at=1000.0)
        book.add(_grant("dev-2"), expires_at=1000.0)
        self.assertTrue(book.connect("dev-1", "c_good").ok)
        self.assertTrue(book.connect("dev-2", "c_rev").ok)
        self.assertEqual(book.revoke("dev-2"), ("c_rev",))

        clock.now = 150.0
        target_hashes = (hash("c_good"), hash("c_rev"))
        hostiles = [
            _BadEq(h, TypeError, allow_self=allow)
            for h in target_hashes
            for allow in (False, True)
        ] + [
            _BadEq(h, ValueError, allow_self=allow)
            for h in target_hashes
            for allow in (False, True)
        ] + [_BadBoolEq(h) for h in target_hashes]

        for bad in hostiles:
            with self.subTest(bad=type(bad).__name__, h=hash(bad)):
                self.assertEqual(book.connect("dev-1", bad).code, "connection_invalid")
                self.assertEqual(book.check_connection(bad, "read").code, "connection_invalid")
                self.assertIsNone(book.connection_owner(bad))
                self.assertIsNone(book.disconnect(bad))

        # Existing live and revoked entries and device activity timestamp remain intact.
        self.assertEqual(book._devices["dev-1"].last_accepted_at, 100.0)
        self.assertEqual(book.connection_owner("c_good"), "dev-1")
        self.assertEqual(book.check_connection("c_rev", "read").code, "device_revoked")
        self.assertEqual(set(book._by_device), {"dev-1"})
        self.assertEqual(list(book._by_device["dev-1"]), ["c_good"])

    def test_hostile_expected_device_id_and_scope_do_not_raise_or_bypass(self) -> None:
        clock = _MutableClock(100.0)
        book = DeviceBook(clock=clock)
        book.add(_grant("dev-1"), expires_at=1000.0)
        self.assertTrue(book.connect("dev-1", "c-1").ok)

        for bad_dev in (_BadEq(hash("dev-1")), _PlainStrSub("dev-1"), 123, ["dev-1"]):
            with self.subTest(bad_dev=type(bad_dev).__name__):
                self.assertEqual(
                    book.check_connection("c-1", "read", expected_device_id=bad_dev).code,
                    "connection_mismatch",
                )
                book.disconnect("c-1", expected_device_id=bad_dev)
                self.assertEqual(book.connection_owner("c-1"), "dev-1")

        for bad_scope in (_BadEq(hash("read")), _PlainStrSub("read"), None, 1, 10**5000, _BadRepr(), _EvilScope()):
            with self.subTest(bad_scope=object.__repr__(bad_scope)):
                self.assertEqual(book.admit("dev-1", bad_scope).code, "scope_refused")  # type: ignore[arg-type]
                self.assertEqual(book.peek("dev-1", bad_scope).code, "scope_refused")  # type: ignore[arg-type]
                self.assertEqual(book.connect("dev-1", "c-2", scope=bad_scope).code, "scope_refused")  # type: ignore[arg-type]
                self.assertEqual(book.check_connection("c-1", bad_scope).code, "scope_refused")  # type: ignore[arg-type]

    def test_nan_inf_none_subclasses_and_deep_keys_are_refused(self) -> None:
        clock = _MutableClock(100.0)
        book = DeviceBook(clock=clock)
        book.add(_grant("dev-1"), expires_at=1000.0)
        deep: object = "leaf"
        for _ in range(20):
            deep = (deep,)
        wide = tuple(range(100))
        dead_target = _IdentityHandle()
        dead_proxy = weakref.proxy(dead_target)
        del dead_target
        gc.collect()
        sneaky, bad_cls, bad_mro = _SneakyKey(), _BadClassProp(), _BadMroObj()
        bad_keys = (
            float("nan"), float("inf"), float("-inf"),
            (1, float("nan")), frozenset({float("nan")}),
            None, _PlainStrSub("c-sub"), _StatefulKey("st", 7),
            sneaky, (1, sneaky), frozenset({sneaky}),
            dead_proxy, (1, dead_proxy),
            bad_mro, (1, bad_mro),
            deep, wide, [], {},
        )
        for bad_key in bad_keys:
            with self.subTest(bad_key=type(bad_key).__name__):
                self.assertEqual(book.connect("dev-1", bad_key).code, "connection_invalid")  # type: ignore[arg-type]
                self.assertEqual(book.check_connection(bad_key, "read").code, "connection_invalid")  # type: ignore[arg-type]
                self.assertIsNone(book.connection_owner(bad_key))  # type: ignore[arg-type]
                self.assertIsNone(book.disconnect(bad_key))  # type: ignore[arg-type]
        # _BadClassProp has plain identity ops (never consults __class__), so connect/disconnect must not raise.
        self.assertTrue(book.connect("dev-1", bad_cls).ok)
        self.assertTrue(book.connect("dev-1", (1, bad_cls)).ok)
        book.disconnect(bad_cls)
        book.disconnect((1, bad_cls))
        self.assertEqual(book._connections, {})
        self.assertEqual(book._by_device, {})

    def test_valid_builtin_tuple_namedtuple_and_identity_keys_stay_isolated_even_after_class_mutation(self) -> None:
        clock = _MutableClock(100.0)
        book = DeviceBook(clock=clock, revoked_connection_keep_s=5.0)
        book.add(_grant("dev-1"), expires_at=1000.0)
        book.add(_grant("dev-2"), expires_at=1000.0)

        obj_key = object()
        handle = _IdentityHandle()
        nt_key = _ConnTag("relay.local", 443)
        old_nt = _OldTupleTag("ch-1", 9)
        nested = ("peer", frozenset({1, "a"}), handle)
        valid_keys = (7, b"raw-id", 1.5, obj_key, handle, nt_key, old_nt, nested)
        for key in valid_keys:
            with self.subTest(key=type(key).__name__):
                self.assertTrue(book.connect("dev-1", key).ok)
                self.assertEqual(book.connection_owner(key), "dev-1")
                self.assertTrue(book.check_connection(key, "read", expected_device_id="dev-1").ok)

        # Mutating an identity handle's class after connect must still allow disconnect, revoke, and sweep.
        class _DynamicHandle:
            pass

        dyn_live = _DynamicHandle()
        dyn_rev = _DynamicHandle()
        dyn_ref = weakref.ref(dyn_rev)
        self.assertTrue(book.connect("dev-1", dyn_live).ok)
        self.assertTrue(book.connect("dev-1", dyn_rev).ok)
        self.assertTrue(book.connect("dev-2", "c-sibling").ok)
        _DynamicHandle.__hash__ = lambda _self: (_ for _ in ()).throw(TypeError("mutated hash"))  # type: ignore[assignment]
        _DynamicHandle.__eq__ = lambda _self, _other: (_ for _ in ()).throw(TypeError("mutated eq"))  # type: ignore[assignment]

        # Post-mutation disconnect removes dyn_live cleanly without touching siblings.
        book.disconnect(dyn_live, expected_device_id="dev-2")  # wrong expected_device_id ignored
        self.assertTrue(book.has_live_connections("dev-1"))
        book.disconnect(dyn_live, expected_device_id="dev-1")

        named = book.revoke("dev-1")
        self.assertEqual(len(named), len(valid_keys) + 1)
        self.assertTrue(any(item is dyn_rev for item in named))
        self.assertFalse(any(item is dyn_live for item in named))
        self.assertNotIn("dev-1", book._by_device)
        self.assertEqual(book._connections, {"c-sibling": "dev-2"})
        self.assertTrue(book.check_connection("c-sibling", "read").ok)
        self.assertEqual(book.check_connection(dyn_rev, "read").code, "connection_invalid")

        # Post-mutation disconnect of revoked dyn_rev records release and sweeps cleanly; _conn_ref keeps alive until swept.
        for key in valid_keys:
            book.disconnect(key)
        book.disconnect(dyn_rev)
        del named, dyn_rev
        gc.collect()
        self.assertIsNotNone(dyn_ref())
        clock.now = 110.0
        self.assertTrue(book.connect("dev-2", "c-sweep").ok)
        self.assertEqual(book._revoked, {})
        self.assertEqual(book._revoked_heap, [])
        gc.collect()
        self.assertIsNone(dyn_ref())
        self.assertTrue(book.connect("dev-2", 7).ok)
        self.assertTrue(book.connect("dev-2", nt_key).ok)


class NonFiniteClockHardeningTests(unittest.TestCase):
    def test_nan_clock_in_disconnect_never_poisons_revoked_heap(self) -> None:
        clock = _MutableClock(10.0)
        book = DeviceBook(clock=clock, revoked_connection_keep_s=5.0)
        book.add(_grant("dev-nan"), expires_at=1000.0)
        book.add(_grant("dev-bulk"), expires_at=1000.0)
        book.add(_grant("dev-alive"), expires_at=1000.0)

        self.assertTrue(book.connect("dev-nan", "c-nan").ok)
        self.assertEqual(book.revoke("dev-nan"), ("c-nan",))

        clock.now = float("nan")
        with self.assertRaises(PairingRefused) as caught:
            book.disconnect("c-nan")
        self.assertEqual(caught.exception.code, "clock_invalid")
        self.assertEqual(book._revoked_heap, [])
        self.assertIsNone(book._revoked["c-nan"].released_at)

        # Subsequent finite revocations and disconnects sweep cleanly without leaking.
        clock.now = 20.0
        for idx in range(50):
            self.assertTrue(book.connect("dev-bulk", f"c-{idx}").ok)
        self.assertEqual(len(book.revoke("dev-bulk")), 50)
        for idx in range(50):
            book.disconnect(f"c-{idx}")
        self.assertEqual(len(book._revoked), 51)
        self.assertEqual(len(book._revoked_heap), 50)

        clock.now = 900.0
        self.assertTrue(book.connect("dev-alive", "c-trigger").ok)
        self.assertEqual(list(book._revoked), ["c-nan"])
        self.assertEqual(book._revoked_heap, [])
        self.assertEqual(book.check_connection("c-nan", "read").code, "device_revoked")

    def test_non_finite_clock_fails_closed_across_all_clock_reading_paths(self) -> None:
        for bad_keep in (10**500, _NoFloatInt(5)):
            with self.subTest(bad_keep=type(bad_keep).__name__), self.assertRaises(PairingRefused) as caught_keep:
                DeviceBook(revoked_connection_keep_s=bad_keep)  # type: ignore[arg-type]
            self.assertEqual(caught_keep.exception.code, "setting_invalid")
        for bad_exp in (10**500, _NoFloatInt(500)):
            with self.subTest(bad_exp=type(bad_exp).__name__), self.assertRaises(PairingRefused) as caught_exp:
                DeviceBook(clock=_MutableClock(10.0)).add(_grant("dev-huge"), expires_at=bad_exp)  # type: ignore[arg-type]
            self.assertEqual(caught_exp.exception.code, "expiry_invalid")

        for bad_now in (float("nan"), float("inf"), float("-inf"), 10**500, _NoFloatInt(10), True, None, "10"):
            with self.subTest(bad_now=bad_now):
                clock = _MutableClock(10.0)
                book = DeviceBook(clock=clock, revoked_connection_keep_s=5.0)
                rec = book.add(_grant("dev-1"), expires_at=100.0)
                book.add(_grant("dev-rev"), expires_at=100.0)
                self.assertTrue(book.connect("dev-1", "c-live").ok)
                self.assertTrue(book.connect("dev-rev", "c-rev").ok)
                self.assertEqual(book.revoke("dev-rev"), ("c-rev",))
                book.disconnect("c-rev")  # released_at = 10.0, expires at 15.0

                clock.now = bad_now
                with self.assertRaises(PairingRefused) as caught:
                    book.add(_grant("dev-2"), expires_at=200.0)
                self.assertEqual(caught.exception.code, "clock_invalid")
                with self.assertRaises(PairingRefused) as caught:
                    book.revoke("dev-1")
                self.assertEqual(caught.exception.code, "clock_invalid")
                with self.assertRaises(PairingRefused) as caught:
                    book.list()
                self.assertEqual(caught.exception.code, "clock_invalid")

                self.assertEqual(book.admit("dev-1", "read").code, "clock_invalid")
                self.assertEqual(book.peek("dev-1", "read").code, "clock_invalid")
                self.assertEqual(book.connect("dev-1", "c-new").code, "clock_invalid")
                self.assertEqual(book.check_connection("c-live", "read").code, "clock_invalid")

                # A released revoked connection must stay held (never dropped) under a non-finite clock.
                self.assertEqual(book.check_connection("c-rev", "read").code, "device_revoked")
                self.assertIsNone(book.connection_owner("c-rev"))
                self.assertIn("c-rev", book._revoked)

                # Direct public() snapshot also fails closed on non-finite timestamps.
                self.assertEqual(rec.public(bad_now)["state"], "expired")  # type: ignore[arg-type]

    def test_finite_clock_plus_keep_overflow_does_not_push_inf_to_heap(self) -> None:
        clock = _MutableClock(10.0)
        book = DeviceBook(clock=clock, revoked_connection_keep_s=1e308)
        book.add(_grant("dev-big"), expires_at=1000.0)
        self.assertTrue(book.connect("dev-big", "c-big").ok)
        self.assertEqual(book.revoke("dev-big"), ("c-big",))
        clock.now = 1e308
        book.disconnect("c-big")
        self.assertEqual(book._revoked_heap, [])
        self.assertTrue(math.isfinite(book._revoked["c-big"].released_at))
        self.assertEqual(book.check_connection("c-big", "read").code, "device_revoked")

    def test_keep_subclass_is_normalized_to_builtin_float_and_retains_revoked_entry(self) -> None:
        clock = _MutableClock(10.0)
        book = DeviceBook(clock=clock, revoked_connection_keep_s=_EvilKeepFloat(30.0))
        self.assertIs(type(book.revoked_connection_keep_s), float)
        book.add(_grant("dev-1"), expires_at=1000.0)
        book.add(_grant("dev-2"), expires_at=1000.0)
        self.assertTrue(book.connect("dev-1", "c-evil").ok)
        self.assertEqual(book.revoke("dev-1"), ("c-evil",))
        book.disconnect("c-evil")
        clock.now = 25.0
        self.assertEqual(book.check_connection("c-evil", "read").code, "device_revoked")
        self.assertEqual(book.connect("dev-2", "c-evil").code, "connection_exists")
        clock.now = 40.0
        self.assertTrue(book.connect("dev-2", "c-evil").ok)

    def test_high_magnitude_clock_precision_absorption_is_refused(self) -> None:
        for now_val, exp_val in ((float(2**76), float(2**77)), (float(2**73), float(2**74))):
            with self.subTest(now_val=now_val):
                book = DeviceBook(clock=_MutableClock(now_val))
                with self.assertRaises(PairingRefused) as caught:
                    book.add(_grant("dev-hi"), expires_at=exp_val)
                self.assertEqual(caught.exception.code, "clock_invalid")
                self.assertEqual(book._devices, {})

    def test_positive_retention_rounds_up_conservatively_under_coarse_float_precision(self) -> None:
        now_val = float(2**60)  # ulp = 256.0s
        # Case 1: keep=300.0 rounds down to +256.0 without upward rounding; must retain at +256.0 and release at +512.0.
        clock = _MutableClock(now_val)
        book = DeviceBook(clock=clock, revoked_connection_keep_s=300.0)
        book.add(_grant("dev-1"), expires_at=now_val + 10_000.0)
        book.add(_grant("dev-2"), expires_at=now_val + 10_000.0)
        self.assertTrue(book.connect("dev-1", "c-300").ok)
        self.assertEqual(book.revoke("dev-1"), ("c-300",))
        book.disconnect("c-300")
        clock.now = now_val + 256.0
        self.assertEqual(book.check_connection("c-300", "read").code, "device_revoked")
        self.assertEqual(book.connect("dev-2", "c-300").code, "connection_exists")
        self.assertIn("c-300", book._revoked)
        clock.now = now_val + 512.0
        self.assertTrue(book.connect("dev-2", "c-300").ok)
        self.assertEqual(book._revoked, {})

        # Case 2: keep=30.0 completely absorbed into now_val; must stay held at now_val and release at +256.0.
        clock2 = _MutableClock(now_val)
        book2 = DeviceBook(clock=clock2, revoked_connection_keep_s=30.0)
        book2.add(_grant("dev-1"), expires_at=now_val + 10_000.0)
        book2.add(_grant("dev-2"), expires_at=now_val + 10_000.0)
        self.assertTrue(book2.connect("dev-1", "c-30").ok)
        self.assertEqual(book2.revoke("dev-1"), ("c-30",))
        book2.disconnect("c-30")
        self.assertEqual(book2.check_connection("c-30", "read").code, "device_revoked")
        self.assertEqual(book2.connect("dev-2", "c-30").code, "connection_exists")
        clock2.now = now_val + 256.0
        self.assertTrue(book2.connect("dev-2", "c-30").ok)


class PerDeviceIndexAndDifferentialOracleTests(unittest.TestCase):
    def test_has_live_connections_and_revoke_avoid_scanning_connections_map(self) -> None:
        class CountingDict(dict):
            scans = 0

            def items(self):
                CountingDict.scans += 1
                return super().items()

            def values(self):
                CountingDict.scans += 1
                return super().values()

            def keys(self):
                CountingDict.scans += 1
                return super().keys()

            def __iter__(self):
                CountingDict.scans += 1
                return super().__iter__()

        clock = _MutableClock(0.0)
        book = DeviceBook(clock=clock, revoked_connection_keep_s=0)
        book._connections = CountingDict()
        for dev_idx in range(20):
            dev = f"dev-{dev_idx}"
            book.add(_grant(dev), expires_at=3600.0)
            for conn_idx in range(10):
                self.assertTrue(book.connect(dev, f"{dev}-c-{conn_idx}").ok)

        CountingDict.scans = 0
        self.assertTrue(book.has_live_connections("dev-5"))
        self.assertFalse(book.has_live_connections("dev-missing"))
        self.assertFalse(book.has_live_connections(_PlainStrSub("dev-5")))
        named = book.revoke("dev-5")
        self.assertEqual(named, tuple(f"dev-5-c-{i}" for i in range(10)))
        self.assertEqual(CountingDict.scans, 0)
        self.assertFalse(book.has_live_connections("dev-5"))
        self.assertNotIn("dev-5", book._by_device)

        # Disconnecting every connection of a device also pops its empty reverse-index key.
        for conn_idx in range(10):
            book.disconnect(f"dev-3-c-{conn_idx}")
        self.assertFalse(book.has_live_connections("dev-3"))
        self.assertNotIn("dev-3", book._by_device)

    def test_randomized_differential_parity_with_naive_oracle(self) -> None:
        for keep in (None, 0, 5.0):
            with self.subTest(keep=keep):
                rng = random.Random(20261229 + (0 if keep is None else int(keep) + 1))
                clock = _MutableClock(100.0)
                book = DeviceBook(clock=clock, revoked_connection_keep_s=keep)
                oracle = _NaiveDeviceBookOracle(clock=clock, revoked_connection_keep_s=keep)

                devices = [f"dev-{i}" for i in range(10)]
                cids = [f"conn-{i}" for i in range(24)]
                scopes = ("read", "run.stop", "manage", "unknown")

                for idx, dev in enumerate(devices[:6]):
                    exp = 100.0 + rng.choice((10.0, 40.0, 200.0))
                    sc = ("read", "run.stop") if idx % 2 == 0 else ("read",)
                    self.assertEqual(book.add(_grant(dev, scopes=sc), expires_at=exp),
                                     oracle.add(_grant(dev, scopes=sc), expires_at=exp))

                for step in range(500):
                    op = rng.randrange(10)
                    dev = rng.choice(devices)
                    cid = rng.choice(cids)
                    sc = rng.choice(scopes)
                    if op == 0:
                        clock.now = float(clock.now) + rng.choice((0.0, 0.5, 2.0, 6.0))
                    elif op == 1:
                        exp = float(clock.now) + rng.choice((-1.0, 15.0, 80.0))
                        g = _grant(dev, scopes=("read", "run.stop"))
                        try:
                            got = book.add(g, expires_at=exp)
                        except PairingRefused as exc:
                            with self.assertRaises(PairingRefused) as oexc:
                                oracle.add(g, expires_at=exp)
                            self.assertEqual(exc.code, oexc.exception.code)
                        else:
                            self.assertEqual(got, oracle.add(g, expires_at=exp))
                    elif op == 2:
                        self.assertEqual(book.connect(dev, cid, scope=sc), oracle.connect(dev, cid, scope=sc))
                    elif op == 3:
                        expected = rng.choice((None, dev, rng.choice(devices)))
                        self.assertEqual(
                            book.check_connection(cid, sc, expected_device_id=expected),
                            oracle.check_connection(cid, sc, expected_device_id=expected),
                        )
                    elif op == 4:
                        expected = rng.choice((None, dev, rng.choice(devices)))
                        book.disconnect(cid, expected_device_id=expected)
                        oracle.disconnect(cid, expected_device_id=expected)
                    elif op == 5:
                        try:
                            got = book.revoke(dev)
                        except PairingRefused as exc:
                            with self.assertRaises(PairingRefused) as oexc:
                                oracle.revoke(dev)
                            self.assertEqual(exc.code, oexc.exception.code)
                        else:
                            self.assertEqual(got, oracle.revoke(dev))
                    elif op == 6:
                        self.assertEqual(book.admit(dev, sc), oracle.admit(dev, sc))
                    elif op == 7:
                        self.assertEqual(book.peek(dev, sc), oracle.peek(dev, sc))
                    elif op == 8:
                        self.assertEqual(book.connection_owner(cid), oracle.connection_owner(cid))
                        self.assertEqual(book.has_live_connections(dev), oracle.has_live_connections(dev))
                        self.assertEqual(book.has_any_live_connections(), oracle.has_any_live_connections())
                    else:
                        self.assertEqual(book.list(), oracle.list())

                    # Reverse-index invariant must hold after every operation.
                    expected_by_dev: dict[str, list[object]] = {}
                    for live_cid, owner in book._connections.items():
                        expected_by_dev.setdefault(owner, []).append(live_cid)
                    self.assertEqual(
                        {d: list(bucket) for d, bucket in book._by_device.items()},
                        expected_by_dev,
                        f"step={step}",
                    )
                    self.assertTrue(all(bool(bucket) for bucket in book._by_device.values()))


class ConcurrentFreeThreadedStressTests(unittest.TestCase):
    def test_concurrent_connect_disconnect_has_live_and_revoke_stay_consistent(self) -> None:
        clock = _MutableClock(100.0)
        book = DeviceBook(clock=clock, revoked_connection_keep_s=5.0)
        devices = [f"dev-{i}" for i in range(8)]
        for dev in devices:
            book.add(_grant(dev), expires_at=10_000.0)

        workers = 8
        barrier = threading.Barrier(workers)
        errors: list[BaseException] = []
        admitted_total = 0
        admitted_for_revoked: list[str] = []
        disconnected_for_revoked: set[str] = set()
        worker0_pre_revoke_disconnected: set[str] = set()
        named_on_revoke: list[str] = []
        rec_lock = threading.Lock()

        # Seed connections on dev-0 that are never disconnected so revocation is always non-vacuous.
        for idx in range(4):
            cid = f"seed-dev0-{idx}"
            self.assertTrue(book.connect("dev-0", cid).ok)
            admitted_for_revoked.append(cid)
            admitted_total += 1

        def worker(tid: int) -> None:
            nonlocal admitted_total
            try:
                barrier.wait(10.0)
                for step in range(80):
                    dev = devices[(tid + step) % len(devices)]
                    cid = f"w{tid}-s{step}"
                    dec = book.connect(dev, cid)
                    if dec.ok:
                        with rec_lock:
                            admitted_total += 1
                            if dev == "dev-0":
                                admitted_for_revoked.append(cid)
                        book.has_live_connections(dev)
                        book.connection_owner(cid)
                        book.check_connection(cid, "read", expected_device_id=dev)
                        if step % 2 == 0:
                            if dev == "dev-0":
                                with rec_lock:
                                    disconnected_for_revoked.add(cid)
                            book.disconnect(cid, expected_device_id=dev)
                            if tid == 0 and dev == "dev-0" and step < 40:
                                worker0_pre_revoke_disconnected.add(cid)
                    if tid == 0 and step == 40:
                        closed = book.revoke("dev-0")
                        with rec_lock:
                            named_on_revoke.extend(closed)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30.0)

        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertGreater(admitted_total, 4)
        self.assertGreater(len(admitted_for_revoked), 4)
        self.assertGreaterEqual(len(named_on_revoke), 4)
        self.assertGreater(len(worker0_pre_revoke_disconnected), 0)
        self.assertEqual(len(named_on_revoke), len(set(named_on_revoke)))
        self.assertTrue(worker0_pre_revoke_disconnected.isdisjoint(named_on_revoke))
        self.assertLessEqual(set(named_on_revoke), set(admitted_for_revoked))
        self.assertLessEqual(set(admitted_for_revoked) - disconnected_for_revoked, set(named_on_revoke))
        self.assertFalse(book.has_live_connections("dev-0"))

        with book._lock:
            rebuilt: dict[str, list[object]] = {}
            for live_cid, owner in book._connections.items():
                rebuilt.setdefault(owner, []).append(live_cid)
            self.assertEqual({d: list(b) for d, b in book._by_device.items()}, rebuilt)
            self.assertTrue(all(bool(b) for b in book._by_device.values()))


if __name__ == "__main__":
    unittest.main()
