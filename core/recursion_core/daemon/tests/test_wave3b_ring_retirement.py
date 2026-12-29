"""Regression tests for Wave3BRuntime detached ring teardown retirement."""

from __future__ import annotations

import gc
import inspect
import sys
import threading
import unittest
import weakref
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _runtime_wave3b as wave
from recursion_core.daemon import _wave3b_rings
from recursion_core.plugin_host import _ring_host_bridge as real_bridge


class _TrackableHost:
    def __init__(self, plugin_id: str | None) -> None:
        self.plugin_id = plugin_id
        self._ring_bridge = None


class _SyntheticAttachment:
    def __init__(
        self,
        plugin_id: str | None,
        bridge: _SyntheticBridge,
        *,
        lease: object = None,
    ) -> None:
        self.plugin_id = plugin_id
        self.state = bridge.ATTACHED
        self.lease = lease
        self._bridge = bridge

    def detach(self) -> None:
        self._bridge.detach_attachment(self)


class _SyntheticBridge:
    ATTACHED = "ATTACHED"
    DETACHED = "DETACHED"

    def __init__(self, *, detach_log: list[tuple[str | None, int]] | None = None) -> None:
        self.detach_log = detach_log if detach_log is not None else []
        self.fail_once_ids: set[int] = set()
        self.fail_counts: dict[int, int] = {}
        self.keep_lease_on_detach: set[int] = set()
        self._seq = 0

    def attach(self, host, *, plugin_id=None, **kwargs):
        self._seq += 1
        seq = self._seq
        att = _SyntheticAttachment(plugin_id, self, lease=kwargs.get("lease"))
        att.seq = seq
        if host is not None:
            host._ring_bridge = att
        return att

    def detach_attachment(self, attachment: _SyntheticAttachment) -> None:
        att_id = id(attachment)
        self.detach_log.append((attachment.plugin_id, attachment.seq))
        remaining = self.fail_counts.get(att_id, 0)
        if remaining > 0:
            self.fail_counts[att_id] = remaining - 1
            raise OSError(f"synthetic-detach-busy-{remaining}")
        if att_id in self.fail_once_ids:
            self.fail_once_ids.remove(att_id)
            raise OSError("synthetic-detach-failed-once")
        if att_id not in self.keep_lease_on_detach:
            attachment.lease = None
        attachment.state = self.DETACHED

    def detach(self, host, *, expected=None) -> None:
        att = expected if expected is not None else getattr(host, "_ring_bridge", None)
        if att is None:
            return
        self.detach_attachment(att)
        if host is not None and getattr(host, "_ring_bridge", None) is att and att.state == self.DETACHED:
            host._ring_bridge = None


def _compose_with_bridge(bridge_obj) -> wave.Wave3BRuntime:
    rt = wave.compose(lazy=True)
    orig_load = rt._load

    def custom_load(name: str):
        if name == "_ring_host_bridge":
            return bridge_obj
        return orig_load(name)

    rt._load = custom_load
    return rt


class Wave3BRingRetirementTests(unittest.TestCase):
    def test_repeated_attach_detach_cycles_retire_callbacks_and_release_hosts_synthetic(self) -> None:
        detach_log: list[tuple[str | None, int]] = []
        bridge = _SyntheticBridge(detach_log=detach_log)
        rt = _compose_with_bridge(bridge)

        host_refs: list[weakref.ReferenceType[_TrackableHost]] = []
        att_refs: list[weakref.ReferenceType[_SyntheticAttachment]] = []
        for idx in range(500):
            host = _TrackableHost("flap-plugin")
            host_refs.append(weakref.ref(host))
            att = rt.plugin_phase(host, epoch=1)
            att_refs.append(weakref.ref(att))
            self.assertEqual(len(rt._teardown_cbs), 1)
            if idx % 2 == 0:
                bridge.detach(host)
            else:
                att.detach()
            del att, host

        for _ in range(3):
            gc.collect()

        self.assertEqual(len(rt.rings), 1)
        self.assertEqual(len(rt._teardown_cbs), 1)
        # All 499 replaced hosts and attachments are immediately collectible before shutdown.
        self.assertEqual(sum(r() is not None for r in host_refs[:-1]), 0)
        self.assertEqual(sum(r() is not None for r in att_refs[:-1]), 0)
        self.assertEqual(len(rt._ring_teardowns), 1)

        rt.shutdown()
        for _ in range(3):
            gc.collect()
        self.assertEqual(rt.rings, {})
        self.assertEqual(rt._teardown_cbs, [])
        self.assertEqual(rt._ring_teardowns, {})
        self.assertEqual(sum(r() is not None for r in host_refs), 0)
        self.assertEqual(sum(r() is not None for r in att_refs), 0)

    def test_repeated_attach_detach_cycles_with_real_ring_host_bridge(self) -> None:
        rt = wave.compose(lazy=True)
        host_refs: list[weakref.ReferenceType[_TrackableHost]] = []
        att_refs: list[weakref.ReferenceType[object]] = []

        for idx in range(24):
            host = _TrackableHost("real-flap")
            host_refs.append(weakref.ref(host))
            att = rt.plugin_phase(host, epoch=1)
            att_refs.append(weakref.ref(att))
            self.assertEqual(att.state, real_bridge.ATTACHED)
            self.assertEqual(len(rt._teardown_cbs), 1)
            if idx % 2 == 0:
                real_bridge.detach(host)
                self.assertIsNone(host._ring_bridge)
            else:
                att.detach()
            self.assertEqual(att.state, real_bridge.DETACHED)
            del att, host

        for _ in range(3):
            gc.collect()

        self.assertEqual(len(rt.rings), 1)
        self.assertEqual(len(rt._teardown_cbs), 1)
        self.assertEqual(sum(r() is not None for r in host_refs[:-1]), 0)
        self.assertEqual(sum(r() is not None for r in att_refs[:-1]), 0)
        self.assertEqual(len(rt._ring_teardowns), 1)

        rt.shutdown()
        for _ in range(3):
            gc.collect()
        self.assertEqual(rt.rings, {})
        self.assertEqual(rt._teardown_cbs, [])
        self.assertEqual(rt._ring_teardowns, {})
        self.assertEqual(sum(r() is not None for r in host_refs), 0)
        self.assertEqual(sum(r() is not None for r in att_refs), 0)

    def test_distinct_detached_plugin_ids_compact_boundedly(self) -> None:
        # 1. Direct attachment.detach() across 257 distinct IDs clears stale host bindings and compacts.
        bridge = _SyntheticBridge()
        rt = _compose_with_bridge(bridge)
        host_refs: list[weakref.ReferenceType[_TrackableHost]] = []
        retained_hosts: list[_TrackableHost] = []

        for idx in range(257):
            host = _TrackableHost(f"ephemeral-{idx}")
            host_refs.append(weakref.ref(host))
            att = rt.plugin_phase(host, epoch=1)
            self.assertEqual(att.state, bridge.ATTACHED)
            # Direct attachment.detach() leaves host._ring_bridge pointing to att until compaction.
            att.detach()
            if idx < 10:
                retained_hosts.append(host)
            del att, host

        for _ in range(3):
            gc.collect()

        self.assertLessEqual(len(rt._teardown_cbs), 64)
        self.assertLessEqual(len(rt.rings), 64)
        self.assertLessEqual(sum(r() is not None for r in host_refs[10:]), 64)
        self.assertLessEqual(len(rt._ring_teardowns), 64)
        # Compacted hosts had their stale _ring_bridge cleared.
        for h in retained_hosts:
            self.assertIsNone(h._ring_bridge)
        del h
        retained_hosts.clear()

        rt.shutdown()
        for _ in range(3):
            gc.collect()
        self.assertEqual(rt.rings, {})
        self.assertEqual(rt._teardown_cbs, [])
        self.assertEqual(rt._ring_teardowns, {})
        self.assertEqual(sum(r() is not None for r in host_refs), 0)

        # 2. Rejected pipe-fallback attachments across 257 distinct IDs stay bounded.
        rt_fb = wave.compose(lazy=True)
        fb_refs: list[weakref.ReferenceType[_TrackableHost]] = []
        for idx in range(257):
            host = _TrackableHost(f"fallback-{idx}")
            fb_refs.append(weakref.ref(host))
            rej = rt_fb.plugin_phase(host, lease_provider=lambda *a, **kw: None)
            self.assertEqual((rej.state, rej.fallback_transport), (real_bridge.DETACHED, "CSLIPC01"))
            del rej, host
        for _ in range(3):
            gc.collect()
        self.assertLessEqual(len(rt_fb._teardown_cbs), 64)
        self.assertLessEqual(len(rt_fb.rings), 64)
        self.assertLessEqual(sum(r() is not None for r in fb_refs), 64)
        rt_fb.shutdown()
        for _ in range(3):
            gc.collect()
        self.assertEqual(sum(r() is not None for r in fb_refs), 0)

        # 3. 513 active -> all detach -> 2,000 same-ID cycles resets threshold and reclaims all 513.
        bridge_peak = _SyntheticBridge()
        rt_peak = _compose_with_bridge(bridge_peak)
        peak_refs: list[weakref.ReferenceType[_TrackableHost]] = []
        peak_atts: list[_SyntheticAttachment] = []
        for idx in range(513):
            host = _TrackableHost(f"peak-{idx}")
            peak_refs.append(weakref.ref(host))
            peak_atts.append(rt_peak.plugin_phase(host, epoch=1))
            del host
        for att in peak_atts:
            att.detach()
        peak_atts.clear()

        for _ in range(2000):
            host = _TrackableHost("steady-flap")
            att = rt_peak.plugin_phase(host, epoch=1)
            att.detach()
            del att, host

        for _ in range(3):
            gc.collect()
        self.assertEqual(len(rt_peak._teardown_cbs), 1)
        self.assertEqual(len(rt_peak.rings), 1)
        self.assertEqual(rt_peak._next_ring_compact, 64)
        self.assertEqual(sum(r() is not None for r in peak_refs), 0)
        rt_peak.shutdown()

    def test_reentrant_shutdown_from_retired_host_finalizer_rolls_back_new_attachment(self) -> None:
        # 1. Finalizer on retired host triggers shutdown during same-ID replacement -> new attach rolled back.
        rt = wave.compose(lazy=True)
        host_a = _TrackableHost("reenter")
        att_a = rt.plugin_phase(host_a, epoch=1)
        att_a.detach()
        finalizer_ran = []
        _keep_ref = weakref.ref(host_a, lambda _r: (finalizer_ran.append(True), rt.shutdown()))
        del att_a, host_a

        released = [0]
        lease_b = SimpleNamespace(epoch=1, live=True, release=lambda: released.__setitem__(0, released[0] + 1))
        host_b = _TrackableHost("reenter")
        with self.assertRaises(wave.Wave3BRuntimeError) as ctx:
            rt.plugin_phase(host_b, epoch=1, lease_provider=lambda *a, **kw: lease_b)
        self.assertEqual(ctx.exception.code, "E_PREEXEC_SEAM_MISSING")
        self.assertTrue(finalizer_ran)
        self.assertTrue(rt._closed)
        self.assertEqual(released[0], 1)
        self.assertIsNone(host_b._ring_bridge)
        self.assertEqual(rt._teardown_cbs, [])
        self.assertEqual(rt.rings, {})
        del _keep_ref

        # 2. If rollback itself fails after reentrant finalizer shutdown, retry callback is preserved.
        rt2 = wave.compose(lazy=True)
        host_a2 = _TrackableHost("reenter-fail")
        att_a2 = rt2.plugin_phase(host_a2, epoch=1)
        att_a2.detach()
        _keep_ref2 = weakref.ref(host_a2, lambda _r: rt2.shutdown())
        del att_a2, host_a2

        attempts = [0]

        def flaky_rel() -> None:
            attempts[0] += 1
            if attempts[0] == 1:
                raise OSError("rollback-busy")

        lease_b2 = SimpleNamespace(epoch=1, live=True, release=flaky_rel)
        with self.assertRaises(wave.Wave3BRuntimeError) as ctx2:
            rt2.plugin_phase(_TrackableHost("reenter-fail"), epoch=1, lease_provider=lambda *a, **kw: lease_b2)
        self.assertEqual(ctx2.exception.code, "E_PREEXEC_SEAM_MISSING")
        self.assertTrue(getattr(ctx2.exception, "__notes__", []))
        self.assertEqual(attempts[0], 1)
        self.assertEqual(len(rt2._teardown_cbs), 1)
        rt2.shutdown()
        self.assertEqual(attempts[0], 2)
        self.assertEqual(rt2._teardown_cbs, [])
        del _keep_ref2

    def test_compaction_exceptions_never_orphan_new_attachment(self) -> None:
        # 1. Faulty old host _ring_bridge getter during compaction is insulated; 65th attach cleans up on shutdown.
        class _BrokenHost:
            def __init__(self, pid: str) -> None:
                self.plugin_id = pid
                self._inner = None
                self.explode = False

            @property
            def _ring_bridge(self):
                if self.explode:
                    raise RuntimeError("broken-host-getter")
                return self._inner

            @_ring_bridge.setter
            def _ring_bridge(self, value) -> None:
                self._inner = value

        bridge = _SyntheticBridge()
        rt = _compose_with_bridge(bridge)
        broken = _BrokenHost("old-0")
        att0 = rt.plugin_phase(broken, epoch=1)
        att0.detach()
        broken.explode = True
        for idx in range(1, 64):
            h = _TrackableHost(f"old-{idx}")
            a = rt.plugin_phase(h, epoch=1)
            a.detach()

        h65 = _TrackableHost("new-65")
        lease65 = object()
        att65 = rt.plugin_phase(h65, epoch=1, lease=lease65)
        self.assertEqual(att65.state, bridge.ATTACHED)
        # 63 healthy old entries retired; broken old-0 + new-65 remain registered.
        self.assertEqual(len(rt._teardown_cbs), 2)
        with self.assertRaisesRegex(RuntimeError, "broken-host-getter"):
            rt.shutdown()
        self.assertEqual(att65.state, bridge.DETACHED)
        self.assertIsNone(att65.lease)
        self.assertIsNone(h65._ring_bridge)
        broken.explode = False
        rt.shutdown()
        self.assertEqual(rt._teardown_cbs, [])

        # 2. Uninsulated exception escaping retirement rolls back newly acquired attachment cleanly.
        rt2 = wave.compose(lazy=True)
        rel_calls = [0]
        lease_new = SimpleNamespace(epoch=1, live=True, release=lambda: rel_calls.__setitem__(0, rel_calls[0] + 1))
        h_new = _TrackableHost("uninsulated")
        with mock.patch.object(_wave3b_rings, "retire_before_publish", side_effect=RuntimeError("retire-boom")):
            with self.assertRaisesRegex(RuntimeError, "retire-boom"):
                rt2.plugin_phase(h_new, epoch=1, lease_provider=lambda *a, **kw: lease_new)
        self.assertEqual(rel_calls[0], 1)
        self.assertIsNone(h_new._ring_bridge)
        self.assertEqual(rt2.rings, {})
        self.assertEqual(rt2._teardown_cbs, [])
        rt2.shutdown()

    def test_same_id_replacement_clears_stale_host_binding_identity_checked_and_same_object_reuse(self) -> None:
        # 1. Same-ID replacement clears stale host._ring_bridge when it still points to retired attachment.
        rt = wave.compose(lazy=True)
        host1 = _TrackableHost("swap-clear")
        att1 = rt.plugin_phase(host1, epoch=1)
        att1.detach()
        self.assertIs(host1._ring_bridge, att1)
        host2 = _TrackableHost("swap-clear")
        att2 = rt.plugin_phase(host2, epoch=1)
        self.assertIsNone(host1._ring_bridge)
        self.assertIs(host2._ring_bridge, att2)
        rt.shutdown()
        self.assertIsNone(host1._ring_bridge)
        self.assertIsNone(host2._ring_bridge)

        # 2. Identity check: does NOT clear host1._ring_bridge if host1 was rebound externally.
        rt2 = wave.compose(lazy=True)
        host_ext = _TrackableHost("swap-identity")
        att_old = rt2.plugin_phase(host_ext, epoch=1)
        att_old.detach()
        host_ext._ring_bridge = None
        ext_att = real_bridge.attach(host_ext, plugin_id="swap-identity", epoch=1)
        self.addCleanup(ext_att.detach)
        att_rep = rt2.plugin_phase(_TrackableHost("swap-identity"), epoch=1)
        self.assertIs(host_ext._ring_bridge, ext_att)
        self.assertEqual(ext_att.state, real_bridge.ATTACHED)
        rt2.shutdown()
        self.assertEqual(att_rep.state, real_bridge.DETACHED)
        self.assertIs(host_ext._ring_bridge, ext_att)

        # 3. Synthetic same-object reuse across distinct hosts clears old host binding and keeps 1 callback.
        log: list[tuple[str | None, int]] = []
        bridge_re = _SyntheticBridge(detach_log=log)
        shared_att = _SyntheticAttachment("reuse", bridge_re)
        shared_att.seq = 1

        def reuse_attach(host, *, plugin_id=None, **kw):
            shared_att.state = bridge_re.ATTACHED
            if host is not None:
                host._ring_bridge = shared_att
            return shared_att

        bridge_re.attach = reuse_attach
        rt3 = _compose_with_bridge(bridge_re)
        h_re1 = _TrackableHost("reuse")
        h_re2 = _TrackableHost("reuse")
        rt3.plugin_phase(h_re1, epoch=1)
        shared_att.detach()
        self.assertIs(h_re1._ring_bridge, shared_att)
        rt3.plugin_phase(h_re2, epoch=1)
        self.assertIsNone(h_re1._ring_bridge)
        self.assertIs(h_re2._ring_bridge, shared_att)
        self.assertEqual(len(rt3._teardown_cbs), 1)
        self.assertEqual(len(rt3._ring_teardowns), 1)
        log.clear()
        rt3.shutdown()
        self.assertEqual(log, [("reuse", 1)])
        self.assertIsNone(h_re2._ring_bridge)
        self.assertEqual(rt3._teardown_cbs, [])

    def test_base_exception_interrupt_windows_never_strand_callbacks_or_double_detach(self) -> None:
        # 1. KeyboardInterrupt mid-compaction still drops already-popped callbacks from _teardown_cbs.
        class _InterruptHost:
            def __init__(self, pid: str) -> None:
                self.plugin_id = pid
                self._inner = None
                self.interrupt = False

            @property
            def _ring_bridge(self):
                if self.interrupt:
                    raise KeyboardInterrupt("mid-compaction-interrupt")
                return self._inner

            @_ring_bridge.setter
            def _ring_bridge(self, value) -> None:
                self._inner = value

        bridge = _SyntheticBridge()
        rt = _compose_with_bridge(bridge)
        for idx in range(63):
            h = _TrackableHost(f"pre-{idx}")
            a = rt.plugin_phase(h, epoch=1)
            a.detach()
        last_host = _InterruptHost("pre-63")
        last_att = rt.plugin_phase(last_host, epoch=1)
        last_att.detach()
        last_host.interrupt = True

        h65 = _TrackableHost("new-65")
        lease65 = object()
        with self.assertRaises(KeyboardInterrupt):
            rt.plugin_phase(h65, epoch=1, lease=lease65)
        # First 63 callbacks were drained in finally; only the interrupted pre-63 remains.
        self.assertEqual(len(rt._ring_teardowns), 1)
        self.assertEqual(len(rt._teardown_cbs), 1)
        self.assertIsNone(h65._ring_bridge)
        last_host.interrupt = False
        rt.shutdown()
        self.assertEqual(rt._teardown_cbs, [])
        self.assertEqual(rt._ring_teardowns, {})

        # 2. KeyboardInterrupt at every post-attach line through return rolls back with <= 1 detach.
        plugin_phase_code = wave.Wave3BRuntime.plugin_phase.__code__
        src_lines, start_lineno = inspect.getsourcelines(wave.Wave3BRuntime.plugin_phase)
        attach_lineno = next(start_lineno + i for i, t in enumerate(src_lines) if "bridge.attach(" in t)
        return_lineno = next(start_lineno + i for i, t in enumerate(src_lines) if t.strip() == "return attachment")
        log2: list[tuple[str | None, int]] = []
        bridge2 = _SyntheticBridge(detach_log=log2)
        rt2 = _compose_with_bridge(bridge2)
        post_attach_lines: list[int] = []
        seen_lines: set[int] = set()
        recording = False
        orig_attach = bridge2.attach

        def mark_attach(host, **kw):
            nonlocal recording
            att = orig_attach(host, **kw)
            recording = True
            return att

        def discover_tracer(frame, event, _arg):
            if recording and frame.f_code is plugin_phase_code and event == "line":
                if attach_lineno < frame.f_lineno <= return_lineno and frame.f_lineno not in seen_lines:
                    seen_lines.add(frame.f_lineno)
                    post_attach_lines.append(frame.f_lineno)
            return discover_tracer

        bridge2.attach = mark_attach
        sys.settrace(discover_tracer)
        try:
            a_probe = rt2.plugin_phase(_TrackableHost("probe"), epoch=1)
        finally:
            sys.settrace(None)
        bridge2.attach = orig_attach
        bridge2.detach(None, expected=a_probe)
        rt2.shutdown()
        self.assertGreaterEqual(len(post_attach_lines), 8)

        for target_lineno in post_attach_lines:
            run_log: list[tuple[str | None, int]] = []
            br = _SyntheticBridge(detach_log=run_log)
            rt_i = _compose_with_bridge(br)
            host_i = _TrackableHost("B")
            fired = armed = False
            orig_a = br.attach

            def arm_attach(h, **kw):
                nonlocal armed
                res = orig_a(h, **kw)
                armed = True
                return res

            def inject_tracer(frame, event, _arg):
                nonlocal fired
                if armed and not fired and frame.f_code is plugin_phase_code and event == "line" and frame.f_lineno == target_lineno:
                    fired = True
                    raise KeyboardInterrupt(f"interrupt-line-{target_lineno}")
                return inject_tracer

            br.attach = arm_attach
            sys.settrace(inject_tracer)
            try:
                with self.assertRaises(KeyboardInterrupt):
                    rt_i.plugin_phase(host_i, epoch=1, lease=object())
            finally:
                sys.settrace(None)
            self.assertTrue(fired, f"did not fire at line {target_lineno}")
            self.assertIsNone(host_i._ring_bridge, f"stale host binding at line {target_lineno}")
            self.assertEqual(rt_i.rings, {}, f"leaked ring entry at line {target_lineno}")
            self.assertEqual(rt_i._teardown_cbs, [], f"leaked callback at line {target_lineno}")
            self.assertEqual(rt_i._ring_teardowns, {}, f"leaked teardown map at line {target_lineno}")
            rt_i.shutdown()
            self.assertEqual(run_log, [("B", 1)], f"bad detach count at line {target_lineno}: {run_log}")

    def test_live_attachments_teardown_in_lifo_order_after_retirements(self) -> None:
        events: list[tuple[str | None, int]] = []
        bridge = _SyntheticBridge(detach_log=events)
        rt = _compose_with_bridge(bridge)

        h_a1 = _TrackableHost("alpha")
        att_a1 = rt.plugin_phase(h_a1, epoch=1)
        h_b1 = _TrackableHost("beta")
        att_b1 = rt.plugin_phase(h_b1, epoch=1)
        rt._teardown_cbs.append(lambda: events.append(("custom", 0)))
        h_c = _TrackableHost("gamma")
        att_c = rt.plugin_phase(h_c, epoch=1)

        # Cycle beta 3 times and trigger bulk compaction (>64 detached IDs) while alpha/gamma stay live.
        bridge.detach(h_b1)
        last_b = att_b1
        for _ in range(3):
            hb = _TrackableHost("beta")
            last_b = rt.plugin_phase(hb, epoch=1)
            bridge.detach(hb)
        for idx in range(70):
            ht = _TrackableHost(f"temp-{idx}")
            at = rt.plugin_phase(ht, epoch=1)
            at.detach()
        h_b_live = _TrackableHost("beta")
        att_b_live = rt.plugin_phase(h_b_live, epoch=1)

        # Detach and re-attach alpha so alpha becomes the newest live attachment.
        bridge.detach(h_a1)
        h_a_live = _TrackableHost("alpha")
        att_a_live = rt.plugin_phase(h_a_live, epoch=1)

        events.clear()
        self.assertLess(len(rt._teardown_cbs), 20)
        rt.shutdown()

        expected_lifo = [
            ("alpha", att_a_live.seq),
            ("beta", att_b_live.seq),
            ("gamma", att_c.seq),
            ("custom", 0),
        ]
        live_events = [e for e in events if e[0] in ("alpha", "beta", "gamma", "custom")]
        self.assertEqual(live_events, expected_lifo)
        self.assertNotIn(("alpha", att_a1.seq), events)
        self.assertNotIn(("beta", att_b1.seq), events)
        self.assertNotIn(("beta", last_b.seq), events)
        self.assertEqual(rt._teardown_cbs, [])
        self.assertEqual(rt._ring_teardowns, {})

    def test_failed_detach_and_incomplete_cleanup_are_preserved_and_retried(self) -> None:
        # 1. Real bridge: failed detach blocks replacement and retries on shutdown until success.
        rt = wave.compose(lazy=True)
        attempts = [0]

        def flaky_release() -> None:
            attempts[0] += 1
            if attempts[0] <= 2:
                raise OSError(f"lease-busy-{attempts[0]}")

        flaky_lease = SimpleNamespace(epoch=1, live=True, release=flaky_release)
        host = _TrackableHost("flaky")
        host_ref = weakref.ref(host)
        att = rt.plugin_phase(host, epoch=1, lease_provider=lambda *a, **kw: flaky_lease)

        with self.assertRaisesRegex(OSError, "lease-busy-1"):
            real_bridge.detach(host)
        self.assertNotEqual(att.state, real_bridge.DETACHED)
        with self.assertRaises(wave.Wave3BRuntimeError) as ctx:
            rt.plugin_phase(_TrackableHost("flaky"), epoch=1)
        self.assertEqual(ctx.exception.code, "E_RING_LEASE_REFUSED")
        self.assertEqual(len(rt._teardown_cbs), 1)

        with self.assertRaisesRegex(OSError, "lease-busy-2"):
            rt.shutdown()
        self.assertEqual(attempts[0], 2)
        self.assertEqual(len(rt._teardown_cbs), 1)

        rt.shutdown()
        self.assertEqual(attempts[0], 3)
        self.assertEqual(att.state, real_bridge.DETACHED)
        self.assertEqual(rt._teardown_cbs, [])
        self.assertEqual(rt._ring_teardowns, {})
        del att, host
        for _ in range(3):
            gc.collect()
        self.assertIsNone(host_ref())

        # 2. Synthetic incomplete detach (state=DETACHED but lease still non-None): not retired.
        detach_log: list[tuple[str | None, int]] = []
        bridge = _SyntheticBridge(detach_log=detach_log)
        rt2 = _compose_with_bridge(bridge)
        h_inc = _TrackableHost("incomplete")
        att_inc = rt2.plugin_phase(h_inc, epoch=1, lease=object())
        bridge.keep_lease_on_detach.add(id(att_inc))
        bridge.detach(h_inc)
        self.assertEqual(att_inc.state, bridge.DETACHED)
        self.assertIsNotNone(att_inc.lease)
        bridge.keep_lease_on_detach.discard(id(att_inc))

        h_next = _TrackableHost("incomplete")
        att_next = rt2.plugin_phase(h_next, epoch=1)
        self.assertEqual(len(rt2._teardown_cbs), 2)
        detach_log.clear()
        rt2.shutdown()
        self.assertEqual(detach_log, [("incomplete", att_next.seq), ("incomplete", att_inc.seq)])
        self.assertIsNone(att_inc.lease)
        self.assertEqual(rt2._teardown_cbs, [])
        self.assertEqual(rt2._ring_teardowns, {})

        # 3. Failed rollback callback on one attachment is unaffected by replacing another detached one.
        bridge3 = _SyntheticBridge()
        rt3 = _compose_with_bridge(bridge3)
        h1 = _TrackableHost("iso")
        att1 = rt3.plugin_phase(h1, epoch=1)

        orig_attach = bridge3.attach

        def fail_rollback_attach(h, **kw):
            a = orig_attach(h, **kw)
            bridge3.fail_once_ids.add(id(a))
            return a

        bridge3.attach = fail_rollback_attach
        # Reentrant duplicate raises after attach -> rollback fails once -> retained in _teardown_cbs.
        orig_assert = rt3.assert_preexec_ready
        seen_calls = [0]

        def fail_second_check():
            seen_calls[0] += 1
            if seen_calls[0] == 2:
                raise wave.Wave3BRuntimeError("E_PREEXEC_SEAM_MISSING", "transient-check")
            return orig_assert()

        bridge3.detach(h1)
        rt3.assert_preexec_ready = fail_second_check
        with self.assertRaises(wave.Wave3BRuntimeError):
            rt3.plugin_phase(_TrackableHost("iso"), epoch=1)
        rt3.assert_preexec_ready = orig_assert
        bridge3.attach = orig_attach
        # Both att1 (detached) and failed-rollback callback are currently present.
        self.assertEqual(len(rt3._teardown_cbs), 2)

        # Replacing detached att1 retires only att1, keeping the failed-rollback callback + new att3.
        h3 = _TrackableHost("iso")
        rt3.plugin_phase(h3, epoch=1)
        self.assertEqual(len(rt3._teardown_cbs), 2)
        rt3.shutdown()
        self.assertEqual(rt3._teardown_cbs, [])
        self.assertEqual(rt3._ring_teardowns, {})

    def test_concurrent_attach_detach_and_shutdown_freethreaded(self) -> None:
        rt = wave.compose(lazy=True)
        n_workers = 4
        start_barrier = threading.Barrier(n_workers + 1, timeout=5.0)
        milestone_reached = threading.Event()
        completed_lock = threading.Lock()
        completed_cycles = 0
        max_observed_cbs = 0
        unexpected_errors: list[BaseException] = []
        host_refs: list[weakref.ReferenceType[_TrackableHost]] = []
        release_counts: list[list[int]] = []
        refs_lock = threading.Lock()

        def worker(wid: int) -> None:
            nonlocal completed_cycles, max_observed_cbs
            pid = f"shared-{wid % 2}"
            start_barrier.wait()
            for step in range(25):
                host = _TrackableHost(pid)
                rel: list[int] = []
                lease = SimpleNamespace(epoch=1, live=True, release=lambda r=rel: r.append(1))
                try:
                    att = rt.plugin_phase(host, epoch=1, lease_provider=lambda *a, **kw: lease)
                except wave.Wave3BRuntimeError as exc:
                    if exc.code in ("E_RING_LEASE_REFUSED", "E_PREEXEC_SEAM_MISSING"):
                        continue
                    unexpected_errors.append(exc)
                    return
                except BaseException as exc:  # noqa: BLE001
                    unexpected_errors.append(exc)
                    return
                with refs_lock:
                    host_refs.append(weakref.ref(host))
                    release_counts.append(rel)
                with rt._lock:
                    cb_count = len(rt._teardown_cbs)
                    if cb_count > max_observed_cbs:
                        max_observed_cbs = cb_count
                try:
                    if step % 2 == 0:
                        real_bridge.detach(host)
                    else:
                        att.detach()
                except BaseException as exc:  # noqa: BLE001
                    unexpected_errors.append(exc)
                    return
                with completed_lock:
                    completed_cycles += 1
                    if completed_cycles >= 20:
                        milestone_reached.set()

        def closer() -> None:
            start_barrier.wait()
            milestone_reached.wait(timeout=5.0)
            try:
                rt.shutdown()
            except BaseException as exc:  # noqa: BLE001
                unexpected_errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(n_workers)]
        closer_thread = threading.Thread(target=closer, daemon=True)
        for t in threads:
            t.start()
        closer_thread.start()
        for t in threads:
            t.join(timeout=15.0)
            self.assertFalse(t.is_alive())
        closer_thread.join(timeout=15.0)
        self.assertFalse(closer_thread.is_alive())

        self.assertEqual(unexpected_errors, [])
        self.assertGreaterEqual(completed_cycles, 20)
        self.assertLessEqual(max_observed_cbs, 2)
        self.assertEqual(rt.rings, {})
        self.assertEqual(rt._teardown_cbs, [])
        self.assertEqual(rt._ring_teardowns, {})
        # Every acquired lease released exactly once under concurrent detach/shutdown overlap.
        self.assertTrue(release_counts)
        self.assertTrue(all(len(r) == 1 for r in release_counts), release_counts)
        for _ in range(3):
            gc.collect()
        self.assertEqual(sum(r() is not None for r in host_refs), 0)


if __name__ == "__main__":
    unittest.main()
