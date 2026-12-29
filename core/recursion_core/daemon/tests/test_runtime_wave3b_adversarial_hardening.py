"""Adversarial concurrency, lifecycle, fork, shadow, and parity hardening tests."""
from __future__ import annotations

import array
import importlib
import os
import sqlite3
import sys
import threading
import unittest
from types import ModuleType, SimpleNamespace
from unittest import mock

from recursion_core import _native
from recursion_core.daemon import _runtime_wave3b as wave
from recursion_core.events.tests.sqlite_wal_stub import REPAIRED
from recursion_core.plugin_host import _ring_host_bridge as bridge
from recursion_core.plugin_host import shm_ring as wire
from recursion_core.plugin_security import _native_dispatch as dispatch
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused

canonical_mod = importlib.import_module("recursion_core.plugin_security.canonical")

KEY, SIG = signing._KAT_KEY, signing._KAT_SIG
SIZE = wire.DATA_OFF + wire.MIN_DATA_LEN


def _ext(**overrides):
    tag = _native.build_tag()
    mod = ModuleType(_native.MODULE)
    mod.BUILD_TAG = tag
    mod.NATIVE_VERSION = f"csl-native/0.1.0-beta.1/{tag}"
    mod.is_fork_poisoned = lambda: False
    mod.crc32c_masked = mock.Mock(side_effect=dispatch._crc)
    mod.jcs_canonicalize = mock.Mock(side_effect=dispatch._canonicalize)
    mod.jcs_parse_strict = mock.Mock(side_effect=dispatch._parse)
    mod.ed25519_verify_strict = mock.Mock(side_effect=lambda k, m, s: (k, s, m) == (KEY, SIG, b""))
    mod.mldsa65_verify = mock.Mock(return_value=False)
    vars(mod).update(overrides)
    return mod


def _py_backend():
    check = mock.Mock(spec=(), side_effect=lambda k, s, m: (k, s, m) == (KEY, SIG, b""))
    return check, (object, object), mock.Mock(spec=(), return_value=False), "48.test"


class RuntimeHardeningTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(sqlite3, "sqlite_version", REPAIRED))
        self.enterContext(mock.patch.dict(os.environ, RECURSION_NATIVE="0"))

    def start(self, cfg=None, db=None, *, lazy=False):
        rt = wave.compose(cfg, db, lazy=lazy)
        self.addCleanup(rt.shutdown)
        return rt

    def refused(self, code, fn, *args, error=wave.Wave3BRuntimeError, **kwargs):
        with self.assertRaises(error) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_spawn_concurrent_shutdown_never_raises_attribute_error(self):
        errors = []
        for _ in range(30):
            rt = wave.compose(lazy=True)
            seam = SimpleNamespace(
                spawn_via_trampoline=lambda spec, **kw: 123,
                scrub_env=lambda env: dict(env),
            )
            rt._load = lambda name, orig=rt._load: seam if name == "preexec_seam" else orig(name)
            barrier = threading.Barrier(3)

            def do_spawn():
                try:
                    barrier.wait()
                    rt.spawn(object())
                except wave.Wave3BRuntimeError as exc:
                    if exc.code != "E_PREEXEC_SEAM_MISSING":
                        errors.append(exc)
                except BaseException as exc:
                    errors.append(exc)

            def do_shutdown():
                try:
                    barrier.wait()
                    rt.shutdown()
                except BaseException as exc:
                    errors.append(exc)

            t1 = threading.Thread(target=do_spawn)
            t2 = threading.Thread(target=do_spawn)
            t3 = threading.Thread(target=do_shutdown)
            for t in (t1, t2, t3):
                t.start()
            for t in (t1, t2, t3):
                t.join()
        self.assertEqual(errors, [])

    def test_shutdown_blocks_reentrant_attach_and_supports_retry(self):
        rt = self.start()
        reentrant_err = []
        attempts = [0]

        def cb():
            attempts[0] += 1
            if attempts[0] == 1:
                try:
                    rt.plugin_phase(SimpleNamespace(plugin_id="late"), epoch=1)
                except wave.Wave3BRuntimeError as exc:
                    reentrant_err.append(exc.code)
                rt.shutdown()  # recursive call must not close stacks out from under drain
                raise OSError("transient")

        rt._teardown_cbs.append(cb)
        with self.assertRaises(OSError):
            rt.shutdown()
        self.assertEqual(reentrant_err, ["E_PREEXEC_SEAM_MISSING"])
        self.assertEqual(attempts[0], 1)
        rt.shutdown()
        self.assertEqual(attempts[0], 2)

    def test_cow_reentrant_shutdown_and_retryable_release(self):
        rt = self.start()
        cow = rt._cow
        src = os.path.dirname(__file__)

        # 1. Reentrant shutdown during select releases handle immediately.
        backend1 = mock.Mock(tier=cow.CowTier.LINUX_BTRFS_SNAPSHOT)
        backend1.probe.return_value = cow.ProbeResult(backend1.tier, True, "linux", "btrfs", True)

        def provision_and_close(s, n):
            h = cow.CowHandle(backend1.tier, s, s.parent, cow.Isolation.ADVERSARIAL, n)
            rt.shutdown()
            return h

        backend1.provision.side_effect = provision_and_close
        self.refused("E_COW_TIER_UNAVAILABLE", rt.provision_cow, src, 1, platform_override="linux", backends=[backend1])
        backend1.release.assert_called_once()
        self.assertEqual(rt._teardown_cbs, [])

        # 2. Reentrant close + repeated release failures queue once and drain cleanly once release succeeds.
        rt_re = self.start()
        backend_re = mock.Mock(tier=cow.CowTier.LINUX_BTRFS_SNAPSHOT)
        backend_re.probe.return_value = cow.ProbeResult(backend_re.tier, True, "linux", "btrfs", True)
        backend_re.release.side_effect = [OSError("busy1"), OSError("busy2"), None]
        re_holder = []

        def provision_close_flaky(s, n):
            h = cow.CowHandle(backend_re.tier, s, s.parent, cow.Isolation.ADVERSARIAL, n)
            re_holder.append(h)
            rt_re.shutdown()
            return h

        backend_re.provision.side_effect = provision_close_flaky
        exc = self.refused("E_COW_TIER_UNAVAILABLE", rt_re.provision_cow, src, 1, platform_override="linux", backends=[backend_re])
        self.assertTrue(getattr(exc, "__notes__", []))
        self.assertEqual((backend_re.release.call_count, len(rt_re._teardown_cbs)), (1, 1))
        with self.assertRaisesRegex(OSError, "busy2"):
            rt_re.shutdown()
        self.assertEqual((backend_re.release.call_count, len(rt_re._teardown_cbs)), (2, 1))
        self.assertFalse(re_holder[0].released)
        rt_re.shutdown()
        self.assertEqual((backend_re.release.call_count, rt_re._teardown_cbs, re_holder[0].released), (3, [], True))

        # 3. Four consecutive CoW release failures perform 1 attempt per shutdown, 0 duplicates, then drain cleanly.
        rt2 = self.start()
        backend2 = mock.Mock(tier=cow.CowTier.LINUX_BTRFS_SNAPSHOT)
        backend2.probe.return_value = cow.ProbeResult(backend2.tier, True, "linux", "btrfs", True)
        backend2.provision.return_value = cow.CowHandle(
            backend2.tier, cow.Path(src), cow.Path(src).parent, cow.Isolation.ADVERSARIAL, 1
        )
        backend2.release.side_effect = [OSError("busy1"), OSError("busy2"), OSError("busy3"), OSError("busy4"), None]
        handle = rt2.provision_cow(src, 1, platform_override="linux", backends=[backend2])
        for attempt in range(1, 5):
            with self.assertRaisesRegex(OSError, f"busy{attempt}"):
                rt2.shutdown()
            self.assertEqual(backend2.release.call_count, attempt)
            self.assertEqual(len(rt2._teardown_cbs), 1)
            self.assertFalse(handle.released)
        rt2.shutdown()
        self.assertEqual((backend2.release.call_count, rt2._teardown_cbs, handle.released), (5, [], True))
        rt2.shutdown()
        self.assertEqual(backend2.release.call_count, 5)

    def test_plugin_phase_duplicate_none_rollback_retry_and_replacement_identity(self):
        rt = self.start()
        # Anonymous plugin_id=None duplicate refused.
        anon = rt.plugin_phase(SimpleNamespace(), epoch=1)
        self.assertEqual(anon.state, bridge.ATTACHED)
        self.refused("E_RING_LEASE_REFUSED", rt.plugin_phase, SimpleNamespace(), epoch=1)
        rt.shutdown()

        # Reentrant plugin_phase with same id refused.
        rt2 = self.start()
        nested_err = []

        def reentrant_lease(pid, epoch=1):
            try:
                rt2.plugin_phase(SimpleNamespace(plugin_id=pid), epoch=epoch)
            except wave.Wave3BRuntimeError as exc:
                nested_err.append(exc.code)
            return SimpleNamespace(epoch=epoch, live=True, release=mock.Mock())

        att = rt2.plugin_phase(SimpleNamespace(plugin_id="dup"), lease_provider=reentrant_lease)
        self.assertEqual(att.state, bridge.ATTACHED)
        self.assertEqual(nested_err, ["E_RING_LEASE_REFUSED"])

        # Replacement attachment on same host is not detached by old release callback.
        host = SimpleNamespace(plugin_id="swap")
        old_att = rt2.plugin_phase(host, epoch=1)
        old_att.detach()
        host._ring_bridge = None
        new_att = bridge.attach(host, plugin_id="swap", epoch=1)
        self.addCleanup(new_att.detach)
        rt2.shutdown()
        self.assertIs(host._ring_bridge, new_att)
        self.assertEqual(new_att.state, bridge.ATTACHED)

        # Rollback cleanup failure retains original readiness error and retry callback.
        rt3 = self.start()
        flaky = SimpleNamespace(release=mock.Mock(side_effect=[OSError("busy"), None]))

        def close_during_acquire(*a, **kw):
            rt3.shutdown()
            return flaky

        exc = self.refused("E_PREEXEC_SEAM_MISSING", rt3.plugin_phase, SimpleNamespace(plugin_id="rb"), lease_provider=close_during_acquire)
        self.assertTrue(getattr(exc, "__notes__", []))
        self.assertEqual(flaky.release.call_count, 1)
        rt3.shutdown()
        self.assertEqual(flaky.release.call_count, 2)

    def test_lazy_stage_failure_cleanup_and_plane_b_atomicity(self):
        # Failed lazy S1 closes opened plane_a immediately and does not cache attributes.
        closed = []
        fake_pa = SimpleNamespace(close=lambda: closed.append("pa"))
        fake_telemetry = SimpleNamespace(open_plane_a=lambda *a, **kw: fake_pa)
        fake_split = SimpleNamespace(
            NullTelemetry=type("NT", (), {}),
            SplitPlane=mock.Mock(side_effect=RuntimeError("split_boom")),
        )
        rt = self.start(lazy=True)
        orig = rt._load
        rt._load = lambda k: fake_telemetry if k == "plane_a_telemetry" else (fake_split if k == "split_plane" else orig(k))
        with self.assertRaisesRegex(RuntimeError, "split_boom"):
            _ = rt.split_plane
        self.assertEqual(closed, ["pa"])
        self.assertFalse(hasattr(rt, "_plane_a"))
        self.assertFalse(hasattr(rt, "_split_plane"))

        # Writer failure rolls back published local stage_results and lazy attributes.
        calls = [0]

        def flaky_writer(res):
            calls[0] += 1
            if calls[0] > 8:
                raise RuntimeError("ledger_full")

        rt2 = self.start(db=flaky_writer, lazy=True)
        before_len = len(rt2.stage_results)
        with self.assertRaisesRegex(RuntimeError, "ledger_full"):
            _ = rt2.escrow_ledger
        self.assertEqual(len(rt2.stage_results), before_len)
        self.assertFalse(hasattr(rt2, "_escrow_ledger"))

    def test_stale_skew_diagnostics_not_reused_when_module_absent(self):
        skewed = SimpleNamespace(BUILD_TAG="incompatible", NATIVE_VERSION="incompatible")
        with (
            mock.patch.dict(os.environ, RECURSION_NATIVE="auto"),
            mock.patch.multiple(dispatch, _GIL_REENABLED=False, _SHADOW_DISABLED=False, _DIAGNOSTICS={}, _CACHE=(None,) * 4),
        ):
            with mock.patch.dict(sys.modules, {_native.MODULE: skewed}):
                with self.assertLogs(wave.__name__, level="WARNING"):
                    rt1 = self.start()
                self.assertEqual(rt1.stage_results[0].reason, "E_NATIVE_VERSION_SKEW")
            with mock.patch.dict(sys.modules, {_native.MODULE: None}):
                rt2 = self.start()
                self.assertEqual(rt2.stage_results[0], wave.StageResult("S0_dispatch", "ready", ""))
                self.assertEqual(rt2.native_mode, wave.MODE_PY)

    def test_plane_a_unrelated_oserror_not_classified_as_key_unavailable(self):
        load = wave._lazy_import_table()
        fake_tel = SimpleNamespace(open_plane_a=mock.Mock(side_effect=OSError("disk_fault")))
        with mock.patch.object(wave, "_lazy_import_table", return_value=lambda k: fake_tel if k == "plane_a_telemetry" else load(k)):
            with self.assertRaisesRegex(OSError, "disk_fault"):
                wave.compose({"plane_a_path": "unused", "plane_a_driver": object()})

    def test_lpac_argv_46_allowed_and_post_resume_class46_banned(self):
        backend = mock.Mock(class46_calls=0, calls=[])
        backend.create_job.return_value = 5
        backend.create_profile.return_value = "S-1-15-2-1"
        backend.create_desktop.return_value = (6, 7)
        backend.access_check.return_value = (True, 2)
        rt = self.start({"lpac_profile": {"worker_argv": ["python", "46"]}, "lpac_backend": backend})
        self.assertEqual(rt.stage_results[3].state, "ready")

        bad_backend = mock.Mock(class46_calls=0, calls=[])
        bad_backend.create_job.return_value = 5
        bad_backend.create_profile.return_value = "S-1-15-2-1"
        bad_backend.create_desktop.return_value = (6, 7)
        bad_backend.access_check.return_value = (True, 2)

        def sneaky_resume(slot):
            bad_backend.class46_calls += 1

        bad_backend.resume_thread.side_effect = sneaky_resume
        self.refused("E_LPAC_CLASS46_BANNED", wave.compose, {"lpac_backend": bad_backend})

    def test_uninitialized_runtime_and_fork_poisoning_and_platform_norm(self):
        raw_rt = wave.Wave3BRuntime()
        self.refused("E_COW_TIER_UNAVAILABLE", raw_rt.provision_cow, ".")
        self.refused("E_CUA_ESCROW_LAYER", raw_rt.verify_escrow_target, {}, {}, {}, {}, {})

        rt = self.start({"cow_options": {"platform_override": "Windows"}})
        self.assertIsNotNone(rt.cow_backend)
        with mock.patch.object(wave.os, "getpid", return_value=os.getpid() + 1):
            self.refused("E_NATIVE_FORK_POISONED", rt.spawn, object())
            self.refused("E_NATIVE_FORK_POISONED", rt.provision_cow, ".")
            self.refused("E_NATIVE_FORK_POISONED", rt.plugin_phase, SimpleNamespace(), epoch=1)


class BridgeHardeningTests(unittest.TestCase):
    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(bridge.RingHostBridgeError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_post_io_lease_exception_fences_and_releases_pins(self):
        armed = [False]
        checks = [0]

        def flaky_live():
            if armed[0]:
                checks[0] += 1
                if checks[0] == 2:
                    raise OSError("lease_rpc_down")
            return True

        lease = SimpleNamespace(live=flaky_live, revoke=mock.Mock())
        link = bridge.attach(None, lease_provider=lambda *a, **kw: lease)
        self.addCleanup(link.detach)
        link.push(1, b"hello")
        if link.ring.mode != wire.ExecutionMode.PY_VALIDATED:
            armed[0] = True
            self.refused(bridge.E_RING_LEASE_REFUSED, link.pop_lease)
            self.assertEqual(link.state, bridge.FENCED)
            self.assertEqual(link._pins, set())
            self.assertEqual(link.ring.pins_issued, link.ring.pins_released)
            lease.revoke.assert_called_once()

    def test_failed_detach_blocks_replacement_until_retry_succeeds(self):
        host = SimpleNamespace(plugin_id="p1")
        lease = SimpleNamespace(release=mock.Mock(side_effect=[OSError("busy"), None]))
        link = bridge.attach(host, lease_provider=lambda *a, **kw: lease)
        with self.assertRaises(OSError):
            bridge.detach(host)
        self.assertNotEqual(link.state, bridge.DETACHED)
        self.refused(bridge.E_RING_LEASE_REFUSED, bridge.attach, host)
        bridge.detach(host)
        self.assertEqual(link.state, bridge.DETACHED)
        self.assertIsNone(host._ring_bridge)
        link2 = bridge.attach(host)
        self.addCleanup(link2.detach)
        self.assertEqual(link2.state, bridge.ATTACHED)

    def test_reentrant_release_runs_once_and_strict_refusal_preserves_host(self):
        count = [0]
        holder = []

        def release():
            count[0] += 1
            if count[0] == 1:
                holder[0].detach()

        lease = SimpleNamespace(release=release)
        link = bridge.attach(None, lease_provider=lambda *a, **kw: lease)
        holder.append(link)
        link.detach()
        self.assertEqual(count[0], 1)

        host = SimpleNamespace(plugin_id="strict")
        self.refused(bridge.E_RING_LEASE_REFUSED, bridge.attach, host, lease_provider=lambda *a, **kw: None)
        self.assertFalse(hasattr(host, "_ring_bridge"))

    def test_reentrant_detach_inside_seal_checker_does_not_deadlock(self):
        # Plain deferred detach via bridge.detach(host) clears host._ring_bridge cleanly.
        host = SimpleNamespace(plugin_id="seal-detach")
        link = bridge.attach(host)
        self.addCleanup(lambda: bridge.detach(host))
        link.push(1, b"msg")

        def checker():
            bridge.detach(host)
            return True

        link.ring.seal_checker = checker
        self.refused(bridge.E_RING_LEASE_REFUSED, link.pop)
        self.assertEqual(link.state, bridge.DETACHED)
        self.assertIsNone(host._ring_bridge)
        self.assertTrue(link.ring._closed)

        # Deferred detach followed by reentrant fence honors DETACHED and allows re-attach.
        host_a = SimpleNamespace(plugin_id="seal-detach-fence")
        link_a = bridge.attach(host_a)
        self.addCleanup(lambda: bridge.detach(host_a))
        link_a.push(1, b"msg")

        def checker_detach_then_fence():
            bridge.detach(host_a)
            link_a.fence("late")
            return True

        link_a.ring.seal_checker = checker_detach_then_fence
        exc_a = self.refused(bridge.E_RING_LEASE_REFUSED, link_a.pop)
        self.assertIn("late", exc_a.detail)
        self.assertEqual(link_a.state, bridge.DETACHED)
        self.assertTrue(link_a.revoked)
        self.assertIsNone(host_a._ring_bridge)
        reattached_a = bridge.attach(host_a)
        self.addCleanup(lambda: bridge.detach(host_a))
        self.assertEqual(reattached_a.state, bridge.ATTACHED)

        # Deferred detach followed by _FAULTS error (E_RING_CRC) fences and honors DETACHED.
        host_b = SimpleNamespace(plugin_id="seal-detach-fault")
        link_b = bridge.attach(host_b)
        self.addCleanup(lambda: bridge.detach(host_b))
        link_b.push(1, b"msg")

        def checker_detach_then_crc():
            bridge.detach(host_b)
            raise wire.ShmRingError("E_RING_CRC", "corrupt")

        link_b.ring.seal_checker = checker_detach_then_crc
        self.refused(bridge.E_RING_FRAME_CRC, link_b.pop)
        self.assertEqual(link_b.state, bridge.DETACHED)
        self.assertTrue(link_b.revoked)
        self.assertIsNone(host_b._ring_bridge)
        reattached_b = bridge.attach(host_b)
        self.addCleanup(lambda: bridge.detach(host_b))
        self.assertEqual(reattached_b.state, bridge.ATTACHED)

    def test_fallback_to_pipe_rollback_failure_fails_closed_and_prevents_leak(self):
        host = SimpleNamespace(plugin_id="fb-leak")
        lease = SimpleNamespace(live=True, epoch=1, release=mock.Mock(side_effect=[OSError("busy"), None]))
        with self.assertRaisesRegex(OSError, "busy"):
            bridge.attach(host, lease_provider=lambda *a, **kw: lease, seam_binder=lambda **kw: False, fallback_to_pipe=True)
        self.assertIsNotNone(host._ring_bridge)
        self.assertIs(host._ring_bridge.lease, lease)
        self.assertEqual(lease.release.call_count, 1)
        # Re-attach is refused while the leaked lease is still owned.
        self.refused(bridge.E_RING_LEASE_REFUSED, bridge.attach, host)
        # Retrying detach releases the lease and frees the host for re-attach.
        bridge.detach(host)
        self.assertEqual((lease.release.call_count, host._ring_bridge), (2, None))
        fresh = bridge.attach(host)
        self.addCleanup(lambda: bridge.detach(host))
        self.assertEqual(fresh.state, bridge.ATTACHED)

        # Strict (fallback_to_pipe=False) rollback failure also binds host to block double-attach.
        host2 = SimpleNamespace(plugin_id="strict-leak")
        lease2 = SimpleNamespace(live=True, epoch=1, release=mock.Mock(side_effect=[OSError("busy"), None]))
        exc = self.refused(bridge.E_RING_LEASE_REFUSED, bridge.attach, host2,
                           lease_provider=lambda *a, **kw: lease2, seam_binder=lambda **kw: False, fallback_to_pipe=False)
        self.assertTrue(getattr(exc, "__notes__", []))
        self.assertIsNone(host2._ring_bridge.fallback_transport)
        self.assertIs(host2._ring_bridge.lease, lease2)
        self.refused(bridge.E_RING_LEASE_REFUSED, bridge.attach, host2)
        bridge.detach(host2)
        self.assertEqual((lease2.release.call_count, host2._ring_bridge), (2, None))

    def test_existing_region_advanced_epoch_strict_epoch_0d_view_and_fork(self):
        buf = bytearray(SIZE)
        one = bridge.attach(None, buf=buf, epoch=1)
        one.ring.advance_prod_epoch()
        one.ring.advance_cons_epoch()
        one.ring.push(1, b"ep2")
        one.detach()
        two = bridge.attach(None, buf=buf, epoch=2)
        self.addCleanup(two.detach)
        self.assertEqual(two.pop().payload, b"ep2")

        for bad_epoch in (0, -1, True, 1.5, 1 << 64):
            with self.subTest(epoch=bad_epoch):
                self.refused(bridge.E_RING_LEASE_REFUSED, bridge.attach, None, epoch=bad_epoch)

        view0d = memoryview(b"z").cast("B", shape=())
        self.assertEqual(two.push(1, view0d), 1)
        self.assertEqual(two.pop().payload, b"z")

        with mock.patch.object(bridge.os, "getpid", return_value=os.getpid() + 1):
            self.refused(bridge.E_NATIVE_FORK_POISONED, two.pop)
            self.refused(bridge.E_NATIVE_FORK_POISONED, two.detach)

    def test_large_held_pin_batch_conserves_pins(self):
        link = bridge.attach(None)
        self.addCleanup(link.detach)
        if link.ring.mode == wire.ExecutionMode.PY_VALIDATED:
            self.skipTest("copy-only platform")
        for i in range(128):
            link.push(1, f"p{i}".encode())
        pins = [link.pop_lease() for _ in range(128)]
        for p in pins[::2]:
            p.release()
        link.detach()
        self.assertEqual(link.ring.pins_issued, 128)
        self.assertEqual(link.ring.pins_released, 128)


class DispatchCanonicalSigningHardeningTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.multiple(dispatch, _GIL_REENABLED=False, _GIL_LATCH_FN=None, _SHADOW_DISABLED=False,
                                              _LAST_SHADOW_DIVERGENCE=None, _DIAGNOSTICS={}, _CACHE=(None,) * 4))
        self.enterContext(mock.patch.multiple(signing, _resolved=None, _chosen=signing.AUTO, _VERIFY_CACHE={}))
        self.enterContext(mock.patch.dict(sys.modules, {_native.MODULE: None}))
        self.enterContext(mock.patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="0"))

    def test_select_cache_race_does_not_publish_mismatched_module(self):
        mod_a = _ext()
        mod_b = _ext()

        # One-way swap: sys.modules starts A, switches to B during probe returning A.
        def racing_probe():
            sys.modules[_native.MODULE] = mod_b
            return mod_a

        with mock.patch.dict(sys.modules, {_native.MODULE: mod_a}), mock.patch.object(_native, "probe", side_effect=racing_probe):
            first = dispatch._select("auto", "auto")
            self.assertIs(first, mod_a)
        with mock.patch.dict(sys.modules, {_native.MODULE: mod_b}), mock.patch.object(_native, "probe", return_value=mod_b):
            second = dispatch._select("auto", "auto")
            self.assertIs(second, mod_b)

        # Deterministic A -> B -> A swap: probe returns B while sys.modules swaps back to A during admission.
        dispatch._CACHE = (None,) * 4

        def poison_swaps_to_a():
            sys.modules[_native.MODULE] = mod_a
            return False

        mod_b_aba = _ext(is_fork_poisoned=poison_swaps_to_a)

        def probe_aba():
            if sys.modules.get(_native.MODULE) is mod_a and not seen[0]:
                seen[0] = True
                sys.modules[_native.MODULE] = mod_b_aba
                return mod_b_aba
            return sys.modules.get(_native.MODULE)

        seen = [False]
        with mock.patch.dict(sys.modules, {_native.MODULE: mod_a}), mock.patch.object(_native, "probe", side_effect=probe_aba):
            self.assertIs(dispatch._select("auto", "auto"), mod_b_aba)
            self.assertIs(sys.modules[_native.MODULE], mod_a)
            # Cache must not bind mod_b_aba under mod_a's key; subsequent select returns mod_a.
            self.assertIs(dispatch._select("auto", "auto"), mod_a)
            self.assertIs(dispatch._select("auto", "auto"), mod_a)

        # Deterministic A -> bad-tag B -> A during real _ORIG_PROBE (candidate is None).
        bad_b = _ext(BUILD_TAG="cp000")
        for mode in ("1", "auto"):
            dispatch._CACHE = (None,) * 4
            injected = [False]
            real_import = _native.importlib.import_module

            def import_aba(name, *a, **kw):
                if name == _native.MODULE and not injected[0]:
                    injected[0] = True
                    sys.modules[_native.MODULE] = mod_a
                    return bad_b
                return real_import(name, *a, **kw)

            with (self.subTest(mode=mode), mock.patch.dict(os.environ, RECURSION_NATIVE=mode),
                  mock.patch.dict(sys.modules, {_native.MODULE: mod_a}),
                  mock.patch.object(_native.importlib, "import_module", side_effect=import_aba)):
                if mode == "1":
                    with self.assertRaises(dispatch.NativeDispatchError) as caught: dispatch._select("1", "1")
                    self.assertEqual(caught.exception.code, dispatch.E_NATIVE_UNAVAILABLE)
                else: self.assertIsNone(dispatch._select("auto", "auto"))
                # Must not poison cache for valid mod_a.
                self.assertIs(dispatch._select(mode, mode), mod_a)
                self.assertIs(dispatch._select(mode, mode), mod_a)

    def test_gil_guard_threaded_and_report_consistency(self):
        gil_flag = [False]
        with (mock.patch.object(_native, "free_threaded_build", return_value=True),
              mock.patch.object(sys, "_is_gil_enabled", side_effect=lambda: gil_flag[0], create=True),
              mock.patch.object(_native, "probe", return_value=_ext())):
            self.assertEqual(dispatch.resolve(), dispatch.MODE_NATIVE_ACCEL)
            gil_flag[0] = True
            barrier, codes, lock = threading.Barrier(6), [], threading.Lock()

            def worker():
                barrier.wait()
                try: dispatch.resolve()
                except dispatch.NativeDispatchError as exc:
                    with lock: codes.append(exc.code)

            with self.assertLogs(dispatch.__name__, level="ERROR"):
                threads = [threading.Thread(target=worker) for _ in range(6)]
                for t in threads: t.start()
                for t in threads: t.join()
            self.assertEqual(codes, [dispatch.E_FT_GIL_REENABLED] * 6)
            gil_flag[0] = False
            rep = dispatch.dispatch_report()
            self.assertTrue(rep["gil_reenabled"])
            self.assertFalse(rep["native_available"])

    def test_gil_guard_transient_release_and_permanent_or_mocked_latch(self):
        def reset(): dispatch._GIL_REENABLED, dispatch._GIL_LATCH_FN = False, None
        def fake_sys(fn, gil): return SimpleNamespace(flags=SimpleNamespace(gil=gil), **({} if fn is None else {"_is_gil_enabled": fn}))

        transient = mock.Mock(side_effect=[True, True, False])
        with (mock.patch.object(_native, "free_threaded_build", return_value=True), mock.patch.object(dispatch, "_REAL_GIL", transient),
              mock.patch.object(dispatch, "sys", fake_sys(transient, None)), mock.patch.object(dispatch.time, "sleep") as slp):
            dispatch._gil_guard()
        self.assertEqual((dispatch._GIL_REENABLED, transient.call_count, slp.call_args_list), (False, 3, [mock.call(0.0), mock.call(0.001)]))

        ticks, stuck = iter([0.0, 0.05, 0.30]), mock.Mock(return_value=True)
        with (mock.patch.object(_native, "free_threaded_build", return_value=True), mock.patch.object(dispatch, "_REAL_GIL", stuck),
              mock.patch.object(dispatch, "sys", fake_sys(stuck, None)), mock.patch.object(dispatch.time, "monotonic", side_effect=lambda: next(ticks)),
              mock.patch.object(dispatch.time, "sleep") as slp, self.assertLogs(dispatch.__name__, level="ERROR")):
            with self.assertRaises(dispatch.NativeDispatchError) as caught: dispatch._gil_guard()
        self.assertEqual((caught.exception.code, dispatch._GIL_REENABLED, slp.call_args_list),
                         (dispatch.E_FT_GIL_REENABLED, True, [mock.call(0.0), mock.call(0.001)]))

        reset(); perm = mock.Mock(return_value=True)
        with (mock.patch.object(_native, "free_threaded_build", return_value=True), mock.patch.object(dispatch, "_REAL_GIL", perm),
              mock.patch.object(dispatch, "sys", fake_sys(perm, 1)), mock.patch.object(dispatch.time, "sleep") as slp,
              self.assertLogs(dispatch.__name__, level="ERROR")):
            with self.assertRaises(dispatch.NativeDispatchError) as caught: dispatch._gil_guard()
        self.assertEqual((caught.exception.code, dispatch._GIL_REENABLED), (dispatch.E_FT_GIL_REENABLED, True))
        slp.assert_not_called()

        reset(); mocked = mock.Mock(side_effect=[True])
        with (mock.patch.object(_native, "free_threaded_build", return_value=True), mock.patch.object(dispatch, "sys", fake_sys(mocked, None)),
              mock.patch.object(dispatch.time, "sleep") as slp, self.assertLogs(dispatch.__name__, level="ERROR")):
            with self.assertRaises(dispatch.NativeDispatchError) as caught: dispatch._gil_guard()
        self.assertEqual((caught.exception.code, mocked.call_count), (dispatch.E_FT_GIL_REENABLED, 1))
        slp.assert_not_called()

        reset()
        with (mock.patch.object(_native, "free_threaded_build", return_value=True), mock.patch.object(dispatch, "_REAL_GIL", None),
              mock.patch.object(dispatch, "sys", fake_sys(None, None)), self.assertLogs(dispatch.__name__, level="ERROR")):
            with self.assertRaises(dispatch.NativeDispatchError) as caught: dispatch._gil_guard()
        self.assertEqual(caught.exception.code, dispatch.E_FT_GIL_REENABLED)

    def test_shadow_multidim_buffer_dict_mutation_mldsa_ctx_and_retained_closure(self):
        # 1. Contiguous 2D and 'H' views snapshotted cleanly in shadow mode.
        raw_arr = array.array("H", [0x3030, 0x3030])
        mv_h = memoryview(raw_arr)
        buf2d = bytearray(b"1234")
        mv_2d = memoryview(buf2d).cast("B", shape=(2, 2))

        def mut_h(data):
            raw_arr[0] ^= 1
            return dispatch._crc(data)

        def mut_2d(data):
            buf2d[0] ^= 1
            return dispatch._crc(data)

        mod = _ext(crc32c_masked=mut_h)
        with mock.patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="1"), mock.patch.object(_native, "probe", return_value=mod):
            self.assertEqual(dispatch.impl("crc32c_masked")(mv_h), dispatch._crc(b"0000"))
            mod.crc32c_masked = mut_2d
            self.assertEqual(dispatch.impl("crc32c_masked")(mv_2d), dispatch._crc(b"1234"))
            self.assertFalse(dispatch._SHADOW_DISABLED)

        # 2. Retained closure follows module op replacement and shadow disable.
        calls = []
        mod2 = _ext(jcs_parse_strict=lambda data, **kw: (calls.append("v1"), 1)[1])
        with mock.patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="1"), mock.patch.object(_native, "probe", return_value=mod2):
            fn = dispatch.impl("jcs_parse_strict")
            self.assertEqual(fn(b"1"), 1)
            mod2.jcs_parse_strict = lambda data, **kw: (calls.append("v2"), 1)[1]
            self.assertEqual(fn(b"1"), 1)
            with mock.patch.dict(os.environ, RECURSION_NATIVE_SHADOW="0"):
                mod2.jcs_parse_strict = lambda data, **kw: (calls.append("v3"), 999)[1]
                self.assertEqual(fn(b"1"), 999)
                self.assertFalse(dispatch._SHADOW_DISABLED)
        self.assertEqual(calls, ["v1", "v2", "v3"])

        # 3. Compression returning bytearray rejected as shadow divergence.
        mod3 = _ext(lz4_compress_bounded=lambda data, max_out: bytearray(b"\x10x"))
        with mock.patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="1"), mock.patch.object(_native, "probe", return_value=mod3):
            with self.assertRaises(dispatch.NativeDispatchError) as caught:
                dispatch.impl("lz4_compress_bounded")(b"x", max_out=8)
            self.assertEqual(caught.exception.code, dispatch.E_NATIVE_SHADOW_DIVERGENCE)

        # 4. Digest invariant across positional vs keyword data argument.
        self.assertEqual(dispatch._digest(mod, (b"0",), {}), dispatch._digest(mod, (), {"data": b"0"}))

        # 5. ML-DSA mutable ctx snapshotted before check.
        ctx_buf = bytearray()

        def mut_mldsa(k, m, s, ctx=None):
            ctx_buf.extend(b"late")
            return False

        mod4 = _ext(mldsa65_verify=mut_mldsa)
        with (mock.patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="1"),
              mock.patch.object(dispatch, "_SHADOW_DISABLED", False), mock.patch.object(_native, "probe", return_value=mod4),
              mock.patch.object(signing, "_load_cryptography", return_value=_py_backend())):
            self.assertFalse(dispatch.impl("mldsa65_verify")(bytes(1952), b"", bytes(3309), ctx=ctx_buf))
            self.assertFalse(dispatch._SHADOW_DISABLED)

    def test_numeric_bounds_malformed_attrs_and_lease_release_recovery(self):
        with self.assertRaises(TypeError): dispatch._parse(b"0", max_depth=1.5)
        with self.assertRaises(OverflowError): dispatch._parse(b"0", max_bytes=2**65)
        with self.assertRaises(TypeError): dispatch._compress(b"x", max_out=8.0)
        with self.assertRaises(TypeError): dispatch._decompress(b"\x10x", expected_len=1.0)

        bad_poison = _ext(is_fork_poisoned=True)
        with mock.patch.dict(os.environ, RECURSION_NATIVE="1"), mock.patch.object(_native, "probe", return_value=bad_poison):
            with self.assertRaises(dispatch.NativeDispatchError) as caught: dispatch.resolve()
            self.assertEqual(caught.exception.code, "E_NATIVE_FORK_POISONED")

        bad_op = _ext(jcs_canonicalize=0)
        with mock.patch.dict(os.environ, RECURSION_NATIVE="1"), mock.patch.object(_native, "probe", return_value=bad_op):
            with self.assertRaises(dispatch.NativeDispatchError) as caught: dispatch.impl("jcs_canonicalize")
            self.assertEqual(caught.exception.code, dispatch.E_NATIVE_UNAVAILABLE)

        # Lease release preserves primary error, restores ticket for retry, captures meta early.
        ring, native = SimpleNamespace(_released=iter(range(10))), mock.Mock(seq=7, epoch=1, kind=2)
        primary = RuntimeError("native_release_fail")
        native.release.side_effect = [primary, None]
        lease = SimpleNamespace(_ticket=None, _native=native, _meta=None, _ring=ring, data=memoryview(b"x"))
        with mock.patch.object(dispatch, "memoryview", side_effect=MemoryError("oom"), create=True):
            with self.assertRaises(RuntimeError) as caught: dispatch._release(lease)
        self.assertIs(caught.exception, primary)
        self.assertTrue(getattr(primary, "__notes__", []))
        self.assertTrue(hasattr(lease, "_ticket") and lease.data is None)
        dispatch._release(lease)
        self.assertEqual((lease._meta, lease._native, hasattr(lease, "_ticket")), ((7, 1, 2), None, False))

    def test_canonical_strict_import_error_and_check_value_mutation(self):
        pkg = sys.modules["recursion_core.plugin_security"]
        had_attr = hasattr(pkg, "_native_dispatch")
        saved_attr = getattr(pkg, "_native_dispatch", None)
        try:
            if had_attr: delattr(pkg, "_native_dispatch")
            with (mock.patch.dict(os.environ, RECURSION_NATIVE="1"),
                  mock.patch.dict(sys.modules, {"recursion_core.plugin_security._native_dispatch": None}),
                  mock.patch.object(canonical_mod, "_ND", None)):
                self.assertIsNone(canonical_mod._load_nd())
                with self.assertRaises(canonical_mod._StrictNativeUnavailable) as caught: canonical_mod.canonical(0)
                self.assertEqual(caught.exception.code, "E_NATIVE_REQUIRED")
                with self.assertRaises(canonical_mod._StrictNativeUnavailable) as caught: canonical_mod.parse(b"0")
                self.assertEqual(caught.exception.code, "E_NATIVE_REQUIRED")
            with (mock.patch.dict(os.environ, RECURSION_NATIVE="auto"),
                  mock.patch.dict(sys.modules, {"recursion_core.plugin_security._native_dispatch": None}),
                  mock.patch.object(canonical_mod, "_ND", None)):
                with self.assertRaises(Refused) as caught: canonical_mod.canonical(0, profile=canonical_mod.CANONICAL_PROFILE_JCS)
                self.assertEqual((caught.exception.code, caught.exception.detail), ("noncanonical_value", "E_NATIVE_UNAVAILABLE"))
        finally:
            if had_attr: setattr(pkg, "_native_dispatch", saved_attr)

        # Simulate concurrent dict mutation during check_value iteration.
        d, real_check, seen = {"a": 1, "b": 2}, canonical_mod.check_value, [0]

        def mutating_check(val, depth=0):
            if depth == 1 and seen[0] == 0: seen[0] = 1; d["c"] = 3
            return real_check(val, depth)

        with mock.patch.object(canonical_mod, "check_value", side_effect=mutating_check):
            with self.assertRaises(Refused) as caught: real_check(d)
            self.assertEqual((caught.exception.code, caught.exception.detail), ("noncanonical_value", "changed or unencodable value"))

    def test_signing_strict_mldsa_missing_and_non_bytes_message_typeerror(self):
        with self.assertRaises(TypeError): signing.verify(KEY.hex(), "bad_sig", None)
        mod, py_backend = _ext(), _py_backend()
        del mod.mldsa65_verify
        with (mock.patch.dict(os.environ, RECURSION_NATIVE="1"), mock.patch.object(_native, "probe", return_value=mod),
              mock.patch.object(signing, "_load_cryptography", return_value=py_backend)):
            resolved = signing._build(signing.AUTO)
            self.assertTrue(resolved.verify is not None and resolved.mldsa65 is None and resolved.mldsa65_refusal == dispatch.E_NATIVE_UNAVAILABLE)
            self.assertEqual((signing.backend_available(), signing.backend_report()["mldsa65_verify"]),
                             (True, f"unavailable: {dispatch.E_NATIVE_UNAVAILABLE}"))
            for call in (signing.mldsa65_verifier, lambda: signing._oracle(True)):
                with self.assertRaises(dispatch.NativeDispatchError) as caught: call()
                self.assertEqual((caught.exception.code, caught.exception.detail), (dispatch.E_NATIVE_UNAVAILABLE, "mldsa65_verify"))
            self.assertIs(signing._oracle(False), py_backend[0])


if __name__ == "__main__":
    unittest.main()
