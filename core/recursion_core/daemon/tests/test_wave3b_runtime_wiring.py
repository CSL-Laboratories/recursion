"""Offline integration tests for the Wave 3B daemon and plugin boundaries."""
from __future__ import annotations

import ast, errno, os, sqlite3, struct, subprocess, sys, tempfile, unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


class Wave3BTests(unittest.TestCase):
    def setUp(self):
        from recursion_core.daemon import _runtime_wave3b, _fleet_compose
        from recursion_core.events.tests.sqlite_wal_stub import REPAIRED

        self.wave, self.fleet = _runtime_wave3b, _fleet_compose
        self.enterContext(mock.patch.object(sqlite3, "sqlite_version", REPAIRED))
        self.enterContext(mock.patch.dict(os.environ, RECURSION_NATIVE="0"))

    def start(self, cfg=None, db=None, *, lazy=False):
        runtime = self.wave.compose(cfg, db, lazy=lazy)
        self.addCleanup(runtime.shutdown)
        return runtime

    def refused(self, code, call, *args, error=None, **kwargs):
        with self.assertRaises(error or self.wave.Wave3BRuntimeError) as raised: call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)
        return raised.exception

    def test_start_shutdown_and_ledger_order(self):
        events = []
        db = SimpleNamespace(write_plane_b=events.append, read=mock.Mock(return_value=[(1,)]))
        runtime = self.start(self.wave.Wave3BConfig(lpac_profile={}), db)
        expected = ["S0_dispatch", "S1_split_plane", "S2_preexec", "S3_lpac", "S4_cow", "S5_escrow", "S6_rings", "S7_fleet"]
        self.assertEqual([e.name for e in events], expected)
        self.assertEqual(events, runtime.stage_results)
        self.assertTrue(all(isinstance(e, self.wave.StageResult) for e in events))
        self.assertEqual(runtime.plane_b.read("SELECT 1"), [(1,)])
        self.refused("E_PLANE_B_IMMUTABLE", runtime.split_plane.append_ledger, {})
        self.assertEqual(runtime.started_stages, expected)
        runtime.assert_preexec_ready()
        conn = runtime.fleet.blackboard.conn
        runtime.shutdown()
        runtime.shutdown()
        self.assertEqual(runtime.shutdown_order, list(reversed(expected)))
        with self.assertRaises(sqlite3.ProgrammingError): conn.execute("SELECT 1")
        self.refused("E_PREEXEC_SEAM_MISSING", runtime.assert_preexec_ready)

    def run_cold(self, script):
        setup = """import sys
sys.path.insert(0, sys.argv[1])
forbidden = {"logging", "dataclasses", "inspect", "ast", "dis", "linecache", "tokenize", "typing", "pathlib",
             "importlib.metadata", "hmac", "secrets", "shutil", "tempfile", "urllib", "recursion_core.daemon._fleet_compose",
             "recursion_core.events.split_plane", "recursion_core.events.plane_a_telemetry",
             "recursion_core.hostos.preexec_seam", "recursion_core.hostos.cua_escrow", "recursion_core.win32.lpac_pool"}
prefixes = ("recursion_core.plugin_security", "recursion_core.routes.", "recursion_core.vfs.cow_")
class ColdImports:
    def find_spec(self, fullname, path, target=None):
        assert fullname not in forbidden and not fullname.startswith(prefixes), fullname
guard, before = ColdImports(), set(sys.modules)
sys.meta_path.insert(0, guard)
from recursion_core.daemon import _runtime_wave3b as wave
def allow_imports():
    assert not (bad := [m for m in set(sys.modules) - before if m in forbidden or m.startswith(prefixes)]), bad
    sys.meta_path.remove(guard)
"""
        cmd = [sys.executable, "-I", "-S", "-B", "-c", setup + script, str(Path(__file__).resolve().parents[3])]
        child = subprocess.run(cmd, env=dict(os.environ, RECURSION_NATIVE="auto"), capture_output=True, text=True, timeout=30)
        self.assertEqual(child.returncode, 0, child.stderr)

    def test_lazy_cold_boot_and_first_use(self):
        self.run_cold("""
class Store:
    def commit_ready(self, events, *, priority):
        assert priority == "log" and events[0]["session_id"] == "run:wave3b_runtime"
        rows.extend(event["payload"] for event in events)
def check_rows(expected):
    assert [(r["stage"], r["state"], r["reason"]) for r in rows] == expected, rows
    assert runtime.stage_results == [wave.StageResult(*r) for r in expected]
rows = []
runtime = wave.compose(None, Store(), lazy=True)
runtime.assert_preexec_ready()
boot = [(s, "standby", "E_STAGE_DEFERRED") for s in wave.STAGE_ORDER]
if sys.platform != "win32": boot[3] = ("S3_lpac", "skipped", "non_win32")
boot[6] = ("S6_rings", "ready", "")
assert len(rows) == 8
check_rows(boot)
started = [s for s in wave.STAGE_ORDER if s != "S3_lpac" or sys.platform == "win32"]
assert runtime.started_stages == started and list(runtime._stage_res) == started
allow_imports()
assert runtime.native_mode in ("MODE_PY", "MODE_NATIVE_ACCEL")
assert "recursion_core.plugin_security._native_dispatch" in sys.modules
import sqlite3
from recursion_core.events.tests.sqlite_wal_stub import REPAIRED
sqlite3.sqlite_version = REPAIRED
fleet, split, ledger = runtime.fleet, runtime.split_plane, runtime.escrow_ledger
assert fleet is runtime.fleet and split is runtime.split_plane and ledger is runtime.escrow_ledger
assert split._a is runtime.plane_a and ledger.avail == 0
assert callable(runtime.preexec.scrub_env) and runtime.cow_backend is not None
check_rows(boot + [("S0_dispatch", "ready", ""), ("S7_fleet", "ready", ""),
                   ("S1_split_plane", "degraded", "E_PLANE_A_KEY_UNAVAILABLE"), ("S5_escrow", "ready", ""),
                   ("S2_preexec", "ready", ""), ("S4_cow", "standby", "")])
runtime.shutdown()
runtime.shutdown()
assert runtime.shutdown_order == started[::-1] and len(rows) == 14
assert runtime.preexec is None and not runtime._preexec_ready
try: fleet.blackboard.conn.execute("SELECT 1")
except sqlite3.ProgrammingError: pass
else: raise AssertionError("fleet still open")
""")

    def test_lazy_native_skew(self):
        self.run_cold("""
from recursion_core import _native
dispatch = "recursion_core.plugin_security._native_dispatch"
deferred = wave.StageResult("S0_dispatch", "standby", "E_STAGE_DEFERRED")
skew = wave.StageResult("S0_dispatch", "degraded", "E_NATIVE_VERSION_SKEW")
def check_skew():
    early = wave.compose(lazy=True)
    assert early.stage_results[0] == skew and len(early.stage_results) == 8
    assert early.native_mode == wave.MODE_PY and len(early.stage_results) == 8
    early.shutdown()
assert _native.MODULE not in sys.modules and dispatch not in sys.modules
rows = []
late = wave.compose(db_handle=rows.append, lazy=True)
assert late.stage_results[0] == deferred and len(late.stage_results) == 8
stub = sys.modules[_native.MODULE] = type(sys)(_native.MODULE)
stub.BUILD_TAG = "incompatible"
check_skew()
assert dispatch not in sys.modules
tag = stub.BUILD_TAG = _native.build_tag()
stub.NATIVE_VERSION = f"csl-native/0.2.0-beta.1/{tag}"
runtime = wave.compose(lazy=True)
assert runtime.stage_results[0] == deferred and len(runtime.stage_results) == 8 and dispatch not in sys.modules
allow_imports()
import importlib.metadata
importlib.metadata.version = lambda name: "0.2.0b1"
assert runtime.native_mode == "MODE_NATIVE_ACCEL" and dispatch in sys.modules
assert runtime.stage_results[8:] == [wave.StageResult("S0_dispatch", "ready", "")]
runtime.shutdown()
stub = sys.modules[_native.MODULE] = type(sys)(_native.MODULE)
stub.BUILD_TAG, stub.NATIVE_VERSION = tag, f"csl-native/0.9.0/{tag}"
check_skew()
assert late.native_mode == wave.MODE_PY and late.stage_results[8:] == [skew] and rows == late.stage_results
late.shutdown()
""")

    def test_lazy_explicit_config_validates_eagerly(self):
        for code, cfg in (("E_COW_NO_FALLBACK", {"cow_fallback": "copy"}), ("E_COW_TIER_UNAVAILABLE", {"cow_strict": True}),
                          ("E_FLEET_QUOTA_LOCK", {"fleet_required": True, "fleet": {"policy_lock": "bogus"}}),
                          ("E_ZDR_LORA_COLOCATION", {"fleet": {"zdr": True, "lora_slot": "shared"}}),
                          ("E_LSG_MLX_SERVER", {"fleet": {"serving_cfg": {"runtime": "mlx_lm.server"}}})):
            with self.subTest(code=code): self.refused(code, self.wave.compose, cfg, lazy=True)

    def test_lazy_strict_dispatch_and_missing_preexec(self):
        with mock.patch.dict(os.environ, RECURSION_NATIVE=" 1 "), mock.patch.object(
                self.wave, "_lazy_import_table", return_value=lambda name: None):
            self.refused("E_NATIVE_UNAVAILABLE", self.wave.compose, lazy=True)
        with mock.patch.object(os.path, "isfile", return_value=False):
            self.refused("E_PREEXEC_SEAM_MISSING", self.wave.compose, lazy=True)
        runtime = self.start(lazy=True)
        runtime._load = mock.Mock(side_effect=[KeyboardInterrupt, None])
        with self.assertRaises(KeyboardInterrupt): runtime.native_mode
        self.refused("E_PREEXEC_SEAM_MISSING", getattr, runtime, "preexec")
        self.assertEqual(runtime.stage_results[8:], [self.wave.StageResult("S0_dispatch", "failed", "KeyboardInterrupt"),
                                                     self.wave.StageResult("S2_preexec", "failed", "E_PREEXEC_SEAM_MISSING")])

    def test_plane_a_key_failure_isolated(self):
        provider = mock.Mock(get_key=mock.Mock(side_effect=OSError("keychain offline")))
        runtime = self.start(dict(plane_a_path="unused", plane_a_key_provider=provider, plane_a_driver=object()))
        provider.get_key.assert_called_once_with()
        self.assertIsInstance(runtime.plane_a, runtime._load("split_plane").NullTelemetry)
        self.assertEqual(runtime.stage_results[1], self.wave.StageResult("S1_split_plane", "degraded", "E_PLANE_A_KEY_UNAVAILABLE"))
        self.assertEqual(runtime.stage_results[-1].state, "ready")
        self.assertEqual(runtime.stage_results[4].state, "standby")
        if sys.platform != "win32":
            self.assertEqual(runtime.stage_results[3], self.wave.StageResult("S3_lpac", "skipped", "non_win32"))

    def test_missing_preexec_stops_before_child_and_rolls_back(self):
        wave = self.wave
        self.refused("E_PREEXEC_SEAM_MISSING", wave.Wave3BRuntime().spawn, object())
        load, rows, backend = wave._lazy_import_table(), [], mock.Mock()
        with mock.patch.object(wave, "_lazy_import_table", return_value=lambda key: None if key == "preexec_seam" else load(key)):
            self.refused("E_PREEXEC_SEAM_MISSING", wave.compose, {"lpac_backend": backend}, rows.append)
        self.assertEqual(rows[-1], wave.StageResult("S2_preexec", "failed", "E_PREEXEC_SEAM_MISSING"))
        backend.launch.assert_not_called()

    def test_rollback_after_lpac(self):
        backend, rows = self.backend(), []
        self.refused("E_COW_DRVFS", self.wave.compose,
                     dict(lpac_backend=backend, cow_workspace_src="/mnt/c/work", plane_b_writer=rows.append))
        self.assertEqual(rows[-1], self.wave.StageResult("S4_cow", "failed", "E_COW_DRVFS"))
        self.assertEqual([e.name for e in rows], list(self.wave.STAGE_ORDER[:5]))
        backend.close.assert_called_once()

    def test_local_daemon_owns_wave3b_on_rollback_and_close(self):
        from recursion_core.daemon import crossos_runtime as local
        if os.name == "nt" and not local.is_native_win32(): self.skipTest("requires a native OS lock backend")
        with tempfile.TemporaryDirectory() as folder:
            root, observed = Path(folder), []
            args, options = (root / "state", root / "run"), dict(config_dir=root / "empty", environ={})

            def refused_host(*args, wave3b_runtime, **kwargs):
                wave3b_runtime.assert_preexec_ready()
                observed.append(wave3b_runtime)
                raise RuntimeError("plugin boot failed")

            with (mock.patch.object(local, "build_crossos_plugin_host", side_effect=refused_host),
                  self.assertRaisesRegex(RuntimeError, "plugin boot failed")):
                local.compose_local_runtime(*args, **options)
            self.assertEqual(observed[0].shutdown_order, list(reversed(observed[0].started_stages)))
            with local.compose_local_runtime(*args, **options) as daemon:
                runtime = daemon._wave3b_runtime
                self.assertEqual([entry.name for entry in runtime.stage_results], list(self.wave.STAGE_ORDER))
                rows = daemon.store.read("SELECT event FROM event_log WHERE log_id = ? ORDER BY seq", ("run:wave3b_runtime",))
                self.assertEqual(len(rows), 2 * len(self.wave.STAGE_ORDER))
                self.assertEqual(runtime.shutdown_order, [])
            self.assertEqual(runtime.shutdown_order, list(reversed(runtime.started_stages)))

    def test_plane_b_real_store_ledger_and_missing_writer(self):
        import json
        from recursion_core.events.db import FakeStore
        from recursion_core.events import plane_b_ledger as pb
        from recursion_core.plugin_security import signing

        store = FakeStore()
        self.addCleanup(store.close)
        runtime = self.start(self.wave.Wave3BConfig(lpac_profile={}), store)
        rows = store.read("SELECT event FROM event_log WHERE log_id = ? ORDER BY seq", ("run:wave3b_runtime",))
        recorded = [json.loads(r[0])["payload"] for r in rows]
        self.assertEqual([r["stage"] for r in recorded], list(self.wave.STAGE_ORDER))
        self.assertEqual([r["state"] for r in recorded], [s.state for s in runtime.stage_results])
        self.refused("E_PLANE_B_WRITER_ABSENT", self.wave.compose, {}, SimpleNamespace(read=lambda *a: []))
        if signing.backend_available():
            (priv_a, pub_a), (priv_b, pub_b) = pb.generate_ed25519_keypair(), pb.generate_ed25519_keypair()
            with tempfile.TemporaryDirectory() as folder, pb.PlaneBLedger(Path(folder), {"agent:a": pub_a, "host:b": pub_b}) as ledger:
                self.refused("E_PLANE_B_WRITER_ABSENT", self.wave.compose, {}, ledger)
                rt2 = self.start({"plane_b_signers": [("agent:a", priv_a), ("host:b", priv_b)]}, ledger)
                self.assertEqual(ledger.verify_ledger().entry_count, len(self.wave.STAGE_ORDER))
                self.assertEqual(len(rt2.stage_results), len(self.wave.STAGE_ORDER))

    def test_native_modes(self):
        from recursion_core.plugin_security import _native_dispatch as dispatch
        for code in ("E_NATIVE_VERSION_SKEW", "E_NATIVE_UNAVAILABLE", "E_FT_GIL_REENABLED"):
            with self.subTest(code=code), mock.patch.dict(os.environ, RECURSION_NATIVE="1"):
                with mock.patch.object(dispatch, "resolve", create=True, side_effect=dispatch.NativeDispatchError(code)):
                    self.refused(code, self.wave.compose)
                    if code == "E_NATIVE_VERSION_SKEW":
                        with mock.patch.dict(os.environ, RECURSION_NATIVE="auto"), self.assertLogs(level="WARNING"):
                            runtime = self.start()
                            self.assertEqual(runtime.stage_results[0].reason, code)
                            self.assertEqual(runtime.native_mode, self.wave.MODE_PY)

    def test_auto_never_native_only_fallback(self):
        from recursion_core import _native
        from recursion_core.plugin_security import _native_dispatch as dispatch, signing
        from recursion_core.plugin_security.errors import Refused

        stub = SimpleNamespace(BUILD_TAG=_native.build_tag(), ed25519_verify_strict=mock.Mock(return_value=True))
        with (mock.patch.dict(os.environ, RECURSION_NATIVE="auto"),
              mock.patch.dict(sys.modules, {_native.MODULE: stub, "cryptography": None}),
              mock.patch.multiple(dispatch, _GIL_REENABLED=False, _SHADOW_DISABLED=False, _DIAGNOSTICS={}, _CACHE=(None,) * 4),
              mock.patch.multiple(signing, _chosen=signing.AUTO, _resolved=None),
              mock.patch.object(signing, "_load_cryptography", return_value=None)):
            self.assertIs(_native.probe(), stub)
            before = signing.backend_report()
            self.start()
            self.refused("signature_backend_unavailable", signing.verify,
                         signing._KAT_KEY.hex(), signing._KAT_SIG.hex(), b"", error=Refused)
            self.assertEqual(signing.backend_report(), before)
            stub.ed25519_verify_strict.assert_not_called()

    def test_dispatch_real_skew(self):
        from recursion_core import _native
        from recursion_core.plugin_security import _native_dispatch as dispatch
        stub = SimpleNamespace(BUILD_TAG="incompatible", NATIVE_VERSION="incompatible")
        with (mock.patch.dict(os.environ, RECURSION_NATIVE="auto"), mock.patch.dict(sys.modules, {_native.MODULE: stub}),
              mock.patch.multiple(dispatch, _GIL_REENABLED=False, _SHADOW_DISABLED=False, _DIAGNOSTICS={}, _CACHE=(None,) * 4)):
            with self.assertLogs(self.wave.__name__, level="WARNING") as logs: runtime = self.start()
            self.assertIn("E_NATIVE_VERSION_SKEW", logs.output[0])
            self.assertEqual(runtime.native_mode, self.wave.MODE_PY)
            self.assertEqual(runtime.stage_results[0].reason, "E_NATIVE_VERSION_SKEW")
            with mock.patch.dict(os.environ, RECURSION_NATIVE="1"): self.refused("E_NATIVE_VERSION_SKEW", self.wave.compose)

    @staticmethod
    def backend(mask=2):
        backend = mock.Mock(class46_calls=0, calls=[])
        backend.create_job.return_value, backend.create_profile.return_value = 5, "S-1-15-2-1"
        backend.create_desktop.return_value, backend.access_check.return_value = (6, 7), (True, mask)
        return backend

    def test_lpac_class46_ban(self):
        for item in (46, "class-46", "TokenIsLessPrivilegedAppContainer", "NtQuerySystemInformation(46)"):
            with self.subTest(item=item):
                backend = self.backend()
                self.refused("E_LPAC_CLASS46_BANNED", self.wave.compose,
                             {"lpac_profile": {"capabilities": [item]}, "lpac_backend": backend})
                backend.launch.assert_not_called()
        backend = self.backend()
        backend.class46_calls = 1
        self.refused("E_LPAC_CLASS46_BANNED", self.wave.compose, {"lpac_backend": backend})
        backend.launch.assert_not_called()
        backend = self.backend()
        backend.create_profile.side_effect = lambda name: backend.calls.append(("GetTokenInformation", 46))
        self.refused("E_LPAC_CLASS46_BANNED", self.wave.compose, {"lpac_backend": backend})
        backend.launch.assert_not_called()
        backend = self.backend()
        def observe(slot):
            backend.class46_calls += 1
            return True, 2
        backend.access_check.side_effect = observe
        self.refused("E_LPAC_CLASS46_BANNED", self.wave.compose, {"lpac_backend": backend})
        backend.resume_thread.assert_not_called()
        for mask in (0, 1, 3, True, 2.0):
            with self.subTest(mask=mask):
                backend = self.backend(mask)
                self.refused("E_LPAC_ACCESSCHECK_UNEXPECTED", self.wave.compose, {"lpac_backend": backend})
                slot = backend.access_check.call_args.args[0]
                self.assertEqual(slot.state.name, "QUARANTINED")
                backend.terminate_process.assert_called_once_with(slot)
                backend.resume_thread.assert_not_called()
                backend.close.assert_called_once()
        backend = self.backend()
        runtime = self.start({"lpac_backend": backend})
        backend.resume_thread.assert_called_once_with(runtime.lpac_pool.slots[0])
        runtime.shutdown()
        backend.close.assert_called_once()

    def test_cow_silent_fallback_refused(self):
        runtime = self.start()
        cow, src = runtime._cow, Path(__file__).parent
        with mock.patch("shutil.copyfile") as copy, mock.patch("shutil.copytree") as tree:
            for fallback in ("byte-copy", "fuse-overlayfs", "full_copy"):
                self.refused("E_COW_NO_FALLBACK", runtime.provision_cow, src, fallback=fallback)
            self.refused("E_COW_NO_FALLBACK", runtime.provision_cow, src, platform_override="linux", backends=[])
            self.refused("E_COW_DRVFS", runtime.provision_cow, "/mnt/c/work", backends=[])
            self.refused("E_COW_TIER_UNAVAILABLE", runtime.provision_cow, src, platform_override="darwin", backends=[])
            self.refused("E_COW_TIER_UNAVAILABLE", self.wave.compose, {"cow_strict": True})
            backend = mock.Mock(tier=cow.CowTier.WIN_DEVDRIVE_REFS_POOL)
            backend.probe.return_value = cow.ProbeResult(backend.tier, True, "win32", "ReFS", True)
            self.refused("E_COW_COLD_REFS", runtime.provision_cow, src, 5001, platform_override="win32", backends=[backend])
            backend.probe.return_value = cow.ProbeResult(backend.tier, True, "win32", "fuse-overlayfs", True)
            self.refused("E_COW_NO_FALLBACK", runtime.provision_cow, src, platform_override="win32", backends=[backend])
            backend.provision.assert_not_called()
            copy.assert_not_called()
            tree.assert_not_called()

    def test_cow_handle_released_once(self):
        cow, src = self.wave._lazy_import_table()("cow_substrate"), Path(__file__).parent
        backend = mock.Mock(tier=cow.CowTier.LINUX_BTRFS_SNAPSHOT)
        backend.probe.return_value = cow.ProbeResult(backend.tier, True, "linux", "btrfs", True)
        backend.provision.return_value = cow.CowHandle(backend.tier, src, src.parent, cow.Isolation.ADVERSARIAL, 1)
        runtime = self.start({"cow_workspace_src": src, "cow_options": dict(
            n_files=1, platform_override="linux", backends=[backend])})
        backend.verify.assert_called_once_with(runtime.cow_handle)
        runtime.shutdown()
        runtime.shutdown()
        backend.release.assert_called_once_with(runtime.cow_handle)

    def evidence(self, runtime, key):
        escrow = runtime._escrow
        box, crop = dict(x=10, y=10, w=20, h=30), dict(alg="sha256", hex="ab" * 32)
        target = escrow.TargetBinding(42, "123", "11" * 32, "signer", "window", "12" * 16, "23",
                                      "button", "33" * 32, box, 2000, crop, "mask")
        token = escrow.CapabilityToken(key, "click", target, "params", "card", "1", issued_at_ms=escrow.clock_ms())
        runtime.escrow_token = token
        runtime.escrow_ledger.mint(1)
        runtime.escrow_ledger.bind(key)
        return [dict(os="linux", pid=42, proc_start_time="123", image_sha256="11" * 32,
                     signer_id="signer", wp_security_context_ok=True),
                dict(topmost_window_id="window", chromium_frame_token=bytes.fromhex("12" * 16)),
                dict(dom_backend_node_id="23", ax_role="button", ax_name_digest="33" * 32),
                dict(bbox_logical_px=dict(x=6, y=5, w=10, h=15)), dict(crop_digest=crop, ssim_mask_ref="mask")]

    def test_escrow_five_layer_abort_no_refund(self):
        runtime = self.start()
        cases = [(1, dict(pid=43)), (1, dict(proc_start_time="0")), (1, dict(wp_security_context_ok=False)),
                 (2, dict(topmost_window_id="other")), (2, dict(chromium_frame_token="a" * 31)),
                 (3, dict(dom_backend_node_id="24")), (3, dict(ax_role="input")),
                 (4, dict(bbox_logical_px=dict(x=7, y=5, w=10, h=15))),
                 (5, dict(crop_digest=dict(alg="sha256", hex="00" * 32), masked_ssim=.97, global_changed_fraction=.0004))]
        for alg in ("pHash", "PDQ", "PhotoDNA", "NeuralHash"):
            cases.append((5, dict(crop_digest=dict(alg=alg, hex="ab" * 32), masked_ssim=1, global_changed_fraction=0)))
        for i, (layer, failure) in enumerate(cases):
            with self.subTest(layer=layer, change=failure):
                key = f"cap-{i}"
                live = self.evidence(runtime, key)
                live[layer - 1].update(failure)
                self.refused("E_CUA_ESCROW_LAYER", runtime.verify_escrow_target, *live)
                ledger = runtime.escrow_ledger
                self.assertEqual(ledger.state_of(key), "QUARANTINED")
                self.assertEqual((ledger.avail, ledger.committed, ledger.transit), (0, 0, 0))
                ledger.assert_conserved()

    def test_escrow_exact_or_masked(self):
        runtime = self.start()
        for key in ("exact", "masked"):
            live = self.evidence(runtime, key)
            if key == "masked":
                live[4].update(crop_digest=dict(alg="sha256", hex="ff" * 32), masked_ssim=.97, global_changed_fraction=.00039)
            self.assertEqual(runtime.verify_escrow_target(*live), "COMMITTED")
            self.refused("E_CUA_ESCROW_LAYER", runtime.verify_escrow_target, *live)
        self.assertEqual(runtime.escrow_ledger.committed, 2)

    def bridge(self):
        from recursion_core.plugin_host import _ring_host_bridge
        return _ring_host_bridge

    def test_ring_lifecycle_fallback_and_teardown(self):
        bridge = self.bridge()
        self.assertEqual(bridge.RingHostAttachment().state, "DETACHED")
        host, runtime = SimpleNamespace(plugin_id="one"), self.start()
        self.assertIsNone(runtime.plugin_phase(host))
        provider = mock.Mock()
        provider.acquire.return_value = SimpleNamespace(epoch=7, release=mock.Mock())
        link = self.wave.plugin_phase(runtime, plugin_host=host, lease_provider=provider, epoch=7)
        provider.acquire.assert_called_once_with("one", epoch=7)
        self.assertIs(host._ring_bridge, link)
        self.assertEqual(link.state, "ATTACHED")
        self.assertEqual(link.descriptor["epoch_base"], "7")
        self.assertEqual(link.push(1, b"record", commit_tuple=(1, 1)), 0)
        self.assertEqual(link.pop(commit_tuple=(1, 1)).payload, b"record")
        link.ring.advance_prod_epoch()
        self.refused("E_RING_LEASE_REFUSED", link.push, 1, b"late", error=bridge.RingHostBridgeError)
        self.assertEqual(link.state, "FENCED")
        self.assertTrue(link.revoked)
        for method in (link.pop, link.pop_lease):
            self.refused("E_RING_LEASE_REFUSED", method, error=bridge.RingHostBridgeError)
        bridge.detach(host)
        self.assertEqual(link.state, "DETACHED")
        self.assertIsNone(host._ring_bridge)
        provider.acquire.return_value.release.assert_called_once()
        rejected = runtime.plugin_phase(host, lease_provider=lambda *a, **kw: None)
        self.assertEqual((rejected.state, rejected.fallback_transport, rejected.reason),
                         ("DETACHED", "CSLIPC01", "E_RING_LEASE_REFUSED"))
        other = SimpleNamespace(plugin_id="two")
        active = runtime.plugin_phase(other, epoch=1)
        self.assertEqual(active.state, "ATTACHED")
        self.refused("E_RING_LEASE_REFUSED", runtime.plugin_phase, SimpleNamespace(plugin_id="two"), epoch=1)
        runtime.shutdown()
        self.assertEqual(active.state, "DETACHED")
        self.assertIsNone(other._ring_bridge)
        self.assertEqual(runtime.rings, {})

    def test_ring_hardening_deadline_reentrancy_and_retry(self):
        bridge = self.bridge()
        now = bridge.time.monotonic()
        timed = SimpleNamespace(expires_at=now + 0.5, revoke=mock.Mock())
        with mock.patch.object(bridge.time, "monotonic", return_value=now):
            link = bridge.attach(None, lease_provider=lambda *a, **kw: timed)
            link.push(1, b"within")
            self.assertEqual(link.pop().payload, b"within")
        with mock.patch.object(bridge.time, "monotonic", return_value=now + 0.5):
            self.refused("E_RING_LEASE_REFUSED", link.pop, error=bridge.RingHostBridgeError)
        timed.revoke.assert_called_once_with()
        mid = SimpleNamespace(expired=False, revoke=mock.Mock())
        link2 = bridge.attach(None, lease_provider=lambda *a, **kw: mid)
        link2.push(1, b"mid")
        calls = []
        def flip():
            calls.append(1)
            if len(calls) == 2: mid.expired = True
            return True
        link2.ring.seal_checker = flip
        self.refused("E_RING_LEASE_REFUSED", link2.pop, error=bridge.RingHostBridgeError)
        self.assertEqual(link2.state, "FENCED")
        mid.revoke.assert_called_once_with()
        err_lease = SimpleNamespace(revoke=mock.Mock())
        link3 = bridge.attach(None, lease_provider=lambda *a, **kw: err_lease)
        link3.push(1, b"boom")
        link3.ring.seal_checker = mock.Mock(side_effect=[True, RuntimeError("fault")])
        with self.assertRaises(RuntimeError): link3.pop()
        self.assertEqual(link3.state, "FENCED")
        err_lease.revoke.assert_called_once_with()
        flaky = SimpleNamespace(release=mock.Mock(side_effect=[OSError("busy"), None]))
        link4 = bridge.attach(None, lease_provider=lambda *a, **kw: flaky)
        with self.assertRaises(OSError): link4.detach()
        self.assertIs(link4.lease, flaky)
        link4.detach()
        self.assertIsNone(link4.lease)
        self.assertEqual(flaky.release.call_count, 2)
        rt, re_lease = self.start(), SimpleNamespace(release=mock.Mock())
        def reentrant_acquire(*a, **kw):
            rt.shutdown()
            return re_lease
        self.refused("E_PREEXEC_SEAM_MISSING", rt.plugin_phase, SimpleNamespace(plugin_id="re"), lease_provider=reentrant_acquire)
        re_lease.release.assert_called_once_with()
        self.assertEqual(rt.rings, {})

    def test_ring_tamper_and_oversize_drop(self):
        bridge = self.bridge()
        wire = bridge.shm_ring

        def check_fenced(link, method, code):
            args = (1, bytes(wire.MAX_FRAME_BYTES + 1)) if method == "push" else ()
            self.refused(code, getattr(link, method), *args, error=bridge.RingHostBridgeError)
            self.assertTrue(link.revoked and link.ring._closed)
            self.assertEqual(link.state, "FENCED")
            self.refused("E_RING_LEASE_REFUSED", link.push, 1, b"again", error=bridge.RingHostBridgeError)

        for fault, method in (("crc", "pop"), ("crc", "pop_lease"), ("oversize", "pop"), ("oversize", "push")):
            with self.subTest(fault=fault, method=method):
                buf = bytearray(wire.DATA_OFF + wire.MIN_DATA_LEN)
                link = bridge.attach(None, buf=buf, plugin_id="test")
                self.addCleanup(link.detach)
                if method != "push":
                    link.push(1, b"ok")
                    if fault == "crc": buf[wire.DATA_OFF + 32] ^= 1
                    else: struct.pack_into("<I", buf, wire.DATA_OFF, wire.MAX_FRAME_BYTES + 1)
                if method == "pop_lease" and link.ring.mode == wire.ExecutionMode.PY_VALIDATED:
                    with mock.patch.object(link.ring, method, side_effect=wire.ShmRingError("E_RING_CRC", "checksum")):
                        check_fenced(link, method, "E_RING_FRAME_CRC")
                elif (fault, method) == ("oversize", "pop") and link.ring.mode == wire.ExecutionMode.PY_VALIDATED:
                    # An invalid length fails both validated reads as an unstable copy.
                    check_fenced(link, method, "E_RING_FRAME_CRC")
                    link = bridge.attach(None, plugin_id="test")
                    self.addCleanup(link.detach)
                    with mock.patch.object(link.ring, "pop", side_effect=wire.ShmRingError("E_RING_OVERSIZE", "payload")):
                        check_fenced(link, method, "E_RING_FRAME_OVERSIZE")
                else: check_fenced(link, method, "E_RING_FRAME_" + fault.upper())

    def test_ring_expiration_fork_and_lease_release(self):
        bridge = self.bridge()
        lease = SimpleNamespace(expired=False, revoke=mock.Mock())
        link = bridge.attach(None, lease_provider=lambda *a, **kw: lease)
        lease.expired = True
        self.refused("E_RING_LEASE_REFUSED", link.pop, error=bridge.RingHostBridgeError)
        lease.revoke.assert_called_once_with()
        for method in ("push", "pop", "pop_lease"):
            link = bridge.attach(None)
            fault = bridge.shm_ring.ShmRingError("E_NATIVE_FORK_POISONED", "child")
            with mock.patch.object(link.ring, method, side_effect=fault):
                args = (1, b"hello") if method == "push" else ()
                self.refused(fault.code, getattr(link, method), *args, error=bridge.RingHostBridgeError)
            self.assertTrue(link.revoked)
        link = bridge.attach(None)
        self.addCleanup(link.detach)
        link.push(1, b"pinned")
        if link.ring.mode != bridge.shm_ring.ExecutionMode.PY_VALIDATED:
            pin = link.pop_lease()
            self.assertEqual(bytes(pin.data), b"pinned")
            link.detach()
            self.assertIsNone(pin.data)
            self.assertEqual(link.ring.pins_issued, link.ring.pins_released)

    def test_seam_binding_and_existing_region(self):
        bridge, seam = self.bridge(), self.wave._lazy_import_table()("preexec_seam")
        spec = seam.TrampolineSpec(sys.executable, ("python",), {}, (0, 1, 2, 7))
        self.refused("E_RING_LEASE_REFUSED", bridge.attach, None, child_spec=spec, ring_fd=6, error=bridge.RingHostBridgeError)
        buf = bytearray(bridge.shm_ring.DATA_OFF + bridge.shm_ring.MIN_DATA_LEN)
        one = bridge.attach(None, child_spec=spec, ring_fd=7, buf=buf)
        one.push(1, b"existing")
        one.detach()
        bind = mock.Mock()
        two = bridge.attach(None, seam_binder=bind, child_spec=spec, ring_fd=7, buf=buf, descriptor=one.descriptor)
        self.addCleanup(two.detach)
        bind.assert_called_once_with(child_spec=spec, ring_fd=7, lease_token=two.lease.token)
        self.assertEqual(two.pop().payload, b"existing")
        two.detach()
        three = bridge.attach(None, buf=buf)
        self.addCleanup(three.detach)
        self.assertEqual(three.descriptor["ring_id"], one.descriptor["ring_id"])
        self.assertIsNone(three.pop())

    def test_wheel_without_ring_lease(self):
        bridge, original = self.bridge(), __import__
        def wheel_import(name, globals=None, locals=None, fromlist=(), level=0):
            if "ring_lease" in (fromlist or ()): raise ImportError("excluded from this wheel")
            return original(name, globals, locals, fromlist, level)
        with mock.patch("builtins.__import__", side_effect=wheel_import): link = bridge.attach(None, plugin_id="wheel")
        self.addCleanup(link.detach)
        self.assertIsNone(link.lease.pool)
        link.push(1, b"frame")
        self.assertEqual(link.pop().payload, b"frame")

    def test_program_finally_and_pipe_fallback(self):
        from recursion_core.plugin_host import _Program
        channel = mock.Mock(send=mock.Mock(side_effect=EOFError))
        release = mock.Mock()
        lease = SimpleNamespace(release=release)
        for result in (lease, None):
            program = _Program(channel, None, ring_options=dict(plugin_id="p", lease_provider=lambda *a, **k: result))
            with self.assertRaises(EOFError): program.serve()
            self.assertIsNone(program._ring_bridge)
        release.assert_called_once()
        self.assertEqual(channel.send.call_count, 2)

    def test_crossos_plugin_phase(self):
        from recursion_core.daemon import _crossos_plugins
        runtime = self.start({"ring_options": {"plugin_id": "demo", "lease_provider": lambda *a, **k: False}})
        host = SimpleNamespace()
        with mock.patch.object(_crossos_plugins, "_build_crossos_plugin_host", return_value=host):
            self.assertIs(_crossos_plugins.build_crossos_plugin_host(".", wave3b_runtime=runtime), host)
        self.assertEqual(host._ring_bridge.fallback_transport, "CSLIPC01")
        runtime.shutdown()
        self.assertIsNone(host._ring_bridge)

    def test_fleet_quota_locks(self):
        from recursion_core.fleet.quota_broker import PolicyLock
        personal, enterprise = PolicyLock.PERSONAL_BYO, PolicyLock.ENTERPRISE_COMMERCIAL
        mixed = dict(policy_lock=personal, license_classes=[personal, enterprise])
        for code, options in [
            ("E_FLEET_QUOTA_LOCK", mixed),
            ("E_FLEET_QUOTA_LOCK", dict(policy_lock=personal, k_max=2)),
            ("E_FLEET_QUOTA_LOCK", dict(policy_lock=enterprise, credentials={"c": "consumer_cli"})),
            ("E_FLEET_QUOTA_LOCK", dict(credentials={"c": "consumer_cli", "d": "commercial_api"})),
            ("E_QUOTA_MULTI_CONSUMER", dict(credentials={"a": "consumer_cli", "b": "consumer_cli"})),
            ("E_QUOTA_ROTATION", dict(rotation=True)),
            ("E_QUOTA_OAUTH_EXTRACTION", dict(oauth_extraction=True)),
        ]:
            with self.subTest(code=code, options=options):
                self.refused(code, self.fleet.compose_fleet, options, error=self.fleet.FleetComposeError)
        runtime = self.start({"fleet": mixed})
        self.assertIsNone(runtime.fleet)
        self.assertEqual(runtime.stage_results[-1], self.wave.StageResult("S7_fleet", "failed", "E_FLEET_QUOTA_LOCK"))
        self.refused("E_FLEET_QUOTA_LOCK", self.wave.compose, {"fleet": mixed, "fleet_required": True})
        bus = self.start({"policy_lock": enterprise, "credentials": {"c": "vertex_zdr"}}).fleet
        self.assertIs(bus.quota_broker.policy, enterprise)
        self.assertIs(bus.wire_admission._quota_broker, bus.quota_broker)
        self.assertIs(bus.wire_admission._airlock, bus.taint_airlock)
        self.assertIs(bus.blackboard._airlock, bus.taint_airlock)
        self.assertEqual(bus.acp_adapter.name, "acp")
        self.refused("E_QUOTA_ROTATION", bus.quota_broker.rotate_account, "c", "new", error=self.fleet.FleetComposeError)

    def test_fleet_serving_guard_and_zdr(self):
        from recursion_core.routes import local_serving_guard as guard
        config, dual = guard.ServingConfig("vllm"), dict(response_format={"type": "json_schema"}, tools=["tool"])
        for code, change in [
            ("E_LSG_RUNTIME", dict(runtime="invalid")),
            ("E_LSG_MLX_SERVER", dict(runtime="mlx_lm.server")),
            ("E_LSG_SCHEMA_PLUS_TOOLS", dict(**dual, allow_two_pass_rewrite=False)),
            ("E_ROUTE_DUAL_CONSTRAINT", dual),
            ("E_LSG_TP2_5090", dict(gpu_model="RTX 5090", gpu_count=2, tensor_parallel_size=2)),
            ("E_LSG_SUB4BIT_TOOLS", dict(weight_bits=3, tools=["tool"])),
            ("E_LSG_KV_EVICT", dict(kv_eviction_permanent=True)),
            ("E_LSG_W4A4KV4", dict(weight_bits=4, act_bits=4, kv_bits=4)),
            ("E_LSG_L0_KV_DTYPE", dict(layer0_kv_dtype="fp16")),
            ("E_LOCAL_BIND_PUBLIC", dict(bind_host="0.0.0.0")),
            ("E_LOCAL_HOST_REBIND", dict(host_header="example.invalid")),
        ]:
            with self.subTest(code=code):
                self.refused(code, self.fleet.compose_fleet, dict(serving_cfg=replace(config, **change), strict_route=True),
                             error=self.fleet.FleetComposeError)
        for slot in ({}, {"lora_slot": "shared"}, {"dedicated_lora_slot": True, "colocated": True}):
            self.refused("E_ZDR_LORA_COLOCATION", self.fleet.compose_fleet,
                         {"serving_cfg": dict(runtime="vllm", zdr=True, **slot)}, error=self.fleet.FleetComposeError)
        self.fleet.check_zdr_lora_slot(dict(regulated_zdr=True, dedicated_lora_slot=True))

    def test_durable_ntfs_retry_and_fsync_taint(self):
        from recursion_core.workspace import _durable_io as dio
        for winerror in (5, 32):
            error = OSError("busy")
            error.winerror = winerror
            clock = mock.Mock(side_effect=[0, 14.9, 15])
            attempt = mock.Mock(side_effect=error)
            with mock.patch.object(dio.os, "name", "nt"):
                self.refused("E_DURABLE_NTFS_RETRY", self.wave.durable_replace, "src", "dst", latch=dio.TaintLatch(),
                             clock=clock, sleep=mock.Mock(), replace_fn=attempt, rng=mock.Mock(uniform=lambda a, b: b))
            self.assertEqual(attempt.call_count, 2)
        latch = dio.TaintLatch()
        with mock.patch.object(dio.os, "fsync", side_effect=OSError(errno.EIO, "writeback")) as sync:
            self.refused("E_DURABLE_FSYNC_TAINT", self.wave.durable_fsync, 7, latch=latch)
            self.refused("E_DURABLE_FSYNC_TAINT", self.wave.durable_fsync, 7, latch=latch)
            self.refused("E_DURABLE_FSYNC_TAINT", self.wave.durable_replace, "src", "dst", latch=latch)
        sync.assert_called_once_with(7)
        self.assertEqual(latch.state, dio.DioState.TAINTED_EIO)

    def test_import_safety(self):
        package = Path(__file__).resolve().parents[2]
        banned = {"win32", "fcntl", "cow_linux", "cow_darwin", "cow_win32", "lpac_pool",
                  "preexec_seam", "split_plane", "ring_lease"}
        for path in ("plugin_host/_ring_host_bridge.py", "plugin_host/__init__.py", "daemon/_runtime_wave3b.py",
                     "daemon/_crossos_plugins.py", "daemon/crossos_runtime.py", "daemon/_fleet_compose.py",
                     "daemon/tests/test_wave3b_runtime_wiring.py"):
            with self.subTest(path=path):
                tree = ast.parse((package / path).read_text(encoding="ascii"))
                parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
                for node in ast.walk(tree):
                    if not isinstance(node, (ast.Import, ast.ImportFrom)): continue
                    names = [a.name for a in node.names]
                    if isinstance(node, ast.ImportFrom) and node.module:
                        names.append(node.module)
                    parts = {p for name in names for p in name.split(".")}
                    self.assertNotIn("cryptography", parts)
                    if parts & banned:
                        ancestors = []
                        while node in parents:
                            node = parents[node]
                            ancestors.append(node)
                        self.assertTrue(any(isinstance(n, ast.FunctionDef) for n in ancestors))
                        self.assertTrue(any(isinstance(n, ast.Try) and any(
                            isinstance(h.type, ast.Name) and h.type.id == "ImportError" for h in n.handlers)
                                            for n in ancestors))


if __name__ == "__main__":
    unittest.main()
