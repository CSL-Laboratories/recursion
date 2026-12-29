"""Hardening tests for subscription route policy, fleet brokers, and settings."""
from __future__ import annotations

import collections
import contextlib
import gc
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import settings
from recursion_core.fleet import arbitration as arb
from recursion_core.fleet import quota_broker as quota
from recursion_core.hostos.persistence import is_native_win32
from recursion_core.subscription_routes import policy as sub_policy


def _make_junction(link: Path, target: Path) -> bool:
    if sys.platform != "win32" or not is_native_win32():
        return False
    cmd = shutil.which("cmd")
    if not cmd:
        return False
    done = subprocess.run([cmd, "/c", "mklink", "/J", str(link), str(target)],
                          capture_output=True, text=True, check=False)
    return done.returncode == 0


def _try_symlink(target: Path, link: Path, *, is_dir: bool) -> bool:
    try:
        os.symlink(target, link, target_is_directory=is_dir)
        return True
    except OSError:
        return False


def _make_dir_alias(link: Path, target: Path) -> tuple[bool, bool]:
    if _make_junction(link, target):
        return True, True
    if _try_symlink(target, link, is_dir=True):
        return True, False
    return False, False


def _remove_dir_alias(link: Path, *, is_junction: bool) -> None:
    if is_junction:
        if link.exists() or os.path.islink(link):
            os.rmdir(link)
    elif os.path.islink(link):
        try:
            os.unlink(link)
        except OSError:
            os.rmdir(link)


def _calibrated_judge(index: int, accuracy: float = 0.8) -> arb.JudgeProfile:
    history = tuple((row >> index) & 1 for row in range(16))
    return arb.JudgeProfile(f"cal-{index}", accuracy, history)


class SubscriptionRoutePolicyHardeningTests(unittest.TestCase):
    def test_oauth_token_case_and_whitespace_variants_refused(self) -> None:
        self.assertEqual(sub_policy._OAUTH_PREFIXES, ("sk-ant-oat",))
        profile = {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY"}
        for token in ("SK-ANT-OAT01-secret", "  Sk-Ant-Oat-mixed", "\tsk-ant-oat-tab"):
            with self.subTest(token=token):
                env = {"HOME": "/tmp/route-home", "PATH": "/usr/bin", "ANTHROPIC_API_KEY": token}
                with self.assertRaises(sub_policy.SubscriptionRouteRefused) as caught:
                    sub_policy.check_route("opencode", profile, env, route_home="/tmp/route-home")
                self.assertEqual(caught.exception.cause, "claude_oauth_token_in_api_key_env")

    def test_empty_directory_tree_cannot_bypass_store_walk_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            route_home = Path(tmp) / "home"
            store = route_home / ".pi"
            store.mkdir(parents=True)
            for idx in range(25):
                (store / f"empty_{idx}").mkdir()
            within_guard = (mock.patch.object(sub_policy, "_within", return_value=True)
                            if os.name == "nt" else contextlib.nullcontext())
            with mock.patch.object(sub_policy, "_STORE_WALK_CAP", 12), within_guard:
                with self.assertRaises(sub_policy.SubscriptionRouteRefused) as caught:
                    sub_policy._check_own_store("pi", str(route_home), os.path.realpath(route_home), ".pi")
            self.assertEqual(caught.exception.cause, "own_store_too_large")

    def test_cloexec_flag_requested_on_policy_opens(self) -> None:
        if hasattr(os, "O_CLOEXEC"):
            self.assertTrue(sub_policy._DIR_OPEN_FLAGS & os.O_CLOEXEC)

        captured: list[int] = []
        fake_cloexec = 0x80000

        def fake_open(_path, flags, *_args, **_kwargs):
            captured.append(flags)
            raise OSError("sentinel")

        with mock.patch.object(os, "O_CLOEXEC", fake_cloexec, create=True), \
                mock.patch.object(os, "open", side_effect=fake_open):
            with self.assertRaises(OSError):
                sub_policy._create_adopt_switch("config.yaml")
        self.assertEqual(len(captured), 1)
        self.assertTrue(captured[0] & fake_cloexec)

        captured.clear()
        with tempfile.TemporaryDirectory() as tmp:
            hermes = Path(tmp) / ".hermes"
            hermes.mkdir()
            cfg = hermes / "config.yaml"
            cfg.write_bytes(sub_policy._HERMES_ADOPT_YAML)
            fake_st = types.SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600,
                st_size=len(sub_policy._HERMES_ADOPT_YAML),
                st_uid=1000,
            )
            fake_dir = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700)

            def fake_lstat(path):
                return fake_dir if str(path).endswith(".hermes") else fake_st

            open_count = 0

            def fake_open_pair(_path, flags, *_args, **_kwargs):
                nonlocal open_count
                open_count += 1
                captured.append(flags)
                if open_count == 1:
                    return 999
                raise OSError("stop")

            with mock.patch.object(os, "O_CLOEXEC", fake_cloexec, create=True), \
                    mock.patch.object(os, "geteuid", return_value=1000, create=True), \
                    mock.patch.object(os, "lstat", side_effect=fake_lstat), \
                    mock.patch.object(os, "open", side_effect=fake_open_pair), \
                    mock.patch.object(os, "close"):
                with self.assertRaises(sub_policy.SubscriptionRouteRefused):
                    sub_policy._hermes_config_is_ours("hermes", tmp)
        self.assertEqual(len(captured), 2)
        self.assertTrue(captured[1] & fake_cloexec)


class FleetArbitrationHardeningTests(unittest.TestCase):
    def test_empty_and_constant_judge_histories_refused(self) -> None:
        with self.assertRaises(arb.ArbitrationError) as caught:
            arb.mutual_information((), ())
        self.assertEqual(caught.exception.code, arb.E_ARB_PANEL_INVALID)

        empty_pool = [arb.JudgeProfile(f"e{i}", 0.9) for i in range(3)]
        const_pool = [arb.JudgeProfile(f"c{i}", 0.9, (1, 1, 1, 1, 1)) for i in range(3)]
        single_pool = [arb.JudgeProfile(f"s{i}", 0.9, (0,)) for i in range(3)]
        for pool in (empty_pool, const_pool, single_pool):
            with self.subTest(ids=[j.judge_id for j in pool]):
                with self.assertRaises(arb.ArbitrationError) as err:
                    arb.select_panel(pool)
                self.assertEqual(err.exception.code, arb.E_ARB_PANEL_INVALID)

        calibrated = tuple(_calibrated_judge(i) for i in range(3))
        mixed_pool = (*calibrated, arb.JudgeProfile("const", 0.95, (1,) * 16), arb.JudgeProfile("empty", 0.95))
        self.assertEqual(arb.select_panel(mixed_pool), calibrated)
        with self.assertRaises(arb.ArbitrationError) as err:
            arb.score_pairwise({"a": "alpha", "b": "beta"}, (*calibrated, mixed_pool[3]), [])
        self.assertEqual(err.exception.code, arb.E_ARB_PANEL_INVALID)

    def test_calibrated_independent_judges_still_selected(self) -> None:
        pool = tuple(_calibrated_judge(i) for i in range(3))
        self.assertEqual(arb.select_panel(pool), pool)


class FleetQuotaBrokerHardeningTests(unittest.TestCase):
    def test_forbid_oauth_store_access_blocks_symlink_and_junction_targets(self) -> None:
        with mock.patch.object(os.path, "realpath", return_value="/home/u/.claude/credentials.json"):
            with self.assertRaises(quota.QuotaBrokerError) as caught:
                quota.forbid_oauth_store_access("/tmp/innocent/state.json")
        self.assertEqual(caught.exception.code, quota.E_QUOTA_OAUTH_EXTRACTION)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_dir = root / ".claude"
            secret_dir.mkdir()
            alias = root / "alias"
            linked, is_junction = _make_dir_alias(alias, secret_dir)
            if not linked:
                self.skipTest("symlink and junction creation unavailable")
            try:
                with self.assertRaises(quota.QuotaBrokerError) as caught:
                    quota.forbid_oauth_store_access(alias / "state.json")
                self.assertEqual(caught.exception.code, quota.E_QUOTA_OAUTH_EXTRACTION)
            finally:
                _remove_dir_alias(alias, is_junction=is_junction)

    def test_forbid_oauth_store_access_allows_relative_paths_under_store_named_cwd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            worktree = root / ".claude" / "worktrees" / "x"
            (worktree / "state").mkdir(parents=True)
            outside = root / ".codex"
            outside.mkdir()
            with contextlib.chdir(worktree):
                quota.forbid_oauth_store_access(Path("state") / "policy.json")
                with self.assertRaises(quota.QuotaBrokerError) as caught:
                    quota.forbid_oauth_store_access(Path("..") / ".." / "settings.json")
                self.assertEqual(caught.exception.code, quota.E_QUOTA_OAUTH_EXTRACTION)
                escape = worktree / "state" / "escape"
                linked, is_junction = _make_dir_alias(escape, outside)
                if linked:
                    try:
                        with self.assertRaises(quota.QuotaBrokerError) as caught:
                            quota.forbid_oauth_store_access(Path("state") / "escape" / "cfg.json")
                        self.assertEqual(caught.exception.code, quota.E_QUOTA_OAUTH_EXTRACTION)
                    finally:
                        _remove_dir_alias(escape, is_junction=is_junction)

    def test_sticky_until_prunes_expired_and_bounds_live_entries(self) -> None:
        now = 100.0
        gate = quota.PrefixLeaderGate(clock=lambda: now)
        for idx in range(5):
            ticket = gate.begin_prefix_write(f"k-{idx}")
            self.assertTrue(gate.finish_prefix_write(ticket))
        self.assertEqual(len(gate.sticky_until), 5)

        now += quota.GRACE_S + 1.0
        self.assertFalse(gate.is_sticky("k-0"))
        self.assertEqual(gate.sticky_until, {})

        with mock.patch.object(quota, "_MAX_STICKY", 4):
            active = gate.begin_prefix_write("live-leader")
            for idx in range(10):
                t = gate.begin_prefix_write(f"burst-{idx}")
                self.assertTrue(gate.finish_prefix_write(t))
            self.assertLessEqual(len(gate.sticky_until), 4)
            self.assertIn("live-leader", gate.sticky_until)
            self.assertIn("burst-9", gate.sticky_until)
            self.assertTrue(gate.finish_prefix_write(active))

    def test_concurrent_leader_elections_scale_linearly_and_prune_abandoned_leaders(self) -> None:
        now = 100.0
        gate = quota.PrefixLeaderGate(clock=lambda: now)
        t0 = time.perf_counter()
        for idx in range(8000):
            gate.begin_prefix_write(f"active-{idx}")
        elapsed_s = time.perf_counter() - t0
        self.assertEqual(len(gate._leaders), 8000)
        self.assertEqual(len(gate._idle_sticky), 0)
        self.assertLess(elapsed_s, 0.5, f"8000 distinct leader elections took {elapsed_s:.3f}s")

        # Mixed active + idle eviction must evict only idle entries without scanning active leaders.
        with mock.patch.object(quota, "_MAX_STICKY", 8002):
            for idx in range(100):
                ticket = gate.begin_prefix_write(f"burst-{idx}")
                self.assertTrue(gate.finish_prefix_write(ticket))
            self.assertEqual(len(gate._leaders), 8000)
            self.assertLessEqual(len(gate._idle_sticky), 2)
            self.assertEqual(set(gate._idle_sticky), set(gate.sticky_until) - set(gate._leaders))
            # Re-electing an idle-sticky key promotes it out of _idle_sticky cleanly.
            promoted_key = next(iter(gate._idle_sticky))
            promoted = gate.begin_prefix_write(promoted_key)
            self.assertNotIn(promoted_key, gate._idle_sticky)
            self.assertIn(promoted_key, gate._leaders)
            self.assertTrue(gate.finish_prefix_write(promoted))
            self.assertEqual(set(gate._idle_sticky), set(gate.sticky_until) - set(gate._leaders))

        # Advancing past T_STREAM_S prunes all abandoned leaders in one amortized sweep.
        now += quota.T_STREAM_S
        fresh = gate.begin_prefix_write("after-expiry")
        self.assertEqual(list(gate._leaders), ["after-expiry"])
        self.assertEqual(len(gate._idle_sticky), 0)
        self.assertEqual(list(gate.sticky_until), ["after-expiry"])
        self.assertTrue(gate.finish_prefix_write(fresh))
        self.assertEqual(list(gate._idle_sticky), ["after-expiry"])

        # Marked-then-abandoned leader with remaining grace transitions cleanly to _idle_sticky on expiry.
        now = 500.0
        gate2 = quota.PrefixLeaderGate(clock=lambda: now)
        marked = gate2.begin_prefix_write("marked-key")
        now += 50.0
        self.assertTrue(gate2.mark_cache_written(marked))
        now = 500.0 + quota.T_STREAM_S
        self.assertTrue(gate2.is_sticky("marked-key"))
        self.assertNotIn("marked-key", gate2._leaders)
        self.assertIn("marked-key", gate2._idle_sticky)
        now = 550.0 + quota.GRACE_S
        self.assertFalse(gate2.is_sticky("marked-key"))
        self.assertEqual(gate2.sticky_until, {})
        self.assertEqual(gate2._idle_sticky, {})

    def test_mass_expiry_head_sweep_scales_linearly(self) -> None:
        now = 100.0
        gate = quota.PrefixLeaderGate(clock=lambda: now)
        self.assertIs(type(gate._leaders), collections.OrderedDict)
        self.assertIs(type(gate._idle_sticky), collections.OrderedDict)
        cpu_clock = getattr(time, "thread_time", time.process_time)

        def _measure_sweep(count: int) -> float:
            nonlocal now
            g = quota.PrefixLeaderGate(clock=lambda: now)
            for idx in range(count):
                g.begin_prefix_write(f"sweep-{idx}")
            self.assertEqual(len(g._leaders), count)
            now += quota.T_STREAM_S
            t0 = cpu_clock()
            self.assertFalse(g.is_sticky("probe"))
            elapsed = cpu_clock() - t0
            self.assertEqual(len(g._leaders), 0)
            self.assertEqual(len(g.sticky_until), 0)
            self.assertEqual(len(g._idle_sticky), 0)
            return elapsed

        # Compare equal total swept leaders (8 x 8000 vs 2 x 32000) using per-thread CPU time
        # with GC paused: O(N) OrderedDict sweeps stay near 1.0x even under 2x CPU oversubscription,
        # while O(N^2) plain-dict scans exceed 2.5x. Retry up to 3 attempts for noisy CI runners.
        ratios: list[float] = []
        gc_was_enabled = gc.isenabled()
        gc.disable()
        try:
            for _ in range(3):
                small_cpu = sum(_measure_sweep(8000) for _ in range(8))
                large_cpu = sum(_measure_sweep(32000) for _ in range(2))
                if small_cpu <= 0.0:
                    continue
                ratio = large_cpu / small_cpu
                ratios.append(ratio)
                if ratio < 2.1:
                    break
        finally:
            if gc_was_enabled:
                gc.enable()
        self.assertTrue(
            ratios and min(ratios) < 2.1,
            f"equal-work 2x32000 / 8x8000 CPU sweep ratios {ratios} exceeded linear bound 2.1x",
        )


class SettingsHardeningTests(unittest.TestCase):
    def test_open_ceiling_int_settings_reject_huge_integers(self) -> None:
        huge = 10 ** 4000 - 1
        open_int_rows = (
            "daemon.stop_reserved_connections",
            "daemon.stop_reserved_local",
            "daemon.stop_reserved_per_peer",
            "tui.close_stop_wait_ms",
            "accept_risk.longest_hours",
        )
        for name in open_int_rows:
            row = settings.DECLARED[name]
            with self.subTest(name=name):
                self.assertIsNone(row.ceiling)
                self.assertFalse(settings._fits(row, huge))
                self.assertFalse(settings._fits(row, 1 << 63))
                self.assertTrue(settings._fits(row, (1 << 63) - 1))

        float_row = settings.Setting("demo.ratio", float, 0.5, "demo")
        self.assertFalse(settings._fits(float_row, huge))
        self.assertTrue(settings._fits(float_row, 10))

    def test_read_refuses_hardlinked_settings_file(self) -> None:
        fake_st = types.SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=1000,
            st_nlink=2,
            st_dev=1,
            st_ino=1,
        )
        with mock.patch.object(os, "lstat", return_value=fake_st), \
                mock.patch.object(settings, "owner_only_file", return_value=True):
            doc, err = settings._read(Path("settings.toml"))
        self.assertIsNone(doc)
        self.assertIsNotNone(err)
        self.assertIn("hard link", err)

        if hasattr(os, "geteuid"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                real = root / "orig.toml"
                real.write_text("version = 1\n", encoding="utf-8", newline="\n")
                os.chmod(real, 0o600)
                hard = root / "settings.toml"
                os.link(real, hard)
                doc, err = settings._read(hard)
                self.assertIsNone(doc)
                self.assertIn("hard link", err or "")


if __name__ == "__main__":
    unittest.main()
