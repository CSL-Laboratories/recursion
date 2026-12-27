"""Hardening regression tests for plugin_security capability_diff and install cleanup."""

from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.plugin_security import capability_diff, install
from recursion_core.plugin_security.canonical import canonical


def _record(seq: int, issued_at: str, **cap_overrides) -> dict:
    caps = {
        "filesystem": [{"root": "/srv/data", "mode": "read"}],
        "network": ["api.example.com:443"],
        "exec": ["git"],
        "env": ["HOME"],
        "surface_rings": ["S1"],
        "secret_scopes": ["ops/read"],
        "budgets": {
            "egress_bytes_per_day": 1000,
            "requests_per_minute": 60,
            "spend_minor_units_per_day": 500,
        },
    }
    caps.update(cap_overrides)
    return {
        "schema": capability_diff.SCHEMA,
        "plugin_id": "demo.plugin",
        "release_seq": seq,
        "issued_at": issued_at,
        "capabilities": caps,
    }


class CapabilityDiffSnapshotTests(unittest.TestCase):
    def test_issued_at_mutation_after_validation_does_not_corrupt_hash_or_bypass_downgrade(self) -> None:
        installed = _record(1, "2026-01-02T00:00:00Z")
        for mutated in ("2025-01-01T00:00:00Z", 5):
            with self.subTest(mutated=mutated):
                original_candidate = _record(2, "2026-01-03T00:00:00Z")
                expected_sha = hashlib.sha256(
                    canonical(capability_diff.normalize_record(original_candidate))
                ).hexdigest()
                candidate = _record(2, "2026-01-03T00:00:00Z")
                real_instant = capability_diff._instant

                def racing_instant(text, where):
                    result = real_instant(text, where)
                    if where.startswith("candidate"):
                        candidate["issued_at"] = mutated
                    return result

                with mock.patch.object(capability_diff, "_instant", racing_instant):
                    diff = capability_diff.diff_upgrade(installed, candidate)
                self.assertEqual(diff.decision, capability_diff.Decision.UNCHANGED)
                self.assertEqual(diff.candidate_sha256, expected_sha)

    def test_axis_rule_cap_uses_single_snapshot_against_concurrent_append(self) -> None:
        env_rules = [f"VAR_{i}" for i in range(256)]
        rec = _record(1, "2026-01-02T00:00:00Z", env=env_rules)
        real_len = len
        appended = {"done": False}

        def racing_len(obj):
            size = real_len(obj)
            if not appended["done"] and isinstance(obj, list) and size == 256:
                appended["done"] = True
                env_rules.append("VAR_256")
            return size

        with mock.patch.object(capability_diff, "len", racing_len, create=True):
            normalized = capability_diff.normalize_record(rec)
        self.assertTrue(appended["done"], "racing len() hook did not fire")
        self.assertIs(rec["capabilities"]["env"], env_rules)
        self.assertEqual(len(env_rules), 257)
        self.assertEqual(len(normalized["capabilities"]["env"]), 256)
        self.assertNotIn("VAR_256", normalized["capabilities"]["env"])

    def test_mutating_each_container_right_after_its_copy_changes_nothing(self) -> None:
        installed = _record(1, "2026-01-02T00:00:00Z")
        expected = capability_diff.diff_upgrade(installed, _record(2, "2026-01-03T00:00:00Z"))
        self.assertIs(expected.decision, capability_diff.Decision.UNCHANGED)
        candidate = _record(2, "2026-01-03T00:00:00Z")
        caps = candidate["capabilities"]
        budgets = caps["budgets"]
        fs0 = caps["filesystem"][0]
        hostile = {
            "candidate": lambda: (candidate.clear(), candidate.update(schema="x", extra=1)),
            "candidate.capabilities": lambda: (caps.pop("network"), caps.update(exec=["*"], extra_axis=[])),
            "candidate.capabilities.budgets": lambda: (
                budgets.clear(),
                budgets.update(egress_bytes_per_day=10**9, extra_b=1),
            ),
            "candidate.capabilities.filesystem[0]": lambda: (
                fs0.clear(),
                fs0.update(root="/", mode="read_write", extra_fs="x"),
            ),
        }
        real_keys, fired = capability_diff._keys, []

        def keys_then_mutate(value, allowed, where):
            real_keys(value, allowed, where)  # checks the private copy
            if where in hostile:
                fired.append(where)
                hostile[where]()  # caller rewrites the original immediately after

        with mock.patch.object(capability_diff, "_keys", keys_then_mutate):
            diff = capability_diff.diff_upgrade(installed, candidate)
        self.assertCountEqual(fired, hostile)  # proof that every container was raced
        self.assertEqual(diff, expected)

    def test_concurrent_dict_mutation_never_raises_raw_key_or_iteration_error(self) -> None:
        installed = _record(1, "2026-01-02T00:00:00Z")
        expected_sha = hashlib.sha256(
            canonical(capability_diff.normalize_record(_record(2, "2026-01-03T00:00:00Z")))
        ).hexdigest()
        candidate = _record(2, "2026-01-03T00:00:00Z")
        stop = threading.Event()
        errors: list[BaseException] = []

        def mutator() -> None:
            i = 0
            while not stop.is_set():
                i += 1
                candidate["extra"] = i
                candidate.pop("extra", None)
                candidate["issued_at"] = "2026-01-03T00:00:00Z" if i % 2 else "2025-01-01T00:00:00Z"
                candidate["capabilities"]["extra_axis"] = []
                candidate["capabilities"].pop("extra_axis", None)
                candidate["capabilities"]["budgets"]["extra_b"] = 1
                candidate["capabilities"]["budgets"].pop("extra_b", None)
                candidate["capabilities"]["filesystem"][0]["extra_fs"] = "x"
                candidate["capabilities"]["filesystem"][0].pop("extra_fs", None)

        worker = threading.Thread(target=mutator, daemon=True)
        worker.start()
        try:
            for _ in range(400):
                try:
                    diff = capability_diff.diff_upgrade(installed, candidate)
                    if diff.decision is capability_diff.Decision.REJECTED:
                        self.assertIn(diff.reason, (capability_diff.UNKNOWN_CAPABILITY, capability_diff.DOWNGRADE))
                    else:
                        self.assertEqual((diff.decision, diff.candidate_sha256),
                                         (capability_diff.Decision.UNCHANGED, expected_sha))
                except BaseException as exc:  # noqa: BLE001 - capture unexpected race errors
                    errors.append(exc)
                    break
        finally:
            stop.set()
            worker.join(timeout=10.0)
        self.assertEqual(errors, [])


class InstallRemoveAtHardeningTests(unittest.TestCase):
    def test_require_platform_refuses_when_rmtree_lacks_fd_walk(self) -> None:
        class _FakeFcntl:
            LOCK_EX, LOCK_NB = 2, 4

        fake_rmtree = mock.Mock(side_effect=shutil.rmtree)
        fake_rmtree.avoids_symlink_attacks = False
        with (
            mock.patch.object(install, "platform_gap", return_value=None),
            mock.patch.object(install, "fcntl", _FakeFcntl()),
            mock.patch.object(install.os, "geteuid", lambda: 0, create=True),
            mock.patch.object(install.os, "fchmod", lambda fd, m: None, create=True),
            mock.patch.object(install.shutil, "rmtree", fake_rmtree),
            self.assertRaises(install.InstallRefused) as caught,
        ):
            install._require_platform()
        self.assertEqual(caught.exception.code, "platform_unsupported")
        self.assertIn("rmtree_fd_walk", caught.exception.detail)

    def test_remove_at_uses_rmtree_for_directory_and_unlinks_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="csl-ps2-") as tmp:
            root = Path(tmp)
            plain = root / "plain.txt"
            plain.write_text("hi", encoding="ascii")
            install._remove_at(plain)
            self.assertFalse(plain.exists())

            tree = root / "tree"
            (tree / "sub").mkdir(parents=True)
            (tree / "sub" / "f.txt").write_text("data", encoding="ascii")
            with mock.patch.object(install.shutil, "rmtree", wraps=shutil.rmtree) as spy:
                install._remove_at(tree)
            self.assertEqual(spy.call_count, 1)
            self.assertFalse(tree.exists())

    @unittest.skipUnless(
        os.name == "posix" and getattr(shutil.rmtree, "avoids_symlink_attacks", False),
        "fd-based symlink-safe rmtree walk requires POSIX",
    )
    def test_remove_at_refuses_symlink_swap_between_lstat_and_open(self) -> None:
        with tempfile.TemporaryDirectory(prefix="csl-ps2-posix-") as tmp:
            root = Path(tmp)
            victim = root / "victim"
            victim.mkdir()
            keep = victim / "keep.txt"
            keep.write_text("must-survive", encoding="ascii")

            # Case 1: top-level directory swapped to symlink after _remove_at's lstat, before rmtree.
            doomed1 = root / "doomed1"
            (doomed1 / "d").mkdir(parents=True)
            (doomed1 / "d" / "f.txt").write_text("x", encoding="ascii")
            real_lstat = os.lstat
            swapped1 = {"done": False}

            def lstat_swap(path, *args, **kwargs):
                st = real_lstat(path, *args, **kwargs)
                if not swapped1["done"] and Path(path) == doomed1 and stat.S_ISDIR(st.st_mode):
                    swapped1["done"] = True
                    os.rename(doomed1, root / "moved1")
                    os.symlink(victim, doomed1)
                return st

            with mock.patch.object(os, "lstat", lstat_swap), contextlib.suppress(OSError):
                install._remove_at(doomed1)
            self.assertTrue(swapped1["done"], "post-lstat swap hook did not trigger")
            self.assertTrue(keep.exists(), "victim file was deleted across post-lstat symlink swap")

            # Case 2: child directory swapped to symlink immediately before os.open inside rmtree.
            doomed2 = root / "doomed2"
            (doomed2 / "d").mkdir(parents=True)
            (doomed2 / "d" / "f.txt").write_text("x", encoding="ascii")
            real_open = os.open
            swapped2 = {"done": False}

            def open_swap(path, *args, **kwargs):
                text = os.fspath(path)
                if not swapped2["done"] and (text == "d" or text.endswith(f"{os.sep}d")):
                    swapped2["done"] = True
                    target = doomed2 / "d"
                    os.rename(target, doomed2 / "moved")
                    os.symlink(victim, target)
                return real_open(path, *args, **kwargs)

            with mock.patch.object(os, "open", open_swap), contextlib.suppress(OSError):
                install._remove_at(doomed2)
            self.assertTrue(swapped2["done"], "pre-open swap hook did not trigger")
            self.assertTrue(keep.exists(), "victim file was deleted across pre-open symlink swap")


if __name__ == "__main__":
    unittest.main()
