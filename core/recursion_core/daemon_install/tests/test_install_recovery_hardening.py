"""Cross-OS regression tests for daemon_install publication, rollback, lock, and fsync recovery."""

from __future__ import annotations

import contextlib
import importlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon_install import layout
from recursion_core.daemon_install.tests.mount_stub import setUpModule, tearDownModule  # noqa: F401

inst = importlib.import_module("recursion_core.daemon_install.install")


class InstallRecoveryHardeningTests(unittest.TestCase):
    def test_write_exclusive_and_replace_regular_reconcile_interrupted_publication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dst = os.path.join(tmp, "unit.service")
            published: list[str] = []
            real_link = os.link

            def _link_then_interrupt(src: str, target: str, **kwargs) -> None:
                real_link(src, target, **kwargs)
                raise KeyboardInterrupt("after link")

            with (
                mock.patch.object(layout, "_write_temp", side_effect=lambda p, d, m: self._make_tmp(p, d)),
                mock.patch.object(layout.os, "link", side_effect=_link_then_interrupt),
                self.assertRaises(KeyboardInterrupt),
            ):
                layout.write_exclusive(dst, b"unit-v1", 0o644, published=published.append)
            self.assertEqual(published, [dst])
            self.assertEqual(Path(dst).read_bytes(), b"unit-v1")

            published2: list[str] = []
            real_replace = os.replace

            def _replace_then_interrupt(src: str, target: str) -> None:
                real_replace(src, target)
                raise KeyboardInterrupt("after replace")

            with (
                mock.patch.object(layout, "_write_temp", side_effect=lambda p, d, m: self._make_tmp(p, d)),
                mock.patch.object(layout.os, "replace", side_effect=_replace_then_interrupt),
                self.assertRaises(KeyboardInterrupt),
            ):
                layout.replace_regular(dst, b"unit-v2", 0o644, published=published2.append)
            self.assertEqual(published2, [dst])
            self.assertEqual(Path(dst).read_bytes(), b"unit-v2")

    @staticmethod
    def _make_tmp(path: str, data: bytes) -> str:
        tmp = os.path.join(os.path.dirname(path), ".test.tmp")
        Path(tmp).write_bytes(data)
        return tmp

    def test_interrupted_store_link_still_registers_for_undo(self) -> None:
        from recursion_core.plugin_security import stores

        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, inst.LEDGER_FILE)
            run = inst._Run((), contextlib.ExitStack())
            run.folders[tmp] = (10, inst.Ground(tmp, tmp, (), "ext4", device=1, inode=2, fd=10))
            mine = (99, 12345)
            fake_stat = SimpleNamespace(st_dev=mine[0], st_ino=mine[1])
            linked = [False]

            def _link_then_interrupt(*_args, **_kwargs) -> None:
                linked[0] = True
                raise KeyboardInterrupt("after link")

            def _stat_side_effect(name, **_kwargs):
                if name == inst.LEDGER_FILE and linked[0]:
                    return fake_stat
                raise FileNotFoundError(name)

            with (
                mock.patch.object(inst, "_built", return_value=b"sqlite-bytes"),
                mock.patch.object(inst.os, "open", return_value=11),
                mock.patch.object(inst.os, "fstat", return_value=fake_stat),
                mock.patch.object(inst.os, "write", return_value=len(b"sqlite-bytes")),
                mock.patch.object(inst.os, "fsync"),
                mock.patch.object(inst.os, "link", side_effect=_link_then_interrupt),
                mock.patch.object(inst.os, "stat", side_effect=_stat_side_effect),
                mock.patch.object(inst, "_remove_entry"),
                mock.patch.object(inst.os, "close"),
                self.assertRaises(KeyboardInterrupt),
            ):
                run.store(ledger_path, stores.LEDGER_MAGIC, lambda _p: None)
            self.assertEqual(run.made, [("file", 10, inst.LEDGER_FILE, mine, ledger_path)])

    def test_failed_ledger_removal_preserves_matching_anchor_key(self) -> None:
        run = inst._Run((), contextlib.ExitStack())
        mine = (7, 777)
        ledger_path = os.path.join("state", "plugin-security", inst.LEDGER_FILE)
        key_path = os.path.join("config", "authority", "anchor.key")
        run.made.append(("file", 10, inst.LEDGER_FILE, mine, ledger_path))
        run.pem = b"KEY-BYTES"
        run.key_path = key_path
        run.key_written = True
        fake_stat = SimpleNamespace(st_dev=mine[0], st_ino=mine[1])
        with (
            mock.patch.object(inst, "_take_away", return_value=("left", inst.LEDGER_FILE)),
            mock.patch.object(inst.os, "stat", return_value=fake_stat),
            mock.patch.object(run, "_key_by_path") as del_key,
        ):
            left = run.undo()
        del_key.assert_not_called()
        self.assertIn(ledger_path, left)
        self.assertIn(key_path, left)

        # Unverifiable stat OSError when ledger was left must also preserve anchor.key.
        with (
            mock.patch.object(inst, "_take_away", return_value=("left", inst.LEDGER_FILE)),
            mock.patch.object(inst.os, "stat", side_effect=PermissionError("stat denied")),
            mock.patch.object(run, "_key_by_path") as del_key2,
        ):
            left2 = run.undo()
        del_key2.assert_not_called()
        self.assertIn(key_path, left2)

    def test_lock_profile_closes_fd_on_cancellation_before_flock(self) -> None:
        fake_fcntl = SimpleNamespace(
            LOCK_EX=2,
            LOCK_NB=4,
            flock=mock.Mock(side_effect=KeyboardInterrupt("interrupted during flock")),
        )
        paths = SimpleNamespace(home="/tmp/home")
        with (
            mock.patch.dict(sys.modules, {"fcntl": fake_fcntl}),
            mock.patch.object(inst.os, "open", return_value=88),
            mock.patch.object(inst.os, "close") as close_fn,
        ):
            with self.assertRaises(KeyboardInterrupt):
                with contextlib.ExitStack() as held:
                    inst._lock_profile(paths, held)  # type: ignore[arg-type]
        close_fn.assert_called_once_with(88)

    def test_idempotent_install_and_upgrade_retry_unit_dir_fsync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            unit_dir = os.path.join(tmp, "systemd")
            os.makedirs(unit_dir)
            unit_path = os.path.join(unit_dir, inst.UNIT_NAME)
            unit_bytes = b"# unit\n"
            fake_paths = SimpleNamespace(
                home=tmp,
                unit_dir=unit_dir,
                unit=unit_path,
                state_home=os.path.join(tmp, "state"),
                state_root=tmp,
                chosen=False,
                homes=os.path.join(tmp, "homes"),
                breaker_store=os.path.join(tmp, "b.sqlite3"),
                revocation_store=os.path.join(tmp, "r.sqlite3"),
                ledger=os.path.join(tmp, "l.sqlite3"),
                anchor_key=os.path.join(tmp, "anchor.key"),
            )
            fake_info = SimpleNamespace(st_dev=1, st_ino=2)
            fake_read = (unit_bytes, fake_info)

            @contextlib.contextmanager
            def _held(_p):
                yield fake_read

            fsyncs: list[str] = []
            patches = (
                mock.patch.object(inst, "owned_paths", return_value=fake_paths),
                mock.patch.object(inst, "render_unit", return_value=unit_bytes.decode()),
                mock.patch.object(inst, "check_dirs"),
                mock.patch.object(inst, "_lock_profile", return_value=""),
                mock.patch.object(inst.os.path, "lexists", return_value=True),
                mock.patch.object(inst, "held_regular", _held),
                mock.patch.object(inst, "file_untrusted", return_value=""),
                mock.patch.object(inst, "check_state_root"),
                mock.patch.object(inst, "check_private_dir"),
                mock.patch.object(inst, "_judge", return_value=((), ())),
                mock.patch.object(inst, "_found", return_value=None),
                mock.patch.object(inst, "_still_on_ground"),
                mock.patch.object(inst, "ensure_stores", return_value=()),
                mock.patch.object(inst, "_anchor_and_ledger", return_value=(("", False, ""), None)),
                mock.patch.object(inst, "_made_on_ground"),
                mock.patch.object(inst, "ensure_dir", return_value=False),
                mock.patch.object(inst, "still_holds"),
                mock.patch.object(inst, "still_names"),
                mock.patch.object(inst, "_kept"),
                mock.patch.object(inst, "_fsync_dir", side_effect=fsyncs.append),
            )
            with contextlib.ExitStack() as stack:
                for p in patches:
                    stack.enter_context(p)
                plans = [
                    getattr(inst, op_name)(inst.Roots(home=tmp), ("/bin/python3",))
                    for op_name in ("install", "upgrade")
                ]
            self.assertFalse(plans[0].changed)
            self.assertFalse(plans[1].changed)
            self.assertEqual(fsyncs, [unit_dir, unit_dir])


if __name__ == "__main__":
    unittest.main()
