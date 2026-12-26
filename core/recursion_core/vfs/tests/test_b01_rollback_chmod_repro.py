"""Standalone reproducer for B-01: VFS _roll_back must never follow symlinks on displaced chmod."""

from __future__ import annotations

import os
import stat
import types
import unittest
from unittest import mock

from recursion_core.vfs import publish


class B01RollbackChmodSymlinkReproTests(unittest.TestCase):
    def test_rollback_skips_chmod_when_displaced_entry_is_symlink(self) -> None:
        symlink_stat = types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_dev=1, st_ino=99)
        undo = [("displaced", (), (1, 2), "a.py", ("b0", 0o755))]
        with (
            mock.patch.object(publish.os, "stat", return_value=symlink_stat),
            mock.patch.object(publish.os, "chmod") as chmod_mock,
            mock.patch.object(publish.os, "fchmod", create=True) as fchmod_mock,
            mock.patch.object(publish.os, "link") as link_mock,
            mock.patch.object(publish.os, "unlink") as unlink_mock,
        ):
            failed = publish._roll_back(undo, root_fd=10, stage_fd=20, dir_flags=0, held_parents={})
        self.assertEqual(failed, [])
        chmod_mock.assert_not_called()
        fchmod_mock.assert_not_called()
        link_mock.assert_called_once_with("b0", "a.py", src_dir_fd=20, dst_dir_fd=10, follow_symlinks=False)
        unlink_mock.assert_called_once_with("b0", dir_fd=20)

    def test_rollback_uses_nofollow_chmod_when_supported_for_regular_file(self) -> None:
        reg_stat = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=1, st_ino=42)
        undo = [("displaced", (), (1, 2), "a.py", ("b0", 0o644))]
        chmod_mock = mock.Mock()
        with (
            mock.patch.object(publish.os, "stat", return_value=reg_stat),
            mock.patch.object(publish.os, "chmod", chmod_mock),
            mock.patch.object(publish.os, "supports_follow_symlinks", {chmod_mock}),
            mock.patch.object(publish.os, "link"),
            mock.patch.object(publish.os, "unlink"),
        ):
            failed = publish._roll_back(undo, root_fd=10, stage_fd=20, dir_flags=0, held_parents={})
        self.assertEqual(failed, [])
        chmod_mock.assert_called_once_with("b0", 0o644, dir_fd=20, follow_symlinks=False)

    def test_changed_displaced_entry_fails_without_chmod_or_relink(self) -> None:
        before = types.SimpleNamespace(st_mode=stat.S_IFREG, st_dev=1, st_ino=42)
        for mode, dev, ino in ((stat.S_IFREG, 2, 42), (stat.S_IFREG, 1, 43), (stat.S_IFDIR, 1, 42)):
            after = types.SimpleNamespace(st_mode=mode, st_dev=dev, st_ino=ino)
            undo = [("displaced", (), (1, 2), "a.py", ("b0", 0o644))]
            with (
                self.subTest(after=after),
                mock.patch.object(publish.os, "stat", return_value=before),
                mock.patch.object(publish.os, "supports_follow_symlinks", set()),
                mock.patch.object(publish.os, "open", return_value=55),
                mock.patch.object(publish.os, "fstat", return_value=after),
                mock.patch.object(publish.os, "fchmod", create=True) as fchmod,
                mock.patch.object(publish.os, "close") as close,
                mock.patch.object(publish.os, "link") as link,
                mock.patch.object(publish.os, "unlink") as unlink,
            ):
                failed = publish._roll_back(undo, root_fd=10, stage_fd=20, dir_flags=0, held_parents={})
                self.assertEqual(failed, ["displaced a.py"])
                close.assert_called_once_with(55)
                fchmod.assert_not_called()
                link.assert_not_called()
                unlink.assert_not_called()

    def test_rollback_uses_fchmod_on_verified_fd_when_nofollow_chmod_unsupported(self) -> None:
        reg_stat = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=1, st_ino=42)
        undo = [("displaced", (), (1, 2), "a.py", ("b0", 0o644))]
        chmod_mock = mock.Mock()
        with (
            mock.patch.object(publish.os, "stat", return_value=reg_stat),
            mock.patch.object(publish.os, "chmod", chmod_mock),
            mock.patch.object(publish.os, "supports_follow_symlinks", set()),
            mock.patch.object(publish.os, "open", return_value=55) as open_mock,
            mock.patch.object(publish.os, "fstat", return_value=reg_stat),
            mock.patch.object(publish.os, "fchmod", create=True) as fchmod_mock,
            mock.patch.object(publish.os, "close") as close_mock,
            mock.patch.object(publish.os, "link"),
            mock.patch.object(publish.os, "unlink"),
        ):
            failed = publish._roll_back(undo, root_fd=10, stage_fd=20, dir_flags=0, held_parents={})
        self.assertEqual(failed, [])
        chmod_mock.assert_not_called()
        open_mock.assert_called_once()
        self.assertEqual(open_mock.call_args.kwargs.get("dir_fd"), 20)
        fchmod_mock.assert_called_once_with(55, 0o644)
        close_mock.assert_called_once_with(55)


if __name__ == "__main__":
    unittest.main()
