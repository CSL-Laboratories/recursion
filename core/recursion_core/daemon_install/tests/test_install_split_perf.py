"""Space and I/O bounds on installer plans and descriptor-held verification."""

from __future__ import annotations

import contextlib
import importlib
import os
import posixpath
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.plugin_security import stores

inst = importlib.import_module("recursion_core.daemon_install.install")


def _measure(call, *args):
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        result = call(*args)
        return result, tracemalloc.get_traced_memory()[1] - before
    finally:
        if not tracing:
            tracemalloc.stop()


class PlanTests(unittest.TestCase):
    def test_marker_requires_the_entire_first_line_without_copying_the_unit_body(self):
        paths = SimpleNamespace(unit="/user/service", home="/user", state="/state", chosen=False)
        marker = inst.MARKER.encode()
        why = "uses EnvironmentFile=/etc/daemon"
        data = marker + b"\n[Service]\n" + b"# comment\n" * 65536
        detail, peak = _measure(inst._elsewhere_detail, paths, data, why)
        self.assertIn("run `recursiond uninstall`", detail)
        self.assertLess(peak, 32 * 1024)
        self.assertIn("disable --now", inst._elsewhere_detail(paths, marker, why))
        for other in (marker + b" more\n", marker + b"\r\n", marker[:-1], b"\n" + marker):
            with self.subTest(other=other):
                message = inst._elsewhere_detail(paths, other, why)
                self.assertIn("take the line out of the unit", message)
                self.assertNotIn("disable --now", message)

    def test_missing_default_directory_is_probed_once_and_rechecked_next_plan(self):
        with tempfile.TemporaryDirectory() as home:
            paths = SimpleNamespace(home=home, chosen=True, state_home="/chosen", state="/chosen/recursion",
                                    unit="/user/service")
            folder = Path(home, ".local", "state", "recursion", "plugin-security")
            with patch.object(os.path, "lexists", wraps=os.path.lexists) as probe:
                self.assertEqual(inst._plan("upgrade", False, paths).left, "")
                probe.assert_called_once_with(str(folder))
            folder.mkdir(parents=True)
            (folder / "ledger.sqlite3").touch()
            (folder / "breaker.sqlite3").touch()
            self.assertEqual(inst._plan("upgrade", False, paths).left,
                             f"{folder} holds breaker.sqlite3, ledger.sqlite3 from the default state folder; "
                             "they are left where they are and not used, since XDG_STATE_HOME chose /chosen")
            self.assertEqual(inst._plan("uninstall", True, paths).left, "")


class MountTests(unittest.TestCase):
    def test_large_table_keeps_id_precedence_and_last_match_across_blocks(self):
        unrelated = b"53 1 0:2 / /sys/cpu rw - tmpfs src rw\n" * 4096
        table = (b"12 1 0:1 / / rw - ext4 src rw\n" + unrelated
                 + b"30 1 0:3 / /data/a\\040b rw - nfs src rw\n"
                 + b"12 1 0:1 / /data rw - btrfs src rw\n"
                 + b"31 1 0:4 / /data/a\\040b//. rw - overlay src rw")
        with (patch.object(inst, "read_mountinfo", lambda _: table),
              patch.object(inst, "os", SimpleNamespace(path=posixpath))):
            where = "/data/a b/stores"
            kind, peak = _measure(inst._mount_type, where, 12)
            self.assertEqual(kind, "btrfs")
            self.assertLess(peak, 64 * 1024)
            self.assertEqual(inst._mount_type(where), "overlay")
            self.assertEqual(inst._mount_type("/data/a bc"), "btrfs")

    def test_record_longer_than_a_block_is_never_split_at_a_space_or_cr(self):
        table = (b"1 0 0:1 / / rw - ext4 src rw\n"
                 + b"2 1 0:2 / /long\rname rw " + b"x" * 8192 + b" - nfs4 src rw\n")
        with (patch.object(inst, "read_mountinfo", lambda _: table),
              patch.object(inst, "os", SimpleNamespace(path=posixpath))):
            self.assertEqual(inst._mount_type("/long\rname/sub"), "nfs4")


class VerificationTests(unittest.TestCase):
    def test_existing_store_reuses_only_the_initial_lookup(self):
        folder, name = "/held", "breaker.sqlite3"
        path = folder + "/" + name
        ground = inst.Ground(folder, folder, (), "ext4", device=7, fd=42)
        events = []
        inode = 19

        def lookup(target, *, follow_symlinks, dir_fd=None):
            self.assertFalse(follow_symlinks)
            events.append((target, dir_fd))
            return SimpleNamespace(st_dev=7, st_ino=inode)

        def opened(target, magic):
            self.assertEqual((target, magic), (path, stores.BREAKER_MAGIC))
            events.append("open")

        io = SimpleNamespace(path=posixpath, stat=lookup)
        with (contextlib.ExitStack() as held, patch.object(inst, "os", io),
              patch.object(inst, "_open_store", opened)):
            run = inst._Run((ground,), held)
            self.assertFalse(run.store(path, stores.BREAKER_MAGIC, None))
            pair = [(name, 42), (path, None)]
            self.assertEqual(events, pair + ["open"] + pair)
            # Even when the two names agree, replacing the file since open must fail.
            inode += 1
            with self.assertRaises(inst.InstallRefused) as caught:
                inst._made_on_ground((ground,), run)
            self.assertEqual(caught.exception.kind, "store_ground_changed")
            self.assertEqual(events[-2:], pair)

    def test_misdirected_path_is_refused_before_store_open(self):
        ground = inst.Ground("/held", "/held", (), "ext4", device=7, fd=42)

        def lookup(target, **kwargs):
            return SimpleNamespace(st_dev=7, st_ino=1 if "dir_fd" in kwargs else 2)

        io = SimpleNamespace(path=posixpath, stat=lookup)
        with (contextlib.ExitStack() as held, patch.object(inst, "os", io),
              patch.object(inst, "_open_store") as opened):
            run = inst._Run((ground,), held)
            with self.assertRaises(inst.InstallRefused) as caught:
                run.store("/held/breaker.sqlite3", stores.BREAKER_MAGIC, None)
            self.assertEqual(caught.exception.kind, "store_ground_changed")
            opened.assert_not_called()


if __name__ == "__main__":
    unittest.main()
