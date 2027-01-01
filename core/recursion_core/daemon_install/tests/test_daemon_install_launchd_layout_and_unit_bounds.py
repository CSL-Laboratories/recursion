"""Deterministic installer boundary and interleaving tests. No live service manager or stores."""

from __future__ import annotations

import copy
import errno
import os
import pickle
import plistlib
import posixpath
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon_install import InstallRefused, Roots, launchd, layout, unit


HOME = "/Users/test"
STATE = HOME + "/.local/state"
ARGS = ("/bin/python", "-I")
LIMIT = 1 << 20


class Case(unittest.TestCase):
    def refused(self, kind, call, *args, **kwargs):
        with self.assertRaises(InstallRefused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.kind, kind)
        return caught.exception


class BoundaryTests(Case):
    def test_refusal_survives_exception_transport_with_multiline_detail(self):
        error = InstallRefused("root", "first\nsecond")
        error.add_note("context")
        for clone in (copy.copy(error), pickle.loads(pickle.dumps(error))):
            self.assertEqual((clone.kind, clone.detail, clone.args, clone.__notes__),
                             ("root", error.detail, error.args, ["context"]))

    def test_refusal_kind_cannot_embed_a_nul_or_line_boundary(self):
        for separator in ("\0", "\v", "\f", "\x85", "\u2028", "\u2029"):
            with self.subTest(separator=separator), self.assertRaisesRegex(ValueError, "kind"):
                InstallRefused("root" + separator + "x")

    def test_action_is_exact_text_and_does_not_invoke_foreign_methods(self):
        class Alias(str):
            def __repr__(self):
                raise AssertionError("unexpected repr")

        for action in (Alias("install"), Alias("unknown"), 10**5000):
            with self.subTest(kind=type(action)):
                self.refused("action", launchd.plan_commands_darwin, action, 0, "agent")

    def test_unusable_print_status_never_needs_unbounded_decimal_conversion(self):
        for status in (10**5000, -(10**5000)):
            refusal = self.refused("agent_loaded", launchd._print_says_loaded, lambda _: status, 0, "agent")
            self.assertLess(len(refusal.detail), 256)

    def test_raised_print_refusal_is_not_a_not_found_answer(self):
        probe = mock.Mock(side_effect=InstallRefused("unit_missing"))
        self.refused("agent_loaded", launchd._print_says_loaded, probe, 0, "agent")
        probe.assert_called_once_with(("launchctl", "print", "gui/0/agent"))

    def test_plist_path_must_be_encodable(self):
        self.refused("plist", launchd.plan_commands_darwin, "install", 0, "agent", plist="/a\ud800")

    def test_interpreter_vector_cannot_contain_an_embedded_nul(self):
        with mock.patch.object(unit, "os", SimpleNamespace(path=posixpath)):
            self.refused("exec_arg", unit.daemon_exec_args, "/bin/py\0thon")

    def test_invalid_state_home_type_needs_no_representation(self):
        self.refused("state_home_relative", unit.render_unit, ARGS, 10**5000)

    def test_literal_noncharacters_are_not_writable_systemd_text(self):
        with mock.patch.object(unit, "os", SimpleNamespace(path=posixpath)):
            for char in ("\ufdd0", "\ufffe", "\U0010ffff"):
                with self.subTest(char=char):
                    self.refused("state_home_invalid", unit.render_unit, ARGS, STATE + char)

    def test_unreadable_literal_override_cannot_authorize_replacement(self):
        data = "[Service]\nEnvironment=XDG_STATE_HOME=/old\nEnvironment=XDG_STATE_HOME=%h/.local/state/\uffff/.."
        with mock.patch.object(unit, "os", SimpleNamespace(path=posixpath)), \
                mock.patch.object(layout, "os", SimpleNamespace(path=posixpath)):
            self.assertIn("cannot be told", unit.state_elsewhere(data.encode(), HOME) or "")

    def test_expansion_is_bounded_even_when_the_input_is_small(self):
        home = "/" + "a" * 1023
        self.assertTrue(unit._expand_specifiers("%h" * 1025, home) is None)
        self.assertEqual(len(unit._expand_specifiers("%h" * 1024, home)), LIMIT)
        self.assertEqual(unit._expand_specifiers("%%h%h", home), "%h" + home)

    def test_generated_unit_fits_the_installers_read_limit(self):
        with mock.patch.object(unit, "os", SimpleNamespace(path=posixpath)):
            self.refused("too_large", unit.render_unit, ARGS, "/" + "%" * (LIMIT // 3))

    def test_generated_plist_fits_the_installers_read_limit(self):
        with mock.patch.object(launchd, "os", SimpleNamespace(path=posixpath)):
            self.refused("too_large", launchd.render_plist, ARGS, "agent", log_dir="/" + "&" * (LIMIT // 8))

    def test_default_state_folder_rejects_invalid_home_text(self):
        for home in ("bad\0home", "/bad\ud800", False):
            with self.subTest(home=home):
                self.refused("root", layout.state_folder, home, None)

    def test_state_resolver_only_defaults_for_none_or_empty_text(self):
        for bad in (False, 0, [], b"", b"/x"):
            with self.subTest(bad=bad):
                self.refused("roots", layout.state_home, HOME, bad)

    def test_state_home_cannot_pass_invalid_text_to_path_resolution(self):
        for bad in ("/a\0b", "/a\ud800"):
            with self.subTest(bad=bad), mock.patch.object(layout.os.path, "realpath") as resolve:
                self.refused("state_home_invalid", layout.chosen_state_home, HOME, bad)
                resolve.assert_not_called()

    def test_state_root_and_folder_come_from_one_choice(self):
        with mock.patch.object(layout, "_directory_root", return_value=HOME), \
                mock.patch.object(layout, "_real_folder", return_value="/chosen"), \
                mock.patch.object(layout, "chosen_state_home", side_effect=["/chosen", None]) as choose:
            paths = layout.owned_paths(Roots(HOME, "/chosen"))
        self.assertEqual((paths.chosen, paths.state_root, paths.state_home), (True, "/chosen", "/chosen"))
        choose.assert_called_once_with(HOME, "/chosen")

    def test_missing_tail_cannot_hide_a_parent_step_by_normalization(self):
        path = HOME + "/missing/../other"
        with mock.patch.object(layout, "os", SimpleNamespace(path=posixpath, sep="/")), \
                mock.patch.object(posixpath, "lexists", side_effect=lambda p: p == HOME), \
                mock.patch.object(layout, "_directory_root", return_value=HOME):
            self.refused("folder_untrusted", layout._real_folder, path)

    def test_folder_walk_checks_the_spelling_before_relpath_collapses_it(self):
        for tail in ("link/../safe", "bad\0/../safe", "safe/child\0"):
            with self.subTest(tail=tail), mock.patch.object(layout, "_existing_folder", return_value=True) as look:
                self.refused("path_escapes", layout.check_dirs, HOME, HOME + "/" + tail)
                look.assert_not_called()

    def test_folder_that_disappears_after_mkdir_collision_is_not_success(self):
        with mock.patch.object(layout, "_existing_folder", return_value=False), \
                mock.patch.object(layout.os, "mkdir", side_effect=FileExistsError):
            self.refused("folder_untrusted", layout.ensure_dir, HOME, HOME + "/gone")

    def test_root_is_still_the_directory_walked_at_the_last_lookup(self):
        for replacement in (FileNotFoundError(), node(2), node(3, stat.S_IFDIR | 0o700)):
            io = SimpleNamespace(path=posixpath, geteuid=lambda: 1, lstat=mock.Mock(side_effect=[
                node(1, stat.S_IFDIR | 0o755), node(2, stat.S_IFDIR | 0o700), replacement]))
            with self.subTest(replacement=replacement), mock.patch.object(layout, "os", io):
                self.refused("folder_untrusted", layout._directory_root, "/home")

    def test_trusted_var_alias_is_followed_and_final_identity_checked(self):
        folder = stat.S_IFDIR | 0o755
        nodes = {"/": node(1, folder), "/var": node(2, stat.S_IFLNK | 0o777),
                 "/private": node(3, folder), "/private/var": node(4, folder)}
        io = SimpleNamespace(path=posixpath, geteuid=lambda: 1, readlink=lambda _: "private/var")
        with mock.patch.object(layout, "os", io):
            for final in (5, 6):
                answers = iter([node(5, folder), node(final, folder)])
                io.lstat = lambda p: next(answers) if p == "/private/var/home" else nodes[p]
                if final == 5:
                    self.assertEqual(layout._directory_root("/var/home"), "/private/var/home")
                else:
                    self.refused("folder_untrusted", layout._directory_root, "/var/home")

    def test_private_directory_does_not_accept_a_regular_file_on_recheck(self):
        info = node(1, stat.S_IFREG | 0o700)
        with mock.patch.object(layout, "check_dirs"), mock.patch.object(layout.os, "lstat", return_value=info):
            self.refused("not_a_directory", layout.check_private_dir, HOME, HOME + "/homes", required=True)

    def test_invalid_modes_never_reach_creation(self):
        for mode in (True, False, -1, 0o10000, float("inf"), float("nan")):
            with self.subTest(mode=mode), mock.patch.object(layout, "_existing_folder", return_value=False), \
                    mock.patch.object(layout.os, "mkdir") as mkdir, \
                    mock.patch.object(layout.os, "open", side_effect=AssertionError("opened")):
                with self.subTest(kind="directory"):
                    self.refused("folder_untrusted", layout.ensure_dir, HOME, HOME + "/new", mode=mode)
                with self.subTest(kind="file"):
                    self.refused("unit_untrusted", layout.write_exclusive, "unit", b"x", mode)
                mkdir.assert_not_called()


def node(inode, mode=stat.S_IFREG | 0o600):
    return SimpleNamespace(st_mode=mode, st_ino=inode, st_dev=7, st_uid=1)


class FileTests(Case):
    def reader(self, data):
        source = memoryview(data)
        io = SimpleNamespace(O_RDONLY=0, O_NONBLOCK=4, O_NOFOLLOW=8, open=mock.Mock(return_value=17),
                             close=mock.Mock(), fstat=lambda _: node(1), lstat=lambda _: node(1))

        def read(fd, size):
            nonlocal source
            block, source = source[:size], source[size:]
            return bytes(block)

        io.read = mock.Mock(side_effect=read)
        self.enterContext(mock.patch.object(layout, "os", io))
        return io

    def test_initial_read_uses_only_one_overflow_byte(self):
        io = self.reader(b"x" * (LIMIT + 65536))
        self.refused("too_large", layout.read_regular, "agent")
        self.assertEqual(sum(call.args[1] for call in io.read.call_args_list), LIMIT + 1)
        io.close.assert_called_once_with(17)

    def test_reread_requests_bounded_chunks_and_detects_late_append(self):
        data = b"x" * LIMIT
        io = self.reader(data)
        io.pread = mock.Mock(side_effect=lambda fd, size, offset: (data + b"!")[offset:offset + size])
        with layout.held_regular("agent") as read:
            self.refused("unit_changed", layout.still_holds, "agent", read)
        self.assertLessEqual(max(call.args[1] for call in io.pread.call_args_list), 65536)
        self.assertEqual(io.pread.call_args.args[1:], (1, LIMIT))
        io.close.assert_called_once_with(17)

    def test_initial_read_and_reread_retry_interruptions(self):
        io = self.reader(b"")
        io.read.side_effect = [InterruptedError(), b"x", b""]
        io.pread = mock.Mock(side_effect=[InterruptedError(), b"x", b""])
        with layout.held_regular("agent") as read:
            self.assertEqual(read[0], b"x")
            layout.still_holds("agent", read)
        io.close.assert_called_once_with(17)

    def test_regular_file_paths_are_checked_before_io(self):
        with mock.patch.object(layout.os, "open", side_effect=AssertionError("opened")), \
                mock.patch.object(layout.os, "lstat", side_effect=AssertionError("looked up")):
            for call, args in ((layout.read_regular, ()), (layout.unlink_regular, ()),
                               (layout.write_exclusive, (b"x", 0o600)), (layout.replace_regular, (b"x", 0o600))):
                with self.subTest(call=call.__name__):
                    self.refused("not_regular", call, "bad\0file", *args)

    def test_missing_posix_flags_refuse_before_open_or_unlink(self):
        io = SimpleNamespace(path=posixpath, O_RDONLY=0, O_WRONLY=1, O_CREAT=2, O_EXCL=4,
                             open=mock.Mock(), unlink=mock.Mock(), lstat=lambda _: node(1))
        with mock.patch.object(layout, "os", io):
            for call, args in ((layout.read_regular, ()), (layout.unlink_regular, ()),
                               (layout.write_exclusive, (b"x", 0o600)), (layout.replace_regular, (b"x", 0o600))):
                with self.subTest(call=call.__name__):
                    self.refused("platform_unsupported", call, "unit", *args)
            io.open.assert_not_called()
            io.unlink.assert_not_called()

    def test_widened_file_permissions_are_checked_at_final_lookup(self):
        with mock.patch.object(layout.os, "lstat", return_value=node(1, stat.S_IFREG | 0o666)):
            self.refused("unit_changed", layout.still_names, "agent", node(1))

    def test_new_foreign_owner_is_checked_at_final_lookup(self):
        changed = node(1)
        changed.st_uid = 2
        io = SimpleNamespace(lstat=lambda _: changed, geteuid=lambda: 1)
        with mock.patch.object(layout, "os", io):
            self.refused("unit_changed", layout.still_names, "agent", node(1))

    def test_mutable_buffers_are_snapshotted_before_first_write(self):
        for wrap in (bytearray, lambda data: memoryview(bytearray(data)).cast("I").toreadonly()):
            backing = wrap(b"abcdefgh")
            parts = []

            def write(fd, view):
                parts.append(bytes(view[:4]))
                if not isinstance(backing, bytearray):
                    backing.obj[:] = b"........"
                else:
                    backing[:] = b"........"
                return 4

            with mock.patch.object(layout.os, "write", write):
                layout.write_all_fd(17, backing)
            self.assertEqual(b"".join(parts), b"abcdefgh")

    def test_failed_write_does_not_pin_the_callers_bytearray(self):
        data = bytearray(b"abc")
        with mock.patch.object(layout.os, "write", side_effect=KeyboardInterrupt) as write:
            with self.assertRaises(KeyboardInterrupt):
                layout.write_all_fd(17, data)
            data.clear()
            self.assertEqual(bytes(write.call_args.args[1]), b"abc")

    def test_impossible_write_counts_cannot_report_success(self):
        for count in (True, 4):
            with self.subTest(count=count), mock.patch.object(layout.os, "write", return_value=count) as write:
                with self.assertRaises(OSError) as caught:
                    layout.write_all_fd(17, b"abc")
                self.assertEqual(caught.exception.errno, errno.EIO)
                write.assert_called_once()

    def test_cleanup_does_not_mask_cancellation_when_temp_already_gone(self):
        io = mock.Mock(path=posixpath, O_WRONLY=1, O_CREAT=2, O_EXCL=4, O_NOFOLLOW=8)
        io.open.return_value = 17
        io.fstat.return_value = node(1)
        io.write.side_effect = KeyboardInterrupt
        io.unlink.side_effect = FileNotFoundError
        with mock.patch.object(layout, "os", io), self.assertRaises(KeyboardInterrupt):
            layout.write_exclusive("unit", b"x", 0o600)
        io.close.assert_called_once_with(17)

    def test_staged_file_swapped_during_sync_is_neither_published_nor_removed(self):
        for cancel in (True, False):
            io = mock.Mock(path=posixpath, O_WRONLY=1, O_CREAT=2, O_EXCL=4, O_NOFOLLOW=8)
            io.open.return_value = 17
            io.write.return_value = 1
            io.lstat.return_value = io.fstat.return_value = node(1)

            def swap(_):
                io.lstat.return_value = node(2)
                if cancel:
                    raise KeyboardInterrupt

            io.fsync.side_effect = swap
            with self.subTest(cancel=cancel), mock.patch.object(layout, "os", io), mock.patch.object(layout, "_fsync_dir"):
                if cancel:
                    with self.assertRaises(KeyboardInterrupt):
                        layout.write_exclusive("unit", b"x", 0o600)
                else:
                    self.refused("unit_changed", layout.write_exclusive, "unit", b"x", 0o600)
                io.close.assert_called_once_with(17)
                io.link.assert_not_called()
                io.unlink.assert_not_called()

    def test_relative_publication_syncs_the_current_directory(self):
        io = mock.Mock(path=posixpath, O_WRONLY=1, O_CREAT=2, O_EXCL=4, O_NOFOLLOW=8)
        io.write.return_value = 1
        io.lstat.return_value = io.fstat.return_value = node(1)
        with mock.patch.object(layout, "os", io), mock.patch.object(layout, "_fsync_dir") as sync:
            for call in (layout.write_exclusive, layout.replace_regular, layout.unlink_regular):
                sync.reset_mock()
                call("unit", *(() if call is layout.unlink_regular else (b"x", 0o600)))
                sync.assert_called_once_with(".")

    def test_failed_temp_stat_cannot_publish_without_a_known_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp, "unit")
            for writer in (layout.write_exclusive, layout.replace_regular):
                with self.subTest(writer=writer.__name__):
                    if writer is layout.replace_regular:
                        target.write_bytes(b"old")
                    before = {f.name: f.read_bytes() for f in Path(tmp).iterdir()}
                    real_stat = os.lstat

                    def lookup(path, *args, **kwargs):
                        if str(path).endswith(".tmp"):
                            raise OSError(errno.EIO, "unknown identity")
                        return real_stat(path, *args, **kwargs)

                    with mock.patch.object(layout, "_write_temp", side_effect=self.stage), \
                            mock.patch.object(layout.os, "lstat", side_effect=lookup), \
                            mock.patch.object(layout, "_fsync_dir"), self.assertRaises(OSError):
                        writer(str(target), b"new", 0o600)
                    self.assertEqual({f.name: f.read_bytes() for f in Path(tmp).iterdir()}, before)

    @staticmethod
    def stage(path, data, mode):
        tmp = Path(path).with_suffix(".tmp")
        tmp.write_bytes(data)
        return str(tmp)

    def test_replacement_during_publish_callback_is_not_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp, "unit")
            staged = target.with_suffix(".tmp")

            def replace_temp(_):
                staged.unlink()
                staged.write_bytes(b"other writer")
                raise KeyboardInterrupt

            with mock.patch.object(layout, "_write_temp", side_effect=self.stage), self.assertRaises(KeyboardInterrupt):
                layout.write_exclusive(str(target), b"new", 0o600, replace_temp)
            self.assertEqual(target.read_bytes(), b"new")
            self.assertEqual(staged.read_bytes(), b"other writer")

    def test_nonregular_entry_at_staged_name_is_never_published_or_removed(self):
        io = mock.Mock(path=posixpath)
        io.lstat.return_value = node(1, stat.S_IFLNK | 0o777)
        with mock.patch.object(layout, "os", io), mock.patch.object(layout, "_write_temp", return_value="new.tmp"), \
                mock.patch.object(layout, "_fsync_dir"):
            self.refused("not_regular", layout.write_exclusive, "unit", b"new", 0o600)
        io.link.assert_not_called()
        io.unlink.assert_not_called()


class AgentTests(Case):
    def setUp(self):
        self.plist = HOME + "/Library/LaunchAgents/recursiond.plist"
        self.blob = launchd.render_plist(ARGS, launchd.LABEL, state_home=None)
        self.blob = self.blob.replace(b"~/.local/state", STATE.encode())
        self.info = node(1)
        self.data = self.blob
        self.roots = Roots(HOME)
        self.paths = SimpleNamespace(home=HOME, state_root=HOME, state_home=STATE, homes=STATE + "/recursion/homes")
        path = SimpleNamespace(join=posixpath.join, dirname=posixpath.dirname, isabs=posixpath.isabs,
                               lexists=lambda _: True, basename=posixpath.basename)
        io = SimpleNamespace(path=path, O_RDONLY=0, O_NOFOLLOW=1, O_NONBLOCK=2, O_DIRECTORY=4, geteuid=lambda: 1,
                             open=mock.Mock(return_value=17), close=mock.Mock(), fstat=lambda _: self.info,
                             lstat=lambda name: self.info if name == self.plist else node(3),
                             read=mock.Mock(side_effect=lambda *_: next(self.stream)),
                             pread=lambda fd, size, offset: self.data[offset:offset + size],
                             unlink=mock.Mock(), replace=mock.Mock())
        self.io = io
        self.stream = iter((self.data, b""))
        for mod in (layout, launchd):
            self.enterContext(mock.patch.object(mod, "os", io))
        for name in ("check_dirs", "check_state_root", "check_private_dir", "ensure_dir", "ensure_stores"):
            self.enterContext(mock.patch.object(launchd, name, return_value=()))
        self.enterContext(mock.patch.object(layout, "_fsync_dir"))
        self.enterContext(mock.patch.object(layout, "_write_temp", return_value="new.tmp"))
        self.enterContext(mock.patch.object(launchd, "owned_paths", return_value=self.paths))

    def test_upgrade_rechecks_bytes_and_identity_before_replacing(self):
        for how in ("changed", "replaced"):
            self.data, self.info = self.blob, node(1)
            self.stream = iter((self.data, b""))

            def edit(_):
                if how == "changed":
                    self.data = b"new content"
                else:
                    self.info = node(2)
                return ()

            with self.subTest(how=how), mock.patch.object(launchd, "ensure_stores", side_effect=edit):
                self.refused("unit_changed", launchd.upgrade_agent, self.roots, ("/new",), 1)
                self.io.replace.assert_not_called()
        self.assertEqual(self.io.close.call_args_list, [mock.call(17)] * 2)

    def test_upgrade_rechecks_after_staging_and_only_removes_the_temp(self):
        def edit(*_):
            self.data = b"concurrent edit"
            return "new.tmp"

        layout._write_temp.side_effect = edit
        self.refused("unit_changed", launchd.upgrade_agent, self.roots, ("/new",), 1)
        self.io.replace.assert_not_called()
        self.io.unlink.assert_called_once_with("new.tmp")
        self.io.close.assert_called_once_with(17)

    def test_upgrade_checks_parent_again_after_the_stores(self):
        def moved(_):
            launchd.check_dirs.side_effect = InstallRefused("symlink_refused")
            return ()

        launchd.ensure_stores.side_effect = moved
        self.refused("symlink_refused", launchd.upgrade_agent, self.roots, ("/new",), 1)
        self.io.replace.assert_not_called()
        self.io.close.assert_called_once_with(17)

    def test_uninstall_rechecks_the_marked_file_after_parsing(self):
        for how in ("changed", "replaced"):
            self.data, self.info = self.blob, node(1)
            self.stream = iter((self.data, b""))

            def parse(data):
                if how == "changed":
                    self.data = b"other"
                else:
                    self.info = node(2)
                return True

            with self.subTest(how=how), mock.patch.object(launchd, "_is_ours", side_effect=parse):
                self.refused("unit_changed", launchd.uninstall_agent, self.roots, 1, launchctl=lambda _: 113)
                self.io.unlink.assert_not_called()
        self.assertEqual(self.io.close.call_args_list, [mock.call(17)] * 2)

    def test_uninstall_rechecks_parent_after_launchctl(self):
        def probe(argv):
            launchd.check_dirs.side_effect = InstallRefused("symlink_refused")
            return 113

        self.refused("symlink_refused", launchd.uninstall_agent, self.roots, 1, launchctl=probe)
        self.io.open.assert_not_called()
        self.io.unlink.assert_not_called()

    def test_uninstall_validates_the_plan_before_deleting(self):
        self.paths.home = HOME + "\n"
        self.refused("plist", launchd.uninstall_agent, self.roots, 1, launchctl=lambda _: 113)
        self.io.unlink.assert_not_called()

    def test_removal_and_inventory_only_need_home(self):
        roots = Roots(HOME, "relative")
        for call, args in ((launchd.leftovers_agent, ()), (launchd.uninstall_agent, (1,))):
            with self.subTest(call=call.__name__):
                launchd.owned_paths.reset_mock()
                result = call(roots, *args, **({"launchctl": lambda _: 113} if args else {}))
                self.assertEqual(result.changed if args else result, True if args else (self.plist,))
                launchd.owned_paths.assert_called_once_with(self.roots)

    def test_duplicate_nested_state_key_cannot_select_last_assignment(self):
        key = b"<key>XDG_STATE_HOME</key>"
        ambiguous = self.blob.replace(key, key + b"<string>/elsewhere</string>" + key)
        self.stream = iter((ambiguous, b""))
        self.refused("plist_state_elsewhere", launchd.upgrade_agent, self.roots, ARGS, 1)
        launchd.ensure_stores.assert_not_called()
        self.io.replace.assert_not_called()
        self.io.close.assert_called_once_with(17)

    def test_duplicate_marker_cannot_authorize_uninstall(self):
        key = b"<key>RecursionInstaller</key>"
        self.data = self.blob.replace(key, key + b"<string>foreign</string>" + key)
        self.stream = iter((self.data, b""))
        self.refused("plist_not_ours", launchd.uninstall_agent, self.roots, 1, launchctl=lambda _: 113)
        self.io.unlink.assert_not_called()
        self.io.close.assert_called_once_with(17)

    def test_binary_plists_reject_duplicate_keys_too(self):
        doc = {"RecursionInstalleX": "foreign", "RecursionInstaller": unit.MARKER,
               "EnvironmentVariables": {"XDG_STATE_HOME": STATE}}
        data = plistlib.dumps(doc, fmt=plistlib.FMT_BINARY, sort_keys=False)
        self.assertTrue(launchd._is_ours(data))
        self.assertIsNone(launchd._state_elsewhere(data, STATE))
        self.assertFalse(launchd._is_ours(data.replace(b"RecursionInstalleX", b"RecursionInstaller")))


if __name__ == "__main__":
    unittest.main()
