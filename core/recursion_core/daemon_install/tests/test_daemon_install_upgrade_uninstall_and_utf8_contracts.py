"""Three contracts of ``daemon_install``, on every host with no skip.

1. ``upgrade_agent`` never writes over a plist edited after it was judged, as ``upgrade`` never does with the unit.
2. A bad ``XDG_STATE_HOME`` never keeps ``uninstall_agent`` or ``leftovers_agent`` from the agent.
3. A state folder systemd does not take as UTF-8 (a noncharacter, a surrogate) is never written to the unit, and a
   unit that holds a noncharacter is never judged to keep the state in place.

The installer is POSIX code, so the product modules' own ``os`` name is pointed at ``_Host``, a small in-memory POSIX
file system: no real file, service or process is touched. The stores and the profile lock have their own suites.
"""

from __future__ import annotations

import contextlib
import errno
import importlib
import plistlib
import posixpath
import stat
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon_install import launchd, layout, unit
from recursion_core.daemon_install.errors import InstallRefused
from recursion_core.daemon_install.layout import Roots
from recursion_core.daemon_install.tests import mount_stub
from recursion_core.daemon_install.tests.mount_stub import setUpModule, tearDownModule  # noqa: F401

INSTALL = importlib.import_module("recursion_core.daemon_install.install")
ME, HOME = 1000, "/people/u"
PLIST = HOME + "/Library/LaunchAgents/recursiond.plist"
UNIT = HOME + "/.config/systemd/user/recursion-daemon.service"
TAIL = ("-I", "-X", "gil=0", "-m", "recursion_core.daemon")
EXEC, EXEC_NEXT = ("/opt/r/bin/python3",) + TAIL, ("/opt/r2/bin/python3",) + TAIL
NOT_LOADED = 113
# Every noncharacter: U+FDD0 to U+FDEF, and the last two code points of each of the 17 planes.
NONCHARACTERS = [*range(0xFDD0, 0xFDF0), *(plane << 16 | low for plane in range(17) for low in (0xFFFE, 0xFFFF))]
# Their neighbours, a private-use character, the replacement character and the last character: all valid.
CHARACTERS = [0xE9, 0xD7FF, 0xE000, 0xFDCF, 0xFDF0, 0xFFFD, 0x10000, 0x1F600, 0x1FFFD, 0x10FFFD]
BAD_STATE_HOMES = ("relative/state", "../state", ".", "/srv/a\0b", "a\0b", "/srv/\ud800", "/srv/\uffff",
                   "/srv/no/../../x", "/srv/file")


class _Host:
    """The part of ``os`` these calls use, over a dictionary of nodes. No links; folders are not listed."""

    O_RDONLY, O_WRONLY, O_CREAT, O_EXCL, O_NONBLOCK, O_DIRECTORY, O_NOFOLLOW = 0, 1, 64, 128, 2048, 65536, 131072
    name, sep = "posix", "/"

    def __init__(self) -> None:
        self.nodes, self.fds, self.count = {}, {}, 100
        self.syncing = lambda: None  # what another program does while a new file is synced
        self.path = SimpleNamespace(
            join=posixpath.join, dirname=posixpath.dirname, basename=posixpath.basename, isabs=posixpath.isabs,
            normpath=posixpath.normpath, relpath=posixpath.relpath, lexists=self.lexists, realpath=self._name)
        for folder in ("/", "/people", "/srv"):
            self.put(folder, stat.S_IFDIR | 0o755, uid=0)
        self.put(HOME, stat.S_IFDIR | 0o700)
        self.put("/srv/file")

    def put(self, path, mode=stat.S_IFREG | 0o644, data=b"", uid=ME):
        self.count += 1
        self.nodes[path] = SimpleNamespace(mode=mode, uid=uid, data=data, ino=self.count)

    def file(self, path, data) -> None:
        """A file of ours at ``path``, with its folders."""
        parts = path.split("/")
        for end in range(2, len(parts)):
            folder = "/".join(parts[:end])
            if folder not in self.nodes:
                self.put(folder, stat.S_IFDIR | 0o700)
        self.put(path, data=data)

    def tree(self) -> dict:
        return {path: (node.ino, node.mode, node.data) for path, node in self.nodes.items()}

    def _name(self, path):
        if "\0" in path:
            raise ValueError("embedded null byte")
        path.encode("utf-8")  # a lone surrogate names no file here, as on a UTF-8 host
        return posixpath.normpath(path)

    def _node(self, path):
        if self._name(path) not in self.nodes:
            raise FileNotFoundError(errno.ENOENT, path)
        return self.nodes[self._name(path)]

    def _info(self, node):
        return SimpleNamespace(st_mode=node.mode, st_uid=node.uid, st_ino=node.ino, st_dev=7, st_size=len(node.data))

    def lexists(self, path):
        with contextlib.suppress(OSError, ValueError):
            return bool(self._node(path))
        return False

    def geteuid(self):
        return ME

    def lstat(self, path):
        return self._info(self._node(path))

    def fstat(self, fd):
        return self._info(self.fds[fd].node)

    def mkdir(self, path, mode=0o777):
        if self.lexists(path):
            raise FileExistsError(errno.EEXIST, path)
        self.put(path, stat.S_IFDIR | mode)

    def open(self, path, flags, mode=0o777):
        if flags & self.O_CREAT:
            assert flags & self.O_EXCL and not self.lexists(path)
            self.put(path, stat.S_IFREG | mode)
        self.count += 1
        self.fds[self.count] = SimpleNamespace(node=self._node(path), offset=0)
        return self.count

    def read(self, fd, size):
        held = self.fds[fd]
        block = held.node.data[held.offset:held.offset + size]
        held.offset += len(block)
        return block

    def pread(self, fd, size, offset):
        return self.fds[fd].node.data[offset:offset + size]

    def write(self, fd, view):
        self.fds[fd].node.data += bytes(view)
        return len(view)

    def fchmod(self, fd, mode):
        self.fds[fd].node.mode = stat.S_IFREG | mode

    def fsync(self, fd):
        assert fd in self.fds
        if stat.S_ISREG(self.fds[fd].node.mode):
            self.syncing()

    def close(self, fd):
        del self.fds[fd]

    def link(self, src, dst, *, follow_symlinks=True):
        assert not follow_symlinks and not self.lexists(dst)
        self.nodes[dst] = self._node(src)

    def replace(self, src, dst):
        self.nodes[dst] = self.nodes.pop(src)

    def unlink(self, path):
        self._node(path)
        del self.nodes[path]


class _Case(unittest.TestCase):
    def setUp(self) -> None:
        self.reset()
        self.point(launchd, "ensure_stores", self.stores)
        self.point(INSTALL, "ensure_stores", self.stores)
        self.point(INSTALL, "_lock_profile", lambda *_: "")

    def point(self, target, name, value) -> None:
        patch = mock.patch.object(target, name, value)
        patch.start()
        self.addCleanup(patch.stop)

    def reset(self) -> None:
        """A new host. ``during`` is what another program does while the stores are made."""
        self.host, self.during, self.made = _Host(), lambda: None, 0
        for module in (INSTALL, launchd, layout, unit):
            self.point(module, "os", self.host)

    def stores(self, paths):
        self.made += 1
        layout.ensure_dir(paths.state_root, paths.store_dir)
        self.during()
        return (("breaker", paths.breaker_store, False),)

    def refused(self, kind, call, *args, **kwargs) -> str:
        with self.assertRaises(InstallRefused) as caught:
            call(*args, **kwargs)
        self.assertEqual(kind, caught.exception.kind, caught.exception.detail)
        self.assertEqual({}, self.host.fds, "a descriptor was left open")
        return caught.exception.detail


class UpgradeAgentTests(_Case):
    """Contract 1: the plist read is checked again before it is replaced."""

    def edits(self) -> dict:
        old = self.host.nodes[PLIST].data
        operator = old.replace(b"<dict>", b"<dict><key>Nice</key><integer>5</integer>", 1)
        self.assertNotEqual(old, operator)

        def in_place(data):
            self.host.nodes[PLIST].data = data  # the same inode, as an editor that rewrites the file

        def renamed(data):
            self.host.put(PLIST, data=data)  # another inode at the name, as an editor that renames over it
        return {
            "rewritten in place": (in_place, operator), "appended to": (in_place, old + b"\n"),
            "cut short": (in_place, old[:-1]), "one byte changed": (in_place, old[:-2] + b"X" + old[-1:]),
            "emptied": (in_place, b""), "renamed over": (renamed, operator), "renamed over, same bytes": (renamed, old),
        }

    def installed(self) -> None:
        self.reset()
        self.assertTrue(launchd.install_agent(Roots(HOME), EXEC, ME).changed)

    def test_an_edit_made_while_the_stores_are_made_is_refused_and_kept(self) -> None:
        self.installed()
        for name in self.edits():
            for args in (EXEC_NEXT, EXEC):  # an upgrade that changes the plist, and one that finds it current
                with self.subTest(edit=name, changes=args is EXEC_NEXT):
                    self.installed()
                    edit, data = self.edits()[name]
                    after = []

                    def during(edit=edit, data=data, after=after):
                        edit(data)
                        after.append(self.host.tree()[PLIST])
                    self.during = during
                    detail = self.refused("unit_changed", launchd.upgrade_agent, Roots(HOME), args, ME)
                    self.assertIn(PLIST, detail)
                    self.assertIn("run the command again", detail)
                    self.assertEqual(after, [self.host.tree()[PLIST]])
                    self.assertEqual(data, self.host.nodes[PLIST].data)
                    self.assertEqual([], [path for path in self.host.nodes if path.endswith(".tmp")])

    def test_a_plist_removed_meanwhile_is_not_made_again(self) -> None:
        for args in (EXEC_NEXT, EXEC):
            self.installed()
            self.during = lambda: self.host.unlink(PLIST)
            self.refused("unit_missing", launchd.upgrade_agent, Roots(HOME), args, ME)
            self.assertNotIn(PLIST, self.host.nodes)

    def staged(self) -> list:
        return [path for path in self.host.nodes if path.endswith(".tmp")]

    def while_synced(self, action) -> list:
        """Run ``action`` once, while the new file is synced; the answer gets the tree as it left it."""
        after = []

        def syncing():
            self.assertEqual([], after, "synced twice")
            self.assertEqual(1, len(self.staged()), "the new file is not staged yet")
            action()
            after.append({path: row for path, row in self.host.tree().items() if not path.endswith(".tmp")})
        self.host.syncing = syncing
        return after

    def test_an_edit_made_while_the_new_plist_is_synced_is_refused_and_kept(self) -> None:
        self.installed()
        for name in self.edits():
            with self.subTest(edit=name):
                self.installed()
                edit, data = self.edits()[name]
                after = self.while_synced(lambda edit=edit, data=data: edit(data))
                detail = self.refused("unit_changed", launchd.upgrade_agent, Roots(HOME), EXEC_NEXT, ME)
                self.assertIn(PLIST, detail)
                self.assertEqual(after, [self.host.tree()])  # the edit as made, and no temporary file
                self.assertEqual(data, self.host.nodes[PLIST].data)

    def test_a_plist_removed_while_the_new_one_is_synced_is_not_made_again(self) -> None:
        self.installed()
        after = self.while_synced(lambda: self.host.unlink(PLIST))
        self.refused("unit_missing", launchd.upgrade_agent, Roots(HOME), EXEC_NEXT, ME)
        self.assertEqual(after, [self.host.tree()])
        self.assertNotIn(PLIST, self.host.nodes)

    def test_the_unit_is_checked_again_after_the_new_one_is_synced_too(self) -> None:
        for step, answer in (("_judge", ((), [])), ("_still_on_ground", None), ("_found", None),
                             ("_made_on_ground", None), ("_anchor_and_ledger", (("", False, ""), ("", False)))):
            self.point(INSTALL, step, mock.Mock(return_value=answer))  # the disk and the ledger: their own suites
        old = unit.render_unit(EXEC).encode()
        edits = {
            "rewritten in place": ("unit_changed", lambda: setattr(self.host.nodes[UNIT], "data", old + b"\n")),
            "renamed over": ("unit_changed", lambda: self.host.put(UNIT, data=old + b"\n")),
            "removed": ("unit_missing", lambda: self.host.unlink(UNIT)),
        }
        for name, (kind, action) in edits.items():
            with self.subTest(edit=name):
                self.reset()
                self.host.file(UNIT, old)
                paths = layout.owned_paths(Roots(HOME))
                layout.ensure_dir(paths.state_root, paths.homes)  # made before, so this run has none to undo
                after = self.while_synced(action)
                self.refused(kind, INSTALL.upgrade, Roots(HOME), EXEC_NEXT)
                self.assertEqual(1, len(after))
                self.assertEqual(after[0].get(UNIT), self.host.tree().get(UNIT))
                self.assertEqual([], self.staged())

    def test_replace_regular_calls_before_when_the_new_file_is_whole_and_not_yet_renamed(self) -> None:
        self.host.file(PLIST, b"old")
        seen = []

        def before():
            seen.extend((self.host.nodes[PLIST].data, [self.host.nodes[path].data for path in self.staged()]))
        layout.replace_regular(PLIST, b"new", 0o644, before=before)
        self.assertEqual([b"old", [b"new"]], seen)
        self.assertEqual((b"new", []), (self.host.nodes[PLIST].data, self.staged()))
        kept, published = self.host.tree(), []
        for failure in (KeyboardInterrupt(), OSError("x"), InstallRefused("unit_changed", PLIST)):
            with self.subTest(failure=type(failure).__name__):
                with self.assertRaises(type(failure)) as caught:
                    layout.replace_regular(PLIST, b"newer", 0o644, published.append, mock.Mock(side_effect=failure))
                self.assertIs(failure, caught.exception)
                self.assertEqual((kept, [], {}), (self.host.tree(), published, self.host.fds))

    def test_an_upgrade_nobody_edits_still_replaces_the_plist(self) -> None:
        self.installed()
        self.assertTrue(launchd.upgrade_agent(Roots(HOME), EXEC_NEXT, ME).changed)
        written = self.host.nodes[PLIST]
        self.assertEqual(EXEC_NEXT[0], plistlib.loads(written.data)["ProgramArguments"][0])
        self.assertFalse(launchd.upgrade_agent(Roots(HOME), EXEC_NEXT, ME).changed)
        self.assertIs(written, self.host.nodes[PLIST])
        written.mode = stat.S_IFREG | 0o666  # the same bytes, but another user could change them: written again
        self.assertTrue(launchd.upgrade_agent(Roots(HOME), EXEC_NEXT, ME).changed)
        self.assertEqual((stat.S_IFREG | 0o644, written.data),
                         (self.host.nodes[PLIST].mode, self.host.nodes[PLIST].data))
        self.assertEqual({}, self.host.fds)


class RemovalTests(_Case):
    """Contract 2: what is removed is under the home, so ``XDG_STATE_HOME`` is not read."""

    def test_a_bad_state_home_never_keeps_the_agent_in_place(self) -> None:
        for bad in BAD_STATE_HOMES:
            with self.subTest(state_home=ascii(bad)):
                self.reset()
                launchd.install_agent(Roots(HOME), EXEC, ME)
                roots, asked = Roots(HOME, bad), []

                def launchctl(argv, asked=asked):
                    asked.append(argv)
                    return NOT_LOADED
                self.assertEqual((PLIST,), launchd.leftovers_agent(roots))
                kept = {path: row for path, row in self.host.tree().items() if path != PLIST}
                plan = launchd.uninstall_agent(roots, ME, launchctl=launchctl)
                self.assertEqual(("uninstall", True, PLIST), (plan.action, plan.changed, plan.unit))
                self.assertEqual([("launchctl", "print", "gui/1000/recursiond")], asked)
                self.assertEqual(kept, self.host.tree())  # the plist alone went; the stores stay
                self.assertEqual((), launchd.leftovers_agent(roots))
                self.assertFalse(launchd.uninstall_agent(roots, ME, launchctl=launchctl).changed)

    def test_the_agent_and_the_unit_answer_a_bad_state_home_the_same_way(self) -> None:
        for bad in BAD_STATE_HOMES:
            with self.subTest(state_home=ascii(bad)):
                self.reset()
                self.host.file(UNIT, unit.render_unit(EXEC).encode())
                self.assertEqual((UNIT,), INSTALL.leftovers(Roots(HOME, bad)))
                self.assertTrue(INSTALL.uninstall(Roots(HOME, bad)).changed)
                self.assertFalse(launchd.uninstall_agent(Roots(HOME, bad), ME, launchctl=lambda _: NOT_LOADED).changed)

    def test_the_other_refusals_of_a_removal_stand(self) -> None:
        launchd.install_agent(Roots(HOME), EXEC, ME)
        before, bad = self.host.tree(), Roots(HOME, "relative")
        self.refused("agent_loaded", launchd.uninstall_agent, bad, ME, launchctl=lambda _: 0)
        self.refused("agent_loaded", launchd.uninstall_agent, bad, ME)
        self.refused("label_invalid", launchd.uninstall_agent, bad, ME, "../x", launchctl=lambda _: NOT_LOADED)
        for kind, roots in (("roots", HOME), ("roots", None), ("relative_path", Roots("people/u")), ("root", Roots(HOME + "\0"))):
            self.refused(kind, launchd.uninstall_agent, roots, ME, launchctl=lambda _: NOT_LOADED)
            self.refused(kind, launchd.leftovers_agent, roots)
        self.assertEqual(before, self.host.tree())
        self.host.nodes[PLIST].data = b"another program's"
        self.refused("plist_not_ours", launchd.uninstall_agent, bad, ME, launchctl=lambda _: NOT_LOADED)
        self.assertIn(PLIST, self.host.nodes)

    def test_install_and_upgrade_still_refuse_a_bad_state_home(self) -> None:
        for kind, bad in (("state_home_relative", "relative"), ("state_home", "/srv/a\0b")):
            for call in (launchd.install_agent, launchd.upgrade_agent):
                self.refused(kind, call, Roots(HOME, bad), EXEC, ME)
        self.assertEqual(0, self.made)


class Utf8Tests(_Case):
    """Contract 3. systemd 255 on such a line: "String is not UTF-8 clean", and the unit fails to load."""

    def test_a_folder_systemd_cannot_read_is_refused_wherever_the_character_stands(self) -> None:
        self.assertEqual(66, len(NONCHARACTERS))
        for code in [*NONCHARACTERS, 0xD800, 0xDBFF, 0xDC00, 0xDC80, 0xDFFF]:
            for folder in ("/{}", "/srv/{}state", "/srv/a{}/state", "/srv/state{}"):
                with self.subTest(code=hex(code), folder=folder):
                    detail = self.refused("state_home_invalid", unit.render_unit, EXEC, folder.format(chr(code)))
                    self.assertTrue(detail.isascii(), "the refusal repeats the character")

    def test_a_folder_systemd_reads_is_written_and_reads_back_as_itself(self) -> None:
        for code in CHARACTERS:
            with self.subTest(code=hex(code)):
                folder = f"/srv/a{chr(code)}/state"
                text = unit.render_unit(EXEC, folder)
                self.assertIn(f'\nEnvironment="XDG_STATE_HOME={folder}"\n', text)
                self.assertIsNone(unit.state_elsewhere(text.encode(), HOME, folder))

    def test_a_unit_that_holds_one_is_not_judged_to_keep_the_state_in_place(self) -> None:
        for code in NONCHARACTERS:
            odd = chr(code)
            folder = f"/srv/a{odd}"
            for name, text, line in (
                    ("the folder itself", f'[Service]\nEnvironment="XDG_STATE_HOME={folder}"\n', 2),
                    ("a word before it", f"[Service]\nEnvironment=A={odd} XDG_STATE_HOME={folder}\n", 2),
                    ("another section", f"[Unit]\nDescription={odd}\n[Service]\n", 2),
                    ("a section's name", f"[Service]\nType=simple\n[X{odd}]\n", 3),
                    ("a continued line", f"[Service]\nEnvironment=A=1 \\\n# note\n B={odd}\n", 2)):
                with self.subTest(code=hex(code), where=name):
                    for expected in (None, folder):
                        why = unit.state_elsewhere(text.encode(), HOME, expected)
                        self.assertIsNotNone(why)
                        self.assertIn(f"noncharacter in the setting on line {line},", why)
                        self.assertTrue(why.isascii())

    def test_one_in_a_comment_changes_nothing(self) -> None:
        plain = unit.render_unit(EXEC)
        for note in ("# \uffff\n", "; \ufdd0\n", "  # \U0010ffff\n"):
            self.assertIsNone(unit.state_elsewhere((note + plain).encode(), HOME))
            self.assertIsNone(unit.state_elsewhere(plain.replace("[Service]\n", "[Service]\n" + note).encode(), HOME))

    def test_install_and_upgrade_refuse_such_a_folder_before_anything_is_made(self) -> None:
        folder = "/srv/a\uffff"
        self.host.put(folder, stat.S_IFDIR | 0o700)
        self.host.file(UNIT, unit.render_unit(EXEC).encode())
        before = self.host.tree()
        for call in (INSTALL.install, INSTALL.upgrade):
            self.refused("state_home_invalid", call, Roots(HOME, folder), EXEC)
        self.assertEqual((before, 0), (self.host.tree(), self.made))

    def test_a_unit_an_older_version_wrote_with_one_is_left_by_upgrade_and_removed_by_uninstall(self) -> None:
        folder = "/srv/a\uffff"
        old = unit.render_unit(EXEC, "/srv/aZ").replace("/srv/aZ", folder)
        self.host.file(UNIT, old.encode())
        before = self.host.tree()
        self.refused("unit_state_elsewhere", INSTALL.upgrade, Roots(HOME), EXEC)
        self.assertEqual((before, 0), (self.host.tree(), self.made))
        self.assertTrue(INSTALL.uninstall(Roots(HOME, folder)).changed)
        self.assertNotIn(UNIT, self.host.nodes)

    def test_the_installer_reads_the_stand_in_table(self) -> None:
        # The rule test_store_filesystem pins for each module that runs the installer, held here for this one.
        self.assertNotEqual(INSTALL._MOUNTINFO, INSTALL.MOUNTINFO)
        with open(INSTALL._MOUNTINFO, encoding="utf-8") as table:
            self.assertEqual(table.read(), mount_stub.LOCAL_ROOT)


if __name__ == "__main__":
    unittest.main()
