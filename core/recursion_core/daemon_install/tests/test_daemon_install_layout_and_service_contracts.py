"""Layout, service descriptor and state transition contracts of ``daemon_install``, on every host with no skip.

The installer is POSIX code, so its other suites skip on Windows. Here the product modules' own ``os`` name is
pointed at ``_Host``, an in-memory POSIX file system (inodes, links, owners, modes, short reads and writes, faults at
a chosen call); no real file, service, socket or process is touched. The store builder (SQLite), the mount table and
the profile lock have their own suites and are stood in for.
"""

from __future__ import annotations

import contextlib
import errno
import importlib
import plistlib
import posixpath
import re
import socket
import stat
import subprocess
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon_install import launchd, layout, unit
from recursion_core.daemon_install.errors import InstallRefused
from recursion_core.daemon_install.layout import Roots
from recursion_core.daemon_install.tests import mount_stub
from recursion_core.daemon_install.tests.mount_stub import setUpModule, tearDownModule  # noqa: F401

INSTALL = importlib.import_module("recursion_core.daemon_install.install")
# As in test_rt7a_upgrade_rechecks_and_lock_wait: this module takes mount_stub's stand-in mount table and holds the rule
# itself (test_the_installer_reads_the_stand_in_table), since test_store_filesystem's PINNED list is that file's own.
install_profile, upgrade_profile = INSTALL.install, INSTALL.upgrade
ME, OTHER, HOME = 1000, 2000, "/home/u"
UNIT, PLIST = HOME + "/.config/systemd/user/recursion-daemon.service", HOME + "/Library/LaunchAgents/recursiond.plist"
STATE = HOME + "/.local/state/recursion"
TAIL = ("-I", "-X", "gil=0", "-m", "recursion_core.daemon")
EXEC, EXEC_NEXT = ("/opt/r/bin/python3",) + TAIL, ("/opt/r2/bin/python3",) + TAIL
CHANGES = {"mkdir", "link", "replace", "rename", "unlink", "rmdir", "write", "fchmod"}
SETTINGS = [
    "Description=Recursion per-user daemon", "Type=simple", "UnsetEnvironment=PYTHONPATH PYTHONHOME", "Environment=*",
    "ExecStart=" + " ".join(EXEC), "Restart=on-failure", "RestartSec=2", "UMask=0077", "KillMode=control-group",
    "TimeoutStopSec=90", "SendSIGKILL=yes", "WantedBy=default.target"]


def _op(fn):
    name = fn.__name__

    def run(self, first, *args, **kwargs):
        self.log.append((name, self.fds[first].path if first in self.fds else first))
        self.before.get(name, lambda *_: None)(first, *args)
        with self.lock:
            out = fn(self, first, *args, **kwargs)
        self.after.get(name, lambda *_: None)(first, *args)
        return out
    return run


class _Host:
    """The part of ``os`` the installer uses, over a dictionary of nodes. A hard link is one node at two names."""

    O_RDONLY, O_WRONLY, O_CREAT, O_EXCL, O_NONBLOCK, O_DIRECTORY, O_NOFOLLOW = 0, 1, 64, 128, 2048, 65536, 131072
    name, sep = "posix", "/"

    def __init__(self) -> None:
        self.lock, self.nodes, self.fds, self.log = threading.RLock(), {}, {}, []
        self.before, self.after, self.umask, self.chunk, self.count = {}, {}, 0o022, 97, 100
        self.path = SimpleNamespace(
            join=posixpath.join, dirname=posixpath.dirname, basename=posixpath.basename, isabs=posixpath.isabs,
            normpath=posixpath.normpath, relpath=posixpath.relpath, lexists=self.lexists,
            realpath=lambda p: self._at(p, follow=True))
        for folder, uid in (("/", 0), ("/home", 0), (HOME, ME)):
            self.put(folder, stat.S_IFDIR | 0o755, uid=uid)

    def put(self, path, mode=stat.S_IFREG | 0o644, data=b"", uid=ME, target=""):
        self.count += 1
        self.nodes[path] = SimpleNamespace(mode=mode, uid=uid, data=data, ino=self.count, target=target)
        return self.nodes[path]

    def lexists(self, path):
        with contextlib.suppress(OSError):
            return self._at(path, strict=True) in self.nodes
        return False

    def tree(self):
        return {path: (n.ino, n.mode, n.uid, n.data, n.target) for path, n in self.nodes.items()}

    def fail(self, op, exc, nth=1):
        calls = iter(range(1, 10000))

        def hook(*_):
            if next(calls) == nth:
                raise exc
        self.before[op] = hook

    def _at(self, path, follow=False, strict=False, dir_fd=None):
        if "\0" in path:
            raise ValueError("embedded null byte")
        cur, parts = "/" if dir_fd is None else self.fds[dir_fd].path, [p for p in path.split("/") if p]
        while parts:
            cur = posixpath.normpath(posixpath.join(cur, parts.pop(0)))
            node = self.nodes.get(cur)
            if node is not None and stat.S_ISLNK(node.mode) and (parts or follow):
                parts[:0] = [p for p in node.target.split("/") if p]
                cur = "/" if node.target.startswith("/") else posixpath.dirname(cur)
            elif parts and strict and node is None:
                raise FileNotFoundError(errno.ENOENT, path)
            elif parts and node is not None and not stat.S_ISDIR(node.mode):
                raise NotADirectoryError(errno.ENOTDIR, path)
        return cur

    def _have(self, path, there=True, **how):
        at = self._at(path, strict=True, **how)
        if (at in self.nodes) is not there:
            raise OSError(errno.ENOENT if there else errno.EEXIST, path)  # FileNotFoundError, FileExistsError
        return at

    def _info(self, node):
        return SimpleNamespace(st_mode=node.mode, st_uid=node.uid, st_ino=node.ino, st_dev=7, st_size=len(node.data))

    # The names of ``os`` itself, each wrapped below by ``_op``.
    def geteuid(self):
        return ME
    def lstat(self, path):
        return self._info(self.nodes[self._have(path)])
    def stat(self, path, *, dir_fd=None, follow_symlinks=True):
        return self._info(self.nodes[self._have(path, dir_fd=dir_fd, follow=follow_symlinks)])
    def fstat(self, fd):
        return self._info(self.fds[fd].node)
    def readlink(self, path):
        return self.nodes[self._have(path)].target
    def mkdir(self, path, mode=0o777):
        self.put(self._have(path, False), stat.S_IFDIR | mode & ~self.umask)
    def open(self, path, flags, mode=0o777):
        if flags & self.O_CREAT:
            assert flags & self.O_EXCL, "a file is only ever created exclusively"
            self.put(self._have(path, False), stat.S_IFREG | mode & ~self.umask)
        at = self._have(path, follow=not flags & self.O_NOFOLLOW)
        node = self.nodes[at]
        if stat.S_ISLNK(node.mode):
            raise OSError(errno.ELOOP, path)
        self.count += 1
        self.fds[self.count] = SimpleNamespace(node=node, path=at, offset=0)
        return self.count
    def read(self, fd, size):
        held = self.fds[fd]
        block = held.node.data[held.offset:held.offset + min(size, self.chunk)]
        held.offset += len(block)
        return block
    def pread(self, fd, size, offset):
        return self.fds[fd].node.data[offset:offset + min(size, self.chunk)]
    def write(self, fd, view):
        self.fds[fd].node.data += bytes(view[:self.chunk])
        return min(len(view), self.chunk)
    def fchmod(self, fd, mode):
        self.fds[fd].node.mode = stat.S_IFREG | mode
    def fsync(self, fd):
        assert fd in self.fds
    def close(self, fd):
        del self.fds[fd]
    def link(self, src, dst, *, src_dir_fd=None, dst_dir_fd=None, follow_symlinks=True):
        assert not follow_symlinks
        self.nodes[self._have(dst, False, dir_fd=dst_dir_fd)] = self.nodes[self._have(src, dir_fd=src_dir_fd)]
    def replace(self, src, dst):
        self.nodes[self._at(dst, strict=True)] = self.nodes.pop(self._have(src))
    def rename(self, src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        self.nodes[self._at(dst, strict=True, dir_fd=dst_dir_fd)] = self.nodes.pop(self._have(src, dir_fd=src_dir_fd))
    def unlink(self, path, *, dir_fd=None):
        del self.nodes[self._have(path, dir_fd=dir_fd)]
    def rmdir(self, path, *, dir_fd=None):
        assert not [name for name in self.nodes if name.startswith(self._have(path, dir_fd=dir_fd) + "/")]
        del self.nodes[self._have(path, dir_fd=dir_fd)]


for _name in ("lstat", "stat", "fstat", "readlink", "mkdir", "open", "read", "pread", "write",
              "fchmod", "fsync", "close", "link", "replace", "rename", "unlink", "rmdir"):
    setattr(_Host, _name, _op(getattr(_Host, _name)))


class _Case(unittest.TestCase):
    def setUp(self) -> None:
        self.reset()
        self.made = []  # the state folder of each call that began to make stores
        ledger = ((STATE + "/plugin-security/ledger.sqlite3", False, "no key"), None)
        for target, name, value in (
                (INSTALL, "ensure_stores", self.stores), (launchd, "ensure_stores", self.stores),
                (INSTALL, "_lock_profile", lambda *_: ""), (INSTALL, "_judge", lambda *_, **__: ((), ())),
                (INSTALL, "_anchor_and_ledger", lambda *_: ledger), (subprocess, "Popen", None), (socket, "socket", None)):
            self.point(target, name, value)

    def point(self, target, name, value) -> None:
        patch = mock.patch.object(target, name, value)
        patch.start()
        self.addCleanup(patch.stop)

    def reset(self) -> _Host:
        self.host, self.during = _Host(), lambda: None  # during: what another program does while the stores are made
        for module in (INSTALL, launchd, layout, unit):
            self.point(module, "os", self.host)
        return self.host

    def stores(self, paths):
        self.made.append(paths.state)
        layout.ensure_state_root(paths)
        new = layout.ensure_dir(paths.state_root, paths.store_dir)
        self.during()
        return (("breaker", paths.breaker_store, new), ("revocation", paths.revocation_store, new))

    def answer(self, call, *args, **kwargs):
        try:
            return call(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001  what was raised is compared by the test, as an answer is
            return exc

    def refused(self, kind, call, *args, **kwargs) -> str:
        got = self.answer(call, *args, **kwargs)
        self.assertEqual((InstallRefused, kind), (type(got), getattr(got, "kind", None)), got)
        return got.detail

    def folder(self, path) -> None:
        for end in range(2, path.count("/") + 2):
            name = "/".join(path.split("/")[:end])
            self.host.nodes.get(name) or self.host.put(name, stat.S_IFDIR | 0o700)


class DescriptorTests(_Case):
    def settings(self, text: str) -> tuple[list[str], str]:
        """The unit's settings, lines split as systemd splits them, and the one Environment value taken out."""
        lines = [line for line in re.split("\r\n|[\r\n\0]", text) if line and line[0] not in "#[;"]
        value = [line for line in lines if line.startswith("Environment=")]
        self.assertEqual(1, len(value), lines)
        return ["Environment=*" if line == value[0] else line for line in lines], value[0][len("Environment="):]

    def test_no_character_of_a_chosen_folder_adds_a_directive_and_each_reads_back(self) -> None:
        odd = [chr(code) for code in range(1, 0xA1)] + list("\u2028\u2029\ufeff\U0001f600")
        for text in odd + ["\nExecStart=/bin/evil", "\r\n[Service]\r\n", '" "LD_PRELOAD=/x', '\\"', "%h/%%", "\\\n"]:
            with self.subTest(text=text):
                chosen = f"/srv/a{text}z{text}"
                got, value = self.settings(unit.render_unit(EXEC, chosen))
                self.assertEqual(SETTINGS, got)
                self.assertRegex(value, r'\A"(?:[^"\\%\x00-\x1f\x7f]|%%|\\["\\]|\\x[0-9a-f]{2})*"\Z')
                plain = re.sub(r"%%|\\x(..)|\\(.)", lambda m: chr(int(m[1], 16)) if m[1] else m[2] or "%", value[1:-1])
                self.assertEqual("XDG_STATE_HOME=" + chosen, plain)
        self.assertEqual((SETTINGS, "XDG_STATE_HOME=%h/.local/state"), self.settings(unit.render_unit(EXEC)))
        for kind, bad in (("invalid", "/a\0b"), ("invalid", "/a\ud800"), ("relative", "a/b"), ("relative", ""), ("relative", b"/a")):
            self.refused("state_home_" + kind, unit.render_unit, EXEC, bad)

    def test_exec_tokens_refuse_injection_in_every_slot_and_the_limits_are_exact(self) -> None:
        for text in ["\n", "\r", "\0", "\t", " ", '"', "'", "\\", ";", "$", "#", "`", "&", "|", "<", "\x7f", "\u2028", "\xe9"]:
            for slot, token in enumerate(EXEC):
                for bad in (text + token, token[:3] + text + token[3:], token + text):
                    args = EXEC[:slot] + (bad,) + EXEC[slot + 1:]
                    with self.subTest(args=args):
                        self.refused("exec_arg", unit.render_unit, args)
                        self.refused("exec_arg", launchd.render_plist, args, "recursiond")
        for bad in ("/opt/../bin/p", "/opt/..", "bin/p", "-p", "@/bin/p", ""):
            self.refused("exec_arg", unit.render_unit, (bad,) + TAIL)
        self.refused("exec_arg", launchd.render_plist, ("%h/bin/p",) + TAIL, "recursiond")
        longest = "/" + "a" * 255
        self.assertIn(f"ExecStart={longest}{' x' * 15}\n", str(self.answer(unit.render_unit, (longest,) + ("x",) * 15)))
        self.refused("exec_arg", unit.render_unit, (longest + "a",))
        self.refused("exec_args", unit.render_unit, ("/a",) + ("x",) * 16)
        self.refused("exec_args", unit.render_unit, list(EXEC))
        self.assertEqual(("/o%%h/p",) + TAIL, unit.daemon_exec_args("/o%h/p"))

    def test_xml_metacharacters_stay_data_in_the_plist(self) -> None:
        for text in ("&<>\"'", "]]>", "<!--", "&amp;&#10;", "</string><key>Program</key><string>/bin/evil", "<?x?>", "\t"):
            with self.subTest(text=text):
                raw = launchd.render_plist(("/opt/%%h/p",) + TAIL, "recursiond", state_home="/s" + text, log_dir="/l" + text)
                self.assertEqual({
                    "RecursionInstaller": unit.MARKER, "Label": "recursiond", "ProgramArguments": ["/opt/%h/p", *TAIL],
                    "AbandonProcessGroup": True, "ProcessType": "Standard", "RunAtLoad": True,
                    "KeepAlive": {"SuccessfulExit": False}, "StandardOutPath": f"/l{text}/daemon.log",
                    "StandardErrorPath": f"/l{text}/daemon.err.log",
                    "EnvironmentVariables": {"XDG_STATE_HOME": "/s" + text, "PATH": "/opt/%h:/usr/bin:/bin:/usr/sbin:/sbin"},
                }, plistlib.loads(raw))
        self.assertIn(b">/bin:/usr/bin:/usr/sbin:/sbin<", launchd.render_plist(("/bin/p",) + TAIL, "x"))  # each named once

    def test_a_character_xml_cannot_hold_is_refused_before_anything_is_made(self) -> None:
        for code in [*range(9), *range(10, 0x20), 0xD800, 0xDFFF, 0xFFFE, 0xFFFF]:
            with self.subTest(code=code):
                self.refused("state_home", launchd.render_plist, EXEC, "x", state_home="/a" + chr(code))
                self.refused("log_dir", launchd.render_plist, EXEC, "x", log_dir="/a" + chr(code))
        for code in (0x20, 0x7F, 0xD7FF, 0xE000, 0xFFFD):
            doc = plistlib.loads(launchd.render_plist(EXEC, "x", state_home="/a" + chr(code)))
            self.assertEqual("/a" + chr(code), doc["EnvironmentVariables"]["XDG_STATE_HOME"])
        for kind, roots in (("home", Roots(HOME + "\0")), ("state_home", Roots(HOME, "/a\0")), ("state_home", Roots(HOME, "/a\x1b"))):
            self.refused(kind, launchd.install_agent, roots, EXEC, ME)
            self.refused(kind, launchd.upgrade_agent, roots, EXEC, ME)
        self.assertEqual([], self.host.log)

    def test_launchctl_words_are_bounded_and_ordered(self) -> None:
        plan, longest = launchd.plan_commands_darwin, "a" * 128
        boot, out = ("launchctl", "bootstrap", "gui/0", "/p"), ("launchctl", "bootout", "gui/0/" + longest)
        for action, want in (("install", (boot,)), ("upgrade", (out, boot)), ("uninstall", (out,))):
            self.assertEqual(want, plan(action, 0, longest, plist="/p"))
        self.assertEqual((("launchctl", "bootout", "gui/4294967295/x"),), self.answer(plan, "uninstall", 2**32 - 1, "x"))
        for bad in (longest + "a", "x\n", "x\0", ".x", "-x", "_x", "a/b", "a..b", "a b", "\xe9", "", None):
            self.refused("label_invalid", plan, "install", 0, bad)
        for uid in (-1, 2**32, True, "0", 0.0, None):
            self.refused("uid", plan, "install", uid, "x")
        for path in ("", "/a\n", "/a\r", "/a\0", b"/a"):
            self.refused("plist", plan, "install", 0, "x", plist=path)
        self.refused("action", plan, "install\n", 0, "x")


class LayoutTests(_Case):
    def test_a_root_is_absolute_text_reached_by_at_most_forty_links(self) -> None:
        self.host.put("/home/f")
        for kind, bad in (("relative_path", Roots("home/u")), ("relative_path", Roots("")), ("relative_path", Roots(None)),
                          ("root", Roots(HOME + "\0")), ("root", Roots("/home/none")), ("root", Roots("/home/f")),
                          ("roots", HOME), ("roots", Roots(HOME, b"/x"))):
            self.refused(kind, layout.owned_paths, bad)
        self.assertIn("XDG_STATE_HOME is ../x", self.refused("state_home_relative", layout.owned_paths, Roots(HOME, "../x")))
        for i in range(41):
            self.host.put(f"/home/l{i}", stat.S_IFLNK | 0o777, target=f"l{i - 1}" if i else "/home/u")
        self.assertEqual(layout.owned_paths(Roots(HOME)), self.answer(layout.owned_paths, Roots("/home/l39")))
        self.refused("folder_untrusted", layout.owned_paths, Roots("/home/l40"))

    def test_nothing_is_made_outside_the_root(self) -> None:
        before = self.host.tree()
        for path in (HOME, "/home", "/home/u2/x", HOME + "/../v", HOME + "/a/../../v", "/etc"):
            for call in (layout.ensure_dir, layout.check_dirs, layout.check_private_dir):
                with self.subTest(path=path, call=call.__name__):
                    self.refused("path_escapes", call, HOME, path)
        self.refused("folder_untrusted", layout.owned_paths, Roots(HOME, HOME + "/no/../../v"))
        self.assertEqual(before, self.host.tree())
        self.assertEqual([True, False], [self.answer(layout.ensure_dir, HOME, HOME + "/..a/b", mode=0o750) for _ in range(2)])
        self.assertEqual([stat.S_IFDIR | 0o750] * 2, [self.host.nodes[HOME + p].mode for p in ("/..a", "/..a/b")])

    def test_a_planted_entry_on_any_owned_path_stops_the_step_before_it_makes_anything(self) -> None:
        spots = {install_profile: ("/.config", "/.config/systemd", "/.config/systemd/user"),
                 launchd.install_agent: ("/Library", "/Library/LaunchAgents", "/Library/Logs", "/Library/Logs/Recursion")}
        shared = ("/.local", "/.local/state", "/.local/state/recursion", "/.local/state/recursion/homes")
        plants = (("symlink_refused", stat.S_IFLNK | 0o777, ME), ("not_a_directory", stat.S_IFREG | 0o600, ME),
                  *(("folder_untrusted", stat.S_IFDIR | m, uid) for m, uid in ((0o700, OTHER), (0o720, ME), (0o702, ME))))
        for step, own in spots.items():
            for spot in own + shared:
                for kind, mode, uid in plants:
                    with self.subTest(step=step.__name__, spot=spot, kind=kind):
                        self.reset().put("/home/evil", stat.S_IFDIR | 0o700)
                        self.folder(posixpath.dirname(HOME + spot))
                        self.host.put(HOME + spot, mode, uid=uid, target="/home/evil")
                        before = self.host.tree()
                        self.refused(kind, step, Roots(HOME), EXEC, **({"uid": ME} if step is launchd.install_agent else {}))
                        self.assertEqual((before, []), (self.host.tree(), self.made))

    def test_a_failed_write_leaves_no_new_name_and_never_half_a_file(self) -> None:
        path, data = HOME + "/f", b"n" * 1000
        for call, publish in ((layout.write_exclusive, "link"), (layout.replace_regular, "replace")):
            for op, nth in (("open", 1), ("fchmod", 1), ("write", 1), ("write", 5), ("fsync", 1), (publish, 1), ("fsync", 2)):
                with self.subTest(call=call.__name__, op=op, nth=nth):
                    host, exc, told = self.reset(), OSError(errno.EIO, op), []
                    if publish == "replace":
                        host.put(path, data=b"old")
                    before = host.tree()
                    host.fail(op, exc, nth)
                    self.assertIs(exc, self.answer(call, path, data, 0o644, told.append))
                    if (op, nth) == ("fsync", 2):  # the folder's own sync: the whole file is at its name, and said so
                        self.assertEqual((data, [path]), (host.nodes[path].data, told))
                        self.assertEqual(set(before) | {path}, set(host.nodes))
                    else:
                        self.assertEqual((before, []), (host.tree(), told))
                    self.assertEqual({}, host.fds)

    def test_a_write_is_synced_then_published_then_the_folder_is_synced(self) -> None:
        path = HOME + "/f"
        for call, publish in ((layout.write_exclusive, "link"), (layout.replace_regular, "replace")):
            host = self.reset()
            host.umask = 0o077
            if publish == "replace":
                host.put(path, stat.S_IFREG | 0o666, uid=OTHER)
            call(path, b"x" * 200, 0o644, lambda p, log=host.log: log.append(("told", p)))
            order = [(op, at == HOME) for op, at in host.log if op in ("fchmod", "fsync", publish, "told")]
            self.assertEqual([("fchmod", False), ("fsync", False), (publish, False), ("told", False), ("fsync", True)], order)
            self.assertEqual((stat.S_IFREG | 0o644, ME, b"x" * 200, ""), host.tree()[path][1:])
            self.assertEqual({"/", "/home", HOME, path}, set(host.nodes))

    def test_undo_removes_only_its_own_file_and_puts_another_programs_back(self) -> None:
        path, host = HOME + "/s", self.host
        fd = host.open(HOME, host.O_DIRECTORY)
        mine = (7, host.put(path).ino)
        self.assertEqual(("removed", ""), layout._take_away(fd, "s", mine))
        self.assertEqual(("gone", ""), layout._take_away(fd, "s", mine))
        host.put(path, data=b"theirs")
        before = host.tree()
        self.assertEqual((("other", ""), before), (layout._take_away(fd, "s", mine), host.tree()))
        host.after["rename"] = lambda *_: host.put(path, data=b"newer")
        self.assertEqual((("other", ""), b"newer"), (layout._take_away(fd, "s", mine), host.nodes[path].data))
        self.assertEqual({b"newer", b"theirs"}, {n.data for n in host.nodes.values() if n.data})
        del host.after["rename"]
        host.fail("unlink", PermissionError(errno.EPERM, "s"))
        status, at = layout._take_away(fd, "s", (7, host.nodes[path].ino))
        self.assertEqual(("left", b"newer"), (status, host.nodes[posixpath.join(HOME, at)].data))


class LifecycleTests(_Case):
    def steps(self):
        """(install, upgrade, uninstall, leftovers, path, prefix of the refusal kinds) for each service manager."""
        home, gone = Roots(HOME), lambda argv: 113
        return (
            (lambda args=EXEC: install_profile(home, args), lambda args=EXEC, roots=home: upgrade_profile(roots, args),
             lambda: INSTALL.uninstall(home), lambda: INSTALL.leftovers(home), UNIT, "unit"),
            (lambda args=EXEC: launchd.install_agent(home, args, ME),
             lambda args=EXEC, roots=home: launchd.upgrade_agent(roots, args, ME),
             lambda: launchd.uninstall_agent(home, ME, launchctl=gone), lambda: launchd.leftovers_agent(home), PLIST, "plist"))

    def test_the_installer_reads_the_stand_in_table(self) -> None:
        with open(INSTALL._MOUNTINFO, encoding="utf-8") as table:
            self.assertEqual(mount_stub.LOCAL_ROOT, table.read())

    def test_each_step_changes_once_and_repeating_it_changes_nothing(self) -> None:
        for put_in, renew, uninstall, leftovers, path, kind in self.steps():
            with self.subTest(kind=kind):
                host = self.reset()
                self.refused(kind + "_missing", renew)
                self.assertEqual(((False, ()), []), ((uninstall().changed, leftovers()), [op for op, _ in host.log if op in CHANGES]))
                plan = put_in()
                self.assertEqual((True, "install", path), (plan.changed, plan.action, plan.unit))
                self.assertEqual((stat.S_IFREG | 0o644, stat.S_IFDIR | 0o700), (host.nodes[path].mode, host.nodes[STATE + "/homes"].mode))
                first = host.tree()
                host.log.clear()
                self.assertEqual([False, False], [getattr(self.answer(step), "changed", None) for step in (put_in, renew)])
                self.assertEqual((first, []), (host.tree(), [op for op, _ in host.log if op in CHANGES]))
                plan = renew(EXEC_NEXT)
                self.assertEqual((True, "upgrade", (path,)), (plan.changed, plan.action, leftovers()))
                self.assertEqual([True, False], [f"/opt/{name}/".encode() in host.nodes[path].data for name in ("r2", "r")])
                self.assertEqual(set(first), set(host.nodes))
                self.assertEqual([True, False], [uninstall().changed, uninstall().changed])
                self.assertEqual((set(first) - {path}, {}), (set(host.nodes), host.fds))

    def test_a_file_that_differs_or_is_open_to_others_is_refused_before_any_store(self) -> None:
        for put_in, renew, _, _, path, kind in self.steps():
            self.reset()
            put_in()
            self.made.clear()
            before, ours = self.host.tree(), self.host.nodes[path].data
            self.refused(kind + "_differs", put_in, EXEC_NEXT)
            self.refused(kind + "_state_elsewhere", renew, EXEC, Roots(HOME, HOME + "/alt"))
            self.assertEqual((before, []), (self.host.tree(), self.made))
            for mode, uid in ((0o664, ME), (0o646, ME), (0o644, OTHER)):
                with self.subTest(kind=kind, mode=oct(mode), uid=uid):
                    node = self.host.nodes[path]
                    node.mode, node.uid = stat.S_IFREG | mode, uid
                    self.refused(kind + "_untrusted", put_in)
                    self.assertEqual([], self.made)
                    self.assertTrue(renew().changed)
                    self.assertEqual((stat.S_IFREG | 0o644, ME), (self.host.nodes[path].mode, self.host.nodes[path].uid))
                    self.made.clear()
            self.host.put(path, stat.S_IFLNK | 0o777, target="/home/real")
            self.host.put("/home/real", data=ours)
            for step in (put_in, renew):  # the very bytes, through a link
                self.refused("not_regular", step)
            self.assertEqual((ours, []), (self.host.nodes["/home/real"].data, self.made))

    def test_uninstall_removes_only_a_marked_file_that_no_manager_runs(self) -> None:
        for put_in, _, uninstall, _, path, kind in self.steps():
            self.reset()
            put_in()
            ours = self.host.nodes[path].data
            for old, new in ((b"# Recursion", b"# recursion"), (b"(csl-recursion).", b"(csl-recursion). ")):
                self.host.nodes[path].data = ours.replace(old, new, 1)
                self.refused(kind + "_not_ours", uninstall)
            self.host.nodes[path].data = ours
        for answer in (1, -1, True, 113.0, "113", None, OSError("x")):
            with self.subTest(answer=answer):
                ask = mock.Mock(side_effect=[answer])
                self.refused("agent_loaded", launchd.uninstall_agent, Roots(HOME), ME, launchctl=ask)
                ask.assert_called_once_with(("launchctl", "print", "gui/1000/recursiond"))
        said = self.refused("agent_loaded", launchd.uninstall_agent, Roots(HOME), ME, launchctl=lambda argv: 0)
        self.assertIn("bootout gui/1000/recursiond first", said)
        self.refused("agent_loaded", launchd.uninstall_agent, Roots(HOME), ME)
        self.assertIn(PLIST, self.host.nodes)
        install_profile(Roots(HOME), EXEC)
        self.folder(posixpath.dirname(UNIT) + "/default.target.wants")
        self.host.put(posixpath.dirname(UNIT) + "/default.target.wants/recursion-daemon.service", stat.S_IFLNK | 0o777, target="/none")
        self.refused("unit_enabled", INSTALL.uninstall, Roots(HOME))
        self.assertIn(UNIT, self.host.nodes)

    def test_a_failed_unit_write_undoes_the_step_and_a_published_unit_keeps_it(self) -> None:
        for step, publish in ((install_profile, "link"), (upgrade_profile, "replace")):
            for op, nth, landed in ((publish, 1, False), ("write", 2, False), ("fsync", 1, False), ("fsync", 2, True)):
                with self.subTest(op=op, nth=nth, publish=publish):
                    host, exc = self.reset(), OSError(errno.ENOSPC, op)
                    if publish == "replace":
                        self.folder(posixpath.dirname(UNIT))
                        host.put(UNIT, data=unit.render_unit(EXEC).encode())
                    old = host.tree().get(UNIT, (None,) * 4)[3]
                    host.fail(op, exc, nth)
                    self.assertIs(exc, self.answer(step, Roots(HOME), EXEC_NEXT))
                    self.assertEqual(landed, STATE + "/homes" in host.nodes)
                    self.assertEqual(landed, "put in place before this failure" in " ".join(getattr(exc, "__notes__", ())))
                    want = unit.render_unit(EXEC_NEXT).encode() if landed else old
                    self.assertEqual(want, host.tree().get(UNIT, (None,) * 4)[3])
                    self.assertEqual(([], {}), ([p for p in host.nodes if p.endswith(".tmp")], host.fds))

    def test_a_file_changed_while_the_stores_are_made_is_never_answered_as_unchanged(self) -> None:
        for put_in, renew, _, _, path, kind in self.steps():
            for step in (put_in, renew):
                for how, want in (("edit", "unit_changed"), ("swap", "unit_changed"), ("remove", "unit_missing")):
                    with self.subTest(kind=kind, how=how):
                        self.reset()
                        put_in()
                        node = self.host.nodes[path]
                        self.during = {"edit": lambda n=node: setattr(n, "data", n.data + b"#"),
                                       "swap": lambda n=node: self.host.put(path, data=n.data),
                                       "remove": lambda: self.host.nodes.pop(path)}[how]
                        self.refused(want, step)
                        self.assertEqual({}, self.host.fds)


class ConcurrencyTests(_Case):
    def race(self, op, call) -> list:
        """``call(i)`` in eight threads that all stand at ``op`` before any of them does it. Refusals by kind."""
        gate = threading.Barrier(8)
        self.host.before[op] = lambda *_: gate.wait(5)
        with ThreadPoolExecutor(8) as pool:  # joined here: no thread outlives the race
            out = [getattr(got, "kind", got) for got in pool.map(lambda i: self.answer(call, i), range(8))]
        del self.host.before[op]
        self.assertEqual({}, self.host.fds)
        return out

    def test_one_writer_publishes_its_whole_file_and_the_others_are_refused(self) -> None:
        path = HOME + "/f"
        out = self.race("link", lambda i: layout.write_exclusive(path, bytes([65 + i]) * 500, 0o644))
        self.assertEqual(["already_present"] * 7, [answer for answer in out if answer is not None])
        self.assertEqual(bytes([65 + out.index(None)]) * 500, self.host.nodes[path].data)
        self.assertEqual({"/", "/home", HOME, path}, set(self.host.nodes))

    def test_one_caller_makes_a_folder_and_one_removes_a_file(self) -> None:
        self.assertEqual([False] * 7 + [True], sorted(self.race("mkdir", lambda _: layout.ensure_dir(HOME, HOME + "/d")), key=repr))
        self.host.put(HOME + "/f")
        self.assertEqual([False] * 7 + [True], sorted(self.race("unlink", lambda _: layout.unlink_regular(HOME + "/f")), key=repr))
        self.assertEqual({"/", "/home", HOME, HOME + "/d"}, set(self.host.nodes))


if __name__ == "__main__":  # the gate runs a guarded file as a script; without this, unittest skips setUpModule there
    unittest.main()
