"""Contracts of ``setup`` observation, ``up`` and the ``daemon_install`` layout, the same on every host.

The code under test decides from owners, modes, links, inodes and descriptors, so most of its other tests skip on Windows.
Here it runs on ``MemOS``, an in-memory POSIX ``os``: a foreign owner or a swap between two calls is plain data, and a
descriptor left open fails its test. One test makes a real junction (or link) in a temporary folder of its own.
"""

from __future__ import annotations

import errno
import hashlib
import importlib
import io
import itertools
import json
import os
import plistlib
import posixpath
import random
import stat
import subprocess
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon_install import InstallRefused, launchd, layout, unit
from recursion_core.setup import deny, observe, open_guard, up

INSTALL = importlib.import_module("recursion_core.daemon_install.install")  # the package binds the name to a function
ME, OTHER, HOME, PROJ, STATE = 1000, 2000, "/home/u", "/proj", "/home/u/.local/state"
UNIT, ARGS = f"{HOME}/.config/systemd/user/{unit.UNIT_NAME}", ("/opt/py%%3/bin/python3", "-m", unit.DAEMON_MODULE)
UNTRUSTED, NUMBERS = "refused folder_untrusted", itertools.count(100000)  # inodes and descriptors


class Node:
    """An inode. Its body says what it is: dict a folder, str a link, bytearray a file, None a FIFO."""

    def __init__(self, body, mode=0o700, uid=ME):
        self.body, self.mode, self.uid = bytearray(body) if type(body) is bytes else body, mode, uid
        self.ino, self.nlink = next(NUMBERS), 1


class MemOS:
    name, sep, pathsep, defpath, umask = "posix", "/", ":", "/usr/bin", 0o022
    O_RDONLY, O_WRONLY, O_CREAT, O_EXCL, O_NONBLOCK = 0, 1, 0o100, 0o200, 0o4000
    O_DIRECTORY, O_NOFOLLOW, O_CLOEXEC = 0o200000, 0o400000, 0o2000000
    fspath, fsdecode, urandom = staticmethod(os.fspath), staticmethod(os.fsdecode), staticmethod(os.urandom)
    supports_dir_fd = property(lambda self: {self.open, self.mkdir, self.rename, self.unlink, self.stat})
    supports_follow_symlinks = property(lambda self: {self.stat})

    def __init__(self):
        self.root, self.fds, self.opened, self.log, self.environ = Node({}, 0o755, 0), {}, [], [], {}
        self.path = SimpleNamespace(**{name: getattr(posixpath, name) for name in posixpath.__all__})
        self.path.lexists = lambda path: self._kind(path, False) is not None
        self.path.islink, self.path.isdir = lambda path: self._kind(path, False) is str, lambda path: self._kind(path) is dict
        self.path.realpath = lambda path: "/" + "/".join(name for name, _ in self._find(path, strict=False)[1:])
        for path, mode, uid in (("/home", 0o755, 0), (HOME, 0o700, ME), (PROJ, 0o755, ME), ("/tmp", 0o1777, 0)):
            self.put(path, {}, mode, uid)
    def put(self, path, *inode):
        folder, (*above, name) = self.root, path.strip("/").split("/")
        for part in above:
            folder = folder.body.setdefault(part, Node({}))
        folder.body[name] = Node(*inode or (b"",))
        return folder.body[name]
    def before(self, op, action):
        """Run ``action`` once, just before the next ``op``: what another process does between two calls."""
        real = getattr(self, op)
        def hooked(*args, **kwargs):
            setattr(self, op, real)
            action()
            return real(*args, **kwargs)
        setattr(self, op, hooked)
    def _find(self, path, follow=True, dir_fd=None, strict=True):
        """The (name, node) trail from ``/``. The last node is None when only that name is not there."""
        trail = [("", self.root)] if path[:1] == "/" or dir_fd is None else list(self.fds[dir_fd][0])
        names, links = [name for name in path.split("/") if name], 0
        while names:
            name, here = names.pop(0), trail[-1][1]
            if strict and type(getattr(here, "body", None)) is not dict:
                raise OSError(errno.ENOTDIR if here else errno.ENOENT, "not a folder", path)
            if name in (".", ".."):
                trail[1:] = trail[1:] if name == "." else trail[1:-1]
                continue
            node = here.body.get(name) if here and type(here.body) is dict else None
            if node and type(node.body) is str and (names or follow):
                links += 1
                if links > 40:
                    raise OSError(errno.ELOOP, "too many links", path)
                trail = trail[:1] if node.body[0] == "/" else trail
                names[:0] = [part for part in node.body.split("/") if part]
                continue
            trail.append((name, node))
        return trail
    def _need(self, path, follow=True, dir_fd=None):
        node = self._find(path, follow, dir_fd)[-1][1]
        if node is None:
            raise OSError(errno.ENOENT, "nothing there", path)
        return node
    def _enter(self, trail, node, path):
        if trail[-1][1] is not None or trail[-2][1].body.setdefault(trail[-1][0], node) is not node:
            raise OSError(errno.EEXIST, "something there", path)
    def _kind(self, path, follow=True):
        try:
            return type(self._need(path, follow).body)
        except OSError:
            return None
    def _info(self, node):
        kind = {dict: stat.S_IFDIR, str: stat.S_IFLNK, bytearray: stat.S_IFREG}.get(type(node.body), stat.S_IFIFO)
        return SimpleNamespace(st_mode=kind | node.mode, st_uid=node.uid, st_ino=node.ino, st_dev=1,
                               st_nlink=node.nlink, st_size=len(node.body or b""))
    def at(self, path): return self._find(path, False, strict=False)[-1][1]
    def held(self, fd): return self.fds[fd][0][-1][1]
    def geteuid(self): return ME
    def getpid(self): return 7
    def stat(self, path, *, dir_fd=None, follow_symlinks=True): return self._info(self._need(path, follow_symlinks, dir_fd))
    def lstat(self, path): return self._info(self._need(path, False))
    def fstat(self, fd): return self._info(self.held(fd))
    def close(self, fd): del self.fds[fd]
    def pread(self, fd, size, offset): return bytes(self.held(fd).body[offset:offset + size])
    def fchmod(self, fd, mode): self.held(fd).mode = mode
    def chmod(self, path, mode): self._need(path).mode = mode
    def fsync(self, fd): self.log.append("fsync " + type(self.held(fd).body).__name__)
    def mkdir(self, path, mode, *, dir_fd=None): self._enter(self._find(path, False, dir_fd), Node({}, mode & ~self.umask), path)
    def readlink(self, path, *, dir_fd=None):
        node = self._need(path, False, dir_fd)
        if type(node.body) is not str:
            raise OSError(errno.EINVAL, "not a link", path)
        return node.body
    def open(self, path, flags, mode=0o777, *, dir_fd=None):
        trail = self._find(path, not flags & (self.O_NOFOLLOW | self.O_EXCL), dir_fd)
        name, node = trail[-1]
        if flags & self.O_CREAT:
            trail[-1] = (name, Node(b"", mode & ~self.umask))
            self._enter([*trail[:-1], (name, node)], trail[-1][1], path)
        elif node is None or type(node.body) is str or flags & self.O_DIRECTORY and type(node.body) is not dict:
            raise OSError(errno.ENOENT if node is None else errno.ENOTDIR if flags & self.O_DIRECTORY else errno.ELOOP, "no", path)
        elif node.body is None and not flags & self.O_NONBLOCK:
            raise AssertionError(f"the open of the FIFO {path} would block")
        fd = next(NUMBERS)
        self.fds[fd] = [trail, 0]
        self.opened.append(trail[-1][1].ino)
        return fd
    def read(self, fd, size):
        block = self.pread(fd, size, self.fds[fd][1])
        self.fds[fd][1] += len(block)
        return block
    def write(self, fd, data):  # a short write each time: the caller goes on from there
        self.held(fd).body.extend(bytes(data[:500]))
        return len(data[:500])
    def link(self, src, dst, *, src_dir_fd=None, dst_dir_fd=None, follow_symlinks=True):
        node = self._need(src, follow_symlinks, src_dir_fd)
        self._enter(self._find(dst, False, dst_dir_fd), node, dst)
        node.nlink += 1
        self.log.append("link")
    def unlink(self, path, *, dir_fd=None):
        node, trail = self._need(path, False, dir_fd), self._find(path, False, dir_fd)
        if trail[-2][1].body.pop(trail[-1][0], None) is None:
            raise OSError(errno.ENOENT, "nothing there", path)
        node.nlink -= 1
    def rename(self, src, dst, *, src_dir_fd=None, dst_dir_fd=None):
        old, new, node = self._find(src, False, src_dir_fd), self._find(dst, False, dst_dir_fd), self._need(src, False, src_dir_fd)
        del old[-2][1].body[old[-1][0]]
        new[-2][1].body[new[-1][0]] = node
        self.log.append("rename")
    replace = rename


def outcome(call, *args, **kwargs):
    """What ``call`` answered, a refusal or an error as plain data, so that every contract is one comparison."""
    try:
        return call(*args, **kwargs)
    except (InstallRefused, open_guard.GateRefused) as exc:
        return "refused " + getattr(exc, "kind", getattr(exc, "reason", ""))
    except BaseException as exc:  # an interruption too: that one gets through is part of a contract
        return getattr(exc, "errno", None) or type(exc).__name__


class MemCase(unittest.TestCase):
    def setUp(self):
        self.fs = MemOS()
        for module in (deny, observe, open_guard, up, layout, unit, launchd, INSTALL):
            self.swap(module, "os", self.fs)
        self.swap(observe, "_POSIX_GETEUID", self.fs.geteuid)
        self.addCleanup(lambda: self.assertEqual({}, self.fs.fds, "a descriptor was left open"))

    def swap(self, target, name, value): self.enterContext(mock.patch.object(target, name, value))

    def rows(self, call, *cases):
        for want, *args in cases:
            with self.subTest(args=args):
                self.assertEqual(want, outcome(call, *args))


class ObserveAndUpContracts(MemCase):
    def observe(self, state_home=STATE, home=HOME, project=PROJ):
        out = io.StringIO()
        observe.command(out, home=home, project=project, state_home=state_home, runner=lambda argv: 0, environ={})
        self.assertEqual({}, self.fs.fds, "a descriptor was left open")
        return outcome(lambda: json.loads(out.getvalue())["code"]), out.getvalue().encode()

    def test_the_git_reader_tells_a_name_and_an_email_in_the_user_section_only(self):
        self.rows(lambda text: "".join(key[5] for key, here in sorted(observe._allow_git(text.encode()).items()) if here),
                  ("en", "[user]\n\tname = A\n\temail = a@b\n"), ("n", "[USER]\r\n NAME=x\r\n"), ("e", "[user] # me\nemail=x\n"),
                  ("n", "[user] ; me\nname=x\n"), ("", "[user \"work\"]\nname=x\n"), ("", "[user.work]\nname=x\n"), ("", "name=x\n"),
                  ("e", "[core]\nname=x\n[user]\nemail=y\n"), ("e", "[user]\nemail=y\n[core]\nname=x\n"), ("", "[user\nname=x\n"),
                  ("", "[user]\n#name=x\n;email=y\n"), ("", "[user]\nname\nusername=x\nemails=y\n"),
                  ("", "[user]\n[x \"a]b\"]\nname=x\n"), ("", "[user]\n[x \"q\\\"]\"]\nname=x\n"))
        self.assertIsNone(observe._allow_git(b"[user]\nname=\xff\n"))

    def test_a_report_names_each_file_once_and_copies_no_value_but_the_listed_ones(self):
        claude, codex, git, agents, sealed, cursor = texts = {
            HOME + "/.claude/settings.json": b'{"model": "opus-x", "env": {"K": "CANARY"}, "mcpServers": {"m": '
                                             b'{"command": "/opt/tool/run --key CANARY"}}}',
            HOME + "/.codex/config.toml": b'model = "gpt-x"\napproval_policy = "never"\nsandbox_mode = "CANARY"\n',
            HOME + "/.gitconfig": b"[user]\nname = CANARY\n", PROJ + "/AGENTS.md": b"CANARY \xff",
            HOME + "/.claude.json": b"CANARY", PROJ + "/.cursor/mcp.json": b"[1]"}
        nodes, asked = {path: self.fs.put(path, text, 0o740 if path == agents else 0o600) for path, text in texts.items()}, []
        report = observe.run(home=HOME, project=PROJ, runner=lambda argv: asked.append(" ".join(argv)) or (3, True)[len(asked) - 1])
        self.assertEqual((["claude auth status", "codex login status"], [3, None, "-", "-", "-"]),
                         (asked, [row.get("login_exit_code", "-") for row in report["sources"]]))
        self.assertNotIn("CANARY", json.dumps(report))
        files = {row["path"]: row for source in report["sources"] for row in source["files"]}
        self.assertEqual((11, set(texts)), (len(files), {path for path, row in files.items() if row["state"] != "absent"}))
        self.assertEqual({claude: {"model": "opus-x", "mcp_servers": [{"command": "run", "name": "m"}]},
                          codex: {"model": "gpt-x", "approval": "never", "sandbox": "unknown", "mcp_servers": []},
                          git: {"user_email_present": False, "user_name_present": True}},
                         {path: row["allow"] for path, row in files.items() if "allow" in row})
        self.assertEqual("could_not_be_read", files[cursor]["detail"])
        for path, text in texts.items():
            row, digest = files[path], None if path == sealed else hashlib.sha256(text).hexdigest()
            self.assertEqual((len(text), digest, path != agents, digest is not None),
                             (row["size"], row["sha256"], row["owner_only"], nodes[path].ino in self.fs.opened), path)

    def test_a_file_that_could_be_another_file_is_named_and_never_opened(self):
        path, put = HOME + "/.codex/config.toml", self.fs.put
        for want, change in (
            ("not_followed", lambda: put(path, "/tmp/elsewhere")), ("aliased", lambda: setattr(put(path, b""), "nlink", 2)),
            ("unreadable", lambda: put(path, None)), ("unreadable", lambda: put(path, b"", 0o200)),
            ("unreadable", lambda: put(path, b"#" * (observe._MAX_BYTES + 1))), ("not_owner", lambda: put(path, b"", 0o600, OTHER)),
            ("world_writable", lambda: put(path, b"", 0o602)), ("group_writable", lambda: put(path, b"", 0o620)),
            ("not_opened", lambda: put(path) and self.fs.link(path, HOME + "/.codex/auth.json") or setattr(self.fs.at(path), "nlink", 1)),
            ("not_opened", lambda: put("/tmp/x/config.toml") and put(HOME + "/.codex", "/tmp/x")),
        ):
            self.fs.at(HOME).body.clear(), change()
            row = observe._inspect(path, "toml", HOME, HOME, observe._denied_ids(HOME))
            self.assertEqual((want, None, []), (row.get("detail", row["state"]), row["sha256"], self.fs.opened))
        put(HOME + "/big", b"#" * observe._MAX_BYTES)
        self.assertEqual("ok", observe._inspect(HOME + "/big", "hash", HOME, HOME, set())["state"])

    def test_the_gate_holds_the_opened_file_to_the_file_it_checked(self):
        path = HOME + "/.claude/settings.json"
        def read(op="open", change=lambda: None):
            self.fs.__init__()
            self.fs.put(path, b"{}")
            self.fs.put("/tmp/evil/settings.json", b"evil")
            self.fs.before(op, change)
            got = outcome(open_guard.read_regular_file, path, root=HOME, home=HOME, max_bytes=8)
            self.assertEqual({}, self.fs.fds)
            return got
        self.rows(read, (b"{}",), *(("refused aliased", "open", change) for change in (
            lambda: self.fs.put(path, b"evil"), lambda: self.fs.link(path, "/tmp/2"), lambda: self.fs.put(path, None))),
                  ("refused unreadable", "open", lambda: self.fs.put(path, "/tmp/evil/settings.json")),
                  ("refused unreadable", "open", lambda: self.fs.put(HOME + "/.claude", "/tmp/evil")),
                  ("refused world_writable", "fstat", lambda: self.fs.chmod(path, 0o606)),
                  ("refused not_owner", "fstat", lambda: setattr(self.fs.at(path), "uid", OTHER)),
                  ("refused unreadable", "read", lambda: self.fs.at(path).body.extend(b"x" * 7)),
                  (b"{}xxxxxx", "read", lambda: self.fs.at(path).body.extend(b"x" * 6)))
        with mock.patch.object(MemOS, "supports_dir_fd", set()):
            self.assertEqual(("refused platform_unsupported", []), (read(), self.fs.opened))

    def test_the_record_is_owner_only_whole_and_synced_before_it_is_named(self):
        for name, log in (("posix", ["fsync bytearray", "rename", "fsync dict"]), ("nt", ["fsync bytearray", "rename"])):
            self.fs.__init__()
            self.fs.name = name
            above, folder = self.fs.put(STATE + "/recursion", {}, 0o755), self.fs.put(STATE + "/recursion/observe", {}, 0o755)
            (code, text), record = self.observe(), folder.body.get("record.json")
            self.assertEqual(("ok", text, 0o600, 0o700, 0o755, log),
                             (code, bytes(record.body), record.mode, folder.mode, above.mode, self.fs.log))
            with mock.patch.object(self.fs, "write", lambda fd, data: 0):
                self.assertEqual("filesystem_error", self.observe()[0])
            self.assertEqual(({"record.json": record}, text), (folder.body, bytes(record.body)))

    def test_no_record_goes_through_a_link_or_a_folder_another_user_can_change(self):
        def answer(name, state, *put):
            self.fs.__init__()
            self.fs.name, inner, out = name, self.fs.put("/tmp/out/state", {}), self.fs.at("/tmp/out")
            self.fs.put(*put or (HOME + "/.gitconfig",))
            code = self.observe(state)[0]
            self.assertEqual(({"state": inner}, {}, []), (out.body, inner.body, [] if put else self.fs.opened))
            return code
        self.rows(answer, *(("filesystem_error", name, STATE, path, "/tmp/out") for name in ("posix", "nt") for path in (
            HOME + "/.local", STATE, STATE + "/recursion", STATE + "/recursion/observe", STATE + "/recursion/observe/record.json")),
                  ("filesystem_error", "posix", STATE, STATE + "/recursion", {}, 0o700, OTHER),
                  ("filesystem_error", "posix", "/srv/s", "/srv", {}, 0o777, 0), ("ok", "posix", "/srv/s", "/srv", {}, 0o1777, 0),
                  ("filesystem_error", "posix", "/srv/s", "/srv", {}, 0o755, OTHER), ("ok", "posix", "/srv/s", "/srv", {}, 0o755),
                  *(("state_home_unknown", "posix", state) for state in ("s", HOME + "/a/../b", HOME + "/.pi/s", HOME + "/.hermes")))
        self.assertEqual(("home_unknown", "project_unknown"), (self.observe(home="u")[0], self.observe(project="p")[0]))

    def test_a_sign_in_path_is_denied_by_name_by_link_and_by_identity(self):
        for path, body in ((HOME + "/.codex/auth.json", b""), ("/tmp/store/key", b""), (PROJ + "/alias", HOME + "/.codex"),
                           (HOME + "/.hermes", "/tmp/store"), (PROJ + "/pi", HOME + "/.pi")):
            self.fs.put(path, body)
        self.fs.link(HOME + "/.codex/auth.json", "/tmp/hard")
        self.rows(lambda path: deny.is_denied(path, HOME), *((True, path) for path in (
            HOME + "/x/../.codex//auth.json", "/" + HOME + "/.pi/new", PROJ + "/pi/new", "/tmp/hard", PROJ + "/alias/auth.json",
            "/tmp/store/key", os.fsencode(HOME + "/.pi"), HOME + "/.claude/.credentials.json", HOME + "/.config/opencode/x")),
                  *((False, path) for path in (HOME + "/.codex/config.toml", HOME + "/.codex", HOME + "/.pine", "/tmp/store2")),
                  (False, "/home/v/.pi"), ("TypeError", 7), ("TypeError", None), ("ValueError", HOME + "/a\0b"))

    def test_a_real_junction_or_link_out_of_the_project_is_not_read(self):
        for module in (deny, observe, open_guard):
            self.swap(module, "os", os)
        with tempfile.TemporaryDirectory(prefix="setup-contracts-") as tmp:
            home, project, outside = (os.path.join(os.path.realpath(tmp), name) for name in ("home", "project", "project-out"))
            for folder in (home, project, outside):
                os.mkdir(folder, 0o700)
                os.close(os.open(os.path.join(folder, "settings.json"), os.O_CREAT | os.O_WRONLY, 0o600))
            for link in (os.path.join(project, ".claude"), os.path.join(home, ".hermes")):
                if os.sep == "\\":  # a junction needs no privilege, which a symbolic link needs there
                    importlib.import_module("_winapi").CreateJunction(outside, link)
                else:
                    os.symlink(outside, link)
            leaf, plain = os.path.join(project, ".claude", "settings.json"), os.path.join(project, "settings.json")
            self.rows(lambda path: open_guard.inside_root(path, project), (False, leaf), (True, plain), (False, project), (False, outside))
            self.assertEqual("not_opened", observe._inspect(leaf, "json", project, project, set())["detail"])
            self.assertTrue(deny.is_denied(os.path.join(outside, "settings.json"), home))

    def test_nothing_is_started_unless_the_preflight_holds_and_ok_needs_the_socket(self):
        self.swap(up, "socket_path", lambda environ: "/run/s")
        good = [{"id": "daemon.socket", "state": "fail"}, {"id": "a", "state": "unknown"}]
        def start(checks=good, reload=0, enable=None, wait=True, bound=5.0, platform="linux"):
            out, calls = io.StringIO(), []
            def step(name, result):
                calls.append(name)
                return mock.Mock(side_effect=[result])()  # an exception is raised, anything else returned
            with mock.patch.object(up, "sys", SimpleNamespace(platform=platform)):
                code = up.command(out=out, report={"checks": checks}, bound_s=bound, environ={},
                                  runner=lambda args: step(" ".join(args[1:]), enable if "enable" in args else reload),
                                  socket_wait=lambda path, bound_s: step(f"wait {path} {bound_s}", wait))
            answer = json.loads(out.getvalue())
            self.assertEqual((code == 0, code == 0), (answer["code"] == "ok", "gui" in answer))
            return answer["code"], calls
        done = ["daemon-reload", f"enable --now {unit.UNIT_NAME}", "wait /run/s 5.0"]
        self.rows(start, (("ok", done),), (("doctor_failed", []), [*good, {"id": "b", "state": "fail"}]), (("doctor_failed", []), None),
                  (("doctor_failed", []), ["x"]), (("systemctl_failed", done[:1]), good, 5), (("systemctl_failed", done[:2]), good, 0, 1),
                  (("systemctl_failed", done[:1]), good, OSError("no")), ("KeyboardInterrupt", good, KeyboardInterrupt()),
                  (("systemctl_failed", done[:2]), good, 0, subprocess.TimeoutExpired("x", 1)), (("unconfirmed", done), good, 0, 0, False),
                  (("unconfirmed", done), good, 0, 0, ValueError("x")), ("SystemExit", good, 0, 0, SystemExit()),
                  (("platform_unsupported", []), good, 0, 0, True, 5.0, "win32"),
                  *((("unconfirmed", []), good, 0, 0, True, bound) for bound in (0, -1, True, "5", float("nan"), float("inf"), 10**400)))

    def test_the_wait_never_sleeps_past_its_bound_and_a_late_answer_is_no_answer(self):
        for want, bound, good_at, cost in (((True, 3, 0.1), 1.0, 3, 0.0), ((False, 3, 0.12), 0.12, 99, 0.0), ((False, 1, 1.5), 1.0, 1, 1.5),
                                           ((True, 1, 0.5), 1.0, 1, 0.5), ((False, 0, 0.0), float("nan"), 1, 0.0)):
            clock, asked = [0.0], []
            self.swap(up, "time", SimpleNamespace(monotonic=lambda: clock[0], sleep=lambda s: clock.append(clock.pop() + s)))
            self.swap(up, "_try_connect", lambda *_: asked.append(clock.append(clock.pop() + cost)) or len(asked) >= good_at)
            self.assertEqual(want, (up.wait_for_socket("/run/s", bound), len(asked), round(clock[0], 6)))


class InstallLayoutContracts(MemCase):
    def owned(self, state_home=None): return layout.owned_paths(layout.Roots(HOME, state_home))

    def test_every_owned_path_is_inside_the_home_or_the_chosen_place(self):
        self.fs.put("/data/me", {}), self.fs.put("/short", "/data/me")
        for value, base, chosen in ((None, STATE, False), ("", STATE, False), (STATE + "/", STATE, False), ("/data/me", "/data/me", True),
                                    ("/short/new", "/data/me/new", True)):
            paths, stores = self.owned(value), [f"/plugin-security/{name}.sqlite3" for name in ("breaker", "revoked", "ledger")]
            self.assertEqual((HOME, UNIT, base, base if chosen else HOME, chosen, HOME + "/.config/recursion/authority/anchor.key"),
                             (paths.home, paths.unit, paths.state_home, paths.state_root, paths.chosen, paths.anchor_key))
            self.assertEqual([base + "/recursion" + end for end in ("", "/homes", *stores)],
                             [paths.state, paths.homes, paths.breaker_store, paths.revocation_store, paths.ledger])
        self.rows(self.owned, ("refused state_home_relative", "state"), (UNTRUSTED, "/data/me/no/../../x"), ("refused roots", 7))
        paths = self.owned("/data/me/a/b")
        made = [layout.check_state_root(paths), layout.ensure_state_root(paths), layout.ensure_state_root(paths)]
        self.assertEqual([None, True, False, 0o700, 0o700], [*made, self.fs.at("/data/me/a").mode, self.fs.at("/data/me/a/b").mode])
        self.fs.chmod("/data/me/a", 0o770)
        self.rows(lambda call: call(paths), (UNTRUSTED, layout.check_state_root), (UNTRUSTED, layout.ensure_state_root))

    def test_a_root_is_walked_as_the_kernel_walks_it_through_trusted_folders_only(self):
        for path, *inode in (("/other", {}, 0o755, OTHER), ("/open", {}, 0o775, 0), ("/other/h", {}), ("/open/h", {}), ("/tmp/a/h", {}),
                             ("/tmp/a/up", HOME), ("/l1", "home/./u/", 0o777, 0), ("/l2", "/l1/../u"), ("/theirs", HOME, 0o777, OTHER),
                             ("/sticky", {}, 0o1777), ("/group", {}, 0o720), ("/roots", {}, 0o755, 0), ("/file", b""),
                             *((f"/hop{k}", f"/hop{k + 1}" if k < 40 else HOME) for k in range(41))):
            self.fs.put(path, *inode)
        self.rows(layout._directory_root, ("/tmp/a/h", "//tmp//a/h/"), *((UNTRUSTED, path) for path in (
            "/hop0", "/theirs", "/other/h", "/open/h", "/sticky", "/group", "/roots")), ("refused root", "/file"), ("refused root", "/none"),
                  *((HOME, x) for x in (HOME, "/l1", "/l2", "/tmp/a/up", "/hop1")), *(("refused relative_path", x) for x in ("home/u", None)))
        with mock.patch.object(layout, "os", SimpleNamespace(path=posixpath)):
            self.assertEqual("refused platform_unsupported", outcome(layout._directory_root, HOME))

    def test_folders_are_made_only_below_the_root_and_never_through_what_another_user_controls(self):
        rng = random.Random(20261)
        for _ in range(400):
            path = "/".join([rng.choice((HOME, "", "/home")), *rng.choices(("a", "b", "..", ".", "..x", "a.."), k=rng.randint(1, 5))])
            real, escapes = posixpath.normpath(path), "refused path_escapes"
            want = [posixpath.join(HOME, *real[len(HOME) + 1:].split("/")[:k + 1]) for k in range(real.count("/") - 2)]
            self.assertEqual(want if real.startswith(HOME + "/") else escapes, outcome(layout._folders_below, HOME, path), path)
        self.assertEqual([True, False, 0o700], [*(layout.ensure_dir(HOME, HOME + "/a/b") for _ in range(2)), self.fs.at(HOME + "/a").mode])
        for want, *inode in (("refused symlink_refused", "/tmp"), ("refused not_a_directory", b""), (UNTRUSTED, {}, 0o700, OTHER),
                             (UNTRUSTED, {}, 0o720), (UNTRUSTED, {}, 0o702), (UNTRUSTED, {}, 0o1777)):
            self.fs.put(HOME + "/a", *inode)
            self.rows(lambda call: call(HOME, HOME + "/a/b/c"), (want, layout.ensure_dir), (want, layout.check_dirs))
        self.fs.at(HOME).body.clear(), self.fs.before("mkdir", lambda: self.fs.put(HOME + "/a", "/tmp"))
        self.assertEqual(("refused symlink_refused", {}), (outcome(layout.ensure_dir, HOME, HOME + "/a"), self.fs.at("/tmp").body))
        self.rows(lambda need: layout.check_private_dir(HOME, HOME + "/homes", required=need), (None, False), (UNTRUSTED, True))
        for mode in range(0o1000):
            self.fs.put(HOME + "/homes", {}, mode)
            self.assertEqual(None if mode == 0o700 else UNTRUSTED, outcome(layout.check_private_dir, HOME, HOME + "/homes"), oct(mode))

    def test_a_file_is_held_to_what_was_read_until_the_answer(self):
        path, big, odd = HOME + "/f", b"x" * (1 << 20), "refused not_regular"
        for want, body in ((big, big), ("refused too_large", big + b"x"), (odd, "/tmp/real"), (odd, None), (odd, {})):
            self.fs.put(path, body), self.fs.put("/tmp/real")
            self.assertTrue(want == outcome(layout.read_regular, path), str(want)[:40])  # no diff of a mebibyte
        for want, change in (("refused unit_changed", lambda: self.fs.put(path)), ("refused unit_missing", lambda: self.fs.unlink(path))):
            self.fs.put(path, b"old")
            self.fs.before("lstat", change)
            self.assertEqual(want, outcome(layout.read_regular, path))
        self.assertEqual("refused unit_missing", outcome(layout.read_regular, path))
        for body in (b"same", b"sane", b"same+", b"sam", b""):
            node = self.fs.put(path, b"same")
            with layout.held_regular(path) as read:
                node.body[:] = body
                self.assertEqual(None if body == b"same" else "refused unit_changed", outcome(layout.still_holds, path, read), body)

    def test_a_publish_is_synced_exact_in_mode_and_leaves_no_temporary_name(self):
        path, folder, told, self.fs.umask = HOME + "/d/unit", self.fs.put(HOME + "/d", {}), [], 0o077
        write, replace = layout.write_exclusive, layout.replace_regular
        for call, blob, verb in ((write, b"1" * 900, "link"), (replace, b"2", "rename")):
            self.fs.log.clear()
            node = call(path, blob, 0o644, lambda name: told.append(bytes(self.fs.at(name).body))) or self.fs.at(path)
            self.assertEqual((["unit"], blob, 0o644, 1, blob, ["fsync bytearray", verb, "fsync dict"]),
                             (list(folder.body), bytes(node.body), node.mode, node.nlink, told[-1], self.fs.log))
        self.assertEqual("refused already_present", outcome(write, path, b"3", 0o644))
        self.assertEqual("refused unit_missing", outcome(replace, path + "s", b"3", 0o644))
        for op, call in (("fsync", replace), ("write", replace), ("replace", replace), ("link", write)):
            with mock.patch.object(self.fs, op, side_effect=OSError(errno.EIO, "disk")):
                self.assertEqual(errno.EIO, outcome(call, path, b"4", 0o644, told.append))
        self.assertEqual((["unit"], b"2", 2), (list(folder.body), bytes(self.fs.at(path).body), len(told)))
        for op, call in (("replace", replace), ("link", write)):  # it landed, then the call was interrupted
            real, told[:] = getattr(self.fs, op), []
            with mock.patch.object(self.fs, op, lambda *args, **kwargs: real(*args, **kwargs) or 1 // 0):
                self.assertEqual("ZeroDivisionError", outcome(call, path, b"5", 0o644, told.append))
            self.assertEqual(([path], ["unit"], b"5"), (told, list(folder.body), bytes(self.fs.at(path).body)))
            folder.body.clear()
        for node in (self.fs.put(path, body) for body in ("/tmp/x", {}, None)):
            for call, *args in ((layout.unlink_regular,), (replace, b"6", 0o644)):
                self.assertEqual(("refused not_regular", node), (outcome(call, path, *args), self.fs.at(path)))

    def test_uninstall_removes_its_own_unit_only_and_never_an_enabled_one(self):
        roots, ours = layout.Roots(HOME, "not/absolute"), unit.render_unit(ARGS).encode()
        def remove(change, *puts):
            self.fs.__init__()
            for path, body in puts:
                self.fs.put(path, body)
            self.fs.before("open", change)
            return outcome(lambda: INSTALL.uninstall(roots).changed), INSTALL.leftovers(roots)
        self.rows(remove, ((False, ()), dict), ((True, ()), dict, (UNIT, ours)), ((False, ()), lambda: self.fs.unlink(UNIT), (UNIT, ours)),
                  (("refused unit_not_ours", (UNIT,)), dict, (UNIT, b" " + ours)), (("refused unit_enabled", (UNIT,)), dict, (UNIT, ours), (
                      posixpath.dirname(UNIT) + "/default.target.wants/" + unit.UNIT_NAME, "/nowhere")))

    def test_an_agent_manifest_is_replaced_only_by_upgrade_and_removed_only_when_not_loaded(self):
        self.swap(launchd, "ensure_stores", lambda paths: (("s", "s", layout.ensure_dir(HOME, paths.store_dir)),))
        self.fs.environ["TOKEN"], roots, path = "CANARY", layout.Roots(HOME), HOME + "/Library/LaunchAgents/recursiond.plist"
        new, install, upgrade, folder = ("/opt/new/python3",), launchd.install_agent, launchd.upgrade_agent, "/opt/py%3/bin"
        def act(call, args=ARGS): return call(roots, args, 501).changed
        self.rows(act, ("refused plist_missing", upgrade), (True, install), (False, install))
        want = [{"XDG_STATE_HOME": STATE, "PATH": folder + ":/usr/bin:/bin:/usr/sbin:/sbin"}, [folder + "/python3", *ARGS[1:]], 0o644]
        self.assertEqual(want, outcome(lambda: [*map(plistlib.loads(self.fs.at(path).body).get, (
            "EnvironmentVariables", "ProgramArguments")), self.fs.at(path).mode]))
        self.rows(act, ("refused plist_differs", install, new), (True, upgrade, new), (False, upgrade, new))
        self.fs.chmod(path, 0o666)
        self.rows(act, ("refused plist_untrusted", install, new), (True, upgrade, new), (False, install, new))
        node, ours, asked = self.fs.at(path), bytes(self.fs.at(path).body), []
        for body in (ours.replace(STATE.encode(), b"/else"), b"junk"):
            node.body[:] = body
            self.rows(act, ("refused plist_state_elsewhere", upgrade))
        def remove(says): return launchd.uninstall_agent(roots, 501, launchctl=lambda argv: asked.append(argv) or says).changed
        self.assertEqual("refused plist_not_ours", outcome(remove, 113))
        node.body[:] = ours
        self.rows(remove, *(("refused agent_loaded", says) for says in (0, None, False, True, "113", 3, -9)))
        self.assertEqual([node, True, False, None, {("launchctl", "print", "gui/501/recursiond")}],
                         [self.fs.at(path), remove(113), remove(113), self.fs.at(path), set(asked)])
        self.rows(lambda uid, label: launchd.plan_commands_darwin("uninstall", uid, label),
                  ((("launchctl", "bootout", "gui/0/a.b"),), 0, "a.b"), *(("refused uid", uid, "a") for uid in (-1, True, 1 << 32, "1")),
                  *(("refused label_invalid", 1, label) for label in ("../x", "a/b", "a..b", "", ".a", "a" * 129, "a\n", None)))

    def test_a_chosen_place_is_one_word_of_the_unit_that_reads_back_as_itself(self):
        rng, lines = random.Random(7), unit.render_unit(ARGS).count("\n")
        for _ in range(300):
            place = "/" + "".join(rng.choices("ab\"\\%$' \t\n\r\x7f\x01h;#[]=\u00e9", k=rng.randint(1, 12)))
            text = unit.render_unit(ARGS, place)
            self.assertEqual((None, lines), (unit.state_elsewhere(text.encode(), HOME, place), len(unit._LINE_END.split(text)) - 1), place)
            self.assertIsNotNone(unit.state_elsewhere(text.encode(), HOME))
        self.rows(lambda *args: unit.render_unit(args)[:1], ("#", "%h/py"), ("refused exec_args", *["/a"] * 17), *(
            ("refused exec_arg", *bad) for bad in (("py",), ("/a b",), ("/a", "x\ny"), ("/a/../b",), ("/a", "'"), ("/" * 257,), ("/a", 1))))
        self.rows(lambda x: unit.state_elsewhere(b"[Service]\n" + x.replace(b"@", b"XDG_STATE_HOME"), HOME) is None, *((True, x) for x in (
            b"Environment=@=%h/.local/state", b"Environment=@=/x\nEnvironment=", b"[Unit]\nEnvironment=@=/x", b"EnvironmentFile=/x\nEnvironmentFile=",
            b"Environment=@=/x\nUnsetEnvironment=@")), *((False, x) for x in (b"Environment='@=/x'", b"Environment=HOME=/x", b"EnvironmentFile=/x",
            b"Environment=A=1 \\\n# c\n @=/x", b"EnvironmentFile=/x\nUnsetEnvironment=HOME", b"PassEnvironment=@", b"Environment=@=%t/x",
            b"Environment=\"@\\x3d/x\"", b"\xff")))


class ContentionContracts(MemCase):
    def race(self, op, call, count=8):
        """``call(k)`` in ``count`` threads, each held just before its first ``op`` until all are there; the outcomes."""
        real, gate, met, got = getattr(self.fs, op), threading.Barrier(count, timeout=10), threading.local(), ["running"] * count
        def together(*args, **kwargs):
            if not vars(met):
                met.here = gate.wait()
            return real(*args, **kwargs)
        threads = [threading.Thread(target=lambda k: got.__setitem__(k, outcome(call, k)), args=(k,), daemon=True) for k in range(count)]
        with mock.patch.object(self.fs, op, together):
            for step in (threading.Thread.start, lambda thread: thread.join(30)):
                for thread in threads:
                    step(thread)
        return got

    def test_of_many_installers_at_one_name_exactly_one_acts_and_the_rest_are_told(self):
        path, told = HOME + "/d/unit", []
        made = self.race("mkdir", lambda k: layout.ensure_dir(HOME, HOME + "/d"))
        wrote = self.race("link", lambda k: layout.write_exclusive(path, b"%d" % k, 0o644, told.append) or "wrote")
        folder, winner = self.fs.at(HOME + "/d").body, bytes(self.fs.at(path).body)
        self.assertEqual(["False"] * 7 + ["True"] + ["refused already_present"] * 7 + ["wrote"], sorted(map(str, made + wrote)))
        self.assertEqual((["unit"], b"%d" % wrote.index("wrote"), [path]), (list(folder), winner, told))
        self.assertEqual(([False] * 7 + [True], {}), (sorted(self.race("unlink", lambda k: layout.unlink_regular(path)), key=str), folder))

    def test_an_answer_kept_in_one_scope_is_seen_in_no_other_thread_and_not_after_it(self):
        def ask(k=None):
            with deny.scope() if k is not None else mock.MagicMock():
                return deny.is_denied("/tmp/store/key", HOME)
        self.fs.put("/tmp/store/key")
        with deny.scope():
            before = ask()
            self.fs.put(HOME + "/.hermes", "/tmp/store")
            self.assertEqual((False, False, [True] * 8), (before, ask(), self.race("stat", ask)))
        self.assertTrue(ask())
