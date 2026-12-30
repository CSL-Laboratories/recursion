"""Contracts of ``setup.observe`` and of the installer's ``layout`` and ``unit``, the same on every host.

The installer is Linux's, so its own tests skip where ``os.geteuid`` or a POSIX path is missing. Here
``layout`` and ``unit`` run against ``PosixHost``, an in-memory tree that answers as a POSIX ``os`` does:
owners, modes and links are data, and a Windows host checks the same refusals as a Linux one.
Every check compares ``answer(...)``, so a wrong refusal is a failed comparison and never a stray error.
No process, socket or network is used; the few real files are under one temporary folder per test.
"""

from __future__ import annotations

import errno
import hashlib
import io
import json
import ntpath
import os
import posixpath
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon_install import layout, unit
from recursion_core.daemon_install.errors import InstallRefused
from recursion_core.setup import _observe_paths as paths
from recursion_core.setup import observe
from recursion_core.setup.open_guard import GateRefused

ME, OTHER = 1000, 1001
HOME = "/home/me"
PY = "/opt/venv/bin/python3.14t"
CAP = 1 << 20
ODD_NAME = "caf\u00e9-\u6f22\u5b57"
SECRET = "canary-DO-NOT-LEAK"


def answer(func, *args, **kwargs):
    """What ``func`` returned, or a tuple naming how it refused."""

    try:
        return func(*args, **kwargs)
    except AssertionError:
        raise
    except InstallRefused as refused:
        return ("refused", refused.kind)
    except OSError as exc:
        return ("os_error", exc.errno)
    except Exception as exc:  # noqa: BLE001  an unplanned error is an answer too, and never the expected one
        return ("raised", type(exc).__name__)


class PosixHost:
    """An in-memory POSIX tree with the part of ``os`` that ``layout``, ``unit`` and the trusted walk use."""

    sep = "/"
    O_RDONLY, O_NOFOLLOW, O_NONBLOCK = 0, 0o400000, 0o4000

    def __init__(self) -> None:
        self.nodes, self.fds, self.made, self.opened, self.inodes = {}, {}, [], [], 0
        self.geteuid = lambda: ME
        lexical = ("abspath", "dirname", "isabs", "join", "normpath", "relpath")
        self.path = SimpleNamespace(**{name: getattr(posixpath, name) for name in lexical},
                                    lexists=lambda path: type(answer(self.lstat, path)) is not tuple,
                                    realpath=lambda path: self._walk(path, follow=True, strict=False))
        for path, uid in (("/", 0), ("/home", 0), (HOME, ME)):
            self.put(path, uid=uid)

    def put(self, path: str, *, uid: int = ME, mode: int = 0o755, kind: int = stat.S_IFDIR, body=b"") -> None:
        self.inodes += 1
        self.nodes[path] = SimpleNamespace(st_mode=kind | mode, st_uid=uid, st_dev=1, st_ino=self.inodes, body=body)

    def link(self, path: str, target: str, *, uid: int = ME) -> None:
        self.put(path, uid=uid, mode=0o777, kind=stat.S_IFLNK, body=target)

    def file(self, path: str, body: bytes = b"") -> None:
        self.put(path, mode=0o600, kind=stat.S_IFREG, body=body)

    def _walk(self, path: str, *, follow: bool, strict: bool = True) -> str:
        here, todo, hops = "/", [part for part in path.split("/") if part not in ("", ".")], 0
        while todo:
            part = todo.pop(0)
            step = posixpath.dirname(here) if part == ".." else posixpath.join(here, part)
            node = self.nodes.get(step)
            if node is not None and stat.S_ISLNK(node.st_mode) and (todo or follow):
                hops += 1
                if hops > 40:
                    raise OSError(errno.ELOOP, "loop", path)
                here = "/" if node.body.startswith("/") else here
                todo[:0] = [name for name in node.body.split("/") if name not in ("", ".")]
                continue
            if node is None and strict:
                raise FileNotFoundError(errno.ENOENT, "missing", path)
            here = step
        return here

    def lstat(self, path: str):
        return self.nodes[self._walk(path, follow=False)]

    def readlink(self, path: str) -> str:
        return self.lstat(path).body

    def mkdir(self, path: str, mode: int = 0o777) -> None:
        if path in self.nodes:
            raise FileExistsError(errno.EEXIST, "exists", path)
        self.put(path, mode=mode)
        self.made.append((path, mode))

    def open(self, path: str, flags: int) -> int:
        self.opened.append(flags)
        node = self.lstat(path)
        if stat.S_ISLNK(node.st_mode):
            raise OSError(errno.ELOOP, "link", path)
        fd = 50 + len(self.opened)
        self.fds[fd] = [node, 0]
        return fd

    def fstat(self, fd: int):
        return self.fds[fd][0]

    def read(self, fd: int, size: int) -> bytes:
        node, start = self.fds[fd]
        block = node.body[start:start + size]
        self.fds[fd][1] += len(block)
        return block

    def close(self, fd: int) -> None:
        del self.fds[fd]


class TableCase(unittest.TestCase):
    def check(self, rows, func) -> None:
        """Each row is the wanted answer and then ``func``'s arguments."""
        for want, *args in rows:
            with self.subTest(args=ascii(args)[:120]):
                self.assertEqual(answer(func, *args), want)


class HostCase(TableCase):
    def setUp(self) -> None:
        self.host = PosixHost()
        for module in (layout, unit):
            self.enterContext(mock.patch.object(module, "os", self.host))


class UnitTextTests(HostCase):
    def render(self, state_home=None, args=(PY, "-I")):
        return unit.render_unit(args, state_home)

    def test_the_unit_holds_these_directives_and_drops_the_python_variables(self) -> None:
        want = {
            "Unit.Description": "Recursion per-user daemon", "Service.Type": "simple",
            "Service.UnsetEnvironment": "PYTHONPATH PYTHONHOME", "Service.ExecStart": f"{PY} -I",
            "Service.Restart": "on-failure", "Service.RestartSec": "2", "Service.UMask": "0077",
            "Service.KillMode": "control-group", "Service.TimeoutStopSec": "90", "Service.SendSIGKILL": "yes",
            "Install.WantedBy": "default.target",
        }
        for state_home, word in ((None, "XDG_STATE_HOME=%h/.local/state"), ("/srv/s", '"XDG_STATE_HOME=/srv/s"')):
            with self.subTest(state_home=state_home):
                text = self.render(state_home)
                self.assertEqual(answer(unit.service_fields, text), {**want, "Service.Environment": word})
                self.assertEqual(text.count("\nUnsetEnvironment="), 1)

    def test_a_hostile_state_folder_adds_no_directive_and_reads_back_exactly(self) -> None:
        plain = unit.service_fields(self.render("/srv/s"))
        for name in ("a\nExecStart=/bin/evil", "a\r[Service]\rUser=root", 'q" "HOME=/evil', "back\\slash\\", "%h/%%",
                     "tab\there", "del\x7f", "sep\u2028x\x85y", ODD_NAME, " lead"):
            with self.subTest(name=ascii(name)):
                state_home = "/srv/" + name
                text = self.render(state_home)
                fields = answer(unit.service_fields, text)
                self.assertIsInstance(fields, dict)
                self.assertEqual({**fields, "Service.Environment": ""}, {**plain, "Service.Environment": ""})
                words = unit._words(fields["Service.Environment"]) or []
                self.assertEqual([word.replace("%%", "%") for word in words], ["XDG_STATE_HOME=" + state_home])
                self.assertIsNone(unit.state_elsewhere(text.encode("utf-8"), HOME, state_home))

    def test_a_state_folder_that_cannot_be_written_is_refused_by_kind(self) -> None:
        relative, invalid = ("refused", "state_home_relative"), ("refused", "state_home_invalid")
        self.check([(relative, "srv/s"), (relative, ""), (relative, b"/srv/s"), (relative, 7),
                    (invalid, "/srv/a\0b"), (invalid, "/srv/\udcff")], self.render)

    def test_the_command_line_takes_whole_plain_tokens_only(self) -> None:
        for bad in ("a b", "a\n", "a\nUser=root", "a\r", 'a"', "a'", "a\\", "$HOME", "`id`", "a;b", "a\0", "",
                    "\u00e9", "../x", "a/../b", "x" * 257, None, b"a"):
            with self.subTest(bad=ascii(bad)[:40]):
                self.assertEqual(answer(self.render, None, (PY, bad)), ("refused", "exec_arg"))
        for good in ("a..b", "..a/b..", "x" * 256, "%h/x", "k=v:1@2+3"):
            with self.subTest(good=good[:40]):
                text = answer(self.render, None, (PY, good))
                self.assertIn(f"\nExecStart={PY} {good}\n", text)

    def test_the_reader_refuses_a_malformed_line_and_keeps_the_rest_of_a_value(self) -> None:
        refused = ("refused", "unit")
        self.check([
            (refused, "A=1\n"), (refused, "[S]\nword\n"), (refused, "[S]\n=1\n"), (refused, "[]\nA=1\n"),
            (refused, "[S\nA=1\n"), (refused, b"[S]\nA=1\n"), (refused, None), ({}, ""), ({}, "# A=1\n;A=1\n[S]\n"),
            ({"S.A": "b=c=d"}, "[S]\r\n A = b=c=d \r\n"), ({"S.A": "2", "T.A": "1"}, "[S]\nA=1\nA=2\n[T]\nA=1"),
            ({"S.A": "x\u2028B=y\x0bz"}, "[S]\nA=x\u2028B=y\x0bz\n"),
        ], unit.service_fields)

    def test_unset_environment_counts_only_as_a_service_directive(self) -> None:
        def elsewhere(*lines):
            return unit.state_elsewhere("\n".join(lines).encode("utf-8"), HOME)

        away, kept = "Environment=XDG_STATE_HOME=/away", "sets XDG_STATE_HOME=/away"
        unset = "UnsetEnvironment=PYTHONPATH XDG_STATE_HOME"
        self.check([
            (kept, "[Service]", away), (None, "[Service]", away, unset), (None, "[Service]", unset, away),
            (kept, "[Unit]", unset, "[Service]", away), (kept, "[Service]", away, "#" + unset),
            (kept, "[Service]", away, unset, "UnsetEnvironment="), (kept, "[Service]", away, unset.lower()),
            (None, "[Service]", away, unset, "UnsetEnvironment=OTHER"),
            (kept, "[Service]", away, "UnsetEnvironment=XDG_STATE_HOME=/other"),
            (None, "[Service]", away, "UnsetEnvironment=XDG_STATE_HOME=/away"),
        ], elsewhere)

    def test_a_unit_that_cannot_be_told_gives_one_answer_whatever_its_order(self) -> None:
        self.assertEqual(answer(unit.state_elsewhere, b"[Service]\n\xff\xfe", HOME),
                         "is not UTF-8 text, so where it keeps the daemon's state cannot be told")
        for middle in ("Environment=XDG_STATE_HOME=/x", "Environment=OTHER=1"):
            shown = []
            for pairs in (("%u", "%i", "/z"), ("/z", "%i", "%u"), ("%i", "/z", "%u")):
                words = " ".join(f"XDG_STATE_HOME={pair}" for pair in pairs)
                shown.append(unit.state_elsewhere(f"[Service]\n{middle}\nUnsetEnvironment={words}".encode(), HOME))
            with self.subTest(middle=middle):
                self.assertIn("has UnsetEnvironment=XDG_STATE_HOME=%i, which", str(shown[0]))
                self.assertEqual(shown, [shown[0]] * 3)


class LayoutTests(HostCase):
    def test_every_owned_path_is_spelled_from_the_two_roots(self) -> None:
        home, default = "/home/" + ODD_NAME, "/home/" + ODD_NAME + "/.local/state"
        self.host.put(home)
        self.host.put("/srv", uid=0)
        self.host.put("/srv/s")
        for chosen, base in ((None, default), ("", default), ("/srv/s/new", "/srv/s/new")):
            with self.subTest(chosen=chosen):
                owned = layout.owned_paths(layout.Roots(home, chosen))
                self.assertEqual((owned.unit, owned.ledger, owned.anchor_key, owned.state_root, owned.chosen), (
                    home + "/.config/systemd/user/recursion-daemon.service",
                    base + "/recursion/plugin-security/ledger.sqlite3",
                    home + "/.config/recursion/authority/anchor.key", base if chosen else home, bool(chosen)))
        self.assertEqual(self.host.made, [])
        self.check([(("refused", "roots"), home), (("refused", "roots"), layout.Roots(home, b"/srv/s")),
                    (("refused", "relative_path"), layout.Roots("me")),
                    (("refused", "relative_path"), layout.Roots(b"/home"))], layout.owned_paths)

    def test_a_root_is_walked_as_the_kernel_walks_it_and_every_step_is_trusted(self) -> None:
        put, link, bad, gone = self.host.put, self.host.link, ("refused", "folder_untrusted"), ("refused", "root")
        self.host.file("/file")
        for path, uid, mode in (("/shared", 0, 0o1777), ("/open", 0, 0o777), ("/theirs", OTHER, 0o755)):
            put(path, uid=uid, mode=mode)
            put(path + "/mine")
        for path, mode in (("/group", 0o775), ("/world", 0o757), ("/sticky", 0o1777)):
            put(path, mode=mode)
        link("/up", "home/../home/./me", uid=0)
        link("/planted", HOME, uid=OTHER)
        link("/loop", "loop")
        link("/home/abs", "/up")
        self.check([
            (HOME, HOME), (HOME, "//home///me/"), (HOME, "/up"), (HOME, "/home/abs"), ("/shared/mine", "/shared/mine"),
            (gone, "/home/none"), (gone, "/file"), (gone, "/file/x"), (bad, "/open/mine"), (bad, "/theirs/mine"),
            (bad, "/planted"), (bad, "/loop"), (bad, "/group"), (bad, "/world"), (bad, "/sticky"), (bad, "/home"),
        ], layout._directory_root)

    def test_a_missing_tail_is_kept_below_its_real_folder_and_never_climbs_out(self) -> None:
        self.host.link("/link", HOME, uid=0)
        self.check([(HOME, "/link"), (HOME + "/a/b", "/link/a/b"), (HOME + "/..a/b", "/link/..a/b"),
                    (("refused", "folder_untrusted"), HOME + "/a/../../other")], layout._real_folder)

    def test_a_path_outside_its_root_names_no_folder(self) -> None:
        out = ("refused", "path_escapes")
        self.check([
            ([HOME + "/a", HOME + "/a/b"], HOME, HOME + "/a/b"), ([HOME + "/..a"], HOME, HOME + "/..a"),
            ([HOME + "/b"], HOME, HOME + "/a/../b"), (out, HOME, HOME), (out, HOME, "/home"), (out, HOME, "/"),
            (out, HOME, HOME + "2"), (out, HOME, HOME + "/a/../../other"), (out, HOME, "/etc/passwd"),
        ], layout._folders_below)

    def test_folders_are_made_private_once_and_a_second_run_changes_nothing(self) -> None:
        deep = HOME + "/a/b/c"
        self.host.put(HOME + "/a", mode=0o755)
        self.assertIs(answer(layout.ensure_dir, HOME, deep), True)
        self.assertEqual(self.host.made, [(HOME + "/a/b", 0o700), (deep, 0o700)])
        before = {path: vars(node).copy() for path, node in self.host.nodes.items()}
        self.assertIs(answer(layout.ensure_dir, HOME, deep), False)
        self.assertIsNone(answer(layout.check_dirs, HOME, deep))
        self.assertEqual({path: vars(node) for path, node in self.host.nodes.items()}, before)

    def test_a_folder_another_user_could_steer_is_refused_and_nothing_is_made_below_it(self) -> None:
        self.host.link(HOME + "/link", HOME)
        self.host.file(HOME + "/file")
        for name, uid, mode in (("theirs", OTHER, 0o755), ("roots", 0, 0o755), ("group", ME, 0o720),
                                ("sticky", ME, 0o1777)):
            self.host.put(f"{HOME}/{name}", uid=uid, mode=mode)
        kinds = {"link": "symlink_refused", "file": "not_a_directory"}
        for name in ("link", "file", "theirs", "roots", "group", "sticky"):
            for func in (layout.ensure_dir, layout.check_dirs):
                with self.subTest(name=name, func=func.__name__):
                    want = ("refused", kinds.get(name, "folder_untrusted"))
                    self.assertEqual(answer(func, HOME, f"{HOME}/{name}/new"), want)
        self.assertEqual(self.host.made, [])

    def test_a_chosen_folder_is_checked_without_a_write_then_made_once(self) -> None:
        self.host.put("/srv", uid=0)
        self.host.put("/srv/s")
        owned = layout.owned_paths(layout.Roots(HOME, "/srv/s/a/b"))
        self.assertIsNone(answer(layout.check_state_root, owned))
        self.assertEqual(self.host.made, [])
        self.assertEqual([answer(layout.ensure_state_root, owned) for _ in range(3)], [True, False, False])
        self.assertEqual(self.host.made, [("/srv/s/a", 0o700), ("/srv/s/a/b", 0o700)])
        self.host.link("/srv/s/a/b", HOME)  # replaced by a link to another good folder since the paths were named
        self.assertEqual(answer(layout.ensure_state_root, owned), ("refused", "folder_untrusted"))
        self.host.put("/srv/s", mode=0o777)
        self.assertEqual(answer(layout.check_state_root, owned), ("refused", "folder_untrusted"))
        self.assertIs(answer(layout.ensure_state_root, layout.owned_paths(layout.Roots(HOME))), False)

    def test_a_file_is_read_whole_up_to_one_mib_without_following_or_blocking(self) -> None:
        path = HOME + "/unit"
        for size in (0, 1, 65536, 65537, CAP):
            self.host.file(path, b"u" * size)
            self.assertEqual(answer(lambda: len(layout.read_regular(path))), size)
        self.host.file(path, b"u" * (CAP + 1))
        self.assertEqual(answer(lambda: len(layout.read_regular(path))), ("refused", "too_large"))
        self.assertEqual(set(self.host.opened), {self.host.O_NOFOLLOW | self.host.O_NONBLOCK})
        for kind in (stat.S_IFIFO, stat.S_IFDIR, stat.S_IFCHR):
            self.host.put(path, kind=kind)
            self.assertEqual(answer(layout.read_regular, path), ("refused", "not_regular"))
        self.host.link(path, "/etc/passwd")
        self.assertEqual(answer(layout.read_regular, path), ("refused", "not_regular"))
        self.assertEqual(answer(layout.read_regular, HOME + "/none"), ("refused", "unit_missing"))
        self.host.open = mock.Mock(side_effect=OSError(errno.EMFILE, "too many open files"))
        self.assertEqual(answer(layout.read_regular, path), ("os_error", errno.EMFILE))
        self.assertEqual(self.host.fds, {})


class ObserveParserTests(TableCase):
    def test_settings_that_are_not_one_utf8_table_are_not_read(self) -> None:
        empty = {"mcp_servers": []}
        self.check([(None, data) for data in (b"", b"{", b"[]", b"null", b'"x"', b"1", b"\xff{}", b"\xef\xbb\xbf{}",
                                              b'{"model": "\xe9"}', b"{} {}")] + [(empty, b" {}\r\n")],
                   observe._allow_json)
        self.check([(None, data) for data in (b"=", b"a = ", b"a = 1\na = 2", b"\xff", b"a = 'x\n'", b"[t", b"a\0 = 1")]
                   + [(empty, b""), (empty, b"\r\n# c\r\n")], observe._allow_toml)

    def test_a_git_identity_counts_only_as_a_key_of_the_user_section(self) -> None:
        def seen(text):
            row = observe._allow_git(text.encode("utf-8"))
            return row["user_name_present"], row["user_email_present"]

        none = (False, False)
        self.check([
            ((True, False), "[user]\nname = x"), ((True, True), "[USER]\r\n\tNaMe=\r\n\tEMAIL = a = b\r\n"),
            (none, "name = x\n[core]\nemail = y"), (none, "[user]\nname\n# email = y\n;name = x"),
            (none, '[user "sub"]\nname = x'), (none, "[user.sub]\nname = x"), (none, "[user]\nnames = x\nxemail = y"),
            ((False, True), "[user]\nemail = y\n[userx]\nname = x"), (none, "[user] junk\nname = x"),
            (none, "[user\nname = x"), ((True, False), f"[core]\nk = {ODD_NAME}\n[ user ] ; c\nname = {ODD_NAME}"),
        ], seen)
        self.assertIsNone(answer(observe._allow_git, b"[user]\nname = \xff"))

    def test_a_command_gives_its_program_name_within_the_caps(self) -> None:
        name = "n" * 200
        self.check([
            ("maps", "maps"), ("maps", "/usr/lib/maps --token " + SECRET), ("maps.exe", "C:\\Tools\\maps.exe /k"),
            ("maps", "  a\\b/maps\tx"), (name, "/" + name), (None, "/" + name + "n"), ("a", "a" + " " * 1023),
            (None, "a" + " " * 1024), (None, ""), (None, " \t"), (None, "/bin/"), (None, "a/.."), (None, "."),
            (None, None), (None, ["maps"]), (None, b"maps"), (ODD_NAME, "/opt/" + ODD_NAME),
        ], observe._program_name)

    def test_servers_are_sorted_rows_and_a_malformed_one_leaks_nothing(self) -> None:
        raw = {"zed": {"command": "/b/zed " + SECRET, "env": {"K": SECRET}}, "arr": [SECRET], "": {"command": "x"},
               "n" * 201: {"command": "x"}, 7: {"command": "x"}, "bad name": {"command": 5}}
        rows = [{"command": run, "name": name} for run, name in ((None, "arr"), (None, "withheld"), ("zed", "zed"))]
        self.check([(rows, raw), ([], None), ([], [raw]), ([], {})], observe._servers)
        both = {"mcpServers": {}, "mcp_servers": {"maps": {}}}
        self.assertEqual(answer(observe._allow_mapping, both), {"mcp_servers": [{"command": None, "name": "maps"}]})


class ObservePathTests(TableCase):
    def test_containment_stops_at_a_whole_part_and_folds_case_only_on_windows(self) -> None:
        nt, posix = SimpleNamespace(path=ntpath, sep="\\"), SimpleNamespace(path=posixpath, sep="/")
        nt_home, home = "C:\\Users\\" + ODD_NAME, "/home/" + ODD_NAME
        self.check([
            (True, nt_home, nt_home, nt), (True, nt_home.upper().replace("\\", "/") + "/X", nt_home, nt),
            (False, nt_home + "2\\x", nt_home, nt), (False, nt_home + "\\..\\x", nt_home, nt),
            (True, "c:\\x", "C:\\", nt), (False, "D:\\x", "C:\\", nt), (True, "\\\\Host\\share\\x", "//host/SHARE", nt),
            (True, home + "/./x/", home + "/", posix), (False, home + "2", home, posix), (True, "/x", "/", posix),
            (False, home + "/../x", home, posix), (False, home.upper(), home, posix), (False, home, "", posix),
            (False, None, home, posix), (False, home, home.encode("utf-8"), posix)], paths.text_under)

    def test_a_link_below_the_base_is_refused_and_the_walk_ends_at_a_missing_part(self) -> None:
        for flavour, base in ((ntpath, "C:\\h\\" + ODD_NAME), (posixpath, "/h/" + ODD_NAME)):
            join, looked = flavour.join, []
            links = {base, join(base, "ln"), join(base, "gone", "ln")}
            lexical = ("join", "normcase", "normpath", "relpath", "splitdrive", "abspath")
            system = SimpleNamespace(sep=flavour.sep, path=SimpleNamespace(
                **{name: getattr(flavour, name) for name in lexical}, realpath=lambda path: path,
                islink=lambda path: looked.append(path) or path in links, lexists=lambda path: "gone" not in path))
            loop = ("os_error", errno.ELOOP)
            for want, tail, seen in ((None, ("a", "b"), [("a",), ("a", "b")]), (None, ("gone", "ln"), [("gone",)]),
                                     (loop, ("ln", "b"), [("ln",)]), (None, (), [])):
                with self.subTest(base=ascii(base), tail=tail):
                    looked.clear()
                    got = answer(paths.refuse_linked_component, join(base, *tail), base=base, os_mod=system)
                    self.assertEqual(got, want)
                    self.assertEqual(looked, [join(base, *part) for part in seen])
            self.assertEqual(answer(paths.refuse_linked_component, join(base, "a"), os_mod=system), loop)

    def test_the_folders_above_an_outside_state_folder_are_held_to_owner_and_mode(self) -> None:
        host, bad = PosixHost(), ("os_error", errno.EACCES)
        host.put("/tmp", uid=0, mode=0o1777)
        host.put("/tmp/mine")
        host.put("/open", mode=0o775)
        host.put("/theirs", uid=OTHER)
        host.link("/good", "home/me", uid=0)
        host.link("/planted", HOME, uid=OTHER)
        host.link("/loop", "/loop")
        with mock.patch.object(observe, "os", host), mock.patch.object(observe, "_POSIX_GETEUID", lambda: ME):
            self.check([(None, HOME), (None, "/tmp/mine"), (None, "/good"), (bad, "/open"), (bad, "/theirs"),
                        (bad, "/planted"), (bad, "/loop"), (("os_error", errno.ENOENT), "/none")],
                       observe._require_trusted_chain)


class ObserveFileTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = self.enterContext(tempfile.TemporaryDirectory(prefix="observe-"))
        name = ODD_NAME
        try:
            os.fsencode(name)
        except UnicodeEncodeError:  # a POSIX host in the C locale, without UTF-8 mode, cannot name such a file
            name = "plain"
        self.home = os.path.join(os.path.realpath(folder), name)
        os.mkdir(self.home, 0o700)
        self.path = os.path.join(self.home, "record.json")

    def names(self) -> list[str]:
        return sorted(os.listdir(self.home))

    def test_each_refusal_of_the_gate_has_one_state_and_no_content(self) -> None:
        Path(self.path).write_bytes(b"{}")
        rows = {"aliased": ("aliased", None), "not_followed": ("unknown", "not_followed")}
        rows.update({word: ("unknown", word) for word in ("not_owner", "world_writable", "group_writable")})
        rows.update({word: ("unknown", "not_opened") for word in ("outside", "denied", "platform_unsupported")})
        rows.update({word: ("unknown", "unreadable") for word in ("unreadable", "a-later-word")})
        for reason, want in rows.items():
            with self.subTest(reason=reason), mock.patch.object(observe, "read_regular_file",
                                                                side_effect=GateRefused(reason)):
                row = answer(observe._inspect, self.path, "json", self.home, self.home, set())
                self.assertEqual((row["state"], row.get("detail")), want)
                self.assertEqual((row["exists"], row["size"], row["sha256"], "allow" in row), (True, 2, None, False))

    def test_a_file_is_opened_only_when_its_look_allows_it(self) -> None:
        def look(kind, size, denied=False):
            with open(self.path, "wb") as handle:
                handle.truncate(size)
            info = os.lstat(self.path)
            with mock.patch.object(observe, "read_regular_file", return_value=b"") as gate:
                row = answer(observe._inspect, self.path, kind, self.home, self.home,
                             {(info.st_dev, info.st_ino)} if denied else set())
            return row["state"], row.get("detail"), gate.call_count

        self.assertEqual(look("hash", CAP), ("ok", None, 1))
        self.assertEqual(look("hash", CAP + 1), ("unknown", "unreadable", 0))
        self.assertEqual(look("sealed", 2), ("unknown", "not_opened", 0))
        self.assertEqual(look("hash", 2, denied=True), ("unknown", "not_opened", 0))
        with mock.patch.object(observe.os, "lstat", side_effect=PermissionError(errno.EACCES, "no")):
            row = answer(observe._inspect_file, self.path, "json", self.home, self.home, set())
        self.assertEqual(row, {"exists": False, "owner_only": None, "path": self.path, "sha256": None, "size": None,
                               "state": "unknown", "detail": "unreadable"})

    def test_a_malformed_file_keeps_its_hash_and_shows_nothing_else(self) -> None:
        for kind, data in (("json", b'{"model": "' + SECRET.encode()), ("toml", b"model = " + SECRET.encode()),
                           ("git", b"[user]\nname = \xff"), ("json", b"[" * 200000)):
            Path(self.path).write_bytes(data)
            with self.subTest(kind=kind, size=len(data)), mock.patch.object(observe, "read_regular_file",
                                                                            return_value=data):
                row = answer(observe._inspect, self.path, kind, self.home, self.home, set())
                self.assertIsInstance(row, dict)
                self.assertIn(row.pop("owner_only"), (True, False))
                self.assertEqual(row, {"exists": True, "path": self.path, "size": len(data), "state": "unknown",
                                       "sha256": hashlib.sha256(data).hexdigest(), "detail": "could_not_be_read"})

    def test_a_record_is_read_to_the_cap_as_ascii_and_its_descriptor_is_closed(self) -> None:
        for data, want in ((b"", ""), (b"a\r\n\x1ab\n", "a\r\n\x1ab\n"), (b"r" * CAP, "r" * CAP),
                           (b"r" * (CAP + 1), ("os_error", errno.EFBIG)), (b"\xc3\xa9", ("os_error", errno.EINVAL))):
            with self.subTest(size=len(data)):
                Path(self.path).write_bytes(data)
                with mock.patch.object(observe.os, "close", wraps=os.close) as close:
                    got = answer(observe._read_record, self.path)
                self.assertTrue(got == want, ascii(got)[:80])
                self.assertEqual(close.call_count, 1)

    def test_a_short_write_is_finished_and_a_stalled_one_keeps_the_old_record(self) -> None:
        real, new = os.write, b"new\r\n" * 5
        Path(self.path).write_bytes(b"old")
        with mock.patch.object(observe.os, "write", side_effect=[0, AssertionError("retried a stalled write")]):
            self.assertEqual(answer(observe._write_bytes, self.path, new), ("os_error", errno.EIO))
        self.assertEqual((Path(self.path).read_bytes(), self.names()), (b"old", ["record.json"]))
        with mock.patch.object(observe.os, "write", side_effect=lambda fd, view: real(fd, view[:7])) as write:
            self.assertIsNone(answer(observe._write_bytes, self.path, new))
            self.assertEqual(write.call_count, 4)
        self.assertEqual((Path(self.path).read_bytes(), self.names()), (new, ["record.json"]))

    def test_a_taken_temporary_name_is_never_reused(self) -> None:
        taken = f".record.json.{os.getpid()}.{'00' * 8}.tmp"
        Path(self.home, taken).write_bytes(b"theirs")
        with mock.patch.object(observe.os, "urandom", return_value=bytes(8)) as draw:
            self.assertEqual(answer(observe._write_bytes, self.path, b"new"), ("os_error", errno.EEXIST))
            self.assertEqual(draw.call_count, 16)
        self.assertEqual((Path(self.home, taken).read_bytes(), self.names()), (b"theirs", [taken]))

    def test_the_command_writes_the_one_ascii_line_it_prints(self) -> None:
        out = io.StringIO()
        self.assertEqual(answer(observe.command, out, home=self.home, project=self.home, environ={},
                                runner=lambda argv: 3), 0)
        record = os.path.join(self.home, ".local", "state", "recursion", "observe", "record.json")
        text = out.getvalue()
        self.assertEqual(Path(record).read_bytes(), text.encode("ascii", "replace"))
        self.assertEqual((text.count("\n"), text[-1]), (1, "\n"))
        self.assertEqual(json.loads(text)["record"], record)
        self.assertEqual(os.listdir(os.path.dirname(record)), ["record.json"])


class ObserveLoginTests(unittest.TestCase):
    def test_only_a_status_command_is_run_and_only_by_its_absolute_path(self) -> None:
        folder, null, status = os.path.realpath(tempfile.gettempdir()), subprocess.DEVNULL, ["claude", "auth", "status"]
        binary, which = os.path.join(folder, "claude"), mock.Mock()
        process = SimpleNamespace(run=mock.Mock(return_value=SimpleNamespace(returncode=4)), DEVNULL=null,
                                  TimeoutExpired=subprocess.TimeoutExpired)
        environ = {"PATH": os.pathsep.join(("", ".", "bin", folder)), "LANG": "C", "API_KEY": SECRET}
        with mock.patch.object(observe, "subprocess", process), mock.patch.dict(os.environ, environ, clear=True), \
                mock.patch.object(observe, "shutil", SimpleNamespace(which=which)):
            which.return_value = binary
            for argv in (["claude", "auth", "logout"], ["claude"], status + ["-x"], ["sh", "auth", "status"]):
                self.assertEqual(answer(observe._default_runner, argv), ("os_error", errno.EINVAL))
            for found in ("claude", "", None):
                which.return_value = found
                self.assertEqual(answer(observe._default_runner, status), ("os_error", None))
            self.assertEqual(process.run.call_count, 0)
            which.return_value = binary
            self.assertEqual(answer(observe._default_runner, status), 4)
        which.assert_called_with("claude", path=folder)
        process.run.assert_called_once_with([binary, "auth", "status"], stdin=null, stdout=null, stderr=null, timeout=5,
                                            check=False, shell=False, env={"PATH": folder, "LANG": "C"})


if __name__ == "__main__":
    unittest.main()
