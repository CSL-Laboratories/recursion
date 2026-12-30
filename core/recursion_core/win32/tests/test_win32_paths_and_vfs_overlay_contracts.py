"""Boundary contracts of the Windows path rules, the LPAC worker wire and the overlay commit.

Every case is in memory: no file, descriptor, socket or process is opened, and no real clock or thread
race decides a result, so the same assertions hold on Windows, Linux, macOS and simulated Windows. A
refusal is turned into a value first (``outcome``), so a regression fails by its assertion.
"""
from __future__ import annotations

import hashlib
import io
import json
import random
import threading
import types
import unittest
from unittest import mock

from recursion_core import win32 as win32_package
from recursion_core.vfs import capture, names, overlay
from recursion_core.win32 import _lpac_pool_guards as guards
from recursion_core.win32 import paths

REFUSED = ("Win32Refused", "path_refused")
QUARANTINED = ("LpacRefused", "E_LPAC_SLOT_QUARANTINED")
DEVICES = (["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
           + ["COM%d" % n for n in range(1, 10)] + ["LPT%d" % n for n in range(1, 10)])
SUPERSCRIPTS = [stem + digit for stem in ("COM", "LPT") for digit in ("\xb9", "\xb2", "\xb3")]
NOT_DEVICES = ("COM", "LPT", "COM0", "LPT0", "COM10", "LPT10", "CONS", "CONSOLE", "NULL", "AUXILIARY", "XCON",
               "PRN-1", "CONIN", "COM\u2074", "file.con", "a.NUL.txt")
LONE = ("\ud800", "\udbff", "\udc00", "\udfff")


class Stop(BaseException):
    """An interruption that no ``except Exception`` may swallow."""


def outcome(call, *args, **kwargs):
    """``("ok", value)``, or the class name and stable code of whatever was raised."""
    try:
        return "ok", call(*args, **kwargs)
    except BaseException as exc:
        return type(exc).__name__, getattr(exc, "reason", getattr(exc, "code", None))


def normalized(path):
    return outcome(paths.normalize_windows_path, path)


class NormalizeWindowsPathTests(unittest.TestCase):
    def assert_refused_everywhere(self, component):
        """Refused as the last and as a middle component, plain and with the extended prefix."""
        for prefix in ("C:\\", "\\\\?\\C:\\", "c:/"):
            for path in (prefix + component, prefix + "a\\" + component, prefix + component + "\\b"):
                with self.subTest(path=ascii(path)):
                    self.assertEqual(normalized(path), REFUSED)

    def test_a_stream_colon_is_refused_in_every_component(self):
        for component in ("f.txt:s", "f.txt::$DATA", ":s", "f:", "dir:$I30:$INDEX_ALLOCATION", "D:"):
            self.assert_refused_everywhere(component)

    def test_wildcards_and_redirection_characters_are_refused(self):
        for char in '<>"|?*':
            self.assert_refused_everywhere("a" + char + "b")

    def test_every_reserved_device_is_refused_in_any_spelling(self):
        self.assertEqual(len(DEVICES), 24)
        for device in DEVICES + SUPERSCRIPTS:
            for name in (device, device.lower(), device + ".txt", device + ".tar.gz", device + "  .txt"):
                with self.subTest(name=ascii(name)):
                    self.assertIs(paths.is_device_name(name), True)
                    self.assertEqual(normalized("C:\\a\\" + name), REFUSED)
                    self.assertEqual(normalized("\\\\?\\C:\\" + name + "\\b"), REFUSED)

    def test_a_name_that_only_resembles_a_device_is_kept(self):
        for name in NOT_DEVICES:
            with self.subTest(name=ascii(name)):
                self.assertIs(paths.is_device_name(name), False)
                self.assertEqual(normalized("C:\\" + name), ("ok", "C:\\" + name))

    def test_a_trailing_dot_or_space_is_refused_and_an_inner_one_is_kept(self):
        for component in ("a.", "a ", "a. ", "a .", "a...", "...", " ", "a.txt.", "a.txt "):
            self.assert_refused_everywhere(component)
        for component in (".a", " a", "a.b", "a b", "a..b", "..a", "a  b.c"):
            with self.subTest(component=component):
                self.assertEqual(normalized("C:\\" + component + "\\x"), ("ok", "C:\\" + component + "\\x"))

    def test_every_control_character_is_refused(self):
        for code in [*range(32), 127]:
            self.assert_refused_everywhere("a" + chr(code) + "b")
        self.assertEqual(normalized("C:\\a\x80b~"), ("ok", "C:\\a\x80b~"))

    def test_a_lone_surrogate_is_kept_exactly_and_hides_no_refusal(self):
        # NTFS names are 16-bit units, so an unpaired one can be on disk; replacing it would name another file.
        for unit in LONE:
            with self.subTest(unit=ascii(unit)):
                path = "C:\\a" + unit + "b\\" + unit
                self.assertEqual(normalized(path), ("ok", path))
                self.assertEqual(paths.split_root(path), ("C:\\", ["a" + unit + "b", unit]))
            for component in (unit + ":s", unit + ".", unit + " ", "NUL." + unit, unit + "\x00"):
                self.assert_refused_everywhere(component)

    def test_only_a_rooted_ascii_drive_path_is_accepted(self):
        for path in ("", "a", "a\\b", "\\a", "/a", "C:", "C:a", "C:a\\b", "..\\a", "\\\\server\\share\\a",
                     "//server/share", "\\\\.\\C:\\a", "\\\\?\\UNC\\server\\share", "\\\\?\\unc\\s\\s",
                     "\\\\?\\\\\\server\\share", "1:\\a", ":\\a", "\u017f:\\a", "\xe9:\\a", "\uff23:\\a", "C:\\..",
                     "C:\\a\\..", "C:\\a\\..\\b", None, b"C:\\a", 7):
            with self.subTest(path=ascii(path)):
                self.assertEqual(normalized(path), REFUSED)

    def test_equal_spellings_reach_one_canonical_path(self):
        for path, want in (("c:/a//./b/", "C:\\a\\b"), ("C:\\a\\\\b\\.\\", "C:\\a\\b"), ("z:\\", "Z:\\"),
                           ("C:/./", "C:\\"), ("//?/c:/a/b", "\\\\?\\C:\\a\\b"), ("\\\\?\\c:\\", "\\\\?\\C:\\"),
                           ("C:\\MiXed\\\xe9", "C:\\MiXed\\\xe9")):
            with self.subTest(path=ascii(path)):
                self.assertEqual(normalized(path), ("ok", want))
                self.assertEqual(normalized(want), ("ok", want))

    def test_the_walk_order_agrees_with_the_split_root(self):
        self.assertEqual(paths.chain("C:\\a\\b c"), ["C:\\", "C:\\a", "C:\\a\\b c"])
        self.assertEqual(paths.chain("\\\\?\\C:\\a\\b"), ["\\\\?\\C:\\", "\\\\?\\C:\\a", "\\\\?\\C:\\a\\b"])
        self.assertEqual(paths.split_root("\\\\?\\C:\\a\\b"), ("\\\\?\\C:\\", ["a", "b"]))
        for path in ("C:\\", "\\\\?\\C:\\", "C:\\a", "\\\\?\\C:\\a\\b\\c"):
            root, below = paths.split_root(path)
            with self.subTest(path=path):
                prefixes = [root + "\\".join(below[:end]) for end in range(len(below) + 1)]
                self.assertEqual(paths.chain(path), prefixes)

    def test_the_path_rules_never_consult_the_host(self):
        class NoHost:
            def __getattr__(self, attribute):
                raise AssertionError("the lexical rules read os." + attribute)

        with mock.patch.object(paths, "os", NoHost()):
            self.assertEqual(normalized("c:/Users/me"), ("ok", "C:\\Users\\me"))
            self.assertEqual(normalized("/home/me"), REFUSED)
            self.assertIs(paths.is_device_name("nul.txt"), True)
            self.assertEqual(paths.chain("C:\\a"), ["C:\\", "C:\\a"])

    def test_the_native_backend_is_chosen_by_host_name_only(self):
        native, given = object(), object()
        stub = types.SimpleNamespace(Api=lambda: native)
        with mock.patch.object(win32_package, "_api", stub, create=True):
            for host, want in (("posix", ("Win32Refused", "platform_unsupported")), ("nt", ("ok", native))):
                with self.subTest(host=host), mock.patch.object(paths, "os", types.SimpleNamespace(name=host)):
                    self.assertEqual(outcome(paths.backend), want)
                    self.assertEqual(outcome(paths.backend, given), ("ok", given))


class MemoryPipes:
    """Stands in for ``os`` in the guards module: two pipe ends, held in memory and counted."""

    def __init__(self, reply=b"{}\n", short=0):
        self.reply, self.short = reply, short
        self.written, self.open, self.closed = [], [], []

    def dup(self, fd):
        self.open.append(fd + 100)
        return fd + 100

    def close(self, fd):
        self.closed.append(fd)
        if fd in self.open:
            self.open.remove(fd)

    def write(self, fd, data):
        self.written.append((fd, bytes(data)))
        return len(data) - self.short

    def fdopen(self, fd, mode, closefd):
        if (fd, mode, closefd) != (108, "rb", False):
            raise AssertionError((fd, mode, closefd))
        return io.BytesIO(self.reply)


class LpacWireTests(unittest.TestCase):
    def dispatch(self, argv, **pipes):
        """The outcome of one dispatch; whatever happens, both duplicates are closed and the originals are not."""
        backend = object.__new__(guards.Win32LpacBackendBase)
        backend._lock, backend._workers = threading.Lock(), {5: (6, 7, 8)}
        fake = MemoryPipes(**pipes)
        with mock.patch.object(guards, "os", fake):
            result = outcome(backend.dispatch, types.SimpleNamespace(worker_handle=5), argv)
        self.assertEqual(fake.open, [])
        self.assertIn(sorted(fake.closed), ([], [107, 108]))
        return result, fake.written

    def test_a_number_out_of_float_range_never_reaches_the_worker(self):
        for text in ("1e999", "-1e999", "[1e400]", '{"n": 1e999}', "NaN", "Infinity"):
            with self.subTest(text=text):
                self.assertEqual(self.dispatch(["run", json.loads(text)]), (("ValueError", None), []))
        largest = json.loads("1.7976931348623157e308")
        self.assertEqual(self.dispatch([largest, 5e-324]),
                         (("ok", {}), [(107, b'{"argv": [1.7976931348623157e+308, 5e-324]}\n')]))

    def test_a_request_is_one_ascii_line_even_with_lone_surrogates(self):
        argv = ["\ud800", "\udfff", "a\nb\r", "\u2028", "\xe9"]
        result, written = self.dispatch(argv, reply=b'{"out": "\\ud800"}\n')
        self.assertEqual(result, ("ok", {"out": "\ud800"}))
        self.assertEqual(written, [(107, b'{"argv": ["\\ud800", "\\udfff", "a\\nb\\r", "\\u2028", "\\u00e9"]}\n')])
        self.assertEqual(json.loads(written[0][1]), {"argv": argv})

    def test_an_oversized_or_short_request_quarantines_the_slot(self):
        room = 65536 - len(b'{"argv": [""]}\n')
        result, written = self.dispatch(["x" * room])
        self.assertEqual((result, [len(data) for _, data in written]), (("ok", {}), [65536]))
        self.assertEqual(self.dispatch(["x" * (room + 1)]), (QUARANTINED, []))
        self.assertEqual(self.dispatch(["x"], short=1)[0], QUARANTINED)

    def test_a_reply_is_one_bounded_and_terminated_line(self):
        def padded(size):
            return b'"' + b"y" * (size - 3) + b'"\n'

        self.assertEqual(self.dispatch(["x"], reply=padded(65536))[0], ("ok", "y" * 65533))
        for label, reply in (("over", padded(65537)), ("unterminated", b"{}"), ("closed", b"")):
            with self.subTest(label=label):
                self.assertEqual(self.dispatch(["x"], reply=reply)[0], QUARANTINED)
        self.assertEqual(self.dispatch(["x"], reply=b"1\n2\n")[0], ("ok", 1))

    def test_the_worker_must_be_an_absolute_windows_path_on_every_host(self):
        backend = object.__new__(guards.Win32LpacBackendBase)
        for argv in ((), ("",), ("worker.exe",), ("C:worker.exe",), ("\\worker.exe",), ("/usr/bin/worker",),
                     (b"C:\\worker.exe",)):
            backend._argv = argv
            with self.subTest(argv=argv), mock.patch.object(guards, "os", MemoryPipes()):
                self.assertEqual(outcome(backend.launch, None, {}, 0), ("LpacRefused", "E_LPAC_PLATFORM"))

    def test_window_station_names_are_bounded_and_never_merge_two_containers(self):
        def station(container, given=None):
            slot = types.SimpleNamespace(appcontainer_name=container, slot_id=3, winsta_name=given)
            return outcome(guards._window_station_name, slot)

        self.assertEqual(station("local", "w" * 240), ("ok", "w" * 240))
        for bad in ("w" * 241, "a\\b", "a/b", "a\x1fb", "a\x00", " ", "", 3):
            with self.subTest(bad=ascii(bad)[:20]):
                self.assertEqual(station("local", bad), ("ValueError", None))
        for container in ("local", "caf\xe9", "cafe"):
            tag = hashlib.sha256(container.encode("utf-8")).hexdigest()[:16]
            self.assertEqual(station(container), ("ok", "csl-ws-" + tag + "-3"))
        for unit in LONE:  # no UTF-8 form: refused, not replaced by a mark that other names share
            self.assertEqual(station("local" + unit)[0], "UnicodeEncodeError")


class RivalFirstLock:
    """A branch lock whose first waiter loses: the rival runs to its end before the lock is granted."""

    def __init__(self, rival):
        self.real, self.rival = threading.Lock(), rival

    def __enter__(self):
        rival, self.rival = self.rival, None
        if rival is not None:
            rival()
        self.real.acquire()

    def __exit__(self, *exc):
        self.real.release()


def mount_of(files):
    return overlay.Mount(capture.snapshot_from_files(files))


def contents(branch):
    """Every visible name and its bytes; a value that is no blob is shown as it is."""
    return {name: getattr(blob, "data", blob) for name, blob in branch.view().items()}


class OverlayCommitTests(unittest.TestCase):
    BASE = {"/README.md": b"r", "/src/a.py": b"a", "/src/b.py": b"b"}

    def setUp(self):
        self.mount = mount_of(self.BASE)
        self.main = self.mount.main

    def assert_refused_whole(self, changes, want):
        """The batch is refused with ``want`` and leaves the head object and the blob table as they were."""
        before, blobs = self.main.head, len(self.mount._blobs)
        with self.subTest(changes=ascii(changes)[:80]):
            self.assertEqual(outcome(self.main.commit, changes, before.generation), want)
            self.assertIs(self.main.head, before)
            self.assertEqual(len(self.mount._blobs), blobs)

    def test_one_refused_change_lands_none_of_the_batch(self):
        good = {"/README.md": None, "/a": b"1", "/b": b"2"}
        for name, want in (("/src", ("VfsError", "is_a_directory")), ("/src/a.py/x", ("VfsError", "not_a_directory")),
                           ("/a/x", ("VfsError", "not_a_directory")), ("/srC/z", ("NameRefused", "case_conflict"))):
            self.assert_refused_whole({**good, name: b"3"}, want)
        self.assert_refused_whole({**good, "/missing": None}, ("VfsError", "not_found"))
        self.assertEqual(contents(self.main), self.BASE)
        self.assertEqual(outcome(self.main.commit, good, 0), ("ok", 1))
        self.assertEqual(contents(self.main), {"/a": b"1", "/b": b"2", "/src/a.py": b"a", "/src/b.py": b"b"})

    def test_no_reader_sees_a_batch_half_landed(self):
        before, seen, intern = self.main.head, [], self.mount.intern

        def watched(data):
            seen.append(self.main.head)
            return intern(data)

        with mock.patch.object(self.mount, "intern", watched):
            self.assertEqual(outcome(self.main.commit, {"/a": b"1", "/b": b"2", "/c": b"3"}, 0), ("ok", 1))
        self.assertEqual([head is before for head in seen], [True, True, True])
        self.assertEqual(self.main.generation, 1)

    def test_only_the_exact_generation_commits(self):
        for generation in range(3):
            self.assertEqual(outcome(self.main.commit, {"/n": b"%d" % generation}, generation), ("ok", generation + 1))
        head = self.main.head
        for expected in (0, 2, 4, 99):
            with self.subTest(expected=expected):
                with self.assertRaises(overlay.StaleGeneration) as caught:
                    self.main.commit({"/n": b"late"}, expected)
                self.assertEqual((caught.exception.expected, caught.exception.actual), (expected, 3))
                self.assertIs(self.main.head, head)
        for expected in (-1, 3.0, "3", None):
            with self.subTest(expected=expected):
                self.assertEqual(outcome(self.main.commit, {"/n": b"x"}, expected), ("VfsError", "bad_generation"))
        fresh = mount_of({}).main
        self.assertEqual(outcome(fresh.commit, {"/n": b"x"}, False), ("VfsError", "bad_generation"))

    def test_a_rival_that_wins_the_lock_makes_the_waiter_stale(self):
        won = []
        self.main._lock = RivalFirstLock(lambda: won.append(self.main.commit({"/n": b"rival"}, 0)))
        self.assertEqual(outcome(self.main.commit, {"/n": b"waiter", "/m": b"waiter"}, 0),
                         ("StaleGeneration", "stale_generation"))
        self.assertEqual(won, [1])
        self.assertEqual(contents(self.main), {**self.BASE, "/n": b"rival"})
        self.assertEqual(self.main.generation, 1)

    def test_an_interrupted_commit_keeps_the_head_and_frees_the_lock(self):
        before, intern, calls = self.main.head, self.mount.intern, []

        def interrupted(data):
            calls.append(data)
            if len(calls) == 2:
                raise Stop
            return intern(data)

        with mock.patch.object(self.mount, "intern", interrupted):
            self.assertEqual(outcome(self.main.commit, {"/a": b"1", "/b": b"2", "/c": b"3"}, 0), ("Stop", None))
        self.assertIs(self.main.head, before)
        self.assertFalse(self.main._lock.locked())
        self.assertEqual(outcome(self.main.commit, {"/c": b"3"}, 0), ("ok", 1))

    def test_a_case_conflict_is_found_in_the_base_and_in_the_overlay(self):
        conflict = ("NameRefused", "case_conflict")
        self.assertEqual(outcome(self.main.commit, {"/New/f.txt": b"n"}, 0), ("ok", 1))
        for name in ("/readme.md", "/SRC/c.py", "/src/A.py", "/NEW/g.txt", "/New/F.txt", "/new"):
            self.assert_refused_whole({name: b"x"}, conflict)
        self.assert_refused_whole({"/One/a": b"1", "/one/b": b"2"}, conflict)
        renamed = {"/README.md": None, "/readme.md": b"low", "/New/f.txt": None}
        self.assertEqual(outcome(self.main.commit, renamed, 1), ("ok", 2))
        self.assertEqual(outcome(self.main.commit, {"/NEW/g.txt": b"g"}, 2), ("ok", 3))
        self.assert_refused_whole({"/README.md": b"x"}, conflict)

    def test_a_name_must_already_be_canonical(self):
        self.assert_refused_whole({"/": b"x"}, ("VfsError", "is_a_directory"))
        cases = [("/a:s", "colon"), ("/a::$DATA", "ads_stream"), ("/a.", "trailing"), ("/a ", "trailing"),
                 ("/a/../b", "traversal"), ("/./a", "traversal"), ("/a//b", "empty_component"),
                 ("/a/", "empty_component"), ("a", "relative"), ("C:/a", "relative"), ("/a\\b", "backslash"),
                 ("//s/a", "unc"), ("/a\x00", "control")]
        cases += [("/d/" + device.lower() + ".txt", "device") for device in DEVICES]
        cases += [("/a" + unit, "control") for unit in LONE]
        for name, code in cases:
            self.assert_refused_whole({"/ok": b"1", name: b"x"}, ("NameRefused", code))
            self.assert_refused_whole({name: None}, ("NameRefused", code))

    def test_a_malformed_batch_is_refused_before_it_lands(self):
        bad = ("VfsError", "bad_change")
        for changes in ([("/a", b"1"), ["/b", b"2"]], [("/a", b"1", 0)], {"/a": "text"}, {"/a": 1}, {"/a": [65]}):
            self.assert_refused_whole(changes, bad)
        for second in (b"2", None):
            self.assert_refused_whole([("/a", b"1"), ("/a", second)], ("VfsError", "duplicate_change"))
        source = bytearray(b"kept")
        self.assertEqual(outcome(self.main.commit, [("/a", source), ("/b", memoryview(b"view"))], 0), ("ok", 1))
        source[:] = b"lost"
        self.assertEqual(contents(self.main), {**self.BASE, "/a": b"kept", "/b": b"view"})

    def test_a_listing_stops_at_the_directory_and_not_at_its_prefix(self):
        siblings = {"/d-x": b"1", "/d.txt": b"2", "/d0": b"3", "/dd/f": b"4", "/c": b"5"}
        for files, late in (({**siblings, "/d/f": b"6"}, {}), (siblings, {"/d/f": b"6"}), ({"/d/f": b"6"}, siblings)):
            branch = mount_of(files).main
            self.assertEqual(outcome(branch.commit, late, 0), ("ok", 1))
            with self.subTest(files=sorted(files)):
                self.assertEqual([name for name, _ in branch.view().iter_files("/d")], ["/d/f"])
                self.assertEqual(outcome(branch.commit, {"/d/f": None}, 1), ("ok", 2))
                self.assertIs(branch.view().kind("/d"), None)
                self.assertEqual(outcome(branch.commit, {"/d": b"file"}, 2), ("ok", 3))

    def test_a_long_history_equals_a_plain_dictionary(self):
        chance = random.Random(238)
        pool = ["/%s/%02d" % (folder, n) for folder in ("a", "a-b", "a0", "b") for n in range(16)]
        model = {name: b"base" for name in pool[::3]}
        branch, kept = mount_of(model).main, []
        for generation in range(150):
            batch = {}
            for name in chance.sample(pool, 3):
                batch[name] = None if name in model and chance.random() < 0.5 else b"%d" % generation
            if generation % 30 == 0:
                kept.append((branch.view(), dict(model)))
            self.assertEqual(outcome(branch.commit, batch, generation), ("ok", generation + 1))
            model = {name: data for name, data in {**model, **batch}.items() if data is not None}
            view = branch.view()
            self.assertEqual([(name, blob.data) for name, blob in view.items()], sorted(model.items()))
            self.assertEqual([view.lookup(name) is not None for name in pool], [name in model for name in pool])
        self.assertEqual(branch.view().tree_digest(), capture.snapshot_from_files(model).tree_digest)
        for view, then in kept:  # a view taken earlier still shows its own moment
            self.assertEqual({name: blob.data for name, blob in view.items()}, then)


class BranchTests(unittest.TestCase):
    def setUp(self):
        self.mount = mount_of({"/f": b"base"})
        self.main = self.mount.main

    def test_ids_are_dense_and_name_one_branch_each(self):
        first = self.main.fork()
        second = first.fork()
        third = self.mount.fork(self.main)
        self.assertEqual([(b.id, b.parent) for b in (self.main, first, second, third)],
                         [(0, None), (1, 0), (2, 1), (3, 0)])
        for branch in (self.main, first, second, third):
            self.assertIs(self.mount.branch(branch.id), branch)
        for unknown in (4, -1, None, "1"):
            with self.subTest(unknown=unknown):
                self.assertEqual(outcome(self.mount.branch, unknown), ("VfsError", "bad_branch"))
        self.assertEqual(mount_of({}).main.fork().id, 1)

    def test_a_fork_starts_at_zero_and_shares_no_later_commit(self):
        self.main.commit({"/f": b"parent"}, 0)
        child = self.main.fork()
        self.assertEqual((child.generation, contents(child)), (0, {"/f": b"parent"}))
        self.assertEqual(outcome(child.commit, {"/f": b"child"}, 0), ("ok", 1))
        self.assertEqual(outcome(self.main.commit, {"/g": b"later"}, 1), ("ok", 2))
        self.assertEqual(contents(self.main), {"/f": b"parent", "/g": b"later"})
        self.assertEqual(contents(child), {"/f": b"child"})

    def test_a_branch_of_another_mount_is_refused(self):
        other = mount_of({"/f": b"base"})
        for parent in (other.main, None, 0):
            with self.subTest(parent=repr(parent)):
                self.assertEqual(outcome(self.mount.fork, parent), ("VfsError", "bad_branch"))
                self.assertEqual(outcome(self.mount.fork_head, parent, self.main.head), ("VfsError", "bad_branch"))
        self.assertEqual(outcome(self.mount.fork_head, self.main, None), ("VfsError", "bad_branch"))
        self.assertEqual(self.main.fork().id, 1)

    def test_a_discarded_fork_leaves_no_branch_and_its_id_is_not_reused(self):
        head = self.main.head

        def interrupted(data):
            raise Stop

        refused = outcome(self.mount._fork_with_changes, self.main, head, {"/a": b"1", "/f/x": b"2"})
        self.assertEqual(refused, ("VfsError", "not_a_directory"))
        with mock.patch.object(self.mount, "intern", interrupted):
            stopped = outcome(self.mount._fork_with_changes, self.main, head, {"/a": b"1"})
        self.assertEqual(stopped, ("Stop", None))
        for gone in (1, 2):
            self.assertEqual(outcome(self.mount.branch, gone), ("VfsError", "bad_branch"))
        self.assertIs(self.main.head, head)
        kept = self.mount._fork_with_changes(self.main, head, {"/a": b"1"})
        self.assertEqual((kept.id, kept.parent, kept.generation), (3, 0, 1))
        self.assertIs(self.mount.branch(3), kept)
        self.assertEqual(contents(self.main), {"/f": b"base"})


if __name__ == "__main__":
    unittest.main()
