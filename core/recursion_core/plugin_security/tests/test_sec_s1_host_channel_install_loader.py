"""Security closure S1-W3: the host channel, the install profile's walk, the stores' path and the loader's caches.

* a small value that holds one container many times is refused by its size before it is written as JSON;
* ``HostEnd.answers`` is a copy made under the end's lock, and ``take_answer`` hands an answer over once;
* the installer's walk judges a folder before ``..`` leaves it, a link's owner and the number of links;
* a store's own folder is not named ``.`` or ``..``, so a link cannot stand for it;
* the loader's caches are keyed by SHA-256, never by the artifact or the manifest itself.

The walk's rules are about POSIX owners and mode bits, so those tests give the walk a file system of their
own (``FakeTree``) and run on every system; ``RealFolderTests`` holds the same rules against real folders.
"""

from __future__ import annotations

import ast
import errno
import hashlib
import json
import os
import posixpath
import stat
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from unittest import mock

from recursion_core.plugin_security import host_channel as hc, install, loader, stores
from recursion_core.plugin_security.errors import Refused

POSIX_USER = os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0
MESSAGE = {"type": "call", "id": 7, "name": "registry", "args": {}}


def dag(levels, leaf=None, make=lambda inner: [inner, inner]):
    value = ["a" * 64] if leaf is None else leaf
    for _ in range(levels):
        value = make(value)
    return value


class Items(dict):
    """A dict subclass: ``_exact_copy`` leaves it to ``_plain_copy``."""


class Halves(list):
    """A list subclass: ``_exact_copy`` leaves it to ``_plain_copy``."""


class SharedValueTests(unittest.TestCase):
    """A value is held to ``MAX_FRAME_BYTES`` before the JSON writer makes one byte of it."""

    def never_written(self):
        """The writer fails the test when it is handed a value: a red run stops here, not at 2 GiB."""
        real = json.dumps

        def dumps(value, *args, **kwargs):
            if type(value) in (list, dict) and value and "type" not in value:
                raise AssertionError("the JSON writer was handed the value")
            return real(value, *args, **kwargs)
        return mock.patch.object(hc.json, "dumps", side_effect=dumps)

    def test_a_shared_value_is_refused_by_its_size_before_it_is_written(self):
        text, number = "b" * 4096, 1 << 14000
        bombs = {
            "lists": dag(24), "lists, 25 levels": dag(25), "200 levels": dag(200),
            "tuples": dag(24, make=lambda inner: (inner, inner)),
            "dicts": dag(24, make=lambda inner: {"l": inner, "r": inner}),
            "empty leaves": dag(24, leaf=[]),
            "a list subclass": dag(24, make=lambda inner: Halves((inner, inner))),
            "a dict subclass": dag(24, make=lambda inner: Items(l=inner, r=inner)),
            "deeper than the exact copy": dag(24, leaf=dag(400, make=lambda inner: [inner])),
            "one long text many times": [text] * 1000,
            "one long whole number many times": [number] * 1000,
            "one long key many times": [{text: 1}] * 1000,
        }
        for name, bomb in bombs.items():
            with self.subTest(bomb=name), self.never_written():
                start = time.thread_time()  # this thread's own work: a busy machine cannot turn it red
                answer = hc.answer_call(MESSAGE, {"registry": lambda bomb=bomb: bomb})
                took = time.thread_time() - start
                self.assertEqual((answer["type"], answer["id"], answer["code"]), ("refusal", 7, "call_failed"))
                self.assertIn("MAX_FRAME_BYTES", answer["detail"])
                self.assertIn("too large to send", answer["detail"])
                self.assertLess(took, 0.2)

    def test_the_refusal_holds_little_memory(self):
        bomb = dag(25)
        with self.never_written():
            tracemalloc.start()
            try:
                hc.answer_call(MESSAGE, {"registry": lambda: bomb})
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        self.assertLess(peak, 1 << 20)

    def test_a_call_the_host_sends_is_held_to_the_same_size_and_keeps_nothing(self):
        host = hc.HostEnd({})
        with self.never_written():
            with self.assertRaises(ValueError) as caught:
                host.call("operator", {"command": dag(24)})
        self.assertIn("call: the message is larger than a frame holds", str(caught.exception))
        self.assertIn("MAX_FRAME_BYTES", str(caught.exception))
        self.assertEqual((host._next_id, host._open, host.answers), (0, set(), {}))

    def test_what_cannot_be_written_is_still_named_before_the_size(self):
        for bomb in (dag(24), dag(24, make=lambda inner: {"l": inner, "r": inner})):
            for value in ([bomb, object()], [object(), bomb], {"dag": bomb, "bad": object()}):
                self.assertEqual(hc._as_json(value), ("object", b""))
        loop = [dag(24)]
        loop.append(loop)
        self.assertEqual(hc._as_json(loop), (hc._HOLDS_ITSELF, b""))

    def test_a_value_that_fits_is_written_as_before_up_to_the_last_byte(self):
        for value in (dag(10), dag(10, make=lambda inner: {"l": inner, "r": inner}), [], {}, [[], {}], "", None, -0.0,
                      [True, False, None, 0, -1, 9, 10, 1 << 64, 1.5, 1e300], {"": {"k": [chr(0xE9), chr(0x1F600)]}},
                      Items({1: "a", "1": "b"})):
            with self.subTest(value=str(value)[:40]):
                want = json.dumps(value if type(value) is not Items else {"1": "b"}, separators=(",", ":"),
                                  ensure_ascii=False).encode("utf-8")
                self.assertEqual(hc._as_json(value), (None, want))
        # Keys that are one key once written: each is met, one is written, so only the one may be counted.
        half = "k" * (hc.MAX_FRAME_BYTES // 2 - 100)
        twice = Items()
        twice[type("Text", (str,), {"__hash__": lambda self: 1, "__eq__": lambda self, other: self is other})(half)] = 1
        twice[half] = 2
        self.assertEqual(len(twice), 2)
        self.assertEqual(hc.answer_call(MESSAGE, {"registry": lambda: twice})["value"], {half: 2})
        room = hc.MAX_FRAME_BYTES - (len(hc.encode({"type": "result", "id": 7, "value": []})) - 4)
        ones = [1] * (room // 2)  # each is a digit and a comma, but for the last one's comma
        full = ones + [1] if room % 2 else ones[:-1] + [10]
        answer = hc.answer_call(MESSAGE, {"registry": lambda: full})
        self.assertEqual((answer["type"], len(hc.encode(answer)) - 4), ("result", hc.MAX_FRAME_BYTES))
        self.assertEqual(hc.answer_call(MESSAGE, {"registry": lambda: full[:-1] + [100]})["code"], "call_failed")


def past_the_writer(make, least=0):
    """0 inside ``make`` at least ``least`` times, and more than the JSON writer follows here. How many that is differs
    with the interpreter and the thread's stack, so it is found; the end writes from deeper, so it has no more room."""
    value, levels, depth = 0, 0, 4096
    while True:
        for _ in range(depth - levels):
            value = make(value)
        levels = depth
        try:
            json.dumps(value)
        except RecursionError:
            if levels >= least:
                return value
        depth = max(depth * 2, least)


class NestedAndTooLargeTests(unittest.TestCase):
    """A value both nested too deep and too large is named for its nesting, as it is when it is only that; one that is
    only too large is named for its size, however its containers are shared."""

    KINDS = {"list": (lambda inner: [inner], 2), "dict": (lambda inner: {"a": inner}, 6)}  # and its bytes a level

    def detail(self, value):
        answer = hc.answer_call(MESSAGE, {"registry": lambda: value})
        self.assertEqual((answer["type"], answer["id"], answer["code"]), ("refusal", 7, "call_failed"))
        return answer["detail"]

    def only_what_fits_is_written(self):
        """The writer fails the test when it is handed what takes more than a frame, before it writes any of it."""
        real = json.dumps

        def dumps(value, *args, **kwargs):
            if hc._passes(value, hc.MAX_FRAME_BYTES):
                raise AssertionError("the JSON writer was handed a value larger than a frame")
            return real(value, *args, **kwargs)
        return mock.patch.object(hc.json, "dumps", side_effect=dumps)

    def test_a_value_nested_too_deep_is_named_so_however_large_it_is(self):
        text = "b" * (hc.MAX_FRAME_BYTES + 1)
        for kind, (make, size) in self.KINDS.items():
            deep = past_the_writer(make)
            values = {
                "its nesting alone is larger than a frame": past_the_writer(make, hc.MAX_FRAME_BYTES // size + 1),
                "a long text beside it": [text, deep, text],
                "a long text under a key beside it": {"text": text, "deep": deep},
                "a shared value above it": dag(25, leaf=deep),
                "a shared value beside it": [dag(25), deep, dag(25)],
            }
            for name, value in values.items():
                with self.subTest(kind=kind, value=name):
                    self.assertTrue(hc._passes(hc._plain_copy(value)[1], hc.MAX_FRAME_BYTES))  # it is too large too
                    detail = self.detail(value)
                    self.assertTrue(detail.startswith("a value nested too deep"), detail[:120])
                    self.assertNotIn("MAX_FRAME_BYTES", detail)

    def test_a_call_the_host_sends_names_the_nesting_too_and_keeps_nothing(self):
        host = hc.HostEnd({})
        deep = past_the_writer(lambda inner: [inner])
        with self.assertRaises(ValueError) as caught:
            host.call("operator", {"command": ["b" * (hc.MAX_FRAME_BYTES + 1), deep]})
        self.assertIn("a value nested too deep", str(caught.exception))
        self.assertEqual((host._next_id, host._open, host.answers), (0, set(), {}))

    def test_a_large_value_the_writer_could_follow_is_named_by_its_size_in_little_time_and_memory(self):
        bombs = {"25 levels": dag(25), "400 lists below": dag(24, leaf=dag(400, make=lambda inner: [inner]))}
        for kind, (make, _) in self.KINDS.items():
            bombs[f"below 600 of a {kind}"] = dag(600, leaf=dag(25), make=make)
            bombs[f"above 600 of a {kind}"] = dag(25, leaf=dag(600, make=make))
        for name, bomb in bombs.items():
            with self.subTest(bomb=name), self.only_what_fits_is_written():
                start = time.thread_time()
                detail = self.detail(bomb)
                took = time.thread_time() - start
                self.assertIn("MAX_FRAME_BYTES", detail)
                self.assertNotIn("nested too deep", detail)
                self.assertLess(took, 0.2)
                tracemalloc.start()
                try:
                    self.detail(bomb)
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                self.assertLess(peak, 1 << 20)


class AnswersTests(unittest.TestCase):
    """The answers a program above the end reads are a copy; each answer is handed over once."""

    def settled(self, host, value=1):
        id_ = host.call("registry")["id"]
        self.assertIsNone(host.receive({"type": "result", "id": id_, "value": value}))
        return id_

    def test_answers_is_a_copy_and_take_answer_hands_each_over_once(self):
        host = hc.HostEnd({})
        first, second = self.settled(host, "a"), self.settled(host, "b")
        host.answers.clear()
        self.assertEqual(sorted(host.answers), [first, second])
        kept = host.answers[first]
        self.assertIs(host.take_answer(first), kept)
        self.assertIsNone(host.take_answer(first))
        self.assertEqual(sorted(host.answers), [second])
        # A taken id is not open again: a second result for it is refused and kept nowhere.
        self.assertEqual(host.receive({"type": "result", "id": first, "value": 1})["code"], "message_invalid")
        self.assertEqual(sorted(host.answers), [second])
        still_open = host.call("registry")["id"]
        self.assertIsNone(host.take_answer(still_open))
        self.assertEqual(host._open, {still_open})
        host.receive({"type": "bye", "reason": ""})
        self.assertEqual(host.take_answer(second)["value"], "b")  # what came before the bye can still be taken

    def test_an_id_that_is_no_id_takes_nothing_and_runs_no_code_of_its_own(self):
        class Loud(int):
            def __hash__(self):
                raise AssertionError("the id's own hash ran")

            def __eq__(self, other):
                raise AssertionError("the id's own comparison ran")
        host = hc.HostEnd({})
        self.settled(host)
        for odd in (Loud(0), False, 0.0, "0", None, [], -1, hc.MAX_ID + 1):
            self.assertIsNone(host.take_answer(odd))
        self.assertEqual(len(host.answers), 1)

    def test_both_run_under_the_ends_lock_and_do_only_their_one_step_there(self):
        # LockWalkTests in test_host_channel.py walks the sections that take a caller's message; this holds these two.
        tree = ast.parse(Path(hc.__file__).read_text(encoding="utf-8"))
        want = {"answers": "return dict(self._answers)", "take_answer": "return self._answers.pop(id_, None)"}
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef) and fn.name in want:
                body = [ast.unparse(node) for node in fn.body if not isinstance(node, ast.Expr)]
                self.assertEqual(body[-2:], ["lock = self._lock", "with lock:\n    " + want.pop(fn.name)])
        self.assertEqual(want, {})
        host = hc.HostEnd({})
        id_ = self.settled(host)
        for read in (lambda: host.answers, lambda: host.take_answer(id_)):
            done = threading.Event()
            reader = threading.Thread(target=lambda: (read(), done.set()), daemon=True)
            with host._lock:
                reader.start()
                self.assertFalse(done.wait(0.05), "a read did not wait for the end's lock")
            self.assertTrue(done.wait(30))

    def test_reading_while_another_thread_receives_never_fails_and_every_answer_is_taken_once(self):
        count, writers = 1500, 3
        host = hc.HostEnd({})
        written = hc._frame_of({"type": "call", "id": hc.MAX_ID, "name": "registry", "args": {}})
        with mock.patch.object(hc, "_frame_of", return_value=written):
            ids = [host.call("registry")["id"] for _ in range(count * writers)]
        taken, errors_, running = [[], []], [], threading.Event()
        interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        self.addCleanup(sys.setswitchinterval, interval)

        def guard(work, *args):
            try:
                work(*args)
            except BaseException as exc:  # noqa: BLE001 - reported below
                errors_.append(exc)

        def write(part):
            for id_ in ids[part::writers]:
                host.receive({"type": "result", "id": id_, "value": id_})

        def read():
            while not running.is_set():
                for pairs in (host.answers.items(), list(host.answers.items())):  # a live dict fails the first
                    for id_, answer in pairs:
                        if answer["value"] != id_:
                            raise AssertionError("an answer under another id")

        def take(slot):
            while not running.is_set() or host.answers:
                for id_ in host.answers:
                    if (answer := host.take_answer(id_)) is not None:
                        taken[slot].append(answer["id"])
        writing = [threading.Thread(target=guard, args=(write, part)) for part in range(writers)]
        reading = [threading.Thread(target=guard, args=(read,)) for _ in range(2)]
        reading += [threading.Thread(target=guard, args=(take, slot)) for slot in range(2)]
        for thread in reading + writing:
            thread.start()
        for thread in writing:
            thread.join()
        running.set()
        for thread in reading:
            thread.join()
        self.assertEqual(errors_, [])
        self.assertEqual(sorted(taken[0] + taken[1]), ids)
        self.assertEqual((host.answers, host._open), ({}, set()))


class FakeTree:
    """A POSIX file system of folders and links, in place of the installer's ``os``, for the walk alone."""

    UID = 1000

    def __init__(self, entries):
        self.entries = {"/": (stat.S_IFDIR | 0o755, 0, None), **entries}
        self.path = SimpleNamespace(join=posixpath.join, lexists=lambda path: str(path) in self.entries)

    fspath = staticmethod(str)
    strerror = staticmethod(os.strerror)

    def geteuid(self):
        return self.UID

    def lstat(self, path):
        if (found := self.entries.get(str(path))) is None:
            raise FileNotFoundError(errno.ENOENT, "no entry", str(path))
        return SimpleNamespace(st_mode=found[0], st_uid=found[1], st_dev=1, st_ino=list(self.entries).index(str(path)))

    def readlink(self, path):
        return self.entries[str(path)][2]


def folder(mode=0o755, uid=FakeTree.UID):
    return stat.S_IFDIR | mode, uid, None


def link(target, uid=FakeTree.UID):
    return stat.S_IFLNK | 0o777, uid, target


class DirectoryWayTests(unittest.TestCase):
    """``_require_directory_way`` over a tree of its own, the same on every system."""

    def walk(self, path, entries, **kwargs):
        with mock.patch.object(install, "os", FakeTree(entries)), mock.patch.object(install, "Path", PurePosixPath):
            found, missing = install._require_directory_way(PurePosixPath(path), **kwargs)
        return str(found), missing

    def refused(self, words, path, entries, **kwargs):
        with self.assertRaises(install.InstallRefused) as caught:
            self.walk(path, entries, **kwargs)
        self.assertEqual(caught.exception.code, "plugin_directory_untrusted")
        self.assertIn(words, caught.exception.detail)

    def test_a_folder_is_judged_before_dot_dot_leaves_it(self):
        tree = {"/home": folder(uid=0), "/home/me": folder(0o700), "/home/me/cfg": folder(0o700)}
        for name, entry, words in (
                ("world", folder(0o777), "writable by group or world"), ("group", folder(0o775), "writable by group"),
                ("sticky", folder(0o1777, 0), "writable by group or world"), ("other", folder(uid=2000), "another user")):
            for absent_ok in (False, True):
                with self.subTest(folder=name, absent_ok=absent_ok):
                    self.refused(words, f"/home/me/{name}/../cfg", {**tree, f"/home/me/{name}": entry},
                                 absent_ok=absent_ok)
                    self.refused(words, f"/home/me/{name}/..", {**tree, f"/home/me/{name}": entry})
                    self.refused(words, "/home/me/alias/cfg", {**tree, f"/home/me/{name}": entry,
                                                           "/home/me/alias": link(f"{name}/..")})
        good = {**tree, "/home/me/sub": folder(0o755)}
        self.assertEqual(self.walk("/home/me/sub/../cfg", good), ("/home/me/cfg", ()))
        self.assertEqual(self.walk("/home/me/sub/..", good), ("/home/me", ()))
        self.assertEqual(self.walk("/../home/me/cfg", good), ("/home/me/cfg", ()))

    def test_a_link_another_user_owns_is_not_followed(self):
        tree = {"/home": folder(uid=0), "/home/me": folder(0o700), "/home/me/cfg": folder(0o700)}
        self.refused("a link another user owns", "/home/alias/cfg", {**tree, "/home/alias": link("me", uid=2000)})
        for uid in (0, FakeTree.UID):
            self.assertEqual(self.walk("/home/alias/cfg", {**tree, "/home/alias": link("me", uid=uid)}),
                             ("/home/me/cfg", ()))

    def test_no_more_links_are_followed_than_the_kernel_follows(self):
        def chain(count):
            tree = {"/real": folder(0o700), "/real/cfg": folder(0o700), f"/l{count}": link("real")}
            tree.update({f"/l{n}": link(f"l{n + 1}") for n in range(1, count)})
            return tree
        self.assertEqual(self.walk("/l1/cfg", chain(40)), ("/real/cfg", ()))
        self.refused("more than 40 symbolic links", "/l1/cfg", chain(41))

    def test_the_config_checked_is_the_resolved_one_and_the_lock_is_opened_there(self):
        tree = FakeTree({"/real": folder(0o700), "/real/cfg": folder(0o700), "/alias": link("real"),
                         "/alias/cfg": folder(0o700)})  # the last: what the system itself finds through the link
        opened = []

        def refuse_open(path, *_):
            opened.append(str(path))
            raise OSError(errno.ELOOP, "a link")
        tree.open = refuse_open
        for flag in ("O_RDWR", "O_CREAT", "O_NOFOLLOW", "O_CLOEXEC"):
            setattr(tree, flag, 0)
        with mock.patch.object(install, "os", tree), mock.patch.object(install, "Path", PurePosixPath):
            self.assertEqual(install._require_config(PurePosixPath("/alias/cfg")), PurePosixPath("/real/cfg"))
            with self.assertRaises(install.InstallRefused):
                install._lock(PurePosixPath("/alias/cfg"))
        self.assertEqual(opened, ["/real/cfg/plugin-install.lock"])


class StorePathTests(unittest.TestCase):
    def test_a_store_or_folder_named_dot_is_refused_before_anything_is_looked_at(self):
        root = os.path.abspath(os.sep)
        for magic, prefix in stores.KINDS.items():
            for parts in (("link", ".", "s.db"), ("a", "..", "s.db"), (".", "s.db"), ("..", "s.db"), ("a", "."),
                          ("a", ".."), ("link", ".", ".", "s.db"), ("link", ".", "", "s.db")):
                path = root + os.sep.join(parts)
                with self.subTest(path=path, store=prefix), mock.patch.object(stores.os, "lstat") as looked:
                    for call in (stores.check_store, stores.open_store):
                        with self.assertRaises(Refused) as caught:
                            call(path, magic)
                        self.assertEqual(caught.exception.code, f"{prefix}_untrusted")
                        self.assertIn("named '.' or '..'", caught.exception.detail)
                    looked.assert_not_called()
        # Further up they are followed as the kernel does, which test_stores.py holds (``AncestorTests``).
        for parts in (("s.db",), (".hidden", "..a"), ("a", "..", "b", "s.db"), ("a", ".", "b", "s.db")):
            self.assertEqual(stores._absolute(root + os.sep.join(parts), "ledger"), root + os.sep.join(parts))


@unittest.skipUnless(POSIX_USER, "real owners and mode bits need a POSIX user that is not root; "
                                 "the same rules run on every system above")
class RealFolderTests(unittest.TestCase):
    def setUp(self):
        held = tempfile.TemporaryDirectory(prefix="s1w3-")
        self.addCleanup(held.cleanup)
        self.tmp = Path(held.name).resolve()

    def test_a_link_in_place_of_the_stores_folder_is_refused_however_it_is_written(self):
        real = self.tmp / "real"
        real.mkdir(mode=0o700)
        (real / "store.sqlite3").touch(mode=0o600)
        (self.tmp / "symlink").symlink_to(real)
        stores.check_store(f"{real}/store.sqlite3", stores.BREAKER_MAGIC)
        for middle in ("", "/", "/.", "//.", "/./.", "/.//", "/../real/."):
            with self.subTest(middle=middle), self.assertRaises(Refused) as caught:
                stores.check_store(f"{self.tmp}/symlink{middle}/store.sqlite3", stores.BREAKER_MAGIC)
            self.assertEqual(caught.exception.code, "breaker_store_untrusted")

    def test_the_walk_refuses_dot_dot_out_of_a_writable_folder_and_resolves_a_good_one(self):
        config = self.tmp / "cfg"
        config.mkdir(mode=0o700)
        loose = self.tmp / "loose"
        loose.mkdir()
        loose.chmod(0o777)
        with self.assertRaises(install.InstallRefused) as caught:
            install._require_directory_way(Path(f"{loose}/../cfg"))
        self.assertIn(str(loose), caught.exception.detail)
        loose.chmod(0o755)
        self.assertEqual(install._require_directory_way(Path(f"{loose}/../cfg")), (config, ()))
        (self.tmp / "alias").symlink_to(self.tmp)
        os.close(install._lock(self.tmp / "alias" / "cfg"))
        self.assertTrue((config / "plugin-install.lock").is_file())


class LoaderCacheTests(unittest.TestCase):
    def setUp(self):
        for name in ("_CODE_CACHE", "_MANIFEST_CACHE"):
            patch = mock.patch.object(loader, name, {})
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_caches_hold_digests_and_neither_the_artifact_nor_the_manifest(self):
        from recursion_core.plugin_security.tests.test_plugin_cli_install import _manifest
        source = b"VALUE = 1\n" + b"#" * 300_000 + b"\n"
        raw = _manifest(source, "demo.plugin", developer_key="11" * 32)
        digest = hashlib.sha256(source).hexdigest()
        plugins = [loader.PluginLoader(loader.TrustStore({}), {}, loader.ReservedEffects(), loader.CoreHealth(),
                                       SimpleNamespace(gil_enabled=lambda: False)).load(raw, None, source)
                   for _ in range(2)]
        self.assertEqual([plugin.module.VALUE for plugin in plugins], [1, 1])
        self.assertEqual(list(loader._CODE_CACHE), [("demo.plugin", digest)])
        self.assertEqual(list(loader._MANIFEST_CACHE), [hashlib.sha256(raw).digest()])
        self.assertLess(sum(len(part) for key in loader._CODE_CACHE for part in key), 128)

    def test_another_artifact_or_plugin_has_its_own_code(self):
        seen = {}
        for plugin_id, source in (("a.one", b"V = 1\n"), ("a.one", b"V = 2\n"), ("b.two", b"V = 1\n")):
            code = loader._compile_artifact(plugin_id, source, hashlib.sha256(source).hexdigest())
            self.assertIs(loader._compile_artifact(plugin_id, source, hashlib.sha256(source).hexdigest()), code)
            self.assertEqual(code.co_filename, f"<plugin {plugin_id}>")
            space = {}
            exec(code, space)
            seen[plugin_id, source] = space["V"]
        self.assertEqual(list(seen.values()), [1, 2, 1])
        self.assertEqual(len(loader._CODE_CACHE), 3)


if __name__ == "__main__":
    unittest.main()
