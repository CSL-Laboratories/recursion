"""Contracts of setup/ that hold on every host: containment, durable writes, fail-closed parsing, isolation.

Each test drives the shipped function against a temporary folder or a small fake, so the same assertions run on
Linux, on Windows and under the simulated-Windows harness with no skip. Sockets and child processes are refused.
"""

from __future__ import annotations

import errno
import os
import posixpath
import socket
import stat
import subprocess
import tempfile
import threading
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest import mock

from recursion_core.setup import _observe_paths as paths
from recursion_core.setup import adapter_posture, config_introspect, deny, doctor, import_, observe, open_guard, up
from recursion_core.setup import value_rule

# Written out here, not read from the module: a prefix dropped there must turn a test red.
PREFIXES = (
    "sk-", "sk_", "pk_", "rk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xoxa-", "xoxb-",
    "xoxp-", "xoxs-", "aiza", "hf_", "npm_", "pypi-", "eyj", "xai-", "gsk_", "r8_", "pplx-", "nvapi-", "sg.",
    "ya29.", "glsa_", "dop_v1_", "shpat_", "whsec_", "xapp-", "xoxe",
)
OLD, NEW = b'{"record": "old"}\n', b'{"record": "the new and longer one"}\n'


def info(mode: int, **extra) -> SimpleNamespace:
    return SimpleNamespace(**{"st_mode": mode, "st_uid": 7, "st_size": 1, "st_nlink": 1, "st_dev": 1, "st_ino": 1,
                              **extra})


def in_threads(count: int, work) -> list:
    """``work(index)`` on ``count`` threads released together; the results in index order, every thread joined."""
    barrier, results, raised = threading.Barrier(count), [None] * count, []

    def body(index: int) -> None:
        try:
            barrier.wait(30)
            results[index] = work(index)
        except BaseException as exc:  # noqa: BLE001 - raised again on the test's thread
            raised.append(exc)

    threads = [threading.Thread(target=body, args=(index,)) for index in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    if raised:
        raise AssertionError(f"a worker raised: {raised!r}") from raised[0]
    if any(thread.is_alive() for thread in threads):
        raise AssertionError("a worker did not finish")
    return results


class Contract(unittest.TestCase):
    """A temporary home; no socket, no child process, and no thread left behind."""

    def setUp(self) -> None:
        before = set(threading.enumerate())
        self.addCleanup(lambda: self.assertEqual(set(), set(threading.enumerate()) - before, "a thread leaked"))
        folder = tempfile.TemporaryDirectory(prefix="setup-contract-")
        self.addCleanup(folder.cleanup)
        self.home = os.path.join(os.path.realpath(folder.name), "home")
        os.mkdir(self.home, 0o700)
        refuse = AssertionError("this suite opens no socket and starts no process")
        for patch in (mock.patch.dict(os.environ, {"HOME": self.home, "USERPROFILE": self.home}),
                      mock.patch.object(socket, "socket", side_effect=refuse),
                      mock.patch.object(subprocess, "Popen", side_effect=refuse)):
            patch.start()
            self.addCleanup(patch.stop)

    def put(self, name: str, data: bytes = b"data") -> str:
        path = os.path.join(self.home, *name.split("/"))
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(data)
        os.chmod(path, 0o600)
        return path

    def get(self, path: str) -> bytes:
        with open(path, "rb") as handle:
            return handle.read()

    def outcome(self, call, *args):
        """What ``call`` returned, or the name of the ``OSError`` it raised."""
        try:
            return call(*args)
        except OSError as exc:
            return errno.errorcode.get(exc.errno, repr(exc))

    def refused(self, code: int, call, *args) -> None:
        self.assertEqual(errno.errorcode[code], self.outcome(call, *args))


class ValueRuleTests(Contract):
    def test_every_credential_prefix_is_withheld_at_the_start_and_in_a_long_part(self) -> None:
        for prefix in PREFIXES:
            with self.subTest(prefix=prefix):
                self.assertTrue(value_rule.credential_shaped(prefix.upper() + "z"))
                self.assertEqual("withheld", value_rule.name_value(prefix + "z"))
                part = prefix + "a" * (20 - len(prefix))
                self.assertTrue(value_rule.credential_shaped("host/" + part))
                self.assertFalse(value_rule.credential_shaped("host/" + part[:-1]), "a short part is a plain word")

    def test_a_random_run_is_judged_at_its_exact_bounds(self) -> None:
        pad = "zzzzzzzzz-"
        for value, expected, why in (
            (pad + "ab1cd2ef3g", True, "20 characters holding a 10 character run"),
            (pad[1:] + "ab1cd2ef3g", False, "a token of 19 characters"),
            (pad + "z-ab1cd2ef3", False, "a run of 9 characters"),
            (pad + "abcde1fghijk", False, "class runs of 4 on average"),
            (pad + "abcde1fghij", True, "class runs just under 4 on average"),
        ):
            with self.subTest(why=why):
                self.assertIs(expected, value_rule.random_shaped(value))

    def test_names_models_and_modes_keep_only_their_own_shape(self) -> None:
        self.assertEqual("n" * 64, value_rule.name_value("n" * 64))
        self.assertEqual("m" * 64, value_rule.model_value("m" * 64, []))
        for bad in ("n" * 65, "", "a b", "a\n", "a\x1b[0m", "a\x00", "caf\u00e9"):
            with self.subTest(bad=bad):
                self.assertEqual("withheld", value_rule.name_value(bad))
                self.assertEqual("withheld", value_rule.model_value(bad, []))
        self.assertEqual("withheld", value_rule.name_value("a/b"))
        self.assertEqual("vendor/m:1", value_rule.model_value("vendor/m:1", ["m:1"]))
        self.assertEqual("withheld", value_rule.model_value("vendor/m:12", ["m:12"]))
        self.assertEqual("never", value_rule.mode_value("never", value_rule.APPROVAL_WORDS))
        for bad in ("Never", "never ", "read-only"):
            self.assertEqual("unknown", value_rule.mode_value(bad, value_rule.APPROVAL_WORDS))
        nested = {"model": "top", "table": {"model": "deep"}, "list": [["item"], 3]}
        self.assertEqual(["deep", "item"], sorted(value_rule.string_values(nested, skip="model")))


class PathContainmentTests(Contract):
    def test_a_folder_is_told_from_a_link_a_junction_and_a_file(self) -> None:
        with mock.patch.object(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003, create=True):
            for given, code in ((info(stat.S_IFLNK | 0o777), errno.ELOOP),
                                (info(stat.S_IFDIR, st_reparse_tag=0xA0000003), errno.ELOOP),
                                (info(stat.S_IFREG | 0o600), errno.ENOTDIR)):
                cause = FileExistsError("first")
                with self.assertRaises(OSError) as caught:
                    paths.refuse_unless_dir("/p", given, cause=cause)
                self.assertEqual((code, "/p"), (caught.exception.errno, caught.exception.filename))
                self.assertIs(cause, caught.exception.__cause__)
            # Another reparse tag (a cloud placeholder folder) is still a folder.
            placeholder = info(stat.S_IFDIR, st_reparse_tag=0x9000001A)
            self.assertIsNone(self.outcome(paths.refuse_unless_dir, "/p", placeholder))
        for link, junction in ((True, False), (False, True), (False, False)):
            fake = SimpleNamespace(path=SimpleNamespace(islink=lambda _p, a=link: a, isdir=lambda _p: True,
                                                        isjunction=lambda _p, a=junction: a))
            self.assertIs(link or junction, paths.is_link("/p", fake))
            self.assertIs(not (link or junction), paths.real_dir("/p", fake))

    def test_a_linked_component_is_refused_below_the_base_and_only_there(self) -> None:
        def walk(path, base, links, present):
            looked = []

            def islink(name):
                looked.append(name)
                return name in links

            module = SimpleNamespace(sep="/", path=SimpleNamespace(
                abspath=posixpath.normpath, normpath=posixpath.normpath, normcase=posixpath.normcase,
                realpath=lambda name: name, relpath=lambda name, start: posixpath.relpath(name, start),
                splitdrive=posixpath.splitdrive, join=posixpath.join, islink=islink,
                lexists=lambda name: name in present))
            try:
                paths.refuse_linked_component(path, base=base, os_mod=module)
            except OSError as exc:
                self.assertEqual(errno.ELOOP, exc.errno)
                return exc.filename, looked
            return None, looked

        tree = {"/h", "/h/u", "/h/u/a", "/h/u/a/b"}
        self.assertEqual("/h/u/a", walk("/h/u/a/b", "/h/u", {"/h/u/a"}, tree)[0])
        self.assertEqual((None, ["/h/u/a", "/h/u/a/b"]), walk("/h/u/a/b", "/h/u", {"/h"}, tree))
        self.assertEqual("/h", walk("/h/u/a", None, {"/h"}, tree)[0], "with no base the walk starts at the root")
        self.assertEqual("/h", walk("/h/u2/a", "/h/u", {"/h"}, tree)[0], "a sibling is not below the base")
        self.assertEqual("/h/u/x", walk("/h/u/x", "/h/u", {"/h/u/x"}, tree)[0], "a dangling link is a link")
        self.assertEqual((None, ["/h/u/x"]), walk("/h/u/x/y/z", "/h/u", set(), tree), "nothing below a missing name")

    def test_a_real_path_is_inside_only_strictly_below_its_root(self) -> None:
        inside = self.put("root/a/file")
        self.put("root2/file")
        root = os.path.join(self.home, "root")
        self.assertTrue(open_guard.inside_root(inside, root))
        self.assertTrue(open_guard.inside_root(inside, root + os.sep))
        self.assertTrue(open_guard.inside_root(os.path.join(root, "not-there"), root))
        for outside in (root, self.home, os.path.join(self.home, "root2", "file"),
                        os.path.join(root, "a", "..", "..", "root2", "file")):
            with self.subTest(outside=outside):
                self.assertFalse(open_guard.inside_root(outside, root))
        self.assertTrue(open_guard._nested(root, root), "a denied folder denies itself")
        self.assertFalse(open_guard._nested(root + "2", root))
        self.assertFalse(open_guard._nested(root, ""))
        self.assertTrue(open_guard._real_denied(inside, self.home, None), "no real path is a denied path")

    def test_every_sign_in_entry_denies_itself_and_what_is_inside_but_no_sibling(self) -> None:
        entries = deny.denied_paths(self.home)
        for name in (".claude/.credentials.json", ".codex/auth.json"):
            self.assertIn(os.path.join(self.home, *name.split("/")), entries)
        self.assertEqual(len(entries), len(set(entries)))
        for entry in entries:
            with self.subTest(entry=entry):
                self.assertTrue(entry.startswith(self.home + os.sep))
                rest = os.path.relpath(entry, self.home)
                for spelled in (entry, os.path.join(entry, "x\x1b\n"), os.path.join(self.home, "no", "..", rest)):
                    self.assertTrue(deny.is_denied(spelled, self.home))
                self.assertFalse(deny.is_denied(entry + "-sibling", self.home))
        self.assertFalse(deny.is_denied(self.home, self.home))

    def test_a_store_entry_is_placed_under_the_home_or_dropped(self) -> None:
        under = os.path.join(self.home, "a", "b")
        elsewhere = os.path.join(os.path.dirname(self.home), "else")
        for raw, expected in (("a/b", under), ("~/a/b", under), ("~a/b", under), ("~/a/x/../b", under),
                              (elsewhere, elsewhere), ("~", None), ("", None), ("unconfirmed", None),
                              ("unconfirmed: ask", None), (None, None), (b"a/b", None)):
            with self.subTest(raw=raw):
                self.assertEqual(expected, deny._place(self.home, raw))


class ReadGateTests(Contract):
    """``read_regular_file`` past its platform check, on every host: only the opening walk is replaced."""

    @contextmanager
    def gate(self, before_open=lambda: None):
        def walk(real, _dir_flags, file_flags):
            before_open()
            self.opened.append(os.open(real, file_flags))
            return self.opened[-1]

        self.opened = []
        with mock.patch.object(open_guard, "_walk_flags", return_value=(0, os.O_RDONLY | getattr(os, "O_BINARY", 0))), \
                mock.patch.object(open_guard, "_foreign", return_value=None), \
                mock.patch.object(open_guard, "_open_walk", side_effect=walk):
            yield

    def read(self, path, **changed):
        given = {"root": self.home, "home": self.home, "max_bytes": 8, **changed}
        try:
            return open_guard.read_regular_file(path, **given)
        except open_guard.GateRefused as refused:
            self.assertEqual(refused.reason, str(refused), "a refusal carries its one word only")
            return refused.reason

    def test_a_file_is_refused_by_name_before_any_open(self) -> None:
        plain, large = self.put("plain", b"12345678"), self.put("large", b"123456789")
        store, sibling = self.put(".codex/auth.json"), self.put("root2/file")
        alias = os.path.join(self.home, "alias")
        os.link(self.put("linked"), alias)
        mark = os.lstat(plain)
        root = os.path.join(self.home, "root")
        with self.gate():
            self.assertEqual(b"12345678", self.read(plain))
            self.assertEqual(1, len(self.opened))
            for reason, path, changed in (
                ("unreadable", large, {}), ("unreadable", plain, {"max_bytes": 7}), ("unreadable", self.home, {}),
                ("unreadable", os.path.join(self.home, "missing"), {}), ("aliased", alias, {}),
                ("denied", store, {}), ("denied", plain, {"denied_ids": {(mark.st_dev, mark.st_ino)}}),
                ("denied", plain, {"home": ""}), ("outside", plain, {"root": "home"}),
                ("outside", sibling, {"root": root}), ("outside", None, {}),
            ):
                with self.subTest(reason=reason, path=path, changed=changed):
                    self.assertEqual(reason, self.read(path, **changed))
            with mock.patch.object(open_guard.os, "lstat", return_value=info(stat.S_IFLNK | 0o777)):
                self.assertEqual("not_followed", self.read(plain))
            self.assertEqual(1, len(self.opened), "a refused file was opened")

    def test_the_held_descriptor_is_judged_again_and_always_closed(self) -> None:
        path = self.put("file", b"1234")
        grown = lambda: self.put("file", b"123456789")  # noqa: E731
        linked = lambda: os.link(path, path + "-2")  # noqa: E731
        real_fstat = os.fstat

        def swapped() -> None:
            os.replace(self.put("other", b"5678"), path)

        def small(fd):
            held = real_fstat(fd)
            return info(held.st_mode, st_dev=held.st_dev, st_ino=held.st_ino, st_size=1)

        for reason, change, fstat in (("unreadable", grown, real_fstat), ("unreadable", grown, small),
                                      ("aliased", swapped, real_fstat), ("aliased", linked, real_fstat)):
            with self.subTest(reason=reason, change=change), self.gate(change):
                self.put("file", b"1234")
                with mock.patch.object(open_guard.os, "fstat", side_effect=fstat):
                    self.assertEqual(reason, self.read(path))
                self.assertEqual(1, len(self.opened))
                self.refused(errno.EBADF, real_fstat, self.opened[0])

    def test_a_foreign_owner_or_a_shared_write_bit_names_its_rule(self) -> None:
        with mock.patch.object(open_guard.os, "geteuid", create=True, return_value=7):
            for mode, uid, word in ((0o600, 7, None), (0o755, 7, None), (0o600, 0, "not_owner"),
                                    (0o666, 8, "not_owner"), (0o602, 7, "world_writable"),
                                    (0o622, 7, "world_writable"), (0o620, 7, "group_writable")):
                with self.subTest(mode=oct(mode), uid=uid):
                    self.assertEqual(word, open_guard._foreign(info(stat.S_IFREG | mode, st_uid=uid)))


class RecordDurabilityTests(Contract):
    def setUp(self) -> None:
        super().setUp()
        self.record = self.put("state/record.json", OLD)
        self.folder = os.path.dirname(self.record)

    def test_the_record_is_whole_private_and_synced_before_it_is_put_in_place(self) -> None:
        events, real = [], {name: getattr(os, name) for name in ("open", "write", "fsync", "close", "replace")}

        def step(name, call):
            def run(*args, **kwargs):
                events.append((name, args))
                return call(*args, **kwargs)
            return mock.patch.object(observe.os, name, side_effect=run)

        with step("open", real["open"]), step("fsync", real["fsync"]), step("close", real["close"]), \
                step("replace", real["replace"]), \
                step("write", lambda fd, view: real["write"](fd, view[:5])):
            observe._write_bytes(self.record, NEW)
        self.assertEqual(NEW, self.get(self.record), "a short write is continued, not dropped")
        names = [name for name, _args in events if name != "write"]
        self.assertEqual(["open", "fsync", "close", "replace"], names)
        self.assertEqual("write", events[1][0])
        self.assertLess(max(index for index, item in enumerate(events) if item[0] == "write"),
                        [item[0] for item in events].index("fsync"))
        temp, flags, mode = events[0][1]
        self.assertEqual((os.O_CREAT | os.O_EXCL, 0o600), (flags & (os.O_CREAT | os.O_EXCL), mode))
        self.assertEqual(self.folder, os.path.dirname(temp))
        self.assertEqual((temp, self.record), events[-1][1])
        self.assertEqual(["record.json"], os.listdir(self.folder))

    def test_a_failure_at_any_step_keeps_the_old_record_and_leaves_no_temp_file(self) -> None:
        full, again = OSError(errno.ENOSPC, "full"), AssertionError("a write that wrote nothing was tried again")
        for name, fault, code in (("write", [0, again], errno.EIO), ("write", full, errno.ENOSPC),
                                  ("fsync", full, errno.ENOSPC), ("replace", full, errno.ENOSPC)):
            with self.subTest(step=name, code=code):
                with mock.patch.object(observe.os, "close", side_effect=os.close) as closed, \
                        mock.patch.object(observe.os, name, side_effect=fault):
                    self.refused(code, observe._write_bytes, self.record, NEW)
                self.assertEqual(1, closed.call_count)
                self.assertEqual(OLD, self.get(self.record))
                self.assertEqual(["record.json"], os.listdir(self.folder))

    def test_a_taken_temp_name_is_never_overwritten_and_the_tries_are_bounded(self) -> None:
        taken = os.path.join(self.folder, f".record.json.{os.getpid()}.{(b'A' * 8).hex()}.tmp")
        with open(taken, "wb") as handle:
            handle.write(b"another writer")
        with mock.patch.object(observe.os, "urandom", return_value=b"A" * 8) as names:
            self.refused(errno.EEXIST, observe._write_bytes, self.record, NEW)
        self.assertEqual(16, names.call_count)
        self.assertEqual(OLD, self.get(self.record))
        with mock.patch.object(observe.os, "urandom", side_effect=[b"A" * 8, b"B" * 8]):
            observe._write_bytes(self.record, NEW)
        self.assertEqual((NEW, b"another writer"), (self.get(self.record), self.get(taken)))

    def test_a_record_that_is_a_link_too_large_or_not_ascii_is_refused(self) -> None:
        with mock.patch.object(observe, "_is_link", return_value=True), \
                mock.patch.object(observe.os, "open") as opened:
            self.refused(errno.ELOOP, observe._read_record, self.record)
            self.refused(errno.ELOOP, observe._write_bytes, self.record, NEW)
        opened.assert_not_called()
        self.put("state/record.json", b"12345678")
        with mock.patch.object(observe, "_RECORD_CAP", 8):
            self.assertEqual("12345678", self.outcome(observe._read_record, self.record))
            self.put("state/record.json", b"123456789")
            self.refused(errno.EFBIG, observe._read_record, self.record)
            report = {"generated_at": "now", "sources": []}
            self.refused(errno.EFBIG, observe._persist, self.home, self.home, report)
        self.assertEqual([], os.listdir(os.path.join(self.home, "recursion", "observe")))
        self.put("state/record.json", b"caf\xc3\xa9")
        self.refused(errno.EINVAL, observe._read_record, self.record)

    def test_writers_and_readers_released_together_see_only_whole_records(self) -> None:
        blobs = [(f"{index}" * 70000).encode("ascii") + b"\n" for index in range(8)]

        def work(index: int) -> list:
            seen = []
            for _turn in range(4):
                observe._write_bytes(self.record, blobs[index])
                seen.append(observe._read_record(self.record).encode("ascii"))
            return seen

        for seen in in_threads(8, work):
            self.assertEqual(4, len(seen))
            self.assertTrue(set(seen) <= set(blobs), "a torn record was read")
        self.assertIn(self.get(self.record), blobs)
        self.assertEqual(["record.json"], os.listdir(self.folder))
        self.assertEqual({}, observe._NT_PATH_LOCKS)


class DoctorTests(Contract):
    def test_a_malformed_probe_answer_is_never_ok(self) -> None:
        good = {"state": "ok", "detail": "fine", "subject": "s", "fix": "f"}
        self.assertEqual({"id": "x", **good}, doctor._coerce("x", good))
        for changed, kept in (({"state": "OK"}, {}), ({"state": None}, {}), ({"state": ["ok"]}, {}),
                              ({"detail": b"fine"}, {"detail": "the probe returned no detail"}),
                              ({"subject": 3}, {"subject": None}), ({"fix": ["f"]}, {"fix": None})):
            with self.subTest(changed=changed):
                self.assertEqual({"id": "x", **good, **kept, "state": "unknown"},
                                 doctor._coerce("x", {**good, **changed}))
        for item in (None, "ok", [good], True):
            self.assertEqual("unknown", doctor._coerce("x", item)["state"])
        rows = doctor._invoke("x", {"x": lambda: [good, None]})
        self.assertEqual(["ok", "unknown"], [row["state"] for row in rows])
        self.assertEqual(["unknown"], [row["state"] for row in doctor._invoke("x", {})], "a missing probe")

    def test_a_report_that_is_not_a_report_fails_and_blocks_the_start(self) -> None:
        for report in (None, [], {}, {"checks": None}, {"checks": ({"state": "ok"},)}):
            with self.subTest(report=report):
                self.assertEqual(1, doctor.exit_code(report))
                self.assertIsNone(up.blocking_fails(report))
        self.assertIsNone(up.blocking_fails({"checks": [{"id": "a", "state": "ok"}, "fail"]}))
        report = {"checks": [{"id": "daemon.socket", "state": "fail", "detail": "d"},
                             {"id": "b", "state": "fail", "detail": "d", "subject": "s", "fix": "do it"},
                             {"id": "c", "state": "unknown", "detail": "d", "fix": ""}]}
        self.assertEqual(["b"], up.blocking_fails(report))
        self.assertEqual("daemon.socket: fail  d\nb (s): fail  d\n  next: do it\nc: unknown  d\n", doctor.text(report))
        self.assertEqual("", doctor.text({"checks": []}))

    def test_runs_released_together_each_keep_their_own_root(self) -> None:
        inside = threading.Barrier(8)

        def work(index: int) -> tuple:
            root = os.path.join(self.home, str(index)) if index else "not-absolute"
            seen = []

            def probe() -> dict:
                inside.wait(30)  # every run has set its root before any probe reads one
                seen.append(doctor._injected_home())
                return {"state": "ok", "detail": "d"}

            report = doctor.run({"platform.linux": probe}, root=root)
            return seen, report["checks"][0]["state"], doctor._injected_home()

        for index, (seen, state, after) in enumerate(in_threads(8, work)):
            root = os.path.join(self.home, str(index)) if index else None
            self.assertEqual(([(True, root)], "ok", (False, None)), (seen, state, after))
        with self.assertRaises(KeyboardInterrupt):
            doctor.run({"platform.linux": mock.Mock(side_effect=KeyboardInterrupt)}, root=self.home)
        self.assertEqual((False, None), doctor._injected_home(), "an interrupted run left its root behind")

    def test_the_plugin_folder_is_trusted_only_as_a_private_real_folder(self) -> None:
        folder = os.path.join(self.home, "recursion", "plugins")

        def status(found, *, config=self.home, denied=False):
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": config}), \
                    mock.patch.object(doctor, "_denied", return_value=denied), \
                    mock.patch.object(doctor, "_child_names", return_value=["p"]), \
                    mock.patch.object(doctor.os, "geteuid", create=True, return_value=7), \
                    mock.patch.object(doctor.os, "lstat", side_effect=found) as looked:
                kind, path, _detail, _step, names = doctor._folder_status()
            return kind, path, names, looked.call_count

        self.assertEqual(("ok", folder, ["p"], 1), status([info(stat.S_IFDIR | 0o755)]))
        for found, kind in ((info(stat.S_IFLNK | 0o777), "bad"), (info(stat.S_IFREG | 0o600), "bad"),
                            (FileNotFoundError(), "absent"), (PermissionError(), "unknown")):
            self.assertEqual((kind, folder, None, 1), status([found]))
        for mode, uid in ((0o775, 7), (0o757, 7), (0o700, 8)):
            self.assertEqual(("bad", folder, ["p"], 1), status([info(stat.S_IFDIR | mode, st_uid=uid)]))
        self.assertEqual(("unknown", None, None, 0), status([], config="relative"))
        self.assertEqual(("unknown", folder, None, 0), status([], denied=True))

    def test_a_leftover_revocation_side_file_is_seen_and_an_error_is_not_absence(self) -> None:
        self.assertEqual(("absent", None), doctor._revocation_side_status(self.home))
        for suffix in ("-wal", "-shm", "-journal"):
            path = self.put("revoked.sqlite3" + suffix)
            self.assertEqual(("present", None), doctor._revocation_side_status(self.home), suffix)
            os.unlink(path)
        with mock.patch.object(doctor.os, "lstat", side_effect=[FileNotFoundError(), PermissionError("no")]):
            self.assertEqual(("unknown", "PermissionError: no"), doctor._revocation_side_status(self.home))


class RefusedOptionTests(Contract):
    def test_an_adapter_folder_override_is_absolute_bounded_and_free_of_nul(self) -> None:
        base = os.path.join(self.home, "")
        longest = base + "a" * (4096 - len(base))
        for raw, expected in ((None, ("unset", None)), ("", ("unset", None)), (longest, ("ok", longest)),
                              (longest + "a", ("bad", None)), (base + "a\x00b", ("bad", None)),
                              ("relative", ("bad", None)), (os.path.join(base, "x", "..", "y"), ("ok", base + "y"))):
            with self.subTest(raw=raw and raw[-12:]):
                self.assertEqual(expected, adapter_posture._override_dir(adapter_posture._Env({"D": raw}), "D"))
        read = mock.Mock(side_effect=AssertionError("a file was read"))
        environ = {"CODEX_HOME": "relative", "CLAUDE_CONFIG_DIR": "relative"}
        found = adapter_posture.inspect(self.home, environ, lambda _command: None, read)
        self.assertEqual(["unparseable", "unparseable", "not_detected", "not_detected"],
                         [item["status"] for item in found])

    def test_imported_folders_are_plain_bounded_paths_and_trust_is_never_copied(self) -> None:
        def folders(projects, **more):
            return [row["path"] for row in import_._pick({"projects": projects, **more}).get("folders", [])]

        longest = "/" + "a" * 4095
        bad = ("rel", "/a\nb", "/a\rb", "/a\x00b", longest + "a", "/srv/sk-" + "a" * 20)
        self.assertEqual([longest, "/ok"], folders(dict.fromkeys(("/ok", longest, *bad))))
        self.assertEqual([f"/p{index:03d}" for index in range(64)],
                         folders({f"/p{index:03d}": {} for index in range(70)}))
        for secret, kept in (("s" * 11, True), ("s" * 12, False), ("/x/" + "s" * 11 + "/y", False)):
            projects = {"/x/" + (secret if "/" not in secret else "s" * 11 + "/y"): {}}
            self.assertEqual(kept, bool(folders(projects, deep=[{"API_KEY": {"any": [secret]}}])))
        picked = import_._pick({"projects": {"/ok": {"trust_level": "trusted"}}})
        self.assertEqual({"folders": [{"path": "/ok", "trust": "user_choice"}]}, picked)

    def test_unreadable_layer_text_is_one_refusal_that_carries_no_text(self) -> None:
        turns = "budget.max_turns_per_run"
        for form, text in (("json", '{"%s": %s}' % (turns, "9" * 5000)), ("json", "[" * 200000), ("json", "[1]"),
                           ("json", '{"%s": 5, "%s": 6}' % (turns, turns)), ("json", '{"%s": Infinity}' % turns),
                           ("json", '{"%s": true}' % turns), ("json", '{"%s": 5.0}' % turns),
                           ("json", '{"canary\\u0000": 1}'), ("toml", '"%s" = %s' % (turns, "9" * 5000)),
                           ("toml", "%s = 5" % turns), ("toml", '"canary" = '), ("yaml", "{}"), ("json", b"{}")):
            with self.subTest(form=form, text=text[:40]):
                with self.assertRaises(config_introspect.ConfigError) as caught:
                    config_introspect.load_layer_text(text, form)
                self.assertNotIn("canary", str(caught.exception))
                self.assertIsNone(caught.exception.__cause__)
        for form, text in (("json", '{"%s": 5}' % turns), ("toml", '"%s" = 5' % turns)):
            self.assertEqual({turns: 5}, dict(config_introspect.load_layer_text(text, form)))


if __name__ == "__main__":
    unittest.main()
