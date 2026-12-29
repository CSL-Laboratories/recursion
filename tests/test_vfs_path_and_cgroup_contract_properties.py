"""Portable path and process isolation contracts. All process data is synthetic."""

import errno
import math
import os
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import FrozenInstanceError
from itertools import permutations, product
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

CORE = str(Path(__file__).absolute().parents[1] / "core")
if CORE not in sys.path:
    sys.path.insert(0, CORE)

from recursion_core import cgroup_leaf
from recursion_core.cgroup_leaf import b6_evidence as evidence
from recursion_core.daemon import _mcp_endpoint as peer
from recursion_core.daemon.launcher import UnitKillTree
from recursion_core.vfs import capture, classify, cow_substrate as cow, escalate, names, ops, overlay, publish


class ContractCase(unittest.TestCase):
    @contextmanager
    def refused(self, error, code):
        with self.assertRaises(error) as caught:
            yield
        self.assertEqual(caught.exception.code, code)


class VirtualNames(ContractCase):
    def test_component_algebra_preserves_spelling(self):
        self.assertEqual(names.components("/"), ())
        self.assertEqual(names.parent_of("/"), "/")
        for parts in product(("a B", "..x", "x..y", ".Git", "Com10.txt"), repeat=3):
            with self.subTest(parts=parts):
                path = "/"
                for part in parts:
                    child = names.join(path, part)
                    self.assertEqual(names.parent_of(child), path)
                    path = child
                expected = "/" + "/".join(parts)
                self.assertEqual(names.canonical(path), expected)
                self.assertEqual(names.components(path), parts)
                self.assertEqual(names.ancestors(path), ("/" + parts[0], "/" + "/".join(parts[:2])))
                self.assertEqual(names.case_key(path), expected.lower())

    def test_independent_size_limits_on_join_and_commit(self):
        # Leave two spare characters in the final component at the total name limit.
        long_dir = ("/" + "d" * 255) * 15 + "/a"
        for parent, part, code in (
            ("/dir", "x" * 255, "component_length"),
            ("/d" * 127, "x", "depth"),
            (long_dir, "x" * 253, "length"),
        ):
            with self.subTest(limit=code):
                path = names.join(parent, part)
                branch = overlay.Mount(capture.snapshot_from_files({})).main
                self.assertEqual(branch.commit({path: b"ok"}, 0), 1)
                if code == "depth":
                    parent, part = path, "x"
                else:
                    part += "x"
                with self.refused(names.NameRefused, code):
                    names.join(parent, part)
                with self.refused(names.NameRefused, code):
                    branch.commit({path: None, parent + "/" + part: b"lost"}, 1)
                self.assertEqual(branch.generation, 1)
                self.assertEqual(ops.cat(branch, path), b"ok")

    def test_invalid_aliases_never_read_or_replace_existing_files(self):
        path = "/A/B/data"
        branch = overlay.Mount(capture.snapshot_from_files({path: b"base"})).main
        head = branch.head
        bad = {"": "empty", path[1:]: "relative", "/" + path: "unc", path + "/": "empty_component",
               "/A/B/../../../data": "traversal", "/A/B/data:alt": "colon"}
        for i in range(len(path) + 1):
            bad[path[:i] + "\0" + path[i:]] = "control"
            if i and path[i:i + 1] == "/":
                for token, code in (("//", "empty_component"), ("/./", "traversal"),
                                    ("/tmp/../", "traversal"), ("\\", "backslash")):
                    bad[path[:i] + token + path[i + 1:]] = code
        for alias, code in bad.items():
            with self.subTest(alias=alias):
                for read in (ops.cat, ops.stat, ops.ls):
                    with self.refused(names.NameRefused, code):
                        read(branch, alias)
                with self.refused(names.NameRefused, code):
                    branch.commit({path: None, alias: b"new"}, 0)
                self.assertIs(branch.head, head)
                self.assertEqual(ops.cat(branch, path), b"base")

    def test_mixed_workspace_separators_and_virtual_separators(self):
        parts = ["work", "lib", "v1", "data"]
        for a, b, c in product(("/", "\\"), repeat=3):
            rel = f"work{a}lib{b}v1{c}data"
            with self.subTest(rel=rel):
                self.assertEqual(cow._parts(rel), parts)
                if "\\" in rel:
                    with self.refused(names.NameRefused, "backslash"):
                        names.canonical("/" + rel)
                else:
                    self.assertEqual(names.components("/" + rel), tuple(parts))
                for bad in ("", ".", "..", "x\0y", "C:tmp"):
                    with self.refused(cow.CowRefused, "E_COW_ESCAPE"):
                        cow._parts(rel.replace("lib", bad))

    def test_case_change_requires_removing_every_old_descendant(self):
        files = {"/Src/a": b"a", "/Src/sub/b": b"b"}
        branch = overlay.Mount(capture.snapshot_from_files(files)).main
        old = branch.view()
        for removed in files:
            with self.subTest(removed=removed):
                with self.refused(names.NameRefused, "case_conflict"):
                    branch.commit({removed: None, "/src/new": b"c"}, 0)
                self.assertIs(branch.head, old.head)
        branch.commit({"/src/new": b"c", "/Src/a": None, "/Src/sub/b": None}, 0)
        self.assertEqual(ops.ls(branch), (("src", "dir"),))
        self.assertEqual(ops.ls(branch, "/src"), (("new", "file"),))
        self.assertEqual(ops.ls(old, "/Src"), (("a", "file"), ("sub", "dir")))
        with self.refused(names.NameRefused, "case_conflict"):
            branch.commit({"/Src/a": b"again"}, 1)

    def test_case_race_has_one_winner_and_no_partial_batch(self):
        branch = overlay.Mount(capture.snapshot_from_files({})).main
        paths = ["/" + "".join(chars) + "/file" for chars in product("Aa", "Bb", "Cc")]
        start = threading.Barrier(len(paths), timeout=4)

        def compete(path):
            data = path.encode("ascii")
            start.wait()
            try:
                return branch.commit({"/owner": data, path: data}, 0)
            except overlay.StaleGeneration as exc:
                return exc.code, exc.expected, exc.actual

        with ThreadPoolExecutor(max_workers=len(paths)) as pool:
            results = list(pool.map(compete, paths))
        self.assertCountEqual(results, [1] + [("stale_generation", 0, 1)] * (len(paths) - 1))
        winner = paths[results.index(1)]
        for path in paths:
            if path != winner:
                with self.refused(names.NameRefused, "case_conflict"):
                    branch.commit({path: b"retry"}, 1)
        self.assertEqual(branch.generation, 1)
        self.assertEqual({k: v.data for k, v in branch.view().items()},
                         {k: winner.encode("ascii") for k in (winner, "/owner")})


class CheckoutBoundary(ContractCase):
    def setUp(self):
        tmp = Path(self.enterContext(TemporaryDirectory()))
        self.root = tmp / "tree"
        self.outside = tmp / "tree-other"
        for directory in (self.root / "src", self.outside):
            directory.mkdir(parents=True)
            (directory / "data").write_bytes(b"before\n")
        self.mount = overlay.Mount(capture.capture_tree(str(self.root)))
        self.branch = self.mount.main

    def test_patch_requires_branch_and_never_writes_through(self):
        delta = b"--- a/src/data\n+++ b/src/data\n@@ -1 +1 @@\n-before\n+after\n"
        base = self.mount.base
        path = "/src/data"
        view = self.branch.view()
        with self.assertRaises(TypeError):
            base.files[path] = capture.make_blob(b"changed")
        with self.assertRaises(FrozenInstanceError):
            base.files[path].data = b"changed"
        with self.refused(overlay.VfsError, "bad_target"):
            ops.apply_patch(view, delta, expected_generation=0)
        for bad in (b"../tree-other/data", b"src//data", b"src\\data", b"src/data\0"):
            with self.subTest(bad=bad):
                addition = b"--- /dev/null\n+++ b/" + bad + b"\n@@ -0,0 +1 @@\n+extra\n"
                with self.refused(overlay.VfsError, "bad_patch"):
                    ops.apply_patch(self.branch, delta + addition, expected_generation=0)
                self.assertIs(view.head, self.branch.head)
        result = ops.apply_patch(self.branch, delta, expected_generation=0)
        self.assertEqual(result.files, ((path, "modify"),))
        self.assertEqual(ops.cat(self.branch, path), b"after\n")
        self.assertEqual(ops.cat(view, path), b"before\n")
        plan = publish.prepare_publish(self.mount, self.branch, str(self.root))
        with self.refused(publish.ApprovalRefused, "no_token"):
            publish.materialize(plan, None)
        self.assertEqual(capture.capture_tree(str(self.root)).tree_digest, base.tree_digest)
        self.assertEqual((self.outside / "data").read_bytes(), b"before\n")

    def _check_link(self, directory):
        self.branch.commit({"/src/data": b"after\n"}, 0)
        plan = publish.prepare_publish(self.mount, self.branch, str(self.root))
        token = publish.issue_approval(plan, approved=True)
        # Identical bytes across the boundary make digest-only checks insufficient.
        link = self.root / "src" if directory else self.root / "src/data"
        target = self.outside if directory else self.outside / "data"
        link.rename(self.root.parent / "saved")
        try:
            link.symlink_to(target, target_is_directory=directory)
        except NotImplementedError:
            self.skipTest("symlinks unavailable")
        except OSError as exc:
            denied = (errno.EPERM, errno.EACCES, errno.ENOSYS, getattr(errno, "ENOTSUP", -1))
            if exc.errno in denied or getattr(exc, "winerror", None) == 1314:
                self.skipTest(f"symlink creation denied: {exc}")
            raise
        with self.refused(capture.CaptureRefused, "link"):
            capture.capture_tree(str(self.root))
        with self.refused(publish.PublishRefused, "host_changed"):
            publish.materialize(plan, token)
        with self.refused(publish.ApprovalRefused, "replay_or_unknown"):
            publish.materialize(plan, token)
        self.assertTrue(link.is_symlink())
        self.assertEqual(list(self.outside.iterdir()), [self.outside / "data"])
        self.assertEqual((self.outside / "data").read_bytes(), b"before\n")
        self.assertEqual(ops.cat(self.branch, "/src/data"), b"after\n")

    def test_file_link_after_approval(self):
        self._check_link(False)

    def test_directory_link_after_approval(self):
        self._check_link(True)


class IsolationPolicy(ContractCase):
    def setUp(self):
        self.mount = overlay.Mount(capture.snapshot_from_files({"/lib/in": b"input"}))
        self.branch = self.mount.main
        self.plan = dict(verb="run", executable="wasm", native_code=False, needs_gpu=False,
                         memory_mib=0, network="none", privileged=False, escape=False, scan_bytes=0, files=0)

    def test_write_grant_is_exact_even_within_a_readable_mount(self):
        record = escalate.build_record(self.branch, self.plan, grants=["cat", "apply_patch"],
                                       ro_mounts={"/lib": self.mount.base.tree_digest},
                                       expected_writes=["/lib/out"])
        adapter = escalate.WasmAdapterContract(record)
        self.assertEqual(adapter.check("cat", "/lib/in"), "wasi.fs_read")
        self.assertEqual(adapter.check("apply_patch", "/lib/out"), "wasi.fs_write")
        for path in ("/lib2/in", "/Lib/in", "/lib/../lib/in", "/lib//in", "/lib\\in"):
            with self.subTest(read=path), self.refused(escalate.RecordRefused, "undeclared_path"):
                adapter.check("cat", path)
        for path in ("/lib", "/lib/in", "/lib/Out", "/lib/out/x", "/lib/out2", "/lib2/out"):
            with self.subTest(write=path):
                with self.refused(escalate.RecordRefused, "undeclared_path"):
                    adapter.check("apply_patch", path)
                with self.refused(escalate.RecordRefused, "undeclared_write"):
                    escalate.import_result(self.mount, self.branch, {"/lib/out": b"ok", path: None}, record=record)
        child = escalate.import_result(self.mount, self.branch, {"/lib/out": b"ok"}, record=record)
        self.assertEqual(ops.cat(child, "/lib/out"), b"ok")
        self.assertEqual(ops.ls(self.branch, "/lib"), (("in", "file"),))
        self.assertEqual(ops.cat(self.branch, "/lib/in"), b"input")

    def test_isolation_budgets_distinguish_zero_cap_and_integer_overflow(self):
        fast = dict(self.plan, verb="cat", executable="none")
        local = ("IN_PROCESS", "bounded_vfs_verb")
        sandbox = ("OS_SANDBOX", "over_fast_path_budget")
        remote = ("REMOTE_HAND", "over_local_cap")
        over = ("REFUSE", "over_remote_cap")
        for field, cap, above in (("memory_mib", 512, remote), ("scan_bytes", 1 << 20, sandbox),
                                  ("files", 32768, sandbox)):
            for value, decision in ((0, local), (cap, local), (cap + 1, above),
                                    (1 << 62, over if field == "memory_mib" else sandbox)):
                with self.subTest(field=field, value=value):
                    self.assertEqual(classify.classify({**fast, field: value}), decision)
            for bad in (-1, False, 0.0, (1 << 62) + 1, 1 << 1024):
                with self.subTest(field=field, bad=bad):
                    self.assertEqual(classify.classify({**fast, field: bad}), ("REFUSE", "malformed"))
                    with self.refused(escalate.RecordRefused, "bad_plan"):
                        escalate.build_record(self.branch, {**self.plan, field: bad}, grants=["cat"])
        self.assertEqual(classify.classify(dict(fast, memory_mib=4096)), remote)
        self.assertEqual(classify.classify(dict(fast, memory_mib=4097)), over)


class LeafValidation(unittest.TestCase):
    def test_population_requires_an_explicit_binary_event(self):
        directory = MagicMock()
        events = directory.__truediv__.return_value
        for text, expected in (("frozen 1\npopulated 0\n", False), ("populated\t1\nfrozen 0", True),
                               ("", None), ("frozen 0", None), ("populated 00", None),
                               ("populated -1", None), ("populated 0 1", None), ("populated 0\nbad", None)):
            with self.subTest(text=text):
                events.read_text.return_value = text
                self.assertIs(cgroup_leaf.Cgroup2.populated(None, directory), expected)
                directory.__truediv__.assert_called_with("cgroup.events")
        events.read_text.side_effect = PermissionError
        self.assertIsNone(cgroup_leaf.Cgroup2.populated(None, directory))

    def test_kill_timeout_edges_around_zero_and_float_overflow(self):
        tiny = math.nextafter(0.0, 1.0)
        for value in (0, -0.0, tiny, 1, int(sys.float_info.max)):
            with self.subTest(value=value):
                seconds = cgroup_leaf._kill_timeout(value)
                self.assertIs(type(seconds), float)
                self.assertEqual(seconds, value)
        message = "kill_timeout must be a finite number of seconds"
        for value in (-tiny, -1, math.nan, math.inf, -math.inf, 1 << 1024, -(1 << 1024)):
            with self.subTest(value=value):
                with self.assertRaises(cgroup_leaf.LaunchError) as caught:
                    cgroup_leaf._kill_timeout(value)
                self.assertEqual(str(caught.exception), message + ", 0 or more")
        for value in (False, True, None, "0", b"1"):
            with self.subTest(value=value):
                with self.assertRaises(cgroup_leaf.LaunchError) as caught:
                    cgroup_leaf._kill_timeout(value)
                self.assertEqual(str(caught.exception), message)

    def test_leaf_and_unit_identifiers_share_one_grammar(self):
        # Only the path is needed by leaf(). Never construct a live delegation.
        root = SimpleNamespace(path=PurePosixPath("/delegated"))
        for key in ("X", "-", "_", "Upper_07-x", "a0_-" * 16):
            with self.subTest(key=key):
                leaf = cgroup_leaf.DelegatedRoot.leaf(root, "run-" + key)
                self.assertEqual(leaf, root.path / ("run-" + key))
                group = "/user.slice/app.slice/recursion-" + leaf.name + ".service"
                self.assertEqual(UnitKillTree.run_id_of(group), key)
        for key in ("", "x" * 65, ".", "..", "a/b", "a b", "a\n", "a\0b", "\u00e9", "1.service"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError) as caught:
                    cgroup_leaf.DelegatedRoot.leaf(root, "run-" + key)
                self.assertEqual(str(caught.exception), "Leaf name must match run-[A-Za-z0-9_-]{1,64}")
                with self.assertRaisesRegex(ValueError, "^cgroup$"):
                    UnitKillTree.run_id_of(f"/app.slice/recursion-run-{key}.service")

    def test_cgroup_membership_uses_full_components_in_both_arguments(self):
        parts = ("user.slice", "app.slice", "run-X")
        leaf = "/" + "/".join(parts)
        for tail in ("", "/worker", "/worker/..cache"):
            self.assertTrue(evidence._inside(leaf + tail, leaf))
        for other in ("/", "/user.slice", leaf + "2", leaf.lower(), leaf + ".old/worker"):
            self.assertFalse(evidence._inside(other, leaf), other)
        malformed = [None, b"/", "", leaf[1:], leaf + "/", leaf + "\0"]
        for index in range(len(parts)):
            for token in ("", ".", "..", "bad\0name"):
                malformed.append("/" + "/".join((*parts[:index], token, *parts[index:])))
        for path in malformed:
            with self.subTest(path=path):
                self.assertFalse(evidence._canonical(path))
                self.assertFalse(evidence._inside(path, "/"))
                self.assertFalse(evidence._inside(leaf, path))
                self.assertEqual(evidence.evaluate({"leaf": path}),
                                 {"verdict": "fail", "reasons": ["leaf path missing or not canonical"]})

    def test_readback_pid_aliases_cannot_hide_an_extra_entry(self):
        leaf = "/app.slice/run-7"
        attempt = dict(method="attach_unit", bus="system", call=evidence.ATTACH_CALL,
                       unit="other.service", subcgroup="", uid=42, pid=7, pids=[7], refused=True,
                       initial_cgroup=leaf, expected_pids=[7, 19])
        valid = {7: leaf, "19": leaf + "/worker"}

        def check(readback):
            return evidence._absent_attempt(dict(attempt, run_pids=readback), leaf, 42)

        self.assertEqual(check(valid), (True, ""))
        self.assertEqual(check({7: leaf, "19": leaf + "0"}),
                         (False, "pids outside the leaf after the attempt: 19"))
        for alias in ("7", "07", "+7", "7\n", "7\0", "\u0667", "7" * 20, 19):
            with self.subTest(alias=alias):
                self.assertEqual(check({**valid, alias: leaf}), (False, f"invalid pid in read-back: {alias!r}"))


class PeerCgroups(unittest.TestCase):
    def test_stop_requires_the_unit_itself_even_when_a_child_identifies_the_peer(self):
        group = "/user.slice/app.slice/recursion-run-A_1.service"
        self.assertEqual(UnitKillTree.run_id_of(group), "A_1")
        with patch.object(peer, "_read_proc_cgroup", return_value="0::" + group + "/child"):
            self.assertEqual(peer.peer_run_id(19), "A_1")
        for path in (None, b"/", "", "/", group[1:], group + "/child", "/.." + group,
                     "/user.slice/../app.slice/recursion-run-A_1.service", group + "\0", group + ".bak"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "^cgroup$"):
                UnitKillTree.run_id_of(path)

    def test_invalid_pid_is_refused_before_any_read(self):
        with patch.object(peer, "_read_proc_cgroup") as reader:
            for pid in (False, 0, -1, 7.0, "7", " 7", "7/../9", "\uff17", b"7", None):
                with self.subTest(pid=pid), self.assertRaisesRegex(peer.PeerCgroupUnreadable, "^invalid_pid$"):
                    peer.peer_run_id(pid)
            reader.assert_not_called()

    def test_unique_unit_across_controllers_is_order_independent(self):
        key = "Z_1-" * 16
        unit = f"recursion-run-{key}.service"
        rows = ("0::/app.slice/" + unit + "/child", "2:cpu:/" + unit, "3:memory:/user.slice")
        with patch.object(peer, "_read_proc_cgroup") as reader:
            for order in permutations(rows):
                with self.subTest(order=order):
                    reader.return_value = "\n".join(order)
                    self.assertEqual(peer.peer_run_id(19), key)
                    reader.return_value += "\n5:io:/recursion-run-" + key.lower() + ".service"
                    with self.assertRaisesRegex(peer.PeerCgroupUnreadable, "^ambiguous_run_unit_cgroup$"):
                        peer.peer_run_id(19)

    def test_malformed_unit_or_line_overrides_a_valid_match(self):
        good = "0::/recursion-run-X.service"
        cases = [("1:memory", "cgroup_line_malformed")]
        for unit in ("recursion-run-.service", "recursion-run-" + "a" * 65 + ".service",
                     "recursion-run-X.service.tmp", "recursion-run-X\0.service", "xrecursion-run-X.service",
                     "recursion-run-\u00e9.service", "recursion-run-X.scope"):
            cases.append(("1:cpu:/" + unit + "/child", "run_unit_cgroup_malformed"))
        with patch.object(peer, "_read_proc_cgroup") as reader:
            for row, reason in cases:
                for order in ((good, row), (row, good)):
                    with self.subTest(order=order):
                        reader.return_value = "\n".join(order)
                        with self.assertRaises(peer.PeerCgroupUnreadable) as caught:
                            peer.peer_run_id(7)
                        self.assertEqual(str(caught.exception), reason)

    def test_proc_byte_limit_and_strict_decoding_before_admission(self):
        # Replace only this module's I/O dependency. No live PID or descriptor is used.
        line = b"0::/recursion-run-A.service\n"
        full = line.ljust(65536, b"\n")

        def read(raw, operation):
            io = Mock(O_RDONLY=os.O_RDONLY, O_CLOEXEC=0)
            io.read.side_effect = [raw[i:i + 4096] for i in range(0, len(raw), 4096)] + [b""]
            with patch.object(peer, "os", io):
                return operation()

        self.assertEqual(read(full, lambda: peer.peer_run_id(42)), "A")
        with self.assertRaisesRegex(peer.PeerCgroupUnreadable, "^cgroup_invalid_utf8$"):
            read(full[:-1] + b"\xff", lambda: peer.peer_run_id(42))
        with self.assertRaises(peer.PeerCgroupUnreadable):
            read(full + b"\n", lambda: peer.peer_run_id(42))
        cred = SimpleNamespace(pid=42)
        self.assertTrue(read(full, lambda: peer.admit_engine_mcp_peer(cred)))
        self.assertFalse(read(full + b"\n", lambda: peer.admit_engine_mcp_peer(cred)))


if __name__ == "__main__":
    unittest.main()
