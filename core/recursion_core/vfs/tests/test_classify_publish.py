"""The escalation table, publish through a one-use approval, the handoff record and the WASM adapter."""

import csv
import os
import stat
import unittest
from unittest import mock

from recursion_core.plugin_host import polyglot_abi
from recursion_core.vfs import capture, classify, escalate, ops, overlay, publish
from recursion_core.vfs.escalate import RecordRefused
from recursion_core.vfs.publish import ApprovalRefused, PublishRefused
from recursion_core.vfs.tests.support import POSIX_ONLY, TreeCase, outcome, read, tree_bytes, write

PLANS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plans.csv")


def plan_for(verb="run", **over):
    plan = {"verb": verb, "executable": "wasm", "native_code": False, "needs_gpu": False, "memory_mib": 64,
            "network": "none", "privileged": False, "escape": False, "scan_bytes": 0, "files": 0}
    plan.update(over)
    return plan


class ClassifyTests(unittest.TestCase):
    def rows(self):
        with open(PLANS, newline="", encoding="ascii") as handle:
            return list(csv.DictReader(handle))

    def test_classify_80_plans(self):
        with open(PLANS, "rb") as handle:
            raw = handle.read()
        normalized = raw.replace(b"\r\n", b"\n") if os.name == "nt" else raw
        self.assertEqual((normalized.count(b"\r"), normalized.count(b"\t")), (0, 0))
        self.assertTrue(raw.isascii())
        rows = self.rows()
        self.assertEqual(len(rows), 80)
        self.assertEqual(len({row["id"] for row in rows}), 80)
        for row in rows:
            with self.subTest(plan=row["id"]):
                plan = classify.plan_from_row(row)
                self.assertEqual(classify.classify(plan), (row["destination"], row["reason"]))
        reasons = {row["reason"] for row in rows}
        self.assertEqual(reasons, {"malformed", "unknown_verb", "privileged", "escape", "network_unapproved",
                                   "host_write_needs_publish", "over_remote_cap", "needs_gpu", "over_local_cap",
                                   "native_code", "unknown_executable", "approved_network", "host_tool",
                                   "wasm_module", "run_without_executable", "over_fast_path_budget",
                                   "bounded_vfs_verb"})
        self.assertEqual({row["destination"] for row in rows}, set(classify.DESTINATIONS))
        # No plan with native code or any executable stays in process.
        for row in rows:
            plan = classify.plan_from_row(row)
            if not classify.malformed(plan) and (plan["native_code"] or plan["executable"] != "none"):
                self.assertNotEqual(classify.classify(plan)[0], classify.IN_PROCESS, row["id"])

    def test_classify_refuses_loose_types(self):
        good = plan_for("cat", executable="none")
        self.assertEqual(classify.classify(good), ("IN_PROCESS", "bounded_vfs_verb"))
        for key, value in (("needs_gpu", 1), ("native_code", 0), ("memory_mib", True), ("memory_mib", 1.0),
                           ("scan_bytes", -1), ("verb", None), ("network", "NONE")):
            with self.subTest(key=key, value=value):
                self.assertEqual(classify.classify(dict(good, **{key: value})), ("REFUSE", "malformed"))
        self.assertEqual(classify.classify(dict(good, extra=1)), ("REFUSE", "malformed"))
        self.assertEqual(classify.classify([("verb", "cat")]), ("REFUSE", "malformed"))


class PublishCase(TreeCase):
    def setUp(self):
        super().setUp()
        self.make({"README.md": b"hello\n", "src/a.py": b"a = 1\n", "src/b.py": b"b = 2\n"})
        self.mount = overlay.Mount(capture.capture_tree(self.root))
        self.branch = self.mount.fork(self.mount.main)

    def plan(self, changes):
        self.branch.commit(changes, self.branch.generation)
        return publish.prepare_publish(self.mount, self.branch, self.root)

    def assert_no_stage(self):
        leftovers = [rel for rel in tree_bytes(self.root) if publish.STAGE_PREFIX in rel]
        self.assertEqual(leftovers, [])


class PublishTests(PublishCase):
    def test_publish_requires_literal_true_approval(self):
        before = tree_bytes(self.root)
        plan = self.plan({"/src/a.py": b"a = 10\n"})
        self.assertEqual(plan.summary, "add=0 modify=1 delete=0")
        self.assertEqual(plan.approval_lines[0], publish.LINES_VERSION)
        self.assertTrue(all(line.isascii() for line in plan.approval_lines))

        class Truthy:
            def __bool__(self):
                return True

        for approved in (1, "yes", "True", 1.0, [True], (True,), Truthy(), None, False, 0):
            with self.subTest(approved=repr(approved)):
                with self.assertRaises(ApprovalRefused) as ctx:
                    publish.issue_approval(plan, approved=approved)
                self.assertEqual(ctx.exception.code, "not_approved")
        self.assertEqual(self.mount.tokens, {})
        with self.assertRaises(TypeError):
            publish.issue_approval(plan, True)
        forged = publish.ApprovalToken("00" * 16, plan.digest, plan.branch_id, plan.generation)
        seen = [outcome(publish.materialize, plan, token) for token in (None, "token", forged)]
        self.assertEqual(seen, [("ApprovalRefused", "no_token"), ("ApprovalRefused", "no_token"),
                                ("ApprovalRefused", "replay_or_unknown")])
        self.assertEqual(tree_bytes(self.root), before)
        token = publish.issue_approval(plan, approved=True)
        result = publish.materialize(plan, token)
        self.assertEqual((result.written, result.deleted, result.verified), (("/src/a.py",), (), True))
        self.assertEqual(read(self.root, "src/a.py"), b"a = 10\n")
        with self.assertRaises(ApprovalRefused) as ctx:
            publish.materialize(plan, token)
        self.assertEqual(ctx.exception.code, "replay_or_unknown")
        self.assert_no_stage()
        # A token of one plan never serves another, and is spent by the attempt.
        mount = overlay.Mount(capture.capture_tree(self.root))
        one, two = mount.fork(mount.main), mount.fork(mount.main)
        one.commit({"/README.md": b"one\n"}, 0)
        two.commit({"/README.md": b"two\n"}, 0)
        plan_one = publish.prepare_publish(mount, one, self.root)
        plan_two = publish.prepare_publish(mount, two, self.root)
        token_one = publish.issue_approval(plan_one, approved=True)
        with self.assertRaises(ApprovalRefused) as ctx:
            publish.materialize(plan_two, token_one)
        self.assertEqual(ctx.exception.code, "mismatch")
        with self.assertRaises(ApprovalRefused):
            publish.materialize(plan_one, token_one)
        # A branch that moved after approval is refused.
        token = publish.issue_approval(plan_one, approved=True)
        one.commit({"/README.md": b"later\n"}, 1)
        with self.assertRaises(PublishRefused) as ctx:
            publish.materialize(plan_one, token)
        self.assertEqual(ctx.exception.code, "stale_generation")
        self.assertEqual(read(self.root, "README.md"), b"hello\n")

    def test_publish_detects_change_during_review(self):
        plan = self.plan({"/src/a.py": b"a = 10\n"})
        for rel, data in (("src/a.py", b"edited by hand\n"), ("README.md", b"other edit\n"), ("new.txt", b"n\n")):
            with self.subTest(rel=rel):
                original = read(self.root, rel) if os.path.exists(os.path.join(self.root, rel)) else None
                token = publish.issue_approval(plan, approved=True)
                write(self.root, rel, data)
                expected = tree_bytes(self.root)
                with self.assertRaises(PublishRefused) as ctx:
                    publish.materialize(plan, token)
                self.assertEqual(ctx.exception.code, "host_changed")
                self.assertEqual(tree_bytes(self.root), expected)
                self.assert_no_stage()
                if original is None:
                    os.unlink(os.path.join(self.root, rel))
                else:
                    write(self.root, rel, original)
        # A change between the tree check and the file's own swap is refused there too.
        token = publish.issue_approval(plan, approved=True)
        real = publish._verify_host

        def verify_then_edit(p):
            real(p)
            write(self.root, "src/a.py", b"raced\n")

        with mock.patch.object(publish, "_verify_host", verify_then_edit):
            with self.assertRaises(PublishRefused) as ctx:
                publish.materialize(plan, token)
        self.assertIn(ctx.exception.code, ("host_changed", "rolled_back"))
        self.assertIn("host_changed", str(ctx.exception))
        self.assertEqual(read(self.root, "src/a.py"), b"raced\n")
        self.assert_no_stage()

    def test_publish_windows_multi_file_refused(self):
        plan = self.plan({"/src/a.py": b"a = 10\n", "/src/b.py": None, "/docs/new.md": b"new\n"})
        self.assertEqual(plan.summary, "add=1 modify=1 delete=1")
        before = tree_bytes(self.root)
        platforms = ["nt"] + ([None] if os.name == "nt" else [])
        for platform in platforms:
            with self.subTest(platform=platform):
                token = publish.issue_approval(plan, approved=True)
                with mock.patch.object(publish, "_verify_host", side_effect=AssertionError("read before refusal")):
                    with self.assertRaises(PublishRefused) as ctx:
                        publish.materialize(plan, token, platform=platform)
                self.assertEqual(ctx.exception.code, "windows_multi_file")
                self.assertEqual(tree_bytes(self.root), before)
        # One file at a time still publishes on Windows, checked and swapped.
        for changes, rel, expected in (({"/src/a.py": b"a = 10\n"}, "src/a.py", b"a = 10\n"),
                                       ({"/deep/er/new.txt": b"fresh\n"}, "deep/er/new.txt", b"fresh\n"),
                                       ({"/README.md": None}, "README.md", None)):
            with self.subTest(single=rel):
                mount = overlay.Mount(capture.capture_tree(self.root))
                branch = mount.fork(mount.main)
                branch.commit(changes, 0)
                single = publish.prepare_publish(mount, branch, self.root)
                result = publish.materialize(single, publish.issue_approval(single, approved=True), platform="nt")
                self.assertTrue(result.verified)
                path = os.path.join(self.root, *rel.split("/"))
                if expected is None:
                    self.assertFalse(os.path.exists(path))
                else:
                    self.assertEqual(read(self.root, rel), expected)
        self.assert_no_stage()

    def test_publish_refuses_wrong_root_and_branch(self):
        with self.assertRaises(PublishRefused) as ctx:
            publish.prepare_publish(self.mount, self.branch, os.path.join(self.root, "src"))
        self.assertEqual(ctx.exception.code, "wrong_root")
        other = overlay.Mount(capture.capture_tree(self.root))
        with self.assertRaises(PublishRefused) as ctx:
            publish.prepare_publish(other, self.branch, self.root)
        self.assertEqual(ctx.exception.code, "bad_branch")
        memory = overlay.Mount(capture.snapshot_from_files({"/a": b"a"}))
        with self.assertRaises(PublishRefused) as ctx:
            publish.prepare_publish(memory, memory.main, self.root)
        self.assertEqual(ctx.exception.code, "wrong_root")
        empty = publish.prepare_publish(self.mount, self.branch, self.root)
        result = publish.materialize(empty, publish.issue_approval(empty, approved=True))
        self.assertEqual((result.written, result.method), ((), "none"))

    def test_publish_refuses_excluded_top_level_paths(self):
        for bad in ("/.git/new", "/.GIT/HEAD"):
            with self.subTest(path=bad):
                branch = self.mount.fork(self.mount.main)
                branch.commit({bad: b"x\n"}, 0)
                with self.assertRaises(PublishRefused) as ctx:
                    publish.prepare_publish(self.mount, branch, self.root)
                self.assertEqual(ctx.exception.code, "excluded_path")
                self.assertEqual(self.mount.tokens, {})

    def test_publish_windows_preserves_concurrent_edit_on_modify_and_delete(self):
        for action, changes in (("modify", {"/src/a.py": b"approved\n"}), ("delete", {"/src/a.py": None})):
            with self.subTest(action=action):
                case_root = self.sub("win_race_" + action)
                self.make({"src/a.py": b"original\n"}, case_root)
                mount = overlay.Mount(capture.capture_tree(case_root))
                branch = mount.fork(mount.main)
                branch.commit(changes, 0)
                plan = publish.prepare_publish(mount, branch, case_root)
                token = publish.issue_approval(plan, approved=True)
                raced = []
                real_rename = os.rename

                def race_before_displace(src, dst, *args, **kwargs):
                    if not raced and str(dst).endswith(".bak"):
                        raced.append(True)
                        write(case_root, "src/a.py", b"concurrent_edit\n")
                    return real_rename(src, dst, *args, **kwargs)

                with mock.patch.object(publish.os, "rename", race_before_displace):
                    with self.assertRaises(PublishRefused) as ctx:
                        publish.materialize(plan, token, platform="nt")
                self.assertTrue(raced)
                self.assertEqual(ctx.exception.code, "host_changed")
                self.assertEqual(read(case_root, "src/a.py"), b"concurrent_edit\n")
                self.assertFalse(any(name.startswith(publish.STAGE_PREFIX)
                                     for name in os.listdir(os.path.join(case_root, "src"))))


@unittest.skipIf(os.name == "nt", POSIX_ONLY)
class PosixPublishTests(PublishCase):
    def test_publish_posix_multi_file_under_umask_002(self):
        os.chmod(os.path.join(self.root, "src", "a.py"), 0o644)
        self.mount = overlay.Mount(capture.capture_tree(self.root))
        self.branch = self.mount.fork(self.mount.main)
        old = os.umask(0o002)
        try:
            plan = self.plan({"/src/a.py": b"a = 10\n", "/src/b.py": None, "/new/dir/f.txt": b"f\n",
                              "/README.md": b"hi\n"})
            result = publish.materialize(plan, publish.issue_approval(plan, approved=True))
        finally:
            os.umask(old)
        self.assertTrue(result.verified)
        self.assertIn(result.method, ("exchange", "replace"))
        self.assertEqual(read(self.root, "src/a.py"), b"a = 10\n")
        self.assertFalse(os.path.exists(os.path.join(self.root, "src", "b.py")))
        self.assertEqual(read(self.root, "new/dir/f.txt"), b"f\n")
        mode = lambda rel: stat.S_IMODE(os.lstat(os.path.join(self.root, *rel.split("/"))).st_mode)  # noqa: E731
        self.assertEqual((mode("new"), mode("new/dir"), mode("new/dir/f.txt")), (0o700, 0o700, 0o600))
        self.assertEqual(mode("src/a.py"), 0o644)
        self.assert_no_stage()

    def test_publish_posix_rolls_back_every_step(self):
        before = tree_bytes(self.root)
        plan = self.plan({"/README.md": b"one\n", "/src/a.py": b"two\n", "/src/b.py": None, "/n/x.txt": b"x\n"})
        real = os.rename
        calls = []

        def failing(*args, **kwargs):
            # The removal of /src/b.py is the last step: every step before it has landed and must be undone.
            calls.append(args)
            if args[0] == "b.py":
                raise OSError(5, "simulated failure")
            return real(*args, **kwargs)

        for exchange in (True, False):
            with self.subTest(exchange=exchange):
                calls.clear()
                token = publish.issue_approval(plan, approved=True)
                patches = [mock.patch.object(publish.os, "rename", failing),
                           mock.patch.object(publish, "_by_fd_supported", return_value=True)]
                if not exchange:
                    patches.append(mock.patch.object(publish, "_rename2_fn", return_value=None))
                for patch in patches:
                    patch.start()
                try:
                    with self.assertRaises(PublishRefused) as ctx:
                        publish.materialize(plan, token)
                finally:
                    for patch in reversed(patches):
                        patch.stop()
                self.assertEqual(ctx.exception.code, "rolled_back")
                self.assertIn(("b.py",), [args[:1] for args in calls])
                self.assertEqual(tree_bytes(self.root), before)
                self.assert_no_stage()

    def test_publish_posix_rolls_back_moved_parent_outside_root(self):
        for stage in ("before_swap", "after_check"):
            with self.subTest(stage=stage):
                case_root = self.sub("moved_" + stage)
                self.make({"dir/a": b"old\n"}, case_root)
                sibling = os.path.join(os.path.dirname(case_root), "sibling_" + stage)
                mount = overlay.Mount(capture.capture_tree(case_root))
                branch = mount.fork(mount.main)
                branch.commit({"/dir/a": b"new\n"}, 0)
                plan = publish.prepare_publish(mount, branch, case_root)
                token = publish.issue_approval(plan, approved=True)
                moved = []
                real_open = os.open
                real_rename = os.rename

                def move_on_open(path, flags, *args, **kwargs):
                    fd = real_open(path, flags, *args, **kwargs)
                    if path == "dir" and kwargs.get("dir_fd") is not None and not moved:
                        moved.append(True)
                        real_rename(os.path.join(case_root, "dir"), sibling)
                    return fd

                def move_on_swap(src, dst, *args, **kwargs):
                    if src == "a" and not moved:
                        moved.append(True)
                        real_rename(os.path.join(case_root, "dir"), sibling)
                    return real_rename(src, dst, *args, **kwargs)

                patches = [mock.patch.object(publish, "_by_fd_supported", return_value=True)]
                if stage == "before_swap":
                    patches.append(mock.patch.object(publish.os, "open", move_on_open))
                else:
                    patches.append(mock.patch.object(publish, "_rename2_fn", return_value=None))
                    patches.append(mock.patch.object(publish.os, "rename", move_on_swap))
                for patch in patches:
                    patch.start()
                try:
                    with self.assertRaises(PublishRefused) as ctx:
                        publish.materialize(plan, token)
                finally:
                    for patch in reversed(patches):
                        patch.stop()
                self.assertTrue(moved)
                self.assertEqual(ctx.exception.code, "rolled_back")
                self.assertIn("host_changed", ctx.exception.detail)
                self.assertEqual(read(sibling, "a"), b"old\n")
                self.assertFalse(any(name.startswith(publish.STAGE_PREFIX) for name in os.listdir(case_root)))


class EscalationTests(unittest.TestCase):
    def setUp(self):
        self.mount = overlay.Mount(capture.snapshot_from_files({"/src/a.py": b"a\n", "/data/x.csv": b"1,2\n"}))
        self.branch = self.mount.fork(self.mount.main)

    def record(self, plan=None, **kwargs):
        kwargs.setdefault("grants", ["apply_patch", "cat", "glob", "ls", "search", "stat"])
        kwargs.setdefault("expected_writes", ["/out/result.txt"])
        return escalate.build_record(self.branch, plan or plan_for(), **kwargs)

    def test_escalation_record_closed_schema(self):
        record = self.record()
        self.assertEqual(sorted(record), sorted(escalate.FIELDS))
        self.assertEqual((record["schema"], record["reason"], record["adapter"]),
                         ("lazy_vfs.v1", "wasm_module", "wasm_contract.v1"))
        self.assertEqual(record["visible_tree_digest"], self.branch.view().tree_digest())
        self.assertEqual(escalate.decode_record(escalate.encode_record(record)), record)
        digest = record["visible_tree_digest"]

        def changed(**fields):
            out = dict(record)
            out.update(fields)
            return out

        without = dict(record)
        del without["grants"]
        cases = [
            (dict(record, extra=1), "unknown_field"), (without, "missing_field"),
            (changed(schema="lazy_vfs.v2"), "bad_schema"),
            (changed(generation=True), "bad_generation"), (changed(generation=-1), "bad_generation"),
            (changed(generation="0"), "bad_generation"),
            (changed(visible_tree_digest=digest.upper()), "bad_hash"),
            (changed(visible_tree_digest=digest[:63]), "bad_hash"),
            (changed(visible_tree_digest=digest + "0"), "bad_hash"),
            (changed(ro_mount_hashes={"/": "xyz"}), "bad_hash"), (changed(ro_mount_hashes={}), "bad_mounts"),
            (changed(ro_mount_hashes={"C:\\src": digest}), "bad_name"),
            (changed(ro_mount_hashes=[("/", digest)]), "bad_mounts"),
            (changed(grants=["network"]), "network_refused"), (changed(grants=["cat", "network"]), "network_refused"),
            (changed(grants=["stat", "cat"]), "bad_grants"), (changed(grants=["cat", "cat"]), "bad_grants"),
            (changed(grants=["exec"]), "bad_grants"), (changed(grants=("cat",)), "bad_grants"),
            (changed(expected_writes=["/a/../b"]), "bad_name"), (changed(expected_writes=["/"]), "undeclared_write"),
            (changed(expected_writes=["/b", "/a"]), "bad_writes"),
            (changed(grants=["cat"], expected_writes=["/out/result.txt"]), "bad_writes"),
            (changed(reason="needs_gpu"), "reason_mismatch"), (changed(adapter="os_sandbox.v1"), "adapter_mismatch"),
            (changed(plan=plan_for(executable="none", verb="cat")), "not_an_escalation"),
            (changed(plan=plan_for(privileged=True)), "not_an_escalation"),
            (changed(plan=dict(plan_for(), extra=1)), "bad_plan"), (changed(plan=plan_for(needs_gpu=1)), "bad_plan"),
            ([record], "bad_record"),
        ]
        for bad, code in cases:
            with self.subTest(code=code, bad=repr(bad)[:60]):
                with self.assertRaises(RecordRefused) as ctx:
                    escalate.validate_record(bad)
                self.assertEqual(ctx.exception.code, code)
        mounts = escalate.build_record(self.branch, plan_for(), grants=["cat", "apply_patch"],
                                       expected_writes=["/src/new.py"], ro_mounts={"/src": digest})
        self.assertEqual(mounts["ro_mount_hashes"], {"/src": digest})
        with self.assertRaises(RecordRefused) as ctx:
            escalate.build_record(self.branch, plan_for(), grants=["cat", "apply_patch"],
                                  expected_writes=["/data/y.csv"], ro_mounts={"/src": digest})
        self.assertEqual(ctx.exception.code, "undeclared_write")
        raw = escalate.encode_record(record)
        twice = raw[:-1] + b',"schema":"lazy_vfs.v1"}'
        for blob, code in ((twice, "duplicate_field"), (b"\xff", "bad_record"), ("{}", "bad_record")):
            with self.subTest(raw=blob[:20]):
                with self.assertRaises(RecordRefused) as ctx:
                    escalate.decode_record(blob)
                self.assertEqual(ctx.exception.code, code)
        gpu = self.record(plan_for(needs_gpu=True, executable="known"))
        self.assertEqual((gpu["reason"], gpu["adapter"]), ("needs_gpu", "remote_hand.v1"))
        tool = self.record(plan_for(executable="known"))
        self.assertEqual((tool["reason"], tool["adapter"]), ("host_tool", "os_sandbox.v1"))

    def test_wasm_adapter_contract(self):
        record = self.record()
        adapter = escalate.WasmAdapterContract(record)
        self.assertTrue(adapter.contract_only)
        mapping = escalate.WASI_CAPABILITIES
        self.assertEqual(len(set(mapping.values())), len(mapping))
        self.assertEqual(set(mapping), set(ops.FAST_PATH_VERBS))
        self.assertEqual(set(adapter.capabilities), set(mapping.values()))
        for capability in mapping.values():
            self.assertFalse(polyglot_abi.is_reserved(capability), capability)
        for verb, capability in mapping.items():
            with self.subTest(verb=verb):
                path = "/out/result.txt" if verb == "apply_patch" else "/src/a.py"
                self.assertEqual(adapter.check(verb, path), capability)
        for verb, path, code in (("network", "/src/a.py", "network_refused"), ("exec", "/src/a.py", "not_granted"),
                                 ("cat", "C:\\Windows\\win.ini", "undeclared_path"),
                                 ("cat", "/etc/../passwd", "undeclared_path"),
                                 ("cat", "//server/share", "undeclared_path"),
                                 ("apply_patch", "/src/a.py", "undeclared_path"),
                                 ("apply_patch", "/out/other.txt", "undeclared_path")):
            with self.subTest(verb=verb, path=path):
                with self.assertRaises(RecordRefused) as ctx:
                    adapter.check(verb, path)
                self.assertEqual(ctx.exception.code, code)
        narrow = escalate.WasmAdapterContract(escalate.build_record(
            self.branch, plan_for(), grants=["cat"], ro_mounts={"/src": record["visible_tree_digest"]}))
        self.assertEqual(narrow.capabilities, ("wasi.fs_read",))
        for verb, path, code in (("ls", "/src", "not_granted"), ("cat", "/data/x.csv", "undeclared_path"),
                                 ("apply_patch", "/src/a.py", "not_granted")):
            with self.subTest(narrow=verb, path=path):
                with self.assertRaises(RecordRefused) as ctx:
                    narrow.check(verb, path)
                self.assertEqual(ctx.exception.code, code)
        self.assertEqual(narrow.check("cat", "/src/a.py"), "wasi.fs_read")
        self.assertEqual(adapter.preopens()[0], ("/", "ro", record["visible_tree_digest"]))
        with self.assertRaises(RecordRefused) as ctx:
            adapter.run()
        self.assertEqual(ctx.exception.code, "contract_only")
        with self.assertRaises(RecordRefused) as ctx:
            escalate.WasmAdapterContract(self.record(plan_for(executable="known")))
        self.assertEqual(ctx.exception.code, "wrong_adapter")
        # Results come back on a new fork; the parent branch is left exactly as it was.
        before = (self.branch.generation, self.branch.head, dict(self.branch.view().items()))
        child = escalate.import_result(self.mount, self.branch, {"/out/result.txt": b"done\n"}, record=record)
        self.assertEqual((self.branch.generation, self.branch.head, dict(self.branch.view().items())), before)
        self.assertEqual((child.parent, child.generation, ops.cat(child, "/out/result.txt")),
                         (self.branch.id, 1, b"done\n"))
        with self.assertRaises(RecordRefused) as ctx:
            escalate.import_result(self.mount, self.branch, {"/src/a.py": b"x"}, record=record)
        self.assertEqual(ctx.exception.code, "undeclared_write")
        self.branch.commit({"/moved.txt": b"m"}, self.branch.generation)
        with self.assertRaises(RecordRefused) as ctx:
            escalate.import_result(self.mount, self.branch, {"/out/result.txt": b"late"}, record=record)
        self.assertEqual(ctx.exception.code, "stale_generation")
        free = escalate.import_result(self.mount, self.branch, {"/src/a.py": None, "/n.txt": b"n"})
        self.assertEqual(sorted(name for name, _ in free.view().items()), ["/data/x.csv", "/moved.txt", "/n.txt"])
        self.assertEqual(ops.cat(self.branch, "/src/a.py"), b"a\n")


if __name__ == "__main__":
    unittest.main()
