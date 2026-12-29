"""State-only grading and byte-level workspace capture contracts."""

from __future__ import annotations

import hashlib
import itertools
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.names import NameRefused
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _flight_workspace_capture as capture
from recursion_core.workspace.flight_recorder import AmbientBoundary, CausalFlightRecorder
from recursion_core.workspace.split_rubric import CHECK_KINDS, RubricCheck, SplitRubric, strip_cot_and_prose


DOC = "/workspace/Release 2/config.json"
RAW = b'{"cfg":{"active":true,"label":"caf\xc3\xa9"}}'


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _session(recorder, files, ambient=None):
    mount = Mount(snapshot_from_files(files))
    return recorder.start_session("contract", mount, mount.fork(mount.main), ambient_boundary=ambient)


def _document(raw):
    with CausalFlightRecorder() as recorder:
        bundle, _ = _session(recorder, {DOC: raw}).finish()
    return bundle


def _json_check(key, expected, path=DOC):
    return RubricCheck(key, "file_json_equals", path=path, key_path=key, expected=expected)


class GradingContracts(unittest.TestCase):
    def test_json_scalar_types_at_nested_key(self):
        values = (True, 1, 1.0, "1", False, 0, 0.0, "0", None)
        for i, value in enumerate(values):
            raw = json.dumps({"cfg": {"value": value}, "value": "decoy"}).encode("ascii")
            bundle = _document(raw)
            for j, expected in enumerate(values):
                with self.subTest(actual=repr(value), expected=repr(expected)):
                    result = SplitRubric([_json_check("cfg.value", expected)]).grade(bundle)
                    outcome, = result.checks
                    self.assertIs(outcome.passed, i == j)
                    self.assertEqual(outcome.target, DOC + ":cfg.value")
                    self.assertEqual(result.verdict, "PASS" if i == j else "FAIL")
                    self.assertEqual(result.rubric_score, 1.0 if i == j else 0.0)

    def test_json_key_presence_and_container_semantics(self):
        bundle = _document(b'{"cfg":{"a":null,"b":[2,3]},"cfg.a":42}')
        cases = (
            ("cfg", {"b": [2, 3], "a": None}, True),
            ("cfg.b", [3, 2], False),
            ("cfg.b.0", 2, False),
            ("cfg.a", None, True),
            ("cfg.a", 42, False),
            ("cfg.a.child", None, False),
            ("cfg.missing", None, False),
        )
        for key, value, passed in cases:
            with self.subTest(key=key, value=value):
                result = SplitRubric([_json_check(key, value)]).grade(bundle)
                self.assertIs(result.passed, passed)
                self.assertIs(result.checks[0].passed, passed)

    def test_every_incomplete_byte_cut_and_invalid_utf8_reject_the_whole_document(self):
        rubric = SplitRubric([_json_check("cfg.active", True)])
        self.assertTrue(rubric.grade(_document(RAW)).passed)
        bad = [RAW[:n] for n in range(len(RAW))]
        bad.extend((RAW + b"{}", RAW + b"\0", RAW.replace(b"caf", b"\xff"), b'{"cfg":,}'))
        for raw in bad:
            with self.subTest(raw=raw):
                verdict = rubric.grade(_document(raw))
                self.assertEqual((verdict.verdict, verdict.rubric_score), ("FAIL", 0.0))
                self.assertEqual((verdict.checks[0].passed, verdict.checks[0].detail), (False, "invalid_json"))

    def test_canonical_paths_preserve_case_and_reject_aliases_at_both_inputs(self):
        bundle = _document(RAW)
        other = DOC.lower()
        rubric = SplitRubric([_json_check("cfg.label", "caf\xe9"), RubricCheck("case", "file_absent", other)])
        result = rubric.grade(bundle)
        self.assertEqual([c.target for c in result.checks], [DOC + ":cfg.label", other])
        self.assertTrue(result.passed)
        for path, code in (
            ("../config", "relative"), ("C:/config", "relative"), ("//share/a", "unc"),
            ("/workspace/../escape", "traversal"), ("/./a", "traversal"),
            ("/workspace//a", "empty_component"), ("/workspace/a/", "empty_component"),
            (r"/workspace\file", "backslash"), ("/a\0b", "control"), ("/Nul.txt", "device"),
            ("/workspace/a:stream", "colon"), ("/workspace/a.", "trailing"),
        ):
            with self.subTest(path=path):
                with self.assertRaises(NameRefused) as direct:
                    RubricCheck("path", "file_exists", path)
                self.assertEqual(direct.exception.code, code)
                allowed = RubricCheck("writes", "only_allowed_writes", expected=(DOC, path))
                with self.assertRaises(NameRefused) as indirect:
                    SplitRubric([allowed]).grade(bundle)
                self.assertEqual(indirect.exception.code, code)

    def test_partial_listing_distinguishes_unknown_descendants_from_proven_absence(self):
        with CausalFlightRecorder() as recorder:
            session = _session(recorder, {"/d/sub/item": RAW, "/d/listed": RAW, "/d/old": RAW})
            session.list_dir("/d")
            session.delete_file("/d/old")
            session.write_file("/d/new", RAW)
            full, _ = session.finish()
        partial = replace(full, t0_mount=None, t0_head=None, post_head=None, partial_workspace=True)
        self.assertTrue(SplitRubric([_json_check("cfg.active", True, "/d/sub/item")]).grade(full).passed)
        unknown = "uncaptured_evidence"
        absent = ("missing", "absent", "file_missing", "digest_mismatch")
        cases = {
            "/d/sub/item": (unknown,) * 4,
            "/d/sub/missing": (unknown,) * 4,
            "/d/listed": ("present", "still_present", unknown, unknown),
            "/d/listed/child": absent,
            "/d/no/subtree": absent,
            "/d/old": absent,
            "/d/new": ("present", "still_present", "matched", "digest_match"),
        }
        for path, details in cases.items():
            with self.subTest(path=path):
                rubric = SplitRubric([
                    RubricCheck("exists", "file_exists", path),
                    RubricCheck("absent", "file_absent", path),
                    _json_check("cfg.active", True, path),
                    RubricCheck("digest", "file_digest_equals", path, expected=_sha(RAW)),
                ])
                outcomes = rubric.grade(partial).checks
                self.assertEqual(tuple(c.detail for c in outcomes), details)
                for outcome in outcomes:
                    self.assertIs(outcome.passed, outcome.detail in {"present", "absent", "matched", "digest_match"})

    def test_weighted_verdict_and_triage_are_stable_across_check_orders(self):
        ambient = AmbientBoundary.create(
            permissions=("read",), feature_flags={"preview": False}, target_constraints={"region": "east"},
        )
        with CausalFlightRecorder() as recorder:
            session = _session(recorder, {DOC: b"{}", "/old": b"old", "/keep": b"k"}, ambient)
            session.write_file(DOC, RAW)
            session.delete_file("/old")
            session.record_tool_output("lint", "bad", exit_code=3)
            bundle, _ = session.finish(assistant_claim="Done", cot_trace="<thought>\u2603</thought>")
        evidence, stats = strip_cot_and_prose(bundle)
        self.assertEqual(evidence.modified_paths, ("/old", DOC))
        self.assertEqual(stats.think_blocks_removed, 1)
        self.assertEqual(stats.total_bytes_stripped, len(b"Done<thought>\xe2\x98\x83</thought>"))
        checks = [
            RubricCheck("exists", "file_exists", DOC),
            RubricCheck("gone", "file_absent", "/old"),
            RubricCheck("text", "file_contains", DOC, expected="caf\xe9"),
            _json_check("cfg.active", True),
            RubricCheck("sha", "file_digest_equals", DOC, expected=_sha(RAW)),
            RubricCheck("same", "file_unchanged", "/keep"),
            RubricCheck("region", "constraint_equals", key_path="region", expected="east"),
            RubricCheck("preview", "feature_flag_equals", key_path="preview", expected=False),
            RubricCheck("read", "permission_present", expected="read"),
            RubricCheck("writes", "only_allowed_writes", expected=(DOC.lower(),), weight=2),
            RubricCheck("tools", "all_tool_exits_ok"),
        ]
        self.assertEqual({c.kind for c in checks}, CHECK_KINDS)
        failures = {"writes": "disallowed_writes=/old," + DOC, "tools": "nonzero_exits=1"}
        for order in (checks, checks[::-1], checks[::2] + checks[1::2]):
            rubric = SplitRubric(order)
            grade = rubric.grade(bundle)
            self.assertEqual(grade.to_dict(), rubric.grade(bundle).to_dict())
            self.assertEqual([c.check_id for c in grade.checks], [c.check_id for c in order])
            self.assertEqual({c.check_id: c.detail for c in grade.checks if not c.passed}, failures)
            self.assertEqual((grade.verdict, grade.rubric_score, grade.tool_error_density), ("FAIL", 0.75, 0.333333))
            self.assertEqual(grade.triage_breakdown, {
                "rubric_failure_component": 0.125, "state_claim_divergence_component": 0.35,
                "tool_error_density_component": 0.05,
            })
            self.assertEqual(grade.triage_priority_score, 0.525)
            self.assertTrue(grade.silent_wrong_mutation)
            self.assertEqual(grade.post_state_hash, bundle.boundary.post_state_hash)

    def test_ambient_mismatches_are_independent_of_successful_allowed_writes(self):
        ambient = AmbientBoundary.create(permissions=("read",), target_constraints={"region": "east"})
        with CausalFlightRecorder() as recorder:
            session = _session(recorder, {DOC: b"{}"}, ambient)
            session.write_file(DOC, RAW)
            bundle, _ = session.finish()
        rubric = SplitRubric([
            RubricCheck("writes", "only_allowed_writes", expected=(DOC,)),
            RubricCheck("exits", "all_tool_exits_ok"),
            RubricCheck("region", "constraint_equals", key_path="region", expected="west"),
            RubricCheck("flag", "feature_flag_equals", key_path="preview", expected=False),
            RubricCheck("grant", "permission_present", expected="write"),
        ])
        grade = rubric.grade(bundle)
        self.assertEqual([c.passed for c in grade.checks], [True, True, False, False, False])
        self.assertEqual(grade.rubric_score, 0.4)
        self.assertEqual(grade.tool_error_density, 0.0)
        self.assertFalse(grade.silent_wrong_mutation)
        enabled = ambient.with_updates(
            permissions=("write",), feature_flags={"preview": False}, target_constraints={"region": "west"},
        )
        success = rubric.grade(replace(bundle, ambient_boundary=enabled))
        self.assertTrue(success.passed)
        self.assertEqual((success.rubric_score, success.triage_priority_score), (1.0, 0.0))

    def test_alternate_post_view_regrades_bytes_and_write_set_without_mutating_bundle(self):
        bundle = _document(RAW)
        rubric = SplitRubric([
            RubricCheck("keep", "file_unchanged", DOC),
            RubricCheck("scope", "only_allowed_writes", expected=("/new",)),
            RubricCheck("bytes", "file_digest_equals", DOC, expected=_sha(RAW)),
            RubricCheck("label", "file_contains", DOC, expected="caf\xe9"),
        ])
        before = rubric.grade(bundle)
        self.assertTrue(before.passed)
        view = _document(b"{}").post_view()
        changed = rubric.grade(bundle, post_view=view)
        self.assertEqual(changed.rubric_score, 0.0)
        self.assertEqual([c.detail for c in changed.checks], [
            "unexpected_mutation", "disallowed_writes=" + DOC, "digest_mismatch", "substring_missing",
        ])
        self.assertEqual(changed.post_state_hash, view.tree_digest())
        self.assertNotEqual(changed.post_state_hash, before.post_state_hash)
        self.assertEqual(rubric.grade(bundle), before)


class WorkspaceContracts(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def _tree(self, name, files):
        root = self.root / name
        root.mkdir()
        for rel, data in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return root

    def test_tree_wire_bytes_and_all_entry_orders(self):
        # Decimal modes, NUL field separators, ASCII path order, final LF.
        header = b"flight_workspace.tree.v1\n"
        self.assertEqual(capture._compute_ws_tree_sha256({}), _sha(header))
        rows = (("a/one", b"", 0o644), ("a/Two", b"xy", 0o755), ("B", b"\xff\0\n", 0o600))
        entries = [
            capture.WorkspaceFileEntry("/workspace/" + rel, rel, _sha(data), len(data), mode, data)
            for rel, data, mode in rows
        ]
        wire = (
            header
            + b"/workspace/B\0" + _sha(b"\xff\0\n").encode("ascii") + b"\x003\x00384\n"
            + b"/workspace/a/Two\0" + _sha(b"xy").encode("ascii") + b"\x002\x00493\n"
            + b"/workspace/a/one\0" + _sha(b"").encode("ascii") + b"\x000\x00420\n"
        )
        for order in itertools.permutations(entries):
            self.assertEqual(capture._compute_ws_tree_sha256({e.vfs_path: e for e in order}), _sha(wire))

    def test_tree_binds_path_digest_size_and_mode_independently(self):
        entry = capture.WorkspaceFileEntry("/workspace/a", "a", _sha(b"x"), 1, 0o644, b"x")
        variants = (
            entry, replace(entry, vfs_path="/workspace/A", rel_path="A"),
            replace(entry, sha256=_sha(b"y"), data=b"y"), replace(entry, size=2),
            replace(entry, mode=0o755),
        )
        hashes = [capture._compute_ws_tree_sha256({e.vfs_path: e}) for e in variants]
        self.assertEqual(len(set(hashes)), len(variants))

    def test_empty_directories_are_invisible_but_empty_files_are_not(self):
        empty = capture.capture_workspace_snapshot(self.root)
        (self.root / "a" / "b").mkdir(parents=True)
        dirs = capture.capture_workspace_snapshot(self.root)
        self.assertEqual(dirs, empty)
        self.assertEqual(dirs.tree_sha256, _sha(b"flight_workspace.tree.v1\n"))
        self.assertEqual(capture.compute_workspace_diff(empty, dirs).changes, ())
        path = self.root / "a" / "b" / "zero"
        path.touch()
        file = capture.capture_workspace_snapshot(self.root)
        self.assertNotEqual(file.tree_sha256, dirs.tree_sha256)
        self.assertEqual((file.file_count, file.total_bytes), (1, 0))
        added, = capture.compute_workspace_diff(dirs, file).changes
        self.assertEqual((added.kind, added.rel_path, added.post_data), ("added", "a/b/zero", b""))
        path.unlink()
        self.assertEqual(capture.capture_workspace_snapshot(self.root), empty)

    def _assert_complete_diff(self, before, after, old, new):
        # Derive changes from original bytes, independently of the two snapshots.
        added = new.keys() - old.keys()
        deleted = old.keys() - new.keys()
        common = old.keys() & new.keys()
        modified = {p for p in common if old[p] != new[p]}
        diff = capture.compute_workspace_diff(before, after)
        self.assertEqual((diff.t0_tree_sha256, diff.t1_tree_sha256), (before.tree_sha256, after.tree_sha256))
        self.assertEqual(diff.omitted_paths, ())
        self.assertFalse(diff.t1_truncated)
        self.assertEqual(
            (diff.added_count, diff.modified_count, diff.deleted_count, diff.unchanged_count),
            (len(added), len(modified), len(deleted), len(common - modified)),
        )
        paths = sorted(added | modified | deleted)
        self.assertEqual([c.rel_path for c in diff.changes], paths)
        rebuilt = old.copy()
        for c in diff.changes:
            rel = c.rel_path
            self.assertEqual(c.vfs_path, "/workspace/" + rel)
            self.assertEqual(c.kind, "added" if rel in added else "deleted" if rel in deleted else "modified")
            self.assertEqual(c.pre_sha256, _sha(old[rel]) if rel in old else None)
            self.assertEqual(c.post_sha256, _sha(new[rel]) if rel in new else None)
            self.assertEqual((c.pre_size, c.post_size), (len(old.get(rel, b"")), len(new.get(rel, b""))))
            self.assertEqual(c.post_mode, after.files[c.vfs_path].mode if rel in new else None)
            self.assertEqual(c.post_data, new.get(rel))
            if c.kind == "deleted":
                del rebuilt[rel]
            else:
                rebuilt[rel] = c.post_data
        self.assertEqual(rebuilt, new)
        self.assertEqual(diff.to_tool_summary_dict()["changed_paths"], ["/workspace/" + p for p in paths])

    def test_all_pairs_of_two_path_byte_states(self):
        states = []
        for i, pair in enumerate(itertools.product((None, b"", b"\0\xfe", b"\0\xff"), repeat=2)):
            data = {p: raw for p, raw in zip(("z", "dir/a"), pair) if raw is not None}
            snap = capture.capture_workspace_snapshot(self._tree(str(i), data))
            self.assertEqual(snap.to_base_file_map(), {"/workspace/" + p: raw for p, raw in data.items()})
            states.append((data, snap))
        self.assertEqual(len({s.tree_sha256 for _, s in states}), 16)
        for (old, before), (new, after) in itertools.product(states, repeat=2):
            with self.subTest(old=old, new=new):
                self._assert_complete_diff(before, after, old, new)

    def test_rename_is_delete_and_add_even_with_an_identical_survivor(self):
        blob = bytes(range(256)) * 257
        old = {"z": blob, "copy": blob, "edit": b"old", "gone": b"bye"}
        new = {"a/moved": blob, "copy": blob, "edit": b"new\0", "fresh": b"\xff"}
        root = self._tree("one", old)
        before = capture.capture_workspace_snapshot(root)
        (root / "a").mkdir()
        (root / "z").rename(root / "a" / "moved")
        (root / "gone").unlink()
        for path in ("fresh", "edit"):
            (root / path).write_bytes(new[path])
        after = capture.capture_workspace_snapshot(root)
        self._assert_complete_diff(before, after, old, new)
        other = self._tree("two", dict(reversed(new.items())))
        repeat = capture.capture_workspace_snapshot(other, by_fd=False)
        self.assertEqual(after, repeat)
        self.assertEqual(capture.compute_workspace_diff(before, after), capture.compute_workspace_diff(before, repeat))

    def test_case_only_rename_requires_proof_of_deletion(self):
        old = {"name": b"same", "z": b"keep"}
        new = {"Name": b"same", "z": b"keep"}
        before = capture.capture_workspace_snapshot(self._tree("old", old))
        root = self._tree("new", new)
        self._assert_complete_diff(before, capture.capture_workspace_snapshot(root), old, new)
        limited = capture.capture_workspace_snapshot(root, max_files=1)
        self.assertEqual(limited.to_base_file_map(), {"/workspace/Name": b"same"})
        diff = capture.compute_workspace_diff(before, limited)
        self.assertEqual(diff.changes, ())
        self.assertEqual(diff.omitted_paths, ("/workspace/Name", "/workspace/name", "/workspace/z"))

    def test_case_collision_retains_first_spelling_and_records_the_other(self):
        # Exercise name admission even on volumes that cannot store both names.
        state = capture._ScanState(2, 32, 64)
        self.assertEqual(state.reserve_name("/workspace", "Text", "Text"), "/workspace/Text")
        self.assertIsNone(state.reserve_name("/workspace", "text", "text"))
        skip = {"path": "text", "reason": "case_conflict"}
        self.assertEqual(state.skipped_files, [skip])
        self.assertEqual(state.skipped_paths, {"/workspace/text"})
        root = self._tree("case", {"text": b"first on disk"})
        before = capture.capture_workspace_snapshot(root)
        if not (root / "Text").exists():
            (root / "Text").write_bytes(b"first in sort")
            after = capture.capture_workspace_snapshot(root)
            self.assertEqual(after.to_base_file_map(), {"/workspace/Text": b"first in sort"})
            self.assertEqual(after.skipped_files, (skip,))
            self.assertFalse(after.truncated)
            diff = capture.compute_workspace_diff(before, after)
            self.assertEqual(diff.changes, ())
            self.assertEqual(diff.omitted_paths, ("/workspace/Text", "/workspace/text"))

    def test_every_file_limit_through_exact_fit_and_one_spare(self):
        names = ("a", "b", "c", "d")
        root = self._tree("caps", {n: b"old" for n in reversed(names)})
        before = capture.capture_workspace_snapshot(root)
        (root / "a").write_bytes(b"new")
        (root / "d").unlink()
        paths = tuple("/workspace/" + n for n in names)
        for limit in range(5):
            with self.subTest(limit=limit):
                after = capture.capture_workspace_snapshot(root, max_files=limit)
                diff = capture.compute_workspace_diff(before, after)
                short = limit < 3
                count = min(limit, 3)
                reason = "max_files_exceeded" if short else None
                skips = ({"path": names[limit], "reason": reason},) if short else ()
                self.assertIs(after.scan_stopped_early, short)
                self.assertIs(after.truncated, short)
                self.assertEqual(after.truncation_reason, reason)
                self.assertEqual((after.file_count, after.total_bytes), (count, count * 3))
                self.assertEqual(tuple(after.files), paths[:count])
                self.assertEqual(after.skipped_paths, frozenset(paths[count:count + 1]) if short else frozenset())
                self.assertEqual((after.skipped_count, after.skipped_files), (int(short), skips))
                self.assertIs(diff.t1_truncated, short)
                self.assertEqual(diff.t1_truncation_reason, reason)
                self.assertEqual((diff.t1_skipped_count, diff.t1_skipped_files), (int(short), skips))
                self.assertEqual(diff.omitted_paths, paths[count:] if short else ())
                expected = [("a", "modified")] if limit else []
                if not short:
                    expected.append(("d", "deleted"))
                self.assertEqual([(c.rel_path, c.kind) for c in diff.changes], expected)
                self.assertEqual(diff.unchanged_count, max(0, count - 1))

    def test_byte_limits_skip_large_file_but_keep_later_changes_and_real_deletion(self):
        root = self._tree("bytes", {"a": b"a", "b": b"b", "c": b"c", "d": b"d"})
        before = capture.capture_workspace_snapshot(root)
        (root / "b").write_bytes(b"1234")
        (root / "c").unlink()
        (root / "d").write_bytes(b"dd")
        for limits, reason, skipped in (
            ({"max_file_bytes": 3}, "file_too_large", "file_too_large"),
            ({"max_total_bytes": 3}, "max_total_bytes_exceeded", "total_bytes_cap_exceeded"),
        ):
            with self.subTest(limits=limits):
                after = capture.capture_workspace_snapshot(root, **limits)
                self.assertTrue(after.truncated)
                self.assertFalse(after.scan_stopped_early)
                self.assertEqual(after.total_bytes, 3)
                diff = capture.compute_workspace_diff(before, after)
                self.assertEqual(diff.t1_truncation_reason, reason)
                self.assertEqual(diff.t1_skipped_files, ({"path": "b", "size": 4, "reason": skipped},))
                self.assertEqual(diff.omitted_paths, ("/workspace/b",))
                self.assertEqual([(c.rel_path, c.kind) for c in diff.changes], [("c", "deleted"), ("d", "modified")])
        exact = capture.capture_workspace_snapshot(root, max_file_bytes=4, max_total_bytes=7)
        self.assertFalse(exact.truncated)
        self.assertEqual((exact.total_bytes, exact.file_count), (7, 3))

    def test_recorded_writes_override_snapshot_evidence_in_partial_grading(self):
        old = {"Release 2/config.json": b'{"cfg":{"active":false}}', "gone": RAW, "untouched": RAW}
        snap = capture.capture_workspace_snapshot(self._tree("base", old))
        mount = Mount(snapshot_from_files(snap.to_base_file_map()))
        with CausalFlightRecorder() as recorder:
            session = recorder.start_session(
                "partial", mount, mount.fork(mount.main), partial_workspace=True,
                evidence_provenance=capture.build_t0_provenance(snap),
            )
            session.delete_file("/workspace/gone")
            session.write_file(DOC, RAW)
            bundle, _ = session.finish()
        evidence, _ = strip_cot_and_prose(bundle)
        self.assertFalse(evidence.full_workspace)
        self.assertEqual(evidence.post_files, {DOC: RAW, "/workspace/untouched": RAW})
        self.assertEqual(evidence.captured_absent_paths, {"/workspace/gone"})
        self.assertEqual(evidence.pre_digests[DOC], _sha(old["Release 2/config.json"]))
        self.assertEqual(evidence.modified_paths, (DOC, "/workspace/gone"))
        rubric = SplitRubric([
            _json_check("cfg.active", True),
            RubricCheck("gone", "file_absent", "/workspace/gone"),
            RubricCheck("same", "file_unchanged", "/workspace/untouched"),
            RubricCheck("data", "file_digest_equals", "/workspace/untouched", expected=_sha(RAW)),
        ])
        self.assertTrue(rubric.grade(bundle).passed)

    def test_concurrent_scans_hashes_diffs_and_grades_share_read_only_inputs(self):
        root = self._tree("shared", {"a": b"old", "b": b"keep"})
        before = capture.capture_workspace_snapshot(root)
        (root / "a").write_bytes(b"\0\xff")
        (root / "c").write_bytes(RAW)
        rubric = SplitRubric([_json_check("cfg.active", True)])
        bundles = (_document(RAW), _document(RAW[:-1]))
        full = capture.capture_workspace_snapshot(root)
        short = capture.capture_workspace_snapshot(root, max_files=1)
        self.assertEqual(short.to_base_file_map(), {"/workspace/a": b"\0\xff"})
        self.assertEqual(full.to_base_file_map(), {
            "/workspace/a": b"\0\xff", "/workspace/b": b"keep", "/workspace/c": RAW,
        })
        expected = []
        for i, snap in enumerate((full, short)):
            grade = rubric.grade(bundles[i])
            diff = capture.compute_workspace_diff(before, snap)
            self.assertIs(grade.passed, i == 0)
            self.assertEqual((diff.modified_count, diff.added_count), (1, 1 - i))
            expected.append((snap, snap.tree_sha256, diff, grade.to_dict()))

        workers = 4
        barrier = threading.Barrier(workers, timeout=5)

        def run(worker):
            results = []
            for turn in range(8):
                i = (worker + turn) % 2
                barrier.wait()
                snap = capture.capture_workspace_snapshot(root, max_files=(3, 1)[i])
                tree = capture._compute_ws_tree_sha256(snap.files)
                diff = capture.compute_workspace_diff(before, snap)
                grade = rubric.grade(bundles[i])
                results.append((snap, tree, diff, grade.to_dict()))
            return threading.get_ident(), results

        with ThreadPoolExecutor(max_workers=workers) as pool:
            runs = list(pool.map(run, range(workers)))
        self.assertEqual(len({ident for ident, _ in runs}), workers)
        for worker, (_, results) in enumerate(runs):
            self.assertEqual(results, [expected[(worker + turn) % 2] for turn in range(8)])


if __name__ == "__main__":
    unittest.main()
