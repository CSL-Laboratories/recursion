"""Exact accounting and bounded work on the recorder's event path."""

import hashlib
import unittest
from unittest.mock import patch

from recursion_core.vfs import names, ops
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount, VfsError
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace import _types as wt
from recursion_core.workspace import flight_recorder as fr


class RecorderHotPathTests(unittest.TestCase):
    def session(self, files, **options):
        recorder = fr.CausalFlightRecorder(**options)
        self.addCleanup(recorder.shutdown)
        mount = Mount(snapshot_from_files(files))
        return recorder, recorder.start_session("run #1", mount, mount.main)

    def assert_live_charge(self, recorder, session):
        maps = wt.boundary_maps_ram_bytes(
            set(session._read_pre), set(session._write_pre), session._read_pre,
            session._write_pre, session._write_post, session._dir_listings,
        )
        steps = sum(step.approx_bytes() for step in session._steps)
        blobs = sum(map(len, session._content_blobs.values()))
        ambient = len(wt.canonical_json(session.ambient_boundary.to_dict()))
        self.assertEqual(maps, session._maps_ram)
        self.assertEqual(steps, session._steps_ram)
        self.assertEqual(recorder.stats().ram_bytes_used, ambient + maps + steps + blobs)

    def test_incremental_charges_follow_full_encoder_through_replacements(self):
        recorder, s = self.session({"/a": b"a\n", "/b": b"b\n", "/d/e/x": b"\0", "/t": b"\xc3\xa9"})
        patch_text = ("--- a/b\n+++ b/b\n@@ -1 +1 @@\n-b\n+B\n"
                      "--- a/a\n+++ b/a\n@@ -1 +1 @@\n-a\n+A\n")
        for operation, args in (
            (s.read_file, ("/t",)), (s.read_file, ("/d/e/x",)), (s.list_dir, ("/",)),
            (s.delete_file, ("/d/e/x",)), (s.write_file, ("/d/e/x", b"\0")),
            (s.write_file, ("/space here", "")), (s.read_file, ("/space here",)),
            (s.delete_file, ("/space here",)), (s.write_file, ("/space here", b"\xff")),
            (s.apply_patch, (patch_text,)), (s.search_files, ("A",)), (s.search_files, ("B",)),
            (s.record_tool_output, ("tool", "\U0001f642")),
        ):
            operation(*args)
            self.assert_live_charge(recorder, s)
        bundle, _ = s.finish()
        self.assertEqual(bundle.steps[9].output, '{"delta_generation":6,"files":[["/a","modify"],["/b","modify"]]}')
        b = bundle.boundary
        for writes, digest in ((b.write_pre_values, b.boundary_pre_hash), (b.write_post_values, b.boundary_post_hash)):
            expected = persist.compute_touched_tree_digest({**b.read_pre_values, **writes}, b.content_blobs, b.dir_listings)
            self.assertEqual(digest, expected)
        self.assertEqual(recorder.stats().ram_bytes_used, bundle.approx_ram_bytes())

    def test_budget_at_last_byte_and_rejected_write_is_atomic(self):
        files = {"/a": b"one", "/b": b"one"}
        recorder, s = self.session(files)
        s.search_files("absent")
        s.write_file("/a", b"\0" * 256)
        self.assert_live_charge(recorder, s)
        exact = recorder.stats().ram_bytes_used
        for limit in (exact, exact - 1):
            recorder, s = self.session(files, max_ram_bytes=limit)
            s.search_files("absent")
            if limit == exact:
                s.write_file("/a", b"\0" * 256)
                self.assertEqual(recorder.stats().ram_bytes_used, exact)
            else:
                before = recorder.stats()
                with self.assertRaises(fr.RamBudgetExceeded):
                    s.write_file("/a", b"\0" * 256)
                self.assertEqual(before, recorder.stats())
                self.assertIs(s.branch.head, s.t0_head)
                self.assert_live_charge(recorder, s)
                bundle, _ = s.finish()
                self.assertEqual(bundle.boundary.write_set, ())
                self.assertEqual(len(bundle.steps), 1)

    def test_unaffordable_atomic_write_preserves_ring_and_other_session(self):
        recorder, s = self.session({}, max_ram_bytes=2048)
        retained, _ = s.finish()
        other = recorder.start_session("other", s.mount, s.branch)
        other.record_tool_output("tool", "x" * 800)
        writer = recorder.start_session("writer", s.mount, s.branch)
        before = recorder.stats()
        with self.assertRaises(fr.RamBudgetExceeded):
            writer.write_file("/new", b"x" * 400)
        self.assertEqual(recorder.stats(), before)
        self.assertEqual(recorder.recent_bundles(), (retained,))
        self.assertIs(writer.branch.head, writer.t0_head)
        other.abort()
        writer.write_file("/new", b"x" * 400)
        self.assertEqual(writer.branch.generation, 1)

    def test_distinct_reads_do_not_reserialize_maps_or_rehash_contents(self):
        files = {f"/src/file-{i}": b"abc" for i in range(128)}
        recorder, s = self.session(files)
        with (patch.object(wt, "canonical_json", wraps=wt.canonical_json) as encode,
              patch.object(fr, "_canonical_json", wraps=fr._canonical_json) as local_encode,
              patch.object(fr, "make_blob", wraps=fr.make_blob) as make):
            for path in files:
                s.read_file(path)
            self.assertEqual((encode.call_count, local_encode.call_count, make.call_count), (0, 0, 0))
        self.assert_live_charge(recorder, s)
        with patch.object(persist, "make_blob", wraps=persist.make_blob) as rehash:
            bundle, _ = s.finish()
            rehash.assert_not_called()
        self.assertEqual(bundle.boundary.boundary_pre_hash, s.pre_state_hash)

    def test_read_reuses_only_the_same_blob_and_still_enforces_cat_bounds(self):
        recorder, s = self.session({"/a": b"\0binary", "/b": b"\0binary"})
        with patch.object(fr, "_encode_file_payload", wraps=fr._encode_file_payload) as encode:
            s.read_file("/a")
            s.read_file("/b")
            self.assertEqual(encode.call_count, 1)
            with patch.object(ops, "CAT_MAX_BYTES", 1), self.assertRaises(VfsError) as refusal:
                s.read_file("/a")
            self.assertEqual(refusal.exception.code, "bad_bound")
            s.branch.commit({"/a": b"changed"}, 0)
            self.assertEqual(s.read_file("/a"), b"changed")
            self.assertEqual(encode.call_count, 2)
        self.assert_live_charge(recorder, s)
        bundle, _ = s.finish()
        self.assertEqual(bundle.steps[-1].post_blob_sha256, hashlib.sha256(b"changed").hexdigest())
        self.assertEqual(bundle.steps[-1].output, "changed")
        self.assertEqual(bundle.boundary.post_state_hash, s.pre_state_hash)

    def test_repeated_tool_paths_keep_strict_types_and_independent_arguments(self):
        class PathSubclass(str):
            pass

        recorder, s = self.session({})
        args = {"a": [("b", 1)]}
        with patch.object(names, "canonical", wraps=names.canonical) as canonical:
            first = s.record_tool_output("tool", "ok", path="/a", args=args)
            args["a"].append(2)
            second = s.record_tool_output("tool", "ok", path="/a", args=args)
            self.assertEqual(canonical.call_count, 1)
            with self.assertRaises(names.NameRefused):
                s.record_tool_output("tool", "ok", path=PathSubclass("/a"))
        self.assertEqual(first.args, {"a": [["b", 1]]})
        self.assertEqual(second.args, {"a": [["b", 1], 2]})
        self.assert_live_charge(recorder, s)
        second.args["a"].append("late edit")
        bundle, _ = s.finish()
        self.assertEqual(recorder.stats().ram_bytes_used, bundle.approx_ram_bytes())
