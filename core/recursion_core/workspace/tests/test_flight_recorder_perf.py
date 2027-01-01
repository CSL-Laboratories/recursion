"""Recorder work bounds and wire compatibility on mutable branches."""

import base64
import hashlib
import json
import unittest
from unittest.mock import patch

from recursion_core.vfs import ops
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount, VfsError, View
from recursion_core.workspace import flight_recorder as fr


class RecorderPerfTests(unittest.TestCase):
    def recorder(self, **kwargs):
        recorder = fr.CausalFlightRecorder(**kwargs)
        self.addCleanup(recorder.shutdown)
        return recorder

    def session(self, files, run_id="run"):
        mount = Mount(snapshot_from_files(files))
        return self.recorder().start_session(run_id, mount, mount.main)

    def test_alternating_reads_share_payload_and_validate_each_access(self):
        files = {"/a": b"\x00raw", "/b": b"text", "/c": b"\x00raw"}
        s = self.session(files)
        with patch.object(fr, "_encode_file_payload", wraps=fr._encode_file_payload) as encode:
            for path in ("/a", "/b", "/c", "/b") * 8:
                self.assertEqual(s.read_file(path), files[path])
            self.assertEqual(encode.call_count, 2)
            s.branch.commit({"/c": b"updated"}, 0)
            self.assertEqual(s.read_file("/c"), b"updated")
            self.assertEqual(encode.call_count, 3)
            s.branch.commit({"/c": None}, 1)
            with self.assertRaises(VfsError) as err:
                s.read_file("/c")
            self.assertEqual(err.exception.code, "not_found")
        bundle, _ = s.finish()
        self.assertEqual(len(bundle.steps), 33)
        self.assertEqual(bundle.steps[2].output, base64.b64encode(files["/c"]).decode("ascii"))
        self.assertEqual(bundle.steps[-1].pre_blob_sha256, hashlib.sha256(files["/c"]).hexdigest())
        self.assertEqual(bundle.steps[-1].output, "updated")

    def test_repeated_writes_reuse_only_immutable_input(self):
        s = self.session({})
        raw = b"\0" * 8192
        with patch.object(fr, "make_blob", wraps=fr.make_blob) as make:
            for i in range(8):
                s.write_file(f"/f{i}", raw)
            self.assertEqual(make.call_count, 1)
        buf = bytearray(b"first")
        s.write_file("/a", buf)
        buf[:] = b"second"
        s.write_file("/a", buf)
        bundle, _ = s.finish()
        self.assertEqual([step.args["content_utf8"] for step in bundle.steps[-2:]], ["first", "second"])
        self.assertEqual(bundle.boundary.captured_blob_bytes, len(raw) + 11)

    def test_listing_scans_once_per_head_and_honors_replacement_ls(self):
        s = self.session({"/d/a": b"0"})
        with patch.object(View, "iter_files", autospec=True, side_effect=View.iter_files) as scan:
            for _ in range(10):
                self.assertEqual(s.list_dir("/d"), (("a", "file"),))
            self.assertEqual(scan.call_count, 1)
            s.branch.commit({"/d/b": b"1"}, 0)
            scan.reset_mock()
            self.assertEqual(s.list_dir("/d"), (("a", "file"), ("b", "file")))
            self.assertEqual(scan.call_count, 1)
        with patch.object(ops, "ls", side_effect=VfsError("not_found", "gone")):
            with self.assertRaisesRegex(VfsError, "gone"):
                s.list_dir("/d")
        bundle, _ = s.finish()
        self.assertEqual(bundle.boundary.dir_listings, (("/d", (("a", "file"),)),))
        self.assertEqual(bundle.steps[-1].output, '[["a","file"],["b","file"]]')

    def test_complete_overlay_needs_no_touched_path_lookups_at_finish(self):
        mount = Mount(snapshot_from_files({"/a": b"a", "/b": b"b"}))
        mount.main.commit({"/b": None, "/c": b"c"}, 0)
        s = self.recorder().start_session("overlay", mount, mount.main)
        s.read_file("/a")
        s.delete_file("/c")
        s.write_file("/d", b"d")
        with patch.object(View, "lookup", side_effect=AssertionError("redundant lookup")):
            bundle, _ = s.finish()
        b = bundle.boundary
        self.assertEqual(b.boundary_pre_hash, snapshot_from_files({"/a": b"a", "/c": b"c"}).tree_digest)
        self.assertEqual(b.boundary_post_hash, snapshot_from_files({"/a": b"a", "/d": b"d"}).tree_digest)

    def test_overlap_and_new_paths_cannot_substitute_for_untouched_files(self):
        s = self.session({"/a": b"a", "/hidden": b"hidden"})
        s.read_file("/a")
        s.write_file("/a", b"changed")
        s.write_file("/new", b"n")
        s.read_file("/new")
        b = s.finish()[0].boundary
        self.assertEqual(b.boundary_pre_hash, snapshot_from_files({"/a": b"a"}).tree_digest)
        self.assertEqual(b.boundary_post_hash, snapshot_from_files({"/a": b"changed", "/new": b"n"}).tree_digest)

    def test_ram_total_survives_refusal_rollback_and_out_of_order_release(self):
        mount = Mount(snapshot_from_files({}))
        rec = self.recorder(max_ram_bytes=16384)
        sessions = [rec.start_session(str(i), mount, mount.main) for i in range(48)]
        for i, s in enumerate(sessions):
            s.record_assistant_claim("x" * i)
        expected = rec.stats().ram_bytes_used
        with self.assertRaises(VfsError):
            sessions[2].delete_file("/missing")
        with self.assertRaises(fr.RamBudgetExceeded):
            sessions[4].write_file("/big", b"0" * 16384)
        self.assertEqual(rec.stats().ram_bytes_used, expected)
        for s in sessions[::2]:
            s.abort()
            s.abort()
        for s in sessions[1::4]:
            s.finish()
        current = sum(rec._active_ram_bytes.values()) + sum(b.approx_ram_bytes() for b in rec.recent_bundles())
        self.assertEqual(rec.stats().ram_bytes_used, current)
        rec.shutdown()
        self.assertEqual(rec.stats().ram_bytes_used, sum(b.approx_ram_bytes() for b in rec.recent_bundles()))

    def test_turn_id_length_boundary_and_patch_seam(self):
        run_id = "a" * 56
        s = self.session({}, run_id)
        for i in range(1, 10):
            self.assertEqual(s.record_tool_output("t", "").turn_id, f"turn-{run_id}-s{i}")
        digest = hashlib.sha256(f"56:{run_id}:s10".encode()).hexdigest()[:12]
        self.assertEqual(s.record_tool_output("t", "").turn_id, f"turn-{run_id[:46]}-{digest}")
        with patch.object(fr, "sanitize_turn_id", return_value="turn-replaced"):
            self.assertEqual(self.session({}).record_tool_output("t", "").turn_id, "turn-replaced")

    def test_mixed_promotion_matches_original_tbw1_and_charges(self):
        mount = Mount(snapshot_from_files({"/a": b"one\n", "/b": b"two\n"}))
        rec = self.recorder(inline_threshold=16)
        s = rec.start_session("a/b", mount, mount.main)
        s.list_dir()
        s.read_file("/a")
        s.apply_patch("--- a/a\n+++ b/a\n@@ -1 +1 @@\n-one\n+ONE\n")
        s.delete_file("/b")
        s.write_file("/c", b"\xff")
        s.read_file("/c")
        s.record_tool_output("echo", "\u00e9", args={"x": [None, True]})
        with patch.object(rec, "_persist_to_turnlog_locked", wraps=rec._persist_to_turnlog_locked) as flush:
            _, receipt = s.finish(failed=True)
        turns = flush.call_args.args[0]
        wire = json.dumps(turns, sort_keys=True, separators=(",", ":")).encode("ascii")
        # Captured at cd5201446148 with the same inputs and inline threshold.
        self.assertEqual(hashlib.sha256(wire).hexdigest(), "52faae040d7191a9727bb7be1df116a7759c1b580cca5f798b743f5c815b42e7")
        self.assertEqual((receipt.ssd_bytes_written, rec.stats().ram_bytes_used), (10991, 2195))


if __name__ == "__main__":
    unittest.main()
