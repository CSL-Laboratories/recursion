"""Contracts for workspace snapshots, t0->t1 diffs, provenance, patches and rollback.

Every expected value is written out or computed here, never read back from the code under test.
All files live in one temporary directory per test; no socket, subprocess or skip is used.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import os
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _flight_workspace_capture as cap
from recursion_core.workspace import _types as boundary
from recursion_core.workspace.flight_recorder import CausalFlightRecorder
from recursion_core.workspace.replay import reset_to_t0

BINARY = bytes(range(256)) + b"\xff\xfe\x00\r\n\xed\xa0\x80"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _link_dir(target: Path, link: Path) -> None:
    """Make a directory link without a subprocess: a symlink, or a junction where symlinks need rights."""
    try:
        os.symlink(target, link, target_is_directory=True)
    except OSError:
        import _winapi

        _winapi.CreateJunction(str(target), str(link))


def _unlink_dir(link: Path) -> None:
    try:
        os.unlink(link)
    except OSError:
        os.rmdir(link)


def _snap(files: dict[str, bytes], modes: dict[str, int] | None = None) -> cap.WorkspaceTreeSnapshot:
    entries = {}
    for rel, data in sorted(files.items()):
        path = f"/workspace/{rel}"
        entries[path] = cap.WorkspaceFileEntry(path, rel, _sha(data), len(data), (modes or {}).get(rel, 0o644), data)
    return cap.WorkspaceTreeSnapshot(
        "/workspace", cap.MappingProxyType(entries), cap._compute_ws_tree_sha256(entries), len(entries),
        sum(map(len, files.values())), False, None, 0, ())


def _view_files(branch) -> dict[str, bytes]:
    return {name: blob.data for name, blob in branch.view().items()}


class _Case(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory(prefix="ws-contract-")
        self.addCleanup(holder.cleanup)
        self.base = Path(os.path.realpath(holder.name))
        self.ws = self.base / "ws"
        self.ws.mkdir()
        for owner, name in ((socket, "socket"), (subprocess, "Popen")):
            guard = mock.patch.object(owner, name, side_effect=AssertionError(f"{name} used"))
            guard.start()
            self.addCleanup(guard.stop)
        before = set(threading.enumerate())
        self.addCleanup(lambda: self.assertEqual(set(threading.enumerate()) - before, set()))

    def put(self, files: dict[str, bytes], root: Path | None = None) -> None:
        for rel, data in files.items():
            path = (root or self.ws) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

    def rows(self, snap) -> list[tuple[str, str]]:
        return [(row["path"], row["reason"]) for row in snap.skipped_files]

    def rels(self, snap) -> list[str]:
        return [entry.rel_path for entry in snap.files.values()]

    def refused(self, code: str, call, *args, **kwargs) -> Exception:
        try:
            call(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - any other error fails the comparison
            self.assertEqual(getattr(exc, "code", repr(exc)), code)
            return exc
        self.fail(f"not refused: {code}")

    def session(self, files: dict[str, bytes], run_id: str = "run-1"):
        recorder = CausalFlightRecorder()
        self.addCleanup(recorder.shutdown)
        mount = Mount(snapshot_from_files(files))
        return recorder, recorder.start_session(run_id, mount, mount.fork(mount.main))


class SnapshotTests(_Case):
    def test_digests_sizes_and_tree_hash_are_exact(self) -> None:
        files = {"z.bin": BINARY, "a/b.txt": b"one\r\n", "empty": b""}
        self.put(files)
        snap = cap.capture_workspace_snapshot(self.ws)
        self.assertEqual(list(snap.files), ["/workspace/a/b.txt", "/workspace/empty", "/workspace/z.bin"])
        self.assertEqual((snap.file_count, snap.total_bytes), (3, len(BINARY) + 5))
        self.assertEqual((snap.truncated, snap.truncation_reason, snap.skipped_count), (False, None, 0))
        frame = b"flight_workspace.tree.v1\n"
        for path, entry in snap.files.items():
            data = files[entry.rel_path]
            self.assertEqual((entry.data, entry.sha256, entry.size), (data, _sha(data), len(data)))
            self.assertEqual((path, entry.mode), (entry.vfs_path, os.stat(self.ws / entry.rel_path).st_mode & 0o7777))
            frame += f"{path}\0{_sha(data)}\0{len(data)}\0{entry.mode}\n".encode()
        self.assertEqual(snap.tree_sha256, _sha(frame))

    def test_snapshot_is_frozen_and_detached_from_the_disk_and_its_manifests(self) -> None:
        self.put({"a.txt": b"t0", "x.key": b"hidden"})
        snap = cap.capture_workspace_snapshot(self.ws)
        self.put({"a.txt": b"later", "b.txt": b"new"})
        self.assertEqual(snap.to_base_file_map(), {"/workspace/a.txt": b"t0"})
        with self.assertRaises(TypeError):
            snap.files["/workspace/b.txt"] = None
        with self.assertRaises(dataclasses.FrozenInstanceError):
            snap.files["/workspace/a.txt"].data = b"forged"
        manifest = snap.to_manifest_dict()
        self.assertEqual(manifest["skipped_files"], [{"path": "x.key", "reason": "secret_excluded"}])
        manifest["skipped_files"][0]["path"] = "forged"
        self.assertEqual(snap.skipped_files[0]["path"], "x.key")
        self.assertNotIn("hidden", repr(snap) + repr(manifest))

    def test_byte_caps_admit_the_exact_limit_and_refuse_one_more(self) -> None:
        self.put({"a": b"x" * 6, "b": b"y" * 7, "c": b"z" * 4})
        snap = cap.capture_workspace_snapshot(self.ws, max_file_bytes=6, max_total_bytes=10)
        self.assertEqual((self.rels(snap), snap.total_bytes), (["a", "c"], 10))
        self.assertEqual(snap.skipped_files, ({"path": "b", "reason": "file_too_large", "size": 7},))
        self.assertEqual((snap.truncated, snap.truncation_reason), (True, "file_too_large"))
        self.assertFalse(snap.scan_stopped_early)
        snap = cap.capture_workspace_snapshot(self.ws, max_file_bytes=7, max_total_bytes=12)
        self.assertEqual((self.rels(snap), snap.total_bytes), (["a", "c"], 10))
        self.assertEqual(snap.skipped_files, ({"path": "b", "reason": "total_bytes_cap_exceeded", "size": 7},))
        self.assertEqual(snap.truncation_reason, "max_total_bytes_exceeded")
        self.assertEqual(snap.skipped_paths, {"/workspace/b"})
        self.assertEqual(self.rels(cap.capture_workspace_snapshot(self.ws, max_total_bytes=17)), ["a", "b", "c"])

    def test_count_and_depth_caps_admit_the_exact_limit(self) -> None:
        self.put({"a": b"1", "d/e/f": b"2"})
        exact = cap.capture_workspace_snapshot(self.ws, max_files=2, max_dir_depth=3, max_scan_entries=4)
        self.assertEqual((self.rels(exact), exact.truncated, exact.scan_stopped_early), (["a", "d/e/f"], False, False))
        for limits, reason, path in (
            ({"max_files": 1}, "max_files_exceeded", "/workspace/d/e/f"),
            ({"max_dir_depth": 2}, "max_dir_depth_exceeded", "/workspace/d/e"),
            ({"max_scan_entries": 3}, "max_scan_entries_exceeded", "/workspace/d/e"),
        ):
            with self.subTest(reason):
                snap = cap.capture_workspace_snapshot(self.ws, **limits)
                self.assertEqual((self.rels(snap), snap.truncation_reason), (["a"], reason))
                self.assertEqual((snap.truncated, snap.scan_stopped_early, snap.skipped_paths), (True, True, {path}))
                diff = cap.compute_workspace_diff(exact, snap)
                self.assertEqual((diff.changes, diff.omitted_paths), ((), ("/workspace/d/e/f",)))
        self.put({"z": b"never listed as skipped"})
        full, cut = (cap.capture_workspace_snapshot(self.ws, max_files=count) for count in (3, 1))
        self.assertEqual(cut.skipped_paths, {"/workspace/d/e/f"})
        self.assertEqual(cap.compute_workspace_diff(full, cut).omitted_paths, ("/workspace/d/e/f", "/workspace/z"))

    def test_limits_and_roots_that_cannot_be_trusted_are_refused(self) -> None:
        for name in ("max_files", "max_file_bytes", "max_total_bytes", "max_dir_depth", "max_scan_entries"):
            for bad in (True, -1, 1.0, "1", None) + ((0,) if name in ("max_dir_depth", "max_scan_entries") else ()):
                with self.subTest(name=name, bad=bad), self.assertRaises(ValueError) as ctx:
                    cap.capture_workspace_snapshot(self.ws, **{name: bad})
                self.assertIn(name, str(ctx.exception))
        self.put({"file": b""})
        self.assertEqual(self.rels(cap.capture_workspace_snapshot(self.ws, max_file_bytes=0, max_total_bytes=0)), ["file"])
        for code, root in (("not_directory", "ws"), ("not_directory", ""), ("not_directory", os.fsencode(self.ws)),
                           ("not_directory", self.ws / "file"), ("unreadable_root", self.base / "private-name")):
            with self.subTest(root=root):
                self.assertNotIn("private-name", str(self.refused(code, cap.capture_workspace_snapshot, root)))
        for prefix in ("workspace", "/a/../b", "/a\\b", "", "/w\ud800"):
            with self.subTest(prefix=prefix):
                self.refused("invalid_prefix", cap.capture_workspace_snapshot, self.ws, vfs_prefix=prefix)

    def test_a_directory_swapped_for_a_link_is_omitted_and_never_followed(self) -> None:
        outside = self.base / "outside"
        self.put({"f": b"OUTSIDE", "g": b"OUTSIDE"}, outside)
        self.put({"d/f": b"inside", "keep": b"1"})
        t0 = cap.capture_workspace_snapshot(self.ws)
        (self.ws / "d" / "f").unlink()
        (self.ws / "d").rmdir()
        _link_dir(outside, self.ws / "d")
        for by_fd in {False, cap._by_fd_supported()}:
            with self.subTest(by_fd=by_fd):
                t1 = cap.capture_workspace_snapshot(self.ws, by_fd=by_fd)
                self.assertEqual((self.rels(t1), self.rows(t1)), (["keep"], [("d", "symlink_refused")]))
                diff = cap.compute_workspace_diff(t0, t1)
                self.assertEqual((diff.changes, diff.omitted_paths), ((), ("/workspace/d/f",)))
        self.refused("symlink_root", cap.capture_workspace_snapshot, self.ws / "d")
        _unlink_dir(self.ws / "d")
        self.assertEqual(sorted(os.listdir(outside)), ["f", "g"])

    def test_unportable_and_surrogate_names_are_reported_in_bounded_ascii(self) -> None:
        name = os.fsdecode("caf\u00e9".encode())
        self.put({f"{name}.txt": b"1", f"{name}/in.txt": b"2", "ok.txt": b"3"})
        snap = cap.capture_workspace_snapshot(self.ws)
        shown = name.encode("ascii", "backslashreplace").decode()
        self.assertEqual(self.rels(snap), ["ok.txt"])
        self.assertEqual(sorted(self.rows(snap)), [(shown, "name_excluded"), (f"{shown}.txt", "name_excluded")])
        state = cap._ScanState(1, 1, 1)
        for bad in ("\ud800", "..", "a/b", "a\\b", "CON", "x.", "a:b", "\n"):
            with self.subTest(bad=bad):
                self.assertIsNone(state.reserve_name("/workspace", bad, bad))
        self.assertEqual((state.skipped_files[0]["path"], state.skipped_count), ("\\ud800", 8))
        self.assertEqual((state.skipped_paths, state.seen_lower), (set(), {}))
        state.record_skip("\ud800" * 100, "long")
        self.assertEqual(state.skipped_files[-1]["path"], ("\\ud800" * 100)[:256])

    def test_names_that_differ_only_in_case_keep_the_first_spelling(self) -> None:
        state = cap._ScanState(9, 9, 9)
        self.assertEqual(state.reserve_name("/workspace", "Read.me", "Read.me"), "/workspace/Read.me")
        self.assertEqual(state.reserve_name("/workspace", "Read.me", "Read.me"), "/workspace/Read.me")
        self.assertIsNone(state.reserve_name("/workspace", "read.ME", "read.ME"))
        self.assertEqual(state.skipped_files, [{"path": "read.ME", "reason": "case_conflict"}])
        self.assertEqual(state.skipped_paths, {"/workspace/read.ME"})

    def test_exclusions_cover_secrets_in_any_case_and_nothing_more(self) -> None:
        kept = {"id_rsa.pub": b"p", ".envoy": b"e", "monkey.py": b"m", "pem": b"x", "sub/venv": b"a file"}
        hidden = {".ENV": b"s", "sub/.Env.Local": b"s", "ID_RSA": b"s", "a.PEM": b"s", ".flight_hmac.key": b"s"}
        self.put({**kept, **hidden, ".GIT/config": b"s", "sub/Node_Modules/m.js": b"s"})
        snap = cap.capture_workspace_snapshot(self.ws)
        self.assertEqual({entry.rel_path: entry.data for entry in snap.files.values()}, kept)
        want = [(rel, "secret_excluded") for rel in hidden]
        want += [(".GIT", "excluded_dir"), ("sub/Node_Modules", "excluded_dir")]
        self.assertEqual((sorted(self.rows(snap)), snap.truncated), (sorted(want), False))

    def test_a_file_swapped_or_grown_before_it_is_read_is_not_recorded(self) -> None:
        self.put({"seen": b"seen", "swap": b"swap"})
        opened = []

        def admit(info, name="seen", **limits):
            state = cap._ScanState(**{"max_files": 9, "max_file_bytes": 8, "max_total_bytes": 8, **limits})

            def open_fd():
                opened.append(os.open(self.ws / name, os.O_RDONLY | getattr(os, "O_BINARY", 0)))
                return opened[-1]

            self.assertTrue(cap._admit_regular_file(state, "seen", "/workspace", "seen", info, open_fd))
            with self.assertRaises(OSError):
                os.fstat(opened[-1])
            return state

        info = os.lstat(self.ws / "seen")
        self.assertEqual(admit(info).files["/workspace/seen"].data, b"seen")
        swapped = admit(info, "swap")
        self.assertEqual((swapped.files, swapped.skipped_files), ({}, [{"path": "seen", "reason": "changed_during_capture"}]))
        self.assertEqual(swapped.skipped_paths, {"/workspace/seen"})
        self.put({"seen": b"grown-over"})
        for limits, reason in (({}, "file_too_large"), ({"max_file_bytes": 99}, "total_bytes_cap_exceeded")):
            grown = admit(info, **limits)
            self.assertEqual((grown.files, grown.total_bytes, grown.truncated), ({}, 0, True))
            self.assertEqual(grown.skipped_files, [{"path": "seen", "reason": reason, "size": 10}])
        self.assertEqual(len(opened), 4)

    def test_bounded_read_returns_the_whole_file_or_nothing(self) -> None:
        self.put({"f": BINARY * 300})
        size = len(BINARY) * 300
        for limit, want in ((size, BINARY * 300), (size - 1, None), (0, None)):
            fd = os.open(self.ws / "f", os.O_RDONLY | getattr(os, "O_BINARY", 0))
            try:
                self.assertEqual(cap._read_fd_bounded(fd, limit), want)
            finally:
                os.close(fd)


class DiffTests(_Case):
    def test_change_records_carry_exact_digests_sizes_modes_and_bytes(self) -> None:
        t0 = _snap({"del": b"gone", "mod": b"old", "same": b"="})
        t1 = _snap({"add": BINARY, "mod": BINARY[::-1], "same": b"="}, {"add": 0o600, "mod": 0o600})
        t1 = dataclasses.replace(t1, truncated=True, truncation_reason="why", skipped_count=3, skipped_files=({"path": "p"},))
        diff = cap.compute_workspace_diff(t0, t1)
        size = len(BINARY)
        want = [("add", "added", None, _sha(BINARY), 0, size, 0o600, BINARY),
                ("del", "deleted", _sha(b"gone"), None, 4, 0, None, None),
                ("mod", "modified", _sha(b"old"), _sha(BINARY[::-1]), 3, size, 0o600, BINARY[::-1])]
        self.assertEqual([dataclasses.astuple(change) for change in diff.changes], [(f"/workspace/{w[0]}", *w) for w in want])
        keys = ("path", "rel_path", "kind", "pre_sha256", "post_sha256", "pre_size", "post_size", "post_mode")
        self.assertEqual(diff.to_manifest_dict(), {
            "t0_tree_sha256": t0.tree_sha256, "t1_tree_sha256": t1.tree_sha256, "added_count": 1, "modified_count": 1,
            "deleted_count": 1, "unchanged_count": 1, "omitted_paths": [], "t1_truncated": True,
            "t1_truncation_reason": "why", "t1_skipped_count": 3, "t1_skipped_files": [{"path": "p"}],
            "changes": [dict(zip(keys, (f"/workspace/{w[0]}", *w[:7]), strict=True)) for w in want]})
        self.assertEqual(diff.to_tool_summary_dict(), {
            "t0_tree_sha256": t0.tree_sha256, "t1_tree_sha256": t1.tree_sha256, "added": 1, "modified": 1, "deleted": 1,
            "unchanged": 1, "omitted": 0, "t1_truncated": True,
            "changed_paths": ["/workspace/add", "/workspace/del", "/workspace/mod"]})

    def test_a_diff_replays_forward_and_its_inverse_rolls_back(self) -> None:
        before = {"p": b"file", "q/r": b"dir", "Case": b"1", "bin": BINARY, "same": b"="}
        after = {"p/child": BINARY, "q": b"file now", "case": b"2", "bin": b"\xff\r\n", "same": b"="}
        t0, t1 = _snap(before), _snap(after)
        manifest = (boundary.canonical_json(t0.to_manifest_dict()) + "\n").encode()
        _, session = self.session({"/run/workspace_t0.json": manifest, **t0.to_base_file_map()})
        forward, back = cap.compute_workspace_diff(t0, t1), cap.compute_workspace_diff(t1, t0)

        def tree() -> dict[str, bytes]:
            return {p: d for p, d in _view_files(session.branch).items() if p.startswith("/workspace/")}

        cap.apply_workspace_diff_to_session(session, t0, forward)
        self.assertEqual(tree(), t1.to_base_file_map())
        summary = session._steps[-1]
        self.assertEqual((summary.tool, summary.path, summary.exit_code), ("workspace.diff", "/workspace", 0))
        self.assertEqual(summary.args, {"t0_tree_sha256": t0.tree_sha256, "t1_tree_sha256": t1.tree_sha256})
        written = _view_files(session.branch)["/run/workspace_diff.json"]
        self.assertEqual(written, (boundary.canonical_json(forward.to_manifest_dict()) + "\n").encode())
        cap.apply_workspace_diff_to_session(session, None, back)
        self.assertEqual(tree(), t0.to_base_file_map())
        steps = len(session._steps)
        cap.apply_workspace_diff_to_session(session, None, None)
        self.assertEqual(len(session._steps), steps)

    def test_t0_is_restored_exactly_after_the_run_changed_everything(self) -> None:
        files = {"/workspace/a": BINARY, "/workspace/d/b": b"b\r\n"}
        _, session = self.session(files)
        session.write_file("/workspace/a", b"changed")
        session.delete_file("/workspace/d/b")
        session.write_file("/workspace/d", b"now a file")
        bundle, _ = session.finish(failed=True)
        for candidate in (bundle, dataclasses.replace(bundle, t0_mount=None, t0_head=None, post_head=None)):
            _, branch, digest = reset_to_t0(candidate)
            self.assertEqual(_view_files(branch), files)
            self.assertEqual(digest, bundle.boundary.pre_state_hash)
        self.assertEqual({n: b.data for n, b in bundle.post_view().items()},
                         {"/workspace/a": b"changed", "/workspace/d": b"now a file"})


class ProvenanceAndContainmentTests(_Case):
    def test_provenance_round_trips_binary_blobs_once_each(self) -> None:
        prov = cap.build_t0_provenance(_snap({"a": BINARY, "d/copy": BINARY, "d/e/f": b"text"}))
        bin_sha, text_sha = _sha(BINARY), _sha(b"text")
        self.assertEqual(prov.known_blobs, tuple(sorted([(bin_sha, BINARY), (text_sha, b"text")])))
        self.assertEqual(prov.known_dirs, (
            ("/workspace", (("a", "file"), ("d", "dir"))), ("/workspace/d", (("copy", "file"), ("e", "dir"))),
            ("/workspace/d/e", (("f", "file"),))))
        doc = cap.serialize_provenance_envelope(prov, {text_sha: b"text"})
        self.assertEqual(doc["extra_blobs_b64"], {bin_sha: base64.b64encode(BINARY).decode()})
        self.assertEqual(cap.deserialize_provenance_envelope(doc, {text_sha: b"text"}), prov)
        with self.assertRaisesRegex(ValueError, f"^provenance_blob_missing:{text_sha}$"):
            cap.deserialize_provenance_envelope(doc, {})
        self.assertIsNone(cap.build_t0_provenance(_snap({})))
        self.assertIsNone(cap.serialize_provenance_envelope(None, {}))

    def test_forged_provenance_is_refused_with_its_own_reason(self) -> None:
        sha, other = _sha(b"x"), _sha(b"y")
        blob = {"extra_blobs_b64": {sha: "eA=="}, "blob_shas": [sha]}
        for want, raw in (
            ("provenance_invalid", []), ("provenance_invalid", {"extra_blobs_b64": []}),
            ("provenance_blob_entry_invalid", {"extra_blobs_b64": {sha.upper(): "eA=="}}),
            ("provenance_blob_entry_invalid", {"extra_blobs_b64": {sha: None}}),
            (f"provenance_blob_b64_invalid:{sha}", {"extra_blobs_b64": {sha: "eA==\n"}}),
            (f"provenance_blob_b64_invalid:{sha}", {"extra_blobs_b64": {sha: "\ud800"}}),
            (f"provenance_blob_digest_mismatch:{other}", {"extra_blobs_b64": {other: "eA=="}}),
            ("provenance_fields_invalid", {"known_absent": "abc"}),
            ("provenance_contents_invalid", {**blob, "known_contents": [["/a", sha, "x"]]}),
            ("provenance_contents_invalid", {**blob, "known_contents": [["/a", "nothex"]]}),
            ("provenance_dirs_invalid", {"known_dirs": {"/a": [["n", "link"]]}}),
            ("provenance_content_blob_missing", {**blob, "known_contents": [["/a", other]]}),
        ):
            with self.subTest(want=want), self.assertRaises(ValueError) as ctx:
                cap.deserialize_provenance_envelope(raw, {})
            self.assertEqual(str(ctx.exception), want)
        for field in ({"known_contents": [["/a/../b", sha]]}, {"known_absent": ["/a/../b"]}, {"known_dirs": {"/a/../b": []}}):
            with self.subTest(field=field):
                self.refused("traversal", cap.deserialize_provenance_envelope, {**blob, **field}, {})

    def test_capture_stays_inside_its_allowed_root_at_t0_and_t1(self) -> None:
        self.put({"run/f": b"1", "file": b"2"})
        self.put({"f": b"SIBLING"}, self.base / "ws-evil")
        (self.ws / "flight").mkdir()

        def start(raw, roots=(self.ws,)):
            return cap.capture_contained_t0(str(raw), roots, state_dir=None, flight_dir=self.ws / "flight", max_total_bytes=0)

        for raw, why in (
            (f"{self.ws}/run/../../ws-evil", "workspace_path_traversal"), (self.base / "ws-evil", "workspace_path_outside_root"),
            (self.base, "workspace_path_outside_root"), ("run.", "workspace_path_alias_refused"),
            ("run:x", "workspace_path_alias_refused"), (self.ws / "flight", "workspace_protected_state_dir"),
            (self.ws, "workspace_protected_state_dir"), ("file", "workspace_dir_not_directory"), ("run\ud800", "workspace_dir"),
        ):
            with self.subTest(raw=str(raw)):
                self.assertEqual(start(raw), (None, None, why))
        self.assertEqual(start("run", ())[2], "workspace_root_unconfigured")
        folder, t0, error = start("run")
        self.assertEqual((folder, self.rels(t0), error), (self.ws / "run", ["f"], None))

        def finish():
            return cap.capture_contained_t1_diff(
                folder, t0, (self.ws,), state_dir=None, flight_dir=self.ws / "flight", max_total_bytes=0)

        self.put({"run/f": b"22", "run/big": b"x" * 1023})
        diff, error = finish()
        self.assertEqual(([(c.kind, c.rel_path) for c in diff.changes], error), ([("added", "big")], None))
        self.assertEqual((diff.omitted_paths, diff.t1_truncation_reason), (("/workspace/f",), "max_total_bytes_exceeded"))
        os.rename(folder, self.ws / "moved")
        _link_dir(self.base / "ws-evil", folder)
        self.assertEqual(finish(), (None, "workspace_symlink_refused"))
        _unlink_dir(folder)

    def test_capture_budgets_leave_room_for_both_snapshots(self) -> None:
        big, mib = 1 << 40, 1 << 20
        for sizes, want in (((big, big, big), 8 * mib), ((0, big, big), 1024), ((big, 10_000, big), 1500),
                            ((big, big, 2 * mib), (2 * mib - 256 * 1024) // 5), ((5 * mib, big, big), (5 * mib - 256 * 1024) // 5)):
            with self.subTest(sizes=sizes):
                self.assertEqual(cap.effective_capture_max_bytes(
                    budget_bytes=sizes[0], max_cache_ram_bytes=sizes[1], max_bundle_file_bytes=sizes[2]), want)
        self.assertEqual(cap.snapshot_ram_bytes(None), 0)
        self.assertEqual(cap.snapshot_ram_bytes(_snap({"a": b"123", "b": b"45"})), 5 + 2 * 256 + 512)

    def test_result_metadata_is_bounded_on_a_character_boundary(self) -> None:
        def extract(limit=4, **result):
            return cap.safe_extract_result_metadata(result, max_prose_bytes=limit)

        self.assertEqual(extract(text="abc\u00e9", cot_trace="abcd")[2:], ("abc", "abcd"))
        self.assertEqual(extract(text="\ud800" * 9)[2], "????")
        self.assertEqual(extract(text="fallback", assistant_claim="a\0b", cot_trace=7)[2:], ("", ""))
        self.assertEqual(extract(status="ok", exit_code=0), (False, {"status": "ok", "code": None, "exit_code": 0}, "", ""))
        self.assertEqual(extract(exit_code=True)[:2], (False, {"status": "", "code": None}))
        for bad in ({"status": "error"}, {"code": "x"}, {"exit_code": -1}):
            self.assertIs(extract(**bad)[0], True)
        self.assertEqual(cap.safe_extract_result_metadata([("status", "error")], max_prose_bytes=4), (False, None, "", ""))


class PatchTests(_Case):
    FILES = {"/a.txt": b"1\r\n2\n3\n4\n5", "/gone": b"x\n", "/keep": BINARY}
    PATCH = ("--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,3 @@\n 1\r\n-2\n+two\n+2.5\n@@ -5 +6 @@\n-5\n\\ No newline at end of file\n+five\n"
             "--- /dev/null\n+++ b/new/n\n@@ -0,0 +1 @@\n+\u00e9\n--- a/gone\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n")
    WANT = {"/a.txt": b"1\r\ntwo\n2.5\n3\n4\nfive\n", "/new/n": b"\xc3\xa9\n", "/keep": BINARY}

    def test_patch_preview_equals_the_applied_patch_and_writes_nothing(self) -> None:
        _, session = self.session(self.FILES)
        view = session.branch.view()
        touched, items = boundary.preview_patch_files(view, self.PATCH)
        self.assertEqual(touched, ["/a.txt", "/new/n", "/gone"])
        self.assertEqual({name: blob and blob.data for name, blob in items},
                         {"/a.txt": self.WANT["/a.txt"], "/new/n": self.WANT["/new/n"], "/gone": None})
        self.assertEqual(_view_files(session.branch), self.FILES)
        result = session.apply_patch(self.PATCH)
        self.assertEqual(_view_files(session.branch), self.WANT)
        self.assertEqual(result.files, (("/a.txt", "modify"), ("/gone", "delete"), ("/new/n", "add")))
        bundle, _ = session.finish()
        self.assertEqual(bundle.boundary.write_post_values,
                         {"/a.txt": _sha(self.WANT["/a.txt"]), "/gone": None, "/new/n": _sha(self.WANT["/new/n"])})
        self.assertEqual(_view_files(reset_to_t0(bundle)[1]), self.FILES)
        one_line = "--- a/a.txt\n+++ b/a.txt\n@@ -{} @@\n-{}\n+z\n"
        _, [(_, blob)] = boundary.preview_patch_files(view, one_line.format("2 +2", "2"))
        self.assertEqual(blob.data, b"1\r\nz\n3\n4\n5")
        for where, line in (("2 +2", "9"), ("9 +9", "5")):
            self.assertEqual(boundary.preview_patch_files(view, one_line.format(where, line)), (["/a.txt"], [("/a.txt", None)]))

    def test_a_refused_patch_changes_no_file_step_or_reservation(self) -> None:
        recorder, session = self.session(self.FILES)
        reserved = dict(recorder._active_ram_bytes)
        good = "--- a/a.txt\n+++ b/a.txt\n@@ -2 +2 @@\n-2\n+two\n"
        for code, bad in (
            ("context_mismatch", "--- a/gone\n+++ b/gone\n@@ -1 +1 @@\n-stale\n+y\n"),
            ("not_found", "--- a/none\n+++ b/none\n@@ -1 +1 @@\n-x\n+y\n"),
            ("exists", "--- /dev/null\n+++ b/keep\n@@ -0,0 +1 @@\n+x\n"), ("duplicate_file", good),
            ("not_a_directory", "--- /dev/null\n+++ b/gone/below\n@@ -0,0 +1 @@\n+x\n"),
            ("case_conflict", "--- /dev/null\n+++ b/KEEP\n@@ -0,0 +1 @@\n+x\n"),
            ("bad_patch", "--- /dev/null\n+++ b/../escape\n@@ -0,0 +1 @@\n+x\n"),
        ):
            with self.subTest(code=code):
                self.refused(code, session.apply_patch, good + bad)
                self.assertEqual(_view_files(session.branch), self.FILES)
                self.assertEqual((session._steps, session._write_set, session._read_set), ([], set(), set()))
                self.assertEqual(recorder._active_ram_bytes, reserved)
        session.apply_patch(good)
        self.assertEqual(_view_files(session.branch)["/a.txt"], b"1\r\ntwo\n3\n4\n5")

    def test_partial_boundary_refuses_writes_that_conflict_with_listed_entries(self) -> None:
        listing = {"/": (("d", "dir"), ("f", "file")), "/d": (("x", "file"),)}
        create = "--- /dev/null\n+++ b/f\n@@ -0,0 +1 @@\n+x\n"
        check = boundary.check_partial_write_conflicts
        self.refused("exists", check, "/f", listing, {}, patch_text=create)
        self.refused("not_a_directory", check, "/f/below", listing, {})
        self.refused("is_a_directory", check, "/d", listing, {})
        self.refused("case_conflict", check, ["/ok", "/D/y"], listing, {})
        for path, written, deleted in (("/f", {}, ()), ("/d/y", {}, ()), ("/f/below", {"/f": None}, ()),
                                       ("/d", {}, ("/d/x",)), ("/F", {}, ("/f",))):
            with self.subTest(path=path):
                self.assertIsNone(check(path, listing, written, deleted))
        overlay = boundary.overlay_partial_dir_listing
        self.assertEqual(overlay("/", listing, {"/n/m": "sha", "/f": None}), (("d", "dir"), ("n", "dir")))
        self.assertEqual(overlay("/", listing, {"/d/x": None}), (("f", "file"),))


class ConcurrencyTests(_Case):
    def test_parallel_runs_share_one_t0_without_mixing_their_changes(self) -> None:
        shared = {f"s{i}": bytes([i]) * 50 for i in range(12)}
        self.put(shared)
        t0 = cap.capture_workspace_snapshot(self.ws)
        mount = Mount(snapshot_from_files(t0.to_base_file_map()))
        recorder = CausalFlightRecorder()
        self.addCleanup(recorder.shutdown)
        workers = 8
        barrier = threading.Barrier(workers)
        results: list = [None] * workers

        def run(index: int) -> None:
            try:
                barrier.wait(30)
                seen = cap.capture_workspace_snapshot(self.ws)
                files = {**shared, "own": b"%d" % index, f"s{index}": BINARY}
                del files[f"s{index + 1}"]
                session = recorder.start_session(f"run-{index}", mount, mount.fork(mount.main))
                cap.apply_workspace_diff_to_session(session, None, cap.compute_workspace_diff(seen, _snap(files)))
                bundle, _ = session.finish(failed=True)
                post = {n[11:]: b.data for n, b in bundle.post_view().items() if n.startswith("/workspace/")}
                results[index] = (seen.tree_sha256, post == files, _view_files(reset_to_t0(bundle)[1]))
            except BaseException as exc:  # noqa: BLE001 - shown by the assertion below
                barrier.abort()
                results[index] = exc

        threads = [threading.Thread(target=run, args=(index,)) for index in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(results, [(t0.tree_sha256, True, t0.to_base_file_map())] * workers)
        self.assertEqual(_view_files(mount.main), t0.to_base_file_map())
        self.assertEqual(recorder._active_ram_bytes, {})


if __name__ == "__main__":
    unittest.main()
