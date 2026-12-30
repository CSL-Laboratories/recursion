"""Deterministic properties of portable virtual names and bounded workspace diffs."""

import unittest
from dataclasses import replace
from hashlib import sha256
from itertools import permutations, product
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType

from recursion_core.vfs import names
from recursion_core.workspace import _flight_workspace_capture as capture


class VirtualNameProperties(unittest.TestCase):
    def assertRefused(self, code, operation, *args):
        with self.assertRaises(names.NameRefused) as caught:
            operation(*args)
        self.assertEqual(caught.exception.code, code)

    def test_canonical_round_trip_preserves_every_component(self):
        atoms = ("A", ".hidden", "..x", "x..y", " two words", "COM10", "a_1-~")
        for depth in range(4):
            for parts in product(atoms, repeat=depth):
                path = "/" + "/".join(parts)
                with self.subTest(path=path):
                    self.assertEqual(names.canonical(names.canonical(path)), path)
                    self.assertEqual(names.components(path), parts)
                    self.assertEqual(names.case_key(path), path.lower())
                    prefixes = ["/"]
                    for part in parts:
                        self.assertEqual(names.check_component(part), part)
                        child = names.join(prefixes[-1], part)
                        self.assertEqual(names.parent_of(child), prefixes[-1])
                        prefixes.append(child)
                    self.assertEqual(prefixes[-1], path)
                    self.assertEqual(names.ancestors(path), tuple(prefixes[1:-1]))
        self.assertEqual(names.parent_of("/"), "/")

    def test_independent_length_and_depth_limits(self):
        longest = "x" * names.MAX_COMPONENT_CHARS
        self.assertEqual(names.join("/", longest), "/" + longest)
        self.assertRefused("component_length", names.check_component, longest + "x")
        self.assertRefused("component_length", names.canonical, "/" + longest + "x")
        deepest = "/d" * names.MAX_DEPTH
        self.assertEqual(names.canonical(deepest), deepest)
        self.assertRefused("depth", names.join, deepest, "x")
        self.assertRefused("depth", names.canonical, deepest + "/x")

        # Leave room in the last component so only the whole-path bound is crossed.
        parent = ("/" + longest) * 15 + "/d"
        leaf = "y" * (names.MAX_NAME_CHARS - len(parent) - 1)
        self.assertEqual(names.join(parent, leaf), parent + "/" + leaf)
        self.assertEqual(names.check_component(leaf + "y"), leaf + "y")
        self.assertRefused("length", names.join, parent, leaf + "y")
        self.assertRefused("length", names.canonical, parent + "/" + leaf + "y")

    def test_ambiguous_paths_are_never_normalized_away(self):
        class Subclass(str):
            pass

        for value in (Subclass("/x"), None, 1, b"/x"):
            self.assertRefused("type", names.canonical, value)
            self.assertRefused("type", names.check_component, value)
        for code, paths in (
            ("empty", ("",)),
            ("relative", ("src/x", "C:/x", "C:x")),
            ("unc", ("//host/share", r"\\host\share")),
            ("backslash", (r"/d\x", r"\root")),
            ("empty_component", ("///a", "/a//b", "/a/")),
            ("traversal", ("/.", "/..", "/a/../b", "/a/./b", "/a/b/..")),
        ):
            for path in paths:
                with self.subTest(path=path):
                    for operation in (names.canonical, names.components, names.parent_of,
                                      names.ancestors, names.case_key):
                        self.assertRefused(code, operation, path)
                    self.assertRefused(code, names.join, path, "leaf")

    def assertBadComponent(self, part, code):
        with self.subTest(part=ascii(part)):
            self.assertRefused(code, names.check_component, part)
            self.assertRefused(code, names.join, "/src", part)
            self.assertRefused(code, names.canonical, "/src/" + part + "/leaf")

    def test_component_alphabet_and_special_spellings(self):
        for value in range(128):
            char = chr(value)
            part = "x" + char + "y"
            if value < 32 or value == 127:
                self.assertBadComponent(part, "control")
            elif char in '<>"|?*':
                self.assertBadComponent(part, "forbidden")
            elif char == "\\":
                self.assertBadComponent(part, "backslash")
            elif char == ":":
                self.assertBadComponent(part, "colon")
            elif char == "/":
                self.assertRefused("empty_component", names.check_component, part)
                self.assertRefused("empty_component", names.join, "/src", part)
                self.assertEqual(names.components("/" + part), ("x", "y"))
            else:
                self.assertEqual(names.check_component(part), part)
                self.assertEqual(names.join("/", part), "/" + part)
        for char in ("\x80", "\xe9", "\u202e", "\ud800", "\U0001f600"):
            self.assertBadComponent("a" + char + "b", "control")
        for code, parts in (
            ("empty_component", ("",)),
            ("traversal", (".", "..")),
            ("trailing", ("x ", "x.", "...", "x. ")),
            ("ads_stream", ("x::stream", "x::$DATA")),
            ("colon", ("C:", "file:stream")),
        ):
            for part in parts:
                self.assertBadComponent(part, code)

    def test_reserved_stems_with_case_extensions_and_padding(self):
        stems = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        stems.extend(f"{base}{i}" for base in ("COM", "LPT") for i in range(1, 10))
        for stem in stems:
            for spelling in (stem, stem.lower(), stem.title()):
                for suffix in ("", ".txt", "  .tar.gz"):
                    self.assertTrue(names.is_device(spelling + suffix))
                    self.assertBadComponent(spelling + suffix, "device")
            self.assertEqual(names.check_component(stem + "x"), stem + "x")
        for near in ("COM0", "LPT0", "LPT10", "x.con", ".nul", "CONSOLE"):
            self.assertFalse(names.is_device(near))
            self.assertEqual(names.join("/", near), "/" + near)

    def test_case_conflicts_include_implicit_directories_in_any_order(self):
        for other in ("/Src/Lib/mod", "/Src/lib/other", "/src/else", "/Src/LIB"):
            for order in permutations(("/Src/Lib/Mod", other, "/else/Mod")):
                with self.subTest(order=order):
                    self.assertRefused("case_conflict", names.check_case_unique, order)
        for order in permutations(("/Src/Lib/Mod", "/Src/Lib", "/Src/Lib/next", "/Other/lib/mod")):
            names.check_case_unique(order + order)


class WorkspaceProperties(unittest.TestCase):
    @staticmethod
    def snapshot(contents, *, skipped=(), mode=0o644):
        # Preserve insertion order so the hash and diff must supply their own ordering.
        entries = {}
        for rel, data in contents.items():
            path = "/workspace/" + rel
            entries[path] = capture.WorkspaceFileEntry(
                path, rel, sha256(data).hexdigest(), len(data), mode, data,
            )
        return capture.WorkspaceTreeSnapshot(
            vfs_prefix="/workspace", files=MappingProxyType(entries),
            tree_sha256=capture._compute_ws_tree_sha256(entries),
            file_count=len(entries), total_bytes=sum(map(len, contents.values())),
            truncated=False, truncation_reason=None,
            skipped_count=len(skipped), skipped_files=tuple(
                {"path": rel, "reason": "unreadable"} for rel in skipped
            ),
            skipped_paths=frozenset("/workspace/" + rel for rel in skipped),
        )

    def test_tree_hash_matches_v1_bytes_in_every_insertion_order(self):
        tag = b"flight_workspace.tree.v1\n"
        self.assertEqual(capture._compute_ws_tree_sha256({}), sha256(tag).hexdigest())
        rows = (("Z", b""), ("a-b", b"\x00\xff"), ("a/b", b"one"), ("z2", b"one"))
        payload = b"".join(
            b"/workspace/" + rel.encode("ascii") + b"\0" + sha256(data).hexdigest().encode("ascii")
            + b"\0" + str(len(data)).encode("ascii") + b"\0" + b"420\n"  # decimal 0o644
            for rel, data in rows
        )
        expected = sha256(tag + payload).hexdigest()
        for order in permutations(rows):
            snap = self.snapshot(dict(order))
            self.assertEqual(snap.tree_sha256, expected)
            self.assertEqual(list(snap.to_manifest_dict()["files"]), sorted(snap.files))

    def test_hash_binds_metadata_but_diff_compares_content(self):
        before = self.snapshot({"a": b"abc"})
        after = self.snapshot({"a": b"abc"}, mode=0o755)
        self.assertNotEqual(before.tree_sha256, after.tree_sha256)
        self.assertDiff(before, after, unchanged=1)
        for contents in ({"A": b"abc"}, {"a": b"abd"}, {"a": b"abc", "b": b""}):
            self.assertNotEqual(before.tree_sha256, self.snapshot(contents).tree_sha256)
        path, entry = next(iter(before.files.items()))
        changed_size = {path: replace(entry, size=entry.size + 1)}
        self.assertNotEqual(before.tree_sha256, capture._compute_ws_tree_sha256(changed_size))

    def assertDiff(self, before, after, *, added=(), modified=(), deleted=(), unchanged=0, omitted=()):
        diff = capture.compute_workspace_diff(before, after)
        self.assertEqual((diff.t0_tree_sha256, diff.t1_tree_sha256),
                         (before.tree_sha256, after.tree_sha256))
        self.assertEqual((diff.t1_truncated, diff.t1_truncation_reason,
                          diff.t1_skipped_count, diff.t1_skipped_files),
                         (after.truncated, after.truncation_reason, after.skipped_count, after.skipped_files))
        self.assertEqual((diff.added_count, diff.modified_count, diff.deleted_count, diff.unchanged_count),
                         (len(added), len(modified), len(deleted), unchanged))
        self.assertEqual(diff.omitted_paths, tuple("/workspace/" + rel for rel in sorted(omitted)))
        expected = []
        for kind, paths in (("added", added), ("modified", modified), ("deleted", deleted)):
            for rel in paths:
                path = "/workspace/" + rel
                old, new = before.files.get(path), after.files.get(path)
                expected.append(capture.WorkspaceFileChange(
                    path, rel, kind, old.sha256 if old else None, new.sha256 if new else None,
                    old.size if old else 0, new.size if new else 0,
                    new.mode if new else None, new.data if new else None,
                ))
        self.assertEqual(diff.changes, tuple(sorted(expected, key=lambda change: change.vfs_path)))

    def test_all_small_snapshot_pairs_including_empty_and_binary(self):
        paths = ("z", "a/b", "a-b")
        states = []
        # Equal-length, different payloads distinguish digest checks from size checks.
        for values in product((None, b"", b"\0\xff", b"\xff\0"), repeat=len(paths)):
            data = {p: v for p, v in zip(paths, values) if v is not None}
            states.append((data, self.snapshot(data)))
        for (old, before), (new, after) in product(states, repeat=2):
            with self.subTest(old=old, new=new):
                common = old.keys() & new.keys()
                changed = {p for p in common if old[p] != new[p]}
                self.assertDiff(before, after, added=new.keys() - old.keys(),
                                deleted=old.keys() - new.keys(), modified=changed,
                                unchanged=len(common - changed))

    def test_skipped_paths_cover_only_whole_components(self):
        old = self.snapshot({"a/b/c/d": b"1", "a/b/e": b"2", "a/bb": b"3", "a/x": b"4", "b": b"5"})
        for skip, covered in (
            ("a", ("a/b/c/d", "a/b/e", "a/bb", "a/x")),
            ("a/b", ("a/b/c/d", "a/b/e")),
            ("a/b/c", ("a/b/c/d",)),
            ("a/b/c/d", ("a/b/c/d",)),
            ("a/b/c/d/e", ()),
        ):
            with self.subTest(skip=skip):
                new = self.snapshot({}, skipped=(skip,))
                deleted = {entry.rel_path for entry in old.files.values()} - set(covered)
                self.assertDiff(old, new, deleted=deleted, omitted=covered)

    def test_case_only_rename_requires_confirmed_removal(self):
        for src, dst in permutations(("src/ReadMe", "src/readme")):
            before = self.snapshot({src: b"text"})
            self.assertDiff(before, self.snapshot({dst: b"text"}), added=[dst], deleted=[src])
            partial = self.snapshot({dst: b"text", "new": b""}, skipped=(src,))
            self.assertDiff(before, partial, added=["new"], omitted=[src, dst])

    def test_capture_reserves_the_first_spelling_and_records_the_conflict(self):
        # Exercise both orders without asking the host to store two case variants.
        for first, second in permutations(("Lib", "lib")):
            state = capture._ScanState(max_files=2, max_file_bytes=8, max_total_bytes=16)
            self.assertEqual(state.reserve_name("/workspace", first, first), "/workspace/" + first)
            self.assertIsNone(state.reserve_name("/workspace", second, second))
            self.assertEqual(state.skipped_paths, {"/workspace/" + second})
            self.assertEqual(state.skipped_files, [{"path": second, "reason": "case_conflict"}])
            self.assertFalse(state.truncated)

    def test_capture_validates_virtual_prefix_independently_of_host_paths(self):
        with TemporaryDirectory() as tmp:
            (Path(tmp) / "file").write_bytes(b"x")
            for prefix in ("", "rel", "/a//b", "/a/..", "/con", "/a\x00b", "/a/"):
                with self.subTest(prefix=prefix):
                    with self.assertRaises(capture.WorkspaceCaptureRefused) as caught:
                        capture.capture_workspace_snapshot(tmp, vfs_prefix=prefix)
                    self.assertEqual(caught.exception.code, "invalid_prefix")
            for prefix, path in (("/", "/file"), ("/Src/Lib", "/Src/Lib/file")):
                snap = capture.capture_workspace_snapshot(tmp, vfs_prefix=prefix)
                self.assertEqual(snap.vfs_prefix, prefix)
                self.assertEqual(snap.to_base_file_map(), {path: b"x"})
                self.assertEqual(snap.files[path].rel_path, "file")

    def capture_tree(self, root, **limits):
        snap = capture.capture_workspace_snapshot(root, **limits)
        if capture._by_fd_supported():
            self.assertEqual(snap, capture.capture_workspace_snapshot(root, by_fd=False, **limits))
        self.assertEqual(list(snap.files), sorted(snap.files))
        self.assertEqual(snap.file_count, len(snap.files))
        self.assertEqual(snap.total_bytes, sum(len(e.data) for e in snap.files.values()))
        self.assertEqual(snap.tree_sha256, capture._compute_ws_tree_sha256(snap.files))
        for path, entry in snap.files.items():
            self.assertEqual(path, "/workspace/" + entry.rel_path)
            self.assertEqual(entry.vfs_path, path)
            self.assertEqual(entry.size, len(entry.data))
            self.assertEqual(entry.sha256, sha256(entry.data).hexdigest())
        return snap

    def test_nested_type_swaps_prove_deletions_even_when_scan_stops(self):
        leaf = {"src/item": b"old"}
        tree = {"src/item/a/b/c": b"", "src/item/d/e": b"new"}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            empty = self.capture_tree(root, max_files=0, max_file_bytes=0, max_total_bytes=0)
            self.assertEqual(empty, self.snapshot({}))
            (root / "src/item2").write_bytes(b"keep")
            item = root / "src/item"
            item.write_bytes(leaf["src/item"])
            file_full = self.capture_tree(root)
            file_partial = self.capture_tree(root, max_files=1)
            item.unlink()
            for rel, data in tree.items():
                (root / rel).parent.mkdir(parents=True)
                (root / rel).write_bytes(data)
            dir_full = self.capture_tree(root)
            dir_partial = self.capture_tree(root, max_files=2)

        for before, full, partial, old, new in (
            (file_full, dir_full, dir_partial, leaf, tree),
            (dir_full, file_full, file_partial, tree, leaf),
        ):
            self.assertDiff(before, full, added=new, deleted=old, unchanged=1)
            self.assertTrue(partial.scan_stopped_early)
            self.assertEqual(partial.skipped_paths, {"/workspace/src/item2"})
            self.assertDiff(before, partial, added=new, deleted=old, omitted=["src/item2"])

    def test_byte_limits_admit_exact_fits_and_continue_after_skips(self):
        data = {"a": b"\x00\xff", "b": b"123", "c": b"\x1a", "d": b""}
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in reversed(data):
                (root / rel).write_bytes(data[rel])
            (root / "gone").write_bytes(b"old")
            before = self.capture_tree(root)
            (root / "gone").unlink()
            for limits, kept, reason in (
                ({"max_file_bytes": 3, "max_total_bytes": 6}, "abcd", None),
                ({"max_file_bytes": 2}, "acd", "file_too_large"),
                ({"max_file_bytes": 0}, "d", "file_too_large"),
                ({"max_total_bytes": 5}, "abd", "max_total_bytes_exceeded"),
                ({"max_total_bytes": 3}, "acd", "max_total_bytes_exceeded"),
                ({"max_total_bytes": 0}, "d", "max_total_bytes_exceeded"),
                ({"max_file_bytes": 2, "max_total_bytes": 2}, "ad", "file_too_large"),
            ):
                with self.subTest(limits=limits):
                    snap = self.capture_tree(root, **limits)
                    self.assertEqual(snap.to_base_file_map(), {"/workspace/" + p: data[p] for p in kept})
                    self.assertFalse(snap.scan_stopped_early)
                    self.assertEqual(snap.truncated, reason is not None)
                    self.assertEqual(snap.truncation_reason, reason)
                    missing = data.keys() - set(kept)
                    self.assertEqual(snap.skipped_count, len(missing))
                    self.assertEqual(snap.skipped_paths, {"/workspace/" + p for p in missing})
                    rows = []
                    for p in sorted(missing):
                        size = len(data[p])
                        over_file = size > limits.get("max_file_bytes", capture.DEFAULT_MAX_FILE_BYTES)
                        why = "file_too_large" if over_file else "total_bytes_cap_exceeded"
                        rows.append({"path": p, "reason": why, "size": size})
                    self.assertEqual(snap.skipped_files, tuple(rows))
                    self.assertDiff(before, snap, unchanged=len(kept), omitted=missing, deleted=["gone"])

    def test_file_count_limit_omits_even_unvisited_paths(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in "cba":
                (root / rel).write_bytes(b"")
            full = self.capture_tree(root, max_files=3)
            self.assertFalse(full.truncated)
            self.assertEqual(full.file_count, 3)
            for n in range(3):
                with self.subTest(limit=n):
                    snap = self.capture_tree(root, max_files=n)
                    self.assertEqual(snap.file_count, n)
                    self.assertTrue(snap.truncated)
                    self.assertTrue(snap.scan_stopped_early)
                    self.assertEqual(snap.truncation_reason, "max_files_exceeded")
                    self.assertEqual(snap.skipped_count, 1)
                    self.assertEqual(snap.skipped_paths, {"/workspace/" + "abc"[n]})
                    self.assertDiff(full, snap, unchanged=n, omitted="abc"[n:])

    def test_depth_and_scan_limits_on_a_single_branch(self):
        # One entry per directory keeps the result independent of scandir order.
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a/b").mkdir(parents=True)
            (root / "a/b/c").write_bytes(b"leaf")
            full = self.capture_tree(root, max_dir_depth=3, max_scan_entries=3)
            self.assertFalse(full.truncated)
            self.assertEqual(full.to_base_file_map(), {"/workspace/a/b/c": b"leaf"})
            for limit in ("max_dir_depth", "max_scan_entries"):
                with self.subTest(limit=limit):
                    snap = self.capture_tree(root, **{limit: 2})
                    self.assertTrue(snap.truncated)
                    self.assertTrue(snap.scan_stopped_early)
                    self.assertEqual(snap.truncation_reason, limit + "_exceeded")
                    self.assertEqual(snap.skipped_paths, {"/workspace/a/b"})
                    self.assertDiff(full, snap, omitted=["a/b/c"])

    def test_limit_validation_excludes_booleans_and_non_integers(self):
        with TemporaryDirectory() as tmp:
            for name in ("max_files", "max_file_bytes", "max_total_bytes", "max_dir_depth", "max_scan_entries"):
                minimum = 1 if name in ("max_dir_depth", "max_scan_entries") else 0
                for value in (minimum - 1, True, False, 1.0, "1", None):
                    with self.subTest(name=name, value=value):
                        with self.assertRaisesRegex(ValueError, name):
                            capture.capture_workspace_snapshot(tmp, **{name: value})


if __name__ == "__main__":
    unittest.main()
