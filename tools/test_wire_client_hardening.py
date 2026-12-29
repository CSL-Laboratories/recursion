"""Hardening, concurrency, and validator-cache tests for conformance/wire_client.py."""
from __future__ import annotations

import copy
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
CONFORMANCE = ROOT / "conformance"
if str(CONFORMANCE) not in sys.path:
    sys.path.insert(0, str(CONFORMANCE))

import wire_client as client  # noqa: E402


def _make_dir_link(link: Path, target: Path) -> bool:
    """Create a directory symlink (or NTFS junction on Windows); return True if created."""
    try:
        os.symlink(target, link, target_is_directory=True)
        return True
    except OSError:
        if sys.platform != "win32" or shutil.which("cmd") is None:
            return False
    res = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0


def _make_file_symlink(link: Path, target: Path) -> bool:
    try:
        os.symlink(target, link, target_is_directory=False)
        return True
    except OSError:
        return False


def _write_json(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _minimal_schema_folder(base: Path) -> Path:
    folder = base / "schemas" / "mini" / "v1"
    schema = {
        "$schema": client.DIALECT,
        "$id": "item.v1.json",
        "type": "object",
        "additionalProperties": False,
        "required": ["id", "kind"],
        "properties": {
            "id": {"type": "string", "minLength": 1},
            "kind": {"enum": ["alpha", "beta"]},
            "version": {"const": 1},
        },
    }
    _write_json(folder / "item.v1.json", schema)
    _write_json(folder / "fixtures" / "good" / "item.v1" / "h01-ok.json", {"id": "a", "kind": "alpha", "version": 1})
    _write_json(folder / "fixtures" / "bad" / "item.v1" / "b01-extra.json", {"id": "a", "kind": "alpha", "extra": True})
    _write_json(folder / "fixtures" / "bad" / "item.v1" / "b02-no-id.json", {"kind": "alpha"})
    _write_json(folder / "fixtures" / "bad" / "item.v1" / "b03-no-kind.json", {"id": "a"})
    _write_json(folder / "fixtures" / "bad" / "item.v1" / "b04-kind.json", {"id": "a", "kind": "gamma"})
    _write_json(folder / "fixtures" / "bad" / "item.v1" / "b05-ver.json", {"id": "a", "kind": "alpha", "version": 2})
    _write_json(folder / "fixtures" / "index.json", {"fixtures": [
        {"file": "good/item.v1/h01-ok.json", "schema": "item.v1.json", "shows": "valid item"},
        {"file": "bad/item.v1/b01-extra.json", "schema": "item.v1.json", "rule": "closed",
         "expect": {"keyword": "additionalProperties", "at": ""}},
        {"file": "bad/item.v1/b02-no-id.json", "schema": "item.v1.json", "rule": "id required",
         "expect": {"keyword": "required", "at": ""}},
        {"file": "bad/item.v1/b03-no-kind.json", "schema": "item.v1.json", "rule": "kind required",
         "expect": {"keyword": "required", "at": ""}},
        {"file": "bad/item.v1/b04-kind.json", "schema": "item.v1.json", "rule": "kind enum",
         "expect": {"keyword": "enum", "at": "/kind"}},
        {"file": "bad/item.v1/b05-ver.json", "schema": "item.v1.json", "rule": "version const",
         "expect": {"keyword": "const", "at": "/version"}},
    ]})
    return folder


class PathContainmentTest(unittest.TestCase):
    def _tempdir(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return Path(td.name)

    def test_load_index_rejects_traversal_and_unsafe_paths(self):
        base = self._tempdir()
        folder = _minimal_schema_folder(base)
        unsafe = [
            "../secret.json", "good/../../secret.json", "/etc/passwd", "good\\item.v1\\h01-ok.json",
            "C:/Windows/win.ini", "C:secret.json", "good/item.v1/h01-ok.json:ads", "good/./item.v1/h01-ok.json",
            "good//item.v1/h01-ok.json", "good/item.v1/h01-ok.json\x00", "good/", "good", "",
        ]
        for rel in unsafe:
            with self.subTest(file=rel):
                _write_json(
                    folder / "fixtures" / "index.json",
                    {"fixtures": [{"file": rel, "schema": "item.v1.json", "shows": "x"}]},
                )
                with self.assertRaises(client.ConformanceError):
                    client.load_index(folder)

        for bad_of in ("good/item.v1/h01-ok.json", ["../secret.json"], ["good/../../secret.json"], ["C:secret.json"]):
            with self.subTest(of=bad_of):
                _write_json(
                    folder / "fixtures" / "index.json",
                    {"fixtures": [{"file": "good/item.v1/h01-ok.json", "schema": "item.v1.json", "shows": "x", "of": bad_of}]},
                )
                with self.assertRaises(client.ConformanceError):
                    client.load_index(folder)

    def test_load_vectors_rejects_traversal_and_unsafe_paths(self):
        base = self._tempdir()
        folder = _minimal_schema_folder(base)
        unsafe = [
            "../secret.json", "call.profile/../../secret.json", "/etc/passwd", "call.profile\\v01.json",
            "C:/evil.json", "C:evil.json", "call.profile/v01.json:ads", "call.profile/./v01.json",
            "call.profile//v01.json", "call.profile/v01.json\x00", "call.profile/",
        ]
        for rel in unsafe:
            with self.subTest(vector=rel):
                _write_json(
                    folder / "vectors" / "index.json",
                    {"vectors": [{"file": rel, "rule": "call.profile", "shows": "x"}]},
                )
                with self.assertRaises(client.ConformanceError):
                    client.load_vectors(folder)

    def test_check_entry_and_check_vector_reject_direct_traversal(self):
        base = self._tempdir()
        folder = _minimal_schema_folder(base)
        _write_json(base / "secret.json", {"id": "a", "kind": "alpha"})
        schemas = client.SchemaSet(folder)
        for bad_rel in ("../secret.json", "good/../../../secret.json", "C:secret.json", "/etc/passwd"):
            with self.subTest(rel=bad_rel):
                with self.assertRaises(client.ConformanceError):
                    client.check_entry(schemas, {"file": bad_rel, "schema": "item.v1.json", "shows": "x"})
                with self.assertRaises(client.ConformanceError):
                    client.check_vector(schemas, {"file": bad_rel, "rule": "call.profile", "shows": "x"})

    def test_symlink_and_junction_escapes_rejected(self):
        base = self._tempdir()
        outside = base / "outside"
        _write_json(outside / "secret.json", {"id": "a", "kind": "alpha"})

        # Directory escape via symlink or NTFS junction under fixtures/good
        folder = _minimal_schema_folder(base / "case_dir")
        esc_dir = folder / "fixtures" / "good" / "escaped"
        self.assertTrue(_make_dir_link(esc_dir, outside), "failed to create directory link/junction")
        _write_json(
            folder / "fixtures" / "index.json",
            {"fixtures": [{"file": "good/escaped/secret.json", "schema": "item.v1.json", "shows": "escape"}]},
        )
        with self.assertRaises(client.ConformanceError):
            client.load_index(folder)
        schemas = client.SchemaSet(folder)
        with self.assertRaises(client.ConformanceError):
            client.check_entry(schemas, {"file": "good/escaped/secret.json", "schema": "item.v1.json", "shows": "escape"})
        with self.assertRaises(client.ConformanceError):
            client.read_json(esc_dir / "secret.json", root=folder)

        # Directory escape replacing fixtures/ with symlink or junction
        folder_fx = base / "case_fx" / "schemas" / "mini" / "v1"
        _write_json(folder_fx / "item.v1.json", {
            "$schema": client.DIALECT, "$id": "item.v1.json", "type": "object", "additionalProperties": False,
        })
        self.assertTrue(_make_dir_link(folder_fx / "fixtures", outside))
        with self.assertRaises(client.ConformanceError):
            client.load_index(folder_fx)

        # Directory escape replacing vectors/ with symlink or junction
        folder_v = _minimal_schema_folder(base / "case_vec")
        _write_json(outside / "index.json", {"vectors": [{"file": "secret.json", "rule": "call.profile", "shows": "x"}]})
        self.assertTrue(_make_dir_link(folder_v / "vectors", outside))
        with self.assertRaises(client.ConformanceError):
            client.load_vectors(folder_v)

        # File symlink escapes (always tested on POSIX; tested on Windows when symlink privilege is present)
        folder_f = _minimal_schema_folder(base / "case_file")
        file_link = folder_f / "fixtures" / "good" / "item.v1" / "sym.json"
        if _make_file_symlink(file_link, outside / "secret.json"):
            _write_json(
                folder_f / "fixtures" / "index.json",
                {"fixtures": [{"file": "good/item.v1/sym.json", "schema": "item.v1.json", "shows": "sym"}]},
            )
            with self.assertRaises(client.ConformanceError):
                client.load_index(folder_f)
            with self.assertRaises(client.ConformanceError):
                client.read_json(file_link)
            with self.assertRaises(client.ConformanceError):
                client.read_json(file_link, root=folder_f)
            schema_link = folder_f / "linked.v1.json"
            self.assertTrue(_make_file_symlink(schema_link, outside / "secret.json"))
            with self.assertRaises(client.ConformanceError):
                client.SchemaSet(folder_f)

    def test_rejects_trailing_dots_and_spaces_across_entry_points(self):
        base = self._tempdir()
        folder = _minimal_schema_folder(base)
        _write_json(folder / "vectors" / "call.profile" / "v01.json", {"tool": "t", "input_text": "{}", "cwd": "/", "expect": {}})
        schemas = client.SchemaSet(folder)
        bad_fixture_rels = (
            "good/item.v1/h01-ok.json.",
            "good/item.v1/h01-ok.json ",
            "good./item.v1/h01-ok.json",
            "good /item.v1/h01-ok.json",
            "good/item.v1./h01-ok.json",
            "good/item.v1 /h01-ok.json",
        )
        for rel in bad_fixture_rels:
            with self.subTest(fixture=rel):
                _write_json(folder / "fixtures" / "index.json",
                            {"fixtures": [{"file": rel, "schema": "item.v1.json", "shows": "trailing"}]})
                with self.assertRaises(client.ConformanceError):
                    client.load_index(folder)
                _write_json(folder / "fixtures" / "index.json",
                            {"fixtures": [{"file": "good/item.v1/h01-ok.json", "schema": "item.v1.json", "shows": "x", "of": [rel]}]})
                with self.assertRaises(client.ConformanceError):
                    client.load_index(folder)
                with self.assertRaises(client.ConformanceError):
                    client.check_entry(schemas, {"file": rel, "schema": "item.v1.json", "shows": "trailing"})
        for rel in ("call.profile/v01.json.", "call.profile/v01.json ", "call.profile./v01.json", "call.profile /v01.json"):
            with self.subTest(vector=rel):
                _write_json(folder / "vectors" / "index.json",
                            {"vectors": [{"file": rel, "rule": "call.profile", "shows": "trailing"}]})
                with self.assertRaises(client.ConformanceError):
                    client.load_vectors(folder)
                with self.assertRaises(client.ConformanceError):
                    client.check_vector(schemas, {"file": rel, "rule": "call.profile", "shows": "trailing"})
        for suffix in (".", " "):
            with self.subTest(direct_suffix=suffix):
                with self.assertRaises(client.ConformanceError):
                    client.read_json(folder / ("item.v1.json" + suffix), root=folder)
        # Mixed relative target with absolute root must still refuse trailing dot/space
        prev_cwd = os.getcwd()
        try:
            os.chdir(base)
            rel_item = (folder / "item.v1.json").relative_to(base)
            abs_root = folder.resolve()
            for suffix in (".", " "):
                with self.subTest(mixed_suffix=suffix):
                    with self.assertRaises(client.ConformanceError):
                        client.read_json(Path(str(rel_item) + suffix), root=abs_root)
            s_rel, s_abs = Path("schemas/..") / folder.relative_to(base), base.resolve() / "schemas" / ".." / folder.relative_to(base)
            for vt, vr in ((Path("schemas/..") / rel_item, abs_root), (base.resolve() / "schemas" / ".." / rel_item, abs_root),
                           (s_rel / "item.v1.json", s_rel), (s_abs / "item.v1.json", s_abs)):
                self.assertEqual(client.read_json(vt, root=vr)["$id"], "item.v1.json")
            for bad in (abs_root / "fixtures" / ".." / "item.v1.json", abs_root / "...", Path("schemas/..") / Path(str(rel_item) + ".")):
                with self.assertRaises(client.ConformanceError):
                    client.read_json(bad, root=abs_root)
        finally:
            os.chdir(prev_cwd)

    def test_linked_schema_root_rejected_while_linked_ancestor_allowed(self):
        base = self._tempdir()
        real_parent = base / "real_parent"
        real_root = _minimal_schema_folder(real_parent)
        _write_json(real_root / "vectors" / "index.json", {"vectors": []})
        real_no_vec = _minimal_schema_folder(base / "no_vec")
        link_root = base / "link_root"
        link_no_vec = base / "link_no_vec"
        link_parent = base / "link_parent"
        self.assertTrue(_make_dir_link(link_root, real_root))
        self.assertTrue(_make_dir_link(link_no_vec, real_no_vec))
        self.assertTrue(_make_dir_link(link_parent, real_parent))

        with self.assertRaises(client.ConformanceError):
            client.SchemaSet(link_root)
        with self.assertRaises(client.ConformanceError):
            client.load_index(link_root)
        with self.assertRaises(client.ConformanceError):
            client.load_vectors(link_root)
        with self.assertRaises(client.ConformanceError):
            client.load_vectors(link_no_vec)
        with self.assertRaises(client.ConformanceError):
            client.fixture_files(link_root)
        with self.assertRaises(client.ConformanceError):
            client.vector_files(link_root)
        with self.assertRaises(client.ConformanceError):
            client.read_json(link_root / "item.v1.json", root=link_root)

        # Linked schema root (or intermediate component) under REPO refused by folders()
        fake_repo = base / "fake_repo"
        (fake_repo / "schemas" / "control").mkdir(parents=True)
        self.assertTrue(_make_dir_link(fake_repo / "schemas" / "control" / "v1", real_root))
        with mock.patch.object(client, "REPO", fake_repo):
            with self.assertRaises(client.ConformanceError):
                client.folders()
        fake_repo_mid = base / "fake_repo_mid"
        (fake_repo_mid / "schemas").mkdir(parents=True)
        self.assertTrue(_make_dir_link(fake_repo_mid / "schemas" / "control", real_parent / "schemas" / "mini"))
        with mock.patch.object(client, "REPO", fake_repo_mid):
            with self.assertRaises(client.ConformanceError):
                client.folders()

        # Linked ancestor above root remains allowed
        via_ancestor = link_parent / "schemas" / "mini" / "v1"
        self.assertIn("item.v1.json", client.SchemaSet(via_ancestor).schemas)
        self.assertGreaterEqual(len(client.load_index(via_ancestor)), 6)
        self.assertEqual(client.load_vectors(via_ancestor), [])
        self.assertEqual(client.read_json(via_ancestor / "item.v1.json", root=via_ancestor)["$id"], "item.v1.json")
        (real_parent / "schemas" / "control" / "v1").mkdir(parents=True)
        with mock.patch.object(client, "REPO", link_parent):
            self.assertEqual(client.folders(), [link_parent / "schemas" / "control" / "v1"])


class ReadJsonHardeningTest(unittest.TestCase):
    def _tempdir(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return Path(td.name)

    def test_read_json_enforces_max_bytes_and_invalid_bounds(self):
        root = self._tempdir()
        payload = '{"a":12345}'
        p = root / "sample.json"
        p.write_text(payload, encoding="utf-8")
        size = len(payload.encode("utf-8"))
        self.assertEqual(client.read_json(p, root=root, max_bytes=size), {"a": 12345})
        with self.assertRaises(client.ConformanceError):
            client.read_json(p, root=root, max_bytes=size - 1)
        for bad_limit in (0, -1, True, False):
            with self.subTest(max_bytes=bad_limit):
                with self.assertRaises(client.ConformanceError):
                    client.read_json(p, max_bytes=bad_limit)

    def test_read_json_streaming_limit_catches_zero_stat_size(self):
        root = self._tempdir()
        p = root / "sample.json"
        p.write_text('{"x": "' + ("a" * 64) + '"}', encoding="utf-8")
        real_fstat = os.fstat

        def fake_fstat(fd):
            st = real_fstat(fd)
            return os.stat_result((stat.S_IFREG | 0o600, st.st_ino, st.st_dev, st.st_nlink, st.st_uid, st.st_gid, 0, st.st_atime, st.st_mtime, st.st_ctime))

        with mock.patch("os.fstat", side_effect=fake_fstat):
            with self.assertRaises(client.ConformanceError):
                client.read_json(p, root=root, max_bytes=32)

    def test_read_json_rejects_non_regular_escapes_and_bad_json(self):
        root = self._tempdir()
        sub, outside = root / "sub", root / "outside.json"
        sub.mkdir()
        outside.write_text('{"ok": true}', encoding="utf-8")
        for target, root_arg in ((sub, None), (outside, sub), (sub / ".." / "outside.json", sub), (Path(str(root) + "\x00bad"), None)):
            with self.assertRaises(client.ConformanceError):
                client.read_json(target, root=root_arg)
        for name, raw in (("dup.json", b'{"a": 1, "a": 2}'), ("nan.json", b'{"a": NaN}'),
                          ("inf.json", b'{"a": Infinity}'), ("ovf.json", b'{"a": 1e500}'), ("badutf8.json", b"\xff\xfe")):
            p = sub / name
            p.write_bytes(raw)
            with self.subTest(case=name), self.assertRaises(client.ConformanceError):
                client.read_json(p, root=sub)
        if hasattr(os, "mkfifo"):
            fifo = sub / "pipe.json"
            os.mkfifo(fifo)
            with self.assertRaises(client.ConformanceError):
                client.read_json(fifo, root=sub)
        ok_file = _write_json(sub / "ok.json", {"ok": True})
        with mock.patch("os.lstat", side_effect=PermissionError("denied")), self.assertRaises(client.ConformanceError):
            client.read_json(ok_file, root=sub)

    def test_read_json_honors_patched_read_text_only_without_root(self):
        root = self._tempdir()
        real = _write_json(root / "real.json", {"disk": True})
        with mock.patch.object(Path, "read_text", return_value='{"mocked": 1}') as m:
            self.assertEqual(client.read_json(Path("missing.json")), {"mocked": 1})
            self.assertEqual(client.read_json(real, root=root), {"disk": True})
            with self.assertRaisesRegex(client.ConformanceError, "exceeds 4 bytes"):
                client.read_json(Path("missing.json"), max_bytes=4)
        self.assertEqual(m.call_count, 2)
        with mock.patch.object(Path, "read_text", return_value='"' + chr(0x20AC) + '"') as m, self.assertRaisesRegex(client.ConformanceError, "exceeds 4 bytes"):
            client.read_json(Path("missing.json"), max_bytes=4)
        m.assert_called_once()
        with mock.patch.object(Path, "read_text", side_effect=OSError("secret-detail")) as m, self.assertRaisesRegex(client.ConformanceError, r"cannot read JSON \(OSError\)") as caught:
            client.read_json(Path("missing.json"))
        m.assert_called_once()
        self.assertNotIn("secret-detail", str(caught.exception))
        with mock.patch.object(Path, "read_text", return_value=123) as m, self.assertRaisesRegex(client.ConformanceError, r"cannot read JSON \(TypeError\)"):
            client.read_json(Path("missing.json"))
        m.assert_called_once()
        # Import while Path.read_text is patched must still restore descriptor-bound reads once unpatched
        spec = importlib.util.spec_from_file_location("wire_client_import_patch", CONFORMANCE / "wire_client.py")
        reloaded = importlib.util.module_from_spec(spec)
        with mock.patch.object(Path, "read_text", return_value='{"patched": 1}') as m:
            spec.loader.exec_module(reloaded)
            self.assertEqual(reloaded.read_json(Path("missing.json")), {"patched": 1})
        m.assert_called_once()
        with mock.patch("os.open", wraps=os.open) as mo, mock.patch("os.fstat", wraps=os.fstat) as mf:
            self.assertEqual(reloaded.read_json(real), {"disk": True})
        self.assertEqual((mo.call_count, mf.call_count), (1, 1))
        with self.assertRaises(reloaded.ConformanceError):
            reloaded.read_json(root)
        # Non-genuine Path-spec mocks must raise ConformanceError (never AttributeError)
        for root_arg in (None, root):
            with self.assertRaises(client.ConformanceError):
                client.read_json(mock.MagicMock(spec=Path), root=root_arg)

    def test_read_json_allows_link_above_root(self):
        base = self._tempdir()
        real_parent = base / "real_parent"
        root = real_parent / "root"
        target = _write_json(root / "ok.json", {"ok": True})
        link_parent = base / "link_parent"
        self.assertTrue(_make_dir_link(link_parent, real_parent))
        self.assertEqual(client.read_json(link_parent / "root" / "ok.json", root=link_parent / "root"), {"ok": True})
        self.assertEqual(client.read_json(target, root=link_parent / "root"), {"ok": True})

    def test_read_json_binds_containment_to_opened_descriptors(self):
        base = self._tempdir()
        folder = _minimal_schema_folder(base)
        outside = base / "outside"
        secret = _write_json(outside / "secret.json", {"id": "esc", "kind": "alpha"})
        target = folder / "fixtures" / "good" / "item.v1" / "h01-ok.json"

        if client._POSIX_DIR_FD:
            calls: list[tuple[object, int, object]] = []
            orig_open = os.open

            def tracing_open(path_arg, flags, *args, **kwargs):
                calls.append((path_arg, flags, kwargs.get("dir_fd")))
                return orig_open(path_arg, flags, *args, **kwargs)

            with mock.patch("os.open", side_effect=tracing_open):
                self.assertEqual(client.read_json(target, root=folder)["id"], "a")
            self.assertEqual(len(calls), 5)
            self.assertEqual(calls[0][0], folder)
            self.assertIsNone(calls[0][2])
            self.assertTrue(calls[0][1] & os.O_DIRECTORY)
            self.assertTrue(calls[0][1] & os.O_NOFOLLOW)
            for idx, name in enumerate(("fixtures", "good", "item.v1"), 1):
                self.assertEqual(calls[idx][0], name)
                self.assertIsInstance(calls[idx][2], int)
                self.assertTrue(calls[idx][1] & os.O_DIRECTORY)
                self.assertTrue(calls[idx][1] & os.O_NOFOLLOW)
            self.assertEqual(calls[4][0], "h01-ok.json")
            self.assertIsInstance(calls[4][2], int)
            self.assertTrue(calls[4][1] & os.O_NOFOLLOW)

            # Simulate concurrent replacement with a symlink after pre-open checks
            swapped = False

            def swap_before_leaf(path_arg, flags, *args, **kwargs):
                nonlocal swapped
                if not swapped and path_arg == "h01-ok.json":
                    swapped = True
                    target.unlink()
                    os.symlink(secret, target)
                return orig_open(path_arg, flags, *args, **kwargs)

            with mock.patch("os.open", side_effect=swap_before_leaf):
                with self.assertRaises(client.ConformanceError):
                    client.read_json(target, root=folder)
            self.assertTrue(swapped)

        if client._WIN_FINAL is not None:
            # Real NTFS junction swap right after pre-open checks, caught by opened-handle final-path verification
            race_folder = _minimal_schema_folder(base / "win_race")
            race_dir = race_folder / "fixtures" / "good" / "item.v1"
            race_target = race_dir / "h01-ok.json"
            _write_json(outside / "h01-ok.json", {"id": "escaped", "kind": "alpha"})
            orig_open, raced = os.open, False

            def swap_to_junction(path_arg, flags, *args, **kwargs):
                nonlocal raced
                if not raced and Path(path_arg) == race_target:
                    raced = True
                    shutil.rmtree(race_dir)
                    self.assertTrue(_make_dir_link(race_dir, outside))
                return orig_open(path_arg, flags, *args, **kwargs)

            with mock.patch("os.open", side_effect=swap_to_junction):
                with self.assertRaises(client.ConformanceError):
                    client.read_json(race_target, root=race_folder)
            self.assertTrue(raced)
            with mock.patch.object(client, "_win_final_path", return_value=str(secret)):
                with self.assertRaises(client.ConformanceError):
                    client.read_json(target, root=folder)
                with self.assertRaises(client.ConformanceError):
                    client.read_json(target)
            other = folder / "fixtures" / "bad" / "item.v1" / "b01-extra.json"
            with mock.patch.object(client, "_win_final_path", return_value=str(other)):
                with self.assertRaises(client.ConformanceError):
                    client.read_json(target, root=folder)
            with mock.patch("os.path.samestat", return_value=False):
                with self.assertRaises(client.ConformanceError):
                    client.read_json(target, root=folder)
            # Ordinary vs extended-length \\?\ Windows paths remain equivalent while keeping containment
            ext_folder = Path("\\\\?\\" + str(folder.resolve()))
            ext_item = ext_folder / "item.v1.json"
            self.assertEqual(client.read_json(ext_item)["$id"], "item.v1.json")
            self.assertEqual(client.read_json(ext_item, root=ext_folder)["$id"], "item.v1.json")
            self.assertEqual(client.read_json(ext_item, root=folder.resolve())["$id"], "item.v1.json")
            self.assertEqual(client.read_json(folder.resolve() / "item.v1.json", root=ext_folder)["$id"], "item.v1.json")
            self.assertEqual(set(client.SchemaSet(ext_folder).schemas), {"item.v1.json"})
            self.assertEqual(client._win_strip("\\\\?\\UNC\\srv\\share\\a.json"), "\\\\srv\\share\\a.json")
            self.assertEqual(client._win_strip("\\\\?\\unc\\srv\\share\\a.json"), "\\\\srv\\share\\a.json")
            with self.assertRaises(client.ConformanceError):
                client.read_json(Path("\\\\?\\" + str(secret.resolve())), root=ext_folder)


class ExactEncodingTest(unittest.TestCase):
    def test_exact_rejects_non_finite_floats(self):
        for bad in (float("nan"), float("inf"), float("-inf"), [float("nan")], {"a": {"b": float("inf")}}):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    client._exact(bad)

    def test_exact_keeps_numeric_distinctions(self):
        self.assertNotEqual(client._exact(1), client._exact(1.0))
        self.assertNotEqual(client._exact(0), client._exact(-0.0))
        self.assertEqual(client._exact({"b": 1, "a": 2}), '{"a": 2, "b": 1}')


class CacheAndSinglePassTest(unittest.TestCase):
    def _tempdir(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return Path(td.name)

    def test_schema_set_caches_validators_and_rejects_bad_refs(self):
        folder = client.REPO / "schemas" / "plugin" / "v1"
        schemas = client.SchemaSet(folder)
        v1 = schemas.validator("install.v1.json")
        v2 = schemas.validator("install.v1.json")
        self.assertIs(v1, v2)
        before_keys = set(schemas._validators)
        for bad_ref in ("does-not-exist.v1.json", "install.v1.json#/$defs/missing", 123, {}):
            with self.subTest(ref=bad_ref):
                with self.assertRaises(client.ConformanceError):
                    schemas.validator(bad_ref)
        self.assertEqual(set(schemas._validators), before_keys)

    def test_cached_validator_matches_uncached_errors(self):
        for folder in client.folders():
            schemas = client.SchemaSet(folder)
            entries = client.load_index(folder)
            sample = entries[:15] + entries[-15:]
            for entry in sample:
                inst = client.read_json(folder / "fixtures" / entry["file"], root=folder)
                cached_errs = client.leaf_errors(schemas.validator(entry["schema"]), inst)
                fresh = client.Validator({"$schema": client.DIALECT, "$ref": entry["schema"]}, registry=schemas.registry)
                fresh_errs = client.leaf_errors(fresh, inst)
                self.assertEqual(cached_errs, fresh_errs, entry["file"])

    def test_main_reads_good_fixture_once(self):
        base = self._tempdir()
        folder = _minimal_schema_folder(base)
        good_path = (folder / "fixtures" / "good" / "item.v1" / "h01-ok.json").resolve()
        reads: dict[Path, int] = {}
        orig_read_json = client.read_json

        def counting_read_json(path, *args, **kwargs):
            resolved = Path(path).resolve()
            reads[resolved] = reads.get(resolved, 0) + 1
            return orig_read_json(path, *args, **kwargs)

        buf = io.StringIO()
        with mock.patch.object(client, "REPO", base), mock.patch.object(client, "folders", return_value=[folder]), \
                mock.patch.object(client, "read_json", side_effect=counting_read_json), redirect_stdout(buf):
            rc = client.main()
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertEqual(reads.get(good_path), 1, f"expected single read of {good_path}, got {reads.get(good_path)}")

    def test_cached_resolver_preserves_dynamic_scope_in_both_orders(self):
        base = self._tempdir()
        folder = base / "dyn"
        _write_json(folder / "rec.v1.json", {
            "$schema": client.DIALECT, "$id": "rec.v1.json", "type": "object",
            "$defs": {"node": {"$dynamicAnchor": "node", "type": "object"}},
            "properties": {"child": {"$dynamicRef": "#node"}},
        })
        _write_json(folder / "mid.v1.json", {"$schema": client.DIALECT, "$id": "mid.v1.json", "$ref": "rec.v1.json"})
        for key in ("a", "b"):
            _write_json(folder / f"{key}.v1.json", {
                "$schema": client.DIALECT, "$id": f"{key}.v1.json", "$dynamicAnchor": "node",
                "type": "object", "required": [key], "properties": {key: {"type": "string"}},
                "allOf": [{"$ref": "mid.v1.json"}],
            })
        cases = {
            "a.v1.json": [
                ({"a": "x", "child": {"a": "y"}}, True),
                ({"a": "x", "child": {"b": "y"}}, False),
                ({"a": "x", "child": {"a": "y", "child": {"b": "z"}}}, False),
            ],
            "b.v1.json": [
                ({"b": "x", "child": {"b": "y"}}, True),
                ({"b": "x", "child": {"a": "y"}}, False),
                ({"b": "x", "child": {"b": "y", "child": {"a": "z"}}}, False),
            ],
        }
        for order in (("a.v1.json", "b.v1.json"), ("b.v1.json", "a.v1.json")):
            schemas = client.SchemaSet(folder)
            for ref in order:
                cached = schemas.validator(ref)
                fresh = client.Validator({"$schema": client.DIALECT, "$ref": ref}, registry=schemas.registry)
                for inst, expected in cases[ref]:
                    with self.subTest(order=order, ref=ref, inst=inst):
                        self.assertIs(fresh.is_valid(inst), expected)
                        self.assertIs(cached.is_valid(inst), expected)
                        self.assertEqual(client.leaf_errors(cached, inst), client.leaf_errors(fresh, inst))


class ConcurrencyHardeningTest(unittest.TestCase):
    def _tempdir(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return Path(td.name)

    def test_direct_rule_taken_away_is_serialized_across_threads(self):
        base = self._tempdir()
        folder = _minimal_schema_folder(base)
        schemas = client.SchemaSet(folder)
        snapshot = copy.deepcopy(schemas.schemas)
        rule_list = client.rules_of(schemas)
        self.assertGreaterEqual(len(rule_list), 5)

        threads_n = 8
        barrier = threading.Barrier(threads_n)
        errors: list[BaseException] = []

        def worker(tid: int):
            try:
                barrier.wait(timeout=10.0)
                for round_idx in range(12):
                    rule = rule_list[(tid + round_idx) % len(rule_list)]
                    with rule.taken_away():
                        if rule.kind == "additionalProperties":
                            assert rule.node[rule.kind] is True
                        elif rule.kind == "required":
                            assert rule.name not in rule.node[rule.kind]
                        else:
                            assert rule.kind not in rule.node
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        workers = [threading.Thread(target=worker, args=(i,)) for i in range(threads_n)]
        for t in workers:
            t.start()
        for t in workers:
            t.join(timeout=30.0)
            self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(schemas.schemas, snapshot)

    def test_concurrent_unproved_rules_and_validation_never_mutate_shared_schemas(self):
        base = self._tempdir()
        folder = _minimal_schema_folder(base)
        schemas = client.SchemaSet(folder)
        snapshot = copy.deepcopy(schemas.schemas)
        entries = client.load_index(folder)
        root_rules = [r for r in client.rules_of(schemas) if not r.pointer]
        self.assertEqual(client.unproved_rules(schemas), [])
        # When a rule is unproved, unproved_rules returns Rule bound to original schemas (not clone)
        _write_json(
            folder / "fixtures" / "index.json",
            {"fixtures": [{"file": "good/item.v1/h01-ok.json", "schema": "item.v1.json", "shows": "valid item"}]},
        )
        orig_nodes = {id(r.node) for r in client.rules_of(schemas)}
        unproved_all = client.unproved_rules(schemas)
        self.assertGreaterEqual(len(unproved_all), 5)
        self.assertTrue(all(id(r.node) in orig_nodes for r in unproved_all))
        self.assertEqual(schemas.schemas, snapshot)
        # Restore full fixture index for concurrent sweep
        _minimal_schema_folder(base)

        threads_n = 8
        barrier = threading.Barrier(threads_n)
        errors: list[BaseException] = []

        def worker(tid: int):
            try:
                barrier.wait(timeout=10.0)
                for _ in range(6):
                    if tid % 2 == 0:
                        unproved = client.unproved_rules(schemas)
                        if unproved:
                            raise AssertionError(f"unexpected unproved rules: {[str(r) for r in unproved]}")
                    else:
                        for entry in entries:
                            problem = client.check_entry(schemas, entry)
                            if problem is not None:
                                raise AssertionError(f"unexpected problem on {entry['file']}: {problem}")
                        for r in root_rules:
                            client.data_file_notices(schemas, r)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        workers = [threading.Thread(target=worker, args=(i,)) for i in range(threads_n)]
        for t in workers:
            t.start()
        for t in workers:
            t.join(timeout=30.0)
            self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(schemas.schemas, snapshot)

    def test_concurrent_shared_plugin_schema_validation_and_unproved_rules(self):
        folder = client.REPO / "schemas" / "plugin" / "v1"
        schemas = client.SchemaSet(folder)
        snapshot = copy.deepcopy(schemas.schemas)
        entries = client.load_index(folder)
        preloaded = [(e, client.read_json(folder / "fixtures" / e["file"], root=folder)) for e in entries]

        threads_n = 8
        barrier = threading.Barrier(threads_n)
        errors: list[BaseException] = []

        def worker(tid: int):
            try:
                barrier.wait(timeout=10.0)
                if tid == 0:
                    unproved = client.unproved_rules(schemas)
                    if unproved:
                        raise AssertionError(f"plugin unproved rules: {[str(r) for r in unproved]}")
                else:
                    for entry, inst in preloaded:
                        problem = client.check_instance(schemas, entry, inst)
                        if problem is not None:
                            raise AssertionError(f"{entry['file']}: {problem}")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        workers = [threading.Thread(target=worker, args=(i,)) for i in range(threads_n)]
        for t in workers:
            t.start()
        for t in workers:
            t.join(timeout=60.0)
            self.assertFalse(t.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(schemas.schemas, snapshot)

    def test_cached_validator_never_observes_concurrent_taken_away(self):
        base = self._tempdir()
        folder = _minimal_schema_folder(base)
        schemas = client.SchemaSet(folder)
        snapshot = copy.deepcopy(schemas.schemas)
        validator = schemas.validator("item.v1.json")
        missing_id = {"kind": "alpha"}
        self.assertFalse(validator.is_valid(missing_id))
        id_rule = next(r for r in client.rules_of(schemas) if r.kind == "required" and r.name == "id")

        entered = threading.Event()
        reader_ready = threading.Event()
        releasing = threading.Event()
        observed: dict[str, object] = {}

        def writer():
            with id_rule.taken_away():
                observed["same_thread_valid"] = validator.is_valid(missing_id)
                entered.set()
                reader_ready.wait(timeout=5.0)
                time.sleep(0.08)
                releasing.set()

        def reader():
            entered.wait(timeout=5.0)
            observed["started_during"] = not releasing.is_set()
            reader_ready.set()
            observed["concurrent_valid"] = validator.is_valid(missing_id)
            observed["concurrent_errors"] = list(validator.iter_errors(missing_id))
            observed["evolved_valid"] = validator.evolve(schema=validator.schema).is_valid(missing_id)

        tw = threading.Thread(target=writer)
        tr = threading.Thread(target=reader)
        tw.start()
        tr.start()
        tw.join(timeout=15.0)
        tr.join(timeout=15.0)
        self.assertFalse(tw.is_alive())
        self.assertFalse(tr.is_alive())
        self.assertTrue(observed.get("same_thread_valid"))
        self.assertTrue(observed.get("started_during"))
        self.assertFalse(observed.get("concurrent_valid"))
        self.assertTrue(observed.get("concurrent_errors"))
        self.assertFalse(observed.get("evolved_valid"))
        self.assertFalse(validator.is_valid(missing_id))
        self.assertEqual(schemas.schemas, snapshot)


if __name__ == "__main__":
    unittest.main()
