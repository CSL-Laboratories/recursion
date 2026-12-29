"""Scaling and streaming-buffer parity tests for conformance/wire_client.py."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import tracemalloc
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
CONFORMANCE = ROOT / "conformance"
if str(CONFORMANCE) not in sys.path:
    sys.path.insert(0, str(CONFORMANCE))

import wire_client as client  # noqa: E402


class _CountingRequiredList(list):
    """Tracks element visits when iterating a schema's required-property list."""

    def __init__(self, items):
        super().__init__(items)
        self.visits = 0

    def __iter__(self):
        for item in super().__iter__():
            self.visits += 1
            yield item


def _write_json(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _stat_with_size(real_fstat, size: int):
    def fake_fstat(fd: int):
        st = real_fstat(fd)
        return os.stat_result((
            stat.S_IFREG | 0o600, st.st_ino, st.st_dev, st.st_nlink,
            st.st_uid, st.st_gid, size, st.st_atime, st.st_mtime, st.st_ctime,
        ))
    return fake_fstat


class RequiredErrorScalingTest(unittest.TestCase):
    def _tempdir(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return Path(td.name)

    def test_required_missing_members_scale_linearly_without_duplicates(self) -> None:
        base = self._tempdir()
        for count in (64, 128, 256):
            with self.subTest(missing=count):
                folder = base / f"req_{count}"
                names = [f"field_{i:03d}" for i in range(count)]
                schema = {
                    "$schema": client.DIALECT,
                    "$id": "many.v1.json",
                    "type": "object",
                    "required": names,
                    "properties": {name: {"type": "integer"} for name in names},
                }
                _write_json(folder / "many.v1.json", schema)
                schemas = client.SchemaSet(folder)
                schema_node = schemas.schemas["many.v1.json"]
                by_key = {rule.key: rule for rule in client.rules_of(schemas)}

                broken = client.rules_broken_by(schemas, "many.v1.json", {}, by_key)
                expected = [(("required", id(schema_node), name), "") for name in names]
                self.assertEqual(broken, expected)
                self.assertEqual(len(broken), count)
                self.assertEqual(len(set(broken)), count)

    def test_required_group_scans_missing_list_once_per_schema_and_location(self) -> None:
        base = self._tempdir()
        folder = base / "synthetic"
        names = [f"k{i:03d}" for i in range(256)]
        _write_json(folder / "one.v1.json", {"$schema": client.DIALECT, "$id": "one.v1.json", "type": "object", "required": names})
        schemas = client.SchemaSet(folder)
        node = schemas.schemas["one.v1.json"]
        by_key = {rule.key: rule for rule in client.rules_of(schemas)}
        tracked = _CountingRequiredList(names)
        synth_errors = [
            types.SimpleNamespace(validator="required", schema=node, validator_value=tracked, instance={}, absolute_path=())
            for _ in names
        ]
        with mock.patch.object(client, "error_objects", return_value=synth_errors):
            broken = client.rules_broken_by(schemas, "one.v1.json", {}, by_key)
        self.assertEqual((len(broken), len(set(broken)), tracked.visits), (256, 256, 256))

    def test_distinct_locations_and_mixed_swept_keywords_preserved(self) -> None:
        base = self._tempdir()
        folder = base / "multi"
        schema = {
            "$schema": client.DIALECT, "$id": "batch.v1.json", "type": "object",
            "additionalProperties": False, "required": ["items", "meta"],
            "properties": {
                "meta": {"const": "v1"},
                "items": {"type": "array", "items": {"$ref": "#/$defs/entry"}},
            },
            "$defs": {
                "entry": {
                    "type": "object", "additionalProperties": False, "required": ["a", "b", "c"],
                    "properties": {"a": {"type": "string"}, "b": {"enum": ["x", "y"]}, "c": {"type": "integer"}},
                },
            },
        }
        _write_json(folder / "batch.v1.json", schema)
        schemas = client.SchemaSet(folder)
        root_node = schemas.schemas["batch.v1.json"]
        entry_node = root_node["$defs"]["entry"]
        b_node, meta_node = entry_node["properties"]["b"], root_node["properties"]["meta"]
        by_key = {rule.key: rule for rule in client.rules_of(schemas)}
        instance = {
            "meta": "wrong", "extra_root": True,
            "items": [{}, {"a": "ok", "b": "bad", "extra_item": 1}, {"b": "x"}],
        }
        broken = client.rules_broken_by(schemas, "batch.v1.json", instance, by_key)
        self.assertEqual(len(broken), len(set(broken)))
        for loc, missing in (("/items/0", ("a", "b", "c")), ("/items/1", ("c",)), ("/items/2", ("a", "c"))):
            found_names = [key[2] for key, at in broken if key[0] == "required" and key[1] == id(entry_node) and at == loc]
            self.assertEqual(found_names, list(missing))
        for expected in (
            (("additionalProperties", id(root_node), None), ""),
            (("const", id(meta_node), None), "/meta"),
            (("additionalProperties", id(entry_node), None), "/items/1"),
            (("enum", id(b_node), None), "/items/1/b"),
        ):
            self.assertIn(expected, broken)

    def test_anyof_branches_and_duplicate_refs_deduplicate_without_dropping_branches(self) -> None:
        base = self._tempdir()
        folder = base / "branches"
        schema = {
            "$schema": client.DIALECT, "$id": "branch.v1.json",
            "anyOf": [{"$ref": "#/$defs/shared"}, {"$ref": "#/$defs/shared"}, {"type": "object", "required": ["z1", "z2"]}],
            "$defs": {"shared": {"type": "object", "required": ["s1", "s2"]}},
        }
        _write_json(folder / "branch.v1.json", schema)
        schemas = client.SchemaSet(folder)
        root_node = schemas.schemas["branch.v1.json"]
        shared_node = root_node["$defs"]["shared"]
        other_node = root_node["anyOf"][2]
        by_key = {rule.key: rule for rule in client.rules_of(schemas)}

        broken = client.rules_broken_by(schemas, "branch.v1.json", {}, by_key)
        expected = [
            (("required", id(shared_node), "s1"), ""),
            (("required", id(shared_node), "s2"), ""),
            (("required", id(other_node), "z1"), ""),
            (("required", id(other_node), "z2"), ""),
        ]
        self.assertEqual(broken, expected)


class StreamingReadBufferTest(unittest.TestCase):
    def _tempdir(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return Path(td.name)

    def test_short_reads_keep_bounded_peak_allocation_for_one_mib_json(self) -> None:
        root = self._tempdir()
        target = root / "one_mib.json"
        overhead = len('{"blob":""}')
        blob_len = (1024 * 1024) - overhead
        payload = '{"blob":"' + ("x" * blob_len) + '"}'
        self.assertEqual(len(payload.encode("utf-8")), 1024 * 1024)
        target.write_text(payload, encoding="utf-8")

        real_read = os.read
        read_calls = 0

        def short_read(fd: int, size: int) -> bytes:
            nonlocal read_calls
            read_calls += 1
            return real_read(fd, min(size, 16))

        with mock.patch.object(os, "read", new=short_read):
            tracemalloc.start()
            try:
                tracemalloc.reset_peak()
                parsed = client.read_json(target, root=root)
                _cur, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()

        self.assertEqual(len(parsed["blob"]), blob_len)
        self.assertEqual(parsed["blob"][:8], "xxxxxxxx")
        self.assertEqual(read_calls, (1024 * 1024) // 16 + 1)
        # Bounded well below 3.5 MiB (historically ~9.6-10.1 MiB under 16-byte short reads).
        self.assertLess(peak, int(3.5 * 1024 * 1024), f"peak={peak} bytes")

    def test_short_reads_preserve_multibyte_utf8_exact_limit_and_oversize_refusal(self) -> None:
        root = self._tempdir()
        text = '{"currency":"\u20ac","rocket":"\U0001f680","n":42}'
        raw = text.encode("utf-8")
        target = root / "utf8.json"
        target.write_bytes(raw)

        real_read, real_fstat = os.read, os.fstat
        zero_size_fstat = _stat_with_size(real_fstat, 0)

        def three_byte_read(fd: int, size: int) -> bytes:
            return real_read(fd, min(size, 3))

        with mock.patch.object(os, "read", new=three_byte_read):
            parsed = client.read_json(target, root=root, max_bytes=len(raw))
        self.assertEqual(parsed, {"currency": "\u20ac", "rocket": "\U0001f680", "n": 42})

        with mock.patch.object(os, "fstat", new=zero_size_fstat), mock.patch.object(os, "read", new=three_byte_read):
            with self.assertRaisesRegex(client.ConformanceError, f"JSON exceeds {len(raw) - 1} bytes"):
                client.read_json(target, root=root, max_bytes=len(raw) - 1)

        # Oversized single chunk from os.read must be refused before buffering past max_bytes.
        oversized = b'{"a":"' + (b"b" * 32) + b'"}'
        with mock.patch.object(os, "fstat", new=zero_size_fstat), mock.patch.object(os, "read", new=lambda _fd, _n: oversized):
            with self.assertRaisesRegex(client.ConformanceError, "JSON exceeds 16 bytes"):
                client.read_json(target, root=root, max_bytes=16)

    def test_partial_eof_empty_file_and_read_oserror_always_close_fd(self) -> None:
        root = self._tempdir()
        trunc = root / "truncated.json"
        trunc.write_bytes(b'{"partial": [1, 2')
        empty = root / "empty.json"
        empty.write_bytes(b"")
        sample = root / "sample.json"
        sample.write_bytes(b'{"ok": true}')

        with self.assertRaises(client.ConformanceError):
            client.read_json(trunc, root=root)
        with self.assertRaises(client.ConformanceError):
            client.read_json(empty, root=root)

        real_read = os.read
        real_close = os.close
        for exc_cls in (BlockingIOError, TimeoutError, OSError):
            with self.subTest(exc=exc_cls.__name__):
                closed_fds: list[int] = []
                read_fds: list[int] = []
                calls = 0

                def failing_read(fd: int, size: int) -> bytes:
                    nonlocal calls
                    calls += 1
                    read_fds.append(fd)
                    if calls == 1:
                        return real_read(fd, min(size, 4))
                    raise exc_cls("private-stream-detail")

                def tracking_close(fd: int) -> None:
                    closed_fds.append(fd)
                    real_close(fd)

                with mock.patch.object(os, "read", new=failing_read), mock.patch.object(os, "close", new=tracking_close):
                    with self.assertRaisesRegex(client.ConformanceError, rf"cannot read JSON \({exc_cls.__name__}\)") as err:
                        client.read_json(sample, root=root)
                self.assertNotIn("private-stream-detail", str(err.exception))
                self.assertEqual(calls, 2)
                self.assertEqual(closed_fds.count(read_fds[0]), 1)

    def test_st_size_read_hint_and_lying_size_bounds(self) -> None:
        root = self._tempdir()
        sample = root / "hint.json"
        raw = b'{"ok":true}'
        sample.write_bytes(raw)
        real_fstat, real_read = os.fstat, os.read

        # Large st_size hints os.read upward while staying capped by min(MAX_JSON_BYTES + 1, max_bytes - len(buf) + 1).
        for fake_size, cap, expected_first in (
            (512 * 1024, client.MAX_JSON_BYTES, 512 * 1024 + 1),
            (512 * 1024, 512 * 1024, 512 * 1024 + 1),
            (0, 256, 257),
            (10**9, 2 * 10**9, client.MAX_JSON_BYTES + 1),
        ):
            with self.subTest(fake_size=fake_size, cap=cap):
                seen_sizes: list[int] = []
                def rec_read(fd: int, size: int) -> bytes:
                    seen_sizes.append(size)
                    return real_read(fd, size)
                with mock.patch.object(os, "fstat", new=_stat_with_size(real_fstat, fake_size)), mock.patch.object(os, "read", new=rec_read):
                    self.assertEqual(client.read_json(sample, root=root, max_bytes=cap), {"ok": True})
                self.assertEqual(seen_sizes[0], expected_first)
                self.assertTrue(all(0 < s <= cap + 1 for s in seen_sizes))

        # Lying huge st_size > max_bytes fails closed before any os.read call.
        with mock.patch.object(os, "fstat", new=_stat_with_size(real_fstat, 10**9)), mock.patch.object(os, "read", side_effect=AssertionError("read")):
            with self.assertRaisesRegex(client.ConformanceError, f"JSON exceeds {client.MAX_JSON_BYTES} bytes"):
                client.read_json(sample, root=root)

        # Lying st_size == 0 still enforces exact max_bytes vs max_bytes + 1.
        with mock.patch.object(os, "fstat", new=_stat_with_size(real_fstat, 0)):
            self.assertEqual(client.read_json(sample, root=root, max_bytes=len(raw)), {"ok": True})
            with self.assertRaisesRegex(client.ConformanceError, f"JSON exceeds {len(raw) - 1} bytes"):
                client.read_json(sample, root=root, max_bytes=len(raw) - 1)


class WireClientBudgetAndHygieneTest(unittest.TestCase):
    def test_loc_and_ascii_lf_hygiene(self) -> None:
        in_git = (ROOT / ".git").exists()
        autocrlf = False
        if os.name == "nt" and in_git:
            cfg = subprocess.run(["git", "config", "--bool", "core.autocrlf"], cwd=str(ROOT), capture_output=True, timeout=15)
            autocrlf = cfg.returncode == 0 and cfg.stdout.strip() == b"true"
        for rel, cap in (("conformance/wire_client.py", 800), ("tools/test_wire_client_scaling_parity.py", 350)):
            with self.subTest(file=rel):
                raw = (ROOT / rel).read_bytes()
                blobs = [raw.replace(b"\r\n", b"\n") if autocrlf else raw]
                if in_git:
                    probe = subprocess.run(["git", "show", f"HEAD:{rel}"], cwd=str(ROOT), capture_output=True, timeout=15)
                    if probe.returncode == 0:
                        blobs.append(probe.stdout)
                for blob in blobs:
                    self.assertNotIn(b"\r", blob)
                    self.assertTrue(blob.endswith(b"\n"))
                    self.assertTrue(all(b == 10 or 32 <= b <= 126 for b in blob))
                    lines = blob.splitlines()
                    self.assertTrue(all(not line.endswith((b" ", b"\t")) for line in lines))
                    self.assertLessEqual(len(lines), cap, f"{rel}: {len(lines)} > {cap}")


if __name__ == "__main__":
    unittest.main()
