#!/usr/bin/env python3
"""Offline adversarial tests; optional live dual-runtime proof uses both env paths.

Set REPRO_VERIFY_PY312 and REPRO_VERIFY_PY314T to interpreter executables to run
the live proof. If neither is set only that proof skips; partial configuration
fails. Every 3.14t child gets -X gil=0 and asserts its GIL is disabled. Tests and
children use temporary directories inside the clone, with no downloads.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import importlib.util
import io
import json
import os
import random
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "tools/release/reproducible_verify.py"
SPEC = importlib.util.spec_from_file_location("reproducible_verify", MODULE)
rv = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = rv
SPEC.loader.exec_module(rv)


def zip_bytes(entries, *, level=9, method=zipfile.ZIP_DEFLATED, attrs=None):
    output = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(output, "w", compression=method) as archive:
        warnings.simplefilter("ignore", UserWarning)
        for name, data in entries:
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.filename = name  # ZipInfo() rewrites os.sep on Windows; keep raw bytes.
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = method
            for key, value in (attrs or {}).items():
                setattr(info, key, value)
            archive.writestr(info, data, compresslevel=level)
    return output.getvalue()


def tar_bytes(entries, *, attrs=None):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            for key, value in (attrs or {}).items():
                setattr(info, key, value)
            archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def tar_field(raw, offset, value):
    """Overwrite one raw USTAR header field; tarfile omits devices on regular files."""
    raw = bytearray(raw)
    raw[offset:offset + len(value)] = value
    raw[148:156] = b" " * 8
    raw[148:155] = b"%06o\0" % sum(raw[:512])
    return bytes(raw)


def gzip_bytes(data, level=9):
    output = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0, compresslevel=level) as archive:
        archive.write(data)
    return output.getvalue()


def runtime():
    return {"python": sys.version.split()[0], "zlib": zlib.ZLIB_RUNTIME_VERSION,
            "gil_enabled": getattr(sys, "_is_gil_enabled", lambda: True)()}


def command(executable, *args, free=False):
    return [str(executable), "-I", "-S", "-B", *(["-X", "gil=0"] if free else []), *map(str, args)]


def run(command_line):
    result = subprocess.run(command_line, cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
    if result.returncode:
        raise AssertionError(f"child exited {result.returncode}\n{result.stdout}\n{result.stderr}")
    return json.loads(result.stdout)


def fixture_entries():
    rng = random.Random(238)
    payload = bytes(rng.randrange(32, 64) for _ in range(160_000))
    return [("demo-1.0.dist-info/METADATA", b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n"),
            ("demo-1.0.dist-info/RECORD", b""),
            ("demo-1.0.dist-info/WHEEL", b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"),
            ("demo/__init__.py", b"VALUE = 238\n"), ("demo/data.bin", payload)]


def build_proof(folder):
    entries = fixture_entries()
    # RECORD is ordinary wheel content: deterministic hashes of the other files.
    import base64
    import csv
    record = io.StringIO(newline="")
    writer = csv.writer(record, lineterminator="\n")
    for name, data in entries:
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        writer.writerow([name, "" if name.endswith("/RECORD") else "sha256=" + digest,
                         "" if name.endswith("/RECORD") else len(data)])
    entries[1] = (entries[1][0], record.getvalue().encode())
    outputs = {"good.whl": zip_bytes(entries), "good.zip": zip_bytes(entries),
               "good.tar.gz": gzip_bytes(tar_bytes(entries))}
    altered = entries[:-1] + [(entries[-1][0], bytes([entries[-1][1][0] ^ 1]) + entries[-1][1][1:])]
    for suffix, builder in (("zip", zip_bytes), ("whl", zip_bytes),
                            ("tar.gz", lambda rows, **kw: gzip_bytes(tar_bytes(rows, **kw)))):
        outputs["bad-content." + suffix] = builder(altered)
        outputs["bad-order." + suffix] = builder(entries[::-1])
        outputs["bad-path." + suffix] = builder([("../escape", b"bad")])
        outputs["bad-duplicate." + suffix] = builder([entries[0], entries[0]])
        attrs = {"type": tarfile.SYMTYPE, "linkname": "target", "size": 0} if suffix == "tar.gz" else {
            "external_attr": 0o120777 << 16}
        outputs["bad-symlink." + suffix] = builder([("link", b"")], attrs=attrs)
    for name, data in outputs.items():
        (folder / name).write_bytes(data)
    return {"runtime": runtime(), "sizes": {n: len(b) for n, b in outputs.items() if n.startswith("good")},
            "sha256": {n: hashlib.sha256(b).hexdigest() for n, b in outputs.items() if n.startswith("good")}}


def verify_proof(folder, expected):
    roots, audits, rejected = {}, {}, []
    for path in sorted(folder.iterdir()):
        if path.name.startswith("good"):
            roots[path.name] = rv.verify_archive(path, expected).root
            audits[path.name] = rv.audit_self_check(path, expected)
        else:
            try:
                rv.verify_archive(path, expected)
            except rv.VerificationError:
                rejected.append(path.name)
            else:
                raise AssertionError("accepted adversarial artifact " + path.name)
    assert len(rejected) == 15
    return {"runtime": runtime(), "roots": roots, "audits": audits, "rejected": rejected}


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix=".repro-verify-", dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)

    def verify(self, data, suffix=".zip", expected=None):
        path = self.folder / ("artifact" + suffix)
        path.write_bytes(data)
        return rv.verify_archive(path, expected)

    def reject(self, data, suffix=".zip", expected=None):
        with self.assertRaises(rv.VerificationError):
            self.verify(data, suffix, expected)

    def test_rfc9162_known_vectors_and_odd_tree(self):
        self.assertEqual(rv.merkle_root([]), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(rv.merkle_root([b""]), "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d")
        h = lambda value: hashlib.sha256(value).digest()
        leaf = [h(b"\0" + bytes([i])) for i in range(7)]
        left = h(b"\1" + h(b"\1" + leaf[0] + leaf[1]) + h(b"\1" + leaf[2] + leaf[3]))
        right = h(b"\1" + h(b"\1" + leaf[4] + leaf[5]) + leaf[6])
        self.assertEqual(rv.merkle_root([bytes([i]) for i in range(7)]), h(b"\1" + left + right).hex())

    def test_leaf_encoding(self):
        member = rv.Member("a", 3, hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(member.leaf_bytes(), b"\0\0\0\1a" + b"\0" * 7 + b"\3" + hashlib.sha256(b"abc").digest())

    def test_cross_format_and_compression_independence(self):
        entries = [("a", b"abcd" * 1000), ("b", b""), ("c/d", b"third")]
        roots = [self.verify(zip_bytes(entries, level=level)).root for level in (1, 6, 9)]
        roots += [self.verify(zip_bytes(entries, method=zipfile.ZIP_STORED)).root]
        roots += [self.verify(gzip_bytes(tar_bytes(entries), level), ".tar.gz").root for level in (1, 9)]
        self.assertEqual(len(set(roots)), 1)
        self.assertNotEqual(zip_bytes(entries, level=1), zip_bytes(entries, level=9))

    def test_empty_archives(self):
        for data, suffix in ((zip_bytes([]), ".whl"), (gzip_bytes(tar_bytes([])), ".tar.gz")):
            self.assertEqual(self.verify(data, suffix).root, hashlib.sha256(b"").hexdigest())

    def test_content_tamper_recomputed_checksums(self):
        for builder, suffix in ((zip_bytes, ".zip"), (lambda rows: gzip_bytes(tar_bytes(rows)), ".tar.gz")):
            root = self.verify(builder([("a", b"abc")]), suffix).root
            self.reject(builder([("a", b"abd")]), suffix, root)
            self.reject(builder([("b", b"abc")]), suffix, root)
            self.reject(builder([("a", b"abcx")]), suffix, root)

    def test_zip_single_byte_corruption(self):
        raw = bytearray(zip_bytes([("a", b"abc")], method=zipfile.ZIP_STORED))
        raw[31] ^= 1
        self.reject(raw)

    def test_bad_expected_root(self):
        for expected in ("", "a" * 63, "G" * 64, "A" * 64):
            with self.subTest(expected=expected):
                self.reject(zip_bytes([]), expected=expected)

    def test_order_and_duplicates(self):
        for entries in ([("b", b""), ("a", b"")], [("a", b"x"), ("a", b"y")]):
            self.reject(zip_bytes(entries))
            self.reject(gzip_bytes(tar_bytes(entries)), ".tar.gz")

    def test_paths(self):
        for name in ("../x", "a/../x", "/root", "C:/x", "C:x", "a\\x", "//host/x", "./a",
                     "a//b", "a/", "a\x01b", "a:b", "NUL.txt", "foo.", "foo ", "e\u0301"):
            with self.subTest(name=name):
                raw_zip, raw_tar = zip_bytes([(name, b"")]), tar_bytes([(name, b"")])
                self.assertIn(name.encode("utf-8"), raw_zip)
                self.assertIn(name.encode("utf-8"), raw_tar)
                self.reject(raw_zip)
                self.reject(gzip_bytes(raw_tar), ".tar.gz")

    def test_nul_path_not_silently_truncated(self):
        raw = zip_bytes([("abc", b"")]).replace(b"abc", b"a\0c")
        self.reject(raw)

    def test_utf8_and_implicit_directory(self):
        entries = [("folder/\u00e9.txt", b"ok")]
        self.assertEqual(self.verify(zip_bytes(entries)).root,
                         self.verify(gzip_bytes(tar_bytes(entries)), ".tar.gz").root)
        self.reject(zip_bytes([("a", b""), ("a/b", b"")]))
        self.reject(gzip_bytes(tar_bytes([("a", b""), ("a/b", b"")])), ".tar.gz")

    def test_zip_metadata(self):
        for attrs in ({"external_attr": 0o120777 << 16}, {"external_attr": 0o100755 << 16},
                      {"external_attr": 0o20644 << 16}, {"external_attr": 0o40755 << 16},
                      {"date_time": (2026, 1, 1, 0, 0, 0)}, {"create_system": 0},
                      {"extra": b"\xfe\xca\0\0"}, {"comment": b"note"}, {"internal_attr": 1}):
            with self.subTest(attrs=attrs):
                self.reject(zip_bytes([("a", b"abc")], attrs=attrs))

    def test_tar_metadata_and_special_files(self):
        for attrs in ({"mode": 0o755}, {"mtime": 1}, {"uid": 1}, {"gid": 1}, {"uname": "root"},
                      {"gname": "root"}, {"type": tarfile.SYMTYPE, "linkname": "x"},
                      {"type": tarfile.LNKTYPE, "linkname": "x"}, {"type": tarfile.FIFOTYPE},
                      {"type": tarfile.CHRTYPE}, {"type": tarfile.DIRTYPE}, {"type": tarfile.XHDTYPE}):
            with self.subTest(attrs=attrs):
                self.reject(gzip_bytes(tar_bytes([("a", b"")], attrs=attrs)), ".tar.gz")
        for offset, value in ((329, b"0000001\0"), (337, b"0000001\0"), (329, b"0000000\0")):
            with self.subTest(offset=offset, value=value):
                raw = tar_field(tar_bytes([("a", b"")]), offset, value)
                self.assertEqual(tarfile.TarInfo.frombuf(raw[:512], "utf-8", "strict").size, 0)
                self.reject(gzip_bytes(raw), ".tar.gz")

    def test_zip_header_mismatches_flags_and_layout(self):
        original = zip_bytes([("a", b"abc")])
        for offset in (6, 8, 10, 12, 14, 18, 22, 26, 28, 30):
            raw = bytearray(original)
            raw[offset] ^= 1
            with self.subTest(offset=offset):
                self.reject(raw)
        for raw in (original + b"junk", b"prefix" + original, original[:-1], original[:20]):
            self.reject(raw)

    def test_zip_central_order_cannot_hide_local_order(self):
        raw = bytearray(zip_bytes([("b", b"1"), ("a", b"2")]))
        start = struct.unpack_from("<I", raw, len(raw) - 6)[0]
        raw[start:start + 94] = raw[start + 47:start + 94] + raw[start:start + 47]
        self.reject(raw)

    def test_gzip_trailer_headers_and_concatenation(self):
        raw = gzip_bytes(tar_bytes([("a", b"abc")]))
        for offset in (3, 4, -8, -4):
            damaged = bytearray(raw)
            damaged[offset] ^= 1
            self.reject(damaged, ".tar.gz")
        for damaged in (raw[:-1], raw + b"junk", raw + gzip_bytes(b"")):
            self.reject(damaged, ".tar.gz")

    def test_tar_padding_checksum_and_trailing_members(self):
        raw = tar_bytes([("a", b"abc")])
        for offset in (0, 515, 1536):
            damaged = bytearray(raw)
            damaged[offset] ^= 1
            self.reject(gzip_bytes(damaged), ".tar.gz")
        self.reject(gzip_bytes(raw + raw), ".tar.gz")
        self.reject(gzip_bytes(raw[:1024]), ".tar.gz")

    def test_limits(self):
        raw = zip_bytes([("a", b"x" * 100)])
        with patch.object(rv, "MAX_ARCHIVE_BYTES", 5):
            self.reject(raw)
        with patch.object(rv, "MAX_EXPANDED_BYTES", 50):
            self.reject(raw)
            self.reject(gzip_bytes(tar_bytes([("a", b"x" * 100)])), ".tar.gz")
        with patch.object(rv, "MAX_MEMBERS", 0):
            self.reject(raw)
            self.reject(gzip_bytes(tar_bytes([("a", b"")])), ".tar.gz")

    def test_bad_suffix_and_missing_file(self):
        self.reject(zip_bytes([]), ".bin")
        with self.assertRaises(rv.VerificationError):
            rv.verify_archive(self.folder / "missing.zip")

    def test_audit_success_and_child_gil(self):
        for suffix, data in ((".zip", zip_bytes([("a", b"abc")])),
                             (".tar.gz", gzip_bytes(tar_bytes([("a", b"abc")])))):
            result = self.verify(data, suffix)
            receipt = rv.audit_self_check(self.folder / ("artifact" + suffix), result.root)
            self.assertEqual(receipt["root"], result.root)
            self.assertEqual(receipt["network_events"], [])
            self.assertEqual(receipt["gil_enabled"], runtime()["gil_enabled"])

    def test_audit_rejects_invalid_archive(self):
        path = self.folder / "bad.zip"
        path.write_bytes(b"invalid")
        with self.assertRaises(rv.VerificationError):
            rv.audit_self_check(path)

    def test_audit_real_network_controls_and_swallowed_attempt(self):
        probes = ["import socket; socket.socket().connect(('127.0.0.1', 9))",
                  "import socket; socket.getaddrinfo('localhost', 9)",
                  "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9/')",
                  "import http.client; http.client.HTTPConnection('127.0.0.1', 9).connect()",
                  "import sys; sys.audit('socket.connect', None, ('127.0.0.1', 9))"]
        # These copied modules attempt calls only after the audit child installs its hook.
        for i, probe in enumerate(probes):
            fake = self.folder / f"probe_{i}.py"
            fake.write_text("try:\n    " + probe + "\nexcept RuntimeError:\n    pass\n" +
                            "def verify_archive(*args):\n    return type('R', (), {'root': 'fake'})()\n",
                            encoding="ascii", newline="\n")
            child = subprocess.run(command(sys.executable, "-c", rv._AUDIT_CHILD, fake, "unused", "",
                                           free=runtime()["gil_enabled"] is False),
                                   capture_output=True, text=True, timeout=30, check=False)
            with self.subTest(probe=probe):
                self.assertNotEqual(child.returncode, 0)
                self.assertTrue(json.loads(child.stdout)["network_events"])

    def test_audit_all_requested_event_families(self):
        for event in ("socket.connect", "socket.getaddrinfo", "urllib.Request", "http.client.connect"):
            fake = self.folder / "synthetic.py"
            fake.write_text(f"import sys\nsys.audit({event!r})\n", encoding="ascii", newline="\n")
            child = subprocess.run(command(sys.executable, "-c", rv._AUDIT_CHILD, fake, "unused", "",
                                           free=runtime()["gil_enabled"] is False),
                                   capture_output=True, text=True, timeout=30, check=False)
            self.assertNotEqual(child.returncode, 0)
            self.assertEqual(json.loads(child.stdout)["network_events"], [event])

    def test_cli_root_and_failure(self):
        path = self.folder / "artifact.whl"
        path.write_bytes(zip_bytes([("a", b"abc")]))
        result = run(command(sys.executable, MODULE, path, "--audit", free=runtime()["gil_enabled"] is False))
        self.assertEqual(result["root"], rv.verify_archive(path).root)
        child = subprocess.run(command(sys.executable, MODULE, path, "--expect-root", "0" * 64,
                                       free=runtime()["gil_enabled"] is False),
                               capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(child.returncode, 1)
        self.assertIn("root mismatch", child.stderr)

    def test_live_dual_runtime_cross_toolchain(self):
        py312, py314 = os.environ.get("REPRO_VERIFY_PY312"), os.environ.get("REPRO_VERIFY_PY314T")
        if not py312 and not py314:
            self.skipTest("set REPRO_VERIFY_PY312 and REPRO_VERIFY_PY314T for live cross-toolchain proof")
        self.assertTrue(py312 and py314, "both live runtime paths must be set")
        builds, checks = {}, {}
        for label, executable in (("312", py312), ("314t", py314)):
            folder = self.folder / label
            folder.mkdir()
            builds[label] = run(command(executable, __file__, "--worker", "build", folder, label,
                                        free=label == "314t"))
        self.assertEqual(builds["312"]["runtime"]["zlib"], "1.4")
        self.assertIn("zlib-ng", builds["314t"]["runtime"]["zlib"])
        self.assertNotEqual(builds["312"]["sizes"]["good.whl"], builds["314t"]["sizes"]["good.whl"])
        root = rv.verify_archive(self.folder / "312/good.whl").root
        for builder in builds:
            for label, executable in (("312", py312), ("314t", py314)):
                checks[builder + "->" + label] = run(command(
                    executable, __file__, "--worker", "verify", self.folder / builder, label, root,
                    free=label == "314t"))
                self.assertEqual(set(checks[builder + "->" + label]["roots"].values()), {root})
        print("DUAL_RUNTIME_PROOF " + json.dumps({"builds": builds, "checks": checks}, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--worker":
        action, folder, label = sys.argv[2:5]
        if label == "314t":
            assert sys.version_info[:2] == (3, 14) and sys._is_gil_enabled() is False
        else:
            assert sys.version_info[:2] == (3, 12)
        result = build_proof(Path(folder)) if action == "build" else verify_proof(Path(folder), sys.argv[5])
        print(json.dumps(result, sort_keys=True))
    else:
        if sys._xoptions.get("gil") == "0":
            assert sys._is_gil_enabled() is False
        unittest.main(verbosity=2)
