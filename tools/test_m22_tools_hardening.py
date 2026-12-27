"""Regression tests for the A53, product pin, public scope and beta packaging gates."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


a53 = _load("check_a53_dual_runtime")
beta = _load("check_beta_packaging")
scope = beta.SCOPE
pin_check = a53.pin_check
CONFIG = tomllib.loads(beta.REPO.joinpath("pyproject.toml").read_text(encoding="utf-8"))
PROJECT = CONFIG["project"]
STEM = beta._stem(PROJECT)
INFO = STEM + ".dist-info"
MODULES = ["recursion_core", "recursion_core.example"]


def _report(lane, modules=None):
    free = lane == a53.FREE_THREADED
    state = {"implementation": "cpython", "version": [3, 14, 0], "gil_enabled": not free,
             "free_threaded_build": free, "gil_xoption": "0" if free else None}
    return {"before": state, "after": state.copy(), "pin_sha256": "c" * 64,
            "modules": dict.fromkeys(MODULES, "ok") if modules is None else modules}


class RuntimeTests(unittest.TestCase):
    def check_reports(self, reports, pin_bytes):
        for report in reports:
            report["pin_sha256"] = hashlib.sha256(pin_bytes).hexdigest()
        with (mock.patch.object(a53, "shipped_modules", return_value=MODULES),
              mock.patch.object(a53, "run_lane", side_effect=[(report, None) for report in reports])):
            return a53.check("gil", "free")

    def test_identically_missing_or_extra_modules_fail_before_parity(self):
        pin_bytes = a53.PIN.read_bytes()
        for names in (MODULES[:1], MODULES + ["extra"], [MODULES[0], "extra"]):
            with self.subTest(names=names), mock.patch.object(a53, "parity_errors") as parity:
                reports = [_report(lane, dict.fromkeys(names, "ok")) for lane in a53.LANES]
                result = self.check_reports(reports, pin_bytes)
                parity.assert_not_called()
                for lane in a53.LANES:
                    self.assertTrue(any(p.startswith(lane + " lane:") and "modules" in p for p in result["problems"]))

    def test_each_runtime_snapshot_requires_exact_field_types(self):
        for lane in a53.LANES:
            for phase in ("before", "after"):
                for key, value in (("implementation", None), ("gil_enabled", "false"), ("gil_enabled", None),
                                   ("free_threaded_build", 0), ("free_threaded_build", "false"),
                                   ("gil_xoption", 0), ("version", ["3", 14, 0]), ("version", [3, 14, True]),
                                   ("version", [3, 14.0, 0]), ("version", None)):
                    with self.subTest(lane=lane, phase=phase, key=key, value=value):
                        report = _report(lane)
                        report[phase][key] = value
                        self.assertEqual(a53.lane_errors(lane, report, (3, 12)),
                                         [f"{lane} lane: the probe report is malformed"])

    def test_outcomes_must_be_strings_and_include_a_success(self):
        for lane in a53.LANES:
            for outcome in (None, False, 1, []):
                with self.subTest(lane=lane, outcome=outcome):
                    report = _report(lane, {"a": "ok", "b": outcome})
                    self.assertIn("malformed", a53.lane_errors(lane, report, (3, 12))[0])
            failed = _report(lane, {"a": "ImportError", "b": "OSError"})
            self.assertEqual(a53.lane_errors(lane, failed, (3, 12)), [f"{lane} lane: the probe imported no module"])
            failed["modules"]["a"] = "ok"
            self.assertEqual(a53.lane_errors(lane, failed, (3, 12)), [])

    def test_one_pin_read_supplies_both_contract_and_digest(self):
        pin = dict(json.loads(a53.PIN.read_bytes()), commit="d" * 40)
        data = json.dumps(pin).encode() + b"\r\n"
        with (mock.patch.object(Path, "read_bytes", side_effect=[data]) as read,
              mock.patch.object(Path, "read_text", side_effect=AssertionError("second pin read"))):
            result = self.check_reports([_report(lane) for lane in a53.LANES], data)
        read.assert_called_once()
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["pin"]["commit"], pin["commit"])
        self.assertEqual(result["pin"]["file_sha256"], hashlib.sha256(data).hexdigest())


class VaultTests(unittest.TestCase):
    def test_directory_listing_cannot_be_pinned_as_a_blob(self):
        with tempfile.TemporaryDirectory() as folder:
            def git(*args, data=b""):
                return subprocess.check_output(["git", "-C", folder, *args], input=data)

            git("init", "-q")
            empty = git("mktree").strip()
            root = git("mktree", data=b"040000 tree " + empty + b"\tcontracts\n").decode().strip()
            listing = git("show", root + ":contracts")
            pin = {"status": "pinned", "commit": root, "path": "contracts",
                   "sha256": hashlib.sha256(listing).hexdigest()}
            errors = pin_check.vault_errors(pin, Path(folder))
            self.assertEqual(len(errors), 1)
            self.assertIn("cannot read", errors[0])


class WalkTests(unittest.TestCase):
    def setUp(self):
        denied = PermissionError(13, "access denied", "unreadable")
        self.enterContext(mock.patch.object(os, "scandir", side_effect=denied))

    def test_scope_reports_unreadable_directory(self):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(scope.main_working_tree(), 1)
        self.assertIn("unreadable", output.getvalue())
        self.assertNotIn("PASS", output.getvalue())

    def test_incomplete_module_list_stops_probes(self):
        with self.assertRaises(PermissionError):
            a53.shipped_modules(globs=[])
        with mock.patch.object(a53, "run_lane") as run:
            result = a53.check("gil", "free")
        run.assert_not_called()
        self.assertIn("unreadable", result["problems"][0])

    def test_both_manifests_require_complete_walks(self):
        for wheel in (False, True):
            with self.subTest(wheel=wheel), self.assertRaisesRegex(OSError, "unreadable"):
                beta._expected_source_files(beta.REPO, CONFIG["tool"]["uv"]["build-backend"], wheel=wheel)


class ArchiveTests(unittest.TestCase):
    def check_entry(self, name, kind, data=b""):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as wheel:
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (kind | 0o755) << 16
            wheel.writestr(entry, data)
        with zipfile.ZipFile(archive) as wheel:
            beta._check_wheel(wheel, beta.REPO, CONFIG, INFO)

    def test_wheel_rejects_special_and_mismatched_types(self):
        for name, wrong in (("recursion_core/example.py", stat.S_IFDIR), ("recursion_core/", stat.S_IFREG)):
            for kind in (wrong, stat.S_IFLNK, stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFBLK, stat.S_IFCHR):
                with self.subTest(name=name, kind=kind), self.assertRaisesRegex(ValueError, "unsafe wheel member"):
                    self.check_entry(name, kind)

    def test_wheel_directory_must_have_no_declared_or_actual_payload(self):
        with self.assertRaisesRegex(ValueError, "nonempty wheel directory"):
            self.check_entry("recursion_core/", stat.S_IFDIR, b"unexpected")
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            for spoof_crc in (False, True):
                with self.subTest(compression=compression, spoof_crc=spoof_crc):
                    archive = io.BytesIO()
                    with zipfile.ZipFile(archive, "w") as wheel:
                        entry = zipfile.ZipInfo("recursion_core/")
                        wheel.writestr(entry, b"x", compress_type=compression)
                        # Rewrite the local header before close writes the central directory.
                        entry.file_size = 0
                        if spoof_crc:
                            entry.CRC = 0
                        archive.seek(entry.header_offset)
                        archive.write(entry.FileHeader())
                    with zipfile.ZipFile(archive) as wheel:
                        if spoof_crc:
                            self.assertEqual(wheel.read(entry.filename), b"")
                        result = beta._check(beta._check_wheel, wheel, beta.REPO, CONFIG, INFO)
                        self.assertFalse(result["ok"])
                        self.assertIn("BadZipFile" if spoof_crc else "non-empty wheel directory", result["error"])
                        self.assertEqual(wheel.getinfo(entry.filename).file_size, 0)

    def test_wheel_accepts_empty_stored_and_deflated_directories(self):
        # Build a complete wheel without walking the entire checkout.
        repo = Path(self.enterContext(tempfile.TemporaryDirectory()))
        package = repo / "core" / "recursion_core"
        package.mkdir(parents=True)
        for name in ("pyproject.toml", PROJECT["readme"], *beta.LEGAL):
            (repo / name).write_bytes((beta.REPO / name).read_bytes())
        for name in beta.LEGAL:
            (package / name).write_bytes((repo / name).read_bytes())
        dist = repo / "dist"
        beta.build_stdlib(repo, dist, CONFIG)
        archive = io.BytesIO(beta._locate(dist, "test").wheel.read_bytes())
        with zipfile.ZipFile(archive, "a") as wheel:
            for system in (0, 3):
                for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    entry = zipfile.ZipInfo(f"recursion_core/empty_{system}_{compression}/")
                    entry.create_system = system
                    entry.external_attr = 0x10 if system == 0 else (stat.S_IFDIR | 0o755) << 16
                    wheel.writestr(entry, b"", compress_type=compression)
        with zipfile.ZipFile(archive) as wheel:
            beta._check_wheel(wheel, repo, CONFIG, INFO)

    def test_wheel_allows_matching_or_unspecified_unix_types(self):
        # These one-entry archives should reach the independent completeness check.
        for name, expected in (("recursion_core/example.py", stat.S_IFREG), ("recursion_core/", stat.S_IFDIR)):
            for kind in (0, expected):
                with self.subTest(name=name, kind=kind), self.assertRaisesRegex(ValueError, "incorrect dist-info"):
                    self.check_entry(name, kind)

    def test_duplicate_sdist_root(self):
        root = tarfile.TarInfo(STEM)
        root.type = tarfile.DIRTYPE
        with (mock.patch.object(beta, "_expected_source_files", return_value=set()),
              self.assertRaisesRegex(ValueError, "duplicate sdist")):
            beta._check_sdist([root, root], beta.REPO, CONFIG, STEM)

    def test_scan_does_not_retain_member_bytes(self):
        data = b"test content " * 4096
        references = sys.getrefcount(data)
        beta._scan("recursion_core/example.py", data)
        self.assertEqual(sys.getrefcount(data), references)


class MetadataTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.pair = beta.Archives("test", folder / (STEM + "-py3-none-any.whl"), folder / (STEM + ".tar.gz"))
        self.raw = beta._metadata(beta.REPO, PROJECT)

    def check_metadata(self, raw, pkg_info=None):
        with zipfile.ZipFile(self.pair.wheel, "w") as wheel:
            wheel.writestr(INFO + "/METADATA", raw)
        beta._write_sdist(self.pair.sdist, STEM, {"PKG-INFO": raw if pkg_info is None else pkg_info})
        beta.metadata_parity(self.pair, PROJECT, beta.REPO)

    def test_header_names_ignore_case_and_both_line_endings_work(self):
        head, body = self.raw.split(b"\n\n", 1)
        mixed = b"\n".join(key.swapcase() + b":" + value for key, value in
                           (line.split(b":", 1) for line in head.splitlines()))
        for newline in (b"\n", b"\r\n"):
            with self.subTest(newline=newline):
                self.check_metadata((mixed + b"\n\n").replace(b"\n", newline) + body)

    def test_raw_equality_precedes_newline_normalization(self):
        with self.assertRaisesRegex(ValueError, "METADATA and PKG-INFO differ"):
            self.check_metadata(self.raw.replace(b"\n", b"\r\n"), self.raw)

    def test_rejects_envelopes_blank_lines_and_non_headers(self):
        for prefix in (b"From sender Mon Jan 01 00:00:00 2024\n", b"\n", b"\r\n", b" \t\n", b"not a header\n"):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(ValueError, "invalid metadata headers"):
                self.check_metadata(prefix + self.raw)
        with self.assertRaisesRegex(ValueError, "invalid metadata headers"):
            self.check_metadata(self.raw.split(b"\n\n", 1)[0])


if __name__ == "__main__":
    unittest.main()
