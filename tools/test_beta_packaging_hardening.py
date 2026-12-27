#!/usr/bin/env python3
"""Regression tests for offline beta packaging edge cases and fail-closed checks."""
from __future__ import annotations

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
import types
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "tools" / "check_beta_packaging.py"


def _load_gate():
    spec = importlib.util.spec_from_file_location("check_beta_packaging_hardening_sut", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


GATE = _load_gate()
CONFIG = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
STEM = GATE._stem(CONFIG["project"])
INFO = STEM + ".dist-info"


class SourceManifestHardeningTests(unittest.TestCase):
    def test_manifest_rejects_nonregular_source_files(self) -> None:
        backend = {"module-root": "core", "module-name": "pkg", "wheel-exclude": [], "source-exclude": []}
        with tempfile.TemporaryDirectory(prefix="beta-manifest-") as tmp:
            root = Path(tmp)
            pkg = root / "core" / "pkg"
            pkg.mkdir(parents=True)
            real = pkg / "__init__.py"
            real.write_text("x = 1\n", encoding="ascii")
            self.assertEqual(GATE._expected_source_files(root, backend, wheel=True), {"pkg/__init__.py"})
            exercised = False
            link = pkg / "link.py"
            try:
                os.symlink(real, link)
            except (OSError, NotImplementedError):
                link = None
            if link is not None:
                exercised = True
                for wheel in (False, True):
                    with self.subTest(kind="symlink", wheel=wheel):
                        with self.assertRaisesRegex(ValueError, "non-regular source file"):
                            GATE._expected_source_files(root, backend, wheel=wheel)
                link.unlink()
            if hasattr(os, "mkfifo"):
                fifo = pkg / "pipe.py"
                try:
                    os.mkfifo(fifo)
                except (OSError, NotImplementedError):
                    fifo = None
                if fifo is not None:
                    exercised = True
                    for wheel in (False, True):
                        with self.subTest(kind="fifo", wheel=wheel):
                            with self.assertRaisesRegex(ValueError, "non-regular source file"):
                                GATE._expected_source_files(root, backend, wheel=wheel)
                    fifo.unlink()
            if not exercised:
                self.skipTest("host does not allow creating symlinks or FIFOs")
            self.assertEqual(GATE._expected_source_files(root, backend), {"core/pkg/__init__.py"})

    def test_manifest_rejects_nonregular_lstat_modes(self) -> None:
        backend = {"module-root": "core", "module-name": "pkg", "wheel-exclude": [], "source-exclude": []}
        with tempfile.TemporaryDirectory(prefix="beta-lstat-") as tmp:
            root = Path(tmp)
            pkg = root / "core" / "pkg"
            pkg.mkdir(parents=True)
            target = pkg / "__init__.py"
            target.write_text("x = 1\n", encoding="ascii")
            orig_lstat = Path.lstat
            for label, mode in (("symlink", stat.S_IFLNK | 0o777), ("fifo", stat.S_IFIFO | 0o600)):
                def fake_lstat(path_obj, _mode=mode):
                    if path_obj == target:
                        return types.SimpleNamespace(st_mode=_mode)
                    return orig_lstat(path_obj)
                for wheel in (False, True):
                    with self.subTest(kind=label, wheel=wheel), mock.patch.object(Path, "lstat", fake_lstat):
                        with self.assertRaisesRegex(ValueError, "non-regular source file"):
                            GATE._expected_source_files(root, backend, wheel=wheel)
            self.assertEqual(GATE._expected_source_files(root, backend, wheel=True), {"pkg/__init__.py"})


class ArchiveValidationHardeningTests(unittest.TestCase):
    def test_sdist_rejects_nonzero_directory_size(self) -> None:
        for rel in ("", "core/", "core/recursion_core/"):
            with self.subTest(rel=rel), tempfile.TemporaryDirectory(prefix="beta-sdist-") as tmp:
                sdist = Path(tmp) / (STEM + ".tar.gz")
                member = tarfile.TarInfo(STEM if not rel else STEM + "/" + rel)
                member.type = tarfile.DIRTYPE
                member.size = 4
                with tarfile.open(sdist, "w:gz", compresslevel=0) as archive:
                    archive.addfile(member, io.BytesIO(b"junk"))
                with tarfile.open(sdist, "r:gz") as source:
                    with self.assertRaisesRegex(ValueError, "nonempty sdist directory"):
                        GATE._check_sdist(source, REPO, CONFIG, STEM)

    def test_wheel_rejects_unexpected_header_payload(self) -> None:
        with tempfile.TemporaryDirectory(prefix="beta-wheel-") as tmp:
            dist = Path(tmp) / "dist"
            GATE.build_stdlib(REPO, dist, CONFIG)
            pair = GATE._locate(dist, "prebuilt")
            with zipfile.ZipFile(pair.wheel) as wheel:
                files = {name: wheel.read(name) for name in wheel.namelist()}
            files[INFO + "/WHEEL"] = files[INFO + "/WHEEL"] + b"\nextra payload body\n"
            del files[INFO + "/RECORD"]
            files[INFO + "/RECORD"] = GATE._record(INFO, files)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as mutated:
                for name, data in files.items():
                    mutated.writestr(name, data)
            with zipfile.ZipFile(buf) as wheel:
                with self.assertRaisesRegex(ValueError, "invalid WHEEL headers"):
                    GATE._check_wheel(wheel, REPO, CONFIG, INFO)


class AcquisitionAndGuardHardeningTests(unittest.TestCase):
    def test_acquire_resolves_relative_uv_before_build(self) -> None:
        with tempfile.TemporaryDirectory(prefix="beta-uv-") as tmp:
            root = Path(tmp)
            rel_uv = Path("bin") / "uv"
            expected = str(rel_uv.resolve())
            seen = []

            def fake_run(argv, **kwargs):
                seen.append((argv, kwargs.get("cwd")))
                if argv[1:] == ["--version"]:
                    return subprocess.CompletedProcess(argv, 0, stdout="uv 0.13.13\n", stderr="")
                out_dir = Path(argv[-1])
                out_dir.mkdir(parents=True, exist_ok=True)
                (out_dir / (STEM + "-py3-none-any.whl")).write_bytes(b"")
                (out_dir / (STEM + ".tar.gz")).write_bytes(b"")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with (mock.patch.object(GATE.shutil, "which", return_value=str(rel_uv)),
                  mock.patch.object(GATE.subprocess, "run", side_effect=fake_run),
                  mock.patch.object(GATE, "_scan_sources", return_value=None)):
                archives, _ = GATE._acquire(REPO, CONFIG, root, None, str(rel_uv), True)
            self.assertEqual(archives.builder, "uv")
            self.assertEqual([argv[0] for argv, _ in seen], [expected, expected])

    def test_cli_empty_or_multiple_build_requirements_return_json_error(self) -> None:
        base = (REPO / "pyproject.toml").read_text(encoding="utf-8")
        needle = 'requires = ["uv_build>=0.13.13,<0.14"]'
        self.assertIn(needle, base)
        for replacement in ("requires = []", 'requires = ["uv_build>=0.13.13,<0.14", "other>=1"]'):
            with self.subTest(replacement=replacement), tempfile.TemporaryDirectory(prefix="beta-req-") as tmp:
                (Path(tmp) / "pyproject.toml").write_text(base.replace(needle, replacement, 1), encoding="utf-8")
                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(io.StringIO()):
                    code = GATE.main(["--repo", tmp, "--json"])
                self.assertEqual(code, 2)
                report = json.loads(out.getvalue())
                self.assertFalse(report["ok"])
                self.assertIn("uv_build requirement", report["error"])

    def test_install_fallback_starts_with_clean_venv(self) -> None:
        for scenario in ("venv_fails", "pip_fails"):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory(prefix="beta-venv-") as tmp:
                base = Path(tmp)
                sentinel = base / "venv" / "stale.txt"
                wheel = base / "pkg.whl"
                wheel.write_bytes(b"")
                fallback_saw_clean = []

                def fake_run(argv, cwd, env, *, check=True):
                    if "--without-pip" in argv:
                        sentinel.parent.mkdir(parents=True, exist_ok=True)
                        sentinel.write_text("dirty", encoding="ascii")
                        return subprocess.CompletedProcess(argv, 1 if scenario == "venv_fails" else 0)
                    if "--python" in argv:
                        return subprocess.CompletedProcess(argv, 1)
                    if "-m" in argv and "venv" in argv:
                        fallback_saw_clean.append(not sentinel.exists())
                    return subprocess.CompletedProcess(argv, 0)

                with mock.patch.object(GATE, "_run", side_effect=fake_run):
                    GATE._install(wheel, base, base, {})
                self.assertEqual(fallback_saw_clean, [True])

    def test_network_guard_resets_log_between_runs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="beta-log-") as tmp:
            root = Path(tmp)
            guard = root / "guard-1"
            guard.mkdir()
            (guard / "blocked.log").write_text("socket.connect ('203.0.113.1', 80)\n", encoding="ascii")
            probes = [([sys.executable, "-B", "-c", "pass"], "")]
            result = GATE.zero_outbound_network(root, root, "0.1.0b1", probes=probes)
            self.assertEqual(result, {"probes": 1, "blocked_attempts": 0})
            self.assertEqual((guard / "blocked.log").stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
