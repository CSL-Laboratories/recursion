#!/usr/bin/env python3
"""Cross-OS E2E checks against a freshly built and installed csl-recursion wheel.

Builds the pure-Python wheel offline via tools/check_beta_packaging.build_stdlib, installs it
into a fresh temporary venv, and executes CLI, doctor, and local-serve probes with PYTHONPATH
cleared from an empty working directory outside the repository. Zero skips on any OS.
"""

from __future__ import annotations

import base64
import configparser
import csv
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _load_tool(name: str):
    path = REPO / "tools" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"e2e_whl_{name}", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PACK = _load_tool("check_beta_packaging")
CI_GATE = _load_tool("ci_gate")


def _venv_bin(venv_dir: Path, name: str) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / f"{name}.exe"
    return venv_dir / "bin" / name


def _isolated_env(home_dir: Path, *, extra_pythonpath: str | None = None) -> dict[str, str]:
    env = {
        k: v for k, v in os.environ.items()
        if not k.upper().startswith(("PYTHON", "PIP_", "RECURSION_", "XDG_"))
    }
    env["PIP_CONFIG_FILE"] = os.devnull
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["APPDATA"] = str(home_dir / "appdata")
    env["LOCALAPPDATA"] = str(home_dir / "localappdata")
    env["XDG_CONFIG_HOME"] = str(home_dir / "xdg_config")
    env["XDG_STATE_HOME"] = str(home_dir / "xdg_state")
    env["XDG_CACHE_HOME"] = str(home_dir / "xdg_cache")
    env["XDG_RUNTIME_DIR"] = str(home_dir / "xdg_runtime")
    for sub in ("appdata", "localappdata", "xdg_config", "xdg_state", "xdg_cache", "xdg_runtime"):
        p = home_dir / sub
        p.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(p, 0o700)
    if extra_pythonpath is not None:
        env["PYTHONPATH"] = extra_pythonpath
    return env


def _install_wheel_stdlib_fallback(wheel_path: Path, venv_dir: Path, env: dict[str, str], cwd: Path) -> None:
    """Install a pure-Python wheel into a --without-pip venv when host Python lacks pip."""
    res = subprocess.run(
        [sys.executable, "-m", "venv", "--without-pip", str(venv_dir)],
        cwd=cwd, env=env, capture_output=True, text=True, timeout=60,
    )
    if res.returncode != 0:
        raise RuntimeError(f"venv --without-pip failed: {res.stderr}")
    venv_py = _venv_bin(venv_dir, "python")
    purelib_res = subprocess.run(
        [str(venv_py), "-I", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
        cwd=cwd, env=env, capture_output=True, text=True, timeout=30,
    )
    if purelib_res.returncode != 0:
        raise RuntimeError(f"purelib lookup failed: {purelib_res.stderr}")
    purelib = Path(purelib_res.stdout.strip()).resolve()
    purelib.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(wheel_path) as zf:
        record_names = [n for n in zf.namelist() if n.endswith(".dist-info/RECORD")]
        if len(record_names) != 1:
            raise RuntimeError(f"expected single RECORD in wheel, got {record_names}")
        record_name = record_names[0]
        dist_info = record_name.rsplit("/", 1)[0]
        rows = list(csv.reader(io.StringIO(zf.read(record_name).decode("utf-8"), newline=""), strict=True))
        seen_members: set[str] = set()
        for rel, digest, size_str in rows:
            if not PACK._valid_path(rel):
                raise RuntimeError(f"unsafe wheel member path: {rel}")
            seen_members.add(rel)
            data = zf.read(rel)
            if rel != record_name:
                expected_digest = "sha256=" + base64.urlsafe_b64encode(
                    hashlib.sha256(data).digest()
                ).decode("ascii").rstrip("=")
                if digest != expected_digest or str(len(data)) != size_str:
                    raise RuntimeError(f"wheel RECORD mismatch for {rel}")
            dest = (purelib / rel).resolve()
            dest.relative_to(purelib)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        expected_members = {n for n in zf.namelist() if not n.endswith("/")}
        if seen_members != expected_members:
            raise RuntimeError("incomplete wheel RECORD")

        ep_text = zf.read(f"{dist_info}/entry_points.txt").decode("utf-8")
        parser = configparser.ConfigParser(interpolation=None)
        parser.optionxform = str
        parser.read_string(ep_text)
        scripts_dir = venv_py.parent
        for name, target in parser["console_scripts"].items():
            mod_name, fn_name = target.split(":", 1)
            wrapper = scripts_dir / name
            body = (
                f"#!{venv_py}\n"
                f"import sys\n"
                f"from {mod_name} import {fn_name}\n"
                f"if __name__ == '__main__':\n"
                f"    sys.exit({fn_name}())\n"
            )
            wrapper.write_text(body, encoding="ascii", newline="\n")
            os.chmod(wrapper, 0o755)


def _is_pip_missing(python_exe: str | Path, cwd: Path, env: dict[str, str]) -> bool:
    probe = subprocess.run(
        [str(python_exe), "-m", "pip", "--version"],
        cwd=cwd, env=env, capture_output=True, text=True, errors="replace", timeout=30,
    )
    return probe.returncode != 0 and "No module named pip" in probe.stderr


def _install_wheel(wheel_path: Path, tmp_dir: Path, cwd: Path, env: dict[str, str]) -> Path:
    venv_dir = tmp_dir / "venv"
    host_pip_missing = os.name != "nt" and _is_pip_missing(sys.executable, cwd, env)
    try:
        PACK._install(wheel_path, tmp_dir, cwd, env)
        return venv_dir
    except ValueError:
        if not host_pip_missing:
            raise
        venv_py = _venv_bin(venv_dir, "python")
        if venv_py.is_file() and not _is_pip_missing(venv_py, cwd, env):
            raise
        if venv_dir.exists():
            shutil.rmtree(venv_dir, ignore_errors=True)
        _install_wheel_stdlib_fallback(wheel_path, venv_dir, env, cwd)
        return venv_dir


class InstalledWheelCrossOSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="rc-whl-")
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.tmp = Path(cls._tmp.name).resolve()
        cls.config = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
        cls.version = cls.config["project"]["version"]
        dist_dir = cls.tmp / "dist"
        PACK.build_stdlib(REPO, dist_dir, cls.config)
        wheels = list(dist_dir.glob("csl_recursion-*.whl"))
        if len(wheels) != 1:
            raise AssertionError(f"expected one built wheel, found {wheels}")
        cls.wheel_path = wheels[0]
        cls.empty_cwd = cls.tmp / "empty"
        cls.empty_cwd.mkdir()
        cls.home_dir = cls.tmp / "home"
        cls.home_dir.mkdir()
        cls.base_env = _isolated_env(cls.home_dir)
        cls.venv_dir = _install_wheel(cls.wheel_path, cls.tmp, cls.empty_cwd, cls.base_env)
        cls.venv_py = _venv_bin(cls.venv_dir, "python")

        probe = cls._run([
            str(cls.venv_py), "-I", "-c",
            "import json, sqlite3, recursion_core; "
            "from recursion_core.events import db; "
            "print(json.dumps({'file': recursion_core.__file__, 'version': recursion_core.__version__, "
            "'sqlite': sqlite3.sqlite_version, 'wal_affected': db.sqlite_wal_affected(sqlite3.sqlite_version)}))",
        ])
        if probe.returncode != 0:
            raise AssertionError(f"venv probe failed: {probe.stderr}")
        cls.probe_info = json.loads(probe.stdout)
        cls.wal_affected = bool(cls.probe_info["wal_affected"])

    @classmethod
    def _run(cls, argv: list[str], *, env: dict[str, str] | None = None, timeout: float = 45.0) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            argv, cwd=cls.empty_cwd, env=cls.base_env if env is None else env,
            capture_output=True, text=True, errors="replace", timeout=timeout,
        )

    def test_installed_wheel_isolation_version_and_cli_help(self) -> None:
        self.assertNotIn("PYTHONPATH", self.base_env)
        loaded_path = Path(self.probe_info["file"]).resolve()
        self.assertTrue(loaded_path.is_relative_to(self.venv_dir), f"imported outside venv: {loaded_path}")
        self.assertFalse(loaded_path.is_relative_to(REPO.resolve()), f"imported from source tree: {loaded_path}")
        self.assertEqual(self.probe_info["version"], self.version)

        no_tests = self._run([str(self.venv_py), "-I", "-c", "import recursion_core.setup.tests"])
        self.assertNotEqual(no_tests.returncode, 0)
        self.assertIn("ModuleNotFoundError", no_tests.stderr)

        mod_ver = self._run([str(self.venv_py), "-I", "-m", "recursion_core", "--version"])
        self.assertEqual((mod_ver.returncode, mod_ver.stdout, mod_ver.stderr), (0, self.version + "\n", ""))

        for script_name, needle in (
            ("recursion", "local-serve"),
            ("recursiond", "serve"),
            ("recursion-control", "usage: recursion-control"),
        ):
            with self.subTest(script=script_name):
                script = _venv_bin(self.venv_dir, script_name)
                self.assertTrue(script.is_file(), f"missing console script: {script}")
                hlp = self._run([str(script), "--help"])
                self.assertEqual(hlp.returncode, 0, hlp.stderr)
                self.assertIn(needle, hlp.stdout)
                if script_name != "recursion-control":
                    ver = self._run([str(script), "--version"])
                    self.assertEqual((ver.returncode, ver.stdout, ver.stderr), (0, self.version + "\n", ""))

    def test_installed_wheel_doctor_and_local_doctor_json_schema(self) -> None:
        recursion_cmd = str(_venv_bin(self.venv_dir, "recursion"))

        ldoc_res = self._run([recursion_cmd, "local-doctor", "--json"])
        self.assertIn(ldoc_res.returncode, (0, 1), f"stderr={ldoc_res.stderr!r} stdout={ldoc_res.stdout!r}")
        ldoc = json.loads(ldoc_res.stdout)
        self.assertEqual(ldoc["schema"], "recursion.crossos_doctor.v1")
        self.assertIsInstance(ldoc["ok"], bool)
        self.assertEqual(ldoc_res.returncode, 0 if ldoc["ok"] else 1)
        checks = {row["id"]: row for row in ldoc["checks"]}
        self.assertIn("storage.sqlite", checks)
        self.assertEqual(checks["storage.sqlite"]["data"]["wal_affected"], self.wal_affected)
        self.assertEqual(checks["storage.sqlite"]["state"], "fail" if self.wal_affected else "ok")

        doc_res = self._run([recursion_cmd, "doctor", "--json"])
        self.assertIn(doc_res.returncode, (0, 1), f"stderr={doc_res.stderr!r} stdout={doc_res.stdout!r}")
        doc = json.loads(doc_res.stdout)
        self.assertIsInstance(doc, dict)
        self.assertIsInstance(doc.get("checks"), list)
        self.assertGreater(len(doc["checks"]), 0)
        for row in doc["checks"]:
            self.assertIn("id", row)
            self.assertIn(row["state"], ("ok", "warn", "fail", "unknown"))
            self.assertIn("detail", row)
        if not sys.platform.startswith("linux"):
            self.assertEqual(doc.get("schema"), "recursion.crossos_doctor.v1")
        else:
            self.assertIn("generated_at", doc)
            self.assertIn("store.sqlite", {row["id"] for row in doc["checks"]})

    def test_installed_wheel_local_serve_once_host_sqlite_contract(self) -> None:
        recursion_cmd = str(_venv_bin(self.venv_dir, "recursion"))
        sdir = self.tmp / "host_s"
        rdir = self.tmp / "host_r"
        res = self._run([
            recursion_cmd, "local-serve",
            "--state-dir", str(sdir), "--runtime-dir", str(rdir), "--once",
        ])
        expected_rc = 1 if self.wal_affected else 0
        self.assertEqual(res.returncode, expected_rc, f"stderr={res.stderr!r} stdout={res.stdout!r}")
        payload = json.loads(res.stdout.strip())
        if not self.wal_affected:
            self.assertEqual(payload["code"], "ok")
            self.assertIn(payload["transport"], ("unix", "loopback_auth"))
            self.assertFalse(Path(payload["endpoint_path"]).exists())
        else:
            self.assertEqual(payload["code"], "store_sqlite_wal_bug")
            if rdir.exists():
                self.assertEqual([p.name for p in rdir.iterdir() if not p.name.endswith(".lock")], [])

    def test_installed_wheel_local_serve_with_gui_once_boots_from_venv(self) -> None:
        recursion_cmd = str(_venv_bin(self.venv_dir, "recursion"))
        sdir = self.tmp / "boot_s"
        rdir = self.tmp / "boot_r"
        run_env = self.base_env
        if self.wal_affected:
            stub_dir = self.tmp / "wal_stub"
            stub_dir.mkdir(exist_ok=True)
            (stub_dir / "sitecustomize.py").write_text(
                'import sqlite3\nsqlite3.sqlite_version = "3.53.1"\n', encoding="ascii",
            )
            run_env = _isolated_env(self.home_dir, extra_pythonpath=str(stub_dir))
            check_loc = self._run(
                [str(self.venv_py), "-c", "import recursion_core; print(recursion_core.__file__)"],
                env=run_env,
            )
            self.assertEqual(check_loc.returncode, 0, check_loc.stderr)
            self.assertTrue(Path(check_loc.stdout.strip()).resolve().is_relative_to(self.venv_dir))

        res = self._run(
            [
                recursion_cmd, "local-serve",
                "--state-dir", str(sdir), "--runtime-dir", str(rdir),
                "--with-gui", "--once",
            ],
            env=run_env,
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        payload = json.loads(res.stdout.strip())
        self.assertEqual(payload["code"], "ok")
        self.assertIn(payload["transport"], ("unix", "loopback_auth"))
        self.assertTrue(str(payload.get("gui_url", "")).startswith("http://127.0.0.1:"))
        self.assertIn("gui_token_path", payload)
        self.assertFalse(Path(payload["endpoint_path"]).exists())
        self.assertFalse(Path(payload["gui_token_path"]).exists())

    def test_install_wheel_only_falls_back_when_pip_absent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rc-whl-fb-") as td:
            root = Path(td)
            with (
                mock.patch.object(os, "name", "posix"),
                mock.patch.object(PACK, "_install", side_effect=ValueError("pip refused wheel")),
                mock.patch(f"{__name__}._is_pip_missing", return_value=False),
                mock.patch(f"{__name__}._install_wheel_stdlib_fallback") as fb,
            ):
                with self.assertRaisesRegex(ValueError, "pip refused wheel"):
                    _install_wheel(self.wheel_path, root / "case1", self.empty_cwd, self.base_env)
                fb.assert_not_called()

            venv_py = root / "case2" / "venv" / "bin" / "python"
            venv_py.parent.mkdir(parents=True)
            venv_py.write_text("", encoding="ascii")
            with (
                mock.patch.object(os, "name", "posix"),
                mock.patch.object(PACK, "_install", side_effect=ValueError("venv pip failed")),
                mock.patch(f"{__name__}._is_pip_missing", side_effect=[True, False]),
                mock.patch(f"{__name__}._install_wheel_stdlib_fallback") as fb,
            ):
                with self.assertRaisesRegex(ValueError, "venv pip failed"):
                    _install_wheel(self.wheel_path, root / "case2", self.empty_cwd, self.base_env)
                fb.assert_not_called()

            with (
                mock.patch.object(os, "name", "posix"),
                mock.patch.object(PACK, "_install", side_effect=ValueError("ensurepip missing")),
                mock.patch(f"{__name__}._is_pip_missing", return_value=True),
                mock.patch(f"{__name__}._install_wheel_stdlib_fallback") as fb,
            ):
                out = _install_wheel(self.wheel_path, root / "case3", self.empty_cwd, self.base_env)
                self.assertEqual(out, root / "case3" / "venv")
                fb.assert_called_once()

    def test_ci_gate_accounts_for_this_test(self) -> None:
        self.assertIn("tests/test_e2e_installed_wheel_crossos.py", CI_GATE.assert_tests_accounted(REPO))


if __name__ == "__main__":
    unittest.main()
