#!/usr/bin/env python3
"""Contract tests for the offline beta packaging gate."""
from __future__ import annotations

import base64
import csv
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
TOOLS = REPO / "tools"
SCRIPT = TOOLS / "check_beta_packaging.py"
VERSION = "0.1.0b1"
STEM = "csl_recursion-" + VERSION
INFO = STEM + ".dist-info/"
URL = "https://github.com/CSL-Laboratories/recursion"
CHECKS = {"metadata_parity", "wheel_contents_and_reachability", "isolated_venv_smoke", "zero_outbound_network"}
NAMED_QUOTE = re.compile(r"#.*\b[A-Z][a-z]+, [A-Z][a-z]{2} \d{1,2}, \d{4}:")


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


GATE = _load("check_beta_packaging_under_test", SCRIPT)
CI_GATE = _load("beta_ci_gate_under_test", TOOLS / "ci_gate.py")
CONFIG = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))


def _cli(*args):
    return subprocess.run([sys.executable, "-X", "utf8", "-B", SCRIPT, "--repo", REPO, "--json", *args],
                          cwd=REPO, capture_output=True, text=True, timeout=160)


class BetaPackagingTests(unittest.TestCase):
    def test_live_project_contract(self):
        text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
        self.assertNotIn("Do not publish", text)
        self.assertNotRegex(text, NAMED_QUOTE)
        project = CONFIG["project"]
        self.assertEqual(project["name"], "csl-recursion")
        self.assertEqual(project["version"], VERSION)
        self.assertTrue(project["description"].strip())
        self.assertEqual(project["readme"], "README.md")
        self.assertEqual(project["authors"], [{"name": "CSL Laboratories"}])
        self.assertEqual(project["license"], "Apache-2.0")
        self.assertEqual(project["license-files"], ["LICENSE", "NOTICE"])
        self.assertEqual(project["requires-python"], ">=3.12")
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["optional-dependencies"], {"plugins": ["cryptography>=43"]})
        self.assertIn("Development Status :: 4 - Beta", project["classifiers"])
        self.assertFalse(any(item.startswith("License ::") for item in project["classifiers"]))
        self.assertEqual(project["urls"], {"Homepage": URL, "Repository": URL, "Issues": URL + "/issues"})
        self.assertEqual(project["scripts"], {
            "recursion": "recursion_core._entrypoints:main",
            "recursiond": "recursion_core._entrypoints:main",
            "recursion-control": "recursion_core.control.__main__:main",
        })

    def assert_all_pass(self, report):
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["version"], VERSION)
        self.assertEqual(set(report["checks"]), CHECKS)
        for name, result in report["checks"].items():
            self.assertTrue(result["ok"], (name, result))
        network = report["checks"]["zero_outbound_network"]
        self.assertEqual((network["probes"], network["blocked_attempts"]), (6, 0))

    def test_live_stdlib_run_checks(self):
        report = GATE.run_checks(REPO, uv="/nonexistent/uv")
        self.assert_all_pass(report)
        self.assertEqual(report["builder"], "stdlib-fallback")

    def test_live_cli_json(self):
        result = _cli()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assert_all_pass(report)
        self.assertIn(report["builder"], ("uv", "stdlib-fallback"))

    def test_require_uv_fails_closed(self):
        result = _cli("--uv", "/nonexistent/uv", "--require-uv")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["ok"])
        self.assertIn("compatible uv", report["error"])

    def test_uv_version_bounds_and_failed_build(self):
        for output, compatible in (("uv 0.13.12", False), ("uv 0.13.13 (build)", True),
                                   ("uv 0.13.20", True), ("uv 0.14.0", False), ("unknown", False)):
            with self.subTest(output=output), mock.patch.object(GATE.subprocess, "run") as run:
                run.return_value = subprocess.CompletedProcess([], 0, stdout=output)
                self.assertEqual(GATE._compatible_uv("uv", CONFIG), compatible)
                self.assertEqual(run.call_args.args[0], ["uv", "--version"])
        with mock.patch.object(GATE.subprocess, "run") as run:
            run.side_effect = [subprocess.CompletedProcess([], 0, stdout="uv 0.13.13"),
                               subprocess.CompletedProcess([], 1, stderr="build error")]
            with self.assertRaisesRegex(ValueError, "offline uv build failed"):
                GATE.run_checks(REPO, uv="uv", require_uv=True)
            argv = run.call_args.args[0]
            self.assertEqual(argv[1:-1], ["build", "--offline", "--no-config", "--out-dir"])
            env = run.call_args.kwargs["env"]
            self.assertEqual(env["UV_NO_CONFIG"], "1")
            self.assertEqual(Path(env["UV_CACHE_DIR"]).parent, Path(argv[-1]).parent)

    def test_ci_gate_accounts_for_this_test(self):
        self.assertIn("tools/test_beta_packaging.py", CI_GATE.assert_tests_accounted(REPO))


class ArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base = tempfile.TemporaryDirectory(prefix="beta-pair-")
        cls.addClassCleanup(base.cleanup)
        cls.originals = Path(base.name)
        GATE.build_stdlib(REPO, cls.originals, CONFIG)

    def setUp(self):
        copy = tempfile.TemporaryDirectory(prefix="beta-copy-")
        self.addCleanup(copy.cleanup)
        self.dist = Path(copy.name) / "dist"
        shutil.copytree(self.originals, self.dist)
        self.wheel = self.dist / (STEM + "-py3-none-any.whl")
        self.sdist = self.dist / (STEM + ".tar.gz")

    def _edit_wheel(self, member, change):
        with zipfile.ZipFile(self.wheel) as wheel:
            files = {name: wheel.read(name) for name in wheel.namelist()}
        before = files[member]
        files[member] = change(before)
        self.assertNotEqual(files[member], before)
        with zipfile.ZipFile(self.wheel, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as wheel:
            for name, data in files.items():
                wheel.writestr(name, data)

    def _edit_pkg_info(self, change):
        output = io.BytesIO()
        with tarfile.open(self.sdist) as source, tarfile.open(fileobj=output, mode="w:gz", compresslevel=1) as target:
            for member in source:
                data = source.extractfile(member).read()
                if member.name == STEM + "/PKG-INFO":
                    before = data
                    data = change(data)
                    self.assertNotEqual(before, data)
                    member.size = len(data)
                target.addfile(member, io.BytesIO(data))
        self.sdist.write_bytes(output.getvalue())

    def _assert_rejected(self, check, reason):
        result = _cli("--dist-dir", self.dist)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["ok"])
        self.assertEqual(report["builder"], "prebuilt")
        self.assertEqual(set(report["checks"]), CHECKS)
        failure = report["checks"][check]
        self.assertFalse(failure["ok"])
        self.assertIn(reason, failure["error"])
        self.assertIn("skipped", report["checks"]["isolated_venv_smoke"])

    def test_single_byte_mismatch(self):
        self._edit_pkg_info(lambda data: data[:-1] + bytes([data[-1] ^ 1]))
        self._assert_rejected("metadata_parity", "METADATA and PKG-INFO differ")

    def test_matching_metadata_with_private_path(self):
        def tamper(data):
            return data + b"\n" + b"\\".join((b"C:", b"Users", b"alice", b"repo")) + b"\n"

        self._edit_pkg_info(tamper)
        self._edit_wheel(INFO + "METADATA", tamper)
        self._assert_rejected("metadata_parity", "private path")

    def test_matching_metadata_with_unconditional_requirement(self):
        def tamper(data):
            return data.replace(b"\n\n", b"\nRequires-Dist: unexpected\n\n", 1)

        self._edit_pkg_info(tamper)
        self._edit_wheel(INFO + "METADATA", tamper)
        self._assert_rejected("metadata_parity", "Requires-Dist")

    def test_missing_alias(self):
        self._edit_wheel(INFO + "entry_points.txt",
                         lambda data: data.replace(b"recursion = recursion_core._entrypoints:main\n", b""))
        self._assert_rejected("wheel_contents_and_reachability", "console_scripts")

    def test_test_file_in_wheel(self):
        with zipfile.ZipFile(self.wheel, "a") as wheel:
            wheel.writestr("recursion_core/tests/test_leak.py", b"")
        self._assert_rejected("wheel_contents_and_reachability", "excluded wheel member")

    def test_private_key_in_wheel(self):
        with zipfile.ZipFile(self.wheel, "a") as wheel:
            wheel.writestr("recursion_core/leak.txt", b"-----BEGIN PRIVATE KEY-----\n")
        self._assert_rejected("wheel_contents_and_reachability", "credential marker")

    def test_token_in_a_detector_is_still_rejected(self):
        self._edit_wheel("recursion_core/setup/value_rule.py", lambda data: data + b"\n# ghp_example\n")
        self._assert_rejected("wheel_contents_and_reachability", "credential marker")

    def test_missing_or_ambiguous_pair(self):
        for artifact in (self.wheel, self.sdist):
            with self.subTest(artifact=artifact.name):
                duplicate = self.dist / artifact.name.replace(VERSION, "0.0.1")
                duplicate.write_bytes(artifact.read_bytes())
                with self.assertRaisesRegex(ValueError, "found 2"):
                    GATE.run_checks(REPO, dist_dir=self.dist)
                duplicate.unlink()
                artifact.rename(self.dist / "other")
                with self.assertRaisesRegex(ValueError, "found 0"):
                    GATE.run_checks(REPO, dist_dir=self.dist)
                (self.dist / "other").rename(artifact)

    def test_reproducible_archives_and_wheel_record(self):
        GATE.build_stdlib(REPO, self.dist, CONFIG)
        for path in (self.sdist, self.wheel):
            self.assertEqual(path.read_bytes(), (self.originals / path.name).read_bytes())
        with tarfile.open(self.sdist) as source, zipfile.ZipFile(self.wheel) as wheel:
            for member in source:
                self.assertEqual((member.mtime, member.uid, member.gid), (0, 0, 0))
            self.assertTrue(all(entry.date_time == (1980, 1, 1, 0, 0, 0) for entry in wheel.infolist()))
            metadata = wheel.read(INFO + "METADATA")
            self.assertEqual(source.extractfile(STEM + "/PKG-INFO").read(), metadata)
            headers, body = metadata.split(b"\n\n", 1)
            self.assertIn(b"Metadata-Version: 2.4", headers)
            self.assertIn(b"Description-Content-Type: text/markdown", headers)
            self.assertIn(b"Requires-Dist: cryptography>=43 ; extra == 'plugins'", headers)
            self.assertEqual(body.decode("utf-8"), (REPO / "README.md").read_text(encoding="utf-8"))
            record = INFO + "RECORD"
            rows = list(csv.reader(io.StringIO(wheel.read(record).decode("utf-8"))))
            self.assertCountEqual([row[0] for row in rows], wheel.namelist())
            self.assertIn([record, "", ""], rows)
            for name, digest, size in rows:
                if name != record:
                    data = wheel.read(name)
                    expected = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
                    self.assertEqual((digest, size), ("sha256=" + expected, str(len(data))), name)


class NetworkGuardTests(unittest.TestCase):
    def test_outbound_calls_raise_and_are_logged(self):
        probe = """
import socket
import sys

if 'sitecustomize' not in sys.modules or socket.create_connection.__module__ != 'sitecustomize':
    raise AssertionError('network guard missing')
with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
    calls = [
        lambda: socket.create_connection(('203.0.113.1', 443)),
        lambda: tcp.connect(('198.51.100.1', 80)),
        lambda: tcp.connect_ex(('127.0.0.2', 80)),
        lambda: udp.sendto(b'x', ('example.invalid', 80)),
        lambda: udp.sendto(b'x', 0, ('2001:db8::1', 80, 0, 0)),
    ]
    for call in calls:
        try:
            call()
        except RuntimeError as exc:
            assert 'blocked outbound' in str(exc)
        else:
            raise AssertionError('outbound call allowed')
    check = sys.modules['sitecustomize']._check
    for host in ('127.0.0.1', '::1', 'localhost'):
        check('local', (host, 80), tcp)
if hasattr(socket, 'AF_UNIX'):
    with socket.socket(socket.AF_UNIX) as local:
        check('local', 'local.sock', local)
        check('local', b'local.sock', local)
"""
        with tempfile.TemporaryDirectory(prefix="beta-guard-") as directory:
            root = Path(directory)
            guard, log = root / "guard", root / "blocked.log"
            GATE.write_network_guard(guard, log)
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
            env["PYTHONPATH"] = str(guard)
            result = subprocess.run([sys.executable, "-B", "-c", probe], env=env, cwd=root, timeout=10,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = log.read_text(encoding="ascii").splitlines()
            self.assertEqual([line.split()[0] for line in lines],
                             ["create_connection", "connect", "connect_ex", "sendto", "sendto"])
            self.assertIn("203.0.113.1", lines[0])
            self.assertIn("198.51.100.1", lines[1])


if __name__ == "__main__":
    unittest.main()
