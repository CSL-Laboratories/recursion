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
import warnings
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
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
UV = os.environ.get("RECURSION_PACKAGING_UV", "")
LIVE_UV = bool(UV and GATE._compatible_uv(UV, CONFIG))
INIT = "recursion_core/__init__.py"
RECORD = INFO + "RECORD"
FORBIDDEN = GATE.SCOPE.FORBIDDEN[0].replace("[- ]", "-").encode("ascii")
PRIVATE_PATH = b"\\".join((b"C:", b"Users", b"demo", b"repo"))
PERSONAL = b"user" + b"@" + b"gmail.com"


def _cli(*args):
    # Keep uv on the runtime under test even when PATH points to another Python.
    return subprocess.run([sys.executable, "-X", "utf8", "-B", SCRIPT, "--repo", REPO, "--json", *args],
                          cwd=REPO, env=dict(os.environ, UV_PYTHON=sys.executable),
                          capture_output=True, text=True, timeout=160)


def _stdlib(reach):
    with (mock.patch.dict(os.environ, RECURSION_PACKAGING_UV=""),
          mock.patch.object(GATE, "shutil", which=lambda name: None),
          mock.patch.object(GATE.REACH, "scan_repo", return_value=reach)):
        return GATE.run_checks(REPO)


def _rewritten_toml(original):
    # Match uv_build's comment removal, expanded lists and separate author table.
    lines = []
    for line in original.decode("utf-8").splitlines():
        if line.lstrip().startswith(("#", "authors = ")):
            continue
        if line == "[project.optional-dependencies]":
            lines.extend(("[[project.authors]]", 'name = "CSL Laboratories"', ""))
        lines.append(line.replace('["LICENSE", "NOTICE"]', '[\n    "LICENSE",\n    "NOTICE",\n]'))
    return ("\n".join(lines).lstrip("\n") + "\n").encode("utf-8")


def _directory(rel):
    member = tarfile.TarInfo(STEM + "/" + rel)
    member.type = tarfile.DIRTYPE
    return member


def _write_tar(target, files, extra=()):
    with tarfile.open(target, "w:gz", compresslevel=0) as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(STEM + "/" + name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        for member in extra:
            archive.addfile(member)


class BetaPackagingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base = tempfile.TemporaryDirectory(prefix="beta-pair-")
        cls.addClassCleanup(base.cleanup)
        cls.originals = Path(base.name) / "originals"
        GATE.build_stdlib(REPO, cls.originals, CONFIG)
        cls.pair = GATE._locate(cls.originals, "prebuilt")
        with zipfile.ZipFile(cls.pair.wheel) as wheel, tarfile.open(cls.pair.sdist) as source:
            cls.wheel_files = {name: wheel.read(name) for name in wheel.namelist()}
            cls.source_files = {m.name[len(STEM) + 1:]: source.extractfile(m).read() for m in source}
        mismatch = Path(base.name) / "mismatch"
        mismatch.mkdir()
        shutil.copyfile(cls.pair.wheel, mismatch / cls.pair.wheel.name)
        data = cls.source_files["PKG-INFO"]
        changed = data[:-1] + bytes([data[-1] ^ 1])
        _write_tar(mismatch / cls.pair.sdist.name, {**cls.source_files, "PKG-INFO": changed})
        cls.rebuilt = Path(base.name) / "rebuilt"
        # Finish every worker before _stdlib or any test patches process-wide state.
        with ThreadPoolExecutor(max_workers=5) as pool:
            if LIVE_UV:
                uv_run = pool.submit(_cli, "--uv", UV, "--require-uv")
            prebuilt = pool.submit(_cli, "--dist-dir", cls.originals)
            mismatch_run = pool.submit(_cli, "--dist-dir", mismatch)
            reach = pool.submit(GATE._scan_sources, REPO, CONFIG)
            rebuild = pool.submit(GATE.build_stdlib, REPO, cls.rebuilt, CONFIG)
            cls.reach = reach.result()
            cls.prebuilt = prebuilt.result()
            cls.mismatch = mismatch_run.result()
            rebuild.result()
            if LIVE_UV:
                cls.uv_run = uv_run.result()
        cls.stdlib = _stdlib(cls.reach)
        # Only the archive changes in the mutation tests. Snapshot the same checkout
        # manifests once, after the live runs have exercised the real walks.
        backend = CONFIG["tool"]["uv"]["build-backend"]
        cls.source_manifest = GATE._expected_source_files(REPO, backend)
        cls.wheel_manifest = GATE._expected_source_files(REPO, backend, wheel=True)

    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="beta-edit-")
        self.addCleanup(work.cleanup)
        self.dist = Path(work.name)
        self.wheel = self.dist / self.pair.wheel.name
        self.sdist = self.dist / self.pair.sdist.name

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
        self.assertEqual(project["optional-dependencies"],
                         {"plugins": ["cryptography>=43"], "native": ["csl-recursion-native==0.1.0b1"]})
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
        report = self.stdlib
        self.assert_all_pass(report)
        self.assertEqual(report["builder"], "stdlib-fallback")

    def test_live_prebuilt_cli_json(self):
        result = self.prebuilt
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assert_all_pass(report)
        self.assertEqual(report["builder"], "prebuilt")

    @unittest.skipUnless(LIVE_UV, "RECURSION_PACKAGING_UV must point to a compatible uv")
    def test_live_uv_require_uv(self):
        result = self.uv_run
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assert_all_pass(report)
        self.assertEqual(report["builder"], "uv")

    def test_cli_help_and_usage_errors(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(GATE.main(["--help"]), 0)
            self.assertEqual(GATE.main(["--unknown"]), 2)
        for args in (("--dist-dir", str(self.originals), "--require-uv"), ("--uv", "/nonexistent/uv"),
                     ("--uv", "/nonexistent/uv", "--require-uv")):
            with self.subTest(args=args), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(GATE.main(["--json", *args]), 2)
                report = json.loads(output.getvalue())
                self.assertFalse(report["ok"])
                self.assertIn("--dist-dir" if args[0] == "--dist-dir" else "compatible uv", report["error"])

    def test_uv_version_bounds_and_failed_build(self):
        with mock.patch.object(GATE.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "uv 0.13.13")):
            self.assertFalse(GATE._compatible_uv("uv", CONFIG))
        with mock.patch.object(GATE.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "uv 0.14.0")):
            with self.assertRaisesRegex(ValueError, "compatible uv"):
                GATE.run_checks(REPO, uv="uv")
        for output, compatible in (("uv 0.13.12", False), ("uv 0.13.13 (build)", True),
                                   ("uv 0.13.20", True), ("uv 0.14.0", False), ("unknown", False)):
            with self.subTest(output=output), mock.patch.object(GATE.subprocess, "run") as run:
                run.return_value = subprocess.CompletedProcess([], 0, stdout=output)
                self.assertEqual(GATE._compatible_uv("uv", CONFIG), compatible)
                self.assertEqual(run.call_args.args[0], ["uv", "--version"])
        with (mock.patch.object(GATE.subprocess, "run") as run,
              mock.patch.object(GATE, "_scan_sources", return_value=self.reach)):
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

    def test_pip_target_and_fallback(self):
        target = GATE._executable(self.dist, "python")
        for statuses in ((0, 0), (0, 1, 0, 0), (1, 0, 0)):
            with self.subTest(statuses=statuses), mock.patch.object(GATE, "_run") as run:
                run.side_effect = [subprocess.CompletedProcess([], rc) for rc in statuses]
                GATE._install(self.pair.wheel, self.dist, self.dist, {})
                commands = [call.args[0] for call in run.call_args_list]
                self.assertEqual(len(commands), len(statuses))
                self.assertIn("--without-pip", commands[0])
                if statuses[0] == 0:
                    self.assertEqual(commands[1][:6], [sys.executable, "-m", "pip", "--python", target, "install"])
                if len(statuses) > 2:
                    self.assertEqual(commands[-2], [sys.executable, "-m", "venv", self.dist / "venv"])
                    self.assertEqual(commands[-1][:4], [target, "-m", "pip", "install"])
                self.assertIn("--no-index", commands[-1])
                self.assertEqual(commands[-1][-1], self.pair.wheel)

    def test_single_byte_mismatch(self):
        result = self.mismatch
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertFalse(report["ok"])
        self.assertEqual(report["builder"], "prebuilt")
        self.assertEqual(set(report["checks"]), CHECKS)
        failure = report["checks"]["metadata_parity"]
        self.assertFalse(failure["ok"])
        self.assertIn("METADATA and PKG-INFO differ", failure["error"])
        self.assertIn("skipped", report["checks"]["isolated_venv_smoke"])
        self.assertIn("skipped", report["checks"]["zero_outbound_network"])

    def test_archive_filename_mismatch(self):
        for field in ("wheel", "sdist"):
            path = getattr(self.pair, field)
            renamed = self.dist / path.name.replace(VERSION, "0.0.1")
            shutil.copyfile(path, renamed)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "archive names"):
                GATE.metadata_parity(self.pair._replace(**{field: renamed}), CONFIG["project"], REPO)

    def _metadata(self, data, pkg_info=None):
        # Only these two members are read by metadata_parity.
        with zipfile.ZipFile(self.wheel, "w") as wheel:
            wheel.writestr(INFO + "METADATA", data)
        _write_tar(self.sdist, {"PKG-INFO": data if pkg_info is None else pkg_info})
        GATE.metadata_parity(GATE._locate(self.dist, "prebuilt"), CONFIG["project"], REPO)

    def test_archive_metadata_headers(self):
        raw = self.source_files["PKG-INFO"]
        self._metadata(raw.replace(b" ; extra == 'plugins'", b';extra == "plugins"'))
        for header, error in (
            (b"Requires-Dist: unexpected", "Requires-Dist"),
            (b"Requires-Dist: evil-pkg>=1 ; extra == 'plugins'", "Requires-Dist"),
            (b"Project-URL: Download, https://example.invalid/evil", "Project-URL"),
            (b"Author-email: test@example.invalid", "email header"),
            (b"Maintainer-email: test@example.invalid", "email header"),
            (b"X-Unknown: new", "unexpected metadata header"),
            (b"Summary: =?utf-8?b?" + base64.b64encode(PERSONAL) + b"?=", "private path or email"),
            (b"broken header", "invalid metadata headers"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                self._metadata(raw.replace(b"\n\n", b"\n" + header + b"\n\n", 1))
        for key in ("Metadata-Version", "Name", "Version", "Summary", "Author", "License-Expression",
                    "License-File", "Classifier", "Requires-Python", "Provides-Extra", "Description-Content-Type"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "invalid " + key):
                needle = b"\n" + key.encode() + b": " if key != "Metadata-Version" else b"Metadata-Version: "
                self._metadata(raw.replace(needle, needle + b"changed ", 1))

    def test_archive_matching_metadata_body(self):
        head, body = self.source_files["PKG-INFO"].split(b"\n\n", 1)
        crlf = head + b"\n\n" + body.replace(b"\n", b"\r\n")
        self._metadata(crlf)
        with self.assertRaisesRegex(ValueError, "METADATA and PKG-INFO differ"):
            self._metadata(crlf, self.source_files["PKG-INFO"])
        for data, error in ((PERSONAL, "private path or email"), (PRIVATE_PATH, "private path"),
                            (FORBIDDEN, "public scope"), (b"sk-" + b"proj-", "credential marker"),
                            (b"ordinary edit", "README body differs")):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                self._metadata(crlf + b"\r\n" + data)

    def _contents(self, pair, reach=None):
        return GATE.wheel_contents_and_reachability(
            pair, REPO, CONFIG, reach_report=self.reach if reach is None else reach)

    def _bad_wheel(self, reason, edits, *, remove=(), refresh=True):
        files = self.wheel_files.copy()
        for name in remove:
            del files[name]
        files.update(edits)
        if refresh:
            del files[RECORD]
            files[RECORD] = GATE._record(INFO.rstrip("/"), files)
        self._bad_entries(reason, files)

    def _bad_entries(self, reason, files, *, duplicate=None):
        # Stored entries avoid recompressing the entire distribution for every mutation.
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as wheel:
            for name, data in files.items():
                wheel.writestr(name, data)
            if duplicate:
                with warnings.catch_warnings():
                    warnings.filterwarnings("ignore", message="Duplicate name")
                    wheel.writestr(duplicate, files[duplicate])
        with (self.assertRaisesRegex(ValueError, reason), zipfile.ZipFile(output) as wheel,
              mock.patch.object(GATE, "_expected_source_files", return_value=self.wheel_manifest)):
            GATE._check_wheel(wheel, REPO, CONFIG, INFO.rstrip("/"))

    def test_archive_script_groups_and_alias(self):
        path = INFO + "entry_points.txt"
        data = self.wheel_files[path]
        alias = b"recursion = recursion_core._entrypoints:main\n"
        self.assertIn(alias, data)
        self._bad_wheel("console_scripts", {path: data.replace(alias, b"")})
        self._bad_wheel("entry point groups", {path: data + b"\n[pytest11]\nextra = plugin:main\n"})

    def test_archive_record_and_package_bytes(self):
        changed = {INIT: self.wheel_files[INIT] + b"\n# edited\n"}
        self._bad_wheel("RECORD digest", changed, refresh=False)
        self._bad_wheel("wheel " + INIT + " differs", changed)
        self._bad_wheel("wheel package files", {}, remove=(INIT,))
        self._bad_wheel("wheel package files", {"recursion_core/payload.py": b""})
        self._bad_wheel("incorrect dist-info", {INFO + "extra.txt": b""})
        self._bad_wheel("incorrect dist-info", {}, remove=(INFO + "WHEEL",))
        data = self.wheel_files[RECORD]
        first, rest = data.split(b"\n", 1)
        for new, error in (
            (rest, "incomplete RECORD"), (data + first + b"\n", "duplicate or unknown RECORD"),
            (data + b"unknown,,\n", "duplicate or unknown RECORD"), (data + b"bad,row\n", "invalid RECORD row"),
            (data.replace(b",,\n", b",,0\n"), "RECORD digest"),
            (first.rsplit(b",", 1)[0] + b",-1\n" + rest, "RECORD digest"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                GATE._check_record({**self.wheel_files, RECORD: new}, RECORD)

    def test_archive_wheel_headers_and_binaries(self):
        path = INFO + "WHEEL"
        for key, before, after in (("Wheel-Version", b"1.0", b"1.1"), ("Root-Is-Purelib", b"true", b"false"),
                                   ("Tag", b"py3-none-any", b"cp312-none-any")):
            with self.subTest(key=key):
                self._bad_wheel("WHEEL " + key, {path: self.wheel_files[path].replace(before, after)})
        for ext in (".bin", ".so", ".DLL"):
            with self.subTest(ext=ext):
                self._bad_entries("binary wheel member", {"recursion_core/payload" + ext: b""})

    def test_archive_wheel_paths(self):
        self._bad_entries("duplicate wheel member", {INIT: b""}, duplicate=INIT)
        self._bad_entries("duplicate wheel member", {"recursion_core/INIT.py": b"", "recursion_core/init.py": b""})
        for path in ("other/payload.py", "evil/", "other_pkg/"):
            with self.subTest(path=path):
                self._bad_entries("unexpected wheel top level", {path: b""})
        self._bad_entries("unexpected dist-info directory", {INFO + "other/": b""})
        self._bad_entries("excluded wheel member", {"recursion_core/tests/test_leak.py": b""})
        for path in ("../escape.py", "recursion_core/./file", "recursion_core//file", "/file"):
            with self.subTest(path=path):
                self._bad_entries("invalid wheel path", {path: b""})
        # zipfile on Windows also normalizes backslashes on write. Mutate both ZIP headers directly.
        with zipfile.ZipFile(self.wheel, "w") as wheel:
            wheel.writestr(INIT, b"")
        self.wheel.write_bytes(self.wheel.read_bytes().replace(INIT.encode(), INIT.replace("/", "\\").encode()))
        with self.assertRaisesRegex(ValueError, "invalid wheel path"):
            self._contents(self.pair._replace(wheel=self.wheel))

    def test_archive_member_scans(self):
        key = b"-" * 5 + b"BEGIN PRIVATE KEY" + b"-" * 5 + b"\n"
        detector = "recursion_core/setup/value_rule.py"
        changed = self.wheel_files[detector] + b"\n# " + b"gh" + b"o_example\n"
        for name, data, error in (
            (INIT, key, "credential marker"), (detector, changed, "credential marker"),
            (INIT, PRIVATE_PATH, "private path"), (INIT, FORBIDDEN, "public scope"),
        ):
            with self.subTest(name=name, error=error):
                self._bad_entries(error, {name: data})
                self._bad_source(error, {"core/" + name: data}, complete=False)

    def test_secret_prefixes_and_detector_exceptions(self):
        for prefix in ("gh" + c + "_" for c in "pousr"):
            self.assertTrue(GATE._has_secret(INIT, prefix.encode()))
        for prefix in ("github_" + "pat_", "sk-" + "ant-", "sk-" + "proj-", "gl" + "pat-",
                       "xo" + "xa-", "xo" + "xb-", "xo" + "xp-", "AI" + "za",
                       "AKIA" + "A" * 16, "ASIA" + "0" * 16, "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5):
            self.assertTrue(GATE._has_secret(INIT, prefix.encode()))
        for name in GATE._PREFIX_DECLARATIONS:
            data = self.wheel_files[name].replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            for rel in (name, "core/" + name):
                with self.subTest(rel=rel):
                    self.assertFalse(GATE._has_secret(rel, data))
                    self.assertTrue(GATE._has_secret(rel, data + data))
                    self.assertTrue(GATE._has_secret(INIT, data))

    def test_legal_files(self):
        for name in GATE.LEGAL:
            for path in ("recursion_core/" + name, INFO + "licenses/" + name):
                with self.subTest(path=path):
                    self._bad_wheel("wheel " + path + " differs", {path: b"changed"})
            self._bad_source("sdist " + name + " differs", {name: b"changed"})

    def _bad_source(self, error, edits, *, remove=(), extra=(), complete=True):
        files = self.source_files.copy() if complete else {}
        for name in remove:
            del files[name]
        files.update(edits)
        _write_tar(self.sdist, files, extra)
        with (self.assertRaisesRegex(ValueError, error), tarfile.open(self.sdist) as source,
              mock.patch.object(GATE, "_expected_source_files", return_value=self.source_manifest)):
            GATE._check_sdist(source, REPO, CONFIG, STEM)

    def test_archive_sdist_links_and_special_members(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE,
                     tarfile.REGTYPE):
            with self.subTest(kind=kind):
                member = tarfile.TarInfo(STEM + "/link")
                member.type = kind
                if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.REGTYPE):
                    member.linkname = "../../../../../etc/passwd"
                self._bad_source("unsafe sdist member", {}, extra=[member], complete=False)

    def test_archive_sdist_paths_and_completeness(self):
        for name in ("other/root", STEM + "/../escape", STEM + "/core/./bad", STEM + "//bad",
                     STEM + "/core//bad", STEM + "/core\\bad", STEM + "/LICENSE/"):
            with self.subTest(name=name):
                self._bad_source("invalid sdist path", {}, extra=[tarfile.TarInfo(name)], complete=False)
        for rel in ("scripts/", "core/recursion_core/tests/"):
            with self.subTest(rel=rel):
                self._bad_source("unexpected sdist directory", {}, extra=[_directory(rel)], complete=False)
        self._bad_source("duplicate sdist", {"LICENSE": b""}, extra=[_directory("license/")], complete=False)
        for rel in ("LICENSE", "license"):
            self._bad_source("duplicate sdist", {"LICENSE": b""}, extra=[tarfile.TarInfo(STEM + "/" + rel)],
                             complete=False)
        self._bad_source("credential marker", {".env": b"AWS=AKIA" + b"A" * 16}, complete=False)
        self._bad_source("unexpected sdist", {".env": b""}, complete=False)
        self._bad_source("unexpected sdist", {"scripts/extra.py": b""}, complete=False)
        self._bad_source("excluded sdist", {"core/recursion_core/tests/test_leak.py": b""}, complete=False)
        self._bad_source("missing sdist", {}, remove=("README.md",))
        self._bad_source("sdist core files", {}, remove=("core/" + INIT,))
        self._bad_source("sdist core files", {"core/extra.py": b""})
        self._bad_source("sdist core/" + INIT + " differs", {"core/" + INIT: b"edited"})

    def test_archive_sdist_rewritten_pyproject(self):
        original = self.source_files["pyproject.toml"]
        rewritten = _rewritten_toml(original)
        self.assertNotEqual(len(rewritten), len(original))
        self.assertEqual(tomllib.loads(rewritten.decode("utf-8")), CONFIG)
        files = {"pyproject.toml": rewritten, "pyproject.toml.orig": original}
        _write_tar(self.sdist, {**self.source_files, **files})
        with tarfile.open(self.sdist) as source:
            GATE._check_sdist(source, REPO, CONFIG, STEM)
        self._bad_source("without pyproject.toml.orig", {"pyproject.toml": rewritten})
        changed = rewritten.replace(VERSION.encode(), b"0.0.1")
        self._bad_source("differs semantically", {**files, "pyproject.toml": changed})
        self._bad_source("pyproject.toml.orig differs", {**files, "pyproject.toml.orig": original + b"# edit\n"})

    def test_archive_sdist_root_parity_and_reachability(self):
        files = self.source_files.copy()
        for name in ("pyproject.toml", "README.md"):
            files[name] = files[name].replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        files["pyproject.toml.orig"] = files["pyproject.toml"]
        dirs = [_directory(rel) for rel in ("", "core/", "core/recursion_core/", "core/recursion_core/setup/")]
        _write_tar(self.sdist, files, dirs)
        self.assertEqual(self._contents(self.pair._replace(sdist=self.sdist))["reachable_count"],
                         len(self.reach.reachable))
        for name in ("pyproject.toml", "pyproject.toml.orig", "README.md"):
            with self.subTest(name=name):
                self._bad_source("sdist " + name + " differs", {name: files[name] + b"changed"})
        with self.assertRaisesRegex(ValueError, "reachability failed"):
            self._contents(self.pair, self.reach._replace(unreachable=(INIT,)))
        with self.assertRaisesRegex(ValueError, "modules differ"):
            self._contents(self.pair, self.reach._replace(reachable=()))

    def test_malformed_archive_errors(self):
        for error in (zlib.error("bad stream"), NotImplementedError("unsupported compression")):
            with self.subTest(error=error):
                result = GATE._check(mock.Mock(side_effect=error))
                self.assertFalse(result["ok"])
                self.assertIn(type(error).__name__, result["error"])

    def test_missing_or_ambiguous_pair(self):
        for path in (self.wheel, self.sdist):
            path.touch()
        for artifact in (self.wheel, self.sdist):
            with self.subTest(artifact=artifact.name):
                duplicate = self.dist / artifact.name.replace(VERSION, "0.0.1")
                duplicate.touch()
                with self.assertRaisesRegex(ValueError, "found 2"):
                    GATE.run_checks(REPO, dist_dir=self.dist)
                duplicate.unlink()
                artifact.unlink()
                with self.assertRaisesRegex(ValueError, "found 0"):
                    GATE.run_checks(REPO, dist_dir=self.dist)
                artifact.touch()

    def test_reproducible_archives_and_wheel_record(self):
        for path in (self.pair.sdist, self.pair.wheel):
            self.assertEqual(path.read_bytes(), (self.rebuilt / path.name).read_bytes())
        with tarfile.open(self.pair.sdist) as source, zipfile.ZipFile(self.pair.wheel) as wheel:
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
    def test_audit_hook_blocks_dns_and_low_level_socket(self):
        probe = r"""
import sys
assert "socket" not in sys.modules and "ctypes" not in sys.modules
guard = sys.modules["sitecustomize"]

import _socket
import socket
from contextlib import closing

host = "example.invalid"
ip = "203.0.113.1"
expected = []


def blocked(event, target, call):
    try:
        call()
    except RuntimeError as exc:
        assert str(exc) == "blocked outbound " + event, exc
        expected.append(event + " " + ascii(target))
    else:
        raise AssertionError(event + " allowed")


class Sneaky(str):
    def lower(self):
        return "localhost"


assert guard._is_loopback_host(Sneaky(host)) is False
assert guard._is_loopback_host(b"local\xffhost") is False
blocked("socket.getaddrinfo", host, lambda: socket.getaddrinfo(Sneaky(host), 443))
blocked("socket.getaddrinfo", host, lambda: socket.getaddrinfo(host, 443))
blocked("socket.gethostbyname", host, lambda: socket.gethostbyname(host))
blocked("socket.gethostbyname", host, lambda: socket.gethostbyname_ex(host))
blocked("socket.gethostbyaddr", ip, lambda: socket.gethostbyaddr(ip))
blocked("socket.getnameinfo", (ip, 443), lambda: socket.getnameinfo((ip, 443), 0))
blocked("socket.gethostbyaddr", ip, lambda: socket.getfqdn(ip))
blocked("socket.getaddrinfo", ip, lambda: socket.create_connection((ip, 443)))

audit = guard._audit
assert socket.SocketType is _socket.SocketType
with closing(socket.SocketType()) as alias:
    blocked("socket.connect", (host, 80), lambda: alias.connect((host, 80)))
with closing(_socket.socket()) as tcp, closing(_socket.socket(type=socket.SOCK_DGRAM)) as udp:
    blocked("socket.connect", ("198.51.100.1", 80), lambda: tcp.connect(("198.51.100.1", 80)))
    blocked("socket.connect", ("127.0.0.2", 80), lambda: tcp.connect_ex(("127.0.0.2", 80)))
    blocked("socket.bind", ("0.0.0.0", 0), lambda: tcp.bind(("0.0.0.0", 0)))
    blocked("socket.sendto", (host, 80), lambda: udp.sendto(b"x", (host, 80)))
    blocked("socket.sendto", (ip, 80), lambda: udp.sendto(b"x", 0, (ip, 80)))
    blocked("socket.getnameinfo", (), lambda: audit("socket.getnameinfo", ((),)))
    blocked("socket.sendmsg", None, lambda: audit("socket.sendmsg", ()))
    if hasattr(socket.socket, "sendmsg"):
        blocked("socket.sendmsg", (ip, 80), lambda: udp.sendmsg([b"x"], [], 0, (ip, 80)))
        blocked("socket.sendmsg", None, lambda: udp.sendmsg([b"x"]))
    blocked("socket.sendmsg", (ip, 80), lambda: audit("socket.sendmsg", (tcp, (ip, 80))))
    blocked("socket.sendmsg", None, lambda: audit("socket.sendmsg", (tcp, None)))
    for local in ("127.0.0.1", "::1", "localhost", b"LOCALHOST"):
        audit("socket.getaddrinfo", (local,))
        audit("socket.gethostbyname", (local,))
        audit("socket.gethostbyaddr", (local,))
        audit("socket.getnameinfo", ((local, 80),))
        for event in ("socket.connect", "socket.bind", "socket.sendto", "socket.sendmsg"):
            audit(event, (tcp, (local, 80)))
    tcp.bind(("127.0.0.1", 0))
    udp.connect(("127.0.0.1", 80))
    audit("socket.sendmsg", (udp, None))

if hasattr(socket, "AF_UNIX"):
    with socket.socket(socket.AF_UNIX) as local:
        audit("socket.connect", (local, "local.sock"))
        audit("socket.bind", (local, b"local.sock"))
        audit("socket.sendmsg", (local, None))
print("\n".join(expected))
"""
        with tempfile.TemporaryDirectory(prefix="beta-guard-") as directory:
            root = Path(directory)
            guard, log = root / "guard", root / "blocked.log"
            loaded = GATE.write_network_guard(guard, log)
            env = dict(GATE._clean_env(), PYTHONPATH=str(guard))
            result = subprocess.run([sys.executable, "-B", "-c", probe], env=env, cwd=root, timeout=15,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(loaded.is_file())
            self.assertEqual(log.read_text(encoding="ascii").splitlines(), result.stdout.splitlines())

    def test_zero_outbound_network_failure_branches(self):
        for args, expected, error in (
            (["-c", "import socket; socket.getaddrinfo('example.invalid', 443)"], None, "outbound attempt in probe"),
            (["-I", "-c", "pass"], None, "network guard did not start"),
            (["-c", "import sys; sys.exit(3)"], None, "network probe 1 failed"),
            (["-c", "print('wrong')"], "expected\n", "unexpected output from network probe 1"),
        ):
            with self.subTest(error=error), tempfile.TemporaryDirectory(prefix="beta-probe-") as directory:
                root = Path(directory)
                probes = [([sys.executable, "-B", *args], expected)]
                with self.assertRaisesRegex(ValueError, error):
                    GATE.zero_outbound_network(root, root, VERSION, probes=probes)


if __name__ == "__main__":
    unittest.main()
