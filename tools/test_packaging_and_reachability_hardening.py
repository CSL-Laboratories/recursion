#!/usr/bin/env python3
"""Regression tests for cross-OS packaging EOL parity and strict wheel reachability."""
from __future__ import annotations

import builtins
import contextlib
import importlib.util
import io
import json
import os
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


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


PACK = _load("check_beta_packaging_hardening_sut", TOOLS / "check_beta_packaging.py")
REACH = _load("check_wheel_reachability_hardening_sut", TOOLS / "check_wheel_reachability.py")
CI_GATE = _load("ci_gate_hardening_sut", TOOLS / "ci_gate.py")


def _write_bytes(root: Path, rel: str, data: bytes) -> Path:
    target = root / Path(*rel.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return target


def _crlf(data: bytes) -> bytes:
    return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def _make_mini_packaging_repo(root: Path, *, use_crlf: bool) -> dict:
    eol = (lambda b: _crlf(b)) if use_crlf else (lambda b: b)
    pyproject = (
        '[build-system]\n'
        'requires = ["uv_build>=0.13.13,<0.14.0"]\n'
        'build-backend = "uv_build"\n\n'
        '[project]\n'
        'name = "csl-recursion"\n'
        'version = "0.1.0b1"\n'
        'description = "Pure Python packaging parity fixture"\n'
        'readme = "README.md"\n'
        'authors = [{ name = "CSL Laboratories" }]\n'
        'license = "Apache-2.0"\n'
        'license-files = ["LICENSE", "NOTICE"]\n'
        'requires-python = ">=3.12"\n'
        'classifiers = ["Development Status :: 4 - Beta"]\n'
        'dependencies = []\n\n'
        '[project.optional-dependencies]\n'
        'plugins = ["cryptography>=43"]\n\n'
        '[project.urls]\n'
        'Homepage = "https://github.com/CSL-Laboratories/recursion"\n'
        'Repository = "https://github.com/CSL-Laboratories/recursion"\n'
        'Issues = "https://github.com/CSL-Laboratories/recursion/issues"\n\n'
        '[project.scripts]\n'
        'recursion = "recursion_core._entrypoints:main"\n'
        'recursiond = "recursion_core._entrypoints:main"\n'
        'recursion-control = "recursion_core.control.__main__:main"\n\n'
        '[tool.uv.build-backend]\n'
        'module-root = "core"\n'
        'module-name = "recursion_core"\n'
        'source-include = ["LICENSE", "NOTICE"]\n'
        'source-exclude = ["**/tests"]\n'
        'wheel-exclude = ["**/tests"]\n'
    ).encode("ascii")
    license_bytes = b"Apache License\nVersion 2.0\n"
    notice_bytes = b"CSL Laboratories\nNotice text\n"
    readme_bytes = b"# Recursion\n\nParity test body.\n"
    latin1_mod = b'# coding: latin-1 # \xe9\ncaf\xe9 = "\xe9"\n'
    files = {
        "pyproject.toml": pyproject,
        "README.md": readme_bytes,
        "LICENSE": license_bytes,
        "NOTICE": notice_bytes,
        "core/recursion_core/LICENSE": license_bytes,
        "core/recursion_core/NOTICE": notice_bytes,
        "core/recursion_core/__init__.py": b'__version__ = "0.1.0b1"\n',
        "core/recursion_core/__main__.py": b"from recursion_core import _entrypoints, latin_mod\n",
        "core/recursion_core/_entrypoints.py": b"def main():\n    return 0\n",
        "core/recursion_core/latin_mod.py": latin1_mod,
        "core/recursion_core/config.json": b'{\n  "schema": 1\n}\n',
        "core/recursion_core/control/__init__.py": b"",
        "core/recursion_core/control/__main__.py": b"def main():\n    return 0\n",
        "core/recursion_core/control/mcp/__init__.py": b"",
        "core/recursion_core/control/mcp/__main__.py": b"OK = True\n",
        "core/recursion_core/daemon/__init__.py": b"",
        "core/recursion_core/daemon/__main__.py": b"OK = True\n",
        "core/recursion_core/plugin_host/__init__.py": b"",
        "core/recursion_core/plugin_host/__main__.py": b"OK = True\n",
        "core/recursion_core/plugin_security/__init__.py": b"",
        "core/recursion_core/plugin_security/__main__.py": b"OK = True\n",
        "core/recursion_core/remote/__init__.py": b"",
        "core/recursion_core/remote/__main__.py": b"OK = True\n",
    }
    for rel, raw in files.items():
        _write_bytes(root, rel, eol(raw))
    return tomllib.loads(pyproject.decode("utf-8"))


def _rewrite_wheel(src: Path, dst: Path, edits: dict[str, bytes], *, refresh_record: bool = True) -> None:
    with zipfile.ZipFile(src) as wheel:
        files = {name: wheel.read(name) for name in wheel.namelist()}
    info = next(n for n in files if n.endswith("/RECORD")).rsplit("/", 1)[0]
    record = info + "/RECORD"
    files.update(edits)
    if refresh_record:
        del files[record]
        PACK._write_wheel(dst, info, files)
    else:
        with zipfile.ZipFile(dst, "w") as wheel:
            for name, data in sorted(files.items()):
                wheel.writestr(name, data)


def _rewrite_sdist(src: Path, dst: Path, stem: str, edits: dict[str, bytes]) -> None:
    with tarfile.open(src, "r:gz") as tar:
        files = {m.name[len(stem) + 1:]: tar.extractfile(m).read() for m in tar if m.isfile()}
    files.update(edits)
    PACK._write_sdist(dst, stem, files)


def _is_eol_eligible(name: str, data: bytes) -> bool:
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    low = base.lower()
    if (
        b"\x00" in data
        or data.count(b"\r") != data.count(b"\r\n")
        or (base not in PACK._TEXT_NAMES and not low.endswith(PACK._TEXT_EXTS))
    ):
        return False
    try:
        REACH._parse_source(data, name) if low.endswith((".py", ".pyi")) else data.decode("utf-8")
    except (SyntaxError, UnicodeError, LookupError, ValueError, RecursionError):
        return False
    return True


def _make_reach_repo(root: Path, extra_excludes: tuple[str, ...] = ()) -> None:
    excludes = ["**/tests", "**/test_*.py", *extra_excludes]
    exclude_lines = ",\n".join(f'    "{item}"' for item in excludes)
    _write_bytes(
        root,
        "pyproject.toml",
        (
            "[tool.uv.build-backend]\n"
            'module-root = "core"\n'
            'module-name = "demo_pkg"\n'
            f"wheel-exclude = [\n{exclude_lines}\n]\n"
        ).encode("ascii"),
    )
    _write_bytes(root, "core/demo_pkg/__init__.py", b'"""demo."""\n')
    _write_bytes(root, "core/demo_pkg/entry.py", b"from demo_pkg import sub\n")
    _write_bytes(root, "core/demo_pkg/sub.py", b"VALUE = 1\n")


class CrossOsPackagingParityTests(unittest.TestCase):
    def test_lf_prebuilt_archives_match_crlf_checkout_and_stdlib_emits_lf(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pack-eol-") as td:
            base = Path(td)
            lf_repo, crlf_repo = base / "lf_repo", base / "crlf_repo"
            lf_dist, crlf_dist = base / "lf_dist", base / "crlf_dist"
            config = _make_mini_packaging_repo(lf_repo, use_crlf=False)
            _make_mini_packaging_repo(crlf_repo, use_crlf=True)

            PACK.build_stdlib(lf_repo, lf_dist, config)
            PACK.build_stdlib(crlf_repo, crlf_dist, config)
            lf_pair = PACK._locate(lf_dist, "prebuilt")
            crlf_pair = PACK._locate(crlf_dist, "prebuilt")

            # stdlib fallback normalizes tracked text members to canonical LF across OS checkouts.
            self.assertEqual(lf_pair.wheel.read_bytes(), crlf_pair.wheel.read_bytes())
            self.assertEqual(lf_pair.sdist.read_bytes(), crlf_pair.sdist.read_bytes())
            with zipfile.ZipFile(crlf_pair.wheel) as wheel:
                for name in wheel.namelist():
                    self.assertNotIn(b"\r\n", wheel.read(name), name)

            # LF prebuilt archives verify cleanly against a CRLF checkout (and vice versa).
            PACK.metadata_parity(lf_pair, config["project"], crlf_repo)
            result = PACK.wheel_contents_and_reachability(lf_pair, crlf_repo, config)
            self.assertEqual(result["reachable_count"], 16)

            stem = PACK._stem(config["project"])
            crlf_wheel = base / "win_wheel.whl"
            crlf_sdist = base / "win_sdist.tar.gz"
            _rewrite_wheel(
                lf_pair.wheel,
                crlf_wheel,
                {
                    "recursion_core/LICENSE": _crlf((lf_repo / "LICENSE").read_bytes()),
                    stem + ".dist-info/licenses/LICENSE": _crlf((lf_repo / "LICENSE").read_bytes()),
                    "recursion_core/_entrypoints.py": _crlf((lf_repo / "core/recursion_core/_entrypoints.py").read_bytes()),
                    "recursion_core/config.json": _crlf((lf_repo / "core/recursion_core/config.json").read_bytes()),
                },
            )
            _rewrite_sdist(
                lf_pair.sdist,
                crlf_sdist,
                stem,
                {
                    "LICENSE": _crlf((lf_repo / "LICENSE").read_bytes()),
                    "core/recursion_core/LICENSE": _crlf((lf_repo / "LICENSE").read_bytes()),
                    "core/recursion_core/_entrypoints.py": _crlf((lf_repo / "core/recursion_core/_entrypoints.py").read_bytes()),
                },
            )
            win_pair = PACK.Archives("prebuilt", crlf_wheel, crlf_sdist)
            self.assertEqual(PACK.wheel_contents_and_reachability(win_pair, lf_repo, config)["reachable_count"], 16)

    def test_genuine_text_diff_bare_cr_and_record_tamper_still_fail(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pack-diff-") as td:
            base = Path(td)
            crlf_repo, dist = base / "repo", base / "dist"
            config = _make_mini_packaging_repo(crlf_repo, use_crlf=True)
            PACK.build_stdlib(crlf_repo, dist, config)
            pair = PACK._locate(dist, "prebuilt")
            stem = PACK._stem(config["project"])
            info = stem + ".dist-info"

            # Unrefreshed RECORD fails even for a CRLF-only change inside the wheel.
            bad_rec = base / "bad_rec.whl"
            _rewrite_wheel(
                pair.wheel,
                bad_rec,
                {"recursion_core/_entrypoints.py": _crlf((crlf_repo / "core/recursion_core/_entrypoints.py").read_bytes())},
                refresh_record=False,
            )
            with self.assertRaisesRegex(ValueError, "RECORD digest or size"), zipfile.ZipFile(bad_rec) as whl:
                PACK._check_wheel(whl, crlf_repo, config, info)

            # Real text change, UTF-8 BOM, bare CR, and CR+CRLF mismatches are all rejected.
            orig = b"def main():\n    return 0\n"
            for label, mutated in (
                ("edit", b"def main():\n    return 1\n"),
                ("bom", b"\xef\xbb\xbf" + orig),
                ("bare_cr", orig.replace(b"\n", b"\r")),
                ("cr_crlf", orig.replace(b"\n", b"\r\r\n")),
            ):
                with self.subTest(case=label):
                    mut_whl = base / f"{label}.whl"
                    mut_sdist = base / f"{label}.tar.gz"
                    _rewrite_wheel(pair.wheel, mut_whl, {"recursion_core/_entrypoints.py": mutated})
                    _rewrite_sdist(pair.sdist, mut_sdist, stem, {"core/recursion_core/_entrypoints.py": mutated})
                    with self.assertRaisesRegex(ValueError, "differs from repo"), zipfile.ZipFile(mut_whl) as whl:
                        PACK._check_wheel(whl, crlf_repo, config, info)
                    with self.assertRaisesRegex(ValueError, "differs from repo"), tarfile.open(mut_sdist, "r:gz") as tar:
                        PACK._check_sdist(tar, crlf_repo, config, stem)

    def test_ambiguous_cr_crlf_source_is_preserved_verbatim_and_idempotent(self) -> None:
        raw = b's="""a\r\r\nb"""\r\n'
        norm = PACK._canonical_bytes("x.py", raw)
        self.assertEqual(norm, raw)
        self.assertEqual(PACK._canonical_bytes("x.py", norm), raw)
        self.assertTrue(PACK._same_bytes("x.py", norm, raw))
        for bare in (b"a\rb\n", b"a\r"):
            self.assertEqual(PACK._canonical_bytes("x.py", bare), bare)
            self.assertTrue(PACK._same_bytes("x.py", PACK._canonical_bytes("x.py", bare), bare))

        with tempfile.TemporaryDirectory(prefix="pack-crcrlf-") as td:
            base = Path(td)
            repo, dist = base / "repo", base / "dist"
            config = _make_mini_packaging_repo(repo, use_crlf=True)
            _write_bytes(repo, "core/recursion_core/cr_crlf_mod.py", raw)
            _write_bytes(
                repo,
                "core/recursion_core/__main__.py",
                b"from recursion_core import _entrypoints, latin_mod, cr_crlf_mod\r\n",
            )
            PACK.build_stdlib(repo, dist, config)
            pair = PACK._locate(dist, "prebuilt")
            stem = PACK._stem(config["project"])
            with zipfile.ZipFile(pair.wheel) as whl, tarfile.open(pair.sdist, "r:gz") as tar:
                wheel_bytes = whl.read("recursion_core/cr_crlf_mod.py")
                sdist_bytes = tar.extractfile(f"{stem}/core/recursion_core/cr_crlf_mod.py").read()
            self.assertEqual(wheel_bytes, raw)
            self.assertEqual(sdist_bytes, raw)
            ns: dict[str, object] = {}
            exec(compile(wheel_bytes, "cr_crlf_mod.py", "exec"), ns)
            self.assertEqual(ns["s"], "a\n\nb")
            report = PACK.wheel_contents_and_reachability(pair, repo, config)
            self.assertEqual(report["reachable_count"], 17)

    def test_binary_shell_nul_and_non_utf8_files_require_exact_bytes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pack-bin-") as td:
            base = Path(td)
            repo, dist = base / "repo", base / "dist"
            config = _make_mini_packaging_repo(repo, use_crlf=False)
            # Non-text extension (.dat), eol=lf shell script (.sh), NUL in text ext,
            # non-UTF-8 bytes in .txt, and undecodable .py without coding cookie.
            samples = {
                "core/recursion_core/blob.dat": (b"hdr\npayload\n", b"hdr\r\npayload\r\n", True),
                "core/recursion_core/run.sh": (b"#!/bin/sh\necho ok\n", b"#!/bin/sh\r\necho ok\r\n", False),
                "core/recursion_core/nul.txt": (b"a\x00\nb\n", b"a\x00\r\nb\r\n", True),
                "core/recursion_core/raw.txt": (b"\xff\xfe\nabc\n", b"\xff\xfe\r\nabc\r\n", True),
                "core/recursion_core/bad_enc.py": (b'x = "\xff"\n', b'x = "\xff"\r\n', True),
            }
            for rel, (lf_bytes, _, _) in samples.items():
                _write_bytes(repo, rel, lf_bytes)
            PACK.build_stdlib(repo, dist, config)
            pair = PACK._locate(dist, "prebuilt")
            stem = PACK._stem(config["project"])
            info = stem + ".dist-info"

            for rel, (_, crlf_bytes, in_wheel) in samples.items():
                with self.subTest(rel=rel):
                    mut_sdist = base / (Path(rel).name + ".tar.gz")
                    _rewrite_sdist(pair.sdist, mut_sdist, stem, {rel: crlf_bytes})
                    with self.assertRaisesRegex(ValueError, "differs from repo"), tarfile.open(mut_sdist, "r:gz") as tar:
                        PACK._check_sdist(tar, repo, config, stem)
                    if in_wheel:
                        wheel_rel = rel.removeprefix("core/")
                        mut_whl = base / (Path(rel).name + ".whl")
                        _rewrite_wheel(pair.wheel, mut_whl, {wheel_rel: crlf_bytes})
                        with self.assertRaisesRegex(ValueError, "differs from repo"), zipfile.ZipFile(mut_whl) as whl:
                            PACK._check_wheel(whl, repo, config, info)

            # Verify unicode-escape PEP 263 CRLF source normalizes cleanly and matches LF parity.
            ue_raw = b"# coding: unicode-escape\r\ncaf\\u00e9 = 1\r\n"
            self.assertEqual(PACK._canonical_bytes("ue.py", ue_raw), ue_raw.replace(b"\r\n", b"\n"))
            self.assertTrue(PACK._same_bytes("ue.py", ue_raw, ue_raw.replace(b"\r\n", b"\n")))

            # Verify misplaced line-2 UTF-8 BOM falls back to exact bytes and rejects CRLF/LF swaps.
            bom2_raw = b"#\r\n\xef\xbb\xbf# coding: utf-8\r\nx = 1\r\n"
            self.assertEqual(PACK._canonical_bytes("bom2.py", bom2_raw), bom2_raw)
            self.assertFalse(PACK._same_bytes("bom2.py", bom2_raw, bom2_raw.replace(b"\r\n", b"\n")))

            # Verify build_stdlib preserves binary, undecodable, and malformed CRLF payloads verbatim.
            bin_crlf_repo, bin_crlf_dist = base / "bin_crlf_repo", base / "bin_crlf_dist"
            bin_cfg = _make_mini_packaging_repo(bin_crlf_repo, use_crlf=True)
            verbatim = {
                "core/recursion_core/blob.dat": b"hdr\r\npayload\r\n",
                "core/recursion_core/bad.txt": b"\xff\r\n",
                "core/recursion_core/bom2.py": bom2_raw,
            }
            for rel, payload in verbatim.items():
                _write_bytes(bin_crlf_repo, rel, payload)
            PACK.build_stdlib(bin_crlf_repo, bin_crlf_dist, bin_cfg)
            bin_pair = PACK._locate(bin_crlf_dist, "prebuilt")
            bin_stem = PACK._stem(bin_cfg["project"])
            bin_info = bin_stem + ".dist-info"
            with zipfile.ZipFile(bin_pair.wheel) as whl, tarfile.open(bin_pair.sdist, "r:gz") as tar:
                PACK._check_wheel(whl, bin_crlf_repo, bin_cfg, bin_info)
                PACK._check_sdist(tar, bin_crlf_repo, bin_cfg, bin_stem)
                for rel, payload in verbatim.items():
                    wrel = rel.removeprefix("core/")
                    self.assertFalse(_is_eol_eligible(wrel, payload), wrel)
                    self.assertEqual(whl.read(wrel), payload, wrel)
                    self.assertEqual(tar.extractfile(f"{bin_stem}/{rel}").read(), payload, rel)
            mut_bom2 = base / "mut_bom2.whl"
            _rewrite_wheel(bin_pair.wheel, mut_bom2, {"recursion_core/bom2.py": bom2_raw.replace(b"\r\n", b"\n")})
            with self.assertRaisesRegex(ValueError, "differs from repo"), zipfile.ZipFile(mut_bom2) as whl:
                PACK._check_wheel(whl, bin_crlf_repo, bin_cfg, bin_info)

    def test_live_repo_prebuilt_lf_archives_contain_no_crlf_and_verify(self) -> None:
        config = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
        backend = config["tool"]["uv"]["build-backend"]
        lic_prefix = PACK._stem(config["project"]) + ".dist-info/licenses/"
        with tempfile.TemporaryDirectory(prefix="pack-live-") as td:
            dist = Path(td)
            PACK.build_stdlib(REPO, dist, config)
            pair = PACK._locate(dist, "prebuilt")
            text_checked = 0
            with zipfile.ZipFile(pair.wheel) as wheel:
                for name in wheel.namelist():
                    data = wheel.read(name)
                    if _is_eol_eligible(name, data):
                        text_checked += 1
                        self.assertNotIn(b"\r\n", data, name)
                    elif name.startswith("recursion_core/"):
                        self.assertEqual(data, (REPO / backend["module-root"] / name).read_bytes(), name)
                    elif name.startswith(lic_prefix):
                        self.assertEqual(data, (REPO / name[len(lic_prefix):]).read_bytes(), name)
            self.assertGreaterEqual(text_checked, 150)
            PACK.metadata_parity(pair, config["project"], REPO)
            report = PACK.wheel_contents_and_reachability(pair, REPO, config)
            self.assertGreaterEqual(report["reachable_count"], 150)


class WheelReachabilityInputErrorTests(unittest.TestCase):
    def test_unreadable_directory_raises_and_cli_exits_two(self) -> None:
        with tempfile.TemporaryDirectory(prefix="reach-perm-") as td:
            root = Path(td)
            _make_reach_repo(root)
            hidden = root / "core" / "demo_pkg" / "hidden"
            _write_bytes(root, "core/demo_pkg/hidden/unwired.py", b"DEAD = 1\n")

            # Control: when readable, the hidden unwired module is caught.
            control = REACH.scan_repo(td, entrypoints=("demo_pkg.entry",))
            self.assertFalse(control.ok)
            self.assertEqual(control.unreachable, ("demo_pkg/hidden/unwired.py",))

            real_scandir = os.scandir
            hidden_norm = os.path.normcase(os.path.abspath(str(hidden)))

            def denying_scandir(path="."):
                if os.path.normcase(os.path.abspath(os.fspath(path))) == hidden_norm:
                    raise PermissionError(13, "permission denied", os.fspath(path))
                return real_scandir(path)

            with mock.patch.object(os, "scandir", side_effect=denying_scandir):
                with self.assertRaises(PermissionError):
                    REACH.scan_repo(td, entrypoints=("demo_pkg.entry",))
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    code = REACH.main(["--repo", td, "--json"])
                self.assertEqual(code, 2)
                self.assertIn("PermissionError", err.getvalue())

            # Real POSIX chmod proof when running unprivileged on Linux/macOS.
            if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
                os.chmod(hidden, 0)
                try:
                    with self.assertRaises(PermissionError):
                        REACH.scan_repo(td, entrypoints=("demo_pkg.entry",))
                finally:
                    os.chmod(hidden, 0o700)

    def test_unreadable_excluded_dir_is_pruned_while_unreadable_file_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="reach-fileperm-") as td:
            root = Path(td)
            _make_reach_repo(root)
            tests_dir = root / "core" / "demo_pkg" / "tests"
            _write_bytes(root, "core/demo_pkg/tests/test_ignored.py", b"X = 1\n")
            real_scandir = os.scandir
            tests_norm = os.path.normcase(os.path.abspath(str(tests_dir)))

            def deny_tests(path="."):
                if os.path.normcase(os.path.abspath(os.fspath(path))) == tests_norm:
                    raise PermissionError(13, "excluded dir unreadable", os.fspath(path))
                return real_scandir(path)

            with mock.patch.object(os, "scandir", side_effect=deny_tests):
                ok_report = REACH.scan_repo(td, entrypoints=("demo_pkg.entry",))
                self.assertTrue(ok_report.ok, ok_report.as_dict())

            target_py = os.path.normcase(os.path.abspath(str(root / "core" / "demo_pkg" / "sub.py")))
            real_open = builtins.open

            def deny_sub(file, *args, **kwargs):
                if isinstance(file, (str, os.PathLike)):
                    if os.path.normcase(os.path.abspath(os.fspath(file))) == target_py:
                        raise PermissionError(13, "file unreadable", os.fspath(file))
                return real_open(file, *args, **kwargs)

            with mock.patch.object(builtins, "open", side_effect=deny_sub):
                with self.assertRaises(PermissionError):
                    REACH.scan_repo(td, entrypoints=("demo_pkg.entry",))
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertEqual(REACH.main(["--repo", td]), 2)
                self.assertIn("PermissionError", err.getvalue())

    def test_malformed_utf8_and_invalid_coding_fail_closed(self) -> None:
        cases = (
            ("invalid_utf8_literal", b'x = "\xff"\n'),
            ("invalid_utf8_comment", b"x = 1\n# \xff\n"),
            ("unknown_coding", b"# coding: nope\nx = 2\n"),
            ("bom_coding_conflict", b"\xef\xbb\xbf# coding: latin-1\nx = 1\n"),
            ("nul_byte", b"x = 1\x00\n"),
            ("non_text_codec", b"# coding: base64\neCA9IDEK\n"),
            ("rot13_codec", b"# coding: rot_13\nk = 1\n"),
            ("utf16_codec", b"# coding: utf-16\nx = 1\n"),
            ("cookie_after_code", b"x = 1\n# coding: latin-1\ncaf\xe9 = 1\n"),
            ("misplaced_line2_bom", b"#\r\n\xef\xbb\xbf# coding: utf-8\r\nx = 1\r\n"),
        )
        for label, payload in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix="reach-bad-") as td:
                root = Path(td)
                _make_reach_repo(root)
                _write_bytes(root, "core/demo_pkg/sub.py", payload)
                report = REACH.scan_repo(td, entrypoints=("demo_pkg.entry",))
                self.assertFalse(report.ok, label)
                self.assertEqual(report.unparseable, ("demo_pkg/sub.py",))
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    code = REACH.main(["--repo", td, "--json"])
                self.assertEqual(code, 1)
                parsed = json.loads(out.getvalue())
                self.assertFalse(parsed["ok"])
                self.assertIn("demo_pkg/sub.py", parsed["unparseable"])

    def test_valid_pep263_non_utf8_and_utf8_bom_parse_and_trace_imports(self) -> None:
        valid_cases = (
            ("latin1_ident_line1", b"# coding: latin-1\nfrom demo_pkg import leaf\ncaf\xe9 = 1\n"),
            ("latin1_non_ascii_cookie_line1", b"# coding: latin-1 # \xe9\nfrom demo_pkg import leaf\ncaf\xe9 = 1\n"),
            ("latin1_line2_crlf", b"#!/usr/bin/env python3\r\n# coding: latin-1\r\nfrom demo_pkg import leaf\r\ncaf\xe9 = 1\r\n"),
            ("cp1252_after_non_ascii_comment", b"# comment \x80 \xe9\n# coding: cp1252\nfrom demo_pkg import leaf\ncaf\xe9 = '\x80'\n"),
            ("utf8_bom", b"\xef\xbb\xbffrom demo_pkg import leaf\nVAL = 1\n"),
            ("utf8_bom_with_cookie", b"\xef\xbb\xbf# coding: utf-8\nfrom demo_pkg import leaf\nVAL = 1\n"),
            ("unicode_escape_crlf", b"# coding: unicode-escape\r\nfrom demo_pkg import leaf\r\ncaf\\u00e9 = 1\r\n"),
        )
        for label, payload in valid_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix="reach-ok-") as td:
                decoded = REACH._decode_source(payload)
                if label.startswith(("latin1_", "cp1252_", "unicode_escape_")):
                    self.assertIn("caf\u00e9", decoded)
                root = Path(td)
                _make_reach_repo(root)
                _write_bytes(root, "core/demo_pkg/sub.py", payload)
                _write_bytes(root, "core/demo_pkg/leaf.py", b"LEAF = 1\n")
                report = REACH.scan_repo(td, entrypoints=("demo_pkg.entry",))
                self.assertTrue(report.ok, (label, report.as_dict()))
                self.assertEqual(report.unparseable, ())
                self.assertIn("demo_pkg/leaf.py", report.reachable)

    def test_ci_gate_accounts_for_this_test(self) -> None:
        accounted = CI_GATE.assert_tests_accounted(REPO)
        self.assertIn("tools/test_packaging_and_reachability_hardening.py", accounted)


if __name__ == "__main__":
    unittest.main()
