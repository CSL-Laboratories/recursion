"""Negative tests for wrapper_pin launcher containment, symlink races, and NTFS junctions."""

from __future__ import annotations

import hashlib
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from recursion_core.subscription_routes import wrapper_pin


class _FakeStat:
    def __init__(self, st_mode: int, st_file_attributes: int = 0) -> None:
        self.st_mode = st_mode
        self.st_file_attributes = st_file_attributes


class WrapperPinBoundaryTests(unittest.TestCase):
    def test_hash_launcher_refuses_outside_root_without_opening_external_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "install"
            outside = pathlib.Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()
            external = outside / "target.sh"
            external.write_text("#!/bin/sh\necho external\n", encoding="utf-8")

            opened: list[str] = []
            orig_open = wrapper_pin._RAW_OPEN

            def spy_open(path: str, flags: int) -> int:
                opened.append(path)
                return orig_open(path, flags)

            with mock.patch.object(wrapper_pin, "_RAW_OPEN", spy_open):
                with self.assertRaises(wrapper_pin.WrapperPinRefused) as ctx:
                    wrapper_pin._hash_launcher(str(external), str(root))
            self.assertEqual(ctx.exception.cause, "launcher_outside_root")
            self.assertEqual(opened, [], "external launcher file was opened before containment check")

    def test_hash_launcher_defeats_double_realpath_swap_race(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "install"
            outside = pathlib.Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()
            inside_file = root / "run.sh"
            outside_file = outside / "swap.sh"
            inside_file.write_text("inside\n", encoding="utf-8")
            outside_file.write_text("outside\n", encoding="utf-8")
            candidate = str(root / "launcher.sh")
            pathlib.Path(candidate).write_text("placeholder\n", encoding="utf-8")

            orig_realpath = os.path.realpath
            candidate_calls = 0

            def racing_realpath(path: str) -> str:
                nonlocal candidate_calls
                if path == candidate:
                    candidate_calls += 1
                    return orig_realpath(str(outside_file)) if candidate_calls == 1 else orig_realpath(str(inside_file))
                return orig_realpath(path)

            with mock.patch.object(wrapper_pin.os.path, "realpath", side_effect=racing_realpath):
                with self.assertRaises(wrapper_pin.WrapperPinRefused) as ctx:
                    wrapper_pin._hash_launcher(candidate, str(root))
            self.assertEqual(ctx.exception.cause, "launcher_outside_root")
            self.assertEqual(candidate_calls, 1)

    def test_manifest_refuses_ntfs_junction_escaping_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # _manifest walks the root's real path, and on macOS the temp folder sits under /var,
            # a link to /private/var, so the faked entry below is keyed on the real path.
            tmp = os.path.realpath(tmp)
            root = pathlib.Path(tmp) / "root"
            outside = pathlib.Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()
            (root / "run.sh").write_text("ok\n", encoding="utf-8")
            (outside / "secret.txt").write_text("secret\n", encoding="utf-8")
            junc = root / "escape"

            if os.name == "nt" and os.sep == "\\":
                subprocess.run(["cmd", "/c", "mklink", "/J", str(junc), str(outside)],
                               check=True, capture_output=True)
                try:
                    with self.assertRaises(wrapper_pin.WrapperPinRefused) as ctx:
                        wrapper_pin._manifest(str(root), (), False)
                    self.assertEqual(ctx.exception.cause, "package_link_outside_root")
                    self.assertEqual(ctx.exception.detail, "escape")
                finally:
                    if junc.exists():
                        os.rmdir(junc)
            else:
                junc.mkdir()
                reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                orig_lstat = os.lstat
                orig_realpath = os.path.realpath

                def fake_lstat(path: str):
                    if os.fspath(path) == str(junc):
                        return _FakeStat(stat.S_IFDIR | 0o755, reparse_flag)
                    return orig_lstat(path)

                def fake_realpath(path: str) -> str:
                    if os.fspath(path) == str(junc):
                        return orig_realpath(str(outside))
                    return orig_realpath(path)

                with mock.patch.object(stat, "FILE_ATTRIBUTE_REPARSE_POINT", reparse_flag, create=True), \
                        mock.patch.object(wrapper_pin.os, "lstat", side_effect=fake_lstat), \
                        mock.patch.object(wrapper_pin.os.path, "realpath", side_effect=fake_realpath):
                    with self.assertRaises(wrapper_pin.WrapperPinRefused) as ctx:
                        wrapper_pin._manifest(str(root), (), False)
                self.assertEqual(ctx.exception.cause, "package_link_outside_root")

    def test_manifest_refuses_ntfs_junction_at_install_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_root = pathlib.Path(tmp) / "real_root"
            real_root.mkdir()
            (real_root / "run.sh").write_text("ok\n", encoding="utf-8")
            junc_root = pathlib.Path(tmp) / "junc_root"

            if os.name == "nt" and os.sep == "\\":
                subprocess.run(["cmd", "/c", "mklink", "/J", str(junc_root), str(real_root)],
                               check=True, capture_output=True)
                try:
                    with self.assertRaises(wrapper_pin.WrapperPinRefused) as ctx:
                        wrapper_pin._manifest(str(junc_root), (), False)
                    self.assertEqual(ctx.exception.cause, "wrapper_install_missing")
                finally:
                    if junc_root.exists():
                        os.rmdir(junc_root)
            else:
                reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
                orig_lstat = os.lstat

                def fake_lstat(path: str):
                    if os.fspath(path) == str(real_root):
                        return _FakeStat(stat.S_IFDIR | 0o755, reparse_flag)
                    return orig_lstat(path)

                with mock.patch.object(stat, "FILE_ATTRIBUTE_REPARSE_POINT", reparse_flag, create=True), \
                        mock.patch.object(wrapper_pin.os, "lstat", side_effect=fake_lstat):
                    with self.assertRaises(wrapper_pin.WrapperPinRefused) as ctx:
                        wrapper_pin._manifest(str(real_root), (), False)
                self.assertEqual(ctx.exception.cause, "wrapper_install_missing")

    def test_hash_launcher_accepts_canonical_case_variants_via_realpath(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mixed_root = pathlib.Path(tmp) / "MixedRoot"
            sub = mixed_root / "SubDir"
            sub.mkdir(parents=True)
            launcher = sub / "Launch.cmd"
            body = b"echo ok\n"
            launcher.write_bytes(body)
            expected = hashlib.sha256(body).hexdigest()
            if os.name == "nt" and os.sep == "\\":
                lower_launcher = os.path.join(tmp, "mixedroot", "subdir", "launch.cmd")
                upper_root = os.path.join(tmp, "MIXEDROOT")
                self.assertEqual(wrapper_pin._hash_launcher(lower_launcher, upper_root), expected)
            else:
                self.assertEqual(wrapper_pin._hash_launcher(str(launcher), str(mixed_root)), expected)
                self.assertFalse(wrapper_pin._within("/Opt/Install/run", "/opt/install"))

    def test_casefold_distinct_unicode_siblings_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for root_name, sibling_name in (("Ma\u00dfe", "Masse"), ("\u212aroot", "kroot")):
                with self.subTest(root=root_name, sibling=sibling_name):
                    root_dir = pathlib.Path(tmp) / root_name
                    sibling_dir = pathlib.Path(tmp) / sibling_name
                    root_dir.mkdir()
                    if sibling_dir.exists():
                        self.skipTest("this file system folds both names into one entry")
                    sibling_dir.mkdir()
                    self.assertFalse(os.path.samefile(root_dir, sibling_dir))
                    inside = root_dir / "inside.cmd"
                    outside = sibling_dir / "outside.cmd"
                    inside.write_bytes(b"echo inside\n")
                    outside.write_bytes(b"echo outside\n")

                    self.assertFalse(
                        wrapper_pin._within(os.path.realpath(str(outside)), os.path.realpath(str(root_dir)))
                    )
                    with self.assertRaises(wrapper_pin.WrapperPinRefused) as ctx:
                        wrapper_pin._hash_launcher(str(outside), str(root_dir))
                    self.assertEqual(ctx.exception.cause, "launcher_outside_root")

                    with self.assertRaises(wrapper_pin.WrapperPinRefused) as rev:
                        wrapper_pin._hash_launcher(str(inside), str(sibling_dir))
                    self.assertEqual(rev.exception.cause, "launcher_outside_root")

                    esc = root_dir / "esc"
                    if os.name == "nt" and os.sep == "\\":
                        subprocess.run(
                            ["cmd", "/c", "mklink", "/J", str(esc), str(sibling_dir)],
                            check=True, capture_output=True,
                        )
                        try:
                            with self.assertRaises(wrapper_pin.WrapperPinRefused) as jctx:
                                wrapper_pin._manifest(str(root_dir), (), False)
                            self.assertEqual(jctx.exception.cause, "package_link_outside_root")
                            self.assertEqual(jctx.exception.detail, "esc")
                        finally:
                            if esc.exists():
                                os.rmdir(esc)
                    elif hasattr(os, "symlink"):
                        os.symlink(sibling_dir, esc)
                        try:
                            with self.assertRaises(wrapper_pin.WrapperPinRefused) as sctx:
                                wrapper_pin._manifest(str(root_dir), (), False)
                            self.assertEqual(sctx.exception.cause, "package_link_outside_root")
                            self.assertEqual(sctx.exception.detail, "esc")
                        finally:
                            if esc.is_symlink():
                                esc.unlink()

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "symlink"), "POSIX symlink test")
    def test_posix_symlink_outside_root_and_dangling_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "root"
            outside = pathlib.Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()
            (outside / "secret.txt").write_text("secret\n", encoding="utf-8")
            os.symlink(outside / "secret.txt", root / "link.txt")
            with self.assertRaises(wrapper_pin.WrapperPinRefused) as ctx:
                wrapper_pin._manifest(str(root), (), False)
            self.assertEqual(ctx.exception.cause, "package_link_outside_root")
            (root / "link.txt").unlink()
            os.symlink(root / "missing.txt", root / "dangling.txt")
            with self.assertRaises(wrapper_pin.WrapperPinRefused) as ctx2:
                wrapper_pin._manifest(str(root), (), False)
            self.assertEqual(ctx2.exception.cause, "package_link_dangling")


if __name__ == "__main__":
    unittest.main()
