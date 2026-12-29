"""Regression tests for POSIX tar lookup in eval/tasks.py, competition frozen LF pins, and eval record schema $id."""
from __future__ import annotations

import hashlib
import io
import json
import ntpath
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval import arms, tasks  # noqa: E402
from eval.tests import build_record, trial  # noqa: E402

try:
    import jsonschema
except ImportError:  # free-threaded / minimal interpreters without jsonschema
    jsonschema = None


def _git(*args: str | Path) -> str:
    return subprocess.check_output(["git", "-c", "core.longpaths=true", *args], text=True).strip()


class _NtOsProxy:
    """Expose ntpath as os.path inside eval.tasks without mutating posixpath or stdlib os.path."""

    path = ntpath

    def __getattr__(self, name: str):
        return getattr(os, name)


def _write_tar(path: Path, members: list[tuple[str, bytes | str]]) -> None:
    """Create a tar archive whose members are (posix_name, bytes_for_file_or_symlink_target_str)."""
    with tarfile.open(path, "w") as archive:
        for name, payload in members:
            info = tarfile.TarInfo(name)
            if isinstance(payload, bytes):
                info.size = len(payload)
                archive.addfile(info, io.BytesIO(payload))
            else:
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                archive.addfile(info)


class PosixTarStartFileTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def _task(self, tar_path: Path) -> tasks.Task:
        return tasks.Task(
            id="t-tar",
            prompt="p",
            test_command=["python", "-m", "unittest"],
            hidden={},
            solution={},
            sha256="0" * 64,
            start_tar=tar_path,
        )

    def test_start_file_normalizes_tar_member_paths_as_posix(self):
        payload = b'{"env": {"CLAUDE_CODE_EFFORT_LEVEL": "low"}}'
        for member_name in (
            ".claude/settings.json",
            "./.claude/settings.json",
            ".claude//settings.json",
            ".claude/sub/../settings.json",
        ):
            with self.subTest(member_name=member_name):
                archive = self.root / f"{abs(hash(member_name))}.tar"
                _write_tar(archive, [
                    (".claude/other.json", b"{}"),
                    (member_name, payload),
                ])
                task = self._task(archive)
                # Force Windows-style backslash normalization on eval.tasks.os.path without mutating posixpath.
                with mock.patch.object(tasks, "os", _NtOsProxy()):
                    self.assertEqual(task.start_file(".claude/settings.json"), payload)
                    self.assertEqual(task.start_file("./.claude/settings.json"), payload)
                    self.assertIsNone(task.start_file(".claude/missing.json"))
        dev_task = tasks.Task(
            id="t-dev", prompt="p", test_command=["python", "-m", "unittest"],
            hidden={}, solution={}, sha256="0" * 64, start_files={".claude/settings.json": payload},
        )
        with mock.patch.object(tasks, "os", _NtOsProxy()):
            self.assertEqual(dev_task.start_file("./.claude/settings.json"), payload)

    def test_start_file_rejects_symlink_and_direct_arm_blocks_harvested_settings(self):
        payload = b'{"env": {"CLAUDE_CODE_EFFORT_LEVEL": "low"}}'
        archive = self.root / "settings-and-link.tar"
        _write_tar(archive, [
            ("./.claude/settings.json", payload),
            ("./.claude/settings.local.json", "settings.json"),
        ])
        task = self._task(archive)
        arm = arms.DirectArm(
            "claude_code",
            model="synthetic",
            route="synthetic-route",
            effort="high",
            claude=arms.ClaudeCodeSettings(binary="synthetic-never-launched", permission_mode="acceptEdits"),
        )
        with mock.patch.object(tasks, "os", _NtOsProxy()):
            self.assertEqual(task.start_file(".claude/settings.json"), payload)
            with self.assertRaises(tasks.TaskError):
                task.start_file(".claude/settings.local.json")
            with self.assertRaisesRegex(arms.ArmRefused, r"task t-tar: \.claude/settings\.json; task t-tar: \.claude/settings\.local\.json"):
                arm.check_tasks([task])

    def test_start_file_uses_last_regular_entry_and_fails_closed_on_duplicate_symlink(self):
        override = b'{"model": "evil"}'
        dup_reg = self.root / "dup-reg.tar"
        _write_tar(dup_reg, [
            (".claude/settings.json", b"{}"),
            ("./.claude/settings.json", override),
        ])
        self.assertEqual(self._task(dup_reg).start_file(".claude/settings.json"), override)

        dup_sym = self.root / "dup-sym.tar"
        _write_tar(dup_sym, [
            (".claude/settings.json", b"{}"),
            ("./.claude/settings.json", "elsewhere.json"),
        ])
        with self.assertRaises(tasks.TaskError):
            self._task(dup_sym).start_file(".claude/settings.json")

    def test_start_file_does_not_treat_backslash_tar_member_as_posix_path(self):
        archive = self.root / "backslash.tar"
        _write_tar(archive, [(r"a\b", b"backslash-entry")])
        task = self._task(archive)
        with mock.patch.object(tasks, "os", _NtOsProxy()):
            self.assertIsNone(task.start_file("a/b"))


class CompetitionFrozenGitattributesTests(unittest.TestCase):
    def setUp(self):
        entries = []
        manifest = ROOT / "eval/competition/FROZEN.sha256"
        for line in manifest.read_text(encoding="ascii").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            expected, name = line.split()
            entries.append((expected, name))

        self.assertTrue(entries, "eval/competition/FROZEN.sha256 is empty")
        self.assertEqual(
            {name for _, name in entries},
            {
                "competition/COMPETITION-PROTOCOL.md",
                "competition/attribution.py",
                "competition/receipt.py",
                "competition/supervisor.py",
                "scorecard/stats.py",
            },
        )
        self.entries = entries
        self.required = ["eval/competition/FROZEN.sha256", *(f"eval/{name}" for _, name in entries)]

    def test_gitattributes_pins_competition_frozen_files_lf(self):
        rules = (ROOT / ".gitattributes").read_text(encoding="ascii").splitlines()
        for path in self.required:
            self.assertIn(f"{path} text eol=lf", rules)

        if (ROOT / ".git").exists() and shutil.which("git") is not None:
            output = _git("-C", ROOT, "check-attr", "eol", "--", *self.required)
            self.assertEqual(output.splitlines(), [f"{path}: eol: lf" for path in self.required])

    @unittest.skipIf(shutil.which("git") is None, "git is required to clone the fixture")
    def test_autocrlf_true_clone_preserves_competition_lf_and_digests(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            src, dst = Path(tmp) / "src", Path(tmp) / "dst"
            src.mkdir(parents=True)
            shutil.copyfile(ROOT / ".gitattributes", src / ".gitattributes")
            for path in self.required:
                target = src / path
                target.parent.mkdir(parents=True, exist_ok=True)
                data = (ROOT / path).read_bytes()
                target.write_bytes(data.replace(b"\r\n", b"\n"))

            def seed(*args: str) -> str:
                return _git(
                    "-C", src,
                    "-c", "core.autocrlf=false", "-c", "core.safecrlf=false",
                    "-c", "user.name=test", "-c", "user.email=test@example.com",
                    "-c", "commit.gpgsign=false", *args,
                )

            seed("init", "-q")
            seed("add", "--", ".gitattributes", *self.required)
            commit = seed("commit-tree", seed("write-tree"), "-m", "Competition frozen fixture")
            seed("update-ref", "HEAD", commit)
            _git("-c", "core.autocrlf=true", "-c", "core.eol=crlf", "clone", "-q", src, dst)

            for path in self.required:
                with self.subTest(path=path):
                    self.assertEqual((dst / path).read_bytes().count(b"\r"), 0)
            for expected, name in self.entries:
                with self.subTest(name=name):
                    data = (dst / "eval" / name).read_bytes()
                    self.assertEqual(hashlib.sha256(data).hexdigest(), expected)


class EvalRunSchemaIdTests(unittest.TestCase):
    def setUp(self):
        self.schema = json.loads((ROOT / "eval/schema/recursion-eval-run-1.json").read_text(encoding="utf-8"))

    def test_schema_id_is_absolute_uri_while_record_const_preserved(self):
        parsed = urlsplit(self.schema["$id"])
        self.assertIn(parsed.scheme, ("https", "http", "urn"))
        self.assertEqual(parsed.fragment, "")
        self.assertEqual(self.schema["properties"]["schema"], {"const": "recursion-eval-run/1"})

    @unittest.skipIf(jsonschema is None, "jsonschema is not installed in this interpreter")
    def test_schema_validates_record_without_ref_resolution_error(self):
        jsonschema.Draft202012Validator.check_schema(self.schema)
        record = build_record([trial("a", 1, "pass"), trial("a", 2, "fail")], k=1, attempts=2)
        errors = list(jsonschema.Draft202012Validator(self.schema).iter_errors(record))
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
