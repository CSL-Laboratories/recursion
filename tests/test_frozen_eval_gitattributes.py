"""Frozen eval files must keep their committed bytes on CRLF checkouts."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _git(*args: str | Path) -> str:
    return subprocess.check_output(["git", "-c", "core.longpaths=true", *args], text=True).strip()


class FrozenEvalGitattributesTests(unittest.TestCase):
    def setUp(self):
        entries = []
        for line in (ROOT / "eval/FROZEN.sha256").read_text(encoding="ascii").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            expected, name = line.split()
            self.assertEqual(Path(name).name, name)
            entries.append((expected, name))

        self.assertTrue(entries, "eval/FROZEN.sha256 is empty")
        self.assertLessEqual({"PROTOCOL.md", "analyze.py", "passk.py"}, {name for _, name in entries})
        self.entries = entries
        self.required = ["eval/FROZEN.sha256", *(f"eval/{name}" for _, name in entries)]

    def test_gitattributes_pins_frozen_eval_files_lf(self):
        rules = (ROOT / ".gitattributes").read_text(encoding="ascii").splitlines()
        for path in self.required:
            self.assertIn(f"{path} text eol=lf", rules)

        if (ROOT / ".git").exists() and shutil.which("git") is not None:
            output = _git("-C", ROOT, "check-attr", "eol", "--", *self.required)
            self.assertEqual(output.splitlines(), [f"{path}: eol: lf" for path in self.required])

    @unittest.skipIf(shutil.which("git") is None, "git is required to clone the fixture")
    def test_autocrlf_true_clone_preserves_lf_and_frozen_digests(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            src, dst = Path(tmp) / "src", Path(tmp) / "dst"
            (src / "eval").mkdir(parents=True)
            shutil.copyfile(ROOT / ".gitattributes", src / ".gitattributes")
            for path in self.required:
                data = (ROOT / path).read_bytes()
                (src / path).write_bytes(data.replace(b"\r\n", b"\n"))

            def seed(*args: str) -> str:
                return _git(
                    "-C", src,
                    "-c", "core.autocrlf=false", "-c", "core.safecrlf=false",
                    "-c", "user.name=test", "-c", "user.email=test@example.com",
                    "-c", "commit.gpgsign=false", *args,
                )

            seed("init", "-q")
            seed("add", "--", ".gitattributes", *self.required)
            commit = seed("commit-tree", seed("write-tree"), "-m", "Frozen eval fixture")
            seed("update-ref", "HEAD", commit)
            _git("-c", "core.autocrlf=true", "-c", "core.eol=crlf", "clone", "-q", src, dst)

            for path in self.required:
                with self.subTest(path=path):
                    self.assertEqual((dst / path).read_bytes().count(b"\r"), 0)
            for expected, name in self.entries:
                with self.subTest(name=name):
                    data = (dst / "eval" / name).read_bytes()
                    self.assertEqual(hashlib.sha256(data).hexdigest(), expected)


if __name__ == "__main__":
    unittest.main()
