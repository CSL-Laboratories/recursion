"""Licence check modules and split suites must keep LF bytes on CRLF checkouts."""
from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINNED_FILES = (
    "tools/release/licence_checks.py",
    "tools/release/_licence_html.py",
    "tools/release/_licence_markdown.py",
    "tools/release/_licence_holders.py",
    "tools/test_licence_checks_core.py",
    "tools/test_licence_checks_markdown.py",
    "tools/test_licence_checks_html.py",
    "tools/test_licence_checks_reruns.py",
    "tools/test_licence_checks_reruns_quoted.py",
    "tools/test_licence_checks_hardening.py",
)
HYGIENE_TEST = (
    "LicenceChecksHardeningTests."
    "test_modular_loc_caps_release_helper_g5_hygiene_and_ci_accounting"
)


def _load_licence_checks():
    spec = importlib.util.spec_from_file_location(
        "licence_checks_gitattributes_sut",
        ROOT / "tools/release/licence_checks.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_REPO_GIT_VARS = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
})


def _hermetic_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def _root_git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k.upper() not in _REPO_GIT_VARS}


def _git(*args: str | Path, hermetic: bool = True) -> str:
    cmd: list[str | Path] = ["git", "-c", "core.longpaths=true"]
    if hermetic:
        cmd += ["-c", "core.attributesFile="]
    cmd.extend(args)
    return subprocess.check_output(
        cmd,
        text=True,
        env=_hermetic_git_env() if hermetic else _root_git_env(),
        timeout=60,
    ).strip()


def _seed_and_clone(tmp: Path, gitattributes: bytes, extra_files: tuple[str, ...]) -> Path:
    src, dst = tmp / "src", tmp / "dst"
    src.mkdir(parents=True)
    (src / ".gitattributes").write_bytes(gitattributes)
    seeded = (*PINNED_FILES, *extra_files)
    for rel in seeded:
        target = src / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / rel).read_bytes().replace(b"\r\n", b"\n"))

    def seed(*args: str) -> str:
        return _git(
            "-C", src,
            "-c", "core.autocrlf=false", "-c", "core.safecrlf=false",
            "-c", "user.name=test", "-c", "user.email=test@example.com",
            "-c", "commit.gpgsign=false", *args,
        )

    seed("init", "-q")
    seed("add", "--", ".gitattributes", *seeded)
    commit = seed("commit-tree", seed("write-tree"), "-m", "Licence LF seed")
    seed("update-ref", "HEAD", commit)
    _git("-c", "core.autocrlf=true", "-c", "core.eol=crlf", "clone", "-q", src, dst)
    return dst


def _run_hardening_hygiene(clone_root: Path) -> subprocess.CompletedProcess[str]:
    flags = [f"-X{k}" if v is True else f"-X{k}={v}" for k, v in sys._xoptions.items()]
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, *flags, "-B", "tools/test_licence_checks_hardening.py", HYGIENE_TEST],
        cwd=clone_root,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


class LicenceChecksGitattributesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lc = _load_licence_checks()
        self.extra_files = tuple(self.lc.FILES)

    def test_gitattributes_pins_licence_check_files_lf(self) -> None:
        rules = (ROOT / ".gitattributes").read_text(encoding="ascii").splitlines()
        for rel in PINNED_FILES:
            with self.subTest(path=rel):
                self.assertIn(f"{rel} text eol=lf", rules)

        if (ROOT / ".git").exists() and shutil.which("git") is not None:
            output = _git(
                "-c", f"safe.directory={ROOT.as_posix()}",
                "-C", ROOT, "check-attr", "eol", "--", *PINNED_FILES,
                hermetic=False,
            )
            self.assertEqual(output.splitlines(), [f"{rel}: eol: lf" for rel in PINNED_FILES])

    @unittest.skipIf(shutil.which("git") is None, "git is required to clone the seed repo")
    def test_autocrlf_true_clone_keeps_lf_and_passes_hardening_hygiene(self) -> None:
        attrs = (ROOT / ".gitattributes").read_bytes().replace(b"\r\n", b"\n")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            dst = _seed_and_clone(Path(tmp), attrs, self.extra_files)
            for rel in PINNED_FILES:
                with self.subTest(path=rel):
                    self.assertEqual((dst / rel).read_bytes().count(b"\r"), 0)

            run = _run_hardening_hygiene(dst)
            self.assertEqual(run.returncode, 0, run.stderr[-3000:])
            self.assertIn("Ran 1 test", run.stderr)
            self.assertIn("OK", run.stderr)

            # Copying helpers into a child rerun tree preserves LF bytes on _licence_html.py.
            child = Path(tmp) / "child"
            (child / "tools/release").mkdir(parents=True)
            for helper in ("_licence_html.py", "_licence_markdown.py", "_licence_holders.py"):
                raw = (dst / "tools/release" / helper).read_bytes()
                (child / "tools/release" / helper).write_bytes(raw)
            self.assertEqual((child / "tools/release/_licence_html.py").read_bytes().count(b"\r"), 0)

    @unittest.skipIf(shutil.which("git") is None, "git is required to clone the seed repo")
    def test_removing_pin_triggers_crlf_and_fails_hardening_hygiene(self) -> None:
        dropped = "tools/release/licence_checks.py text eol=lf"
        lines = (ROOT / ".gitattributes").read_text(encoding="ascii").splitlines()
        self.assertIn(dropped, lines)
        mutated = ("\n".join(line for line in lines if line != dropped) + "\n").encode("ascii")

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            dst = _seed_and_clone(Path(tmp), mutated, self.extra_files)
            self.assertIn(b"\r\n", (dst / "tools/release/licence_checks.py").read_bytes())
            run = _run_hardening_hygiene(dst)
            self.assertEqual(run.returncode, 1, run.stderr[-3000:])
            self.assertIn("Ran 1 test", run.stderr)
            self.assertIn("FAILED (failures=1)", run.stderr)
            self.assertIn("AssertionError", run.stderr)
            self.assertIn("tools/release/licence_checks.py", run.stderr)


if __name__ == "__main__":
    unittest.main()
