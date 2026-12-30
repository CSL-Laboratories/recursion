"""Fail-closed contracts for the wheel reachability and public hygiene gates.

Reachability: a package directory that cannot be listed is an error (exit 2), never a silent pass.
Hygiene: a revision or git object that cannot be read is a refusal (exit 2), never a traceback.
"""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Iterator
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import check_public_hygiene as hygiene
from tools import check_wheel_reachability as wheel
from tools import ci_gate

ABSENT_OID = "0123456789abcdef0123456789abcdef01234567"
ORPHAN = "recursion_core/hidden/orphan.py"


def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    return env


def _git(cwd: Path, *args: str, stdin: bytes | None = None) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.autocrlf=false", "-c", "core.attributesFile=", *args],
        cwd=cwd, env=_git_env(), input=stdin, capture_output=True, check=True, timeout=60,
    )
    return proc.stdout.decode("ascii").strip()


def _cli(script: str, *args: str) -> tuple[int, str, str]:
    """Run a gate as a real process, in this interpreter's UTF-8 mode."""
    proc = subprocess.run(
        [sys.executable, "-X", f"utf8={sys.flags.utf8_mode}", "-B", str(ROOT / "tools" / script), *args],
        cwd=ROOT, env=_git_env(), capture_output=True, timeout=120,
    )
    out, err = (raw.decode("utf-8", "replace").replace("\r\n", "\n") for raw in (proc.stdout, proc.stderr))
    return proc.returncode, out, err


def _wheel_main(*args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = wheel.main(list(args))
    return code, out.getvalue(), err.getvalue()


def _write(root: Path, rel: str, data: bytes) -> None:
    path = root.joinpath(*rel.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _make_wheel_repo(root: Path, *, orphan: bool) -> Path:
    """Write a package with every default entrypoint, and return its 'hidden' directory."""
    _write(root, "pyproject.toml", (
        b'[tool.uv.build-backend]\nmodule-root = "core"\nmodule-name = "recursion_core"\n'
        b'wheel-exclude = ["**/tests"]\n'
    ))
    _write(root, "core/recursion_core/__init__.py", b"")
    for entry in wheel.DEFAULT_ENTRYPOINTS:
        parts = entry.split(".")
        for depth in range(1, len(parts)):
            _write(root, "/".join(("core", *parts[:depth], "__init__.py")), b"")
        _write(root, "/".join(("core", *parts)) + ".py", b"READY = True\n")
    if orphan:
        _write(root, "core/" + ORPHAN, b"NEVER_IMPORTED = True\n")
    return root / "core" / "recursion_core" / "hidden"


def _can_revoke_access() -> bool:
    return os.name == "posix" and os.geteuid() != 0


@contextlib.contextmanager
def _denied_scandir(target: Path) -> Iterator[None]:
    """Deny one directory below the real os.walk, on every platform and for every user."""
    real, denied = os.scandir, os.path.normcase(os.path.abspath(target))

    def scandir(path="."):
        if os.path.normcase(os.path.abspath(path)) == denied:
            raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
        return real(path)

    with mock.patch.object(os, "scandir", scandir):
        yield


@contextlib.contextmanager
def _revoked_access(target: Path) -> Iterator[None]:
    """Use real permissions where they bind. Windows and root ignore mode 000, so deny the listing."""
    if not _can_revoke_access():
        with _denied_scandir(target):
            yield
        return
    os.chmod(target, 0o000)
    try:
        yield
    finally:
        os.chmod(target, 0o700)


class WheelReachabilityFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def assert_refused(self, result: tuple[int, str, str], *needles: str) -> None:
        code, out, err = result
        self.assertEqual(code, 2, f"stdout={out}\nstderr={err}")
        self.assertEqual(out, "", "a refused scan must not print a report")
        self.assertTrue(err.startswith("error: "), err)
        self.assertEqual(err.count("\n"), 1, err)
        self.assertNotIn("Traceback", err)
        for needle in ("unreadable package directory", *needles):
            self.assertIn(needle, err)

    def test_stubbed_walk_error_reaches_the_onerror_callback(self) -> None:
        hidden = _make_wheel_repo(self.root, orphan=True)
        real_walk = os.walk
        reported = []

        def walk(top, topdown=True, onerror=None, followlinks=False):
            for base, dirs, files in real_walk(top, topdown, None, followlinks):
                if Path(base) == hidden:
                    continue
                yield base, dirs, files
            reported.append(onerror is not None)
            if onerror is not None:
                onerror(PermissionError(errno.EACCES, "Permission denied", str(hidden)))

        with mock.patch.object(os, "walk", walk):
            for flags in ((), ("--json",)):
                with self.subTest(flags=flags):
                    self.assert_refused(_wheel_main("--repo", str(self.root), *flags), "Permission denied", "hidden")
            with self.assertRaisesRegex(OSError, "unreadable package directory") as caught:
                wheel.scan_repo(str(self.root))
        self.assertIsInstance(caught.exception.__cause__, PermissionError)
        self.assertEqual(reported, [True, True, True])

    def test_denied_listing_cannot_hide_an_unreachable_module(self) -> None:
        hidden = _make_wheel_repo(self.root, orphan=True)
        code, out, err = _wheel_main("--repo", str(self.root))
        self.assertEqual((code, err), (1, ""), out)
        self.assertIn(f"  UNREACHABLE: {ORPHAN}\n", out)
        with _denied_scandir(hidden):
            for flags in ((), ("--json",)):
                with self.subTest(flags=flags):
                    self.assert_refused(_wheel_main("--repo", str(self.root), *flags), "Permission denied", "hidden")

    def test_denied_package_root_is_refused(self) -> None:
        hidden = _make_wheel_repo(self.root, orphan=False)
        with _denied_scandir(hidden.parent):
            self.assert_refused(_wheel_main("--repo", str(self.root)), "recursion_core")

    def test_revoked_directory_permissions_are_refused_then_recover(self) -> None:
        hidden = _make_wheel_repo(self.root, orphan=True)
        with _revoked_access(hidden):
            with self.assertRaises(PermissionError):
                os.scandir(hidden)
            self.assert_refused(_wheel_main("--repo", str(self.root)), "Permission denied", "hidden")
            if _can_revoke_access():
                # Real permissions also bind in a child process.
                self.assert_refused(_cli("check_wheel_reachability.py", "--repo", str(self.root)), "hidden")
        code, out, _err = _wheel_main("--repo", str(self.root))
        self.assertEqual(code, 1, out)
        self.assertIn(ORPHAN, out)

    def test_valid_repositories_still_pass(self) -> None:
        _make_wheel_repo(self.root, orphan=False)
        for name, repo in (("synthetic", self.root), ("live", ROOT)):
            with self.subTest(repo=name):
                code, out, err = _cli("check_wheel_reachability.py", "--repo", str(repo), "--json")
                self.assertEqual((code, err), (0, ""), out)
                report = json.loads(out)
                self.assertTrue(report["ok"])
                self.assertEqual(report["unreachable"], [])
                self.assertGreaterEqual(report["shipped_count"], len(wheel.DEFAULT_ENTRYPOINTS))


class PublicHygieneFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        _write(self.root, "docs/guide.md", b"# Guide\nSee [Other](other.md).\n")
        _write(self.root, "docs/other.md", b"# Other\n")
        _git(self.root, "init", "-q")
        _git(self.root, "add", "-A")
        # Stage the symlink directly: a Windows checkout may be unable to create one.
        self.link_oid = _git(self.root, "hash-object", "-w", "--stdin", stdin=b"guide.md")
        _git(self.root, "update-index", "--add", "--cacheinfo", f"120000,{self.link_oid},docs/alias.md")
        _git(
            self.root, "-c", "user.name=Tester", "-c", "user.email=tester@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", "seed",
        )

    def check(self, rev: str, *flags: str, path: str = "docs/guide.md") -> tuple[int, str, str]:
        return _cli("check_public_hygiene.py", "--root", str(self.root), "--rev", rev, "--paths", path, *flags)

    def assert_refused(self, rev: str, *needles: str) -> None:
        """Both output modes exit 2 with a one-line error and no traceback."""
        code, out, err = self.check(rev)
        self.assertNotIn("Traceback", out + err)
        self.assertEqual(code, 2, f"stdout={out}\nstderr={err}")
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("ERROR: "), err)
        for needle in needles:
            self.assertIn(needle, err)

        code, out, err = self.check(rev, "--json")
        self.assertNotIn("Traceback", out + err)
        self.assertEqual(code, 2, f"stdout={out}\nstderr={err}")
        report = json.loads(out)
        self.assertIs(report["ok"], False)
        self.assertEqual((report["checked_count"], report["violations"]), (0, []))
        self.assertEqual(report["rev"], rev)
        self.assertEqual(err, f"ERROR: {report['error']}\n")

    def object_path(self, oid: str) -> Path:
        path = self.root / ".git" / "objects" / oid[:2] / oid[2:]
        os.chmod(path, 0o600)
        return path

    def test_missing_or_invalid_revision_is_refused(self) -> None:
        blob = _git(self.root, "rev-parse", "HEAD:docs/guide.md")
        for rev in (ABSENT_OID, "f" * 40, ABSENT_OID[:12], "no-such-ref", "HEAD~9", "HEAD:docs/none.md", blob, ""):
            with self.subTest(rev=rev):
                self.assert_refused(rev)

    def test_missing_document_blob_is_refused_not_a_traceback(self) -> None:
        blob = _git(self.root, "rev-parse", "HEAD:docs/guide.md")
        self.object_path(blob).unlink()
        self.assert_refused("HEAD", blob, "docs/guide.md", "missing or unreadable")
        self.assert_refused(_git(self.root, "rev-parse", "HEAD"), blob)
        # An unrelated document in the same damaged repository is still checked.
        code, out, err = self.check("HEAD", path="docs/other.md")
        self.assertEqual((code, err), (0, ""), out)

    def test_corrupt_document_blob_is_refused_not_a_traceback(self) -> None:
        blob = _git(self.root, "rev-parse", "HEAD:docs/guide.md")
        path = self.object_path(blob)
        intact = path.read_bytes()
        for label, data in (("empty", b""), ("truncated", intact[:8])):
            with self.subTest(damage=label):
                path.write_bytes(data)
                self.assert_refused("HEAD")
        path.write_bytes(intact)
        self.assertEqual(self.check("HEAD")[0], 0)

    def test_missing_symlink_blob_is_refused_not_a_traceback(self) -> None:
        self.object_path(self.link_oid).unlink()
        self.assert_refused("HEAD", self.link_oid, "docs/alias.md")

    def test_missing_tree_object_is_refused(self) -> None:
        self.object_path(_git(self.root, "rev-parse", "HEAD:docs")).unlink()
        self.assert_refused("HEAD")

    def test_batch_reader_accepts_only_complete_blob_headers(self) -> None:
        first, second = "a" * 40, "b" * 40
        pairs = [("one.md", first), ("two.md", second)]
        good = f"{first} blob 0\n\n".encode("ascii")
        tricky = f"{second} missing\n".encode("ascii")

        def read(batch: bytes) -> object:
            with mock.patch.object(hygiene, "_run_git", return_value=batch):
                try:
                    return hygiene._read_commit_blobs(self.root, pairs)
                except Exception as exc:  # The assertions below pin the exact type.
                    return exc

        # Bodies may be empty or look like a "missing" reply.
        body = f"{second} blob {len(tricky)}\n".encode("ascii") + tricky + b"\n"
        self.assertEqual(read(good + body), {"one.md": b"", "two.md": tricky})
        for label, reply in (
            ("missing", tricky),
            ("wrong type", f"{second} tree 0\n\n".encode("ascii")),
            ("bad size", f"{second} blob x\n\n".encode("ascii")),
            ("no newline", f"{second} blob 0".encode("ascii")),
            ("no reply", b""),
        ):
            with self.subTest(reply=label):
                result = read(good + reply)
                self.assertIsInstance(result, hygiene.GitError)
                self.assertIn(second, str(result))
                self.assertIn("two.md", str(result))

    def test_valid_revisions_still_pass_and_violations_still_exit_one(self) -> None:
        head = _git(self.root, "rev-parse", "HEAD")
        for rev in ("HEAD", head, head[:12]):
            for path in ("docs/guide.md", "docs/alias.md"):
                with self.subTest(rev=rev, path=path):
                    code, out, err = self.check(rev, "--json", path=path)
                    self.assertEqual((code, err), (0, ""), out)
                    report = json.loads(out)
                    self.assertEqual((report["rev"], report["checked_paths"]), (head, ["docs/guide.md"]))
        code, out, err = self.check("HEAD", path="docs/absent.md")
        self.assertEqual((code, err), (1, ""), out)
        self.assertIn("[missing_file]", out)

    def test_live_repository_passes_at_head(self) -> None:
        code, out, err = _cli("check_public_hygiene.py", "--rev", "HEAD")
        self.assertEqual((code, err), (0, ""), out)
        self.assertTrue(out.startswith("PASS: "), out)


class InventoryTests(unittest.TestCase):
    def test_ci_gate_runs_this_file(self) -> None:
        self.assertIn(f"tools/{Path(__file__).name}", ci_gate.assert_tests_accounted())


if __name__ == "__main__":
    unittest.main()
