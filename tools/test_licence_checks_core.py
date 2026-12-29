#!/usr/bin/env python3
"""Core, git, file-limit, notice, contributing, holder, and release tests for licence_checks."""
from __future__ import annotations

import ast
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parent
RELEASE_DIR = TOOLS_DIR / "release"


def _load_licence_checks():
    spec = importlib.util.spec_from_file_location("licence_checks_core_sut", RELEASE_DIR / "licence_checks.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["licence_checks_core_sut"] = mod
    spec.loader.exec_module(mod)
    return mod


lc = _load_licence_checks()


class LicenceTests(unittest.TestCase):
    """The committed files hold every rule."""

    def test_license_is_the_apache_2_0_text_unmodified(self) -> None:
        self.assertEqual(lc.license_problems(lc.ROOT), [])

    def test_notice_names_the_configured_holder(self) -> None:
        self.assertEqual(lc.notice_problems(lc.ROOT), [])

    def test_notice_holds_the_configured_holder_line(self) -> None:
        self.assertEqual(lc.NOTICE_TEXT.splitlines()[1], lc.COPYRIGHT)
        self.assertEqual(lc._text((lc.ROOT / "NOTICE").read_bytes()).splitlines()[1:2], [lc.COPYRIGHT])

    def test_the_committed_files_state_the_one_holder(self) -> None:
        self.assertEqual(lc.holder_problems(lc.ROOT), [])

    def test_the_copyright_line_is_written_in_one_place(self) -> None:
        tree = ast.parse(Path(lc.__file__).read_text(encoding="utf-8"))
        holding = [
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and lc.HOLDER in node.value
        ]
        assigned = [
            node.value.lineno
            for node in tree.body
            if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["COPYRIGHT"]
        ]
        self.assertEqual(len(assigned), 1, "COPYRIGHT is not assigned once at the top of the file")
        self.assertEqual(holding, assigned)
        for helper in ("_licence_html.py", "_licence_markdown.py", "_licence_holders.py"):
            self.assertNotIn(lc.HOLDER, (RELEASE_DIR / helper).read_text(encoding="utf-8"))

    def test_contributing_states_the_sign_off_rule(self) -> None:
        self.assertEqual(lc.contributing_problems(lc.ROOT), [])

    def test_security_policy_has_only_configured_contact(self) -> None:
        self.assertEqual(lc.security_problems(lc.ROOT), [])


class BrokenRuleCoreTests(unittest.TestCase):
    """Each core rule broken in a scratch copy of the four files must be named without crashing."""

    EMAIL_PROBLEM = "SECURITY.md holds an e-mail address that is not its contact (CONTACT)"
    CONTACT_PROBLEM = "SECURITY.md's contact (CONTACT) is not an address a reporter can write to"

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="licence-checks-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / "tree"
        self.root.mkdir()
        unusable = [
            rel for rel in lc.FILES
            if not (lc.ROOT / rel).is_file() or (lc.ROOT / rel).stat().st_size > lc.SIZE_LIMIT
        ]
        if unusable:
            self.skipTest(f"missing or oversized in the repository: {unusable}")
        for rel in lc.FILES:
            (self.root / rel).write_bytes((lc.ROOT / rel).read_bytes().replace(b"\r\n", b"\n"))

    def released(self, root: Path | str | None = None) -> list[str]:
        try:
            return lc.release_problems(root or self.root)
        except Exception as exc:  # noqa: BLE001
            return [f"the checks crashed: {exc!r}"]

    def found(self, root: Path | str | None = None) -> list[str]:
        try:
            return lc.problems(root or self.root)
        except Exception as exc:  # noqa: BLE001
            return [f"the checks crashed: {exc!r}"]

    def assertNamed(self, pattern: str, root: Path | None = None) -> None:
        found = self.found(root)
        self.assertTrue(any(re.search(pattern, p) for p in found), f"no problem matches {pattern!r}: {found}")

    def edit(self, rel: str, old: str, new: str) -> None:
        path = self.root / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")

    def wrap(self, rel: str, before: str, after: str = "") -> None:
        path = self.root / rel
        path.write_text(before + path.read_text(encoding="utf-8") + after, encoding="utf-8", newline="\n")

    def git(self, root: Path, *args: str) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is not installed")
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        subprocess.run(
            ["git", "-c", "core.autocrlf=false", "-c", "core.safecrlf=false", "-C", str(root), *args],
            check=True, capture_output=True, env=env, timeout=60,
        )

    def crlf(self, rel: str) -> None:
        path = self.root / rel
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))

    @staticmethod
    def other(value: str, allowed: str | None = None) -> str:
        target = lc.CONTACT if allowed is None else allowed
        return value if value != target else value[:1] + "x" + value[1:]

    def test_the_scratch_copy_holds(self) -> None:
        self.assertEqual(self.found(), [])
        self.assertEqual(self.found(str(self.root)), [])

    def test_assert_named_fails_where_nothing_is_named(self) -> None:
        with self.assertRaises(AssertionError):
            self.assertNamed(r"^LICENSE is not the published")

    def test_a_crash_is_reported_as_a_name(self) -> None:
        def crash(_root: Path) -> list[str]:
            raise RuntimeError("planted")

        with mock.patch.object(lc, "license_problems", crash):
            found = self.found()
        self.assertEqual(found, ["the checks crashed: RuntimeError('planted')"])

    def test_git_is_skipped_where_it_is_not_installed(self) -> None:
        with mock.patch.object(shutil, "which", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                self.git(self.root, "status")

    def test_a_missing_or_oversized_file_is_named(self) -> None:
        for rel in lc.FILES:
            with self.subTest(rel=rel):
                data = (self.root / rel).read_bytes()
                (self.root / rel).unlink()
                self.assertNamed(rf"^{re.escape(rel)} is missing$")
                (self.root / rel).mkdir()
                self.assertNamed(rf"^{re.escape(rel)} is missing$")
                (self.root / rel).rmdir()
                (self.root / rel).write_bytes(data * 3)
                with mock.patch.object(lc, "SIZE_LIMIT", len(data) * 2):
                    self.assertNamed(rf"^{re.escape(rel)} is larger than {len(data) * 2} bytes")
                (self.root / rel).write_bytes(data)

    def test_a_file_at_the_size_limit_is_read_and_a_larger_one_is_not(self) -> None:
        reads: list[str] = []
        opener = lc._nofollow_read_opener

        def spy_opener(path: str, flags: int) -> int:
            reads.append(Path(path).name)
            return opener(path, flags)

        for rel in lc.FILES:
            size = (self.root / rel).stat().st_size
            with self.subTest(rel=rel), mock.patch.object(lc, "_nofollow_read_opener", spy_opener):
                reads.clear()
                with mock.patch.object(lc, "SIZE_LIMIT", size):
                    self.assertEqual([p for p in self.found() if p.startswith(f"{rel} is larger")], [])
                self.assertIn(rel, reads)
                reads.clear()
                with mock.patch.object(lc, "SIZE_LIMIT", size - 1):
                    self.assertNamed(rf"^{re.escape(rel)} is larger than {size - 1} bytes")
                self.assertNotIn(rel, reads)

    def blob_reads(self, limit: int) -> tuple[list[str], list[str]]:
        """Problems found with SIZE_LIMIT at `limit`, and blob refs sent as `contents <ref>` to git."""
        fetched: list[str] = []
        orig_popen = subprocess.Popen

        class SpyStdin:
            def __init__(self, inner) -> None:
                self._inner = inner

            def write(self, data: bytes) -> int:
                for line in data.decode("utf-8", errors="replace").splitlines():
                    if line.startswith("contents "):
                        fetched.append(line.split(" ", 1)[1].strip())
                return self._inner.write(data)

            def __getattr__(self, name: str):
                return getattr(self._inner, name)

        def spy_popen(*args, **kwargs):
            proc = orig_popen(*args, **kwargs)
            if proc.stdin is not None:
                proc.stdin = SpyStdin(proc.stdin)
            return proc

        with mock.patch.object(lc.subprocess, "Popen", spy_popen), mock.patch.object(lc, "SIZE_LIMIT", limit):
            found = self.found()
        return found, fetched

    def test_a_blob_at_the_size_limit_is_read_and_a_larger_one_is_not(self) -> None:
        good = (self.root / "LICENSE").read_bytes()
        self.git(self.root, "init", "-q")
        (self.root / "LICENSE").write_bytes(good * 3)
        self.git(self.root, "add", "LICENSE")
        (self.root / "LICENSE").write_bytes(good)
        found, blobs = self.blob_reads(len(good) * 3)
        self.assertIn("LICENSE in the index is not the published Apache License 2.0 text, byte for byte", found)
        self.assertIn(":LICENSE", blobs)
        found, blobs = self.blob_reads(len(good) * 3 - 1)
        self.assertIn(f"LICENSE in the index is larger than {len(good) * 3 - 1} bytes, which no licence file is", found)
        self.assertNotIn(":LICENSE", blobs)

    def test_an_oversized_license_in_head(self) -> None:
        good = (self.root / "LICENSE").read_bytes()
        self.git(self.root, "init", "-q")
        (self.root / "LICENSE").write_bytes(good * 3)
        self.git(self.root, "add", "LICENSE")
        self.git(
            self.root, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", "t",
        )
        (self.root / "LICENSE").write_bytes(good)
        self.git(self.root, "add", "LICENSE")
        found, blobs = self.blob_reads(len(good) * 2)
        self.assertEqual(
            [p for p in found if p.startswith("LICENSE")],
            [f"LICENSE in HEAD is larger than {len(good) * 2} bytes, which no licence file is"],
        )
        self.assertEqual(blobs, [":LICENSE"])

    def test_license_one_byte_changed(self) -> None:
        path = self.root / "LICENSE"
        path.write_bytes(path.read_bytes().replace(b"Apache License", b"Apache Licence", 1))
        self.assertNamed(r"^LICENSE is not the published")

    def test_license_with_crlf_outside_a_checkout(self) -> None:
        self.crlf("LICENSE")
        self.assertNamed(r"^LICENSE is not the published")

    def test_a_windows_checkout_of_the_committed_license_holds(self) -> None:
        self.git(self.root, "init", "-q")
        self.git(self.root, "add", "LICENSE")
        self.crlf("LICENSE")
        self.assertEqual(self.found(), [])
        with mock.patch.dict(os.environ, {"GIT_DIR": str(self.root / "elsewhere")}):
            self.assertEqual(self.found(), [])
        with mock.patch.dict(os.environ, {"PATH": ""}):
            self.assertNamed(r"^LICENSE is not the published")

    def test_a_checkout_where_git_cannot_run_is_read_from_disk(self) -> None:
        self.git(self.root, "init", "-q")
        self.git(self.root, "add", "LICENSE")
        with mock.patch.dict(os.environ, {"PATH": ""}):
            self.assertEqual(self.found(), [])

    def test_a_license_committed_with_crlf(self) -> None:
        self.git(self.root, "init", "-q")
        self.crlf("LICENSE")
        self.git(self.root, "add", "LICENSE")
        (self.root / "LICENSE").write_bytes((self.root / "LICENSE").read_bytes().replace(b"\r\n", b"\n"))
        self.assertNamed(r"^LICENSE in the index is not")

    def test_a_good_license_staged_over_a_bad_one_in_head(self) -> None:
        good = (self.root / "LICENSE").read_bytes()
        self.git(self.root, "init", "-q")
        (self.root / "LICENSE").write_text("not the licence\n", encoding="utf-8")
        self.git(self.root, "add", "LICENSE")
        self.git(
            self.root, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", "t",
        )
        (self.root / "LICENSE").write_bytes(good)
        self.git(self.root, "add", "LICENSE")
        self.assertEqual(
            [p for p in self.found() if p.startswith("LICENSE")],
            ["LICENSE in HEAD is not the published Apache License 2.0 text, byte for byte"],
        )

    def test_an_oversized_license_in_the_index(self) -> None:
        good = (self.root / "LICENSE").read_bytes()
        self.git(self.root, "init", "-q")
        (self.root / "LICENSE").write_bytes(good * 3)
        self.git(self.root, "add", "LICENSE")
        (self.root / "LICENSE").write_bytes(good)
        with mock.patch.object(lc, "SIZE_LIMIT", len(good) * 2):
            self.assertNamed(rf"^LICENSE in the index is larger than {len(good) * 2} bytes")

    def stand_in_git(self, script: str) -> Path:
        if os.name == "nt":
            self.skipTest("the stand-in git is a POSIX shell script")
        self.git(self.root, "init", "-q")
        self.git(self.root, "add", "LICENSE")
        stand_in = Path(tempfile.mkdtemp(prefix="bin-", dir=self.root.parent))
        (stand_in / "git").write_text("#!/bin/sh\n" + script + "\n", encoding="utf-8")
        (stand_in / "git").chmod(0o755)
        return stand_in

    def test_a_git_that_does_not_answer_is_named(self) -> None:
        if os.environ.get("LICENCE_CHECKS_CHILD"):
            self.skipTest("parent runs it")
        stand_in = self.stand_in_git("exec /bin/sleep 5")
        with mock.patch.dict(os.environ, {"PATH": str(stand_in)}), mock.patch.object(lc, "GIT_TIMEOUT", 1):
            self.assertNamed(r"^git did not answer within 1 s, so LICENSE in the index was not read")

    def test_a_git_that_answers_nonsense_is_named(self) -> None:
        for answer in ("not a size", "\u00b2", "7" * 4400):
            with self.subTest(answer=answer[:12]):
                stand_in = self.stand_in_git(f"printf '%s\\n%s\\n' '{answer}' '{answer}'")
                with mock.patch.dict(os.environ, {"PATH": str(stand_in)}):
                    self.assertNamed(r"^git gave no size for LICENSE in the index, so it was not read")

    def test_an_untracked_license_in_a_checkout_is_read_from_disk(self) -> None:
        self.git(self.root, "init", "-q")
        self.assertEqual(self.found(), [])
        self.crlf("LICENSE")
        self.assertNamed(r"^LICENSE is not the published")

    def test_a_tree_inside_another_checkout_is_read_from_disk(self) -> None:
        outer = self.root.parent
        (outer / "LICENSE").write_text("another licence\n", encoding="utf-8")
        self.git(outer, "init", "-q")
        self.git(outer, "add", "LICENSE")
        self.assertEqual(self.found(), [])

    def test_notice_with_a_holder_a_name_or_an_address(self) -> None:
        for old, new, line in (
            (lc.HOLDER, self.other("Jane Doe", lc.HOLDER), 2),
            ("the License is in the file LICENSE.", "Maintained by Jane Doe <jane.doe@example.org>.\n"
                                                    "the License is in the file LICENSE.", 6),
            ("the License is in the file LICENSE.", "Contact: jane.doe@example.org\n"
                                                    "the License is in the file LICENSE.", 6),
            ("A copy of", "Licence text", 5),
            (lc.NOTICE_TEXT, "", 1),
            ("Recursion\n", " Recursion\n", 1),
            ("Recursion\n", "\nRecursion\n", 1),
            ("the License is in the file LICENSE.\n", "the License is in the file LICENSE.\n\n", 7),
        ):
            with self.subTest(new=new):
                saved = (self.root / "NOTICE").read_bytes()
                self.edit("NOTICE", old, new)
                self.assertNamed(rf"^NOTICE is not NOTICE_TEXT \(from line {line}\)")
                (self.root / "NOTICE").write_bytes(saved)

    def test_notice_without_the_holder_line_is_named(self) -> None:
        line, year = lc.COPYRIGHT + "\n", lc.COPYRIGHT.split()[1]
        for new in (
            "", f"Copyright {year}\n", f"{lc.COPYRIGHT}, Jane Doe\n",
            lc.COPYRIGHT.replace(year, str(int(year) - 1)) + "\n",
            lc.COPYRIGHT.replace(lc.HOLDER, lc.HOLDER[0].swapcase() + lc.HOLDER[1:]) + "\n",
            f"{lc.COPYRIGHT} \n",
        ):
            with self.subTest(new=new):
                saved = (self.root / "NOTICE").read_bytes()
                self.edit("NOTICE", line, new)
                self.assertNamed(r"^NOTICE is not NOTICE_TEXT \(from line 2\)")
                (self.root / "NOTICE").write_bytes(saved)

    def test_a_holder_stated_anywhere_is_the_one_copyright_names(self) -> None:
        year = lc.COPYRIGHT.split()[1]
        other = self.other("Jane Doe", lc.HOLDER)
        line_problem = "has a copyright line that is not COPYRIGHT"
        holder_problem = "names a copyright holder that is not HOLDER"
        for rel in lc.FILES:
            for added, named in (
                (f"Copyright {year} {other}", line_problem),
                (f"<!-- Copyright {year} {other} -->", line_problem),
                (f"```text\nCopyright {year} {other}\n```", line_problem),
                (f"{lc.COPYRIGHT}, {other}", line_problem),
                (f"{lc.COPYRIGHT} and {other}", line_problem),
                (lc.COPYRIGHT.replace("Copyright", "copyright"), line_problem),
                (lc.COPYRIGHT.replace(year, str(int(year) + 1)), line_problem),
                (lc.COPYRIGHT.replace(year, f"\u00a9 {year}"), line_problem),
                (lc.COPYRIGHT.replace(year, f"(c) {year}"), line_problem),
                (f"\u00a9 {year} {lc.HOLDER}", line_problem),
                (f"Its copyright holder is {other}.", holder_problem),
                (f"Its Copyright Holder is {lc.HOLDER.upper()}.", holder_problem),
                (f"Its copyright holders are {lc.HOLDER} and\n{other}.", holder_problem),
                (f"<!-- its copyright holder is {other} -->", holder_problem),
            ):
                with self.subTest(rel=rel, added=added):
                    saved = (self.root / rel).read_bytes()
                    self.wrap(rel, "", "\n" + added + "\n")
                    self.assertNamed(rf"^{re.escape(rel)} {named} \(line [0-9]+\)$")
                    (self.root / rel).write_bytes(saved)
        for added in (
            lc.COPYRIGHT, f"<!-- {lc.COPYRIGHT} -->",
            f"Its copyright holder is {lc.HOLDER}.", f"Its copyright\nholders are {lc.HOLDER}.",
        ):
            with self.subTest(added=added):
                saved = (self.root / "SECURITY.md").read_bytes()
                self.wrap("SECURITY.md", "", "\n" + added + "\n")
                self.assertEqual([p for p in self.found() if "copyright" in p], [])
                (self.root / "SECURITY.md").write_bytes(saved)

    def test_notice_that_is_not_utf_8_is_named(self) -> None:
        (self.root / "NOTICE").write_bytes(b"Recursion\n\xff\xfe\n")
        self.assertNamed(r"^NOTICE is not NOTICE_TEXT \(from line 2\)")
        (self.root / "NOTICE").write_bytes(lc.NOTICE_TEXT.encode("utf-8").replace(b"Recursion", b"Recur\xffsion", 1))
        self.assertNamed(r"^NOTICE is not NOTICE_TEXT \(from line 1\)")

    def test_text_files_with_windows_line_endings_hold(self) -> None:
        for rel in ("NOTICE", "CONTRIBUTING.md", "SECURITY.md"):
            self.crlf(rel)
        self.assertEqual(self.found(), [])

    def test_text_files_with_lone_cr_line_endings_hold(self) -> None:
        for rel in ("NOTICE", "CONTRIBUTING.md", "SECURITY.md"):
            path = self.root / rel
            path.write_bytes(path.read_bytes().replace(b"\n", b"\r"))
        self.assertEqual(self.found(), [])
        text = (self.root / "SECURITY.md").read_bytes()
        (self.root / "SECURITY.md").write_bytes(b"~~~\r" + text + b"~~~\r")
        self.assertIn("SECURITY.md has no '## Scope'", self.found())

    def test_the_sign_off_section_is_held_word_for_word(self) -> None:
        for old, new in (
            ("version 1.1\n", "version 1.10\n"),
            (lc.SIGN_OFF_HEADING, lc.SIGN_OFF_HEADING + "\nEvery automated agent or bot must add one.\n"),
            (lc.SIGN_OFF_HEADING, lc.SIGN_OFF_HEADING + "\n"),
            ("are not re-signed.\n", "are not re-signed.\n\n"),
        ):
            with self.subTest(new=new):
                saved = (self.root / "CONTRIBUTING.md").read_bytes()
                self.edit("CONTRIBUTING.md", old, new)
                self.assertNamed(r"^CONTRIBUTING\.md's sign-off section is not SIGN_OFF")
                (self.root / "CONTRIBUTING.md").write_bytes(saved)

    def test_one_sign_off_section(self) -> None:
        for old, new in (
            (lc.SIGN_OFF_HEADING, "## Sign off\n"),
            (lc.SIGN_OFF_HEADING, lc.SIGN_OFF_HEADING + lc.SIGN_OFF + lc.SIGN_OFF_HEADING),
        ):
            with self.subTest(new=new[:40]):
                saved = (self.root / "CONTRIBUTING.md").read_bytes()
                self.edit("CONTRIBUTING.md", old, new)
                self.assertNamed(r"^CONTRIBUTING\.md does not have exactly one sign-off section")
                (self.root / "CONTRIBUTING.md").write_bytes(saved)

    def test_contributing_code_sample_is_not_signoff_section(self) -> None:
        self.wrap("CONTRIBUTING.md", "````\n", "````\n")
        self.assertNamed(r"^CONTRIBUTING\.md's sign-off heading is not a line of its own outside comments and fences")

    def test_a_sign_off_heading_in_a_comment_or_inside_a_line_is_not_the_section(self) -> None:
        for old, new, after in (
            (lc.SIGN_OFF_HEADING, "<!--\n" + lc.SIGN_OFF_HEADING, "-->\n"),
            (lc.SIGN_OFF_HEADING, "Note: " + lc.SIGN_OFF_HEADING, ""),
        ):
            with self.subTest(new=new[:8]):
                saved = (self.root / "CONTRIBUTING.md").read_bytes()
                self.edit("CONTRIBUTING.md", old, new)
                self.wrap("CONTRIBUTING.md", "", after)
                self.assertNamed(r"^CONTRIBUTING\.md's sign-off heading is not a line of its own")
                (self.root / "CONTRIBUTING.md").write_bytes(saved)

    def test_a_file_that_cannot_be_read_is_named(self) -> None:
        opener = lc._nofollow_read_opener
        for rel in lc.FILES:
            def refuse(path: str, flags: int, rel: str = rel) -> int:
                if Path(path).name == rel:
                    raise PermissionError(13, "Permission denied", str(path))
                return opener(path, flags)

            with self.subTest(rel=rel), mock.patch.object(lc, "_nofollow_read_opener", refuse):
                self.assertNamed(rf"^{re.escape(rel)} cannot be read \(PermissionError\)$")

    def test_a_file_that_grows_after_its_size_is_taken_is_named_not_read_whole(self) -> None:
        real_lstat, real_open = os.lstat, open
        sizes: list[int] = []

        class Counted:
            def __init__(self, handle: object) -> None:
                self.handle = handle

            def __enter__(self) -> "Counted":
                return self

            def __exit__(self, *exc: object) -> None:
                self.handle.close()

            def fileno(self) -> int:
                return self.handle.fileno()

            def read(self, size: int = -1) -> bytes:
                sizes.append(size)
                return self.handle.read(size)

        def counted(path: object, *args: object, **kwargs: object) -> Counted:
            return Counted(real_open(path, *args, **kwargs))

        for rel in lc.FILES:
            data = (self.root / rel).read_bytes()

            def stale(path: object, *args: object, rel: str = rel, size: int = len(data),
                      **kwargs: object) -> os.stat_result:
                result = real_lstat(path, *args, **kwargs)
                return os.stat_result((*result[:6], size, *result[7:10])) if Path(path).name == rel else result

            with self.subTest(rel=rel), mock.patch.object(lc, "SIZE_LIMIT", len(data) * 2):
                (self.root / rel).write_bytes(data * 3)
                sizes.clear()
                with mock.patch.object(lc.os, "lstat", stale), mock.patch.object(lc, "open", counted, create=True):
                    self.assertNamed(rf"^{re.escape(rel)} is larger than {len(data) * 2} bytes")
                self.assertTrue(sizes and all(0 <= size <= len(data) * 2 + 1 for size in sizes), sizes)
                (self.root / rel).write_bytes(data)

    def test_the_release_check_refuses_a_contact_no_one_can_write_to(self) -> None:
        for value, reserved in (
            ("<role mailbox address: to be filled in before the first release>", frozenset()),
            ("", frozenset()), ("security", frozenset()), ("security@", frozenset()),
            ("@example.invalid", frozenset()), ("security@invalid", frozenset()),
            ("security@example..invalid", frozenset()), ("security@.example.invalid", frozenset()),
            ("security@[192.0.2.1]", frozenset()), (" security@example.invalid", frozenset()),
            ("Security <security@example.invalid>", frozenset()),
            ("security@example.invalid, triage@example.invalid", frozenset()),
            ("security@example.invalid", None), ("security@mail.example.com", None),
            ("security@EXAMPLE.ORG", None), ("security@example.net", None),
            ("security@localhost", None), ("security@host.test", None), ("security@lab.example", None),
        ):
            with self.subTest(contact=value), mock.patch.object(lc, "CONTACT", value):
                if reserved is not None:
                    with mock.patch.object(lc, "RESERVED_DOMAINS", reserved):
                        named = self.released()
                else:
                    named = self.released()
                self.assertTrue(any(p.startswith(self.CONTACT_PROBLEM) for p in named), named)

    def test_the_release_check_takes_a_named_contact_and_needs_its_sentence(self) -> None:
        current = lc.CONTACT
        for named in ("security@example.invalid", '"audit desk"@example.invalid', "security@mail.example.invalid"):
            with self.subTest(contact=named), mock.patch.object(lc, "CONTACT", named), \
                    mock.patch.object(lc, "RESERVED_DOMAINS", frozenset()):
                saved = (self.root / "SECURITY.md").read_bytes()
                self.edit("SECURITY.md", current, named)
                self.assertEqual(self.released(), [])
                self.edit("SECURITY.md", f"Report it privately to {named}.", "")
                self.assertIn(f"SECURITY.md does not say {f'Report it privately to {named}.'!r}", self.released())
                (self.root / "SECURITY.md").write_bytes(saved)


if __name__ == "__main__":
    unittest.main()
