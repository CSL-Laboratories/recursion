"""Bounds and fail-closed contracts for the hygiene, pin, reachability, release and beta packaging gates.

Every test builds its own input in a temporary folder and opens no network connection. Special files are
simulated through os.lstat first, so that each contract holds on every platform and for every user.
"""
from __future__ import annotations

import contextlib
import functools
import gzip
import hashlib
import importlib.util
import io
import json
import os
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
for entry in (str(ROOT), str(TOOLS)):
    if entry not in sys.path:
        sys.path.insert(0, entry)

import check_beta_packaging as beta
import check_beta_wheel_matrix as matrix
import check_product_pin as pin_check
import check_public_hygiene as hygiene
import check_release_commit as guard
import check_wheel_reachability as reach
from tools import ci_gate

SHA = "a" * 40
DEEP = 200_000
CONFIG = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
STEM = beta._stem(CONFIG["project"])
INFO = STEM + ".dist-info"
IDENTITY = {
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
    "GIT_AUTHOR_NAME": "Made Up", "GIT_AUTHOR_EMAIL": "made-up@example.invalid",
    "GIT_COMMITTER_NAME": "Made Up", "GIT_COMMITTER_EMAIL": "made-up@example.invalid",
}


class Spoof(str):
    """A string that claims to equal everything and cleans itself into another name."""

    __hash__ = str.__hash__

    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False

    def strip(self, *args):
        return "clean.md"


def write(root: Path, files: dict[str, bytes]) -> Path:
    for rel, data in files.items():
        path = root.joinpath(*rel.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root


def captured(function, *args, encoding: str = "ascii") -> tuple[int, str, str]:
    """Run a gate's main with consoles that can encode ENCODING only, as a legacy Windows console does."""
    streams = [io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors="strict", newline="\n") for _ in range(2)]
    with contextlib.redirect_stdout(streams[0]), contextlib.redirect_stderr(streams[1]):
        code = function(*args)
    for stream in streams:
        stream.flush()
    return code, *(stream.buffer.getvalue().decode(encoding) for stream in streams)


def pretend(target: Path, kind: int):
    """Make os.lstat report TARGET as a file of type KIND."""
    real, wanted = os.lstat, os.path.normcase(os.path.abspath(target))
    # Without the tag, Windows code would take the file for a reparse point rather than for KIND.
    extra = {"st_reparse_tag": 0} if os.name == "nt" else {}
    fake = os.stat_result((kind | 0o644, 0, 0, 1, 0, 0, 0, 0, 0, 0), extra)

    def lstat(path, *args, **kwargs):
        if isinstance(path, int) or os.path.normcase(os.path.abspath(path)) != wanted:
            return real(path, *args, **kwargs)
        return fake

    return mock.patch.object(os, "lstat", lstat)


def link_folder(target: Path, link: Path) -> None:
    """A folder link that needs no privilege: a symlink on POSIX, a junction on Windows."""
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


class GateCase(unittest.TestCase):
    def setUp(self) -> None:
        clean = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
        self.enterContext(mock.patch.dict(os.environ, {**clean, **IDENTITY}, clear=True))
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gate-bounds-"))).resolve()

    def folder(self) -> Path:
        return Path(tempfile.mkdtemp(dir=self.tmp))

    def git(self, cwd: Path, *args: str, data: bytes | None = None) -> str:
        done = subprocess.run(["git", "-c", "core.autocrlf=false", *args], cwd=cwd, input=data,
                              capture_output=True, check=True, timeout=60)
        return done.stdout.decode("utf-8").strip()

    def repository(self, files: dict[str, bytes]) -> Path:
        repo = write(self.folder(), files)
        self.git(repo, "init", "-q", "-b", "master")
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "--allow-empty", "-m", "made-up commit")
        return repo


class PublicHygieneTests(GateCase):
    def codes(self, root: Path, *paths: str, rev: str | None = None) -> list[str]:
        return [item["code"] for item in hygiene.run_check(root, list(paths), rev=rev)["violations"]]

    def test_replace_ref_cannot_hide_the_committed_bytes(self) -> None:
        repo = self.repository({"a.md": b"# Dirty   \n"})
        clean = self.git(repo, "hash-object", "-w", "--stdin", data=b"# Clean\n")
        self.git(repo, "replace", self.git(repo, "rev-parse", "HEAD:a.md"), clean)
        self.assertEqual(self.codes(repo, "a.md", rev="HEAD"), ["trailing_whitespace"])

    def test_revision_with_nul_is_a_refusal(self) -> None:
        repo = self.repository({"a.md": b"# A\n"})
        code, out, err = captured(hygiene.main, ["--root", str(repo), "--rev", "HEAD\0", "--paths", "a.md", "--json"])
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(out)["ok"])
        self.assertTrue(err.startswith("ERROR: "), err)

    def test_an_empty_request_does_not_pass(self) -> None:
        report = hygiene.run_check(self.tmp, [])
        self.assertFalse(report["ok"])
        self.assertEqual(report["checked_count"], 0)

    def test_string_subclass_cannot_redirect_the_check(self) -> None:
        write(self.tmp, {"clean.md": b"# Clean\n", "dirty.md": b"# Dirty   \n"})
        report = hygiene.run_check(self.tmp, [Spoof("dirty.md")])
        self.assertEqual([item["code"] for item in report["violations"]], ["path_escape"])
        self.assertEqual(report["checked_paths"], [])

    def test_special_files_are_neither_documents_nor_link_targets(self) -> None:
        write(self.tmp, {"pipe.md": b"# Pipe\n", "doc.md": b"[Pipe](pipe.md)\n"})
        self.assertEqual(self.codes(self.tmp, "doc.md", "pipe.md"), [])
        for kind in (stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFBLK):
            with self.subTest(kind=kind), pretend(self.tmp / "pipe.md", kind):
                self.assertEqual(self.codes(self.tmp, "pipe.md"), ["missing_file"])
                self.assertEqual(self.codes(self.tmp, "doc.md"), ["broken_link"])
        if hasattr(os, "mkfifo"):
            os.unlink(self.tmp / "pipe.md")
            os.mkfifo(self.tmp / "pipe.md")
            self.assertEqual(self.codes(self.tmp, "doc.md", "pipe.md"), ["broken_link", "missing_file"])

    def test_report_survives_a_legacy_console_and_forged_control_bytes(self) -> None:
        write(self.tmp, {"doc.md": "[x](\u4e2d.md) [y](<z\x1b[2K.md>)\n".encode("utf-8")})
        code, out, err = captured(hygiene.main, ["--root", str(self.tmp), "--paths", "doc.md"])
        self.assertEqual((code, err), (1, ""))
        self.assertIn("unresolved link target: \\u4e2d.md", out)
        self.assertIn("z\\x1b[2K.md", out)
        self.assertNotIn("\x1b", out)

    def test_other_spellings_of_local_paths_are_found(self) -> None:
        users, home = "Us" + "ers", "ho" + "me"
        for text in (f"C:\\\\{users}\\\\demo\\\\repo", f"/mnt/c/{users}/demo/repo", f"/c/{users}/demo/repo",
                     f"file://localhost/{home}/demo/repo", "wsl --distribution Ubuntu",
                     f"\\\\wsl$\\Ubuntu\\{home}\\demo", f"\\\\wsl.localhost\\Ubuntu\\{home}\\demo"):
            with self.subTest(text=text):
                found = hygiene.check_document_bytes("note.txt", f"See {text} here.\n".encode("ascii"), self.tmp)
                self.assertEqual([item.code for item in found], ["local_host_path"])

    def test_ordinary_paths_are_still_clean(self) -> None:
        text = b"GET /api/users/ and /v1/c/users/ and a/c/Users/x, the wsl -l list, https://example.invalid/home/\n"
        self.assertEqual(hygiene.check_document_bytes("note.txt", text, self.tmp), [])

    def test_definition_behind_a_tab_indent_is_checked(self) -> None:
        # Both reference CommonMark parsers resolve [r] in each of these documents.
        for text, line in (("> \t[r]: gone.md\n>\n> [r]\n", 1), ("[a]: ok.md\n\t[r]: gone.md\n\n[r]\n", 2),
                           ("[a]: ok.md\n      [r]: gone.md\n\n[r]\n", 2)):
            with self.subTest(text=text):
                self.assertIn((line, "gone.md"), hygiene._iter_markdown_links(text))

    def test_list_after_a_quoted_paragraph_is_a_new_block(self) -> None:
        for text, want in (("> quoted\n2) [r]: gone.md\n\n[r]\n", [(2, "gone.md")]),
                           ("- > quoted\n  7. [r]: gone.md\n\n[r]\n", [(2, "gone.md")]),
                           ("> quoted\n2. ~~~\n   [no](code.md)\n   ~~~\n[yes](gone.md)\n", [(5, "gone.md")])):
            with self.subTest(text=text):
                self.assertEqual(hygiene._iter_markdown_links(text), want)
        # The limit still holds where the paragraph itself is interrupted.
        self.assertEqual(hygiene._iter_markdown_links("plain\n2) [r]: gone.md\n"), [])


class ProductPinTests(GateCase):
    def setUp(self) -> None:
        super().setUp()
        self.body = b"# Product\n"
        self.vault = self.repository({"PRODUCT.md": self.body})
        self.pin = {
            "format": pin_check.FORMAT, "status": "pinned", "repository": pin_check.REPOSITORY,
            "path": "PRODUCT.md", "commit": self.git(self.vault, "rev-parse", "HEAD"),
            "sha256": hashlib.sha256(self.body).hexdigest(), "claim": "made-up", "limitations": "made-up",
        }

    def main(self, text: str) -> tuple[int, str]:
        path = self.tmp / "pin.json"
        path.write_bytes(text.encode("utf-8"))
        code, out, err = captured(pin_check.main, ["--pin", str(path)])
        self.assertEqual(err, "")
        return code, out

    def test_ambiguous_or_unbounded_json_is_refused(self) -> None:
        good = json.dumps(self.pin)
        self.assertEqual(self.main(good), (0, "PASS: product pin is pinned\n"))
        for label, text, words in (
            ("repeated key", good[:-1] + ', "status": "pinned"}', "repeats a key"),
            ("deep nesting", '{"claim": ' + "[" * DEEP + "]" * DEEP + "}", "nested too deeply"),
            ("NaN", good[:-1] + ', "claim": NaN}', "not a finite JSON number"),
            ("overflow", good[:-1] + ', "claim": 1e999}', "not a finite JSON number"),
            ("size", good + " " * (1 << 20), "larger than"),
        ):
            with self.subTest(label=label):
                code, out = self.main(text)
                self.assertEqual(code, 1)
                self.assertIn(words, out)
                self.assertEqual(out.count("\n"), 1)

    def test_a_key_cannot_break_or_forge_the_output(self) -> None:
        for key, shown in (("\u4e2d", "\\u4e2d"), ("x\nPASS: product pin is pinned", "x\\nPASS")):
            with self.subTest(key=ascii(key)):
                code, out = self.main(json.dumps({**self.pin, key: 1}, ensure_ascii=False))
                self.assertEqual((code, out.count("\n")), (1, 1))
                self.assertIn("FAIL: unknown keys: " + shown, out)

    def test_only_a_regular_file_is_read(self) -> None:
        path = self.tmp / "pin.json"
        path.write_text(json.dumps(self.pin), encoding="utf-8")
        for kind in (stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR):
            with self.subTest(kind=kind), pretend(path, kind):
                code, out, _err = captured(pin_check.main, ["--pin", str(path)])
                self.assertEqual(code, 1)
                self.assertIn("not a regular file", out)

    def test_subclasses_cannot_claim_to_match(self) -> None:
        self.assertEqual(pin_check.errors(self.pin), [])
        for key in ("format", "repository", "status", "path", "commit", "sha256", "claim", "limitations"):
            with self.subTest(key=key):
                self.assertTrue(pin_check.errors({**self.pin, key: Spoof(self.pin[key])}))

        class Pin(dict):
            pass

        self.assertEqual(pin_check.errors(Pin(self.pin)), ["pin must be a JSON object"])
        self.assertEqual(pin_check.errors({**self.pin, 1: "x", "y": "z"}), ["pin keys must be strings"])

    def test_vault_bytes_are_the_committed_bytes_of_that_vault(self) -> None:
        other = self.repository({"PRODUCT.md": b"# Other\n"})
        with mock.patch.dict(os.environ, GIT_DIR=str(self.vault / ".git")):
            self.assertTrue(pin_check.vault_errors(self.pin, other)[0].startswith("cannot read"))
            self.assertEqual(pin_check.vault_errors(self.pin, self.vault), [])
        forged = self.git(self.vault, "hash-object", "-w", "--stdin", data=b"# Forged\n")
        self.git(self.vault, "replace", self.git(self.vault, "rev-parse", "HEAD:PRODUCT.md"), forged)
        self.assertEqual(pin_check.vault_errors(self.pin, self.vault), [])
        claimed = {**self.pin, "sha256": hashlib.sha256(b"# Forged\n").hexdigest()}
        self.assertTrue(pin_check.vault_errors(claimed, self.vault)[0].startswith("sha256 mismatch"))

    def test_vault_read_never_fetches(self) -> None:
        done = subprocess.CompletedProcess([], 0, self.body, b"")
        with mock.patch.object(pin_check.subprocess, "run", return_value=done) as run:
            self.assertEqual(pin_check.vault_errors(self.pin, self.vault), [])
        self.assertEqual((run.call_args.kwargs.get("env") or {}).get("GIT_NO_LAZY_FETCH"), "1")


class WheelReachabilityTests(GateCase):
    DEAD = "pkg/dead.py"

    def package(self, files: dict[str, bytes] | None = None, toml: bytes | None = None) -> Path:
        toml = toml or b'[tool.uv.build-backend]\nmodule-root = "core"\nmodule-name = "pkg"\nwheel-exclude = ["**/tests"]\n'
        base = {"pyproject.toml": toml, "core/pkg/__init__.py": b"", "core/pkg/entry.py": b""}
        return write(self.folder(), {**base, **(files or {})})

    def scan(self, files: dict[str, bytes]) -> reach.WheelReachabilityReport:
        return reach.scan_repo(str(self.package(files)), ("pkg.entry",))

    def test_imports_that_never_run_do_not_count(self) -> None:
        for source in (
            "if 0:\n    import pkg.dead\n",
            "if '':\n    import pkg.dead\n",
            "import typing as t\nif t.TYPE_CHECKING:\n    import pkg.dead\n",
            "from typing import TYPE_CHECKING as TC\nif TC:\n    import pkg.dead\n",
            "def f():\n    from typing import TYPE_CHECKING as TC\n    if TC: import pkg.dead\n",
            "from typing import TYPE_CHECKING\nif not TYPE_CHECKING:\n    pass\nelse:\n    import pkg.dead\n",
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING and x:\n    import pkg.dead\n",
            "if not (True or x):\n    import pkg.dead\n",
            "if True:\n    pass\nelse:\n    import pkg.dead\n",
            "while False:\n    import pkg.dead\n",
            "from typing import TYPE_CHECKING\nTYPE_CHECKING and import_module('pkg.dead')\n",
            "y = import_module('pkg.dead') if False else None\n",
        ):
            with self.subTest(source=source):
                report = self.scan({"core/pkg/entry.py": source.encode("ascii"), "core/pkg/dead.py": b""})
                self.assertEqual(report.unreachable, (self.DEAD,))

    def test_imports_that_can_run_still_count(self) -> None:
        alias = "from typing import TYPE_CHECKING as TC\n"
        for source in (
            "def helper(): from typing import TYPE_CHECKING as enabled\ndef run(enabled=True):\n    if enabled: import pkg.dead\n",
            alias + "def f(TC=True):\n    if TC: import pkg.dead\n",
            alias + "def f():\n    TC = True\n    if TC: import pkg.dead\n",
            "import typing as t\nasync def f(t):\n    if t.TYPE_CHECKING: import pkg.dead\n",
            "if x or TYPE_CHECKING:\n    import pkg.dead\n",
            "if not TYPE_CHECKING:\n    import pkg.dead\n",
            "if x and not False:\n    import pkg.dead\n",
            "while True:\n    import pkg.dead\n",
            "if settings.TYPE_CHECKING:\n    import pkg.dead\n",
            "x or import_module('pkg.dead')\n",
            "def f():\n    try:\n        pass\n    finally:\n        import pkg.dead\n",
        ):
            with self.subTest(source=source):
                self.assertTrue(self.scan({"core/pkg/entry.py": source.encode("ascii"), "core/pkg/dead.py": b""}).ok)

    def test_a_dotted_file_name_is_not_a_submodule(self) -> None:
        report = self.scan({"core/pkg/entry.py": b"import pkg.a.b\n", "core/pkg/a/__init__.py": b"",
                            "core/pkg/a.b.py": b"X = 1\n"})
        self.assertEqual(report.unreachable, ("pkg/a.b.py",))
        self.assertEqual(reach.path_to_module("pkg/a.b/c.py"), ("", False))
        self.assertEqual(reach.path_to_module("pkg/a/__init__.py"), ("pkg.a", True))

    def test_source_is_decoded_as_the_import_system_decodes_it(self) -> None:
        self.assertEqual(self.scan({"core/pkg/entry.py": b"x = '\xff'\n"}).unparseable, ("pkg/entry.py",))
        for source in (b"\xef\xbb\xbfimport pkg.dead\r\n", b"# coding: latin-1\nx = '\xff'\nimport pkg.dead\n"):
            with self.subTest(source=source):
                self.assertTrue(self.scan({"core/pkg/entry.py": source, "core/pkg/dead.py": b""}).ok)

    def test_long_valid_source_does_not_exhaust_the_stack(self) -> None:
        for source in (b"x = " + b" + ".join([b"1"] * 2000) + b"\nimport pkg.dead\n",
                       b"if a:\n    pass\n" + b"elif b:\n    pass\n" * 600 + b"else:\n    import pkg.dead\n"):
            with self.subTest(source=source[:12]):
                self.assertTrue(self.scan({"core/pkg/entry.py": source, "core/pkg/dead.py": b""}).ok)

    def test_an_unbounded_export_list_is_unparseable_not_a_crash(self) -> None:
        source = b"__all__ = " + b" + ".join([b"['a']"] * 2000) + b"\n"
        self.assertEqual(self.scan({"core/pkg/__init__.py": source}).unparseable, ("pkg/__init__.py",))

    def test_a_linked_folder_cannot_hide_modules(self) -> None:
        for name in ("core/pkg/linked", "core/pkg"):
            with self.subTest(link=name):
                repo = self.package()
                outside = write(self.folder(), {"orphan.py": b"X = 1\n", "__init__.py": b"", "entry.py": b""})
                if name == "core/pkg":
                    (repo / "core/pkg").rename(repo / "moved")
                link_folder(outside, repo / name)
                with self.assertRaisesRegex(OSError, "linked package directory"):
                    reach.scan_repo(str(repo), ("pkg.entry",))

    def test_an_excluded_linked_folder_is_ignored(self) -> None:
        repo = self.package()
        link_folder(write(self.folder(), {"test_x.py": b""}), repo / "core/pkg/tests")
        self.assertTrue(reach.scan_repo(str(repo), ("pkg.entry",)).ok)

    def test_only_regular_source_files_are_opened(self) -> None:
        repo = self.package()
        for kind in (stat.S_IFIFO, stat.S_IFLNK, stat.S_IFCHR):
            with self.subTest(kind=kind), pretend(repo / "core/pkg/entry.py", kind), \
                    self.assertRaisesRegex(OSError, "not a regular file: pkg/entry.py"):
                reach.scan_repo(str(repo), ("pkg.entry",))

    def test_configuration_cannot_leave_the_repository_or_crash_the_gate(self) -> None:
        outside = self.package()
        table = "[tool.uv.build-backend]\n"
        for toml in (
            f'{table}module-root = "../{outside.name}/core"\nmodule-name = "pkg"\n',
            f'{table}module-root = {json.dumps(str(outside / "core"))}\nmodule-name = "pkg"\n',
            f'{table}module-name = "../../{outside.name}/core/pkg"\n',
            f"{table}module-root = 5\n", f"{table}wheel-exclude = 5\n", f"{table}wheel-exclude = [5]\n",
            "[tool]\nuv = 3\n", "x = " + "[" * DEEP,
        ):
            with self.subTest(toml=toml[:70]):
                repo = self.package(toml=toml.encode("utf-8"))
                code, out, err = captured(reach.main, ["--repo", str(repo)])
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("error: ") and err.count("\n") == 1, err)
                self.assertNotIn("FileNotFoundError", err)

    def test_a_file_name_the_console_cannot_encode_is_reported(self) -> None:
        repo = self.package({"core/pkg/\u4e2d.py": b""})
        code, out, err = captured(reach.main, ["--repo", str(repo)])
        self.assertEqual((code, err), (1, ""))
        self.assertIn("  UNREACHABLE: pkg/\\u4e2d.py\n", out)


class Answer(io.BytesIO):
    """An HTTP answer that arrived from URL."""

    status = 200

    def __init__(self, body: bytes, url: str) -> None:
        super().__init__(body)
        self.url = url


class ReleaseCommitTests(GateCase):
    URL = "https://api.example.invalid/x"

    def fetch(self, body: bytes, url: str | None = None) -> object:
        with mock.patch.object(guard.urllib.request, "urlopen", return_value=Answer(body, url or self.URL)):
            return guard.fetch_json(self.URL)

    def test_ambiguous_or_unbounded_answers_are_refused(self) -> None:
        self.assertEqual(self.fetch(b'{"a": 1.5}'), {"a": 1.5})
        for body, words in (
            (b'{"conclusion": "failure", "conclusion": "success"}', "repeats a key"),
            (b'{"id": NaN}', "not a finite number"), (b'{"id": 1e999}', "not a finite number"),
            (b"[" * DEEP + b"]" * DEEP, "nested too deeply"), (b" " * ((32 << 20) + 1) + b"1", "larger than"),
        ):
            with self.subTest(words=words, body=body[:12]), self.assertRaisesRegex(guard.Refused, words):
                self.fetch(body)

    def test_an_answer_from_another_server_is_refused(self) -> None:
        self.assertEqual(self.fetch(b"{}", self.URL + "/renamed"), {})
        for url in (self.URL.replace("https", "http"), "https://other.example.invalid/x"):
            with self.subTest(url=url), self.assertRaisesRegex(guard.Refused, "another server"):
                self.fetch(b"{}", url)

    def test_a_check_run_without_a_text_name_is_refused(self) -> None:
        for name in ([], {}, None, 7):
            with self.subTest(name=name), self.assertRaisesRegex(guard.Refused, "has no name"):
                guard.verify_checks([{"id": 1, "name": name}], SHA)

    def test_replace_ref_cannot_put_a_commit_on_master(self) -> None:
        repo = self.repository({})
        master = self.git(repo, "rev-parse", "HEAD")
        self.git(repo, "update-ref", guard.MASTER, master)
        self.git(repo, "commit", "-q", "--allow-empty", "-m", "off master")
        stray = self.git(repo, "rev-parse", "HEAD")
        self.git(repo, "commit", "-q", "--allow-empty", "-m", "child")
        self.git(repo, "replace", master, self.git(repo, "rev-parse", "HEAD"))
        self.git(repo, "--no-replace-objects", "checkout", "-q", "--detach", stray)
        run = functools.partial(subprocess.run, cwd=repo)
        with self.assertRaisesRegex(guard.Refused, f"commit {stray} is not on master"):
            guard.check_ancestry(run, stray)

    def test_a_revision_cannot_be_an_option(self) -> None:
        run = mock.Mock(return_value=subprocess.CompletedProcess([], 0, SHA + "\n", ""))
        for rev in ("--all", "-h", ""):
            with self.subTest(rev=rev), self.assertRaisesRegex(guard.Refused, "not the name of a commit"):
                guard.commit_of(run, rev)
        run.assert_not_called()

    def main(self, repo: str, runs: list) -> tuple[int, str, str]:
        def run(argv, **kwargs):
            words = " ".join(argv)
            out = "false" if "is-shallow" in words else "" if "merge-base" in words else SHA
            return subprocess.CompletedProcess(argv, 0, out + "\n", "")

        environ = {"GITHUB_SHA": SHA, "GITHUB_REPOSITORY": repo, "GITHUB_API_URL": "https://api.example.invalid"}
        answer = {"total_count": len(runs), "check_runs": runs}
        return captured(lambda: guard.main([], environ=environ, run=run, fetch=lambda url: answer))

    def test_repository_name_cannot_climb_the_api_path(self) -> None:
        for repo in ("../..", "owner/..", "./name"):
            with self.subTest(repo=repo):
                self.assertEqual(self.main(repo, []), (1, "", "release guard: GITHUB_REPOSITORY is not owner/name\n"))

    def test_an_answer_cannot_add_lines_to_the_log(self) -> None:
        bad = {"id": 1, "name": "linux", "app": {"slug": guard.CHECKS_APP}, "head_sha": SHA,
               "status": "queued\n::notice::\u4e2d", "conclusion": None}
        rest = [{**bad, "id": 2 + index, "name": name} for index, name in enumerate(guard.REQUIRED_CHECKS[1:])]
        code, out, err = self.main("owner/name", [bad, *rest])
        self.assertEqual((code, out, err.count("\n")), (1, "", 1))
        self.assertIn("linux is queued\\n::notice::\\u4e2d/None", err)


class PublicReleaseTests(GateCase):
    BRANCH = "refs/heads/public/recursion-v3"

    def release_repo(self, files: dict[str, bytes] | None = None) -> tuple[Path, str]:
        own = {rel: (ROOT / rel).read_bytes().replace(b"\r\n", b"\n")
               for rel in ("tools/public_release.py", "tools/check_public_scope.py")}
        repo = self.repository(own)
        write(repo, {"README.md": b"made-up\n", **(files or {})})
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-m", "made-up reviewed commit")
        return repo, self.git(repo, "rev-parse", "HEAD")

    def program(self, repo: Path, *args: str, **env: str) -> tuple[int, str]:
        done = subprocess.run([sys.executable, "-I", "-B", "tools/public_release.py", *args], cwd=repo,
                              env={**os.environ, **env}, capture_output=True, timeout=120)
        return done.returncode, (done.stdout + done.stderr).decode("utf-8", "replace")

    def branches(self, repo: Path) -> str:
        return self.git(repo, "for-each-ref", self.BRANCH)

    def test_a_missing_temporary_folder_is_a_refusal_that_leaves_no_branch(self) -> None:
        repo, source = self.release_repo()
        code, out = self.program(repo, "prepare", source, "--temp-parent", str(self.tmp / "absent"))
        self.assertNotIn("Traceback", out)
        self.assertEqual(code, 1, out)
        self.assertIn("REFUSED: nothing was kept", out)
        self.assertEqual(self.branches(repo), "")

    def test_an_interrupt_leaves_no_unchecked_release_branch(self) -> None:
        repo, source = self.release_repo()

        class Isolated:
            isolated = 1

            def __getattr__(self, name, flags=sys.flags):
                return getattr(flags, name)

        spec = importlib.util.spec_from_file_location("public_release_bounds", repo / "tools/public_release.py")
        program = importlib.util.module_from_spec(spec)
        with mock.patch.object(sys, "flags", Isolated()), mock.patch.object(sys, "dont_write_bytecode", True):
            spec.loader.exec_module(program)
        for error in (KeyboardInterrupt, SystemExit, MemoryError):
            with self.subTest(error=error.__name__), contextlib.chdir(repo), \
                    contextlib.redirect_stdout(io.StringIO()):
                release = program.Release(program.parser().parse_args(["prepare", source]))
                seen = []

                def stop(commit):
                    seen.append((commit, self.branches(repo) != ""))
                    raise error

                with mock.patch.object(release, "run_scope_gate", stop), self.assertRaises(error):
                    release.prepare()
                self.assertTrue(seen[0][1], "the release branch did not exist yet")
                left = self.branches(repo)
                self.git(repo, "update-ref", "-d", self.BRANCH)
                self.assertEqual(left, "")

    def test_the_secret_scan_reads_files_git_calls_binary(self) -> None:
        key = b"gh" + b"p_" + b"A1" * 12
        repo, source = self.release_repo({"raw.bin": b"\0\n" + key + b"\x1b[2K\n", "attr.txt": key + b"\n",
                                          ".gitattributes": b"attr.txt binary\n"})
        code, out = self.program(repo, "prepare", source)
        self.assertEqual(code, 0, out)
        self.assertIn("secret scan of the release commit: 2 lines have the shape of a key", out)
        self.assertIn(":raw.bin:2:" + key.decode("ascii") + "\\x1b[2K", out)
        self.assertNotIn("\x1b", out)

    def test_inherited_git_variables_cannot_name_another_repository(self) -> None:
        here, _source = self.release_repo()
        other, foreign = self.release_repo({"other.txt": b"made-up other\n"})
        code, out = self.program(here, "prepare", foreign, GIT_DIR=str(other / ".git"))
        self.assertEqual(code, 1, out)
        self.assertIn("REFUSED: nothing was made", out)
        self.assertEqual((self.branches(here), self.branches(other)), ("", ""))

    def test_an_absurd_confirmation_length_is_a_usage_error(self) -> None:
        repo, source = self.release_repo()
        self.assertEqual(self.program(repo, "prepare", source)[0], 0)
        for length in ("99999999999", "65", "0"):
            with self.subTest(length=length):
                code, out = self.program(repo, "check", source, "--confirm", "a" * 12, "--confirm-length", length)
                self.assertNotIn("Traceback", out)
                self.assertEqual(code, 2, out)
                self.assertIn("is not a count of characters", out)


def sparse_tar(name: str, real_size: int) -> bytes:
    """An old GNU sparse member that stores one byte and unpacks to REAL_SIZE bytes."""
    member = tarfile.TarInfo(name)
    member.type, member.size = tarfile.GNUTYPE_SPARSE, 1
    head = bytearray(member.tobuf(tarfile.GNU_FORMAT))
    for at, value in ((386, 0), (398, 1), (410, real_size), (422, 0), (483, real_size)):
        head[at:at + 12] = b"%011o\0" % value
    head[148:156] = b" " * 8
    head[148:156] = b"%06o\0 " % sum(head[:512])
    return bytes(head) + b"x".ljust(512, b"\0") + bytes(1024)


class BetaPackagingTests(GateCase):
    def wheel(self, members: dict[str, bytes], method: int = zipfile.ZIP_DEFLATED) -> io.BytesIO:
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", method) as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        return output

    def check_wheel(self, raw: io.BytesIO) -> str:
        with zipfile.ZipFile(raw) as archive:
            return beta._check(beta._check_wheel, archive, ROOT, CONFIG, INFO)["error"]

    def pair(self, wheel: bytes, sdist: bytes):
        archives = beta.Archives("made-up", self.tmp / (STEM + "-py3-none-any.whl"), self.tmp / (STEM + ".tar.gz"))
        archives.wheel.write_bytes(wheel)
        archives.sdist.write_bytes(gzip.compress(sdist, 1))
        return archives

    def test_wheel_members_are_bounded_before_they_are_unpacked(self) -> None:
        bomb = self.wheel({"recursion_core/a.py": bytes((16 << 20) + 1)})
        with mock.patch.object(zipfile.ZipFile, "read", side_effect=AssertionError("unpacked")):
            self.assertIn("oversized wheel member", self.check_wheel(bomb))
        many = self.wheel({f"recursion_core/m{index}.py": b"x = 1\n" for index in range(9)})
        with mock.patch.object(beta, "MAX_ARCHIVE", 50, create=True):
            self.assertIn("oversized wheel", self.check_wheel(many))

    def test_a_damaged_member_with_an_optional_codec_is_a_failed_check(self) -> None:
        for name in ("recursion_core/a.py", INFO + "/METADATA"):
            with self.subTest(name=name):
                raw = bytearray(self.wheel({name: b"x" * 5000}, zipfile.ZIP_LZMA).getvalue())
                start = 30 + len(name) + 9  # past the local header and the codec's own properties
                raw[start:start + 24] = b"\xff" * 24
                if name.startswith("recursion_core/"):
                    self.assertIn("unsupported wheel compression", self.check_wheel(io.BytesIO(raw)))
                else:
                    result = beta._check(beta.metadata_parity, self.pair(bytes(raw), bytes(1024)),
                                         CONFIG["project"], ROOT)
                    self.assertIn("unsupported wheel compression", result["error"])

    def test_sdist_is_bounded_before_it_is_parsed(self) -> None:
        pair = self.pair(self.wheel({INFO + "/METADATA": b"x"}).getvalue(), bytes(1 << 20))
        with mock.patch.object(beta, "MAX_ARCHIVE", 1 << 19, create=True):
            for label, function, args in (
                ("metadata", beta.metadata_parity, (CONFIG["project"], ROOT)),
                ("contents", beta.wheel_contents_and_reachability, (ROOT, CONFIG)),
            ):
                with self.subTest(check=label):
                    self.assertIn("oversized sdist", beta._check(function, pair, *args)["error"])

    def check_sdist(self, raw: bytes) -> str:
        with tarfile.open(fileobj=io.BytesIO(raw)) as source, \
                mock.patch.object(beta, "_expected_source_files", return_value=set()):
            return beta._check(beta._check_sdist, source, ROOT, CONFIG, STEM)["error"]

    def test_sdist_members_are_bounded_and_never_sparse(self) -> None:
        raw = sparse_tar(STEM + "/core/recursion_core/a.py", 4 << 20)
        with tarfile.open(fileobj=io.BytesIO(raw)) as source:
            self.assertEqual([(item.size, item.isfile()) for item in source], [(4 << 20, True)])
        self.assertIn("unsafe sdist member type", self.check_sdist(raw))
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w") as archive:
            member = tarfile.TarInfo(STEM + "/core/recursion_core/a.py")
            member.size = 100
            archive.addfile(member, io.BytesIO(bytes(100)))
        with mock.patch.object(beta, "MAX_MEMBER", 99, create=True):
            self.assertIn("oversized sdist member", self.check_sdist(output.getvalue()))

    def test_escaped_private_paths_and_every_slack_token_are_found(self) -> None:
        escaped = '"C:' + "\\\\" + "Users" + "\\\\" + 'demo"\n'
        with self.assertRaisesRegex(ValueError, "private path"):
            beta._scan("recursion_core/a.py", b"HOME = " + escaped.encode("ascii"))
        for kind in "eors":
            with self.subTest(kind=kind):
                self.assertTrue(beta._has_secret("recursion_core/a.py", "xo" + "x" + kind + "-1"))

    def test_a_deeply_nested_project_file_is_a_usage_error(self) -> None:
        repo = write(self.folder(), {"pyproject.toml": b"x = " + b"[" * DEEP})
        code, out, err = captured(beta.main, ["--repo", str(repo), "--json"])
        self.assertEqual((code, err), (2, ""))
        self.assertFalse(json.loads(out)["ok"])

    def test_report_survives_a_legacy_console(self) -> None:
        report = {"ok": False, "builder": "made-up", "checks": {"one": {"ok": False, "error": "bad \u4e2d"}}}
        with mock.patch.object(beta, "run_checks", return_value=report):
            code, out, _err = captured(beta.main, [])
        self.assertEqual(code, 1)
        self.assertIn("one: FAIL bad \\u4e2d", out)

    def test_a_tuple_subclass_cannot_show_the_network_guard_another_host(self) -> None:
        # The guard's functions are called directly, so no address is ever dialled.
        probe = """
import sys
import _socket
guard = sys.modules["sitecustomize"]
class Address(tuple):
    def __getitem__(self, index): return "127.0.0.1"
    def __len__(self): return 0
    def __bool__(self): return True
def blocked(call, *args):
    try: call(*args)
    except RuntimeError as exc: return str(exc).startswith("blocked outbound")
    return False
far = Address(("example.invalid", 80))
sock = _socket.socket()
print(blocked(guard._audit, "socket.connect", (None, far)), blocked(guard._audit, "socket.getnameinfo", (far,)),
      blocked(sock._before_resolution, "socket.connect", far),
      blocked(guard._audit, "socket.connect", (None, ("127.0.0.1", 80))))
sock.close()
"""
        beta.write_network_guard(self.tmp / "guard", self.tmp / "blocked.log")
        done = subprocess.run([sys.executable, "-B", "-c", probe], cwd=self.tmp, capture_output=True, text=True,
                              env=dict(beta._clean_env(), PYTHONPATH=str(self.tmp / "guard")), timeout=60)
        self.assertEqual(done.stdout.split(), ["True", "True", "True", "False"], done.stderr)


class BetaWheelMatrixTests(GateCase):
    def test_a_folder_held_for_a_moment_is_removed_and_hides_no_error(self) -> None:
        # Windows refuses the removal, or accepts it and keeps the folder until the last handle is closed.
        real, held = tempfile.TemporaryDirectory.cleanup, [None, PermissionError("held")]

        def cleanup(folder):
            if not held:
                return real(folder)
            if (error := held.pop()) is not None:
                raise error

        with mock.patch.object(tempfile, "tempdir", str(self.tmp)), \
                mock.patch.object(tempfile.TemporaryDirectory, "cleanup", cleanup), \
                self.assertRaisesRegex(ValueError, "timed out"), matrix.cleanroom():
            raise ValueError("probe timed out")
        self.assertEqual(list(self.tmp.iterdir()), [])
        with mock.patch.object(matrix.tempfile, "TemporaryFile") as opened, \
                mock.patch.object(os.path, "lexists", side_effect=[True, True, False]) as listed:
            opened.return_value.__enter__.return_value.name = "held"
            with matrix._output_file():
                listed.assert_not_called()
        self.assertEqual(listed.call_count, 3)

    def test_probe_blocks_reverse_name_lookup(self) -> None:
        hook, _, rest = matrix.PROBE.partition("import importlib.metadata")
        self.assertIn("sys.addaudithook(offline)", hook)
        self.assertTrue(rest)
        for event in ("socket.getnameinfo", "socket.connect"):
            with self.subTest(event=event):
                code = hook + f"\ntry: sys.audit({event!r}, None)\nexcept RuntimeError: pass\nprint(blocked)\n"
                done = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True, text=True, timeout=60)
                self.assertEqual(done.stdout.strip(), repr([event]), done.stderr)

    def test_probe_receipt_has_exactly_its_own_fields(self) -> None:
        venv = self.tmp / "venv"
        origin = write(venv / "lib", {"recursion_core/__init__.py": b""}) / "recursion_core/__init__.py"
        fields = {
            "platform": "made-up", "python_version": "3", "utf8_mode": 1, "gil_enabled": True, "daemon_build": False,
            "optional_extras_absent": True, "version": "1", "origin": str(origin), "library": str(venv / "lib"),
            "isolated": True,
        }

        def probe(text: str) -> dict:
            cell = {"python": "real", "error": None}
            with mock.patch.object(matrix, "run", return_value=mock.Mock(stdout=text)):
                matrix.probe(["python"], self.tmp, self.tmp, {}, 1, "1", cell)
            return cell

        good = json.dumps(fields)
        self.assertEqual(probe(good)["python"], "real")
        for label, text, words in (
            ("extra field", json.dumps({**fields, "python": "forged"}), "unexpected runtime probe fields"),
            ("repeated field", '{"version": "0", ' + good[1:], "repeated a field"),
            ("not an object", "[]", "unexpected runtime probe fields"),
        ):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, words):
                probe(text)

    def test_posix_run_ends_the_group_of_a_finished_command(self) -> None:
        for error in (None, ProcessLookupError(), PermissionError()):
            with self.subTest(error=error):
                process = mock.Mock(pid=4321, returncode=0)
                process.communicate.return_value = ("out", "err")
                with (mock.patch.object(matrix.subprocess, "Popen", return_value=process),
                      mock.patch.object(signal, "SIGKILL", 9, create=True),
                      mock.patch.object(os, "killpg", side_effect=error, create=True) as kill):
                    result = matrix._posix_run(["made-up"], self.tmp, {}, 5)
                kill.assert_called_once_with(4321, 9)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "out", "err"))

    def test_report_survives_a_legacy_console(self) -> None:
        cell = {"ok": False, "error": "bad \u4e2d", "python": "made-up", "utf8_mode": 1}
        report = {"ok": False, "error": "no \u4e2d", "wheel": "w", "sha256": "0", "cells": [cell]}
        with mock.patch.object(matrix, "verify", return_value=report):
            code, out, _err = captured(matrix.main, ["--wheel", "w"])
        self.assertEqual((code, out), (1, "no \\u4e2d\nmade-up utf8=1 FAIL bad \\u4e2d\n"))


class InventoryTests(unittest.TestCase):
    def test_ci_gate_runs_this_file(self) -> None:
        self.assertIn(f"tools/{Path(__file__).name}", ci_gate.assert_tests_accounted())

    def test_gate_modules_are_ascii_lf_and_bounded(self) -> None:
        names = ("check_public_hygiene", "_public_hygiene_md", "check_product_pin", "check_wheel_reachability",
                 "check_release_commit", "check_beta_packaging", "check_beta_wheel_matrix", "public_release")
        for path in (*(TOOLS / (name + ".py") for name in names), Path(__file__)):
            with self.subTest(path=path.name):
                data = path.read_bytes().replace(b"\r\n", b"\n")
                self.assertTrue(data.endswith(b"\n") and b"\r" not in data)
                self.assertLessEqual(data.count(b"\n"), 800)
                # The release message is a contract of the runbook and holds the one dash that is not ASCII.
                self.assertTrue(data.replace("v3 \u2014 initial".encode("utf-8"), b"").isascii())


if __name__ == "__main__":
    unittest.main()
