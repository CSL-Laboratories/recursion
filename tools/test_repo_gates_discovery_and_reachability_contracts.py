#!/usr/bin/env python3
"""Anti-vacuity contracts for the repository gates in tools/: scope, hygiene, pin, wheel, discovery and perf.

Each test pins an exact verdict on a synthetic input, so a gate that quietly stops looking turns red here.
Barred words are built from the gate's own list and never spelled in this file. No network, no real-tree writes.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import importlib.util
import io
import json
import math
import os
import subprocess
import sys
import sysconfig
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

TOOLS = Path(__file__).resolve().parent


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"{name}_w4v_contracts", TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SCOPE = _load("check_public_scope")
HYGIENE = _load("check_public_hygiene")
PIN = _load("check_product_pin")
WHEEL = _load("check_wheel_reachability")
DISCOVERY = _load("_ci_discovery")
with mock.patch.object(sys, "path", [str(TOOLS.parent), *sys.path]):
    SAVI = importlib.import_module("eval.scorecard.sequential_savi")
    # The real estimator scan parses the whole package; these contracts count its calls instead.
    with mock.patch.object(SAVI, "assert_no_banned_estimators") as IMPORT_GUARD:
        PERF = _load("perf_two_tier_gate")

WORD = next(e for e in SCOPE.FORBIDDEN if e.startswith(r"\b") and e[2:-2].isalpha()).replace(r"\b", "")
SCOPE_SELF = "tools/check_public_scope.py"


def run_main(module, argv):
    """(exit code, stdout, stderr) of one in-process CLI run."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = module.main(argv)
    return code, out.getvalue(), err.getvalue()


def write(root: Path, rel: str, data: str | bytes = "") -> Path:
    path = root.joinpath(*rel.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    return path


class TempCase(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory(prefix="w4v-gates-")
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name).resolve()

    def table(self, call, *rows):
        """Each row is (*arguments, expected result)."""
        for *args, expected in rows:
            with self.subTest(args=args):
                self.assertEqual(call(*args), expected)


class GitCase(TempCase):
    """One real repository with branches 'clean' and 'dirty', written by a single fast-import."""
    CLEAN = (("100644", "docs/a.md", "See [b](b.md) and [d](../docs).\n"), ("100644", "docs/b.md", "ok\n"),
             ("100644", "NOTICE", "[gone](gone.md)\n"), ("120000", "alias.md", "NOTICE"),
             ("120000", "out.md", "../up.md"), ("100644", "node_modules/w.txt", WORD),
             ("100644", "img.PNG", WORD), ("100644", SCOPE_SELF, WORD))
    DIRTY = (("100644", "src/w.txt", f"fine\n  {WORD} here\n"), ("100644", f"lib/{WORD}.txt", "ok\n"))

    @classmethod
    def setUpClass(cls):
        holder = tempfile.TemporaryDirectory(prefix="w4v-git-")
        cls.addClassCleanup(holder.cleanup)
        base = Path(holder.name).resolve()
        cls.repo = base / "repo"
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=str(write(base, "gitconfig")), GIT_CONFIG_NOSYSTEM="1")
        cls.enterClassContext(mock.patch.dict(os.environ, env, clear=True))
        stream = ""
        for branch, files in (("clean", cls.CLEAN), ("dirty", cls.CLEAN + cls.DIRTY)):
            stream += f"commit refs/heads/{branch}\ncommitter t <t@example.invalid> 1 +0000\ndata 0\n"
            stream += f"M 160000 {'1' * 40} vendor\n"
            stream += "".join(f"M {mode} inline {rel}\ndata {len(text)}\n{text}\n" for mode, rel, text in files)
        cls.git(base, "init", "-q", "--template=", str(cls.repo))
        cls.git(cls.repo, "fast-import", "--quiet", stdin=stream.encode())
        cls.clean = cls.git(cls.repo, "rev-parse", "clean").decode().strip()

    @staticmethod
    def git(cwd, *args, stdin=b""):
        return subprocess.run(["git", *args], cwd=cwd, input=stdin, capture_output=True, check=True, timeout=60).stdout


class ScopeContracts(GitCase):
    # SHA-256 prefixes of the founding entries: the list may grow, and dropping an entry fails here.
    PINNED = ("f0e3d03d fa9d5832 0d6e9085 5159c128 698e0401 2fa4a087 6ebc43fc bf756dee fa51ee82 "
              "b41be5df e829e6a3 989dd34e 9cc52375")

    def gate(self, root, *argv):
        with mock.patch.object(SCOPE, "ROOT", root), mock.patch.object(SCOPE, "SELF", root / SCOPE_SELF):
            code, out, _err = run_main(SCOPE, list(argv))
        return code, sorted(line[3:] for line in out.splitlines() if line.startswith(" - ")), out

    def test_no_founding_entry_is_dropped(self):
        live = {hashlib.sha256(e.encode()).hexdigest()[:8] for e in SCOPE.FORBIDDEN}
        self.assertEqual(set(self.PINNED.split()) - live, set())

    def test_walk_reads_everything_but_the_skip_lists_and_itself(self):
        for rel in (SCOPE_SELF, "node_modules/a.txt", "sub/__pycache__/a.txt", ".git/a", "x/pic.PNG"):
            write(self.root, rel, WORD)
        self.assertEqual(self.gate(self.root)[:2], (0, []))
        loud = WORD.upper()
        write(self.root, "copy/check_public_scope.py", f"ok\n\t{loud} {'z' * 200}\nok\n{WORD}\n")
        write(self.root, f"{WORD}/b.txt", "ok")
        self.assertEqual(self.gate(self.root)[:2], (1, sorted([
            f"copy/check_public_scope.py:2: '{loud}': {loud} {'z' * (99 - len(loud))}",
            f"copy/check_public_scope.py:4: '{WORD}': {WORD}", f"{WORD}/b.txt: '{WORD}': in the path"])))

    def test_every_encoding_is_read(self):
        def scan(codec, bom, tail=b""):
            found = []
            SCOPE.scan_text("f", SCOPE.decode(bom + f"a\n{WORD}\n".encode(codec) + tail), found)
            return [item[:4] for item in found]
        self.table(scan, *((codec, bom, ["f:2:"]) for codec, bom in (
            ("utf-8", b""), ("utf-8", b"\xef\xbb\xbf"), ("utf-16-le", b"\xff\xfe"), ("utf-16-le", b""),
            ("utf-16-be", b"\xfe\xff"), ("utf-32-le", b"\xff\xfe\0\0"), ("utf-32-be", b"\0\0\xfe\xff"))),
            ("utf-16-le", b"\xff\xfe", b"\0", ["f:2:"]))

    def test_an_unread_path_can_never_pass(self):
        write(self.root, "a.txt", "ok")
        with mock.patch.object(Path, "read_bytes", side_effect=PermissionError(errno.EACCES, "no")):
            self.assertEqual(self.gate(self.root)[:2], (1, ["a.txt: PermissionError"]))

        def walk(_top, topdown, onerror):
            onerror(PermissionError(errno.EACCES, "no", "locked"))
            return iter(())
        with mock.patch.object(SCOPE, "os", SimpleNamespace(walk=walk)):
            self.assertEqual(self.gate(self.root)[:2], (1, ["locked: PermissionError"]))
            with self.assertRaises(PermissionError):
                list(SCOPE.iter_files())

    def test_rev_reads_the_commit_and_not_the_working_tree(self):
        write(self.repo, "untracked.txt", WORD)
        self.assertEqual(self.gate(self.repo)[0], 1)
        code, _found, out = self.gate(self.repo, "--rev", "clean")
        self.assertEqual((code, out.splitlines()[-1]), (
            0, f"PASS: no other-project identifiers found in the 5 files read from commit {self.clean}"))
        self.assertEqual(self.gate(self.repo, "--rev", "dirty")[:2], (1, [
            f"lib/{WORD}.txt: '{WORD}': in the path", f"src/w.txt:2: '{WORD}': {WORD} here"]))

    def test_unreadable_commit_stops_with_two(self):
        for rev, why in (("absent", "names no commit"), ("", "may not be empty"), ("-x", "begin with '-'")):
            code, _found, out = self.gate(self.repo, f"--rev={rev}")
            self.assertEqual((code, out.startswith("STOP: "), why in out), (2, True, True), out)
        with mock.patch.object(SCOPE.subprocess, "run", side_effect=FileNotFoundError("git")):
            code, _found, out = self.gate(self.repo, "--rev", "clean")
        self.assertEqual((code, "git was not found on PATH" in out), (2, True))


class HygieneContracts(GitCase):
    def test_byte_rules_name_the_exact_line(self):
        def codes(raw):
            return [(v.line, v.code) for v in HYGIENE.check_document_bytes("d.txt", raw, self.root)]
        host, space = "local_host_path", "trailing_whitespace"
        self.table(
            codes, (b"clean\n\tindented\n", []), (b"", [(1, "empty_file")]), (b"a\nb", [(2, "missing_trailing_lf")]),
            (b"\xef\xbb\xbfa\n", [(1, "bom")]), (b"a\nb\r\nc\r\n", [(2, "crlf_or_cr")]), (b"a\rb\n", [(1, "crlf_or_cr")]),
            (b"a\n\xc3\xa9\n", [(2, "non_ascii")]), (b"a\n\x07\n", [(2, "control_char")]), (b"\x7f\n", [(1, "control_char")]),
            (b"a\nb \nc\t\n", [(2, space), (3, space)]), (b"a\n /" + b"home/someone/x\n", [(2, host)]),
            (b"C:" + b"\\Users\\x\n", [(1, host)]), (b"https://x.test/" + b"home/someone/\n", []),
            (b"100.63.0.1 100.128.0.1 1100.64.0.1\n", []), (b"100.64.0.1\n", [(1, host)]), (b"100.127.255.255\n", [(1, host)]),
            (b"M" + b"42 and csl" + b"-7\n", [(1, "internal_jargon")] * 2), (b"M1 XM42 Entry 12\n", []))

    def test_link_rules_against_a_commit_index(self):
        blobs = dict.fromkeys(("docs/a.md", "docs/sub/c.md", "top.md", "docs/sp ace.md"), "1")
        links = {"docs/in": "sub", "docs/out": "../../x", "docs/abs": "/etc", "docs/loop": "loop"}
        for dest, why in (
            ("a.md", None), ("sub", None), ("../top.md#frag", None), ("sp%20ace.md", None), ("in/c.md", None),
            ("#here", None), ("https://x.test/gone.md", None), ("mailto:a@example.invalid", None), ("a.md?q", None),
            ("gone.md", "unresolved"), ("a.md/x", "unresolved"), ("../../top.md", "escapes repository root"),
            ("%2e%2e/%2e%2e/top.md", "escapes repository root"), ("/top.md", "rooted"), ("//h/top.md", "UNC"),
            ("c:/top.md", "drive-letter"), ("x/%63:/top.md", "drive-letter"), ("FILE:top.md", "file URI"),
            ("a%00.md", "NUL"), ("out/y.md", "symlink link target escapes"),
            ("abs/passwd", "symlink link target escapes"), ("loop", "unresolved"),
        ):
            with self.subTest(dest=dest):
                found = HYGIENE.check_document_bytes(
                    "docs/index.md", f"text\n\n[t]({dest})\n".encode(), self.root / "never-read", commit_blobs=blobs,
                    commit_symlinks=dict.fromkeys(links, "9"), sym_targets=links)
                self.assertEqual([(v.line, v.code) for v in found], [(3, "broken_link")] if why else [])
                self.assertIn(why or "", found[0].detail if found else "")

        def resolve(hops):
            chain = {f"s{i}": f"s{i + 1}" if i + 1 < hops else "real" for i in range(hops)}
            return HYGIENE._resolve_commit_path("s0", {"real": "1"}, {""}, chain, chain)
        self.table(resolve, (16, ("real", "blob")), (17, (None, "broken_link")))

    def test_worktree_report_is_sorted_deduplicated_and_complete(self):
        write(self.root, "z.md", "[a](docs/a.md)\n")
        write(self.root, "docs/a.md", "[up](../../etc.md) \r\n")
        base = ["--root", str(self.root)]
        code, out, _err = run_main(HYGIENE, [
            *base, "--json", "--paths", "z.md", "docs/a.md", "docs/../z.md", "docs", "no.md", "no.md", "../e"])
        report = json.loads(out)
        self.assertEqual((code, report["ok"], report["checked_count"]), (1, False, 4))
        self.assertEqual(report["checked_paths"], ["docs", "docs/a.md", "no.md", "z.md"])
        self.assertEqual([(v["path"], v["line"], v["code"]) for v in report["violations"]], [
            ("../e", 0, "path_escape"), ("docs", 0, "missing_file"), ("docs/a.md", 1, "broken_link"),
            ("docs/a.md", 1, "crlf_or_cr"), ("docs/a.md", 1, "trailing_whitespace"), ("no.md", 0, "missing_file")])
        self.assertEqual(run_main(HYGIENE, [*base, "--paths", "z.md"]),
                         (0, "PASS: public hygiene clean across 1 document(s)\n", ""))
        self.assertEqual(run_main(HYGIENE, base)[0], 1, "missing default documents must fail")

    def test_rev_uses_only_the_commit_and_ignores_git_dir(self):
        write(self.repo, "docs/a.md", "dirty \n")

        def check(root, rev, *paths):
            code, out, _err = run_main(HYGIENE, ["--root", str(root), f"--rev={rev}", "--json", "--paths", *paths])
            report = json.loads(out)
            return code, report["rev"], [(v["path"], v["code"]) for v in report["violations"]]
        with mock.patch.dict(os.environ, {"GIT_DIR": str(self.root / "elsewhere")}):
            self.assertEqual(check(self.repo, "clean", "docs/a.md", "NOTICE"), (0, self.clean, []))
        self.assertEqual(check(self.repo, "clean", "alias.md", "NOTICE", "out.md", "gone.md", "docs"), (1, self.clean, [
            ("NOTICE", "broken_link"), ("docs", "missing_file"), ("gone.md", "missing_file"), ("out.md", "path_escape")]))
        self.table(check, *((root, rev, "a.md", (2, rev, [])) for root, rev in (
            (self.repo, "absent"), (self.repo, "-x"), (self.root, "HEAD"), (self.root / "gone", "HEAD"))))


class PinContracts(GitCase):
    GOOD = {"format": "csl-product-pin/v1", "status": "pinned", "repository": "CSL-Laboratories/csl-research",
            "path": "docs/b.md", "commit": "a" * 40, "sha256": "b" * 64, "claim": "c", "limitations": "l"}

    def test_each_defect_is_reported_alone(self):
        inside, unsafe = "relative posix path inside", "control characters or lone surrogates"
        self.assertEqual(PIN.errors(self.GOOD), [])
        for key, value, why in (
            ("format", "csl-product-pin/v2", "format must be"), ("repository", "x/csl-research", "repository must be"),
            ("status", "PINNED", "status must be"), ("limitations", " ", "limitations must"), ("claim", "\n", "claim must"),
            ("path", "", "path must be a non-empty"), ("path", 3, "path must be a non-empty"), ("path", "/a", inside),
            ("path", "a//b", inside), ("path", "a/../b", inside), ("path", "./a", inside), ("path", "a\\b", inside),
            ("path", "a\x7f", unsafe), ("path", "a\ud800", unsafe), ("commit", "a" * 39, "40-hex"),
            ("commit", "A" * 40, "40-hex"), ("commit", "a" * 40 + "\n", "40-hex"), ("commit", None, "40-hex"),
            ("sha256", "b" * 65, "64 lowercase hex"), ("sha256", "g" * 64, "64 lowercase hex"), ("extra", 1, "keys: extra"),
        ):
            with self.subTest(key=key, value=value):
                found = PIN.errors({**self.GOOD, key: value})
                self.assertEqual((len(found), why in "".join(found)), (1, True), found)
        self.assertEqual(PIN.errors([]), ["pin must be a JSON object"])
        self.assertEqual(PIN.errors({k: v for k, v in self.GOOD.items() if k != "path"})[0], "missing keys: path")

    def test_vault_compares_the_committed_bytes(self):
        good = {**self.GOOD, "commit": self.clean, "sha256": hashlib.sha256(b"ok\n").hexdigest()}
        write(self.repo, "docs/b.md", "a different working-tree copy\n")
        for change, vault, code, why in (
            ({}, self.repo, 0, "PASS: product pin is pinned"), ({"sha256": "0" * 64}, self.repo, 1, "sha256 mismatch"),
            ({"path": "docs/gone.md"}, self.repo, 1, "cannot read"), ({}, self.root, 1, "cannot read"),
            ({"path": "../b.md"}, self.repo, 1, "path must be a relative posix path"),
        ):
            with self.subTest(change=change, why=why):
                path = write(self.root, "pin.json", json.dumps({**good, **change}))
                got, out, _err = run_main(PIN, ["--pin", str(path), "--vault", str(vault)])
                self.assertEqual((got, why in out, out.count("FAIL")), (code, True, code), out)

    def test_unreadable_pin_fails(self):
        for data in (b"{", b'"\xff"', b"[]", None):
            path = self.root / "gone.json" if data is None else write(self.root, "pin.json", data)
            code, out, _err = run_main(PIN, ["--pin", str(path)])
            self.assertEqual((code, out.startswith("FAIL: ")), (1, True), data)


WHEEL_TOML = '[tool.uv.build-backend]\nmodule-name = "{}"\nwheel-exclude = ["**/tests", "pkg/gen_?.py"]\n'
WHEEL_MAIN = """import importlib, typing
from pkg import direct
from . import rel
from .sub import *
from .shadow import attr
if TYPE_CHECKING: from pkg import typed
else: from pkg import orelse
if typing.TYPE_CHECKING: import pkg.typed2
if False: import pkg.dead
importlib.import_module("pkg.literal")
importlib.import_module(".dyn", __package__)
importlib.import_module("..up", "pkg.deep")
def later(): import pkg.lazy.leaf
"""
WHEEL_DEAD = tuple(f"pkg/{n}.py" for n in ("dead", "shadow/attr", "sub/hidden", "typed", "typed2"))
WHEEL_LIVE = tuple(f"pkg/{n}.py" for n in ("__init__", "direct", "dyn", "lazy/__init__", "lazy/leaf", "literal", "main",
                                           "orelse", "rel", "shadow/__init__", "sub/__init__", "sub/star", "up"))


def wheel_tree(root: Path) -> None:
    for rel in (*WHEEL_DEAD, *WHEEL_LIVE, "pkg/tests/t.py", "pkg/gen_a.py", "pkg/__pycache__/c.py"):
        write(root, f"core/{rel}", "A = 1\nB = 2\n")
    write(root, "pyproject.toml", WHEEL_TOML.format("pkg"))
    write(root, "core/pkg/main.py", WHEEL_MAIN)
    write(root, "core/pkg/sub/__init__.py", '__all__ = ["star"]\n')
    write(root, "core/pkg/shadow/__init__.py", "attr = 1\n")


class WheelContracts(TempCase):
    def test_exclude_globs(self):
        self.table(lambda glob, path: WHEEL.is_excluded(path, (WHEEL._compile_glob(glob),)),
                   ("**/tests", "tests/a.py", True), ("**/tests", "p/q/tests/a.py", True), ("p/a.py", "p/axpy", False),
                   ("**/tests", "p/mytests/a.py", False), ("p/**", "p", True), ("p/**", "p/a/b.py", True),
                   ("p/**", "pq/a.py", False), ("p/*.py", "p/a.py", True), ("p/*.py", "p/q/a.py", False),
                   ("p/?.py", "p/ab.py", False))

    def test_only_runtime_imports_reach_a_module(self):
        wheel_tree(self.root)
        report = WHEEL.scan_repo(str(self.root), ("pkg.main",))
        self.assertEqual((report.unreachable, report.reachable), (WHEEL_DEAD, WHEEL_LIVE))
        self.assertEqual((report.ok, report.shipped_loc, report.unreachable_loc), (False, 13 + 2 + 15 * 2, 10))

    def test_missing_entry_or_broken_source_is_never_ok(self):
        write(self.root, "pyproject.toml", WHEEL_TOML.format("pkg"))
        write(self.root, "core/pkg/main.py", "from pkg import bad\n")
        write(self.root, "core/pkg/bad.py", "def (:\n")
        report = WHEEL.scan_repo(str(self.root), ("pkg.main", "pkg.gone"))
        self.assertEqual((report.ok, *report[1:4]), (False, (), ("pkg.gone",), ("pkg/bad.py",)))

    def test_cli_needs_all_eight_entrypoints(self):
        write(self.root, "pyproject.toml", WHEEL_TOML.format("recursion_core"))
        entries = ["_entrypoints", "__main__"] + [f"{n}/__main__" for n in (
            "control", "control/mcp", "daemon", "plugin_host", "plugin_security", "remote")]
        argv = ["--repo", str(self.root), "--json"]
        paths = [write(self.root, f"core/recursion_core/{entry}.py", "A = 1\n") for entry in entries]
        self.assertEqual(run_main(WHEEL, argv), (
            0, '{"missing_entrypoints":[],"ok":true,"reachable_count":8,"shipped_count":8,"shipped_loc":8,'
               '"unparseable":[],"unreachable":[],"unreachable_count":0,"unreachable_loc":0}\n', ""))
        for path, entry in zip(paths, entries):
            path.unlink()
            code, out, _err = run_main(WHEEL, argv)
            self.assertEqual((code, json.loads(out)["missing_entrypoints"]), (1, ["recursion_core." + entry.replace("/", ".")]))
            path.write_bytes(b"A = 1\n")
        code, out, err = run_main(WHEEL, ["--repo", str(self.root / "gone")])
        self.assertEqual((code, out, err.startswith("error: FileNotFoundError")), (2, "", True))


def fake(name, *, link=False, folder=False, target_folder=False, file=True, error=None):
    return SimpleNamespace(name=name, is_symlink=mock.Mock(return_value=link, side_effect=error),
                           is_dir=lambda follow_symlinks: target_folder if follow_symlinks else folder,
                           is_file=lambda follow_symlinks: file and follow_symlinks)


class DiscoveryContracts(TempCase):
    def walk(self, tree):
        def scandir(path):
            found = tree[Path(path).relative_to(self.root).as_posix()]
            if isinstance(found, OSError):
                raise found
            return contextlib.nullcontext(found)
        return DISCOVERY.walk_test_entries(self.root, skip_dir_names={"venv"}, scandir=scandir)

    def test_names_and_globs(self):
        self.table(DISCOVERY.is_test_filename, *((n, True) for n in ("test_a.py", "a_test.py", "a_tests.py", "a.test.py")),
                   *((n, False) for n in ("test_a.pyc", "atest.py", "testa.py", "conftest.py")))
        self.table(DISCOVERY.glob_matches, ("tools/test_a.py", "tools/test_*.py", True), ("a/b", "a", False),
                   ("tools/x/test_a.py", "tools/test_*.py", False), ("core/test_a.py", "core/**/test_*.py", True),
                   ("core/x/y/test_a.py", "core/**/test_*.py", True), ("core/x/y.py", "core/**", True),
                   ("a/b/c/b/d", "a/**/b/d", True), ("a/b/c", "a/**/**/c", True), ("tools", "tools/test_*.py", False),
                   ("tools/Test_a.py", "tools/test_*.py", False))

    def test_real_tree_walk_is_sorted_and_skips_only_named_folders(self):
        kept = ["a/deep/x_test.py", "b/test_y.py", "test_dir.py/test_in.py", "test_z.py", "venv2/test_yes.py"]
        for rel in (*reversed(kept), "a/plain.py", "venv/test_no.py", "b/venv/test_no.py"):
            write(self.root, rel)
        self.assertEqual(DISCOVERY.walk_test_entries(self.root, skip_dir_names={"venv"}), [(rel, True) for rel in kept])

    def test_links_cannot_hide_a_test(self):
        entries = self.walk({".": [fake("test_dangling.py", link=True, file=False), fake("test_ok.py", link=True),
                                   fake("test_folder.py", link=True, target_folder=True, file=False)]})
        self.assertEqual(entries, [("test_dangling.py", False), ("test_ok.py", True)])
        self.assertEqual(DISCOVERY.glob_suite_tests_from(entries, ["test_*.py"]), ["test_ok.py"])

    def test_unreadable_folder_or_entry_raises_with_its_path(self):
        for raised, kind in ((PermissionError(errno.EACCES, "denied"), PermissionError),
                             (BlockingIOError(errno.EINVAL, "denied"), OSError)):
            with self.subTest(kind=kind.__name__):
                with self.assertRaises(OSError) as caught:
                    self.walk({".": [fake("sub", folder=True), fake("test_a.py")], "sub": raised})
                error = caught.exception
                self.assertEqual((type(error), error.errno, error.filename), (kind, raised.errno, str(self.root / "sub")))
                self.assertIn("test inventory cannot read directory", error.strerror)
        with self.assertRaisesRegex(PermissionError, "cannot inspect .*notes"):
            self.walk({".": [fake("notes.txt", error=PermissionError(errno.EACCES, "denied"))]})

    def test_classification_and_message(self):
        result = DISCOVERY.classify_tests(discovered=["a", "b", "c", "d"], globbed=["b", "a", "c"], exclude={"c", "old"},
                                          required={"a", "c", "gone"})
        self.assertEqual(result, (["b", "a"], ["d"], ["old"], ["c", "gone"]))
        self.assertEqual(DISCOVERY.format_inventory_errors(*result[1:]),
                         "test inventory: neither run nor excluded:\n  d; TEST_EXCLUDE missing from tree:\n  old; "
                         "required suite tests missing:\n  c\n  gone")
        self.assertIsNone(DISCOVERY.format_inventory_errors([], [], []))


ATTESTED = {"cgroup_v2_cpuset": "2-3", "taskset_mask": "0xc", "governor": "performance", "smt_sibling_idle": True,
            "interleaved_ab_ba": True, "order_seed": 7}
BASE = [100, 101, 99, 100, 102, 98, 100, 101, 99, 100]
SLOS = {"H1-a": 1.5e6, "H1-a.gbps": 6.0, "H1-b": 1e6, "H1-b.gbps": 4.0, "H2": 1.2, "H3-a": 15.0, "H3-a.speedup": 10.0,
        "H3-b": 5.0, "H4": 45.0, "H5": 7.5, "H5.crc32c": 20.0, "H6": 0.02, "O2": 10.0,
        "O1-a.linux.p50": 1.0, "O1-b.linux.p50": 0.5, "O1-a.linux.p95": 3.0, "O1-b.linux.p95": 1.5,
        "O1-a.linux.p99": 5.0, "O1-b.linux.p99": 2.5, "O1-a.windows.p50": 1.5, "O1-b.windows.p50": 0.8,
        "O1-a.windows.p95": 4.0, "O1-b.windows.p95": 2.0, "O1-a.windows.p99": 6.0, "O1-b.windows.p99": 3.0}
FLOORS = {"H1-a", "H1-a.gbps", "H1-b", "H1-b.gbps", "H3-a.speedup", "H5", "H5.crc32c"}
GOOD_SLOS = {**SLOS, "H2": math.nextafter(1.2, 0)}


def t2(head, base=BASE, **overrides):
    return PERF.evaluate_t2_samples(base, head, **{"attestation": ATTESTED, "aa_mde_rel": 0.05, **overrides})


class PerfContracts(TempCase):
    def setUp(self):
        super().setUp()
        self.guard = self.enterContext(mock.patch.object(SAVI, "assert_no_banned_estimators"))

    def test_estimator_guard_runs_at_import_and_before_every_verdict(self):
        self.assertEqual(IMPORT_GUARD.call_count, 1)
        self.guard.side_effect = SAVI.BannedEstimatorError("planted")
        with self.assertRaisesRegex(PERF.PerfGateError, "E_SAVI_BANNED_ESTIMATOR"):
            t2([], attestation=None)

    def test_instruction_limit_is_exact_and_missing_benchmarks_fail(self):
        for base, head, regressions, missing, new in (
            ({"a": 100}, {"a": 102}, [], [], []), ({"a": 10**6}, {"a": 1020001}, ["a"], [], []),
            ({"a": 100, "b": 5}, {"a": 50}, [], ["b"], []), ({"a": 100}, {"a": 100, "n": 9}, [], [], ["n"]),
        ):
            got = PERF.evaluate_t1_gungraun(base, head)
            self.assertEqual((got["regressions"], got["missing"], got["exempt_new"]), (regressions, missing, new))
            self.assertEqual(got["code"], "E_PERF_T1_INSTR_REGRESSION" if regressions or missing else None)

    def test_strace_table_and_confirmation_rule(self):
        table = ("% time seconds usecs/call calls errors syscall\n------ ----- ----- ----- ----- -----\n"
                 " 60.00 0.1 5 12 3 openat\n 40.00 0.1 5 7 read\n100.00 0.2 19 3 total\n")
        self.assertEqual(PERF.parse_strace_summary(table), {"openat": 12, "read": 7})

        def verdict(*heads):
            got = PERF.evaluate_t1_strace([same] * len(heads), heads)
            return got["ok"], got["k"], got["changed"]
        same, more = {"read": 1}, {"read": 2}
        self.table(verdict, (same, (True, 1, 0)), ({"read": 1, "futex": 9}, (True, 1, 0)), (more, (False, 1, 1)),
                   ({}, (False, 1, 1)), (more, same, (False, 2, 1)), (more, same, same, (True, 3, 1)),
                   (more, same, more, (False, 3, 2)), (same, more, more, (True, 1, 0)))

    def test_paired_sample_verdicts(self):
        half, double = [x * 0.5 for x in BASE], [x * 2 for x in BASE]
        small = [x * 0.88 + i % 3 for i, x in enumerate(BASE)]
        for head, extra, code, claim, banner in (
            (half, {}, None, True, ""), (double, {}, "E_PERF_T2_REGRESSION", False, ""),
            (double, {"lower_is_better": False}, None, True, ""), (half, {"aa_mde_rel": 0.2}, None, False, "UNDERPOWERED"),
            (half, {"aa_mde_rel": 0.2, "require_claim": True}, "E_PERF_UNDERPOWERED_NO_CLAIM", False, "UNDERPOWERED"),
            ([x - 1 for x in BASE], {}, None, False, "NOISE"), (small, {}, None, False, ""),
            (small, {"require_claim": True}, "E_PERF_T2_EFFECT_TOO_SMALL", False, ""),
        ):
            with self.subTest(code=code, extra=extra):
                got = t2(head, **extra)
                self.assertEqual((got["code"], got["claim_recorded"]), (code, claim))
                self.assertTrue((got["banner"] or "").startswith(banner) and bool(got["banner"]) == bool(banner), got)

    def test_every_slo_boundary(self):
        self.assertEqual(PERF.evaluate_slos(GOOD_SLOS), {"ok": True, "code": None, "failures": []})
        self.assertEqual(set(PERF.SLO_SPECS), set(SLOS))
        for name, bound in SLOS.items():
            worse = 1.2 if name == "H2" else math.nextafter(bound, 0 if name in FLOORS else math.inf)
            for value, reason in ((worse, None), (None, "invalid"), ({"value": bound, "max": 1e9}, "caller_bounds_forbidden"),
                                  ({"value": bound, "unit": "furlongs"}, "unit_mismatch")):
                with self.subTest(slo=name, value=value):
                    got = PERF.evaluate_slos({**GOOD_SLOS, name: value})
                    self.assertEqual([(f["slo"], f.get("reason")) for f in got["failures"]], [(name, reason)])
        gone = PERF.evaluate_slos({k: v for k, v in GOOD_SLOS.items() if k != "H4"})
        self.assertEqual((gone["code"], [f["reason"] for f in gone["failures"]]), ("E_PERF_ED25519", ["missing"]))
        tied = PERF.evaluate_slos({**GOOD_SLOS, "O1-a.linux.p50": 0.5})
        self.assertEqual([f["reason"] for f in tied["failures"]], ["native_not_faster_than_pure"])

    def test_cli_exit_codes(self):
        line = json.dumps({"version": "7", "function_name": "f", "profiles": [
            {"tool": "DHAT"}, {"tool": "Callgrind", "data": {"total": {"metrics": {"Ir": {"values": {"new": 100}}}}}}]})
        files = {"a": '{"x": 100}', "b": '{"x": 103}', "dup": '{"x": 1, "x": 1}', "nan": '{"x": NaN}', "inf": '{"x": 1e999}',
                 "line": line, "old": line.replace('"7"', '"6"'), "slo": json.dumps(GOOD_SLOS), "bare": json.dumps({
                     "base_samples": BASE, "head_samples": [50] * 10, "attestation": ATTESTED, "aa_mde_rel": 0.05})}
        paths = {name: str(write(self.root, name + ".json", text)) for name, text in files.items()}

        def cli(*argv):
            code, out, _err = run_main(PERF, [paths.get(arg, arg) for arg in argv])
            return code, json.loads(out)["ok"] if out else None
        self.table(cli, ("codspeed", "a", "a", (0, True)), ("codspeed", "a", "b", (1, False)), ("gungraun", "b", "a", (0, True)),
                   ("codspeed", "a", "dup", (2, None)), ("codspeed", "a", "nan", (2, None)), ("codspeed", "a", "inf", (2, None)),
                   ("gungraun", "--json-lines", "line", "line", (0, True)), ("slos", "slo", (0, True)), ("slos", "a", (1, False)),
                   ("gungraun", "--json-lines", "old", "old", (2, None)), ("t2", "bare", (1, False)))


class ContentionContracts(TempCase):
    THREADS, ROUNDS = 8, 3

    def test_gates_share_no_state_between_threads(self):
        """Every worker has its own right answer, so state leaking between threads changes a result."""
        wheel_tree(self.root)
        self.enterContext(mock.patch.object(SAVI, "assert_no_banned_estimators"))

        def answers(n):
            doc, rel = b"ok\n" * n + b"bad \n\n[x](gone.md)\n", f"lane{n}/test_{n}.py"
            return (WHEEL.scan_repo(str(self.root), ("pkg.main", f"pkg.gone{n}")),
                    [(v.path, v.line) for v in HYGIENE.check_document_bytes(f"{n}.md", doc, self.root)],
                    DISCOVERY.walk_test_entries(self.root / f"w{n}", skip_dir_names=()),
                    DISCOVERY.glob_matches(rel, f"**/test_{n}.py"), t2([x * (0.4 + n / 50) for x in BASE]))
        for n in range(self.THREADS):
            write(self.root, f"w{n}/lane{n}/test_{n}.py")
        expected = [answers(n) for n in range(self.THREADS)]
        for n, row in enumerate(expected):
            self.assertEqual((row[0].missing_entrypoints, row[0].unreachable), ((f"pkg.gone{n}",), WHEEL_DEAD))
            self.assertEqual(row[1:4], ([(f"{n}.md", n + 1), (f"{n}.md", n + 3)], [(f"lane{n}/test_{n}.py", True)], True))
        barrier = threading.Barrier(self.THREADS, timeout=30)
        with ThreadPoolExecutor(self.THREADS) as pool:
            for _ in range(self.ROUNDS):
                self.assertEqual(list(pool.map(lambda n: (barrier.wait(), answers(n))[1], range(self.THREADS))), expected)
        if sysconfig.get_config_var("Py_GIL_DISABLED") and getattr(sys.flags, "gil", None) != 1:
            self.assertIs(sys._is_gil_enabled(), False, "loading a gate switched the GIL back on")


if __name__ == "__main__":
    unittest.main()
