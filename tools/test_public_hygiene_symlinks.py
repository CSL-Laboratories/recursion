"""Cyclic-symlink, strict-root, GitError JSON, dotdot-traversal, and canonical-document tests for check_public_hygiene."""

from __future__ import annotations

import contextlib
import errno
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import check_public_hygiene as hygiene
from tools import ci_gate


def _hermetic_git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, _hermetic_git_env(), clear=True):
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = hygiene.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _git_hermetic(cwd: Path, *args: str, stdin: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-c", "core.attributesFile=", *args],
        cwd=cwd, env=_hermetic_git_env(), input=stdin, capture_output=True, check=True, timeout=60,
    )


def _init_repo(repo: Path, autocrlf: str = "false") -> None:
    repo.mkdir()
    for git_args in (
        ("init", "-q"), ("config", "user.name", "Tester"), ("config", "user.email", "tester@example.invalid"),
        ("config", "commit.gpgsign", "false"), ("config", "core.autocrlf", autocrlf),
    ):
        _git_hermetic(repo, *git_args)


def _seed_alias_repo(repo: Path) -> None:
    """Commit a tree where mode-120000 ``alias -> sub/nest`` makes ``alias/..`` mean ``sub``."""
    _init_repo(repo)
    files = {
        "ok.md": b"# Root dirty   \n",
        "onlyroot.md": b"# Root only\n",
        "sub/ok.md": b"# Clean\n",
        "sub/next.md": b"# Next\n",
        "sub/page.md": b"[Next](next.md)\n",
        "sub/other.md": b"[Only](onlyroot.md)\n",
        "sub/nest/keep.md": b"# Keep\n",
    }
    for rel, data in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(data)
    _git_hermetic(repo, "add", *files)
    oid = _git_hermetic(repo, "hash-object", "-w", "--stdin", stdin=b"sub/nest").stdout.decode().strip()
    _git_hermetic(repo, "update-index", "--add", "--cacheinfo", f"120000,{oid},alias")
    _git_hermetic(repo, "commit", "-q", "--no-verify", "-m", "seed alias tree")


@contextlib.contextmanager
def _dir_symlink(root: Path, name: str, target: str, is_dir: bool = True):
    """Create a real directory (or file) symlink, or simulate one via lstat/readlink when unprivileged."""
    try:
        os.symlink(target, root / name, target_is_directory=is_dir)
        real = True
    except (OSError, NotImplementedError):
        real = False
    if real:
        yield "real"
        return
    link_str = str(root.resolve() / name)
    real_lstat, real_readlink = os.lstat, os.readlink
    fake_lnk = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))

    def _fake_lstat(p, *a, **kw):
        return fake_lnk if os.fspath(p) == link_str else real_lstat(p, *a, **kw)

    def _fake_readlink(p, *a, **kw):
        return target if os.fspath(p) == link_str else real_readlink(p, *a, **kw)

    with (
        mock.patch.object(hygiene.os, "lstat", side_effect=_fake_lstat),
        mock.patch.object(hygiene.os, "readlink", side_effect=_fake_readlink),
    ):
        yield "simulated"


class PublicHygieneSymlinkAndErrorContractTests(unittest.TestCase):
    def test_mocked_python312_runtime_error_and_strict_resolve_loop_across_all_os(self) -> None:
        # Runs on every OS (including Windows without symlink privilege) and simulates both
        # Python 3.12 RuntimeError('Symlink loop') and Python 3.13+ OSError(ELOOP) on strict=True.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.md").write_bytes(b"# OK\n")
            (root / "loop.md").write_bytes(b"# Placeholder\n")
            real_resolve = Path.resolve

            for exc_factory in (
                lambda p: RuntimeError(f"Symlink loop from {p}"),
                lambda p: OSError(errno.ELOOP, "Too many levels of symbolic links", str(p)),
            ):
                with self.subTest(exc=type(exc_factory(root)).__name__):
                    def _fail_on(pred):
                        def _fn(self_p: Path, *args, **kwargs):
                            if pred(self_p):
                                raise exc_factory(self_p)
                            return real_resolve(self_p, *args, **kwargs)
                        return _fn

                    # Document path resolution loop -> structured missing_file + valid JSON.
                    with mock.patch.object(Path, "resolve", autospec=True, side_effect=_fail_on(lambda p: p.name == "loop.md")):
                        rep = hygiene.run_check(root, ["loop.md"])
                        self.assertFalse(rep["ok"])
                        self.assertEqual(
                            [(v["path"], v["line"], v["code"]) for v in rep["violations"]],
                            [("loop.md", 0, "missing_file")],
                        )
                        rc, out, err = _run_main(["--root", str(root), "--paths", "loop.md", "--json"])
                        self.assertEqual((rc, err), (1, ""))
                        parsed = json.loads(out)
                        self.assertEqual([v["code"] for v in parsed["violations"]], ["missing_file"])
                        self.assertEqual(hygiene._resolve_worktree_path(root.resolve(), "loop.md"), (None, "invalid"))

                    # Cyclic root in working-tree mode -> missing_file + valid JSON.
                    with mock.patch.object(Path, "resolve", autospec=True, side_effect=_fail_on(lambda p: p == root)):
                        rc_r, out_r, err_r = _run_main(["--root", str(root), "--paths", "ok.md", "--json"])
                        self.assertEqual((rc_r, err_r), (1, ""))
                        self.assertEqual([v["code"] for v in json.loads(out_r)["violations"]], ["missing_file"])

                        # Direct check_document_bytes against cyclic root -> consistent missing_file.
                        vios = hygiene.check_document_bytes("x.md", b"# title\n", root)
                        self.assertEqual([(v.path, v.line, v.code) for v in vios], [("x.md", 0, "missing_file")])

                        # Cyclic root in --rev mode -> exit 2, valid JSON error on stdout, ERROR on stderr.
                        rc_rv, out_rv, err_rv = _run_main(["--root", str(root), "--rev", "HEAD", "--paths", "ok.md", "--json"])
                        self.assertEqual(rc_rv, 2)
                        self.assertIn("ERROR:", err_rv)
                        err_json = json.loads(out_rv)
                        self.assertFalse(err_json["ok"])
                        self.assertEqual(err_json["violations"], [])
                        self.assertTrue(err_json["error"])

    def test_git_error_json_contract_and_run_git_oserror_translation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            regular_file = root / "not_a_dir.md"
            regular_file.write_bytes(b"# File\n")

            # Non-repository directory with --rev --json -> exit 2, valid JSON on stdout, ERROR on stderr.
            rc_nr, out_nr, err_nr = _run_main(["--root", str(root), "--rev", "HEAD", "--paths", "not_a_dir.md", "--json"])
            self.assertEqual(rc_nr, 2)
            self.assertIn("ERROR:", err_nr)
            data_nr = json.loads(out_nr)
            self.assertFalse(data_nr["ok"])
            self.assertEqual(data_nr["violations"], [])
            self.assertIn("not a git repository", data_nr["error"])

            # Regular file as root -> GitError (never raw NotADirectoryError), exit 2 + valid JSON.
            with self.assertRaises(hygiene.GitError):
                hygiene._run_git(regular_file, ["status"])
            rc_f, out_f, err_f = _run_main(["--root", str(regular_file), "--rev", "HEAD", "--paths", "a.md", "--json"])
            self.assertEqual(rc_f, 2)
            self.assertIn("ERROR:", err_f)
            self.assertFalse(json.loads(out_f)["ok"])

            # Injected OSError(ELOOP) at subprocess.run startup -> GitError (never raw OSError).
            with mock.patch.object(
                hygiene.subprocess, "run", side_effect=OSError(errno.ELOOP, "Too many levels of symbolic links")
            ):
                with self.assertRaises(hygiene.GitError):
                    hygiene._run_git(root, ["status"])

            # Without --json, GitError keeps stdout empty and writes ERROR on stderr.
            rc_plain, out_plain, err_plain = _run_main(["--root", str(root), "--rev", "HEAD", "--paths", "a.md"])
            self.assertEqual((rc_plain, out_plain), (2, ""))
            self.assertIn("ERROR:", err_plain)

    def test_direct_check_document_bytes_commit_blobs_never_falls_back_to_worktree(self) -> None:
        # Passing commit_blobs without commit_dirs derives commit_dirs and refuses working-tree fallback.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "real.md").write_bytes(b"# Real on disk\n")

            vios_empty = hygiene.check_document_bytes(
                "docs/page.md", b"[Real](real.md)\n", root, commit_blobs={},
            )
            self.assertEqual([(v.line, v.code) for v in vios_empty], [(1, "broken_link")])

            vios_present = hygiene.check_document_bytes(
                "docs/page.md", b"[Real](real.md)\n", root, commit_blobs={"docs/real.md": "deadbeef"},
            )
            self.assertEqual(vios_present, [])

            # Works even when root is unreadable/missing because commit_blobs is authoritative.
            missing_root = root / "does_not_exist"
            vios_nomnt = hygiene.check_document_bytes(
                "docs/page.md", b"[Real](real.md)\n", missing_root, commit_blobs={"docs/real.md": "deadbeef"},
            )
            self.assertEqual(vios_nomnt, [])

    def test_dotdot_traversal_rejects_cyclic_missing_and_file_intermediates_before_normpath(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.md").write_bytes(b"# Clean\n")
            (root / "real_dir").mkdir()

            # Valid real directory before '..' passes and deduplicates cleanly with canonical path.
            rep_ok = hygiene.run_check(root, ["real_dir/../ok.md", "ok.md"])
            self.assertTrue(rep_ok["ok"], rep_ok)
            self.assertEqual(rep_ok["checked_paths"], ["ok.md"])

            # Missing intermediate dir and regular-file intermediate before '..' are rejected.
            for bad_path in ("missing_dir/../ok.md", "ok.md/../ok.md"):
                with self.subTest(bad_path=bad_path):
                    rc, out, err = _run_main(["--root", str(root), "--paths", bad_path, "--json"])
                    self.assertEqual((rc, err), (1, ""))
                    rep = json.loads(out)
                    self.assertFalse(rep["ok"])
                    self.assertEqual([(v["path"], v["code"]) for v in rep["violations"]], [(bad_path, "missing_file")])

            # Simulated cyclic directory symlink before '..' via lstat/readlink (runs on every OS).
            root_res = root.resolve()
            cyc_dir_str = str(root_res / "cyc_dir")
            real_lstat, real_readlink = os.lstat, os.readlink
            fake_lnk = os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))

            def _fake_lstat(p, *a, **kw):
                return fake_lnk if os.fspath(p) == cyc_dir_str else real_lstat(p, *a, **kw)

            def _fake_readlink(p, *a, **kw):
                return "cyc_dir" if os.fspath(p) == cyc_dir_str else real_readlink(p, *a, **kw)

            with (
                mock.patch.object(hygiene.os, "lstat", side_effect=_fake_lstat),
                mock.patch.object(hygiene.os, "readlink", side_effect=_fake_readlink),
            ):
                rc_c, out_c, err_c = _run_main(["--root", str(root), "--paths", "cyc_dir/../ok.md", "--json"])
                self.assertEqual((rc_c, err_c), (1, ""))
                rep_c = json.loads(out_c)
                self.assertFalse(rep_c["ok"])
                self.assertEqual(
                    [(v["path"], v["code"]) for v in rep_c["violations"]],
                    [("cyc_dir/../ok.md", "missing_file")],
                )

            # Commit-mode (--rev HEAD) also rejects cyclic mode-120000 dir before '..'.
            repo = root / "git_repo"
            repo.mkdir()
            for git_args in (
                ("init", "-q"), ("config", "user.name", "Tester"),
                ("config", "user.email", "tester@example.invalid"), ("config", "commit.gpgsign", "false"),
            ):
                _git_hermetic(repo, *git_args)
            (repo / "ok.md").write_bytes(b"# Clean\n")
            _git_hermetic(repo, "add", "ok.md")
            oid = _git_hermetic(repo, "hash-object", "-w", "--stdin", stdin=b"dir").stdout.decode().strip()
            _git_hermetic(repo, "update-index", "--add", "--cacheinfo", f"120000,{oid},dir")
            _git_hermetic(repo, "commit", "-q", "--no-verify", "-m", "seed cyclic dir")
            rc_g, out_g, err_g = _run_main(["--root", str(repo), "--rev", "HEAD", "--paths", "dir/../ok.md", "--json"])
            self.assertEqual((rc_g, err_g), (1, ""))
            self.assertEqual(
                [(v["path"], v["code"]) for v in json.loads(out_g)["violations"]],
                [("dir/../ok.md", "missing_file")],
            )

    def test_real_os_cyclic_symlinks_end_to_end_and_ci_gate_accounting(self) -> None:
        accounted = ci_gate.assert_tests_accounted()
        self.assertIn("tools/test_public_hygiene_symlinks.py", accounted)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sym_dir = root / "sym_cycles"
            sym_dir.mkdir()
            try:
                os.symlink("loop.md", sym_dir / "loop.md")
            except (OSError, NotImplementedError):
                return
            os.symlink("b.md", sym_dir / "a.md")
            os.symlink("a.md", sym_dir / "b.md")
            os.symlink("dir", sym_dir / "dir")
            (sym_dir / "ok.md").write_bytes(b"# Clean\n")
            (sym_dir / "links.md").write_bytes(b"[Self](loop.md) [Mut](a.md) [Dir](dir/../ok.md)\n")
            cyc_root = root / "cyc_root"
            os.symlink("cyc_root", cyc_root)

            # 1-hop, 2-hop, and cyclic-dir-before-dotdot all fail cleanly with missing_file + valid JSON.
            rc, out, err = _run_main(
                ["--root", str(sym_dir), "--paths", "loop.md", "a.md", "dir/../ok.md", "--json"],
            )
            self.assertEqual((rc, err), (1, ""))
            rep = json.loads(out)
            self.assertEqual(
                [(v["path"], v["line"], v["code"]) for v in rep["violations"]],
                [("a.md", 0, "missing_file"), ("dir/../ok.md", 0, "missing_file"), ("loop.md", 0, "missing_file")],
            )

            # Cyclic link targets inside markdown report broken_link.
            rc_l, out_l, err_l = _run_main(["--root", str(sym_dir), "--paths", "links.md", "--json"])
            self.assertEqual((rc_l, err_l), (1, ""))
            self.assertEqual(
                [v["code"] for v in json.loads(out_l)["violations"]],
                ["broken_link", "broken_link", "broken_link"],
            )

            # Real cyclic root: working-tree mode -> missing_file; direct check -> missing_file;
            # revision mode -> exit 2 + valid JSON error on stdout + ERROR on stderr.
            rc_wt, out_wt, err_wt = _run_main(["--root", str(cyc_root), "--paths", "ok.md", "--json"])
            self.assertEqual((rc_wt, err_wt), (1, ""))
            self.assertEqual([v["code"] for v in json.loads(out_wt)["violations"]], ["missing_file"])

            vios_direct = hygiene.check_document_bytes("x.md", b"# title\n", cyc_root)
            self.assertEqual([(v.path, v.line, v.code) for v in vios_direct], [("x.md", 0, "missing_file")])

            rc_rv, out_rv, err_rv = _run_main(["--root", str(cyc_root), "--rev", "HEAD", "--paths", "ok.md", "--json"])
            self.assertEqual(rc_rv, 2)
            self.assertIn("ERROR:", err_rv)
            rv_json = json.loads(out_rv)
            self.assertFalse(rv_json["ok"])
            self.assertEqual(rv_json["violations"], [])
            self.assertTrue(rv_json["error"])

    def test_dotdot_after_symlink_dedups_and_links_by_canonical_document_path(self) -> None:
        # alias -> sub/nest, so alias/../X is sub/X: distinct from root X in both modes.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _seed_alias_repo(repo)
            with _dir_symlink(repo, "alias", os.path.join("sub", "nest")):
                for mode_args in ([], ["--rev", "HEAD"]):
                    with self.subTest(mode=" ".join(mode_args) or "worktree"):
                        def _rep(*paths: str) -> tuple[int, list[str], list[tuple[str, int, str]], list[str]]:
                            rc, out, err = _run_main(["--root", str(repo), *mode_args, "--paths", *paths, "--json"])
                            self.assertEqual(err, "")
                            data = json.loads(out)
                            vios = [(v["path"], v["line"], v["code"]) for v in data["violations"]]
                            return rc, data["checked_paths"], vios, [v["detail"] for v in data["violations"]]

                        # Distinct resolved documents are both checked; dirty root ok.md is never skipped.
                        for order in (("alias/../ok.md", "ok.md"), ("ok.md", "alias/../ok.md")):
                            self.assertEqual(
                                _rep(*order)[:3], (1, ["ok.md", "sub/ok.md"], [("ok.md", 1, "trailing_whitespace")]),
                            )
                        # Aliases of the same canonical document still collapse to one entry.
                        self.assertEqual(
                            _rep("alias/../ok.md", "sub/ok.md", "sub/nest/../ok.md")[:3], (0, ["sub/ok.md"], []),
                        )

                        # Relative links resolve against the canonical document directory (sub/).
                        self.assertEqual(_rep("alias/../page.md")[:3], (0, ["sub/page.md"], []))
                        rc_o, checked_o, vios_o, details_o = _rep("alias/../other.md")
                        self.assertEqual(
                            (rc_o, checked_o, vios_o), (1, ["sub/other.md"], [("sub/other.md", 1, "broken_link")]),
                        )
                        self.assertIn("onlyroot.md", details_o[0])
                        self.assertTrue((repo / "onlyroot.md").is_file())

    def test_markdown_alias_to_non_markdown_target_keeps_link_validation(self) -> None:
        # guide.md -> real/target.txt: the .md alias keeps link checks on the canonical target,
        # with relative links still mapped against the canonical directory (real/).
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            _init_repo(repo)
            (repo / "real").mkdir()
            (repo / "real" / "sibling.md").write_bytes(b"# Sibling\n")
            (repo / "real" / "target.txt").write_bytes(b"[Sib](sibling.md) [Missing](no-such-target.md)\n")
            _git_hermetic(repo, "add", "real/sibling.md", "real/target.txt")
            oid = _git_hermetic(repo, "hash-object", "-w", "--stdin", stdin=b"real/target.txt").stdout.decode().strip()
            _git_hermetic(repo, "update-index", "--add", "--cacheinfo", f"120000,{oid},guide.md")
            _git_hermetic(repo, "commit", "-q", "--no-verify", "-m", "seed md alias")
            with _dir_symlink(repo, "guide.md", os.path.join("real", "target.txt"), is_dir=False):
                for mode_args in ([], ["--rev", "HEAD"]):
                    for paths in (["guide.md"], ["guide.md", "real/target.txt"], ["real/target.txt", "guide.md"]):
                        with self.subTest(mode=" ".join(mode_args) or "worktree", paths=paths):
                            rc, out, err = _run_main(["--root", str(repo), *mode_args, "--paths", *paths, "--json"])
                            data = json.loads(out)
                            vios = [(v["path"], v["line"], v["code"]) for v in data["violations"]]
                            self.assertEqual(
                                (rc, err, data["checked_paths"], vios),
                                (1, "", ["real/target.txt"], [("real/target.txt", 1, "broken_link")]),
                            )
                            self.assertIn("no-such-target.md", data["violations"][0]["detail"])
                    with self.subTest(mode=" ".join(mode_args) or "worktree", paths=["real/target.txt"]):
                        # Non-vacuous: the .txt target requested alone is not link-checked.
                        rc_t, out_t, err_t = _run_main(
                            ["--root", str(repo), *mode_args, "--paths", "real/target.txt", "--json"],
                        )
                        self.assertEqual((rc_t, err_t, json.loads(out_t)["violations"]), (0, "", []))

    def test_commit_blobs_crlf_check_never_consults_worktree_autocrlf(self) -> None:
        crlf = b"# T\r\nLine\r\n"
        expected = [("x.md", 1, "crlf_or_cr")]
        with tempfile.TemporaryDirectory() as tmp:
            for autocrlf in ("true", "false"):
                with self.subTest(autocrlf=autocrlf):
                    repo = Path(tmp) / f"repo_{autocrlf}"
                    _init_repo(repo, autocrlf)
                    (repo / "x.md").write_bytes(b"# T\nLine\n")
                    _git_hermetic(repo, "add", "x.md")
                    _git_hermetic(repo, "commit", "-q", "--no-verify", "-m", "seed lf")
                    (repo / "x.md").write_bytes(crlf)
                    _git_hermetic(repo, "add", "x.md")  # refresh index stat so autocrlf=true reads as clean
                    with mock.patch.dict(os.environ, _hermetic_git_env(), clear=True):
                        if os.name == "nt" and autocrlf == "true":
                            # Non-vacuous: working-tree mode legitimately forgives a clean autocrlf checkout.
                            self.assertEqual(hygiene.check_document_bytes("x.md", crlf, repo), [])
                        for kwargs in (
                            {"commit_blobs": {}}, {"commit_blobs": {"x.md": "0" * 40}},
                            {"commit_blobs": {}, "from_commit": False}, {"from_commit": True},
                        ):
                            vios = hygiene.check_document_bytes("x.md", crlf, repo, **kwargs)
                            self.assertEqual([(v.path, v.line, v.code) for v in vios], expected, kwargs)

            # Every OS: the autocrlf probe is never invoked once commit blobs are supplied.
            with mock.patch.object(hygiene, "_is_autocrlf_clean_checkout", return_value=True) as probe:
                vios_cb = hygiene.check_document_bytes("x.md", crlf, Path(tmp), commit_blobs={})
                self.assertEqual([(v.path, v.line, v.code) for v in vios_cb], expected)
                probe.assert_not_called()
                self.assertEqual(hygiene.check_document_bytes("x.md", crlf, Path(tmp)), [])
                probe.assert_called_once()


if __name__ == "__main__":
    unittest.main()
