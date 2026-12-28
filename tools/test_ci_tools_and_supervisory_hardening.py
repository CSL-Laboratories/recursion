#!/usr/bin/env python3
"""Hardening regression tests for CI tools and desktop/ui/js/supervisory.js."""
from __future__ import annotations

import contextlib
import ctypes
import importlib.util
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"


def _load_tool(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, TOOLS / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


with mock.patch.object(sys, "path", [str(TOOLS), *sys.path]):
    perf_ci = _load_tool("hardening_perf_ci", "perf_ci.py")
ci_parallel = _load_tool("hardening_ci_parallel", "_ci_parallel.py")
a53 = _load_tool("hardening_a53", "check_a53_dual_runtime.py")
reach = _load_tool("hardening_reach", "check_wheel_reachability.py")
scope_gate = _load_tool("hardening_scope", "check_public_scope.py")


class PerfCIHardeningTests(unittest.TestCase):
    def test_rmtree_rejects_links_and_safely_repairs_readonly_dirs_and_files(self) -> None:
        self.assertGreaterEqual(getattr(perf_ci, "WORKTREE_TIMEOUT", 0), 30)
        self.assertLess(getattr(perf_ci, "WORKTREE_TIMEOUT", 999), 55)

        with tempfile.TemporaryDirectory(prefix="perf-rm-") as td:
            root = Path(td)
            wt = root / f"{perf_ci.TREE_PREFIX}ro"
            wt.mkdir()
            ro_file = wt / "locked.txt"
            ro_file.write_text("data", encoding="ascii")
            os.chmod(ro_file, stat.S_IREAD)
            perf_ci._rmtree_robust(wt)
            self.assertFalse(wt.exists())

            # Root symlink/reparse point is refused without chmodding anything.
            sym_root = root / f"{perf_ci.TREE_PREFIX}sym"
            sym_root.mkdir()
            sym_st = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
            chmod_calls: list[tuple[str, int]] = []
            with mock.patch.object(os, "lstat", return_value=sym_st), \
                    mock.patch.object(os, "chmod", side_effect=lambda p, m: chmod_calls.append((str(p), m))):
                with self.assertRaises(perf_ci.PerfCIError):
                    perf_ci._rmtree_robust(sym_root)
            self.assertEqual(chmod_calls, [])

            # Non-PermissionError (e.g. rmtree symlink rejection) propagates without chmod.
            def fake_rmtree_sym_err(p, onexc=None):
                onexc(os.path.islink, str(p), OSError("Cannot call rmtree on a symbolic link"))

            with mock.patch.object(perf_ci, "_is_link_or_reparse", return_value=False), \
                    mock.patch.object(shutil, "rmtree", side_effect=fake_rmtree_sym_err), \
                    mock.patch.object(os, "chmod", side_effect=lambda p, m: chmod_calls.append((str(p), m))):
                with self.assertRaisesRegex(OSError, "symbolic link"):
                    perf_ci._rmtree_robust(sym_root)
            self.assertEqual(chmod_calls, [])

            # Scan error (os.open on 0o000 dir) restores 0o700 and retries rmtree without calling os.open(target).
            sub = sym_root / "locked_dir"
            sub.mkdir()
            attempts = 0

            def fake_rmtree_scan_retry(p, onexc=None):
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    onexc(os.open, str(sub), PermissionError("denied"))

            dir_st = SimpleNamespace(st_mode=stat.S_IFDIR | 0o500, st_file_attributes=0)
            with mock.patch.object(perf_ci, "_is_link_or_reparse", return_value=False), \
                    mock.patch.object(shutil, "rmtree", side_effect=fake_rmtree_scan_retry), \
                    mock.patch.object(os, "lstat", return_value=dir_st), \
                    mock.patch.object(os, "chmod", side_effect=lambda p, m: chmod_calls.append((str(p), m))):
                perf_ci._rmtree_robust(sym_root)
            self.assertEqual(attempts, 2)
            self.assertEqual(chmod_calls, [(str(sub), 0o700)])

            # Unlinking a child symlink inside a 0o500 dir chmods ONLY the parent dir, never the symlink.
            chmod_calls.clear()
            child_link = str(sub / "ext_link")
            unlinked: list[str] = []

            def fake_unlink(target: str) -> None:
                unlinked.append(target)

            def fake_lstat(target):
                if os.path.abspath(str(target)) == os.path.abspath(child_link):
                    return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o500, st_file_attributes=0)

            def fake_rmtree_link_in_ro_dir(p, onexc=None):
                onexc(fake_unlink, child_link, PermissionError("parent ro"))

            with mock.patch.object(perf_ci, "_is_link_or_reparse", return_value=False), \
                    mock.patch.object(perf_ci, "_UNLINK_FUNCS", (fake_unlink,)), \
                    mock.patch.object(shutil, "rmtree", side_effect=fake_rmtree_link_in_ro_dir), \
                    mock.patch.object(os, "lstat", side_effect=fake_lstat), \
                    mock.patch.object(os, "chmod", side_effect=lambda p, m: chmod_calls.append((str(p), m))):
                perf_ci._rmtree_robust(sym_root)
            self.assertEqual(unlinked, [child_link])
            self.assertEqual(chmod_calls, [(os.path.abspath(str(sub)), 0o700)])

    def test_targeted_admin_cleanup_preserves_unrelated_worktrees_and_handles_partial(self) -> None:
        with tempfile.TemporaryDirectory(prefix="perf-adm-") as td:
            tmp_root = Path(td) / "tmp"
            repo_root = Path(td) / "repo"
            wt_admin = repo_root / ".git" / "worktrees"
            (wt_admin / "unrelated_usb").mkdir(parents=True)
            (wt_admin / "unrelated_usb" / "gitdir").write_text("/mnt/usb/other/.git\n", encoding="ascii")

            for partial in (False, True):
                wt_dir = tmp_root / f"{perf_ci.TREE_PREFIX}{'p' if partial else 'f'}"
                wt_dir.mkdir(parents=True, exist_ok=True)
                own_admin = wt_admin / wt_dir.name
                own_admin.mkdir(parents=True, exist_ok=True)
                (own_admin / "gitdir").write_text(f"{wt_dir / '.git'}\n", encoding="utf-8")

                seen_cmds: list[list[str]] = []

                def fake_run(cmd, *, cwd, timeout=10):
                    seen_cmds.append(list(cmd))
                    return subprocess.CompletedProcess(cmd, 1, "", "busy")

                with mock.patch.object(tempfile, "tempdir", str(tmp_root)), \
                        mock.patch.object(perf_ci, "HARNESS_ROOT", repo_root), \
                        mock.patch.object(perf_ci, "_run", side_effect=fake_run):
                    if partial:
                        perf_ci._remove_worktree(wt_dir, partial=True)
                    else:
                        with self.assertRaises(perf_ci.PerfCIError):
                            perf_ci._remove_worktree(wt_dir, partial=False)

                self.assertFalse(wt_dir.exists())
                self.assertFalse(own_admin.exists(), f"own admin entry left behind (partial={partial})")
                self.assertTrue((wt_admin / "unrelated_usb").is_dir())
                self.assertTrue(all("prune" not in cmd for cmd in seen_cmds))

    def test_shared_deadline_and_fd_level_summary_validation(self) -> None:
        # Shared monotonic deadline reserves cleanup budget and rejects exhausted pre-cleanup calls.
        now = time.monotonic()
        with self.assertRaises(perf_ci.PerfCIError):
            perf_ci._remaining_timeout(now + 5.0, cap=38.0, reserve=perf_ci.CLEANUP_RESERVE_SECONDS)
        t_add = perf_ci._remaining_timeout(now + 15.0, cap=38.0, reserve=perf_ci.CLEANUP_RESERVE_SECONDS)
        self.assertGreater(t_add, 0.0)
        self.assertLessEqual(t_add, 5.5)
        t_rm = perf_ci._remaining_timeout(now + 3.0, cap=38.0, reserve=0.0)
        self.assertGreaterEqual(t_rm, perf_ci.MIN_GIT_TIMEOUT_SECONDS)
        self.assertLessEqual(t_rm, 3.5)

        # Opener validates the opened fd (catching raced hardlinks and reparse points before write).
        with tempfile.TemporaryDirectory(prefix="perf-sum-") as td:
            p = Path(td)
            summary = p / "summary.md"
            with open(summary, "a", encoding="utf-8", newline="\n", opener=perf_ci._summary_opener) as fh:
                fh.write("ok\n")
            self.assertEqual(summary.read_text(encoding="ascii"), "ok\n")

            hardlink = p / "hardlink.md"
            os.link(summary, hardlink)
            with self.assertRaises(perf_ci.PerfCIError):
                open(hardlink, "a", encoding="utf-8", newline="\n", opener=perf_ci._summary_opener)
            self.assertEqual(summary.read_text(encoding="ascii"), "ok\n")

            reparse_st = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_file_attributes=0x400, st_nlink=1)
            with mock.patch.object(os, "fstat", return_value=reparse_st):
                with self.assertRaises(perf_ci.PerfCIError):
                    open(summary, "a", encoding="utf-8", newline="\n", opener=perf_ci._summary_opener)


class CIParallelHardeningTests(unittest.TestCase):
    def test_win32_job_argtypes_and_exceptional_cleanup_guarantees(self) -> None:
        if sys.platform == "win32":
            self.assertEqual(
                ci_parallel._kernel32.CreateJobObjectW.argtypes,
                (ctypes.c_void_p, ctypes.c_void_p),
            )
            closed_assign: list[int] = []

            class FakeHandle:
                def __init__(self, raw: int) -> None:
                    self.raw = raw

                def Close(self) -> None:
                    closed_assign.append(self.raw)

            with mock.patch.object(ci_parallel._kernel32, "CreateJobObjectW", return_value=77), \
                    mock.patch.object(ci_parallel._kernel32, "AssignProcessToJobObject", side_effect=RuntimeError("boom")), \
                    mock.patch.object(ci_parallel.subprocess, "Handle", FakeHandle):
                with self.assertRaisesRegex(RuntimeError, "boom"):
                    ci_parallel._windows_job(SimpleNamespace(_handle=99))
            self.assertEqual(closed_assign, [77])

        # Exceptional cleanup inside execute_test_subprocess still unregisters AND closes job handle.
        closed_jobs: list[int] = []

        class FakeJob:
            def Close(self) -> None:
                closed_jobs.append(1)

        class ExplodingProc:
            pid = 4321
            returncode: int | None = None

            def poll(self) -> int | None:
                raise OSError("poll failed")

            def kill(self) -> None:
                pass

            def wait(self, timeout=None) -> int:
                return 0

        tracker = ci_parallel.ProcTracker()
        step = ci_parallel.StepSpec("bad", "test", "tools/test_check_public_scope.py")
        with mock.patch.object(ci_parallel.subprocess, "Popen", return_value=ExplodingProc()), \
                mock.patch.object(ci_parallel, "_windows_job", return_value=FakeJob(), create=True), \
                mock.patch.object(ci_parallel.sys, "platform", "win32"):
            with self.assertRaises(OSError):
                ci_parallel.execute_test_subprocess(
                    step,
                    root=ROOT,
                    timeout=5,
                    has_script_entry=lambda _p: True,
                    unittest_runner="",
                    counted_module_name=lambda r, _root: r,
                    read_counts=lambda _p: None,
                    tracker=tracker,
                    step_index=7,
                )
        self.assertEqual(closed_jobs, [1])
        self.assertEqual(tracker._procs, {})

        # Constructor failure in run_bounded_tree still kills and reaps the already-spawned child.
        killed: list[str] = []

        class ChildProc:
            returncode = 0

            def kill(self) -> None:
                killed.append("kill")

            def wait(self, timeout=None) -> int:
                killed.append("wait")
                return 0

        with mock.patch.object(ci_parallel.subprocess, "Popen", return_value=ChildProc()), \
                mock.patch.object(ci_parallel, "_TrackedProc", side_effect=RuntimeError("init fail")):
            with self.assertRaisesRegex(RuntimeError, "init fail"):
                ci_parallel.run_bounded_tree("boom", [sys.executable], ROOT, 5, None)
        self.assertEqual(killed, ["kill", "wait"])


class A53AndWheelReachabilityHardeningTests(unittest.TestCase):
    def test_a53_matches_trailing_double_star_globs(self) -> None:
        globs = ["recursion_core/staged/**"]
        compiled = tuple(reach._compile_glob(g) for g in globs)
        for rel, expected in (
            ("recursion_core/staged/mod.py", True),
            ("recursion_core/staged/deep/mod.py", True),
            ("recursion_core/staged", True),
            ("recursion_core/staged_other/mod.py", False),
        ):
            with self.subTest(rel=rel):
                self.assertIs(a53.excluded(rel, globs), expected)
                self.assertIs(reach.is_excluded(rel, compiled), expected)

    def test_wheel_reachability_fails_closed_on_scandir_stat_and_symlink_cycle(self) -> None:
        # 1. scandir PermissionError fails closed.
        with mock.patch.object(reach.os, "scandir", side_effect=PermissionError("unreadable dir")):
            with self.assertRaises(PermissionError):
                reach.scan_repo(str(ROOT))
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                self.assertEqual(reach.main(["--repo", str(ROOT)]), 2)
            self.assertIn("PermissionError", buf.getvalue())

        # 2. DirEntry.stat() PermissionError on a non-.py entry fails closed (not silently skipped).
        class UnreadableEntry:
            name = "secret_subdir"
            path = str(ROOT / "core" / "recursion_core" / "secret_subdir")

            def stat(self, *, follow_symlinks: bool = True):
                raise PermissionError("cannot stat dir")

        @contextlib.contextmanager
        def fake_scandir_entry(_base):
            yield [UnreadableEntry()]

        with mock.patch.object(reach.os, "scandir", side_effect=fake_scandir_entry):
            with self.assertRaises(PermissionError):
                reach.scan_repo(str(ROOT))

        # 3. Unexcluded directory symlink raises OSError (exit 2).
        class SymlinkEntry:
            name = "loop_dir"
            path = str(ROOT / "core" / "recursion_core" / "loop_dir")

            def stat(self, *, follow_symlinks: bool = True):
                return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0, st_dev=1, st_ino=2)

        @contextlib.contextmanager
        def fake_scandir_link(_base):
            yield [SymlinkEntry()]

        with mock.patch.object(reach.os, "scandir", side_effect=fake_scandir_link):
            with self.assertRaisesRegex(OSError, "symlink"):
                reach.scan_repo(str(ROOT))


class PublicScopeHardeningTests(unittest.TestCase):
    def test_git_output_timeout_and_working_tree_links_never_read_targets(self) -> None:
        seen_calls: list[tuple[list[str], int | None]] = []

        def fake_run(cmd, **kwargs):
            seen_calls.append((list(cmd), kwargs.get("timeout")))
            return subprocess.CompletedProcess(cmd, 0, b"ok\n", b"")

        with mock.patch.object(scope_gate.subprocess, "run", side_effect=fake_run):
            self.assertEqual(scope_gate.git_output(["rev-parse", "HEAD"]), b"ok\n")
        cmd, timeout = seen_calls[0]
        self.assertIn("core.longpaths=true", cmd)
        self.assertIn("core.quotePath=false", cmd)
        self.assertEqual(timeout, scope_gate.GIT_TIMEOUT_SECONDS)

        with mock.patch.object(scope_gate.subprocess, "run", side_effect=subprocess.TimeoutExpired(["git"], 60)):
            with self.assertRaises(scope_gate.GitReadError):
                scope_gate.git_output(["rev-parse", "HEAD"])

        forbidden_stem = scope_gate.FORBIDDEN[0].replace("[- ]", "-")
        with tempfile.TemporaryDirectory(prefix="scope-sym-") as td:
            root = Path(td) / "repo"
            root.mkdir()
            ext_secret = Path(td) / "external.txt"
            ext_secret.write_text(f"secret {forbidden_stem}\n", encoding="ascii")
            self_file = root / "tools" / "check_public_scope.py"
            self_file.parent.mkdir(parents=True)
            self_file.write_text("# self\n", encoding="ascii")

            alias_self = f"{forbidden_stem}.py"
            ext_link = "benign_link.py"
            dir_link = f"dir_{forbidden_stem}"
            junc_link = "junc_link"
            read_targets = {
                alias_self: "tools/check_public_scope.py",
                ext_link: str(ext_secret),
                dir_link: "/safe/dir",
                junc_link: f"../{forbidden_stem}_target",
            }
            walk_dirs = [dir_link, junc_link]
            read_bytes_called: list[str] = []
            orig_is_symlink = Path.is_symlink
            orig_lstat = os.lstat
            orig_read_bytes = Path.read_bytes

            def fake_is_symlink(p: Path) -> bool:
                return True if p.name in (alias_self, ext_link, dir_link) else orig_is_symlink(p)

            def fake_lstat(p, *args, **kwargs):
                if Path(p).name == junc_link:
                    return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400)
                return orig_lstat(p, *args, **kwargs)

            def fake_readlink(p):
                return read_targets[Path(p).name]

            def spy_read_bytes(p: Path) -> bytes:
                read_bytes_called.append(p.name)
                return orig_read_bytes(p)

            def fake_walk(_top, **_kwargs):
                dirs = list(walk_dirs)
                yield (str(root), dirs, [alias_self, ext_link])
                # Directory symlinks and junctions must be removed from dirs to prevent traversal.
                self.assertEqual(dirs, [])

            orig_os_name = os.name
            saved = scope_gate.ROOT, scope_gate.SELF
            scope_gate.ROOT, scope_gate.SELF = root, self_file.resolve()
            try:
                with mock.patch.object(scope_gate.os, "walk", side_effect=fake_walk), \
                        mock.patch.object(Path, "is_symlink", fake_is_symlink), \
                        mock.patch.object(scope_gate.os, "lstat", side_effect=fake_lstat), \
                        mock.patch.object(scope_gate.os, "readlink", side_effect=fake_readlink), \
                        mock.patch.object(scope_gate, "_is_windows", return_value=True), \
                        mock.patch.object(Path, "read_bytes", spy_read_bytes):
                    self.assertEqual(os.name, orig_os_name)
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        rc = scope_gate.main_working_tree()
                text = out.getvalue()
                self.assertEqual(rc, 1, text)
                self.assertEqual(read_bytes_called, [], "symlinks/junctions must never be opened via read_bytes")
                self.assertIn(f"{alias_self}:", text)
                self.assertIn(f"{dir_link}:", text)
                self.assertIn(f"{junc_link}:1:", text)
            finally:
                scope_gate.ROOT, scope_gate.SELF = saved


class SupervisoryUIHardeningTests(unittest.TestCase):
    def test_supervisory_js_bounds_namespacing_flush_unicode_and_async_reply(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not on PATH")
        mod_url = (ROOT / "desktop" / "ui" / "js" / "supervisory.js").resolve().as_uri()
        support_url = (ROOT / "desktop" / "tests" / "js" / "support.mjs").resolve().as_uri()
        script = (
            f'import assert from "node:assert/strict";\n'
            f'import {{ createQuietWindowScheduler, createSupervisoryState, effectCardToApprovalLines, '
            f'renderSupervisoryView, validateGainCostOptions }} from "{mod_url}";\n'
            f'import {{ windowDocument }} from "{support_url}";\n'
            'const baseOpt = (id, val) => ({ option_id: id, params_digest: "sha256:" + "a".repeat(64),\n'
            '  gain: [{ kind: "files_touched", value: val, source_event_id: "e1" }], cost: [] });\n'
            'for (const bad of [null, NaN, Infinity, -Infinity, {}, [], "", "   ", [""], [null]]) {\n'
            '  assert.throws(() => validateGainCostOptions([baseOpt("a", bad), baseOpt("b", 1)]), '
            '{ code: "E_CARD_UNSOURCED_FIELD" });\n'
            '}\n'
            'const model = { action: "Save", target: { kind: "file", ref: "a" }, params_rows: [],\n'
            '  params_digest: "sha256:" + "b".repeat(64) };\n'
            'const l1 = effectCardToApprovalLines(model, [baseOpt("a", ["a, b"]), baseOpt("b", 1)]);\n'
            'const l2 = effectCardToApprovalLines(model, [baseOpt("a", ["a", "b"]), baseOpt("b", 1)]);\n'
            'assert.notEqual(l1.find((l) => l.text.includes("files_touched")).text,\n'
            '  l2.find((l) => l.text.includes("files_touched")).text);\n'
            'for (const cfg of [{ burst: Infinity }, { burst: NaN }, { burst: -1 }, '
            '{ ratePerHr: -1 }, { ratePerHr: Infinity }, { burst: "2" }]) {\n'
            '  assert.throws(() => createQuietWindowScheduler(cfg), { code: "E_BANNER_QUIET_WINDOW" });\n'
            '}\n'
            'const ns = createQuietWindowScheduler({ burst: 0, ratePerHr: 0 });\n'
            'assert.throws(() => ns.enqueue({ id: "proj", title: "A" }, { typing: true }, 0), '
            '{ code: "E_BANNER_QUIET_WINDOW" });\n'
            'assert.throws(() => ns.enqueue({ id: "b2", project_id: "proj", title: "B" }, { typing: true }, 0), '
            '{ code: "E_BANNER_QUIET_WINDOW" });\n'
            'assert.equal(ns.state().queue.length, 2);\n'
            'for (const badNow of [NaN, Infinity, -Infinity, "0"]) {\n'
            '  assert.throws(() => ns.flush({}, badNow), { code: "E_BANNER_QUIET_WINDOW" });\n'
            '}\n'
            'assert.equal(ns.state().banners.length, 0);\n'
            'assert.throws(() => ns.enqueue({ id: "proj", title: "A" }, {}, 0), { code: "E_UX_ALARM_BUDGET" });\n'
            'assert.throws(() => ns.enqueue({ id: "b2", project_id: "proj", title: "B" }, {}, 0), '
            '{ code: "E_UX_ALARM_BUDGET" });\n'
            'const digs = ns.state().digestStories;\n'
            'assert.equal(digs.length, 2);\n'
            'assert.notEqual(digs[0].id, digs[1].id);\n'
            'const ov = createQuietWindowScheduler({ burst: 2, ratePerHr: 6 });\n'
            'ov.enqueue({ id: "x1" }, {}, -1e308);\n'
            'assert.throws(() => ov.enqueue({ id: "x2" }, {}, 1e308), { code: "E_BANNER_QUIET_WINDOW" });\n'
            'const emojiStr = "a".repeat(4095) + String.fromCodePoint(0x1f600);\n'
            'const doc = windowDocument();\n'
            'const root = doc.getElementById("supervisory-root");\n'
            'let settled = false;\n'
            'const sent = [];\n'
            'const state = createSupervisoryState({ stories: [{ id: "s1", ring_state: "unseen" }],\n'
            '  localAnnotations: { s1: emojiStr }, reducedMotion: true });\n'
            'assert.equal(state.localAnnotations.get("s1").length, 4095);\n'
            'assert.equal(state.localAnnotations.get("s1").isWellFormed(), true);\n'
            'renderSupervisoryView(doc, root, state, { async onAction(a, d) {\n'
            '  await new Promise((r) => setTimeout(r, 20)); settled = true; sent.push([a, d]);\n'
            '} });\n'
            'const byTag = (t) => root.find((n) => n.tagName === t);\n'
            'byTag("BUTTON").find((b) => b.textContent === "Actions").click();\n'
            'const [note] = byTag("INPUT");\n'
            'note.value = "n".repeat(6000);\n'
            'note.listeners.get("input")[0]();\n'
            'assert.equal(state.localAnnotations.get("s1").length, 4096);\n'
            'assert.equal(note.value.length, 4096);\n'
            'const [reply] = byTag("TEXTAREA");\n'
            'reply.value = "   ";\n'
            'await byTag("BUTTON").find((b) => b.textContent === "Send reply").click();\n'
            'assert.deepEqual(sent, []);\n'
            'reply.value = emojiStr;\n'
            'await byTag("BUTTON").find((b) => b.textContent === "Send reply").click();\n'
            'assert.equal(settled, true);\n'
            'assert.equal(sent.length, 1);\n'
            'assert.equal(sent[0][1].text.length, 4095);\n'
            'assert.equal(sent[0][1].text.isWellFormed(), true);\n'
        )
        done = subprocess.run(
            [node, "--input-type=module", "-e", script],
            cwd=ROOT, capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
