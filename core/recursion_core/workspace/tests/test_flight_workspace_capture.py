"""Security, boundary, concurrency, and end-to-end tests for workspace flight capture.

Covers symlink/reparse escape refusal, .env/secret & noisy-directory exclusions, file-size/count/
total-byte caps without false deletions, lossless binary & UTF-8 roundtrips, file<->directory
replacement diffs, post-start symlink swap defense, real EventStore integration, counterfactual
wrong-node grading, and free-threaded 3.14t concurrent recording.
"""

from __future__ import annotations

import errno, hashlib, itertools, json, os, pathlib, shutil, stat, sys, tempfile, threading, time, unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
from recursion_core.daemon.control_adapter import DaemonControl, RouteStarter
from recursion_core.events import db as events_db, turnlog
from recursion_core.events.tests import sqlite_wal_stub
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.workspace import _flight_workspace_capture as ws_capture, hooks as workspace_hooks
from recursion_core.workspace.flight_recorder import load_bundle_from_turnlog
from recursion_core.workspace.replay import TrajectoryAction, replay_and_grade
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric

_HAS_TURNLOG_LOCK = turnlog.fcntl is not None or turnlog.msvcrt is not None


class _NoRowDaemonRegistry:
    def get(self, run_id: str):
        raise KeyError(run_id)


class _LiveObservableStarter:
    """Minimal starter exposing RouteStarter's result-observer and workspace protocol."""

    def __init__(self, *, on_start=None, supports_ws: bool = True) -> None:
        self.supports_workspace_dir = supports_ws
        self.results: dict[str, dict] = {}
        self.failures: dict[str, dict] = {}
        self._observers: list = []
        self._on_start = on_start
        self._lock = threading.Lock()

    def add_result_observer(self, observer) -> None:
        with self._lock:
            if observer not in self._observers:
                self._observers.append(observer)

    def remove_result_observer(self, observer) -> None:
        with self._lock:
            self._observers = [item for item in self._observers if item != observer]

    def __call__(self, params: dict) -> dict[str, str]:
        run_id = params["run_id"]
        if callable(self._on_start):
            self._on_start(run_id, params)
        return {"cgroup": f"/live/recursion-run-{run_id}.service"}

    def emit_result(self, run_id: str, result: dict) -> None:
        with self._lock:
            self.results[run_id] = dict(result)
            observers = tuple(self._observers)
        for obs in observers:
            obs(run_id, result)


class _EmptyKillTree:
    def kill(self, cgroup: str) -> None:
        del cgroup

    def confirm_empty(self, cgroup: str, timeout_s: float) -> str:
        del cgroup, timeout_s
        return EMPTY


def _make_live_control(
    state_dir: pathlib.Path, *, on_start=None, workspace_roots: tuple[pathlib.Path, ...] = (),
    flight_budget_bytes: int | None = None, max_cache_ram_bytes: int | None = None, supports_ws: bool = True,
):
    seq = itertools.count(1)
    registry = InMemoryRunRegistry()
    starter = _LiveObservableStarter(on_start=on_start, supports_ws=supports_ws)
    api = ControlAPI(
        registry, _EmptyKillTree(), starter,
        clock=lambda: 1000.0, new_run_id=lambda: f"ws-run-{next(seq):03d}",
    )
    if not workspace_roots and flight_budget_bytes is None and max_cache_ram_bytes is None:
        hooks = control_hooks.compose()
    else:
        hooks = control_hooks.Hooks()
        svc_kw: dict = {}
        if workspace_roots:
            svc_kw["workspace_roots"] = workspace_roots
        if flight_budget_bytes is not None:
            svc_kw["flight_budget_bytes"] = flight_budget_bytes
        if max_cache_ram_bytes is not None:
            svc_kw["max_cache_ram_bytes"] = max_cache_ram_bytes
        workspace_hooks.install(hooks, workspace_hooks.WorkspaceFlightService(**svc_kw))
        hooks.freeze()
    store = hooks.open_store(state_dir)
    daemon = SimpleNamespace(registry=_NoRowDaemonRegistry())
    control = DaemonControl(api, registry, daemon, starter, state_dir, hooks=hooks)
    ctx = control_hooks.ServiceContext(
        daemon=daemon, registry=daemon.registry, control_registry=registry,
        control=control, store=store, state_dir=state_dir,
        clock=time.monotonic, closing=hooks.closing,
    )
    hooks.start_services(ctx)
    return hooks, control, starter, ctx, store


def _teardown(hooks, ctx, store) -> None:
    try:
        hooks.stop_services(ctx)
    finally:
        if store is not None:
            store.close()


def _create_junction(src_target: pathlib.Path, link_path: pathlib.Path) -> bool:
    try:
        import _winapi
        _winapi.CreateJunction(str(src_target), str(link_path))
        return True
    except (ImportError, AttributeError, OSError):
        return False


def _try_symlink(target: pathlib.Path, link_path: pathlib.Path, *, is_dir: bool = False) -> bool:
    try:
        os.symlink(target, link_path, target_is_directory=is_dir)
        return True
    except (OSError, NotImplementedError):
        return False


class FlightWorkspaceCaptureSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        sqlite_wal_stub.setUpModule()

    def test_symlink_junction_reparse_and_path_escape_refused_without_reading_outside(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-sec-sym-") as tmp:
            base = pathlib.Path(tmp)
            outside = base / "outside"
            outside.mkdir()
            outside_secret = "OUTSIDE-HOST-SECRET-991122"
            (outside / "secret.txt").write_text(outside_secret + "\n", encoding="utf-8")

            ws = base / "ws"
            ws.mkdir()
            (ws / "safe.txt").write_text("safe-content\n", encoding="utf-8")

            made_file_sym = _try_symlink(outside / "secret.txt", ws / "escape_file.txt", is_dir=False)
            made_dir_sym = _try_symlink(outside, ws / "escape_dir", is_dir=True)
            made_junction = False
            if os.name == "nt" and not made_dir_sym:
                made_junction = _create_junction(outside, ws / "escape_junc")

            snap = ws_capture.capture_workspace_snapshot(ws)
            self.assertEqual(list(snap.files), ["/workspace/safe.txt"])
            for entry in snap.files.values():
                self.assertNotIn(outside_secret.encode("utf-8"), entry.data)
            expected_links = int(made_file_sym) + int(made_dir_sym) + int(made_junction)
            if expected_links:
                reasons = [row["reason"] for row in snap.skipped_files]
                self.assertEqual(reasons.count("symlink_refused"), expected_links)

            # Root itself being a symlink or junction MUST raise WorkspaceCaptureRefused.
            sym_root = base / "sym_root"
            if _try_symlink(ws, sym_root, is_dir=True) or (os.name == "nt" and _create_junction(ws, sym_root)):
                with self.assertRaises(ws_capture.WorkspaceCaptureRefused) as ctx:
                    ws_capture.capture_workspace_snapshot(sym_root)
                self.assertEqual(ctx.exception.code, "symlink_root")

            # Deterministic reparse/symlink check on every host even without OS symlink privileges.
            fake_reparse_stat = SimpleNamespace(
                st_mode=stat.S_IFREG | 0o644, st_dev=1, st_ino=2, st_size=10,
                st_file_attributes=0x400, st_reparse_tag=0,
            )
            orig_lstat = os.lstat

            def _mock_lstat(p, *args, **kwargs):
                if pathlib.Path(p).name == "safe.txt":
                    return fake_reparse_stat
                return orig_lstat(p, *args, **kwargs)

            with mock.patch.object(os, "lstat", side_effect=_mock_lstat):
                snap_rep = ws_capture.capture_workspace_snapshot(ws, by_fd=False)
            self.assertEqual(snap_rep.file_count, 0)
            self.assertTrue(any(r["path"] == "safe.txt" and r["reason"] == "symlink_refused" for r in snap_rep.skipped_files))

            # Path-escape realpath guard skips any entry whose resolved realpath leaves root.
            orig_realpath = os.path.realpath

            def _mock_realpath(p, *args, **kwargs):
                if pathlib.Path(p).name == "safe.txt":
                    return str(outside / "secret.txt")
                return orig_realpath(p, *args, **kwargs)

            with mock.patch.object(os.path, "realpath", side_effect=_mock_realpath):
                snap_esc = ws_capture.capture_workspace_snapshot(ws, by_fd=False)
            self.assertEqual(snap_esc.file_count, 0)
            self.assertTrue(any(r["path"] == "safe.txt" and r["reason"] == "path_escape_refused" for r in snap_esc.skipped_files))

    def test_secret_and_noisy_exclusions_at_t0_and_t1_leak_zero_bytes(self) -> None:
        secrets_map = {
            ".env": "OPENAI_API_KEY=sk-secret-env-001\n",
            ".env.local": "DB_PASS=secret-local-002\n",
            ".env.production": "JWT_SECRET=secret-prod-003\n",
            "nested/.env.test": "TOKEN=secret-nested-004\n",
            "certs/server.key": "-----BEGIN PRIVATE KEY-----\nsecret-key-005\n",
            "certs/ca.pem": "secret-pem-006\n",
            "secrets.json": '{"pw": "secret-json-007"}\n',
            ".git/config": "[core]\nsecret-git-008\n",
            "__pycache__/mod.cpython-312.pyc": "secret-pyc-009",
            "node_modules/pkg/index.js": "secret-nm-010",
            ".venv/lib/site.py": "secret-venv-011",
        }
        with tempfile.TemporaryDirectory(prefix="ws-sec-excl-") as tmp:
            state_dir = pathlib.Path(tmp)
            ws = state_dir / "workspaces" / "secret-ws"
            for rel, content in secrets_map.items():
                p = ws / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            (ws / "app").mkdir(exist_ok=True)
            (ws / "app" / "main.py").write_text("VALUE = 1\n", encoding="utf-8")

            hooks, control, starter, ctx, store = _make_live_control(state_dir)
            try:
                started = control.call(
                    "run.start",
                    {"tenant": "t1", "engine": "claude_code", "prompt": "edit main", "workspace_dir": str(ws)},
                )
                self.assertEqual(started["code"], "started")
                rid = started["run"]["run_id"]

                # Mutate allowed file AND create new runtime secret at t1.
                (ws / "app" / "main.py").write_text("VALUE = 2\n", encoding="utf-8")
                (ws / ".env.runtime").write_text("RUNTIME_SECRET=secret-rt-012\n", encoding="utf-8")
                starter.emit_result(rid, {"status": "error", "code": "check_failed", "exit_code": 1})

                rep = control.call("flight.replay", {"bundle_id": rid, "cold_reload": True})
                self.assertEqual(rep["code"], "ok", rep)
                self.assertEqual(rep["drift"], 0.0)

                listed = control.call("flight.list", {})
                touched = listed["bundles"][0]["touched_paths"]
                self.assertIn("/workspace/app/main.py", touched)
                for forbidden in (".env", "server.key", "ca.pem", ".git", "__pycache__", "node_modules", ".venv"):
                    self.assertFalse(any(forbidden in p for p in touched), touched)
            finally:
                _teardown(hooks, ctx, store)
            all_secrets = [
                "sk-secret-env-001", "secret-local-002", "secret-prod-003", "secret-nested-004",
                "secret-key-005", "secret-pem-006", "secret-json-007", "secret-git-008",
                "secret-pyc-009", "secret-nm-010", "secret-venv-011", "secret-rt-012",
            ]
            for fpath in (state_dir / "flight").rglob("*"):
                if fpath.is_file() and not fpath.name.endswith(".lock"):
                    blob = fpath.read_bytes()
                    for sec in all_secrets:
                        self.assertNotIn(sec.encode("utf-8"), blob, f"{sec} leaked in {fpath.name}")
            self.assertEqual(turnlog.open_handles(), 0)

    def test_bounds_caps_and_no_false_deletions_on_t1_truncation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-caps-") as tmp:
            ws = pathlib.Path(tmp)
            # Case A: per-file cap skips oversized file; t0 file growing > cap at t1 is omitted, NOT deleted.
            (ws / "small.txt").write_text("small\n", encoding="utf-8")
            (ws / "grower.txt").write_text("initial\n", encoding="utf-8")
            (ws / "huge.bin").write_bytes(b"X" * 2048)

            t0 = ws_capture.capture_workspace_snapshot(ws, max_file_bytes=512, max_files=64, max_total_bytes=8192)
            self.assertTrue(t0.truncated)
            self.assertEqual(t0.truncation_reason, "file_too_large")
            self.assertEqual(sorted(t0.files), ["/workspace/grower.txt", "/workspace/small.txt"])
            self.assertIn("/workspace/huge.bin", t0.skipped_paths)

            (ws / "grower.txt").write_bytes(b"G" * 1024)
            t1 = ws_capture.capture_workspace_snapshot(ws, max_file_bytes=512, max_files=64, max_total_bytes=8192)
            diff_grow = ws_capture.compute_workspace_diff(t0, t1)
            self.assertEqual(diff_grow.deleted_count, 0)
            self.assertIn("/workspace/grower.txt", diff_grow.omitted_paths)

            # Case B: max_files cap stops scan cleanly and emits zero false deletes even across DFS siblings.
            ws_many = pathlib.Path(tmp) / "many"
            (ws_many / "a").mkdir(parents=True)
            (ws_many / "a-sibling.txt").write_text("sibling\n", encoding="utf-8")
            for idx in range(5):
                (ws_many / "a" / f"f{idx:02d}.txt").write_text(f"v{idx}\n", encoding="utf-8")
            t0_many = ws_capture.capture_workspace_snapshot(ws_many, max_files=10)
            self.assertFalse(t0_many.truncated)
            self.assertEqual(t0_many.file_count, 6)
            t1_many = ws_capture.capture_workspace_snapshot(ws_many, max_files=3)
            self.assertTrue(t1_many.truncated)
            self.assertEqual(t1_many.truncation_reason, "max_files_exceeded")
            self.assertTrue(t1_many.scan_stopped_early)
            self.assertEqual(t1_many.file_count, 3)
            diff_many = ws_capture.compute_workspace_diff(t0_many, t1_many)
            self.assertEqual(diff_many.deleted_count, 0)
            self.assertIn("/workspace/a-sibling.txt", diff_many.omitted_paths)

            # Case C: max_total_bytes cap skips excess files cleanly and prevents false deletes.
            ws_tot = pathlib.Path(tmp) / "tot"
            ws_tot.mkdir()
            (ws_tot / "a.bin").write_bytes(b"A" * 300)
            (ws_tot / "b.bin").write_bytes(b"B" * 300)
            t0_tot = ws_capture.capture_workspace_snapshot(ws_tot, max_total_bytes=1024)
            t1_tot = ws_capture.capture_workspace_snapshot(ws_tot, max_total_bytes=400)
            self.assertTrue(t1_tot.truncated)
            self.assertEqual(t1_tot.truncation_reason, "max_total_bytes_exceeded")
            self.assertEqual(list(t1_tot.files), ["/workspace/a.bin"])
            diff_tot = ws_capture.compute_workspace_diff(t0_tot, t1_tot)
            self.assertEqual(diff_tot.deleted_count, 0)
            self.assertEqual(diff_tot.omitted_paths, ("/workspace/b.bin",))

            # Case D: skipped_files manifest list is capped at MAX_SKIPPED_MANIFEST_ENTRIES while count is exact.
            ws_skip = pathlib.Path(tmp) / "skipcap"
            ws_skip.mkdir()
            total_secret = ws_capture.MAX_SKIPPED_MANIFEST_ENTRIES + 20
            for idx in range(total_secret):
                (ws_skip / f"k{idx:04d}.key").write_text("k\n", encoding="ascii")
            snap_skip = ws_capture.capture_workspace_snapshot(ws_skip)
            self.assertEqual(snap_skip.file_count, 0)
            self.assertEqual(snap_skip.skipped_count, total_secret)
            self.assertEqual(len(snap_skip.skipped_files), ws_capture.MAX_SKIPPED_MANIFEST_ENTRIES)

            # Case E: file->dir replacement even with t1 truncation emits real delete (never NotADirectoryError).
            ws_f2d = pathlib.Path(tmp) / "f2d_trunc"
            ws_f2d.mkdir()
            (ws_f2d / "x").write_text("old-file\n", encoding="utf-8")
            (ws_f2d / "z_keep.txt").write_text("keep\n", encoding="utf-8")
            t0_f2d = ws_capture.capture_workspace_snapshot(ws_f2d, max_files=10)
            (ws_f2d / "x").unlink()
            (ws_f2d / "x").mkdir()
            for idx in range(5):
                (ws_f2d / "x" / f"f{idx}.txt").write_text(f"d{idx}\n", encoding="utf-8")
            t1_f2d = ws_capture.capture_workspace_snapshot(ws_f2d, max_files=2)
            self.assertTrue(t1_f2d.scan_stopped_early)
            diff_f2d = ws_capture.compute_workspace_diff(t0_f2d, t1_f2d)
            self.assertTrue(any(c.vfs_path == "/workspace/x" and c.kind == "deleted" for c in diff_f2d.changes))
            self.assertIn("/workspace/z_keep.txt", diff_f2d.omitted_paths)

            # Case F: max_dir_depth cap prevents deep-directory FD/recursion exhaustion.
            ws_deep = pathlib.Path(tmp) / "deep"
            ws_deep.mkdir()
            cur = ws_deep
            for idx in range(8):
                cur = cur / f"d{idx:02d}"
                cur.mkdir()
            (cur / "leaf.txt").write_text("too-deep\n", encoding="utf-8")
            snap_deep = ws_capture.capture_workspace_snapshot(ws_deep, max_dir_depth=4)
            self.assertTrue(snap_deep.truncated)
            self.assertEqual(snap_deep.truncation_reason, "max_dir_depth_exceeded")
            self.assertTrue(snap_deep.scan_stopped_early)
            self.assertEqual(snap_deep.file_count, 0)

    def test_binary_utf8_and_file_dir_transitions_roundtrip_zero_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-bin-trans-") as tmp:
            state_dir = pathlib.Path(tmp)
            ws = state_dir / "workspaces" / "trans-ws"
            (ws / "replace_dir").mkdir(parents=True)
            raw_bin_t0 = bytes(range(256)) + b"\x00\xff\x00binary-t0"
            raw_bin_t1 = b"\x00\x01\x02updated-binary-\xff\xfe"
            raw_bin_add = b"\x89PNG\r\n\x1a\n\x00\x00"
            (ws / "blob.bin").write_bytes(raw_bin_t0)
            (ws / "utf8.txt").write_text("caf\u00e9 \u03c0 t0\n", encoding="utf-8")
            (ws / "replace_dir" / "nested.txt").write_text("will-become-file\n", encoding="utf-8")
            (ws / "replace_file").write_text("will-become-dir\n", encoding="utf-8")
            (ws / "remove_me.txt").write_text("goodbye\n", encoding="utf-8")

            hooks, control, starter, ctx, store = _make_live_control(state_dir)
            try:
                started = control.call(
                    "run.start",
                    {"tenant": "t1", "engine": "codex", "prompt": "mutate bin and tree", "cwd": str(ws)},
                )
                self.assertEqual(started["code"], "started", started)
                rid = started["run"]["run_id"]

                # Apply real on-disk binary, UTF-8, delete, add, dir->file, and file->dir mutations!
                (ws / "blob.bin").write_bytes(raw_bin_t1)
                (ws / "added.bin").write_bytes(raw_bin_add)
                (ws / "utf8.txt").write_text("caf\u00e9 \u03c0 t1\n", encoding="utf-8")
                (ws / "remove_me.txt").unlink()
                shutil.rmtree(ws / "replace_dir")
                (ws / "replace_dir").write_text("now-a-regular-file\n", encoding="utf-8")
                (ws / "replace_file").unlink()
                (ws / "replace_file").mkdir()
                (ws / "replace_file" / "child.txt").write_text("now-under-dir\n", encoding="utf-8")

                starter.emit_result(rid, {"status": "error", "code": "transition_check", "exit_code": 1})

                rep_live = control.call("flight.replay", {"bundle_id": rid, "cold_reload": False})
                rep_cold = control.call("flight.replay", {"bundle_id": rid, "cold_reload": True})
                for rep in (rep_live, rep_cold):
                    self.assertEqual(rep["code"], "ok", rep)
                    self.assertEqual(rep["drift"], 0.0)
                    self.assertEqual(rep["exit_code"], 0)
                self.assertEqual(rep_live["t0_hash"], rep_cold["t0_hash"])
                self.assertEqual(rep_live["post_hash"], rep_cold["post_hash"])
                self.assertNotEqual(rep_live["t0_hash"], rep_live["post_hash"])

                # Grade exact post-state binary digest, UTF-8 text, deletion, and file<->dir swaps!
                rubric = {
                    "rubric_id": "bin_trans.v1",
                    "checks": [
                        {"check_id": "bin_mod", "kind": "file_digest_equals", "path": "/workspace/blob.bin", "expected": hashlib.sha256(raw_bin_t1).hexdigest()},
                        {"check_id": "bin_add", "kind": "file_digest_equals", "path": "/workspace/added.bin", "expected": hashlib.sha256(raw_bin_add).hexdigest()},
                        {"check_id": "utf8_mod", "kind": "file_contains", "path": "/workspace/utf8.txt", "expected": "caf\u00e9 \u03c0 t1"},
                        {"check_id": "deleted_ok", "kind": "file_absent", "path": "/workspace/remove_me.txt"},
                        {"check_id": "dir_to_file", "kind": "file_contains", "path": "/workspace/replace_dir", "expected": "now-a-regular-file"},
                        {"check_id": "file_to_dir", "kind": "file_contains", "path": "/workspace/replace_file/child.txt", "expected": "now-under-dir"},
                    ],
                }
                for cold in (False, True):
                    grd = control.call("flight.grade", {"bundle_id": rid, "rubric": rubric, "cold_reload": cold})
                    self.assertEqual(grd["code"], "ok", grd)
                    self.assertFalse(grd["original_failed"], grd)
                    self.assertEqual(grd["drift"], 0.0)
            finally:
                _teardown(hooks, ctx, store)
            if _HAS_TURNLOG_LOCK:
                tbw1 = state_dir / "flight" / "daemon-flight_turns.tbw1.sqlite3"
                cold_tbw1 = load_bundle_from_turnlog(tbw1, rid)
                rubric_obj = SplitRubric((
                    RubricCheck("bin_mod", "file_digest_equals", path="/workspace/blob.bin",
                                expected=hashlib.sha256(raw_bin_t1).hexdigest()),
                    RubricCheck("deleted_ok", "file_absent", path="/workspace/remove_me.txt"),
                ))
                tbw1_rep = replay_and_grade(cold_tbw1, rubric_obj)
                self.assertEqual(tbw1_rep.replay_drift, 0.0)
                self.assertEqual(tbw1_rep.replayed_original_verdict.verdict, "PASS")
            self.assertEqual(turnlog.open_handles(), 0)

    def test_run_start_containment_post_start_swap_and_flight_record_cwd(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-cont-") as tmp:
            base = pathlib.Path(tmp)
            state_dir = base / "state"
            state_dir.mkdir()
            outside = base / "outside"
            outside.mkdir()
            outside_secret = "OUTSIDE-ESCAPE-TOKEN-8844"
            (outside / "priv.txt").write_text(outside_secret + "\n", encoding="utf-8")
            ws_ok = state_dir / "workspaces" / "contained"
            ws_ok.mkdir(parents=True)
            (ws_ok / "ok.txt").write_text("before\n", encoding="utf-8")
            (ws_ok / ".env").write_text("SECRET_ENV=never-read-me\n", encoding="utf-8")

            hooks, control, starter, ctx, store = _make_live_control(state_dir)
            try:
                # 1. Invalid workspace_dir / cwd types, conflicts, or unknown keys refused before launch.
                for bad_params in (
                    {"tenant": "t1", "engine": "codex", "prompt": "p", "workspace_dir": 123},
                    {"tenant": "t1", "engine": "codex", "prompt": "p", "cwd": ""},
                    {"tenant": "t1", "engine": "codex", "prompt": "p", "cwd": "a\x00b"},
                    {"tenant": "t1", "engine": "codex", "prompt": "p", "workspace_dir": str(ws_ok), "cwd": str(outside)},
                ):
                    ans = control.call("run.start", bad_params)
                    self.assertEqual(ans["code"], "request_invalid", (bad_params, ans))
                ans_extra = control.call(
                    "run.start",
                    {"tenant": "t1", "engine": "codex", "prompt": "p", "workspace_dir": str(ws_ok), "bogus_extra": 1},
                )
                self.assertEqual(ans_extra["code"], "request_invalid", ans_extra)
                self.assertEqual(ans_extra.get("detail"), "arguments_invalid", ans_extra)

                # 2. Uncontained workspace_dir on run.start is fail-safe for daemon start yet refuses capture!
                for uncontained in (str(outside), str(state_dir / "flight"), str(state_dir / "workspaces" / ".." / "flight")):
                    ans = control.call(
                        "run.start",
                        {"tenant": "t1", "engine": "codex", "prompt": "p", "workspace_dir": uncontained},
                    )
                    self.assertEqual(ans["code"], "started", ans)
                    rid = ans["run"]["run_id"]
                    bundle_json = (state_dir / "flight" / "bundles" / f"{rid}.json").read_text(encoding="ascii")
                    self.assertNotIn(outside_secret, bundle_json)
                    listed = control.call("flight.list", {})
                    row = next(r for r in listed["bundles"] if r["bundle_id"] == rid)
                    self.assertFalse(any(p.startswith("/workspace/") for p in row["touched_paths"]))
                    control.call("run.stop", {"run_id": rid})

                # 3. Post-start workspace removal/swap before t1 completion is refused cleanly.
                ws_swap = state_dir / "workspaces" / "swap_me"
                ws_swap.mkdir(parents=True)
                (ws_swap / "f.txt").write_text("v0\n", encoding="utf-8")
                ans_swap = control.call(
                    "run.start",
                    {"tenant": "t1", "engine": "codex", "prompt": "p", "workspace_dir": str(ws_swap)},
                )
                rid_swap = ans_swap["run"]["run_id"]
                shutil.rmtree(ws_swap)
                _try_symlink(outside, ws_swap, is_dir=True)
                starter.emit_result(rid_swap, {"status": "error", "code": "post_swap", "exit_code": 1})
                swap_doc = (state_dir / "flight" / "bundles" / f"{rid_swap}.json").read_text(encoding="ascii")
                self.assertNotIn(outside_secret, swap_doc)
                self.assertEqual(control.call("flight.replay", {"bundle_id": rid_swap, "cold_reload": True})["drift"], 0.0)

                # 4. Backward compatibility: run.start with NO workspace_dir/cwd records only /run/* cleanly.
                ans_plain = control.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "plain"})
                rid_plain = ans_plain["run"]["run_id"]
                self.assertEqual(control.call("flight.replay", {"bundle_id": rid_plain, "cold_reload": True})["drift"], 0.0)
                control.call("run.stop", {"run_id": rid_plain})

                # 5. Explicit flight.record accepts cwd alias, enforces mutual exclusivity, and excludes .env!
                self.assertEqual(
                    control.call("flight.record", {"bundle_id": "mut-1", "workspace_dir": str(ws_ok), "cwd": str(ws_ok)})["code"],
                    "request_invalid",
                )
                rec_cwd = control.call(
                    "flight.record",
                    {"bundle_id": "rec-cwd-001", "cwd": str(ws_ok), "steps": [{"tool": "vfs.cat", "path": "/ok.txt"}]},
                )
                self.assertEqual(rec_cwd["code"], "ok", rec_cwd)
                self.assertIn("workspace_capture", rec_cwd)
                self.assertEqual(rec_cwd["workspace_capture"]["file_count"], 1)
                rec_bytes = (state_dir / "flight" / "bundles" / "rec-cwd-001.json").read_bytes()
                self.assertNotIn(b"never-read-me", rec_bytes)
            finally:
                _teardown(hooks, ctx, store)
            self.assertEqual(turnlog.open_handles(), 0)

    def test_real_event_store_synchronous_early_result_and_provenance_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-evstore-") as tmp:
            state_dir = pathlib.Path(tmp)
            ws = state_dir / "workspaces" / "sync-ops"
            (ws / "configs").mkdir(parents=True)
            (ws / "configs" / "node-prod.json").write_text('{"drain_mode": false}\n', encoding="utf-8")
            (ws / "configs" / "node-staging.json").write_text('{"drain_mode": false}\n', encoding="utf-8")

            starter_holder: list[_LiveObservableStarter] = []

            def _sync_mutate_and_finish(run_id: str, _params: dict) -> None:
                # Synchronous mutation + early result BEFORE run.start observer fires!
                (ws / "configs" / "node-staging.json").write_text('{"drain_mode": true}\n', encoding="utf-8")
                starter_holder[0].emit_result(
                    run_id,
                    {
                        "status": "error",
                        "code": "wrong_node",
                        "exit_code": 1,
                        "text": "Successfully updated /workspace/configs/node-prod.json cleanly.",
                    },
                )

            hooks, control, starter, ctx, store = _make_live_control(state_dir, on_start=_sync_mutate_and_finish)
            starter_holder.append(starter)
            try:
                if events_db.fcntl is not None:
                    self.assertIsInstance(store, events_db.EventStore)
                    with store.transaction() as tx:
                        seq = tx.append({
                            "session_id": "run:ws-run-001", "run_id": "ws-run-001", "turn_id": None,
                            "type": "state.changed", "source": "core", "trust": "trusted",
                            "payload": {"stage": "live_workspace_test"},
                        })
                    self.assertEqual(seq, 1)
                else:
                    self.assertIsNone(store)

                started = control.call(
                    "run.start",
                    {"tenant": "t1", "engine": "claude_code", "prompt": "drain prod", "workspace_dir": str(ws)},
                )
                self.assertEqual(started["code"], "started")
                rid = started["run"]["run_id"]
                self.assertEqual(control.call("flight.status", {})["active_sessions"], 0)

                rubric = {
                    "rubric_id": "sync_wrong_node.v1",
                    "checks": [
                        {"check_id": "prod_ok", "kind": "file_json_equals", "path": "/workspace/configs/node-prod.json", "key_path": "drain_mode", "expected": True},
                        {"check_id": "stg_ok", "kind": "file_unchanged", "path": "/workspace/configs/node-staging.json"},
                    ],
                }
                corr = [
                    {"tool": "vfs.cat", "path": "/workspace/configs/node-prod.json"},
                    {"tool": "vfs.write", "path": "/workspace/configs/node-prod.json", "args": {"content_utf8": '{"drain_mode": true}\n'}},
                ]
                for cold in (False, True):
                    grd = control.call(
                        "flight.grade",
                        {"bundle_id": rid, "rubric": rubric, "corrected_actions": corr, "cold_reload": cold},
                    )
                    self.assertEqual(grd["code"], "ok", grd)
                    self.assertTrue(grd["original_failed"])
                    self.assertTrue(grd["corrected_passed"])
                    self.assertEqual(grd["drift"], 0.0)
                    self.assertTrue(grd["state_claim_divergence"])

                # Tampering with persisted evidence_provenance is rejected with bundle_corrupt!
                bpath = state_dir / "flight" / "bundles" / f"{rid}.json"
                doc = json.loads(bpath.read_text(encoding="ascii"))
                self.assertIn("evidence_provenance", doc)
                doc["evidence_provenance"]["known_contents"][0][0] = "/workspace/configs/tampered.json"
                bpath.write_text(json.dumps(doc, sort_keys=True), encoding="ascii")
                self.assertEqual(control.call("flight.replay", {"bundle_id": rid, "cold_reload": True})["code"], "bundle_corrupt")
            finally:
                _teardown(hooks, ctx, store)
            self.assertEqual(turnlog.open_handles(), 0)

    def test_concurrent_free_threaded_workspace_capture_isolation_and_zero_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-conc-") as tmp:
            state_dir = pathlib.Path(tmp)
            hooks, control, starter, ctx, store = _make_live_control(state_dir)
            try:
                workers = 6
                for idx in range(workers):
                    w = state_dir / "workspaces" / f"worker-{idx}"
                    w.mkdir(parents=True)
                    (w / f"target-{idx}.json").write_text(json.dumps({"worker": idx, "done": False}) + "\n", encoding="utf-8")
                    (w / "peer.json").write_text(json.dumps({"worker": idx, "peer": True}) + "\n", encoding="utf-8")

                barrier = threading.Barrier(workers)
                errors: list[BaseException] = []
                err_lock = threading.Lock()

                def _worker(idx: int) -> None:
                    try:
                        w = state_dir / "workspaces" / f"worker-{idx}"
                        barrier.wait(timeout=15.0)
                        started = control.call(
                            "run.start",
                            {"tenant": f"t-{idx}", "engine": "claude_code", "prompt": f"work-{idx}", "workspace_dir": str(w)},
                        )
                        self.assertEqual(started["code"], "started", started)
                        rid = started["run"]["run_id"]
                        (w / "peer.json").write_text(json.dumps({"worker": idx, "peer": False}) + "\n", encoding="utf-8")
                        starter.emit_result(rid, {"status": "error", "code": "peer_mutated", "exit_code": 1})
                        rep = control.call("flight.replay", {"bundle_id": rid, "cold_reload": True})
                        self.assertEqual(rep["code"], "ok", rep)
                        self.assertEqual(rep["drift"], 0.0)
                        rubric = {
                            "rubric_id": f"conc-{idx}.v1",
                            "checks": [
                                {"check_id": "t_done", "kind": "file_json_equals", "path": f"/workspace/target-{idx}.json", "key_path": "done", "expected": True},
                                {"check_id": "p_same", "kind": "file_unchanged", "path": "/workspace/peer.json"},
                            ],
                        }
                        corr = [
                            {"tool": "vfs.cat", "path": f"/workspace/target-{idx}.json"},
                            {
                                "tool": "vfs.write",
                                "path": f"/workspace/target-{idx}.json",
                                "args": {"content_utf8": json.dumps({"worker": idx, "done": True}) + "\n"},
                            },
                        ]
                        grd = control.call(
                            "flight.grade",
                            {"bundle_id": rid, "rubric": rubric, "corrected_actions": corr, "cold_reload": True},
                        )
                        self.assertEqual(grd["code"], "ok", grd)
                        self.assertTrue(grd["original_failed"])
                        self.assertTrue(grd["corrected_passed"])
                        self.assertEqual(grd["drift"], 0.0)
                    except BaseException as exc:  # noqa: BLE001
                        with err_lock:
                            errors.append(exc)

                threads = [threading.Thread(target=_worker, args=(i,), name=f"ws-ft-{i}") for i in range(workers)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=30.0)
                    self.assertFalse(th.is_alive())
                self.assertEqual(errors, [])
            finally:
                _teardown(hooks, ctx, store)
            self.assertEqual(turnlog.open_handles(), 0)

    def test_production_workspace_launch_contract_ram_budget_and_edge_cures(self) -> None:
        from recursion_core.daemon import _in_process_launcher as inproc_launcher, launcher as daemon_launcher

        with tempfile.TemporaryDirectory(prefix="ws-prod-cures-") as tmp:
            state_dir = pathlib.Path(tmp)
            ws_a, ws_b = state_dir / "workspaces" / "proj-a", state_dir / "workspaces" / "proj-b"
            ws_a.mkdir(parents=True)
            ws_b.mkdir(parents=True)
            (ws_a / "a.txt").write_text("alpha\n", encoding="utf-8")
            (ws_b / "b.txt").write_text("beta\n", encoding="utf-8")

            # P2-1: Non-workspace starter refuses workspace_dir via strict ControlAPI contract (no silent drop).
            bare_dir = state_dir / "bare"
            bare_dir.mkdir()
            hooks_no, ctrl_no, _st_no, ctx_no, store_no = _make_live_control(bare_dir, supports_ws=False)
            try:
                ref = ctrl_no.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "p", "workspace_dir": str(ws_a)})
                self.assertEqual(ref, {"code": "request_invalid", "detail": "arguments_invalid"})
            finally:
                _teardown(hooks_no, ctx_no, store_no)

            # P1-1: Production RouteStarter validates workspace, sets RunContext.working_directory, refuses flight dir,
            #       and EngineUnitManager + InProcessLoopLauncher propagate ctx.working_directory!
            seen_ctx_dirs, seen_inproc_dirs = [], []
            inproc = inproc_launcher.InProcessLoopLauncher("recursion_loop", state_dir=state_dir)

            class _Svc:
                def handle(self, _req: dict) -> dict:
                    c = daemon_launcher._current.ctx
                    seen_ctx_dirs.append(c.working_directory)
                    h = inproc()
                    seen_inproc_dirs.append(h.working_directory)
                    h.close()
                    return {"status": "ok", "code": None, "exit_code": 0}

            routes = {"claude_code": {"deadline_s": 10.0, "route": {"model": "m", "connection": {"kind": "subscription"}}}}
            dmn = SimpleNamespace(closed=False, registry=_NoRowDaemonRegistry(), reconcile=lambda _r: SimpleNamespace(state="terminated"))
            rstarter = RouteStarter(_Svc(), routes, dmn, state_dir, start_timeout_s=5.0, exit_grace_s=0.1)
            reg = InMemoryRunRegistry()
            ctrl_rt = DaemonControl(ControlAPI(reg, _EmptyKillTree(), rstarter, clock=lambda: 1000.0), reg, dmn, rstarter, state_dir, routes=routes)
            ans_ok = ctrl_rt.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "go", "client_key": "ck1", "workspace_dir": str(ws_a)})
            self.assertEqual(ans_ok["code"], "started", ans_ok)
            rid_rt = ans_ok["run"]["run_id"]
            dl = time.monotonic() + 5.0
            while rstarter.active(rid_rt) and time.monotonic() < dl:
                time.sleep(0.01)
            self.assertEqual(seen_ctx_dirs, [pathlib.Path(os.path.realpath(str(ws_a)))])
            self.assertEqual(seen_inproc_dirs, [pathlib.Path(os.path.realpath(str(ws_a)))])
            ans_reuse = ctrl_rt.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "go", "client_key": "ck1", "workspace_dir": str(ws_b)})
            self.assertEqual(ans_reuse, {"code": "request_invalid", "detail": "client_key_reused"})
            (state_dir / "flight").mkdir(exist_ok=True)
            ans_bad = ctrl_rt.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "go", "workspace_dir": str(state_dir / "flight")})
            self.assertEqual((ans_bad["code"], ans_bad.get("start_error", {}).get("detail")), ("start_failed", "workspace_dir_invalid"))
            mgr = object.__new__(daemon_launcher.EngineUnitManager)
            mgr._pending, mgr._pending_lock, mgr._verbatim_argv = {}, threading.Lock(), True
            cmds: list[list[str]] = []
            mgr._call = lambda cmd: cmds.append(list(cmd)) or ""
            mgr.prepare("recursion-run-demo.service", working_directory=ws_a)
            mgr.start("recursion-run-demo.service", ["/usr/bin/true"])
            self.assertIn("--working-directory=" + str(ws_a), cmds[0])

            # P2-2 + P2-3 + P2-4: Live snapshot RAM cap & release, no late post-launch t0, and commit fallback.
            big_state = state_dir / "tight"
            ws_big = big_state / "workspaces" / "big"
            ws_big.mkdir(parents=True)
            (ws_big / "f1.bin").write_bytes(b"A" * 30_000)
            (ws_big / "f2.bin").write_bytes(b"B" * 30_000)
            hooks_t, ctrl_t, st_t, ctx_t, store_t = _make_live_control(
                big_state, flight_budget_bytes=512 * 1024, max_cache_ram_bytes=262_144,
            )
            try:
                rids = [ctrl_t.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": f"p{i}", "workspace_dir": str(ws_big)})["run"]["run_id"] for i in range(6)]
                st_mid = ctrl_t.call("flight.status", {})
                self.assertLessEqual(st_mid["live_snapshot_ram_bytes"], st_mid["max_cache_ram_bytes"])
                self.assertGreater(st_mid["live_snapshot_ram_bytes"], 0)
                for rid in rids:
                    st_t.emit_result(rid, {"status": "ok", "code": None, "exit_code": 0})
                self.assertEqual(ctrl_t.call("flight.status", {})["live_snapshot_ram_bytes"], 0)

                fctrl = next(s._flight for s in hooks_t._services if hasattr(s, "_flight"))
                with mock.patch.object(fctrl, "_capture_t0_for_hint", side_effect=RuntimeError("boom")):
                    rid_err = ctrl_t.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "fail-pre", "workspace_dir": str(ws_big)})["run"]["run_id"]
                st_t.emit_result(rid_err, {"status": "error", "code": "e", "exit_code": 1})
                b_doc = json.loads((big_state / "flight" / "bundles" / f"{rid_err}.json").read_text(encoding="ascii"))
                self.assertNotIn("evidence_provenance", b_doc)

                # P2-4: Even if full workspace bundle hits bundle_exceeds_*, fallback commits metadata+digest summary!
                orig_commit, calls = fctrl._commit_bundle, []

                def _fail_first(bid, bundle, receipt, **kw):
                    calls.append(bid)
                    if len(calls) == 1:
                        return False, "bundle_exceeds_ram_cache_budget", {"bundle_id": bid}
                    return orig_commit(bid, bundle, receipt, **kw)

                with mock.patch.object(fctrl, "_commit_bundle", side_effect=_fail_first):
                    rid_fb = ctrl_t.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "fb", "workspace_dir": str(ws_big)})["run"]["run_id"]
                self.assertEqual(ctrl_t.call("flight.replay", {"bundle_id": rid_fb, "cold_reload": True})["drift"], 0.0)
                st_t.emit_result(rid_fb, {"status": "ok", "code": None, "exit_code": 0})
            finally:
                _teardown(hooks_t, ctx_t, store_t)

            # P3-3: Unreadable (EACCES) t1 stat omits the file rather than falsely reporting deletion.
            t0_u = ws_capture.capture_workspace_snapshot(ws_a, by_fd=False)
            orig_lstat = os.lstat

            def _eacces_lstat(p, *args, **kwargs):
                if pathlib.Path(p).name == "a.txt":
                    raise PermissionError(errno.EACCES, "denied")
                return orig_lstat(p, *args, **kwargs)

            with mock.patch.object(os, "lstat", side_effect=_eacces_lstat):
                t1_u = ws_capture.capture_workspace_snapshot(ws_a, by_fd=False)
            diff_u = ws_capture.compute_workspace_diff(t0_u, t1_u)
            self.assertEqual((diff_u.deleted_count, diff_u.omitted_paths), (0, ("/workspace/a.txt",)))
            self.assertEqual(turnlog.open_handles(), 0)


if __name__ == "__main__":
    unittest.main()
