"""Dedicated P2 regression tests for workspace binding persistence and bounded directory enumeration.

Covers:
1. Retaining keyed-start workspace bindings across ``start_failed`` retries, LRU cache eviction,
   daemon restarts, unbound-to-bound mismatches, tampered binding files, and concurrent 3.14t races;
2. Streaming bounded ``os.scandir`` enumeration before sorting (for both path-based and POSIX
   ``dir_fd`` walkers), ensuring zero full-directory materialization, zero stacked open iterators,
   explicit truncation metadata, and zero false deletions on ``t1`` truncation.
"""

from __future__ import annotations

import os
import pathlib
import stat
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.api import ControlAPI
from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
from recursion_core.daemon import launcher as daemon_launcher
from recursion_core.daemon.control_adapter import DaemonControl, RouteStarter
from recursion_core.workspace import _flight_workspace_capture as ws_capture


class _NoRowDaemonRegistry:
    def get(self, run_id: str):
        raise KeyError(run_id)


class _EmptyKillTree:
    def kill(self, cgroup: str) -> None:
        del cgroup

    def confirm_empty(self, cgroup: str, timeout_s: float) -> str:
        del cgroup, timeout_s
        return EMPTY


class _CountingScandir:
    """Wrapper around ``os.scandir`` tracking yielded entries and concurrent open iterators."""

    def __init__(self, orig_scandir, *, forbid_names: tuple[str, ...] = ()) -> None:
        self._orig = orig_scandir
        self._forbid = forbid_names
        self.yielded = 0
        self.open_now = 0
        self.max_open = 0
        self.calls = 0

    def __call__(self, path="."):
        if isinstance(path, (str, os.PathLike)):
            base = os.path.basename(os.fspath(path))
            if base in self._forbid:
                raise AssertionError(f"scandir called on excluded dir: {path}")
        self.calls += 1
        inner = self._orig(path)
        parent = self

        class _Iter:
            def __enter__(self):
                parent.open_now += 1
                parent.max_open = max(parent.max_open, parent.open_now)
                inner.__enter__()
                return self

            def __exit__(self, *exc):
                parent.open_now -= 1
                return inner.__exit__(*exc)

            def __iter__(self):
                return self

            def __next__(self):
                item = next(inner)
                parent.yielded += 1
                return item

        return _Iter()


class FlightWorkspaceP2RegressionTests(unittest.TestCase):
    def _make_control(self, state_dir: pathlib.Path, registry: InMemoryRunRegistry, fail_flag: list[bool], launched: list[tuple[str, pathlib.Path | None]]):
        routes = {"claude_code": {"deadline_s": 10.0, "route": {"model": "m", "connection": {"kind": "subscription"}}}}

        class _RouteSvc:
            def handle(self, req: dict) -> dict:
                ctx = daemon_launcher._current.ctx
                if fail_flag[0]:
                    return {"status": "error", "code": "launch_boom", "detail": "simulated_first_failure"}
                launched.append((req["request_id"], ctx.working_directory))
                (state_dir / "runs" / req["request_id"]).mkdir(parents=True, exist_ok=True)
                proc = SimpleNamespace(fenced=[], _stop_returned=False, fence=lambda _r: None, close=lambda: None)
                ctx.launched(f"/live/recursion-run-{req['request_id']}.service", proc)
                return {"status": "ok", "code": None, "exit_code": 0}

        daemon = SimpleNamespace(
            closed=False, registry=_NoRowDaemonRegistry(),
            reconcile=lambda _r: SimpleNamespace(state="terminated"),
        )
        starter = RouteStarter(_RouteSvc(), routes, daemon, state_dir, start_timeout_s=5.0, exit_grace_s=0.1)
        api = ControlAPI(registry, _EmptyKillTree(), starter, clock=lambda: 1000.0)
        ctrl = DaemonControl(api, registry, daemon, starter, state_dir, routes=routes)
        return ctrl, starter

    def _wait_idle(self, starter: RouteStarter, run_id: str) -> None:
        dl = time.monotonic() + 5.0
        while starter.active(run_id) and time.monotonic() < dl:
            time.sleep(0.01)

    def test_failed_start_retains_workspace_binding_across_retry_eviction_and_restart(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-p2-bind-") as tmp:
            state_dir = pathlib.Path(tmp)
            ws_a, ws_b = state_dir / "workspaces" / "ws-a", state_dir / "workspaces" / "ws-b"
            ws_a.mkdir(parents=True)
            ws_b.mkdir(parents=True)
            ws_a_real = pathlib.Path(os.path.realpath(str(ws_a)))
            (state_dir / "flight").mkdir()

            registry = InMemoryRunRegistry()
            fail_flag = [True]
            launched: list[tuple[str, pathlib.Path | None]] = []
            ctrl, starter = self._make_control(state_dir, registry, fail_flag, launched)

            # 1. Exact Codex repro: first keyed start returns start_failed in workspace A.
            r1 = ctrl.call("run.start", {
                "tenant": "t1", "engine": "claude_code", "prompt": "deploy",
                "client_key": "k-fail", "workspace_dir": str(ws_a),
            })
            self.assertEqual(r1["code"], "start_failed", r1)
            rid1 = r1["run_id"]
            self._wait_idle(starter, rid1)
            self.assertEqual(launched, [])
            binding_path = state_dir / "runs" / rid1 / "workspace_binding.json"
            self.assertTrue(binding_path.is_file())

            # 2. Retry with same tenant/client_key/engine/prompt in workspace B MUST refuse with client_key_reused!
            fail_flag[0] = False
            r2 = ctrl.call("run.start", {
                "tenant": "t1", "engine": "claude_code", "prompt": "deploy",
                "client_key": "k-fail", "workspace_dir": str(ws_b),
            })
            self.assertEqual(r2, {"code": "request_invalid", "detail": "client_key_reused"})
            self.assertEqual(launched, [])

            # 3. Retry omitting workspace_dir (switching A -> None) MUST also refuse with client_key_reused!
            r3 = ctrl.call("run.start", {
                "tenant": "t1", "engine": "claude_code", "prompt": "deploy", "client_key": "k-fail",
            })
            self.assertEqual(r3, {"code": "request_invalid", "detail": "client_key_reused"})

            # 4. Simulated LRU cache eviction: clearing in-memory cache still refuses ws_b from durable binding!
            ctrl._start_key_workspaces.clear()
            r4 = ctrl.call("run.start", {
                "tenant": "t1", "engine": "claude_code", "prompt": "deploy",
                "client_key": "k-fail", "workspace_dir": str(ws_b),
            })
            self.assertEqual(r4, {"code": "request_invalid", "detail": "client_key_reused"})

            # 5. Simulated daemon restart: fresh DaemonControl over same state_dir & retained registry!
            ctrl2, starter2 = self._make_control(state_dir, registry, fail_flag, launched)
            r5 = ctrl2.call("run.start", {
                "tenant": "t1", "engine": "claude_code", "prompt": "deploy",
                "client_key": "k-fail", "workspace_dir": str(ws_b),
            })
            self.assertEqual(r5, {"code": "request_invalid", "detail": "client_key_reused"})

            # 6. Retrying in the ORIGINAL workspace A relaunches under the EXACT SAME run_id and succeeds!
            r6 = ctrl2.call("run.start", {
                "tenant": "t1", "engine": "claude_code", "prompt": "deploy",
                "client_key": "k-fail", "workspace_dir": str(ws_a),
            })
            self.assertEqual(r6["code"], "started", r6)
            self.assertEqual(r6["run"]["run_id"], rid1)
            self._wait_idle(starter2, rid1)
            self.assertEqual(launched, [(rid1, ws_a_real)])

            # 7. Launch refusal (invalid workspace_dir = flight dir) also pins key so retry in ws_b is refused.
            r_inv = ctrl2.call("run.start", {
                "tenant": "t1", "engine": "claude_code", "prompt": "p",
                "client_key": "k-inv", "workspace_dir": str(state_dir / "flight"),
            })
            self.assertEqual(r_inv["code"], "start_failed")
            self.assertEqual(
                ctrl2.call("run.start", {
                    "tenant": "t1", "engine": "claude_code", "prompt": "p",
                    "client_key": "k-inv", "workspace_dir": str(ws_b),
                }),
                {"code": "request_invalid", "detail": "client_key_reused"},
            )

            # 8. Keyed start WITHOUT workspace_dir pins unbound (None) across restart without creating a file.
            r_none = ctrl2.call("run.start", {
                "tenant": "t1", "engine": "claude_code", "prompt": "p-none", "client_key": "k-none",
            })
            self.assertEqual(r_none["code"], "started")
            rid_none = r_none["run"]["run_id"]
            self._wait_idle(starter2, rid_none)
            self.assertFalse((state_dir / "runs" / rid_none / "workspace_binding.json").exists())
            ctrl3, _starter3 = self._make_control(state_dir, registry, fail_flag, launched)
            self.assertEqual(
                ctrl3.call("run.start", {
                    "tenant": "t1", "engine": "claude_code", "prompt": "p-none",
                    "client_key": "k-none", "workspace_dir": str(ws_a),
                }),
                {"code": "request_invalid", "detail": "client_key_reused"},
            )
            r_none_dup = ctrl3.call("run.start", {
                "tenant": "t1", "engine": "claude_code", "prompt": "p-none", "client_key": "k-none",
            })
            self.assertEqual(r_none_dup["code"], "started")
            self.assertTrue(r_none_dup.get("duplicate"))

            # 9. Preflight-rejected request retains NO record in ControlAPI, so key stays usable.
            self.assertEqual(
                ctrl3.call("run.start", {
                    "tenant": "t1", "engine": "claude_code", "prompt": "",
                    "client_key": "k-pre", "workspace_dir": str(ws_a),
                })["code"],
                "request_invalid",
            )
            r_pre = ctrl3.call("run.start", {
                "tenant": "t1", "engine": "claude_code", "prompt": "valid",
                "client_key": "k-pre", "workspace_dir": str(ws_b),
            })
            self.assertEqual(r_pre["code"], "started")
            self._wait_idle(_starter3, r_pre["run"]["run_id"])

            # 10. Tampered/corrupt binding file refuses workspace reuse safely.
            binding_path.write_text("{corrupt", encoding="utf-8")
            ctrl3._start_key_workspaces.clear()
            self.assertEqual(
                ctrl3.call("run.start", {
                    "tenant": "t1", "engine": "claude_code", "prompt": "deploy",
                    "client_key": "k-fail", "workspace_dir": str(ws_a),
                }),
                {"code": "request_invalid", "detail": "client_key_reused"},
            )

    def test_bounded_scandir_enumeration_caps_large_dirs_in_path_and_fd_walkers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-p2-scan-") as tmp:
            root = pathlib.Path(tmp)
            # Case 1: Large root directory stops scanning immediately at max_scan_entries + 1!
            big_root = root / "big_root"
            big_root.mkdir()
            for idx in range(240):
                (big_root / f"f{idx:04d}.txt").write_text(f"{idx}\n", encoding="ascii")

            counter = _CountingScandir(os.scandir)
            with (
                mock.patch.object(os, "scandir", side_effect=counter),
                mock.patch.object(os, "listdir", side_effect=AssertionError("os.listdir must not be called")),
            ):
                snap = ws_capture.capture_workspace_snapshot(big_root, max_scan_entries=30, by_fd=False)
            self.assertTrue(snap.truncated)
            self.assertEqual(snap.truncation_reason, "max_scan_entries_exceeded")
            self.assertTrue(snap.scan_stopped_early)
            self.assertEqual(counter.yielded, 31)
            self.assertEqual(counter.open_now, 0)
            self.assertEqual(counter.max_open, 1)
            self.assertEqual(snap.file_count, 30)

            # Truncated t1 against full t0 produces ZERO false deletions.
            t0_full = ws_capture.capture_workspace_snapshot(big_root, max_scan_entries=500, by_fd=False)
            diff_trunc = ws_capture.compute_workspace_diff(t0_full, snap)
            self.assertEqual(diff_trunc.deleted_count, 0)
            self.assertGreater(len(diff_trunc.omitted_paths), 0)

            # Case 2: Child directory truncation + excluded dir never scanned!
            nested = root / "nested"
            (nested / "big_child").mkdir(parents=True)
            (nested / "node_modules").mkdir(parents=True)
            for idx in range(4):
                (nested / f"top{idx}.txt").write_text("top\n", encoding="ascii")
            for idx in range(180):
                (nested / "big_child" / f"c{idx:04d}.txt").write_text("c\n", encoding="ascii")
                (nested / "node_modules" / f"nm{idx:04d}.js").write_text("nm\n", encoding="ascii")

            counter2 = _CountingScandir(os.scandir, forbid_names=("node_modules",))
            with (
                mock.patch.object(os, "scandir", side_effect=counter2),
                mock.patch.object(os, "listdir", side_effect=AssertionError("os.listdir must not be called")),
            ):
                snap2 = ws_capture.capture_workspace_snapshot(nested, max_scan_entries=20, by_fd=False)
            self.assertTrue(snap2.truncated)
            self.assertEqual(snap2.truncation_reason, "max_scan_entries_exceeded")
            # Root has 6 entries (4 files + big_child + node_modules), leaving 14 budget for big_child (+1 trigger = 15).
            self.assertEqual(counter2.yielded, 21)
            self.assertEqual(counter2.open_now, 0)
            self.assertEqual(counter2.max_open, 1)

            # Case 3: POSIX dir_fd walker (_walk_by_fd) also streams bounded os.scandir and closes all dir FDs!
            if ws_capture._by_fd_supported():
                counter3 = _CountingScandir(os.scandir, forbid_names=("node_modules",))
                with (
                    mock.patch.object(os, "scandir", side_effect=counter3),
                    mock.patch.object(os, "listdir", side_effect=AssertionError("os.listdir must not be called")),
                ):
                    snap_fd = ws_capture.capture_workspace_snapshot(nested, max_scan_entries=20, by_fd=True)
                self.assertTrue(snap_fd.truncated)
                self.assertEqual(snap_fd.truncation_reason, "max_scan_entries_exceeded")
                self.assertEqual(counter3.yielded, 21)
                self.assertEqual(counter3.open_now, 0)
                self.assertEqual(counter3.max_open, 1)
            else:
                # Exercise _walk_by_fd directly via lightweight virtual POSIX fd layer on Windows.
                fd_to_path: dict[int, str] = {}
                next_fd = [100]
                root_real = os.path.realpath(str(nested))
                orig_open, orig_close, orig_fstat, orig_stat, orig_lstat, orig_scandir = (
                    os.open, os.close, os.fstat, os.stat, os.lstat, os.scandir,
                )
                counter_fd = _CountingScandir(lambda fd: orig_scandir(fd_to_path[fd]), forbid_names=("node_modules",))

                def _v_open(p, flags, *, dir_fd=None):
                    full = os.path.join(fd_to_path[dir_fd], p) if dir_fd is not None else p
                    if os.path.isdir(full):
                        fid = next_fd[0]
                        next_fd[0] += 1
                        fd_to_path[fid] = full
                        return fid
                    return orig_open(full, os.O_RDONLY | getattr(os, "O_BINARY", 0))

                def _v_stat(p, *, dir_fd=None, follow_symlinks=True):
                    full = os.path.join(fd_to_path[dir_fd], p) if dir_fd is not None else p
                    return orig_lstat(full) if not follow_symlinks else orig_stat(full)

                def _v_fstat(fd):
                    return orig_lstat(fd_to_path[fd]) if fd in fd_to_path else orig_fstat(fd)

                def _v_close(fd):
                    if fd in fd_to_path:
                        del fd_to_path[fd]
                    else:
                        orig_close(fd)

                state = ws_capture._ScanState(512, 262144, 1048576, 64, 20)
                with (
                    mock.patch.object(os, "O_DIRECTORY", 0x10000, create=True),
                    mock.patch.object(os, "O_NOFOLLOW", 0x20000, create=True),
                    mock.patch.object(os, "O_NONBLOCK", 0x40000, create=True),
                    mock.patch.object(os, "open", side_effect=_v_open),
                    mock.patch.object(os, "stat", side_effect=_v_stat),
                    mock.patch.object(os, "fstat", side_effect=_v_fstat),
                    mock.patch.object(os, "close", side_effect=_v_close),
                    mock.patch.object(os, "scandir", side_effect=counter_fd),
                    mock.patch.object(os, "listdir", side_effect=AssertionError("os.listdir must not be called")),
                ):
                    ws_capture._walk_by_fd(root_real, "/workspace", state)
                self.assertTrue(state.truncated)
                self.assertEqual(state.truncation_reason, "max_scan_entries_exceeded")
                self.assertEqual(counter_fd.yielded, 21)
                self.assertEqual(counter_fd.open_now, 0)
                self.assertEqual(counter_fd.max_open, 1)
                self.assertEqual(fd_to_path, {})

    def test_concurrent_keyed_start_workspace_race_never_switches_workspace(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ws-p2-race-") as tmp:
            state_dir = pathlib.Path(tmp)
            ws_a, ws_b = state_dir / "workspaces" / "race-a", state_dir / "workspaces" / "race-b"
            ws_a.mkdir(parents=True)
            ws_b.mkdir(parents=True)
            registry = InMemoryRunRegistry()
            launched: list[tuple[str, pathlib.Path | None]] = []
            ctrl, starter = self._make_control(state_dir, registry, [False], launched)

            barrier = threading.Barrier(4)
            results: list[dict] = []
            res_lock = threading.Lock()

            def _call(ws: pathlib.Path) -> None:
                barrier.wait(timeout=10.0)
                ans = ctrl.call("run.start", {
                    "tenant": "t1", "engine": "claude_code", "prompt": "race",
                    "client_key": "k-race", "workspace_dir": str(ws),
                })
                with res_lock:
                    results.append(ans)

            threads = [
                threading.Thread(target=_call, args=(ws_a if i < 2 else ws_b,))
                for i in range(4)
            ]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=15.0)
                self.assertFalse(th.is_alive())
            started_ids = {r["run"]["run_id"] for r in results if r.get("code") == "started"}
            self.assertEqual(len(started_ids), 1, results)
            rid = next(iter(started_ids))
            self._wait_idle(starter, rid)
            # Exactly one workspace won, and every call naming the other workspace was refused with client_key_reused.
            self.assertEqual(len(launched), 1)
            refused = [r for r in results if r == {"code": "request_invalid", "detail": "client_key_reused"}]
            self.assertEqual(len(refused), 2, results)


if __name__ == "__main__":
    unittest.main()
