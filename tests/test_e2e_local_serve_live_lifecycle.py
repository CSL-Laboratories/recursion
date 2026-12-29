#!/usr/bin/env python3
"""Cross-OS live local-serve --with-gui E2E lifecycle, GUI auth, and restart tests.

Starts a real live local-serve --with-gui subprocess on isolated temporary state and runtime
directories, verifies control run.list, GUI 401/200 bearer auth, clean stdin-EOF shutdown with
endpoint/token cleanup, and clean second-boot restart on the same state directory.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlsplit

REPO = Path(__file__).resolve().parents[1]
CORE = REPO / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

from recursion_core.daemon._local_transport import CheckedLocalControlAPI  # noqa: E402
from recursion_core.events import db as events_db  # noqa: E402


def _python_prefix() -> list[str]:
    return [sys.executable, *(["-X", "gil=0"] if sys._xoptions.get("gil") == "0" else []), "-X", "utf8", "-B"]


def _child_env(stub_dir: Path | None = None) -> dict[str, str]:
    env = {
        k: v for k, v in os.environ.items()
        if not k.upper().startswith(("PYTHON", "RECURSION_"))
    }
    parts = [str(CORE)]
    if stub_dir is not None:
        parts.insert(0, str(stub_dir))
    env["PYTHONPATH"] = os.pathsep.join(parts)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _read_ready_json(proc: subprocess.Popen[str], timeout_s: float = 15.0) -> dict[str, object]:
    assert proc.stdout is not None
    lines: list[str] = []

    def _read_one() -> None:
        with contextlib.suppress(OSError, ValueError):
            lines.append(proc.stdout.readline())

    reader = threading.Thread(target=_read_one, daemon=True)
    reader.start()
    reader.join(timeout=timeout_s)
    if reader.is_alive():
        raise AssertionError(f"local-serve did not emit readiness JSON within {timeout_s}s")
    raw = lines[0].strip() if lines else ""
    if not raw:
        err = proc.stderr.read() if proc.stderr is not None else ""
        raise AssertionError(f"local-serve exited without readiness JSON (rc={proc.poll()}): {err}")
    return json.loads(raw)


def _cleanup_proc(proc: subprocess.Popen[str] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=5.0)
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe is not None:
            with contextlib.suppress(OSError):
                pipe.close()


def _http_get(gui_url: str, path: str, *, bearer: str | None = None) -> tuple[int, str, str]:
    parsed = urlsplit(gui_url)
    assert parsed.hostname == "127.0.0.1" and parsed.port is not None
    headers = {"Sec-Fetch-Site": "none"}
    if bearer is not None:
        headers["Authorization"] = f"Bearer {bearer}"
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5.0)
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        csp = resp.getheader("Content-Security-Policy") or ""
        return resp.status, csp, body
    finally:
        conn.close()


class LocalServeLiveLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rc-live-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()
        self.wal_affected = events_db.sqlite_wal_affected(sqlite3.sqlite_version)

    def _spawn_live(
        self, state_dir: Path, runtime_dir: Path, *, env: dict[str, str],
    ) -> subprocess.Popen[str]:
        return subprocess.Popen(
            [
                *_python_prefix(), "-m", "recursion_core._entrypoints",
                "local-serve",
                "--state-dir", str(state_dir),
                "--runtime-dir", str(runtime_dir),
                "--with-gui",
            ],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env,
        )

    def test_host_sqlite_contract_local_serve_with_gui_once(self) -> None:
        state_dir = self.tmp / "hs"
        runtime_dir = self.tmp / "hr"
        res = subprocess.run(
            [
                *_python_prefix(), "-m", "recursion_core._entrypoints",
                "local-serve",
                "--state-dir", str(state_dir),
                "--runtime-dir", str(runtime_dir),
                "--with-gui", "--once",
            ],
            capture_output=True, text=True, env=_child_env(), timeout=25.0,
        )
        expected_rc = 1 if self.wal_affected else 0
        self.assertEqual(res.returncode, expected_rc, f"stderr={res.stderr!r} stdout={res.stdout!r}")
        payload = json.loads(res.stdout.strip())
        if not self.wal_affected:
            self.assertEqual(payload["code"], "ok")
            self.assertTrue(str(payload["gui_url"]).startswith("http://127.0.0.1:"))
            self.assertFalse(Path(payload["endpoint_path"]).exists())
            self.assertFalse(Path(payload["gui_token_path"]).exists())
        else:
            self.assertEqual(payload["code"], "store_sqlite_wal_bug")
            if runtime_dir.exists():
                self.assertEqual([p.name for p in runtime_dir.iterdir() if not p.name.endswith(".lock")], [])

    def test_cleanup_proc_kills_before_closing_blocked_stdout(self) -> None:
        proc = subprocess.Popen(
            [*_python_prefix(), "-c", "import time; time.sleep(25)"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=_child_env(),
        )
        t0 = time.monotonic()
        try:
            with self.assertRaisesRegex(AssertionError, "readiness JSON"):
                _read_ready_json(proc, timeout_s=0.15)
        finally:
            _cleanup_proc(proc)
        self.assertLess(time.monotonic() - t0, 5.0)
        self.assertIsNotNone(proc.poll())
        assert proc.stdout is not None
        self.assertTrue(proc.stdout.closed)

    def test_live_gui_auth_clean_stdin_shutdown_and_second_boot_restart(self) -> None:
        state_dir = self.tmp / "s"
        runtime_dir = self.tmp / "r"
        stub_dir: Path | None = None
        if self.wal_affected:
            stub_dir = self.tmp / "wal_stub"
            stub_dir.mkdir()
            (stub_dir / "sitecustomize.py").write_text(
                'import sqlite3\nsqlite3.sqlite_version = "3.53.1"\n', encoding="ascii",
            )
        env = _child_env(stub_dir)

        proc1: subprocess.Popen[str] | None = None
        proc2: subprocess.Popen[str] | None = None
        try:
            # Boot 1: live control API + GUI 401/200 auth + graceful stdin-EOF teardown.
            proc1 = self._spawn_live(state_dir, runtime_dir, env=env)
            ready1 = _read_ready_json(proc1)
            self.assertEqual(ready1["code"], "ok", ready1)
            self.assertIn(ready1["transport"], ("unix", "loopback_auth"))
            ep1 = Path(str(ready1["endpoint_path"]))
            tok1_path = Path(str(ready1["gui_token_path"]))
            gui1_url = str(ready1["gui_url"])
            self.assertTrue(ep1.exists(), f"missing endpoint file/socket: {ep1}")
            self.assertTrue(tok1_path.is_file(), f"missing GUI token file: {tok1_path}")
            token1 = tok1_path.read_text(encoding="ascii").strip()
            self.assertGreaterEqual(len(token1), 24)

            with CheckedLocalControlAPI(str(ep1)) as api1:
                self.assertEqual(api1.call("run.list", {"limit": 5}), {"code": "ok", "runs": []})

            st_unauth, _csp_u, body_u = _http_get(gui1_url, "/workspace")
            self.assertEqual(st_unauth, 401, body_u)
            self.assertIn("device_not_authenticated", body_u)

            st_wrong, _csp_w, _body_w = _http_get(gui1_url, "/workspace", bearer="wrong-token")
            self.assertEqual(st_wrong, 401)

            st_ok, csp_ok, _body_ok = _http_get(gui1_url, "/workspace", bearer=token1)
            self.assertEqual(st_ok, 200)
            self.assertIn("default-src 'none'", csp_ok)

            st_root, _csp_r, _body_r = _http_get(gui1_url, "/", bearer=token1)
            self.assertEqual(st_root, 200)

            assert proc1.stdin is not None
            proc1.stdin.close()
            proc1.stdin = None
            _out1, err1 = proc1.communicate(timeout=15.0)
            self.assertEqual((proc1.returncode, err1), (0, ""))
            self.assertFalse(ep1.exists(), f"endpoint remained after clean exit: {ep1}")
            self.assertFalse(tok1_path.exists(), f"GUI token remained after clean exit: {tok1_path}")

            # Boot 2 against the same state and runtime directories: clean restart & token rotation.
            proc2 = self._spawn_live(state_dir, runtime_dir, env=env)
            ready2 = _read_ready_json(proc2)
            self.assertEqual(ready2["code"], "ok", ready2)
            ep2 = Path(str(ready2["endpoint_path"]))
            tok2_path = Path(str(ready2["gui_token_path"]))
            gui2_url = str(ready2["gui_url"])
            self.assertTrue(ep2.exists())
            self.assertTrue(tok2_path.is_file())
            token2 = tok2_path.read_text(encoding="ascii").strip()
            self.assertNotEqual(token2, token1)

            with CheckedLocalControlAPI(str(ep2)) as api2:
                self.assertEqual(api2.call("run.list", {"limit": 5}), {"code": "ok", "runs": []})

            st_old, _csp_o, _body_o = _http_get(gui2_url, "/workspace", bearer=token1)
            self.assertEqual(st_old, 401)
            st_new, _csp_n, _body_n = _http_get(gui2_url, "/workspace", bearer=token2)
            self.assertEqual(st_new, 200)

            assert proc2.stdin is not None
            proc2.stdin.close()
            proc2.stdin = None
            _out2, err2 = proc2.communicate(timeout=15.0)
            self.assertEqual((proc2.returncode, err2), (0, ""))
            self.assertFalse(ep2.exists(), f"endpoint remained after second clean exit: {ep2}")
            self.assertFalse(tok2_path.exists(), f"GUI token remained after second clean exit: {tok2_path}")
        finally:
            _cleanup_proc(proc1)
            _cleanup_proc(proc2)


if __name__ == "__main__":
    unittest.main()
