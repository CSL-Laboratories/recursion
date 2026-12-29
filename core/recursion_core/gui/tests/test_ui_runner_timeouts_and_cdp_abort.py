"""Offline regressions for nested UI timeouts and stalled DevTools HTTP requests."""

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[4]
NODE = shutil.which("node")


class UiRunnerTimeoutTest(unittest.TestCase):
    def _node(self, *args: str, expected: int = 0) -> str:
        if not NODE:
            self.skipTest("node is not on PATH")
        result = subprocess.run(
            [NODE, *args], cwd=REPO, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result.stdout

    def test_nested_fps_timeouts_and_invalid_overrides(self) -> None:
        self._node("--input-type=module", "-e", """
            import assert from "node:assert/strict";
            import childProcess from "node:child_process";
            import { syncBuiltinESMExports } from "node:module";
            import { DEFAULT_FPS_TIMEOUT_MS, runOfflineCi } from "./tools/run_root_test_ui.mjs";
            import { INTERNAL_DEADLINE_MS } from "./desktop/tests/measure_surface_fps.mjs";
            import { runSurfaceFpsCheck } from "./desktop/tests/run_test_ui.mjs";

            assert.equal(INTERNAL_DEADLINE_MS, 82_000);
            assert(DEFAULT_FPS_TIMEOUT_MS > INTERNAL_DEADLINE_MS);
            assert(DEFAULT_FPS_TIMEOUT_MS >= 100_000);
            assert(DEFAULT_FPS_TIMEOUT_MS <= 120_000);  // Python wrapper

            // Capture the actual spawn options without waiting for a full probe.
            const timeouts = [];
            childProcess.spawnSync = (cmd, args, options) => {
              if (args[0].endsWith("measure_surface_fps.mjs")) timeouts.push(options.timeout);
              return { status: 0, stdout: "" };
            };
            syncBuiltinESMExports();
            runSurfaceFpsCheck({ browserDetected: false, quiet: true });
            assert.deepEqual(timeouts, [DEFAULT_FPS_TIMEOUT_MS]);
            const sink = { write() {} };
            for (const fpsTimeoutMs of [undefined, 0, -1, 1.5, "100", NaN, Infinity, 2 ** 53, true]) {
              timeouts.length = 0;
              runOfflineCi(undefined, sink, sink, { fpsTimeoutMs });
              assert.deepEqual(timeouts, [DEFAULT_FPS_TIMEOUT_MS], String(fpsTimeoutMs));
            }
            timeouts.length = 0;
            let reads = 0;
            runOfflineCi(undefined, sink, sink, {
              get fpsTimeoutMs() { return ++reads === 1 ? 1234 : -1; },
            });
            runOfflineCi(undefined, sink, sink, null);
            assert.equal(reads, 1);
            assert.deepEqual(timeouts, [1234, DEFAULT_FPS_TIMEOUT_MS]);
        """)

    def test_short_fps_timeout_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            output = self._node("--input-type=module", "-e", """
                import { mkdirSync, writeFileSync } from "node:fs";
                import { dirname, join } from "node:path";
                import { E2E_SCRIPTS, MEASURE_FPS_RELPATH, runOfflineCi } from "./tools/run_root_test_ui.mjs";

                const root = process.argv[1];
                for (const rel of [...E2E_SCRIPTS, "desktop/tests/js/check_stub.mjs"]) {
                  const file = join(root, rel);
                  mkdirSync(dirname(file), { recursive: true });
                  writeFileSync(file, "");
                }
                writeFileSync(join(root, MEASURE_FPS_RELPATH), "setTimeout(() => {}, 5000);");
                process.exitCode = runOfflineCi(root, process.stdout, process.stderr, { fpsTimeoutMs: 200 });
            """, root, expected=1)
        metrics, summary = map(json.loads, output.splitlines())
        self.assertEqual(metrics["metric"], "fps")
        self.assertIs(metrics["passed"], False)
        self.assertEqual(metrics["reason"], "fps_probe_timeout")
        self.assertIs(summary["passed"], False)
        self.assertEqual(summary["failures"], [
            {"kind": "surface_fps", "reason": "fps_probe_timeout", "fps": 0, "limit": 120},
        ])

    def test_stalled_devtools_requests_are_aborted(self) -> None:
        self._node("--input-type=module", "-e", """
            import assert from "node:assert/strict";
            import { once } from "node:events";
            import { createServer } from "node:http";
            import { discoverPageTarget, readBrowserVersion } from "./desktop/tests/_cdp_driver.mjs";

            let allowEmptyList = false;
            const disconnected = new Map();
            const server = createServer((req, res) => {
              if (allowEmptyList && req.url === "/json") return res.end("[]");
              // Stall during the JSON body for version, before headers otherwise.
              disconnected.set(req.method + " " + req.url, once(res, "close"));
              if (req.url === "/json/version") res.write('{"Browser":');
            });
            server.listen(0, "127.0.0.1");
            await once(server, "listening");
            const { port } = server.address();
            async function checkAbort(route, operation, limitMs) {
              const start = performance.now();
              await operation();
              assert(disconnected.has(route), route + " was never requested");
              await disconnected.get(route);
              const elapsed = performance.now() - start;
              assert(elapsed < limitMs, route + " took " + elapsed + "ms");
            }
            try {
              const noPage = (ms) => assert.rejects(discoverPageTarget(port, ms), /No CDP page target/);
              await checkAbort("GET /json", () => noPage(350), 1500);
              await checkAbort("GET /json/version", async () => {
                assert.equal(await readBrowserVersion(port, 350), "unknown");
              }, 1500);
              // Empty lists trigger the one-off PUT after 1500ms of discovery.
              allowEmptyList = true;
              await checkAbort("PUT /json/new?about:blank", () => noPage(2200), 3200);
            } finally {
              server.close();
              server.closeAllConnections();
            }
        """)

    def test_stalled_put_body_does_not_block_next_get(self) -> None:
        self._node("--input-type=module", "-e", """
            import assert from "node:assert/strict";
            import { once } from "node:events";
            import { createServer } from "node:http";
            import { discoverPageTarget } from "./desktop/tests/_cdp_driver.mjs";

            const page = { type: "page", webSocketDebuggerUrl: "ws://localhost/page" };
            let closed, getsAfterPut = 0;
            const server = createServer((req, res) => {
              if (req.method === "PUT" && req.url === "/json/new?about:blank") {
                closed = once(res, "close");
                res.write('{"id":'); // Send headers and never finish the PUT body.
              } else {
                assert.equal(req.method + " " + req.url, "GET /json");
                if (closed) getsAfterPut++;
                res.end(JSON.stringify(closed ? [page] : []));
              }
            });
            server.listen(0, "127.0.0.1");
            await once(server, "listening");
            try {
              assert.deepEqual(await discoverPageTarget(server.address().port, 3000), page);
              assert.equal(getsAfterPut, 1);
              await closed;
            } finally {
              server.close();
              server.closeAllConnections();
            }
        """)

    def test_short_deadline_covers_json_and_rejects_late_success(self) -> None:
        self._node("--input-type=module", "-e", """
            import assert from "node:assert/strict";
            import { CdpClient, readBrowserVersion } from "./desktop/tests/_cdp_driver.mjs";

            let now = 1000;
            Date.now = () => now;
            const timers = [];
            globalThis.setTimeout = (fire, ms) => {
              const timer = { fire, ms, unref() { this.unreferenced = true; } };
              timers.push(timer);
              return timer;
            };
            globalThis.clearTimeout = timer => { timer.cleared = true; };
            let bodySignal;
            globalThis.fetch = async (_, { signal }) => ({
              ok: true,
              json() {
                bodySignal = signal;
                return new Promise((_, reject) => {
                  signal.addEventListener("abort", () => reject(signal.reason));
                });
              },
            });
            const pending = readBrowserVersion(1, 15);
            await Promise.resolve(); // Headers arrived, body is still pending.
            const [timer] = timers;
            assert.equal(timer.ms, 15);
            assert(timer.unreferenced && !timer.cleared);
            now += timer.ms;
            timer.fire();
            assert.equal(await pending, "unknown");
            assert.equal(bodySignal.reason.message, "timeout");
            assert(timer.cleared);

            // Simulate the event loop delivering success before an overdue timer.
            globalThis.fetch = async () => ({
              ok: true, async json() { now += 16; return { Browser: "late" }; },
            });
            assert.equal(await readBrowserVersion(1, 15), "unknown");
            assert(timers[1].cleared);
            let closed = false;
            globalThis.WebSocket = class extends EventTarget {
              constructor() {
                super();
                queueMicrotask(() => { now += 16; this.dispatchEvent(new Event("open")); });
              }
              close() { closed = true; }
            };
            await assert.rejects(CdpClient.connect("ws://localhost", 15), /timed out/);
            assert(closed && timers[2].cleared);
        """)

    def test_invalid_timeouts_fail_before_allocating_resources(self) -> None:
        self._node("--input-type=module", "-e", """
            import assert from "node:assert/strict";
            import childProcess from "node:child_process";
            import fs from "node:fs";
            import { syncBuiltinESMExports } from "node:module";
            import {
              CdpClient, discoverPageTarget, launchHeadlessBrowser, readBrowserVersion,
            } from "./desktop/tests/_cdp_driver.mjs";

            let allocations = 0;
            function unexpected() { allocations++; throw new Error("unexpected allocation"); }
            fs.mkdtempSync = childProcess.spawn = globalThis.fetch = globalThis.WebSocket = unexpected;
            syncBuiltinESMExports();
            for (const ms of [0, -1, NaN, Infinity, "5000", 112.5, true, 2 ** 53, null]) {
              await assert.rejects(discoverPageTarget(1, ms), RangeError);
              await assert.rejects(readBrowserVersion(1, ms), RangeError);
              await assert.rejects(CdpClient.connect("ws://localhost", ms), RangeError);
              await assert.rejects(launchHeadlessBrowser("unused", { timeoutMs: ms }), RangeError);
            }
            assert.equal(allocations, 0);
        """)

    def test_sync_and_async_spawn_errors_remove_browser_profile(self) -> None:
        self._node("--input-type=module", "-e", """
            import assert from "node:assert/strict";
            import fs from "node:fs";
            import { syncBuiltinESMExports } from "node:module";
            import { join } from "node:path";
            import { launchHeadlessBrowser } from "./desktop/tests/_cdp_driver.mjs";

            const makeDir = fs.mkdtempSync;
            const profiles = [];
            fs.mkdtempSync = prefix => {
              const path = makeDir(prefix);
              profiles.push(path);
              return path;
            };
            syncBuiltinESMExports();
            await assert.rejects(launchHeadlessBrowser(""), TypeError);
            assert.equal(profiles.length, 1);
            assert(!fs.existsSync(profiles[0]));
            await assert.rejects(launchHeadlessBrowser(join(profiles[0], "missing")), { code: "ENOENT" });
            assert.equal(profiles.length, 2);
            assert(!fs.existsSync(profiles[1]));
        """)

    def test_runner_files_are_ascii_lf_and_parse(self) -> None:
        for rel in ("tools/run_root_test_ui.mjs", "desktop/tests/_cdp_driver.mjs"):
            with self.subTest(file=rel):
                raw = (REPO / rel).read_bytes()
                self.assertTrue(raw.isascii())
                self.assertNotIn(b"\r", raw)
                self.assertTrue(raw.endswith(b"\n"))
                self.assertLessEqual(len(raw.splitlines()), 800)
                self._node("--check", rel)


if __name__ == "__main__":
    unittest.main()
