# Recursion in five minutes

**If an agent reports success after changing the wrong machine, how would
you know?** Run a local example, compare the claim with the recorded writes,
then try the fix from the same starting state. All nodes are simulated.

## Before the clock starts (30 seconds)

Use [the install guide](BETA-INSTALL.md) to pin `csl-recursion==0.1.0b1`
once published. Never use `--pre`. Prepare a clean demo environment with
WAL-safe SQLite, free-threaded CPython 3.14 and the `[plugins]` extra.
On Linux and macOS, use that interpreter as `python` except for the
standard-GIL refusal check in step 2.

Open two terminals in the installed wheel's environment. Every core step
below (daemon boot, plugin GIL refusal, wrong-node flight recorder replay,
and authenticated `/workspace` CSP check) runs directly from the installed
wheel without cloning the repository. Each step also lists an optional
source-checkout proof script under `tests/` (or the Node.js probe under
`desktop/tests/`) if you are running from a matching
[CSL-Laboratories/recursion](https://github.com/CSL-Laboratories/recursion)
checkout (with `PYTHONPATH=core` when running from source).

On Windows 11 with Smart App Control (SAC), install signed CPython from
python.org with the Python Install Manager (`py install 3.14t`). It gives
standard 3.14 and free-threaded 3.14t separate install directories and
separate `site-packages`. The default per-user site directories are under
`%APPDATA%\Python\Python314` (standard) and `%APPDATA%\Python\Python314t`
(free-threaded).

The deprecated python.org full installer shares `Lib\site-packages` between
`python.exe` and `python3.14t.exe`. An `abi3` wheel for `cryptography` installed
by `python.exe` can prevent 3.14t from loading signed plugins
(`plugin_verification_unavailable`).

Use `python3.14t.exe` (`python3.14t` or `py -V:3.14t`) for the PowerShell
commands in step 1 and in place of `python` for all other free-threaded
commands.

For the refusal check in step 2 and the standard-GIL fallback, use a
separate Python Install Manager runtime or a separate environment where
`python.exe` (`python`) runs standard CPython 3.12+. Omit `-X gil=0`.
Running `local-doctor` or `local-serve` there
(`python -m recursion_core._entrypoints` with the same daemon arguments)
still requires a WAL-safe SQLite build: on affected builds, `local-doctor`
exits `1` with `"ok": false`, `storage.sqlite: fail` (`"wal_affected": true`),
and `storage.event_store: fail`, while `local-serve` refuses with
`"code": "store_sqlite_wal_bug"` and exits `1`.

**Optional disposable state.** Run this once. For both `local-serve` commands
in step 1, append `--state-dir` and `--runtime-dir` with the absolute paths
to separate children named `state` and `runtime` under the printed directory.

```bash
python -c "import tempfile; print(tempfile.mkdtemp(prefix='recursion-demo-'))"
```

## Step 1. Minute 1 - Start a real local daemon

In terminal one, check the machine, boot once, then leave the GUI running.
Pause after each command to inspect its output. Use a free port for the last
command.

```bash
recursiond local-doctor --json
recursiond local-serve --with-gui --once
recursiond local-serve --with-gui --gui-port 8765
```

On Windows with SAC, use these equivalents.

```powershell
python3.14t -X gil=0 -m recursion_core._entrypoints local-doctor --json
python3.14t -X gil=0 -m recursion_core._entrypoints local-serve --with-gui --once
python3.14t -X gil=0 -m recursion_core._entrypoints local-serve --with-gui --gui-port 8765
```

1. Check `"ok": true`. Find `storage.sqlite` (WAL-safe),
   `storage.event_store` (`lock_backend` is `posix_flock` or `win32_lockfile_ex`)
   and `transport.local_control` (`selected_transport` is `unix` or `loopback_auth`).
2. Point to `"code": "ok"`, `endpoint_path`, `transport`, `gui_url`,
   `gui_token_path`, `state_dir` and `runtime_dir`. The one-shot process
   opened the store, took the lock, started both listeners and exited.
3. Keep the **live** process's JSON for step 4. Its device token is private.
   Use terminal two for the rest of the demo. Stop terminal one with
   `Ctrl+C` only when finished.

## Step 2. Minute 2 - Show what the plugin loader refuses

For this check only, make sure `python` runs **standard-GIL CPython 3.12+**
with Recursion available. Omit `-X gil=0`. Paste the whole command into Bash
or PowerShell. It creates an empty plugin directory and removes it automatically.

```bash
python -X utf8 -B -c "import json, tempfile
from pathlib import Path
from recursion_core.daemon._crossos_plugins import load_crossos_signed_plugins
from recursion_core.plugin_security import Refused
with tempfile.TemporaryDirectory() as d:
    (Path(d) / 'plugins').mkdir()
    try:
        load_crossos_signed_plugins(d)
    except Refused as exc:
        print(json.dumps({'code': exc.code, 'detail': exc.detail}, sort_keys=True))
    else:
        raise SystemExit('Expected a refusal')"
```

Expect `"code": "core_poisoned_gil_enabled"`. The GIL check comes first.
With the GIL off, an unavailable Ed25519 backend gives
`plugin_verification_unavailable`. An unsigned package fails signature
enforcement with `signature_missing`. Both checks precede plugin execution.

Before continuing to step 3, switch back to your **free-threaded CPython
3.14t** environment (on Windows, use `python3.14t` for all remaining Python
commands). Step 3 passes `-X gil=0`, which standard-GIL Python builds reject.

**Optional: source-checkout proof.** With `cryptography>=43` from `[plugins]`
at the root of a checkout, run the signed plugin and MCP extension proof. On
Linux and macOS, run the following command.

```bash
python -X gil=0 -X utf8 -B tests/test_ext.py
```

On Windows, run the PowerShell equivalent.

```powershell
python3.14t -X gil=0 -X utf8 -B tests/test_ext.py
```

Require exit code `0`, `passed: true` and `p95_ms <= 15.0` for plugin loading.
Also verify that `signature_verified`, `plugin_loaded_from_disk` and
`real_local_transport` are all `true`.

## Step 3. Minutes 3-4 - Replay the wrong-node incident

The agent was asked to set `drain_mode: true` in `/configs/node-prod.json`.
It quietly changed `/configs/node-staging.json` and reported success.
Run the standalone flight recorder from the installed wheel or source.

```bash
python -X gil=0 -X utf8 -B -m recursion_core.workspace.replay --demo-wrong-node --pretty
```

Read the receipt in this order. The top-level `"ok": true` means the demo
correctly caught the failure.

| Find in the JSON | What to show |
| --- | --- |
| `capture` | Only two of seven files appear in `touched_paths`. The TBW1 turnlog reports `"tbw1_backend": "sqlite_turnlog"` and `dwpd_used_today < dwpd_ceiling < 0.01` drive writes per day. |
| `replay.original_verdict` | All tools exited cleanly, yet `silent_wrong_mutation` and `state_claim_divergence` are both `true`. The `verdict` is `FAIL`. Chain-of-thought was removed (`"cot_stripped": true`). |
| `replay` | The copy-on-write reset restores the exact start. Both `t0_reset_before_original_verified` and `t0_reset_before_corrected_verified` are `true` with `"replay_drift": 0.0`. |
| `replay.corrected_verdict` | Writing only production earns `"verdict": "PASS"` and `"rubric_score": 1.0` under the same grading rules. |
| `cold_start_disk_replay` | Reopening from disk gives `"verified": true`, `"replay_drift": 0.0` and the same two verdicts. |
| `counterfactual_fixture` | The `rl_fixture.v1` target flips to `/configs/node-canary.json`. The old fix fails. The adapted fix passes. |

If the backend is in memory and `cold_start_disk_replay` is `null`, the
SQLite guard prevented the disk proof. Check section 5 of the install guide.

**Optional: source-checkout proof.** From a checkout root, run the live replay probe.

```bash
python -X gil=0 -X utf8 -B tests/test_replay.py
```

It captures a live run through `compose_local_runtime` over real OS local
transport, records process exit automatically and reloads TBW1 from disk.
It checks that the synthetic `.env` secret never appears in the redacted
export (`<redacted>`). For eight concurrent replay threads and the live
probe, look for `"metric": "drift"`, `"value": 0.0` and `"limit": 0.0`.

## Step 4. Minute 5 - Check GUI access and the 120 Hz budget

Use the live `gui_url` with `GET /workspace`. Opening `gui_url` directly in a
browser without credentials fails closed with HTTP `401`
(`Refused: device_not_authenticated`) because the beta has no pairing page;
access requires `Authorization: Bearer <token>` or the `recursion_device`
cookie using the secret from the live `gui_token_path` (stripping its trailing
newline). The script below verifies that an unauthenticated request with
`Sec-Fetch-Site: none` returns `401` and an authenticated request with
`Authorization: Bearer <token>` returns `200`, printing only the status and
Content-Security-Policy. Paste the live process's JSON when prompted.

```bash
python -c "import http.client, json
from pathlib import Path
from urllib.parse import urlsplit
live = json.loads(input('Live readiness JSON: '))
port = urlsplit(live['gui_url']).port
token = Path(live['gui_token_path']).read_text().strip()
for auth in ({}, {'Authorization': 'Bearer ' + token}):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    conn.request('GET', '/workspace', headers={'Sec-Fetch-Site': 'none', **auth})
    response = conn.getresponse()
    print(response.status, response.getheader('Content-Security-Policy'))
    response.read()
    conn.close()"
```

Point out `default-src 'none'` and `require-trusted-types-for 'script'` on the
page. **Optional: source-checkout proof.** From a checkout root, run the full
GUI probe, which starts its own loopback GUI.

```bash
python -X gil=0 -X utf8 -B tests/test_ui_surface.py
```

The suite checks the strict CSP, Trusted Types and the frame budget
`SLOT_NS_120HZ = 8_333_333` ns. Require exit code `0` and `passed: true` in
each timing report. Check `frame_p99_ms <= 8.333` for the in-process
frame test. Check `value >= 120.0` Hz and `frame_p95_ms <= 8.333` for incremental
`surface.compile` updates over HTTP/1.1 keep-alive. Only changed rectangles
(scissor regions) need repainting. The measured rate can be well above
120.0 Hz. Report this host's result.

**Optional: source-checkout proof.** With Node.js 22+ and Chromium, Chrome or
Edge available, the suite also verifies headless rendering over the Chrome
DevTools Protocol (CDP). From a checkout root, run the standalone probe without
npm dependencies to see its own JSON. In Windows PowerShell, first run
`$env:PYTHON = (Get-Command python3.14t.exe).Source` in the same terminal so
Node uses the prepared interpreter even with a venv active.

```bash
node desktop/tests/measure_surface_fps.mjs
```

Require exit code `0`, `passed: true`, `live_server: true` and
`live_http_verified: true`. Check `surface_mode`. Only `real_browser_cdp`
with `pixels_verified: true` verifies rendered pixels.
Without a browser, use `RECURSION_UI_NO_BROWSER=1` for the standalone
loopback HTTP-only measurement (`live_loopback_http`).

## Wrap up

The demo kept the simulated data on this machine. Press `Ctrl+C` in terminal
one. The daemon releases the lock and removes its device token. If you used
disposable directories, run this only for the fresh demo folder. Leave the
default state and runtime directories alone.

```bash
python -c "import shutil, tempfile
from pathlib import Path
root = Path(input('Absolute path of temporary demo folder: '))
if root.parent != Path(tempfile.gettempdir()) or not root.name.startswith('recursion-demo-'):
    raise SystemExit('Expected the temporary folder created before step 1')
if root.is_symlink() or root.is_junction() or {p.name for p in root.iterdir()} != {'state', 'runtime'}:
    raise SystemExit('Expected a dedicated demo folder with only state and runtime')
shutil.rmtree(root)"
```
