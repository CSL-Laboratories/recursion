# Recursion UI surfaces and desktop frontend

Recursion's live browser/canvas workspace UI is served over loopback HTTP by `LoopbackGUI`
(`core/recursion_core/daemon/gui.py`, `core/recursion_core/gui/surface.py`, and
`core/recursion_core/gui/workspace*.py`), backed by `DeviceDoor`
(`core/recursion_core/daemon/control_adapter.py`) and `WorkspaceWidgets`
(`core/recursion_core/gui/workspace_widgets.py`). This folder holds the plain HTML/CSS/ES-module
desktop control frontend contract, its golden fixtures, its JavaScript contract suites
(`desktop/tests/js/check_*.mjs`), the Playwright E2E harness, and the live `LoopbackGUI` +
headless browser CDP surface FPS gate:

- `tests/fixtures/`: one golden control request per desktop action, frame vectors for the socket's codec,
  the answer for each way a request can end, and the CLI's and TUI's own reading rules as vectors;
- `tests/`: a stand-in daemon on a real socket (`check_*.py`), the JavaScript contract suites
  (`js/check_*.mjs`),
  the Playwright E2E harness (`e2e/`), the repo-root `test:ui` runner (`run_test_ui.mjs`), and the live
  `LoopbackGUI` + headless browser CDP render measurement (`measure_surface_fps.mjs`, `_cdp_driver.mjs`,
  `_live_gui_server.py`);
- `ui/`: the desktop control frontend in plain HTML, CSS and vanilla JavaScript ES modules, with no
  framework and no runtime package dependencies.

Native Tauri desktop shell packaging (`src-tauri/`, Rust control-socket proxy) is a separate future
packaging layer over `desktop/ui/`. Nothing in `desktop/` runs a Rust, Tauri, or WebKitGTK build;
nothing here is a packaged native desktop binary, and nothing claims to be one.

## Live `LoopbackGUI` web/canvas surface and 120 Hz gate

- **Served live by the core daemon:** `LoopbackGUI` (`core/recursion_core/daemon/gui.py`) binds a bounded
  per-connection loopback WSGI server on `127.0.0.1` with reserved Stop threads. `gui/surface.py` enforces
  `Host`, `Origin`, and `Sec-Fetch-Site` and delegates authentication to the injected device door
  (`DeviceDoor` in `core/recursion_core/daemon/control_adapter.py`, constant-time Bearer/cookie compare).
  `gui/workspace.py` serves `/workspace`, `/workspace/app.css`, `/workspace/app.js`,
  `/api/workspace/bootstrap`, `/api/workspace/dispatch` (including `surface.compile` through
  `WorkspaceWidgets` -> `surface_ir` -> `surface_render_plan` -> `diff_render_plans` -> 120 Hz
  `FrameScheduler`), and `/api/workspace/stop` under strict Trusted-Types CSP (`CSP_PAGE`).
- **Live headless browser CDP measurement (`npm run test:ui -- --ci`):** `measure_surface_fps.mjs` boots
  the real `LoopbackGUI` server on `127.0.0.1:0` behind a random per-run auth token, verifies fail-closed
  401 auth enforcement, and runs a single honest pass (`>= 120` frames after warm-up, `rounds: 1`, zero
  multi-round cherry-picking). When Chrome, Chromium, or Edge is present (`surface_mode: "real_browser_cdp"`,
  `metric_scope: "browser_end_to_end"`), it launches the headless browser (`--disable-gpu-vsync`) over Node 22
  native WebSocket CDP, sets the `recursion_device` cookie, navigates to `/workspace`, fetches `>= 120`
  sequential live diffed `surface.compile` render plans via browser `fetch()`, applies those exact live
  server-compiled plans with shipped `/workspace/app.js` `widgetSet`/`paintPlan` in-place onto the real
  DOM and reused `<canvas>` with scissor clipping and Blink layout (`getBoundingClientRect()`) on every
  frame, verifying Skia rasterization via `ctx.getImageData()` at deterministic start, midpoint, and
  final checkpoints (plus pre/mid/post dirty-region pixel hashes and full-canvas ink scan) outside
  per-frame `renderTimesMs` with zero browser/CSP errors. Headline `fps` (`1000 / frame_mean_ms`) honestly
  reports `end_to_end_fps` (within `0.05 Hz`) and is gated fail-closed at `>= 120.0 Hz` alongside
  `server_fetch_fps >= 120.0 Hz` and `browser_render_fps >= 120.0 Hz` across all measured frames
  (`>= 120`, default 150; not vsync-capped `requestAnimationFrame` display cadence), with strict 120 Hz
  medians (`frame_p50_ms <= 8.333 ms` and `server_fetch_p50_ms <= 8.333 ms`) and CDP tail bounds
  (`frame_p95_ms <= 16.667 ms` and `server_fetch_p95_ms <= 16.667 ms`), without artificial per-frame
  readback stalls.
- **Browserless host fallback:** Only when no Chromium-family binary is present on the host (or with
  `RECURSION_UI_NO_BROWSER=1`), `measure_surface_fps.mjs` falls back honestly to
  `surface_mode: "live_loopback_http"` (`metric_scope: "http_server_only"`, `browser_available: false`,
  `live_dom_verified: false`, `pixels_verified: false`), exercising the same live `LoopbackGUI` HTTP server
  across `>= 120` sequential `surface.compile` requests and gating on `fps >= 120.0 Hz`,
  `frame_p50_ms <= 8.333 ms`, and `frame_p95_ms <= 8.333 ms`. When `--require-browser` or
  `RECURSION_UI_REQUIRE_BROWSER=1` (or `true`/`yes`) is set, browserless fallback is refused fail-closed
  (`reason: "browser_required_but_unavailable"`). Setting `RECURSION_UI_BROWSER` or `CHROME_BIN` to a
  missing path also fails closed.

## What the desktop frontend holds to

- **The CLI's requests.** Each action sends `{"op": "control", "method", "params"}`, the frame the CLI's
  socket client writes. For the four run verbs the golden request is proven equal to the CLI's own request
  and to the frame its client writes on a real socket. The other actions take their params from the
  draft control schemas at `spine_head` named in `desktop/tests/fixtures/actions.json`, and `actions.json`
  names every key in which the desktop's request differs from the fixture and why (its own `command_id`,
  its own `surface`). A builder
  refuses input its method's schema refuses (ids by pattern, cursors from epoch 1, limits from 1 to 1000,
  approval states by name), so nothing is sent that the daemon must refuse for its shape.
- **Only its own methods.** The window may ask for the nineteen methods its actions use and no other; each
  has a row in the draft table that the page may call and that is not of the manage scope.
- **Nothing it cannot say.** A Stop that was not answered is never shown as stopped; a run method's answer
  shows the same conditions (REFUSED, UNCERTAIN, STALE, UNRECONCILED, UNAVAILABLE) with the same words as the
  CLI and the TUI, and every run is read across `run.list`'s pages as they read it. The CLI has no command for
  the other methods, so their answers are read by the desktop's own rule with the same labels and no run-only
  words (`ui/js/model.js` `conditionsFor`): a pending session Stop or interrupt names its session, why, and
  every run whose Stop result is not settled, with that run's state and reason.
- **A Stop is confirmed first.** The window sends a run's or a session's Stop only after the operator
  confirms it, in the core bar every view shares, and never one that was cancelled. The Stop's answer, or
  why it was not sent, is drawn in the same bar whichever view is shown when it arrives, and stays there,
  newest first, until the operator clears it (`tests/js/check_app.mjs` runs `ui/js/app.js` itself against a
  stand-in of `ui/index.html` and presses only what is shown).
- **SPINE's answers.** `tests/fixtures/answers.json` holds the answers of SPINE's fixtures, copied unedited by
  `sync_spine.py`, and every view is checked drawing them.
- **The core draws approvals.** The approval region is outside the themed workspace, uses only the core's
  styles, sits above everything, and draws only the `rendered` lines of the request `approval.open`
  answered. An answer is built only from that record's digest and revision, never from a summary.
- **Engine text is text.** Every value is set as text, after the TUI's sanitizer rules, so escapes, bidi
  controls and invisible characters show as markers. A value that is not text reads as Python's `str()` of
  it (`tests/fixtures/pystr.json`, written by Python), except where `JSON.parse` has already dropped the
  difference: a whole float such as `2.0` reads `2`, and the fixture's `lost` list names each such case.
- **Closing stops nothing.** The window registers nothing to run when it closes, and its static page policy
  allows no connection at all: outside a host bridge every call answers `control_api_unavailable`, not delivered.

## Running the checks

From the repository root (Node >= 22 and Python >= 3.12):

    npm run test:ui -- --ci

This invokes `tools/run_root_test_ui.mjs` -> `desktop/tests/run_test_ui.mjs`, syntax-checking all 4 E2E
scripts in `desktop/tests/e2e/`, running every JavaScript contract suite in `desktop/tests/js/check_*.mjs`,
and executing the live `LoopbackGUI` + headless browser CDP 120 Hz surface FPS gate
(`desktop/tests/measure_surface_fps.mjs`).

Additional checks from the repository root (with `TMPDIR` outside your home folder for POSIX sockets):

    python -X utf8 -B tests/test_ui_surface.py
    PYTHONPATH=core python -X utf8 -B -m unittest discover -s desktop/tests -t desktop/tests -p 'check_*.py'
    node --test desktop/tests/js/check_*.mjs

The `desktop/tests/check_*.py` socket checks need Linux (they open a real AF_UNIX socket) and nothing beyond
the core. The JavaScript checks and live CDP gate need Node >= 22 and zero external npm packages. The
`desktop/tests/check_*` files are named `check_*`, not `test_*`, so `tools/ci_gate.py`'s test-file accounting
tracks `tests/test_ui_surface.py` and `core/recursion_core/gui/tests/` (which exercise `npm run test:ui -- --ci`).

To check the golden requests against the draft control schemas at `spine_head` named in `actions.json` (needs `jsonschema`):

    python -X utf8 -B desktop/tests/sync_spine.py <checkout at the revision actions.json names>
    python -X utf8 -B desktop/tests/sync_spine.py <checkout> --write    # after reading what changed

It reports `GAP` for `approval.open` and `approval.answer`: the draft's approval surfaces are `cli`, `tui`,
`page` and `phone`, with no `desktop`. Until that is settled the desktop builds those two requests and sends
neither. A gap waives only the one error it names (the `enum` at `surface` refusing `desktop`); any other
error fails beside it, and `check_sync_spine.py` holds that rule and the fixture checks to cases without a
checkout.

## What the next slice must keep

The Rust proxy (`src-tauri/`, Tauri 2.11.6 or later) is the native desktop window's only way to the daemon:

- one command, `control_call(method, params)`, and one follow channel; it passes only the methods in
  `ui/js/actions.js` `METHODS`, checks each request against its method's params, and frames and size-checks
  as `tests/fixtures/frames.json` says;
- it refuses a socket whose directory is not a real 0700 directory of the user's, checks the socket is a
  socket owned by the user, and checks the daemon's uid on the connection, as the core's client does;
- a long `events.follow` never holds the connection a Stop needs;
- no HTTP, shell or file-system plugin, no updater, a strict content policy and the smallest capability set;
  the daemon never runs inside the app's process, and closing every window sends nothing.
