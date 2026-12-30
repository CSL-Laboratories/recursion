# Control MCP server (lane MCP)

An MCP client spawns `python -m recursion_core.control.mcp` and speaks MCP over stdin
and stdout. The server connects to the local daemon over a Unix socket or authenticated
loopback. Its Stop tool forwards `run.stop` to the daemon.

The server supports the following protocol and tools.

| | In this slice | Not yet |
|---|---|---|
| Protocol | revision `2025-06-18` (the legacy era) | `2026-07-28` with `server/discover`, the `_meta` envelope and Tasks |
| Tools | Four legacy run tools plus orchestration, harness and plugin tools when extensions are enabled | Automatic projection of the entire method table |
| Caller | Local endpoint checks and an optional verified lineage grant | General token management for clients |
| Entry | this module entry | a registered `recursion mcp` command |
| Checked against | scripted clients in the tests and the fixtures below | a real MCP client product, or a conformance tool: none was run |

## Starting

`python -m recursion_core.control.mcp [--socket <path>] [--lineage-file <path>]`

By default the server checks the local endpoint before reading stdin. To select a
running `local-serve` instance, set `RECURSION_LOCAL_ENDPOINT` to the absolute
`endpoint_path` from its readiness JSON. Windows normally uses the authenticated
loopback descriptor `control.endpoint.json`. macOS normally uses `control.sock`.
On Linux without an explicit local endpoint the server checks the conventional
Unix socket. An explicit `--socket` overrides the environment's endpoint selection.

On the conventional Unix path, `socket_check.py` requires an absolute path, a
user-owned directory with mode 0700 or narrower and a user-owned socket with mode
0600 or narrower. The startup probe calls `run.list` with `limit: 1`.

`--lineage-file` supplies a caller grant that the server verifies before connecting.
If `RECURSION_MCP_LINEAGE_FILE` is also set, the paths must agree. A failed check
writes one JSON diagnostic with code `socket_check_failed` to stderr, with no stdout.

`extension_tools.py` enables extensions by default on authenticated loopback.
For a Unix socket it looks for a trusted marker beside the socket.
`RECURSION_MCP_EXTENSIONS=1` or `RECURSION_MCP_EXTENSIONS=0` overrides that choice.
Use `tools/list` after initialization to see the available tools.

The server exits 0 after EOF on stdin and delivery of outstanding replies, or if stdout
fails. Exit 1 indicates an endpoint or grant failure, 2 invalid arguments, 3 an unexpected
serving error (`internal_error` on stderr), and 130 an interrupt.
An answer is never dropped, so a client that ends stdin and stops
reading stdout without shutting it keeps the process until it reads again or stdout fails.
Ending stdin never stops a run: admitted calls finish and are answered, and the runs go on. The process
reads fd 0 and writes fd 1 and fd 2 directly (`stdio.py`): nothing is buffered in `sys.stdout` or
`sys.stderr`, so a client that stops reading, or closes stderr, ends the process with its status, not
with a failed final flush (120). Once the last answer is out it waits at most 2 s for stderr to take the
remaining diagnostics, so a client that never reads stderr does not keep it alive. After an interrupt or a
failed read of stdin it does not wait for calls in flight, and the answers already queued get at most 2 s too.

## The wire

`server.py` says what each method answers. In short:

- `initialize` always answers `2025-06-18`; `protocolVersion`, `capabilities` and `clientInfo` (with a
  string `name` and `version`) are required, as the 2025-06-18 schema says.
- `server/discover` (a dual-era client's probe) and every other unknown method answer `-32601` and the
  process keeps serving, so such a client falls back to `initialize`.
- `tools/list` and `tools/call` are refused until `initialize`. Invalid arguments are `-32602` and reach
  nothing; `arguments` may be left out (`{}`), and when present must be an object (`null` is refused). A
  call the control socket could never carry (a frame over its 1 MiB, or a string UTF-8 cannot encode, such
  as a lone surrogate, which JSON can carry) answers `control_api_unavailable` with `delivered: false`, and
  nothing is written (`socket_check.CheckedSocketAPI`).
- Request ids are strings or integers. A fraction or a boolean is not an id, so it can never name another
  request.
- Admission never makes the reader wait: a call takes one of 8 ordinary slots (the stop tool also one of
  2 reserved slots), or waits in a queue (16 places for ordinary calls, 8 for stop calls, served first),
  or is refused at once with `-32000` "Server busy" and `data.delivered: false` (nothing was sent). A slot
  is held until the call's answer is written, so slow stdout cannot pile up workers.
- The reader never writes to stdout, so slow stdout never stops it reading: a Stop behind a busy answer is
  still sent and a cancellation still applied. The answers it owes (refusals, `ping`, `initialize`,
  `tools/list`) go to a reply queue written by a thread of its own (`replies.py`), holding at most 1 MiB
  (or one answer larger than that, taken only into an empty queue). A client that stops reading stdout
  and goes on writing fills it; an answer that does not fit is dropped and its request treated as never
  received (each such request sent nothing to the daemon; a dropped `initialize` answer leaves the
  session uninitialized). The client times out, as 2025-06-18 says it should, and may send it again.
  Stderr gets two lines per stretch of drops (`replies_dropped`, `replies_resumed`).
- Nothing waits for stderr either. Every diagnostic goes to a queue delivered by a thread of its own
  (`diagnostics.py`, 64 KiB; the process writes fd 2 directly). A client that captures stderr and stops
  reading it loses lines, counted in a `diagnostics_dropped` line once stderr moves again, but the reader
  goes on reading and answering. The bound never drops the last line (`end_of_input` or
  `output_failed`); it is lost only if stderr takes nothing for 2 s at the end, or a log has failed.
- `notifications/cancelled`: a call not yet sent (waiting, or holding a slot before its worker sends it)
  is never sent; a sent call's answer is dropped; an answer already being written goes out (the
  cancellation came too late). The send is decided under the session's lock, so the logged outcome is
  what the daemon saw. Nothing is ever sent to the daemon for a cancellation. A cancellation names an id:
  MCP forbids reusing one in a session, and a client that does so anyway can have its newer call cancelled
  by a late cancellation of the earlier one.
- When stdout fails, nothing more is sent: waiting calls are dropped, queued answers discarded, and the
  session ends without waiting for more input.

Diagnostics go to stderr as JSON lines; stdout carries only protocol messages, one ASCII line each.

## Fixtures

`fixtures/legacy/<group>/<name>.json`, replayed by `tests/test_fixtures.py` through the real stdio loop:

```
{"format": "mcp-stdio-fixture/1", "name": "...", "protocol": "2025-06-18", "summary": "...", "source": "...",
 "api":   [{"method": "run.stop", "params": {...}, "answer": {...}}, ...],
 "steps": [{"send": {...} | "send_text": "..." | "send_hex": "..", "expect": [{...}, ...]}, ...],
 "after_end_of_input": [{...}, ...]}
```

Each step's bytes are written, then exactly its `expect` answers must arrive, in order. `api` is the
control API's side: the calls that must arrive, in order, each with the answer it gets. Nothing else may
be written or called. `framing/` is the line format and JSON-RPC shapes, `negotiation/` the lifecycle
and the version answer, `tools/` the tool list and calls.

## Tests

```
PYTHONPATH=core python -m unittest discover -s core/recursion_core/control/mcp/tests -t core
```

`test_stdio.py` runs the module as a child process against the real owner-only transport with the
real control API over the shared fakes (Linux; skipped where `SO_PEERCRED` is missing).

Status 130 is for an interrupt once serving has begun (after the imports and the usage check). An
interrupt during the imports, before that, ends by the signal.
