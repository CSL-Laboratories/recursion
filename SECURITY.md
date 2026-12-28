# Security policy

> **Draft.** Beta `v0.1.0b1` pre-tag security policy. GitHub private
> vulnerability reporting will be enabled in repository settings before tagging
> `v0.1.0b1`; until that switch is active, use the mailbox below.

## Reporting a vulnerability

Please do not report a suspected vulnerability in a public issue, pull request or
discussion. Report it privately, in one of two ways.

First, on GitHub: open this repository's **Security** tab and choose **Report a
vulnerability**. That is GitHub's private vulnerability reporting, which keeps the
report out of public view. If the button is not shown, private reporting is not
switched on for this repository yet: use the second way.

Second, if you have no GitHub account, or the button is not shown, write to the
project's security mailbox, a role mailbox on the project's own domain.
Report it privately to contact@csl-laboratories.com.

Include what you can of:

- the commit you tested (`git rev-parse HEAD`) or the package version (such as
  `0.1.0b1`);
- the operating system and the Python build (`python -VV`);
- the steps that reproduce it, ideally as a script or a failing test;
- what an attacker gains, and what they need first (which user, which access).

We will acknowledge a report within 3 business days and tell you what we decided
within 14 days. We agree with you on when a vulnerability is made public: unless we
agree on another date, that is at most 90 days after your report reached us. If you
want credit, we name you when the patch is released.

Please do not test against other people's machines or accounts, and do not use real
credentials, keys or tokens in a report: made-up values reproduce the same code paths.

## Supported versions

`csl-recursion` `0.1.0b1` is the pure-Python beta release. Optional native Rust
acceleration is deferred to a separate companion beta package and is not shipped
in the `0.1.0b1` wheel. Security updates go to `master` and the latest beta
release line.

| Version   | Security updates | Notes                                                 |
|-----------|------------------|-------------------------------------------------------|
| `0.1.0b1` | yes              | Pure-Python beta (`csl-recursion`); no native wheels  |
| `master`  | yes              | Active development branch                             |

## Scope

In scope: the code in this repository, which runs as one user's own daemon or
foreground local runtime on that user's computer: the daemon (`recursion`,
`recursiond`), its Linux and macOS control Unix sockets (`control.sock`) and
Linux MCP Unix socket (`mcp.sock`), its Windows authenticated loopback control
endpoint (`control.endpoint.json`), its authenticated loopback GUI (`/workspace`
and `/api/workspace/dispatch`), the run launcher and Stop controls, plugin
signature, manifest, and grant checks, child-process environment filtering, and
the CLI and terminal clients (`recursion-control`).

Out of scope:

- external coding engines driven by Recursion and their vendors' services: please
  report those to their vendors;
- third-party plugins that are not published in this repository;
- an attacker who already runs code as the same OS user as the daemon, unless the
  report shows them crossing a documented boundary. Examples include a run
  outliving Stop, the daemon loading a plugin without a valid signature from a
  trusted key, or the loader giving a plugin permissions the installer did not
  grant.

## What the code defends, and what it does not yet

Checked against commit `9bc8726f6d4b838067d7cc7890062c139f1c8436`.

- **Linux control socket (`control.sock`, `mcp.sock`).** The daemon serves
  `control.sock` and `mcp.sock` with mode `0600` in the same directory, which it
  creates with mode `0700`. It rejects a directory owned by another user or
  accessible to group or others. Both sockets use `SO_PEERCRED` to require the
  daemon's UID and refuse peers with no usable PID or an unreadable
  `/proc/<pid>/cgroup`. `control.sock` refuses peers whose cgroup path contains
  `recursion-run-`. `mcp.sock` intentionally admits peers in `recursion-run-*`
  units and limits control calls to a method allowlist. For these peers it checks
  run lineage on `run.start`, `subagent.spawn` and `run.stop`. A run can stop
  only its descendants through this socket.
- **macOS control socket (`control.sock`).** The foreground local runtime serves
  `control.sock` in an owner-only (`0700`) runtime directory and verifies the
  peer UID. `LOCAL_PEERCRED` (`core/recursion_core/control_transport/peercred.py`)
  supplies no peer PID, so the tracked-PID check in `_crossos_admit`
  (`core/recursion_core/daemon/crossos_runtime.py`) does not take effect, and the
  socket does not yet exclude engine processes or their children.
- **Windows control endpoint (`control.endpoint.json`).** The local runtime binds
  to `127.0.0.1` with `SO_EXCLUSIVEADDRUSE` and protects the endpoint descriptor
  with a user-only DACL. Client and server authenticate each other with
  HMAC-SHA256 proofs. The transport supplies no peer PID, so the endpoint does
  not yet exclude engine child processes. The `recursion-control` CLI does not
  yet support this transport.
- **Loopback GUI and engine-to-GUI trust boundary.** The GUI binds to `127.0.0.1`.
  Each runtime generates a token from 32 bytes supplied by the OS CSPRNG.
  Requests must present it as a bearer token or `recursion_device` cookie. The
  GUI checks `Host`, validates `Origin` and `Sec-Fetch-Site` when present, and
  requires `Origin` on `POST`. The workspace page sends a Content Security Policy
  with `default-src 'none'` and requires Trusted Types for scripts in browsers
  that support them. **Known beta limits:** across Linux, macOS, and Windows,
  `_LocalDeviceDoor.publish` (`core/recursion_core/daemon/crossos_runtime.py`)
  and the Linux daemon (`core/recursion_core/daemon/control_adapter.py`) write
  `gui-device-token` to the per-user runtime directory
  (`$XDG_RUNTIME_DIR/recursion/gui-device-token` on Linux,
  `~/Library/Application Support/Recursion/runtime/gui-device-token` on macOS,
  and `%LOCALAPPDATA%\Recursion\runtime\gui-device-token` on Windows) with
  owner-only permissions (`0600` or user-only DACL). Because engines run as the
  operator user (and on Linux `core/recursion_core/child_env/policy.py` forwards
  `XDG_RUNTIME_DIR`) and loopback TCP does not enforce a peer-cgroup or peer-PID
  check, a same-user engine process on any of these three platforms can read
  `gui-device-token` and call `POST /api/workspace/dispatch` over loopback even
  though Linux `control.sock` excludes `recursion-run-*` cgroups. On Windows,
  `LoopbackGUI` (`core/recursion_core/daemon/gui.py`) binds `127.0.0.1` with
  `SO_EXCLUSIVEADDRUSE` to block dual-bind port hijacking.
- **Plugins.** The Linux user service starts free-threaded CPython 3.14 with
  `-X gil=0`. The daemon's plugin loaders check that the GIL is off before
  execution. They check ownership and reject group or other write access on
  POSIX, and check user-only DACLs on Windows. The daemon requires a trusted
  Ed25519 signature on the manifest and refuses to load the plugin if
  verification is unavailable. The loader checks the SHA-256 digest of
  `plugin.py` against `manifest.artifact_sha256`. Use `csl-plugin-manifest/1`
  packages, which verify the digest of every listed file; legacy
  `csl-plugin-manifest/vNext` manifests cover only `plugin.py` and do not hash
  imported sibling modules. OS sandboxing is not yet implemented in beta: even
  `python-sandboxed/1` plugins run in-process with the daemon's OS privileges.
- **Supervisory controls, approvals, and beta packaging scope.** In `v0.1.0b1`,
  the default workspace composition (`core/recursion_core/gui/workspace.py` and
  `core/recursion_core/gui/workspace_bridge.py`) constructs `PrincipalRegistry`
  in memory without a persistent `replay_path`, leaves human `principals`
  unregistered, and lets `MobileBridge` substitute an empty in-memory
  `DeviceBook()` when `device_book` is not supplied (rather than leaving
  `device_book` unbound). By default, `supervisory.card.visible` and
  `supervisory.card.decide` (including deny actions) fail closed with
  `E_CARD_AGENT_APPROVER` when no human principal is registered (signed
  attestations are not enforced on `supervisory.card.visible` or unsigned
  `deny` once a human principal or `default_human_principal` is configured,
  though signed `deny` payloads are verified when supplied);
  `supervisory.story.publish` and `supervisory.story.storm_overlap` enforce
  registered agent proposers via `_require_registered_agent` once trusted
  proposers are configured, and `supervisory.story.resolve` refuses
  `E_CARD_AGENT_APPROVER` once trusted approvers or `default_human_principal`
  are configured, whereas `supervisory.feed.post` still lacks a principal check.
  Live hardware-backed human-presence sign-off, persistent replay ledgers, and
  mobile device-book projection are staged for subsequent beta milestones.
  Pure-Python `v0.1.0b1` ships without native Rust wheels, which are staged as a
  separate companion beta package.
- **Storage and user isolation.** The event store refuses to open on SQLite
  versions it identifies as affected by the WAL reset bug
  (`store_sqlite_wal_bug`). The Linux user service runs engines as the operator
  and rejects a nonblank `RECURSION_ENGINE_USER`. It does not yet isolate engines
  under a separate OS user account.

The checks above cannot protect against arbitrary code running as the
daemon's own OS user.
