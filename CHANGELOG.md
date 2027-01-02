# Changelog

All notable changes to Recursion (`csl-recursion`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project uses [PEP 440](https://peps.python.org/pep-0440/) versioning for
Python releases.

## [0.1.0b1] - Unreleased

### Added

- **Pure-Python core runtime (`csl-recursion`):** Zero mandatory runtime
  dependencies (`dependencies = []`), targeting Python 3.12+ for control
  clients and free-threaded CPython 3.14t (`-X gil=0`) for the Linux user
  daemon and signed plugin execution.
- **CLI entry points:**
  - `recursion` and `recursiond`: cross-OS `local-doctor`, `local-serve`,
    `doctor`, `serve`, and `--version`; Linux/systemd-only `install`,
    `upgrade`, `uninstall`, `provision`, and `up`.
  - `recursion-control`: POSIX Unix-socket client supporting `list`, `status`,
    `stop`, `start`, `conditions`, `approval` (`list`, `open`, `answer`), and
    `ping`.
- **Cross-OS local daemon & control transports:**
  - Linux per-user Unix sockets (`control.sock`, `mcp.sock`) enforcing mode
    `0600` in a `0700` runtime directory with `SO_PEERCRED` UID/PID/cgroup
    verification.
  - macOS per-user Unix socket (`control.sock`) with `LOCAL_PEERCRED` UID
    verification (not yet tested on macOS hardware).
  - Windows authenticated loopback TCP (`127.0.0.1`, `loopback_auth`) with
    `SO_EXCLUSIVEADDRUSE`, user-only endpoint DACLs, and mutual HMAC-SHA256
    proofs.
- **Durable storage & replay:** SQLite WAL event store with startup refusal on
  SQLite builds affected by the WAL reset bug (`store_sqlite_wal_bug`),
  startup run sweep, Stop reconciliation, causal flight recorder, and
  deterministic wrong-node replay (`workspace`).
- **Execution boundaries & plugin security:**
  - Strict child-process environment allowlist (`child_env`), provider-neutral
    engine routing with durable connection breakers (`routes`, `routing`,
    `subscription_routes`), and copy-on-write virtual filesystem (`vfs`).
  - Optional `[plugins]` extra (`cryptography>=43`) enforcing free-threaded
    CPython (`-X gil=0`), Ed25519 manifest signature checks, SHA-256 artifact
    digests (`csl-plugin-manifest/1` covering all listed files), and explicit
    capability grants and revocations.
  - Explicit approval records, 4-rung supervisory escalation, and stdio
    Control MCP transport (`python -m recursion_core.control.mcp`).
- **Operator interfaces:**
  - Authenticated loopback `/workspace` browser GUI (`127.0.0.1`, per-start
    32-byte OS CSPRNG bearer/cookie token, `Host`/`Origin`/`Sec-Fetch-Site`
    checks, and `Content-Security-Policy: default-src 'none'` with Trusted
    Types).
  - Terminal UI (`tui`) and standalone vanilla-JS desktop frontend contract
    with headless browser CDP render verification (`desktop/`).
- **Verification, conformance & optional native workspace:**
  - Independent offline wire-conformance suite (`conformance/`) and versioned
    JSON schemas (`schemas/`).
  - Formal verification suite (`verification/`) with Verus model proofs and
    executable refinement, Kani bounded model checking, Miri Tree Borrows
    checks, TLA+/TLC model checking, and anti-vacuity mutation gates.
  - Optional four-crate Rust micro-kernel workspace (`native/`:
    `csl-crypto-jcs`, `csl-ffi-kani`, `csl-ring-verus`,
    `csl-recursion-native`) with runtime `RECURSION_NATIVE` probing and
    pure-Python fallback. The pure-Python `0.1.0b1` package metadata omits a
    `[native]` extra; companion `csl-recursion-native` wheels are staged for a
    subsequent release.
- **Companion packaging & documentation alignment:** `csl-recursion-native`
  metadata declares Linux, macOS, Windows, and free-threaded CPython support to
  match `csl-recursion`. The packaging gates check companion version and
  licence parity, `--version` on all three commands, and `local-doctor` output
  without the native wheel. The architecture guide now states which operations
  are pure Python and which need a signature backend.

### Known Beta Limitations

- Plugins execute in-process with the daemon's OS privileges during beta; OS
  process sandboxing for plugins is not yet enabled.
- Linux/systemd management commands on `recursion` and `recursiond`
  (`install`, `upgrade`, `uninstall`, `provision`, `up`) refuse with
  `platform_unsupported` off Linux; use `local-doctor`, `local-serve`,
  `doctor`, or `serve` on macOS and Windows.
- `recursion-control` connects over POSIX Unix sockets and does not yet support
  the Windows `loopback_auth` transport.
- Multi-machine use is manual: run `recursion-control` over SSH on each host.
  Cross-host run placement, machine enrollment, and a combined multi-host view
  are not part of this release.
- Staged modules listed under `[tool.uv.build-backend].wheel-exclude` in
  `pyproject.toml` are tested in-repo and excluded from the `0.1.0b1` wheel
  until wired into the live runtime.

[0.1.0b1]: https://github.com/CSL-Laboratories/recursion
