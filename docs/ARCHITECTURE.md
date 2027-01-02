# Recursion Architecture

Recursion is a provider-neutral agent runtime designed around deterministic
replay, typed fail-fast refusals, explicit operator authority, and a
zero-dependency pure-Python core paired with an optional, formally checked Rust
micro-kernel.

This document describes the architecture of the `v0.1.0b1` pure-Python beta
and its optional Rust micro-kernel workspace.

## System Overview

```text
+-----------------------------------------------------------------------------+
|  Operator & Client Surfaces                                                 |
|  recursion / recursiond CLI  |  recursion-control  |  TUI  |  Loopback GUI  |
|  Control MCP (stdio)         |  /workspace & /api/workspace/dispatch        |
+--------------------------------------+--------------------------------------+
                                       |
               Linux:   Unix socket (control.sock / mcp.sock, SO_PEERCRED)
               macOS:   Unix socket (control.sock, LOCAL_PEERCRED, no peer PID)
               Windows: 127.0.0.1 loopback_auth (control.endpoint.json, HMAC)
               GUI:     127.0.0.1 HTTP (gui-device-token bearer / cookie)
                                       v
+-----------------------------------------------------------------------------+
|  Pure-Python Core (core/recursion_core/, dependencies = [])                 |
|  - daemon/ & daemon_install/: per-user daemon, local-serve, sweep, Stop     |
|  - control/ & control_transport/: typed control API, hooks, recovery table  |
|  - events/ & workspace/: SQLite WAL event store, causal flight recorder     |
|  - routes/, routing/, subscription_routes/: engine adapters & route breaker |
|  - child_env/: strict child-process environment allowlist                   |
|  - plugin_security/ & plugin_host/: Ed25519 manifests, grants, shm_ring     |
|  - approvals/ & gui/: effect cards, supervisory rungs, stories, JHM3        |
|  - mesh/ & fleet/: PQ transport policy, Bao/IBLT sync, STORM/RSL, DSSE      |
+-------------------+-----------------------------------+---------------------+
                    | optional (RECURSION_NATIVE)       | schema & gate checks
                    v                                   v
+--------------------------------------+  +-----------------------------------+
|  Optional Rust Micro-Kernel (native) |  |  Contracts, Proofs & Evaluation   |
|  csl-recursion-native (PyO3, no-GIL) |  |  - schemas/ & conformance/        |
|  - csl-crypto-jcs (JCS/CBOR/Ed25519/ |  |  - verification/ (Verus, Kani,    |
|    ML-DSA-65/BLAKE3/CRC32C/Bao/DSSE) |  |    Miri, TLA+/TLC, anti-vacuity)  |
|  - csl-ffi-kani (shm views/LZ4/codec)|  |  - eval/ (FROZEN.sha256, SAVI)    |
|  - csl-ring-verus (ring/lattice/RSL) |  |                                   |
+--------------------------------------+  +-----------------------------------+
```

## Repository Layers

- **`core/recursion_core/`** -- Shipped pure-Python runtime (`csl-recursion`
  `v0.1.0b1`, zero mandatory runtime dependencies).
  - `daemon/`, `daemon_install/`, `hostos/`, `win32/`: per-user Linux systemd
    daemon (`recursiond`), cross-OS foreground local runtime (`local-serve`),
    durable SQLite run registry, startup sweep, and Stop reconciliation.
  - `control/`, `control_transport/`, `tui/`, `setup/`: typed,
    length-prefixed framed JSON control API (`control_transport/framing.py`),
    method registration hooks, and `recursion-control` CLI; the separate
    newline-delimited stdio JSON-RPC Control MCP (`control/mcp/`); terminal UI;
    and `doctor` diagnostics.
  - `events/`, `workspace/`, `vfs/`, `sessions/`: SQLite WAL event log (with
    automatic refusal on SQLite builds affected by the WAL reset bug) and
    deterministic causal flight recorder / wrong-node replay.
  - `routes/`, `routing/`, `subscription_routes/`, `child_env/`: provider-neutral
    engine route table, durable connection breaker, and strict child-process
    environment allowlist.
  - `plugin_security/`, `plugin_host/`: Ed25519 manifest signature checks
    (optional `[plugins]` extra using `cryptography`), grant enforcement,
    revocation store, and shared-memory ring helpers (`shm_ring.py`). Pure
    Python implements JCS, canonical CBOR, BLAKE3, masked CRC32C, bounded LZ4,
    and the unkeyed ring with zero dependencies, including under
    `RECURSION_NATIVE=0`; signature checks need a backend. See
    [the posture table](#cryptographic--native-dispatch-posture).
  - `approvals/`, `gui/`: effect cards, principal registry, 4-rung supervisory
    escalation, source-bound agent stories, JHM3 attention verdict evaluation,
    and authenticated loopback HTTP server.
  - `remote/`: SSH stdio relay (`relay.py`, `relay_store.py`), wire codec
    (`codec.py`), device pairing (`pairing.py`), paired-device lifecycle
    (`device_state.py`), and rights enforcement (`rights.py`).
  - `mesh/`, `fleet/`: post-quantum transport policy (`pq_transport.py`),
    Bao/IBLT two-store sync (`two_store_sync.py`), STORM/RSL contracts
    (`storm_rsl.py`), hardware-attested DSSE quorum checks (`hw_dsse_multisig.py`),
    and fleet composition.
- **Staged in-repo modules (excluded from the `v0.1.0b1` wheel):**
  `core/recursion_core/approvals/soundgate.py` and
  `core/recursion_core/remote/{ssh_transport}.py`, listed under
  `[tool.uv.build-backend].wheel-exclude` in `pyproject.toml`, are tested in-repo
  and stay out of the wheel until wired into the live runtime. The wheel ships
  `plugin_host/ring_lease.py`, which the ring host bridge imports, and these
  modules behind lazy `load_*` functions that no start path calls yet:
  `cgroup_leaf/` (Linux same-uid cgroup v2 leaf helpers), `remote/broker.py`,
  `remote/hand_frames.py`, `daemon/engine_user.py`, `daemon/host_units.py`,
  `control/operator_reads*.py`, `routing/privacy_cost_router.py`, and the
  `plugin_security/` hybrid trust files.
- **`native/`** -- Four-crate Rust workspace (`csl-crypto-jcs`, `csl-ffi-kani`,
  `csl-ring-verus`, `csl-recursion-native`), fuzz targets, and Callgrind
  benchmarks. See [native/README.md](../native/README.md).
- **`schemas/` and `conformance/`** -- Versioned JSON schemas (`control/v1`,
  `control/v2`, `plugin/v1`, `settings/v1`, `control-plane/v3`), positive and
  negative wire corpora, and offline wire-conformance drivers.
- **`verification/`** -- Formal verification proofs and anti-vacuity mutation
  gates: Verus (`verification/verus/`), Kani and Miri (`verification/kani/`),
  TLA+/TLC (`verification/tla/`), and Surfaces A/B/C (`verification/anti_vacuity/`).
  See [verification/README.md](../verification/README.md).
- **`eval/`** -- Pre-registered evaluation protocol (`eval/PROTOCOL.md`),
  SHA-256 manifest (`eval/FROZEN.sha256`), sequential SAVI scorecard, and
  benchmark adapters.

## Cryptographic & Native Dispatch Posture

`RECURSION_NATIVE=0` selects pure Python, `auto` (the default) uses a matching
`csl-recursion-native` wheel when one is installed, and `1` requires it. A
missing backend is a typed refusal, never a skipped check.

| Operation | Pure Python (`RECURSION_NATIVE=0`) | With the optional native wheel | Without a backend |
|---|---|---|---|
| JCS, canonical CBOR, BLAKE3, masked CRC32C, bounded LZ4, unkeyed ring | Built in, zero dependencies | Accelerated | Not applicable: always available |
| Keyed ring MAC (opt-in) | External `blake3` package | Provided by the wheel | `E_RING_MAC_UNAVAILABLE` |
| Ed25519 dispatch operation | `cryptography` | Provided by the wheel | `signature_backend_unavailable` |
| Plugin manifest signatures (Ed25519) | `cryptography>=43` (`[plugins]` extra) | Accelerated; `cryptography` is still required | Plugin refused |
| ML-DSA-65 dispatch operation | `cryptography>=48` | Provided by the wheel | `pqc_backend_unavailable` |
| P-256 DSSE signatures | Pinned keys are validated; signatures are refused by default. Builds that offer the explicit opt-in verify through `cryptography` when it is enabled | Same default refusal; when opted in, a wheel that exports a P-256 verifier is used, otherwise `cryptography` | `E_MULTISIG_BACKEND_UNAVAILABLE`, also the default without the opt-in |

## Trust Boundaries

Full operational details and caveats are maintained in [SECURITY.md](../SECURITY.md).
Key boundaries at `v0.1.0b1`:

1. **Linux Control Plane (`control.sock` vs `mcp.sock`):** Both Unix sockets
   live with mode `0600` inside a `0700` operator-owned runtime directory and
   enforce `SO_PEERCRED` UID/PID/cgroup verification. `control.sock` rejects
   peers inside `recursion-run-*` cgroups; `mcp.sock` permits run-unit peers
   only on an allowlisted subset of methods with strict descendant lineage
   checks.
2. **macOS Control Plane (`control.sock`):** Uses a Unix domain socket with
   `LOCAL_PEERCRED` UID checking (`core/recursion_core/control_transport/peercred.py`,
   `core/recursion_core/control/_lean.py`). `LOCAL_PEERCRED` supplies no peer
   PID, so it cannot perform cgroup-based run exclusion.
3. **Windows Control Plane (`control.endpoint.json`):** Authenticated loopback
   TCP (`127.0.0.1`) with `SO_EXCLUSIVEADDRUSE`, user-only file DACL, and
   mutual HMAC-SHA256 proofs. Because loopback TCP provides no peer PID, it
   does not yet exclude same-user engine child processes, and
   `recursion-control` does not yet support this transport.
4. **Loopback GUI (`/workspace`, `/api/workspace/dispatch`):** Requires a
   per-start 32-byte OS CSPRNG token (`Authorization: Bearer` or
   `recursion_device` cookie), validates `Host`/`Origin`/`Sec-Fetch-Site`, and
   sets `Content-Security-Policy: default-src 'none'` with Trusted Types. On
   Linux in `v0.1.0b1`, engines run as the operator user and inherit
   `XDG_RUNTIME_DIR`, so an operator-owned engine process can read
   `gui-device-token` and call loopback HTTP even though `control.sock`
   excludes `recursion-run-*` cgroups.
5. **Plugins:** Free-threaded CPython (`-X gil=0`), ownership checks rejecting
   group or other write bits on POSIX (and user-only DACLs on Windows),
   mandatory Ed25519 manifest signatures (refused when `cryptography` is
   absent), and SHA-256 artifact checks. `csl-plugin-manifest/1` hashes every
   listed file; legacy `csl-plugin-manifest/vNext` hashes only `plugin.py`.
   Plugins execute in-process with daemon OS privileges in beta.
6. **Storage:** Event store startup refuses SQLite builds affected by the WAL
   reset bug (`store_sqlite_wal_bug`).

## Assurance Matrix

Every claim below distinguishes what is formally proved, model-checked, tested
in CI, or intentionally scoped for later beta milestones.

| Subsystem / Property | Proved (Verus / Kani / Miri) | Model-Checked (TLA+ / TLC) | Tested (CI) | Beta `v0.1.0b1` Scope / Limit |
|---|---|---|---|---|
| SPSC ring cursor bounds, seal binding, capability lattice, escrow conservation, wire bounds | Verus model proofs (`PV-01..PV-08`, 78 obligations + 8 executable refinement tests in `verification/verus/`) | `LeaseCommitPoint.tla` (`PT-01`, `PT-02`) via TLC v1.8.0 + 200 specular trace replays | Rust unit tests, Python parity tests, Surfaces A/B/C anti-vacuity (`16` seeded + `30` generated mutants) | `py_ring.rs` imports `Counters`/`RingState`/`KIND_PAD` (`RingError` is mapped in `lib.rs`); production escrow runs in Python; `csl-recursion-native` ships separately post-beta |
| RSL fence monotonic chain verification | Inline `cfg(verus_keep_ghost)` Verus proof in `native/crates/csl-ring-verus/src/rsl_fence.rs` (checked by `wave3b-w32c-mesh.yml`, separate from `PV-01..PV-08` and the 16 + 30 anti-vacuity mutants) | -- | `csl-ring-verus` unit tests + `core/recursion_core/mesh/tests/` (`wave3b-w32c-mesh.yml`) | Compiled code lives in a separate `cfg(not(verus_keep_ghost)) mod runtime`; proof covers the ghost model, and `wave3b-w32c-mesh.yml` skips ordinary non-`wave3b/` PRs |
| Shared-memory slice views, frame header decode panic freedom, bounded LZ4, borrow aliasing | Kani (`PK-01..PK-05`, 11 harnesses on `cadical` + `kissat`) + Miri Tree Borrows (17 tests) in `verification/kani/` | -- | `native/fuzz/` targets + `tests/native_parity/` | Applies to the optional Rust FFI crate (`csl-ffi-kani`); pure-Python wheel runs `MODE_PY` |
| Pure-Python runtime, packaging hygiene, zero outbound network on import | -- | -- | `tools/ci_gate.py`, `tools/check_wheel_reachability.py`, `tools/check_beta_packaging.py` | Pure-Python `py3-none-any` wheel (`dependencies = []`); native Rust wheels and `wheel-exclude` staged modules (such as `approvals/soundgate.py` and `remote/ssh_transport.py`) do not ship in `v0.1.0b1` |
| Control sockets, wire schemas, durable Stop, child-env allowlist, plugin signature/grant loader | -- | -- | `conformance/`, `schemas/` negative/positive corpora, unit and crash-recovery tests | Linux engines run as operator user (no separate engine OS user yet); plugins run in-process without OS sandboxing; `recursion-control` does not yet support Windows loopback |
| Causal flight recorder and wrong-node replay | -- | -- | `core/recursion_core/workspace/tests/` + live `--demo-wrong-node` CLI check | On-disk WAL replay requires a WAL-safe SQLite (`3.44.6+`, `3.50.7+`, `3.51.3+`, or `3.53.0+`; refuses `3.52.0`); affected builds fall back to an in-memory codec |
| Supervisory rungs, stories, JHM3, approvals, mobile projection | -- | -- | `core/recursion_core/gui/tests/` and `approvals/tests/` | Default `Workspace` keeps `PrincipalRegistry` in memory without `replay_path` and leaves human `principals` unbound; `device_book` defaults to an empty in-memory `DeviceBook` in both a source checkout and the `v0.1.0b1` wheel, which ships `remote/device_state.py`; `desktop/ui/` is an unshipped shell |
| Mesh PQ transport policy, Bao/IBLT sync, STORM/RSL, DSSE multisig | Narrow ephemeral Kani harnesses in `wave3b-w32c-mesh.yml` (`bao_bounds` and `dsse_round_trip` over a 2-byte base64url input) plus the inline RSL Verus proof above | -- | `core/recursion_core/mesh/tests/` and ephemeral `bao_iblt` / `dsse_multisig` fuzz targets in `wave3b-w32c-mesh.yml` | Offline policy and verification modules on `master`; live multi-host deployment remains operator-configured; `wave3b-w32c-mesh.yml` skips non-`wave3b/` PRs |
