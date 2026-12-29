# Recursion Documentation

This index maps the public documentation across the `CSL-Laboratories/recursion`
repository, from first install to formal verification and security boundaries.

## Getting Started & Installation

- [Project Overview](../README.md) -- What Recursion is, core architecture,
  and beta status.
- [Beta Installation & Verification](BETA-INSTALL.md) -- Exact `0.1.0b1`
  installation commands for Linux, macOS, and Windows (including Smart App
  Control guidance and SQLite WAL checks).
- [Five-Minute Walkthrough](BETA-DEMO-WALKTHROUGH.md) -- Step-by-step local
  daemon, signed-plugin refusal, wrong-node replay, and GUI walkthrough.
- [Changelog](../CHANGELOG.md) -- Release notes and documented beta scope.

## Architecture & System Design

- [Architecture & Assurance Matrix](ARCHITECTURE.md) -- System overview,
  repository layers, trust boundaries, and verified vs. scoped capabilities.
- [Optional Rust Micro-Kernel (`native/`)](../native/README.md) -- Four-crate
  Rust workspace (`csl-crypto-jcs`, `csl-ffi-kani`, `csl-ring-verus`,
  `csl-recursion-native`), `RECURSION_NATIVE` probing, and local build steps.
- [Desktop UI Frontend & 120 Hz Gate](../desktop/README.md) -- Loopback
  `/workspace` surface, vanilla JS control frontend, and headless CDP render
  verification.

## Daemon, Control Plane & Operations

- [Linux User Daemon & Local Serve](../core/recursion_core/daemon/README.md) --
  Daemon lifecycle, sockets, startup sweep, Stop reconciliation, and GUI
  wiring.
- [Daemon Installer](../core/recursion_core/daemon_install/README.md) --
  Linux systemd user service installation and cross-OS portable entry points.
- [Control API & CLI](../core/recursion_core/control/README.md) -- Typed
  control methods (`run.start`, `run.status`, `run.list`, `run.stop`),
  `recursion-control` commands, and recovery model.
- [Control MCP Server](../core/recursion_core/control/mcp/README.md) --
  Newline-delimited stdio Control MCP startup, lineage checks, and extensions.
- [Terminal UI (TUI)](../core/recursion_core/tui/README.md) -- Interactive
  terminal client options and sanitizer boundaries.
- [Scheduled Runs](scheduled-runs.md) -- Driving idempotent scheduled routines
  with OS timers and `--client-key`.
- [Running Across Several Machines](several-machines.md) -- Multi-host
  inspection over SSH and current release boundaries.
- [Engine Routes & Adapters](../core/recursion_core/routes/README.md) --
  Provider-neutral route table, adapters, and connection breaker.
- [Child Process Environment Policy](../core/recursion_core/child_env/README.md) --
  Strict environment allowlist for spawned engine processes.
- [Plugin Security & Grants](../core/recursion_core/plugin_security/README.md) --
  Signed plugin manifests, Ed25519 verification, and grant enforcement.
- [Remote Relay & Pairing](../core/recursion_core/remote/README.md) -- SSH
  stdio relay, wire codec, device pairing, and rights enforcement.

## Verification, Schemas & Evaluation

- [Formal Verification Suite](../verification/README.md) -- Verus model proofs
  and executable refinement, Kani and Miri Tree Borrows harnesses, TLA+/TLC,
  and anti-vacuity mutation gates.
- [Wire Conformance Client](../conformance/README.md) -- Independent
  standard-library + `jsonschema` wire protocol conformance runner.
- [Control Protocol Schemas (`control/v1`)](../schemas/control/v1/README.md) --
  Draft 2020-12 control record schemas, method table, and fixtures.
- [Plugin Manifest Schemas (`plugin/v1`)](../schemas/plugin/v1/README.md) --
  Signed plugin manifest, install-grant, and host-channel schemas.
- [Settings Schemas (`settings/v1`)](../schemas/settings/v1/README.md) --
  Typed settings schemas and CLI options.
- [Evaluation Harness & Protocol](../eval/README.md) -- Pre-registered
  evaluation runner, frozen analysis scripts, and sequential scorecard.

## Security, Contributing & Governance

- [Security Policy](../SECURITY.md) -- Private vulnerability reporting,
  supported versions, scope, and enforced defenses.
- [Contributing Guide](../CONTRIBUTING.md) -- Local test commands, pull
  request expectations, and repository guardrails.
- [Code of Conduct](../CODE_OF_CONDUCT.md) -- Contributor Covenant v2.1
  community standards and enforcement contact.
- [Governance (`CONTROL_PLANE.md`)](../CONTROL_PLANE.md) and
  [Product Anchor (`ANCHOR.md`)](../ANCHOR.md) -- Decision authority and
  project scope.
- [License (Apache-2.0)](../LICENSE) and [Notice](../NOTICE) -- Licensing and
  attribution terms.
