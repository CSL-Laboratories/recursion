# Recursion

Recursion is a local-first, provider-neutral supervision and control runtime for coding
agent sessions such as Claude Code and Codex. It runs fail-closed on your own machine: no
external telemetry, no cloud control plane, zero mandatory runtime dependencies, a private
home per engine, Ed25519-signed plugins, a WAL-safe SQLite split-plane ledger,
deterministic causal replay, and, for Linux systemd-launched user units, a Stop that
reports `stopped` only after the kernel shows the unit's control group empty or removed.
Its byte-level hot paths are specified as a small Rust kernel checked with Verus, Kani,
Miri and TLA+.

## Platform & Verification At-a-Glance

| | Linux | macOS | Windows |
|---|---|---|---|
| Runtime | systemd user daemon (`recursiond up`) or foreground `local-serve` | Foreground `local-serve` | Foreground `local-serve` |
| Local control | Unix socket, `SO_PEERCRED` UID, PID and cgroup checks | Unix socket, `LOCAL_PEERCRED` UID check | authenticated loopback TCP (`127.0.0.1`, mutual HMAC-SHA256) |
| Confirmed Stop | cgroup v2, for systemd-launched units | No cgroup confirmation | No cgroup confirmation |
| `recursion-control` | Yes | Yes | `--help` and `--version` only |
| Beta status | Full daemon and local runtime | Local runtime, not yet tested on macOS hardware | Local runtime |

| Layer | What you install | How it is checked |
|---|---|---|
| Runtime | `csl-recursion`, a pure-Python wheel with zero mandatory dependencies | Unit, conformance, crash-recovery and packaging tests |
| Accelerator | `csl-recursion-native`, an optional Rust micro-kernel planned for a later beta | Verus model proofs, Kani and Miri on the Rust kernel, TLA+ on the lease protocol, and parity tests against Python |

The formal checks cover the Rust kernel and the lease model, not the whole Python runtime.

Read next: [architecture and assurance matrix](https://github.com/CSL-Laboratories/recursion/blob/master/docs/ARCHITECTURE.md),
[install guide](https://github.com/CSL-Laboratories/recursion/blob/master/docs/BETA-INSTALL.md),
[documentation index](https://github.com/CSL-Laboratories/recursion/blob/master/docs/README.md),
[native workspace](https://github.com/CSL-Laboratories/recursion/blob/master/native/README.md),
[formal verification](https://github.com/CSL-Laboratories/recursion/blob/master/verification/README.md),
[security policy](https://github.com/CSL-Laboratories/recursion/blob/master/SECURITY.md) and
[changelog](https://github.com/CSL-Laboratories/recursion/blob/master/CHANGELOG.md).

## Architecture

- **`csl-recursion` (pure Python, `dependencies = []`)** is the complete reference runtime:
  the per-user daemon `recursiond`, the local control plane, the replay engine, and the CLI
  clients `recursion` and `recursion-control`. No third-party runtime packages or Rust
  build are required for the core package; signed plugins and the Linux systemd daemon use
  the optional `[plugins]` extra (`cryptography`) and the prerequisites below.
- **`csl-recursion-native` (optional Rust companion, planned for a later beta)** lives in
  the `native/` workspace. It accelerates cryptographic, framing and shared-memory hot paths,
  is differentially tested against the Python reference, and by default (`auto`, or when
  disabled with `RECURSION_NATIVE=0`) falls back cleanly to pure Python when absent; setting
  `RECURSION_NATIVE=1` requires the native module and refuses if it is unavailable.

On Linux, `recursiond` can start each session in its own systemd user unit and record it.
For these units, Stop reports `stopped` only after confirming an empty or removed control
group; if it cannot confirm cleanup, it reports `pending`.

## Beta quickstart

For the `v0.1.0b1` beta local runtime on Linux, macOS, and Windows, see the
[install guide](https://github.com/CSL-Laboratories/recursion/blob/master/docs/BETA-INSTALL.md)
and the [five-minute demo walkthrough](https://github.com/CSL-Laboratories/recursion/blob/master/docs/BETA-DEMO-WALKTHROUGH.md).

Once the beta is published, try a one-shot boot with uv on Linux or macOS. Use
free-threaded CPython 3.14 (3.14t) with a WAL-safe SQLite build such as 3.53.1. Check for
`storage.sqlite: ok` before starting the server. On Windows, use the signed Python module
commands in section 3 of the install guide.

```bash
uv tool install --python 3.14t "csl-recursion==0.1.0b1"
recursiond local-doctor
recursiond local-serve --with-gui --once
```

The rest of this guide covers the Linux systemd user daemon from a checkout. On Windows
and macOS, `recursiond install` and `recursiond up` return `platform_unsupported`.

## Requirements

- Linux with a systemd user manager.
- Lingering for your account, so user units keep running after you log out:
  `loginctl enable-linger "$USER"` (some systems ask for `sudo`).
- Free-threaded CPython 3.14 (`python3.14t`). On such a build
  `python3.14t -c 'import sys; print(sys._is_gil_enabled())'` prints `False`.
- An agent CLI on this machine: Claude Code (`claude`) or Codex (`codex`). Recursion
  installs no engine and signs nothing in. Each supervised engine runs with `HOME` set to
  its own private home (`~/.local/state/recursion/homes/<engine>`, or under
  `$XDG_STATE_HOME/recursion/homes/<engine>`) and with `CLAUDE_CONFIG_DIR` and
  `CODEX_HOME` scrubbed, so a normal login under your account `$HOME` is not shared.
  Before your first session, sign the engine in with `HOME` pointed at that private home
  (for example `HOME="$HOME/.local/state/recursion/homes/claude_code" claude`).
- Access to a package index for the build backend (`uv_build`) and for `cryptography`.

## Install

From the top folder of a checkout:

```bash
python3.14t -m venv ~/.local/share/recursion/venv
~/.local/share/recursion/venv/bin/pip install ".[plugins]"
export PATH="$HOME/.local/share/recursion/venv/bin:$PATH"
```

The `plugins` extra installs `cryptography` for plugin signature checks. Without it,
`recursiond install` makes no authority key and no ledger, and every plugin is refused.

`recursiond install` writes this environment's interpreter into the unit. Keep the
environment where it is; after you move or rebuild it, run `recursiond upgrade`.

## Check the machine

```bash
recursiond doctor
```

One line per check: `ok`, `warn`, `fail` or `unknown`, with the next step for a `fail`.
Before `recursiond install` and `recursiond up`, the checks `daemon.unit`,
`daemon.socket`, `store.ledger` and `store.breaker` can be `fail`. The exit status is 0
only when no check is `fail`.

## Set up and start

```bash
recursiond install
```

It prints one JSON object. It creates the daemon's stores, makes this install's authority
key under `~/.config/recursion/authority/` (owner-only; it cannot be recovered), and
writes the user unit `~/.config/systemd/user/recursion-daemon.service`. Running it again
changes nothing.

`install` refuses `folder_untrusted` when `~/.config`, `~/.local` or a folder it uses
below them has permissions that are too open; the answer names the folder and the change
needed. Shared parent directories take `chmod go-w`, while owner-only private directories
(such as `~/.config/recursion/authority/` and the route homes directory) require
`chmod 700`. Apply the change printed in the refusal, then run `recursiond install` again.

Name the route for each engine you use in `~/.config/recursion/routes.json`. The file
must not be writable by group or others (`chmod 600`). Nothing is defaulted: an engine
with no entry is refused `route_not_configured`. For Claude Code:

```json
{"routes": {"claude_code": {"model": "<model name>",
  "connection": {"kind": "subscription", "id": "<a name for this login>"},
  "api_key_helper": "absent", "deadline_s": 3600, "binary": "/absolute/path/to/claude"}}}
```

`core/recursion_core/daemon/README.md` lists the route fields and what this build
refuses, API-key routes among them.

```bash
recursiond up
```

`up` refuses while any doctor check other than `daemon.socket` is `fail`. On success it
prints `{"code": "ok", "gui": "http://127.0.0.1:8765"}` once the control socket answers.
The runtime writes an owner-only `gui-device-token` file (reported as `gui_token_path` by
`local-serve --with-gui`, or `$XDG_RUNTIME_DIR/recursion/gui-device-token` under the Linux
daemon); see Step 4 of the
[demo walkthrough](https://github.com/CSL-Laboratories/recursion/blob/master/docs/BETA-DEMO-WALKTHROUGH.md)
for authenticated `/workspace` access with `Authorization: Bearer`.

## Verify

```bash
recursiond doctor
recursion-control list
```

Both exit 0 on a healthy installation when the daemon is up.

## First session

```bash
recursion-control start --tenant me --engine claude_code --prompt "say hello"
RUN_ID='replace-me'  # Paste the run_id printed by start between the quotes.
recursion-control status "$RUN_ID"
recursion-control stop "$RUN_ID"
```

`start` prints the run with its `run_id`. Exit codes: 0 ok, started or stopped; 3 pending
(the Stop is not confirmed yet); 4 unknown run; 1 any other error; 2 a usage error.
`recursion-control conditions` lists what is refused, uncertain, stale, unreconciled or
unavailable.

## Remove

```bash
systemctl --user disable --now recursion-daemon.service
recursiond uninstall
~/.local/share/recursion/venv/bin/pip uninstall csl-recursion
```

`uninstall` removes only the unit it wrote, and refuses while the unit is still enabled.
The state folder (`~/.local/state/recursion`, or `$XDG_STATE_HOME/recursion`) and
`~/.config/recursion`, with the authority key and `routes.json`, stay; delete them by
hand.

## Repository layout

| Path | What it is |
|---|---|
| `core/` | Pure-Python reference runtime `recursion_core` (`core/recursion_core/`), its package list (`core/CORE-PACKAGES.toml`), and core contract and DST tests (`core/tests/`) |
| `native/` | Four-crate Rust workspace (`native/Cargo.toml`): `csl-ring-verus`, `csl-ffi-kani`, `csl-crypto-jcs` and `csl-recursion-native`, plus `benches_gungraun` benchmarks and `fuzz` targets |
| `verification/` | Formal verification suite ([verification/README.md](https://github.com/CSL-Laboratories/recursion/blob/master/verification/README.md)): Verus model proofs with executable refinement `PV-01`..`PV-08`, Kani/CBMC harnesses `PK-01`..`PK-05`, Miri under Tree Borrows, TLA+/TLC `PT-01`..`PT-02` (`verification/tla/`), and a three-surface anti-vacuity mutation harness (`verification/anti_vacuity/`) |
| `tests/` | Cross-layer native parity (`tests/native_parity/`), verification gate suites (`tests/verification/`), and replay, extension, UI surface and OS integration tests |
| `schemas/` | JSON schemas for control (`schemas/control/v1/`, `schemas/control/v2/`), control-plane (`schemas/control-plane/v3/`), plugin (`schemas/plugin/v1/`) and settings (`schemas/settings/v1/`) surfaces |
| `conformance/` | Wire-protocol conformance client, rules and tests |
| `desktop/` | Desktop UI assets and static and end-to-end contract checks |
| `eval/` | Dev-set, held-out and competition evaluation runner, arms and scorecard |
| `tools/` | Provider-free CI gate (`tools/ci_gate.py`), mutation harnesses and repository checks |
| `scripts/` | CI workflow helpers (`scripts/ci/`), v3 planning replay (`scripts/v3/`) and release tests (`scripts/tests/`) |
| `docs/` | Operational and user docs, including extended agent governance (`docs/AGENT-GOVERNANCE.md`) |
| `contract/PRODUCT.pin.json` | Pin to the internal (non-public) product contract (commit, path, SHA-256), validated offline by `tools/check_product_pin.py` |
| `pyproject.toml` | The `csl-recursion` distribution and its three commands (`recursion`, `recursiond`, `recursion-control`) |
| `package.json` | Repo-root `npm run test:ui` entrypoint via `tools/run_root_test_ui.mjs` (Node 22+) |
| `AGENTS.md`, `CLAUDE.md`, `CONTROL_PLANE.md`, `ANCHOR.md`, `PUBLIC-RELEASE.md`, `state/`, `.claude/`, `.cursor/`, `.mcp.json`, `requirements-*.txt` | Maintainer, release-checklist, lockfile, and agent-tooling files kept in the repository root (not shipped in the `csl-recursion` package) |

## Governance and contributing

[CONTRIBUTING.md](https://github.com/CSL-Laboratories/recursion/blob/master/CONTRIBUTING.md) says how to contribute. [SECURITY.md](https://github.com/CSL-Laboratories/recursion/blob/master/SECURITY.md) is
the security policy. [ANCHOR.md](https://github.com/CSL-Laboratories/recursion/blob/master/ANCHOR.md) says why the work exists;
[CONTROL_PLANE.md](https://github.com/CSL-Laboratories/recursion/blob/master/CONTROL_PLANE.md) says who decides.

## Licence

Apache License 2.0. See `LICENSE` and `NOTICE`.
