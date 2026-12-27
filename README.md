# Recursion

Recursion supervises coding agent sessions. On Linux, its per-user daemon,
`recursiond`, can start each session in its own systemd user unit and record it.
`recursion-control` is the command-line client. For these units, Stop reports
`stopped` only after confirming an empty or removed control group. If it cannot
confirm cleanup, it reports `pending`.

## Beta quickstart

For the `v0.1.0b1` beta local runtime on Linux, macOS, and Windows, see the
[install guide](https://github.com/CSL-Laboratories/recursion/blob/master/docs/BETA-INSTALL.md)
and the [five-minute demo walkthrough](https://github.com/CSL-Laboratories/recursion/blob/master/docs/BETA-DEMO-WALKTHROUGH.md).

Once the beta is published, try a one-shot boot with uv on Linux or macOS.
Use free-threaded CPython 3.14 (3.14t) with a WAL-safe SQLite build such as
3.53.1. Check for `storage.sqlite: ok` before starting the server. On Windows,
use the signed Python module commands in section 3 of the install guide.

```bash
uv tool install --python 3.14t "csl-recursion==0.1.0b1"
recursiond local-doctor
recursiond local-serve --with-gui --once
```

The rest of this guide covers the Linux systemd user daemon from a checkout.
On Windows and macOS, `recursiond install` and `recursiond up` return
`platform_unsupported`.

## Requirements

- Linux with a systemd user manager.
- Lingering for your account, so your user units keep running after you log out:
  `loginctl enable-linger "$USER"` (some systems ask for `sudo`).
- Free-threaded CPython 3.14 (`python3.14t`). On such a build
  `python3.14t -c 'import sys; print(sys._is_gil_enabled())'` prints `False`.
- An agent CLI on this machine: Claude Code (`claude`) or Codex (`codex`). Recursion
  installs no engine and signs nothing in. Each supervised engine runs with `HOME` set
  to its own private home (`~/.local/state/recursion/homes/<engine>`, or under
  `$XDG_STATE_HOME/recursion/homes/<engine>`) and with `CLAUDE_CONFIG_DIR` and
  `CODEX_HOME` scrubbed, so a normal login under your account `$HOME` is not shared.
  Before your first session, sign the engine in with `HOME` pointed at that private
  home (for example `HOME="$HOME/.local/state/recursion/homes/claude_code" claude`).
- Access to a package index for the build backend (`uv_build`) and for `cryptography`.

## Install

From the top folder of a checkout:

```bash
python3.14t -m venv ~/.local/share/recursion/venv
~/.local/share/recursion/venv/bin/pip install ".[plugins]"
export PATH="$HOME/.local/share/recursion/venv/bin:$PATH"
```

The `plugins` extra installs `cryptography`. Without it, `recursiond install` makes no
authority key and no ledger, and every plugin is refused.

`recursiond install` writes this environment's interpreter into the unit. Keep the
environment where it is; after you move or rebuild it, run `recursiond upgrade`.

## Check the machine

```bash
recursiond doctor
```

One line per check: `ok`, `warn`, `fail` or `unknown`, with the next step for a `fail`.
Before `recursiond install` and `recursiond up`, the checks `daemon.unit`, `daemon.socket`,
`store.ledger` and `store.breaker` can be `fail`. The exit status is 0 only when no check
is `fail`.

## Set up and start

```bash
recursiond install
```

It prints one JSON object. It creates the daemon's stores, makes this install's authority
key under `~/.config/recursion/authority/` (owner-only; it cannot be recovered), and writes
the user unit `~/.config/systemd/user/recursion-daemon.service`. Running it again changes
nothing.

`install` refuses `folder_untrusted` when `~/.config`, `~/.local` or a folder it uses below
them can be written by group or others; the answer names the folder. Run `chmod go-w` on
that folder, then `recursiond install` again.

Name the route for each engine you use in `~/.config/recursion/routes.json`. The file must
not be writable by group or others (`chmod 600`). Nothing is defaulted: an engine with no
entry is refused `route_not_configured`. For Claude Code:

```json
{"routes": {"claude_code": {"model": "<model name>",
  "connection": {"kind": "subscription", "id": "<a name for this login>"},
  "api_key_helper": "absent", "deadline_s": 3600, "binary": "/absolute/path/to/claude"}}}
```

`core/recursion_core/daemon/README.md` lists the route fields and what this build refuses,
API-key routes among them.

```bash
recursiond up
```

`up` refuses while any doctor check other than `daemon.socket` is `fail`. On success it
prints `{"code": "ok", "gui": "http://127.0.0.1:8765"}` once the control socket answers.
How a browser receives its device token for that page is not settled in this build, so
this README does not use it.

## Verify

```bash
recursiond doctor
recursion-control list
```

Both exit 0 when the daemon is up.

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
`~/.config/recursion`, with the authority key and `routes.json`, stay; delete them by hand.

## Repository layout

| Path | What it is |
|---|---|
| `core/` | the `recursion_core` Python package (`core/recursion_core/`), package list (`core/CORE-PACKAGES.toml`), and core contract/DST tests (`core/tests/`) |
| `desktop/` | desktop UI assets and static/end-to-end contract checks |
| `eval/` | dev-set, held-out, and competition evaluation runner, arms, and scorecard |
| `conformance/` | wire-protocol conformance client, rules, and tests |
| `tools/` | the provider-free CI gate (`tools/ci_gate.py`), Check-C mutation harnesses, and repository checks |
| `schemas/` | JSON schemas for control, control-plane (`schemas/control-plane/v3/`), plugin, and settings surfaces |
| `scripts/` | CI workflow helpers (`scripts/ci/`), v3 planning replay (`scripts/v3/`), and M1/release tests (`scripts/tests/`) |
| `docs/` | operational and user docs, including extended agent governance (`docs/AGENT-GOVERNANCE.md`) |
| `contract/PRODUCT.pin.json` | pin to the product contract in csl-research (repository, full commit, path, SHA-256); `tools/check_product_pin.py` checks it (CSL-585) |
| `pyproject.toml` | the `csl-recursion` distribution and its three commands (`recursion`, `recursiond`, `recursion-control`) |
| `state/` | `INBOX.md` (optional escalation) and `PROPOSALS.md` (protected-change proposals) |

[CONTRIBUTING.md](CONTRIBUTING.md) says how to contribute. [SECURITY.md](SECURITY.md) is the
security policy, still a draft. [ANCHOR.md](ANCHOR.md) says why the work exists;
[CONTROL_PLANE.md](CONTROL_PLANE.md) says who decides.

## Licence

Apache License 2.0. See `LICENSE` and `NOTICE`.
