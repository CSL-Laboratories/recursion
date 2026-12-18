# Recursion -- Agent Operating Guide

Single product: provider-neutral v3 agent harness.
Authority: founder decisions > `CONTROL_PLANE.md` (who decides) > `ANCHOR.md` (scope).
Extended Linear, research-vault, review-loop, and CI procedures: [docs/AGENT-GOVERNANCE.md](docs/AGENT-GOVERNANCE.md).

## Repository Map

| Path | Role |
|---|---|
| `core/recursion_core/` | Package (`csl-recursion`): daemon, installer, control CLI/TUI/GUI, routes/routing, plugin security/host, approvals, events, VFS, setup, hostos/win32, `_native`. See `core/CORE-PACKAGES.toml`. |
| `core/tests/` | Core contract tests, DST harness, and `core/tests/test_core_list.py`. |
| `tools/` | CI gate (`tools/ci_gate.py`), Check-C harnesses (`tools/check_c_*.py`), scope/pin/budget/workflow tests. |
| `eval/` | Dev-set, held-out, and competition eval runner, arms, and scorecard. |
| `desktop/` | Desktop UI assets and static/e2e contract checks. |
| `schemas/` | JSON schemas (`control`, `control-plane`, `plugin`, `settings`). |
| `scripts/` | CI helpers (`scripts/ci/`), v3 replay (`scripts/v3/`), M1/release tests (`scripts/tests/`). |
| `conformance/` | Wire-protocol conformance client, rules, and tests. |
| `docs/` | Operational/user docs, including [docs/AGENT-GOVERNANCE.md](docs/AGENT-GOVERNANCE.md). |

Entrypoints (`pyproject.toml`): `recursiond = recursion_core._entrypoints:main`, `recursion-control = recursion_core.control.__main__:main`.

## Verification & Test Commands

Run from repo root (pass `-c core.longpaths=true` to Git on Windows):

- **Full CI gate** (Linux 3.12, Windows, macOS): `python -X utf8 -B tools/ci_gate.py --force`
- **Free-threaded 3.14t**: `python3.14t -X gil=0 -X utf8 -B tools/ci_gate.py --force`
- **Targeted unittest** (`PYTHONPATH=core` for `core/` tests):
  - `PYTHONPATH=core python -X utf8 -B -m unittest core/tests/test_core_list.py`
  - `python -X utf8 -B -m unittest tools/test_ci_gate.py tools/test_agent_docs_budget.py`
- **Check-C harnesses**: `python -X utf8 -B tools/check_c_<lane>.py` (`tools/check_c_*.py`)
- **Built wheel & release surface** (offline `uv build`; full install on Linux):
  `RECURSION_PACKAGING_UV=/path/to/uv PYTHONPATH=core python -X utf8 -B -m unittest core/recursion_core/setup/tests/test_packaging.py core/recursion_core/setup/tests/test_release_surface.py`

## Architecture & Alignment Guardrails

- **Module size:** Soft `<= 800` LOC ceiling for new/refactored modules; do not grow existing large files.
- **No unwired shipped modules:** Wire new modules into runtime entrypoints or exclude staged subsystems from wheel/sdist in `pyproject.toml`.
- **Cross-OS endings:** Keep LF/CRLF invariance on Linux, macOS, Windows (`core.autocrlf=true`); pin raw-byte LF files in `.gitattributes`.
- **Deps & license:** Keep `dependencies = []` in `pyproject.toml` (`plugins` extra: optional `cryptography>=43`); Apache-2.0, zero call-home defaults.
- **Hygiene:** Pure 7-bit ASCII, LF-only on edited/added files. Zero secrets, personal emails, local paths, AI trailers, or barred GitHub trigger stems in commits/PRs.
- **Git & Linear:** Branch `csl-<N>-<slug>`, put `CSL-N` in PR title. Never commit to `master`, never force-push, never merge as an agent.
- **Code-Over-Doc Precedence:** If live code, tests, or `CORE-PACKAGES.toml` conflict with prose documentation, treat live verified code/tests as ground truth for current state and report the doc drift rather than blindly copying stale prose.
- **`INFEASIBLE_SPEC` Escape Hatch:** If a task's preconditions or external dependencies are impossible to satisfy cleanly without weakening assertions or shipping unwired dead code, halt and emit `INFEASIBLE_SPEC` with a minimal reproducer instead of hacking around tests.

## Code Review Rules

Codex is the bot PR reviewer of record. Only human `@claude` mentions run `.github/workflows/claude.yml`.
When ready or needing human mediation, end the Codex review body with one plain line (not in a code fence or inline comment):

CODEX-GATE: READY
CODEX-GATE: MEDIATE

- **READY:** apply `ci:full` for the full OS/runtime matrix.
- **MEDIATE:** hand a stuck thread to `.github/workflows/stuck-thread-watch.yml` (not an immediate `@codex review`). Do not push, merge, or dismiss threads.

**Sign-off, CODEOWNERS & Escalation:** Wait for Codex review and required `linux` CI on the current head SHA before human approval. Request review on GitHub (`gh pr edit <n> --add-reviewer ...`) AND via Linear `@mention`. Protected/CODEOWNERS paths (`.github/`, `AGENTS.md`, `CLAUDE.md`, `.mcp.json`, `.cursor/`, `CONTROL_PLANE.md`, `ANCHOR.md`, `state/DECISIONS.md`, `scripts/ci/**`, `scripts/tests/**/fixtures/**`, `tools/ci_gate.py`) need founder/code-owner review (`@NotSkittlz`, `@CDanTheMan`, `@samir-shah-ahmed`; skip PR author). Escalate on Linear on ambiguity, missing gates, protected edits, or spend/live actions. Details: [docs/AGENT-GOVERNANCE.md](docs/AGENT-GOVERNANCE.md).
