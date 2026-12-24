# Install and verify Recursion v0.1.0b1

## 1. Pin the exact prerelease

Use these commands once the beta is on PyPI. If the pin is unavailable, check
the release status and keep the pin. Use Python 3.12 or later. On Windows 11
with Smart App Control, start with section 3.

**Never pass `--pre` or `--prerelease=allow` to pip or uv when installing
csl-recursion.** Under [PEP 440](https://peps.python.org/pep-0440/#handling-of-pre-releases),
`==0.1.0b1` opts in only to this prerelease of this package. Dependencies such
as `cryptography` keep the resolver's normal preference for stable releases.
This avoids opening the whole dependency tree to prerelease drift. The pin
does not lock dependency versions or override other resolver settings.

Choose **one** line. In an active virtual environment, use pip or uv pip.
Choose the `[plugins]` line for Ed25519 signed plugins. It installs
`cryptography>=43`.

```bash
pip install "csl-recursion==0.1.0b1"
pip install "csl-recursion[plugins]==0.1.0b1"
uv pip install "csl-recursion==0.1.0b1"
uv pip install "csl-recursion[plugins]==0.1.0b1"
```

For just the command-line tools, choose one isolated uv installation below.
The Python module examples need the package in your shell's Python environment.

```bash
uv tool install "csl-recursion==0.1.0b1"
uv tool install "csl-recursion[plugins]==0.1.0b1"
```

## 2. Verify the first 60 seconds on Linux, macOS or Windows

Check that both commands resolve and that the installed version is `0.1.0b1`.
The last two commands inspect local readiness without starting a daemon.

```bash
recursiond --help
recursiond --version
recursion-control --help
recursiond local-doctor
recursiond local-doctor --json
```

Look for `storage.sqlite: ok` and `"ok": true`. If storage fails, see section 5.
On Windows and macOS, `recursiond doctor` runs this local check. On Linux it
checks the host and systemd setup and accepts `--json`, `--show-remediation`,
`--show-native` and `--show-local`.

Boot once on Linux or macOS.

```bash
recursiond local-serve --with-gui --once
```

On Windows use signed, free-threaded Python as described in section 3.

```powershell
python -X gil=0 -m recursion_core._entrypoints local-serve --with-gui --once
```

On success, `--once` opens the real SQLite WAL `EventStore`, takes the native
OS persistence lock, starts local control and serves an authenticated GUI on
`127.0.0.1`. It prints one JSON object with `"code": "ok"`, `endpoint_path`,
`transport`, `gui_url`, `gui_token_path`, `state_dir` and `runtime_dir`, then
shuts down cleanly and exits `0`. The owner-only `gui-device-token` file and
the listener are gone by then. Omit `--once` to keep them live.

| OS | Default state and runtime locations | Automatic control transport |
| --- | --- | --- |
| Windows | `%LOCALAPPDATA%\Recursion\{state,runtime}` | `loopback_auth` |
| macOS | `~/Library/Application Support/Recursion/{state,runtime}` | `unix` |
| Linux | `~/.local/state/recursion` and `$XDG_RUNTIME_DIR/recursion` | `unix` |

On Linux and macOS, `XDG_STATE_HOME` and `XDG_RUNTIME_DIR` take precedence
when set. Without `XDG_RUNTIME_DIR`, Linux uses a per-user directory under the
system temporary directory. Override these defaults with `RECURSION_STATE_DIR`
and `RECURSION_RUNTIME_DIR` or pass `--state-dir` and `--runtime-dir` separately.
`--gui-port` defaults to `0` (an available port). Leave
`--transport {auto,unix,loopback_auth}` on `auto` unless you need a specific
backend. Linux requires `unix`.

`doctor`, `local-doctor`, `serve`, `local-serve`, `--help` and `--version` run
natively on all three systems. On Windows and macOS, `serve` uses the local
runtime. The Linux systemd workflow requires a user manager. Its commands
`install`, `upgrade`, `uninstall`, `provision`, `up`, `observe` and `import`
refuse on Windows and macOS with `platform_unsupported` and exit `1`.

## 3. Windows 11 Smart App Control (SAC)

pip and uv can generate unsigned console launchers such as `recursiond.exe`
and `recursion-control.exe` in `Scripts\`. [Smart App Control](https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/overview)
may block them. Authenticode/EV signing of launchers is for a later release.
Keep SAC enabled. Use the officially signed python.org CPython executable
(`python.exe`) as `python` throughout. Install with that interpreter, for
example with the plugins extra.

```powershell
python -m pip install "csl-recursion[plugins]==0.1.0b1"
```

Each module below runs inside the signed interpreter without starting an
unsigned console shim. Use these lines with free-threaded CPython 3.14.
The two one-shot commands are alternative ways to start the same runtime.

```powershell
python -X gil=0 -m recursion_core._entrypoints --help
python -X gil=0 -m recursion_core._entrypoints --version
python -X gil=0 -m recursion_core._entrypoints doctor
python -X gil=0 -m recursion_core._entrypoints local-doctor --json
python -X gil=0 -m recursion_core._entrypoints local-serve --with-gui --once
python -X gil=0 -m recursion_core.daemon.crossos_runtime local-serve --with-gui --once
python -X gil=0 -m recursion_core.control --help
python -X gil=0 -m recursion_core.workspace.replay --demo-wrong-node --pretty
```

On standard GIL CPython 3.12+, omit `-X gil=0` everywhere. These builds
cannot disable the GIL. Use `python -m recursion_core._entrypoints local-doctor`
to start. Local checks, `local-serve` and replay work. Signed plugin loading
fails closed with `core_poisoned_gil_enabled`.

## 4. What the pure-Python beta runs and protects

The `py3-none-any` wheel for v0.1.0b1 has `requires-python = ">=3.12"` and
zero mandatory runtime dependencies (`dependencies = []`). The optional
`[plugins]` extra adds `cryptography>=43`. Use free-threaded CPython 3.14
(`python3.14t -X gil=0`,
`sys._is_gil_enabled() == False`) for full signed plugin and extension
execution. The Linux daemon requires this build for foreground
`recursiond serve` and systemd startup with `recursiond up`.

- **Local by default.** Recursion has no telemetry or cloud control plane
  and makes no external network calls on boot. Local control uses an
  owner-only Unix domain socket on Linux and macOS. On Windows it uses
  authenticated `127.0.0.1` loopback with a user-only DACL on the endpoint
  descriptor.
- **GUI access.** `--with-gui` binds only to `127.0.0.1`. Every route checks
  `Host`, `Origin` and `Sec-Fetch-Site` and requires a per-runtime device
  token from a cryptographically secure random generator (CSPRNG). The
  workspace page requires Trusted Types and sets `default-src 'none'` in its CSP.
- **Plugin checks.** The loader checks kernel-reported ownership and permissions
  or ACLs and verifies Ed25519 signatures before executing plugin code.
  Missing verification support yields `plugin_verification_unavailable` and
  unsigned plugins fail the signature check with `signature_missing`.
- **Replay.** `recursion_core.workspace.replay` resets a copy-on-write snapshot
  to the starting state (`t0`) for deterministic causal flight-recorder replay.
  The zero-data-retention export replaces detected environment secrets with `<redacted>`.

A separate Rust acceleration wheel, `csl-recursion-native` (import
`csl_recursion_native`), is planned for a later beta. The pure-Python
reference path stays active when it is absent, incompatible or disabled
with `RECURSION_NATIVE=0`. On Linux, inspect `recursiond doctor --show-native`.

## 5. Verification and troubleshooting

### Check Python's native SQLite

Run both checks in the install environment. On Windows with SAC, replace the
second line with `python -m recursion_core._entrypoints local-doctor`.

```bash
python -c "import sqlite3; print(sqlite3.sqlite_version)"
recursiond local-doctor
```

Confirm `storage.sqlite: ok`. The store fails closed with `store_sqlite_wal_bug` on
versions affected by the [WAL-reset bug](https://sqlite.org/wal.html#the_wal_reset_bug)
from `3.7.0` through `3.51.2`, except for repaired backports. Recursion also
refuses withdrawn `3.52.0`. Use SQLite `>= 3.53.0` or a patched release on
the matching line (`3.44.6+`, `3.50.7+` or `3.51.3+`). If the check fails,
switch to a Python linked to a safe SQLite and repeat it.

### Verify the published wheel

[.github/workflows/release-build.yml](../.github/workflows/release-build.yml) creates GitHub
SLSA build provenance for the archives and attests the wheel's CycloneDX 1.7
SBOM. [.github/workflows/release.yml](../.github/workflows/release.yml) uses PyPI Trusted
Publishing with [PEP 740 Sigstore attestations](https://docs.pypi.org/attestations/consuming-attestations/).
The GitHub Release includes the archives and the generated SBOM
(`sbom/csl-recursion.cdx.json`). GitHub associates the attestations with
the artifacts.

Once published, use a fresh directory with `pypi-attestations` and GitHub CLI
(`gh`) available. These checks need network access. Verify both results before
installing.

```bash
pip download --no-deps --only-binary=:all: "csl-recursion==0.1.0b1"
pypi-attestations verify pypi --repository https://github.com/CSL-Laboratories/recursion csl_recursion-0.1.0b1-py3-none-any.whl
gh attestation verify csl_recursion-0.1.0b1-py3-none-any.whl --repo CSL-Laboratories/recursion
```

Next, [run the five-minute demo](BETA-DEMO-WALKTHROUGH.md).
