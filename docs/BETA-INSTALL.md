# Install and verify Recursion v0.1.0b1

One pure-Python wheel serves all three systems. This is what differs.

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Start here | Section 1 | Section 1 | Section 3 with Smart App Control, otherwise section 1 |
| Runtime | `local-serve`, or the systemd user daemon | `local-serve` | `local-serve` |
| Control transport | Unix socket with `SO_PEERCRED` | Unix socket with `LOCAL_PEERCRED` | `loopback_auth` on `127.0.0.1` |
| `recursion-control` | Supported | Supported | `--help` and `--version` only |
| Service commands such as `install` and `up` | Supported with systemd | `platform_unsupported` | `platform_unsupported` |
| Native wheel | Optional, planned for a later beta | Optional, planned for a later beta | Optional, planned for a later beta |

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
Leave `PIP_PRE=1` and `UV_PRERELEASE=allow` out of your environment too.

### Check SQLite before installing

Run this with the Python you will use for Recursion. Substitute `python3.14t`
if that is your interpreter.

```bash
python -c "import sys, sqlite3; print(sys.executable, sqlite3.sqlite_version)"
```

**WAL warning.** Ubuntu 24.04 system Python 3.12 with SQLite 3.45.1 and
Windows Python 3.13 with SQLite 3.50.4 both hit `store_sqlite_wal_bug`
when opening the store. We recommend `python3.14t` with SQLite 3.53.1.
Builds vary. Check the printed version against section 5, including the
accepted backports.

| Task | Runtime | Platforms |
| --- | --- | --- |
| Help, version and local diagnosis | Python 3.12+ | Linux, macOS, Windows |
| Local server and GUI | Python 3.12+ with WAL-safe SQLite | Linux, macOS, Windows |
| Signed plugins | Use CPython 3.14t with the GIL off, WAL-safe SQLite and `[plugins]` | Linux, macOS, Windows |
| Linux daemon via `serve` or systemd | Free-threaded CPython 3.14 and WAL-safe SQLite | Linux only |

For wheels only, add `--only-binary=:all:` to the chosen pip installation
before the package name. If a compatible wheel is missing, pip will stop.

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

For signed plugin execution in the isolated tool environment, select
free-threaded CPython 3.14 with `--python 3.14t` when installing the tool.

```bash
uv tool install --python 3.14t "csl-recursion[plugins]==0.1.0b1"
```

## 2. Verify the first 60 seconds on Linux, macOS or Windows

Check that both tools resolve and that the installed version is `0.1.0b1`.
The last two commands inspect local readiness without starting a daemon.
On Windows 11 with Smart App Control, use the module commands in section 3.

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

On Windows, use signed, free-threaded `python3.14t.exe` as in section 3.
If `python3.14t` is unavailable on `PATH`, substitute `py -V:3.14t`.

```powershell
python3.14t -X gil=0 -m recursion_core._entrypoints local-serve --with-gui --once
```

On success, `--once` opens the real SQLite WAL `EventStore`, takes the native
OS persistence lock, starts local control and serves an authenticated GUI on
`127.0.0.1`. It prints one JSON object with `"code": "ok"`, `endpoint_path`,
`transport`, `gui_url`, `gui_token_path`, `state_dir` and `runtime_dir`, then
shuts down cleanly and exits `0`. The owner-only `gui-device-token` file and
the listener are gone by then. Omit `--once` to keep them live.

| OS | Default state and runtime locations without XDG overrides | Automatic control transport |
| --- | --- | --- |
| Windows | `%LOCALAPPDATA%\Recursion\state\Recursion` and `%LOCALAPPDATA%\Recursion\runtime` | `loopback_auth` |
| macOS | `~/Library/Application Support/Recursion/{state,runtime}` | `unix` |
| Linux | `~/.local/state/recursion` and `/run/user/<uid>/recursion` | `unix` |

On Windows the default state input is `%LOCALAPPDATA%\Recursion\state`.
The runtime appends `\Recursion` unless the last component already equals
`Recursion` (case-insensitive). This also applies to a custom state directory.
Use the reported `state_dir` and `runtime_dir`. Windows `recursion-control`
supports `--help` and `--version` but cannot connect to `loopback_auth`, so
use the authenticated `/workspace` check in the [demo walkthrough](BETA-DEMO-WALKTHROUGH.md)
to verify the Windows local runtime.

When `XDG_RUNTIME_DIR` is unset or empty, `recursiond local-serve` and the
`recursion-control` commands `ping`, `status` and `stop` share these defaults.

- Linux uses `/run/user/<uid>/recursion/control.sock`, where `<uid>` is your
  numeric user ID.
- macOS uses `~/Library/Application Support/Recursion/runtime/control.sock`.

To use a different location, set `XDG_RUNTIME_DIR` to the same private
directory (mode `0700`) in both shells. Both tools then use
`$XDG_RUNTIME_DIR/recursion/control.sock`. Do this if Linux has no writable
`/run/user/<uid>` or if you use other control commands such as `list` on
macOS, as in the [SSH walkthrough](several-machines.md).

`XDG_STATE_HOME` selects `$XDG_STATE_HOME/recursion` for state on Linux and
macOS. The daemon's `RECURSION_STATE_DIR` and `RECURSION_RUNTIME_DIR` override
these defaults. The flags `--state-dir` and `--runtime-dir` take priority.
`RECURSION_RUNTIME_DIR` and `--runtime-dir` name the socket directory itself.
They affect only the daemon, so choose the directory the client expects.

`--gui-port` defaults to `0` (an available port). Leave
`--transport {auto,unix,loopback_auth}` on `auto` unless you need a specific
backend. Linux requires `unix`.

The `recursiond` commands `doctor`, `local-doctor`, `serve`, `local-serve`,
`--help` and `--version` run natively on Linux, macOS and Windows. On Windows
and macOS, `serve` uses the local runtime. The following Linux-only commands
return `platform_unsupported` and exit `1` on Windows and macOS.

- `install`, `upgrade`, `uninstall`, `provision` and `up` manage the systemd
  user service. This workflow requires a Linux systemd user manager.
- `observe`, `import`, `config-view` and `explain` cover inspection,
  configuration and recovery.
- `tui` starts the live terminal UI. Only the launch is refused. `tui --help`
  and `tui --version` still answer locally.

## 3. Windows 11 Smart App Control (SAC)

pip and uv can generate unsigned console launchers such as `recursiond.exe`
and `recursion-control.exe` in `Scripts\`. [Smart App Control](https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/overview)
may block them. Authenticode/EV signing of launchers is for a later release.
Keep SAC enabled and run modules with signed CPython from python.org.

For signed plugins, install free-threaded CPython 3.14 with the
[Python Install Manager](https://docs.python.org/3.14/using/windows.html#installing-free-threaded-binaries)
using `py install 3.14t`. When the manager installs 3.14t alongside standard
3.14, the two runtimes have separate install directories and separate
`site-packages`. The default per-user site directories are under
`%APPDATA%\Python\Python314` (standard) and `%APPDATA%\Python\Python314t`
(free-threaded). On x64, you can also use the NuGet `python-freethreaded`
package.

**Avoid the deprecated python.org full installer for this setup.** With
`Include_freethreaded=1`, it places `python3.14t.exe` beside `python.exe` in
the same install prefix. Both share `Lib\site-packages`. If `python.exe`
installs an `abi3` wheel for `cryptography` there, pip under `python3.14t`
can report `Requirement already satisfied` even though 3.14t cannot load
that wheel. Signed plugin verification then fails closed with
`plugin_verification_unavailable`.

Use `python3.14t.exe` to install and run Recursion. If `python3.14t` is
not on `PATH`, use the Python Install Manager's `py -V:3.14t` in its place
throughout. Check SQLite first, then install, diagnose and boot once.

```powershell
python3.14t -c "import sys, sqlite3; print(sys.executable, sqlite3.sqlite_version)"
python3.14t -m pip install "csl-recursion[plugins]==0.1.0b1"
python3.14t -X gil=0 -m recursion_core._entrypoints local-doctor --json
python3.14t -X gil=0 -m recursion_core._entrypoints local-serve --with-gui --once
```

These additional commands use the same signed interpreter. The
`crossos_runtime` command is an alternative to the one-shot boot above.

```powershell
python3.14t -X gil=0 -m recursion_core._entrypoints --help
python3.14t -X gil=0 -m recursion_core._entrypoints --version
python3.14t -X gil=0 -m recursion_core._entrypoints doctor
python3.14t -X gil=0 -m recursion_core.daemon.crossos_runtime local-serve --with-gui --once
python3.14t -X gil=0 -m recursion_core.control --help
python3.14t -X gil=0 -m recursion_core.workspace.replay --demo-wrong-node --pretty
```

If SAC blocks an unsigned `cryptography` extension from `[plugins]` during its
load-time checks of native `.pyd` and DLL files, signed plugin verification
fails closed with `plugin_verification_unavailable` while the pure-Python core
keeps working.

**Standard-GIL fallback.** Use a separate Python Install Manager runtime
or a separate environment. Check that `python.exe` (`python`) runs standard
CPython 3.12+ and omit `-X gil=0`. Local checks, `local-serve` and replay
work. Signed plugin loading fails closed with `core_poisoned_gil_enabled`.

```powershell
python -m pip install "csl-recursion==0.1.0b1"
python -m recursion_core._entrypoints local-doctor
```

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
- **GUI access.** Use the port in `gui_url`. The GUI binds to `127.0.0.1`
  and requires the device token and an exact `Host` of `127.0.0.1:PORT`.
  POST requires `Origin`. Whenever present it must be exactly
  `http://127.0.0.1:PORT`. Lists and `null` are refused. `Sec-Fetch-Site`
  may be absent. If sent, use `same-origin`. Only GET also accepts `none`.
  The workspace page requires Trusted Types and sets `default-src 'none'` in its CSP.
- **Plugin checks.** The loader checks kernel-reported ownership and permissions
  or ACLs and verifies Ed25519 signatures before executing plugin code.
  Missing verification support yields `plugin_verification_unavailable` and
  unsigned plugins fail the signature check with `signature_missing`.
  Install only trusted plugins. Python plugins run in the daemon process
  with the daemon's OS privileges.
- **Replay.** `recursion_core.workspace.replay` resets a copy-on-write snapshot
  to the starting state (`t0`) for deterministic causal flight-recorder replay.
  The zero-data-retention export replaces detected environment secrets with `<redacted>`.

A separate Rust acceleration wheel, `csl-recursion-native` (import
`csl_recursion_native`), is planned for a later beta. The pure-Python
reference path stays active when it is absent, incompatible or disabled
with `RECURSION_NATIVE=0`. Inspect `recursiond doctor --show-native` or
`recursiond local-doctor --show-native` on Linux, macOS, and Windows.

## 5. Verification and troubleshooting

### Check Python's native SQLite

Run both checks in the Python environment that provides `recursiond`.

```bash
python -c "import sqlite3; print(sqlite3.sqlite_version)"
recursiond local-doctor
```

On Windows with SAC, use these equivalents. For the standard-GIL fallback,
replace `python3.14t -X gil=0` with `python` on both lines.

```powershell
python3.14t -X gil=0 -c "import sqlite3; print(sqlite3.sqlite_version)"
python3.14t -X gil=0 -m recursion_core._entrypoints local-doctor
```

Confirm `storage.sqlite: ok`. To guard against the [WAL-reset bug](https://sqlite.org/wal.html#the_wal_reset_bug),
Recursion returns `store_sqlite_wal_bug` for all SQLite `3.52.x` releases and
for `3.7.0` through `3.51.2` except repaired backports. It accepts SQLite
`>= 3.53.0` and repaired releases on their respective lines (`3.44.6+`,
`3.50.7+` and `3.51.3+`). If the check fails, switch to a Python linked
to an accepted SQLite version and repeat both checks.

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
