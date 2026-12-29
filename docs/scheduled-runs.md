# Scheduled runs

How to run a routine on a schedule today, with your operating system's own timer
calling Recursion's own control command. It needs nothing from Recursion beyond the
daemon and the `start` command, and it is safe to repeat: if the timer fires twice for
the same period, one run starts.

A routines plugin is the intended way to run routines. This page is the way to do it
without one, and it says plainly at the end what it does not do.

## What you need

- A daemon reachable through your user's private Unix socket. The Linux systemd
  example uses `$XDG_RUNTIME_DIR/recursion/control.sock`. See the
  [Linux user daemon instructions](../core/recursion_core/daemon/README.md).
  `recursiond local-serve` also runs natively on Linux, macOS and Windows.
  The `recursion-control` client in this script needs a POSIX Unix socket at
  the path it expects. It cannot use the authenticated loopback transport
  (`loopback_auth`) that Windows uses.
- An engine set up for the daemon. A `start` can only succeed when the engine it names
  (`claude_code` or `codex`) is set up, so check that by hand once before you schedule it.
- The control command. With the standard `README.md` package install (`csl-recursion`
  installed in `~/.local/share/recursion/venv`), both
  `~/.local/share/recursion/venv/bin/recursion-control` and
  `~/.local/share/recursion/venv/bin/python3.14t -m recursion_core.control` work directly
  without `PYTHONPATH`. On Linux, run `recursiond install` to configure the systemd user
  daemon; on macOS, `recursiond install` returns `platform_unsupported`, so run
  `recursiond local-serve` instead. `pyproject.toml` declares `recursion-control`
  (`[project.scripts]`), running the same parser as `python -m recursion_core.control`.
  On a legacy manual layout that copies `core/` to `~/.local/lib/recursion/core` with a
  bare venv, use the module form with `PYTHONPATH` as shown below.

The command this page calls is:

```
python -m recursion_core.control start --tenant TENANT --engine ENGINE --prompt PROMPT --client-key KEY
```

`--tenant`, `--engine` and `--prompt` are required; `--client-key` is optional. `ENGINE`
is one of the engines the daemon wires: `claude_code` or `codex`. It prints the daemon's
answer as one line of JSON and exits 0 when the run started, 1 on any other answer
(including the daemon being down), 2 on a usage error.

## Why a repeat starts one run

`--client-key` is what makes the call safe to repeat. The daemon remembers the key for
each tenant. A retry never starts a second run: when the first `start` launched, a second
`start` with the same tenant and key answers the first run, with `"duplicate": true`. (If
the first `start` failed to launch, a retry with the same key relaunches under the same
run id and may answer `"duplicate": false`. However, the launcher creates `stdin.fifo`,
`stdout.jsonl` and `stderr.log` in the run's directory without looking for an earlier
attempt, and `Daemon.start` inserts the run's row the same way; only `env.fifo` is removed
on failure, so a retry of an attempt that got that far can fail again on the files or row
it left; when that happens, start the run by hand with a new `--client-key` or without
one, or wait for the next period's key.) The key is tied to the engine and to
the prompt (kept as a digest), so the same key with a different engine or prompt is
refused with `request_invalid` / `client_key_reused` and nothing is launched. The key
survives a daemon restart.

So the key must name the routine and the period, not the moment. A key made from the
routine's name and the date (for a daily routine) is the same for every firing that day.
A key made from the current second would be different every time and would defeat the
purpose.

## The routine as a small file

A routine is a small file at `~/.config/recursion/routines/NAME.env` with four required lines. For a
routine called `nightly-review`:

```
ROUTINE_TENANT=demo
ROUTINE_ENGINE=claude_code
ROUTINE_PROMPT='Review the changes merged yesterday and list anything that needs a follow-up.'
ROUTINE_SLOT=%Y%m%d
```

`ROUTINE_SLOT` is a `date` format. It says how long one period is: `%Y%m%d` is one run
per calendar day, `%Y%m%d%H` one per hour, `%G%V` one per week. It is read in the
machine's local time, like the timer's `OnCalendar=`.

Two optional lines control how long the script retries when the daemon's control socket is
not yet answering (`control_api_unavailable`), such as during a catch-up firing at boot:

```
ROUTINE_WAIT=0
ROUTINE_PAUSE=2
```

`ROUTINE_WAIT` is a whole number of seconds to keep retrying `start` on
`control_api_unavailable`; `0` (the default when omitted) means no wait. `ROUTINE_PAUSE`
is a whole number of seconds to sleep between tries (default `2`). The `2` is an example
first value, yours to set, and not a limit. A pause of `0` that you write is honoured: the
script then retries without pausing, which keeps one processor busy for the whole wait and
starts the control command thousands of times. Pick values that fit your host's daemon
startup sweep. The wait is measured by the machine's clock, so a clock that is set during
boot can stretch or cut it. A number of 19 digits or more, for either value, is refused
with exit status 2, because the shell cannot count a number that long.

The file is read by the shell, so put the prompt on one line inside single quotes (a
prompt that holds a single quote needs it written as `'\''`). Put only text you trust in
it: the file is run as shell text with your rights.

With the standard package install (`~/.local/share/recursion/venv` from `README.md` and
`recursiond install`), point `RECURSION_PYTHON` at
`"$HOME/.local/share/recursion/venv/bin/python3.14t"` with `PYTHON_GIL=0` (no `PYTHONPATH`
needed), or put `$HOME/.local/share/recursion/venv/bin` on `PATH` and point
`RECURSION_CONTROL` at the installed `recursion-control` executable.

For the legacy manual source-copy layout (`core/` copied to `~/.local/lib/recursion/core`
and a bare venv at `~/.local/lib/recursion/venv`), the script's default command needs
`PYTHONPATH` to locate the copied package. The systemd service below sets it; for other
schedulers, export the same settings in the routine file (skip `PYTHONPATH` when the
selected interpreter already has `csl-recursion` installed):

```
export PYTHONPATH="$HOME/.local/lib/recursion/core"
export RECURSION_PYTHON="$HOME/.local/lib/recursion/venv/bin/python3.14t"
export PYTHON_GIL=0
```

With that manual source-copy layout, set `PYTHONPATH` in every case; set `RECURSION_PYTHON`
(and `PYTHON_GIL=0` for a free-threaded build) to name the interpreter, or set
`RECURSION_CONTROL` to the path of a single control executable or wrapper script (no
arguments inside the variable). Without `PYTHONPATH` on a bare venv, the command fails with
`No module named 'recursion_core'` before it reaches the daemon.

## The script

One short script turns a routine name into the `start` call. Save it as
`~/.local/bin/recursion-run-routine` and make it executable. The three forms below all
call it.

```sh
#!/bin/sh
# recursion-run-routine NAME: start routine NAME once for the current period.
set -eu
name="${1:?usage: recursion-run-routine NAME}"
case "$name" in *[!A-Za-z0-9._-]*|"") echo "bad routine name" >&2; exit 2;; esac
. "${RECURSION_ROUTINES_DIR:-$HOME/.config/recursion/routines}/$name.env"
wait_s="${ROUTINE_WAIT:-0}"
pause_s="${ROUTINE_PAUSE:-2}"
case "$wait_s" in
  ""|*[!0-9]*|0[0-9]*) echo "bad ROUTINE_WAIT" >&2; exit 2;;
  ???????????????????*) echo "ROUTINE_WAIT is a number the shell cannot count" >&2; exit 2;;
esac
case "$pause_s" in
  ""|*[!0-9]*|0[0-9]*) echo "bad ROUTINE_PAUSE" >&2; exit 2;;
  ???????????????????*) echo "ROUTINE_PAUSE is a number the shell cannot count" >&2; exit 2;;
esac
slot=$(date +"$ROUTINE_SLOT")
deadline=0
if [ "$wait_s" -gt 0 ]; then
  deadline=$(( $(date +%s) + wait_s ))
fi
while :; do
  rc=0
  if [ -n "${RECURSION_CONTROL:-}" ]; then
    out=$("$RECURSION_CONTROL" start \
      --tenant "$ROUTINE_TENANT" --engine "$ROUTINE_ENGINE" \
      --prompt="$ROUTINE_PROMPT" --client-key="$name-$slot") || rc=$?
  else
    out=$("${RECURSION_PYTHON:-python3}" -m recursion_core.control start \
      --tenant "$ROUTINE_TENANT" --engine "$ROUTINE_ENGINE" \
      --prompt="$ROUTINE_PROMPT" --client-key="$name-$slot") || rc=$?
  fi
  if [ "$rc" -ne 1 ]; then
    if [ -n "$out" ]; then printf '%s\n' "$out"; fi
    exit "$rc"
  fi
  case "$out" in
    *'"code": "control_api_unavailable"'*|*'"code":"control_api_unavailable"'*) ;;
    *)
      if [ -n "$out" ]; then printf '%s\n' "$out"; fi
      exit "$rc"
      ;;
  esac
  now=$(date +%s)
  if [ "$now" -ge "$deadline" ]; then
    printf '%s\n' "$out"
    exit "$rc"
  fi
  if [ "$pause_s" -gt 0 ]; then
    rem=$(( deadline - now ))
    if [ "$pause_s" -lt "$rem" ]; then sleep "$pause_s"; else sleep "$rem"; fi
    now=$(date +%s)
    if [ "$now" -ge "$deadline" ]; then
      printf '%s\n' "$out"
      exit "$rc"
    fi
  fi
done
```

The key is `NAME-SLOT`, for example `nightly-review-20261120`. The `=` after
`--prompt` and `--client-key` keeps a leading dash in either value from being read
as an option. Run the script twice by hand. If the first `start` launched, the
second answer carries `"duplicate": true`.

The script retries `start` only when the command exits 1 with `control_api_unavailable`,
for up to `ROUTINE_WAIT` seconds with `ROUTINE_PAUSE` seconds between tries (`ROUTINE_WAIT`
defaults to `0` and `ROUTINE_PAUSE` to `2`, so with `ROUTINE_WAIT=0` or unset it tries once
and returns). The wait is counted in whole seconds of the machine's clock, so
`ROUTINE_WAIT=1` can end after the first try, and no try begins at or after the end of the
wait. Any other answer, and exit 2 on a usage error, are returned at once.

## Linux: a systemd user timer and service

Put these two files in `~/.config/systemd/user/`.

`recursion-routine-nightly-review.service`:

```
[Unit]
Description=Recursion routine nightly-review
Wants=recursion-daemon.service
After=recursion-daemon.service

[Service]
Type=oneshot
Environment="PYTHONPATH=%h/.local/lib/recursion/core"
Environment="RECURSION_PYTHON=%h/.local/lib/recursion/venv/bin/python3.14t"
Environment="PYTHON_GIL=0"
ExecStart="%h/.local/bin/recursion-run-routine" nightly-review
```

`recursion-routine-nightly-review.timer`:

```
[Unit]
Description=Fire Recursion routine nightly-review every day at 03:00

[Timer]
OnCalendar=*-*-* 03:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

If you installed Recursion using the standard `README.md` package install (`recursiond install`
from `~/.local/share/recursion/venv`), omit the `PYTHONPATH` line and set
`Environment="RECURSION_PYTHON=%h/.local/share/recursion/venv/bin/python3.14t"` (with
`Environment="PYTHON_GIL=0"`). The paths in the unit example above match the legacy manual
template (`core/systemd/recursion-daemon.service`): change them to match whichever
environment runs your daemon. `Persistent=true` means that if
the machine was off at 03:00, the timer fires once when it is next up. The key names the
period in which the firing happens, not the period it was meant for; a catch-up and the
next regular firing in the same period make one run.

A catch-up firing at boot can reach the daemon before its control socket answers:
`recursion-daemon.service` is `Type=simple`, so systemd considers
`After=recursion-daemon.service` satisfied as soon as the daemon process starts, while
the daemon runs its startup sweep before creating `$XDG_RUNTIME_DIR/recursion/control.sock`.
To wait through that startup window, set `ROUTINE_WAIT` in the routine file (and
`ROUTINE_PAUSE` if you want a pause other than 2 seconds) so the script retries
`control_api_unavailable` until the socket answers; otherwise
start the service by hand once the daemon is up, or let the next period's firing try again.

Check the files, then turn the timer on:

```
systemd-analyze --user verify recursion-routine-nightly-review.service recursion-routine-nightly-review.timer
systemctl --user daemon-reload
systemctl --user enable --now recursion-routine-nightly-review.timer
systemctl --user list-timers recursion-routine-nightly-review.timer
```

To try it without waiting for 03:00, start the service by hand, twice:
`systemctl --user start recursion-routine-nightly-review.service`. The second start
makes no second run. If the daemon is down (and stays down past `ROUTINE_WAIT`), the service fails and
`systemctl --user status recursion-routine-nightly-review.service` shows the
`control_api_unavailable` answer; nothing is queued, and the next firing tries again.

The service ends when `start` returns. The daemon starts the run in its own unit, so
the service ending does not stop the run.

## macOS: launchd (beta, not run)

This launchd example has not been run. On macOS, use `recursiond local-serve` with
the Unix transport. Give the daemon and the launchd job the same `XDG_RUNTIME_DIR`,
an absolute path to a private directory you own (mode 0700). With the default
runtime settings, both then use the Unix socket `$XDG_RUNTIME_DIR/recursion/control.sock`.
Check the daemon's `endpoint_path` before scheduling. Without `XDG_RUNTIME_DIR`, the
daemon defaults to a folder under Application Support and the client looks under
`/tmp/recursion-<uid>`. An unreachable socket gives `control_api_unavailable`.

With the standard package install (`~/.local/share/recursion/venv`), set only
`RECURSION_PYTHON` (with `PYTHON_GIL=0`) or `RECURSION_CONTROL` in the routine file
(no `PYTHONPATH` needed). For the manual source-copy layout, also set `PYTHONPATH`,
as described under the routine file above.

`~/Library/LaunchAgents/recursion.routine.nightly-review.plist`:

```
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>recursion.routine.nightly-review</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>"$HOME/.local/bin/recursion-run-routine" nightly-review</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>3</integer>
    <key>Minute</key>
    <integer>0</integer>
  </dict>
</dict>
</plist>
```

Load it with `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/recursion.routine.nightly-review.plist`.
launchd runs a job that was missed while the Mac slept at the next wake, and a repeat
carries the same key, so it makes one run.

## Windows: Task Scheduler (beta, not run)

This form has not been run. The control socket needs POSIX; run natively on Windows the
command answers `control_api_unavailable` with the detail `platform_unsupported`. So the
task calls into a Linux distribution under WSL where the daemon runs and the script is
installed. With the standard package install (`~/.local/share/recursion/venv`), set only
`RECURSION_PYTHON` (with `PYTHON_GIL=0`) or `RECURSION_CONTROL` in the routine file
(no `PYTHONPATH` needed); for the manual source-copy layout, also set `PYTHONPATH`, as
described under the routine file above. Under WSL the daemon may not be
running when the task fires (the
distribution can be idle, and its user session may not be up); in that case the firing
answers `control_api_unavailable`.

```
schtasks /Create /TN "recursion-routine-nightly-review" /SC DAILY /ST 03:00 /TR "wsl.exe -d Ubuntu -- /home/YOU/.local/bin/recursion-run-routine nightly-review"
```

Replace `Ubuntu` with your distribution's name and `YOU` with your user in it. `schtasks /Create` has no
flag for it, so for the catch-up that `Persistent=true` gives on Linux set "Run task as
soon as possible after a scheduled start is missed" in the task's settings or its XML;
the repeat carries the same key.

## What this does not do

- It does not check whether the last run is still running. If a run takes longer than
  the period, the next firing starts another one beside it.
- It has no stalled state. If a run waits for an approval that nobody answers, nothing
  here notices, reports it or ends it.
- It keeps no record of firings. The only record is the runs themselves, which you can
  read with `python -m recursion_core.control list`. A firing that was refused or never
  reached the daemon leaves only the timer's own log (`journalctl --user -u
  recursion-routine-nightly-review.service`).
- It has no webhooks and no way to start a run from an outside event.
- Outside a firing's `ROUTINE_WAIT` window for `control_api_unavailable`, it does not
  retry a failed firing itself; nothing is queued, and the next period's firing is the
  next try.

A routines plugin is the intended way to do all of these. Until it is available, this
page is a floor: small, built from the operating system's own parts, and safe to repeat.
