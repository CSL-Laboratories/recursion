# Run Recursion on several machines

Each machine keeps its own run records. `recursiond local-serve` runs
natively on Linux, macOS and Windows. The daemons do not synchronize
their records.

## List runs over SSH

These SSH steps use `recursion-control` on a POSIX host. It needs an
owner-only Unix socket (`control.sock`) and Python 3.12 or newer, the
floor in `pyproject.toml`. Check that the daemon and client agree on
the socket path. On macOS set the same private `XDG_RUNTIME_DIR` for
`local-serve` and the SSH session so that both use
`$XDG_RUNTIME_DIR/recursion/control.sock` with default runtime settings.
On native Windows the daemon uses authenticated
loopback (`loopback_auth`). This client cannot use that transport and
returns `control_api_unavailable` with detail `platform_unsupported`.

The `csl-recursion` distribution (`pyproject.toml`) holds `recursion_core`
and declares the `recursion-control` command. With the standard `README.md`
package install (`~/.local/share/recursion/venv`), run
`~/.local/share/recursion/venv/bin/recursion-control list` directly (or
`recursion-control list` when that `bin/` folder is on `PATH`). On Linux,
`recursiond install` configures the systemd user daemon; on macOS,
`recursiond install` returns `platform_unsupported`, so run
`recursiond local-serve` instead. From a repository checkout without
installing the package, run the module form from the repository root with
`PYTHONPATH=core`. On a legacy manual source-copy host
(`~/.local/lib/recursion/core` and `~/.local/lib/recursion/venv`), run
`~/.local/lib/recursion/venv/bin/python` with
`PYTHONPATH=$HOME/.local/lib/recursion/core` instead.

1. Open an SSH session to the first machine.
   Sign in as the user who runs the daemon.
2. Run the control command in that session (using `recursion-control list` on
   a package install, or the module form from a checkout root below).

   ```sh
   PYTHONPATH=core python -m recursion_core.control list
   ```

3. Read the JSON reply for that machine.
4. Open an SSH session to each other machine and repeat the command there.

The command talks to the daemon on the machine where you run it.
It connects through an owner-only Unix socket.

If the daemon is down, the command returns `control_api_unavailable`
and exits with status 1.

The shipped `recursion-control` parser offers `list`, `status RUN`,
`stop RUN`, `start`, `conditions` and `approval`. Use `approval list`,
`approval open` or `approval answer` to work with requests on that
machine. Run `python -m recursion_core.control approval --help` for usage.
For a lightweight liveness check over the Unix socket, `recursion-control ping`
(or `python -m recursion_core.control ping`) returns `{"code": "ok", "op": "pong"}`
and exits 0 when the daemon answers.
`pyproject.toml` declares a `recursion-control` console command for it
(`[project.scripts]`); where a built `csl-recursion` package is installed,
`recursion-control list` runs the same parser as the `python -m` form above.

## Limits

- There is no shared record of runs across machines.
- The product does not place a run on a machine.
- There is no lease on a run.
- There is no way to enroll one machine with another.

A single view over several machines is not part of this release.
No date is given for it.
