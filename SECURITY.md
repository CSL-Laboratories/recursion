# Security policy

> **Draft.** One thing in it is left to decide and is marked as proposed: whether
> the scope below stands. The private vulnerability reporting switch is turned on
> in the settings of each public repository before the first release; until then
> the first way of reporting below may not be open. The section on what the code
> defends is written from merged code before the first release. Until then this
> file is a draft and the repository has no release.

## Reporting a vulnerability

Please do not report a suspected vulnerability in a public issue, pull request or
discussion. Report it privately, in one of two ways.

First, on GitHub: open this repository's **Security** tab and choose **Report a
vulnerability**. That is GitHub's private vulnerability reporting, which keeps the
report out of public view. If the button is not shown, private reporting is not
switched on for this repository yet: use the second way.

Second, if you have no GitHub account, or the button is not shown, write to the
project's security mailbox, a role address on the project's own domain.
Report it privately to contact@csl-laboratories.com.

Include what you can of:

- the commit you tested (`git rev-parse HEAD`), or the release once there are releases;
- the operating system and the Python build (`python -VV`);
- the steps that reproduce it, ideally as a script or a failing test;
- what an attacker gains, and what they need first (which user, which access).

We will acknowledge a report within 3 business days and tell you what we decided
within 90 days. We agree with you on when a vulnerability is made public: unless we
agree on another date, that is at most 90 days after your report reached us. If you
want credit, we name you when the fix is released.

Please do not test against other people's machines or accounts, and do not use real
credentials, keys or tokens in a report: made-up values reproduce the same code paths.

## Supported versions

Recursion has no release yet. Until the first release, only the `master` branch
receives security fixes. After it, fixes go to the latest release.

| Version  | Security fixes |
|----------|----------------|
| `master` | yes            |

## Scope

Proposed; to be confirmed before the first release.

In scope: the code in this repository, which runs as one user's own daemon on that
user's computer: the daemon and its control socket, its loopback page, the run
launcher and Stop, the plugin signature and grant checks, the environment given to
the engines it drives, and the command-line and terminal clients.

Out of scope:

- the engines Recursion drives (for example Claude Code and Codex) and their vendors'
  services: please report those to their vendors;
- plugins that are not published in this repository;
- an attacker who already runs code as the same user as the daemon, unless the report
  shows them crossing a documented boundary. Examples include a run outliving
  Stop, the daemon loading a plugin without a valid signature from a trusted
  key, or the loader giving a plugin permissions the installer did not grant.

## What the code defends, and what it does not yet

Checked against commit `cd3c6a9c8069e2a122b977f351bc8417d5bf1c96`.

- **Linux control socket.** The daemon serves `control.sock` and `mcp.sock`
  with mode `0600` in the same directory, which it creates with mode `0700`.
  It rejects a directory owned by another user or accessible to group or
  others. Both sockets use `SO_PEERCRED` to require the daemon's UID and
  refuse peers with no usable PID or an unreadable `/proc/<pid>/cgroup`.
  `control.sock` refuses peers whose cgroup path contains `recursion-run-`.
  `mcp.sock` intentionally admits peers in `recursion-run-*` units and limits
  control calls to a method allowlist. For these peers it checks run lineage
  on `run.start`, `subagent.spawn` and `run.stop`. A run can stop only its
  descendants through this socket.
- **Windows control endpoint.** The local runtime binds to `127.0.0.1` and
  protects the endpoint descriptor with a user-only DACL. Client and server
  authenticate each other with HMAC-SHA256 proofs. The transport supplies
  no peer PID, so the endpoint does not yet exclude engine child processes.
  The `recursion-control` CLI does not yet support this transport.
- **Browser GUI.** The GUI binds to `127.0.0.1`. Each runtime generates a
  token from 32 bytes supplied by the OS CSPRNG. Requests must present it
  as a bearer token or device cookie. The GUI checks `Host`, validates `Origin` and
  `Sec-Fetch-Site` when present, and requires `Origin` on POST. The workspace
  page sends a Content Security Policy with `default-src 'none'` and requires
  Trusted Types for scripts in browsers that support them.
- **Plugins.** The Linux user service starts free-threaded CPython 3.14 with
  `-X gil=0`. The daemon's plugin loaders check that the GIL is off before
  execution. They check ownership and reject group or other write access on
  POSIX, and check user-only DACLs on Windows. The daemon requires a trusted
  Ed25519 signature on the manifest and refuses to load the plugin if
  verification is unavailable. The loader checks the SHA-256 digest of
  `plugin.py` against `manifest.artifact_sha256`. For `csl-plugin-manifest/1`
  packages it also verifies the digest of every listed file. A
  `csl-plugin-manifest/vNext` manifest covers only `plugin.py`. OS isolation
  is not yet implemented. Even `python-sandboxed/1` plugins run in the
  daemon's process with its privileges.
- **Storage and user isolation.** The event store refuses to open on SQLite
  versions it identifies as affected by the WAL reset bug
  (`store_sqlite_wal_bug`). The Linux user service runs engines as the
  operator and rejects a nonblank `RECURSION_ENGINE_USER`. It does not yet
  isolate engines under a separate user account.

The checks above cannot protect against arbitrary code running as the
daemon's own OS user.
