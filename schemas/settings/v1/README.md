# A person's own settings, version 1 (draft)

One owner-only file, `$XDG_CONFIG_HOME/recursion/settings.toml` (`$HOME/.config/recursion/settings.toml`
when the variable is unset), holds the settings a person chooses for their own Recursion. It is TOML, so a
person writes it by hand and may keep the reason for a choice in a comment beside it. `settings.v1.json`
is its shape once parsed (JSON Schema, Draft 2020-12), tagged `1.0-draft.1`.

| Setting | Type | Default | What it does |
|---|---|---|---|
| `plugin_host.gil_check` | boolean | `true` | Whether each plugin host makes its GIL check; on by default, and a person may turn it off. Read by no host yet. |
| `daemon.stop_reserved_connections` | integer | `4` | Connections the daemon keeps for Stop when every ordinary one is taken; 0 keeps none, with daemon.stop_reserved_local and daemon.stop_reserved_per_peer set to 0 too. Allowed: a whole number, 0 or more. |
| `daemon.stop_reserved_local` | integer | `2` | Of those, how many only a Stop from this machine may use; with daemon.stop_reserved_per_peer it may be at most daemon.stop_reserved_connections. Allowed: a whole number, 0 or more. |
| `daemon.stop_reserved_per_peer` | integer | `1` | Of those, how many one paired key may hold at once; 0 keeps every Stop a relay forwards off them. Allowed: a whole number, 0 or more. |
| `daemon.stop_reserved_silent_ms` | integer | `2000` | Milliseconds a connection kept for Stop may stay silent before it is cut: one that has not sent its whole Stop in this long is closed, so connections that send nothing hold one only this long; at least 1. Allowed: a whole number, 1 or more. |
| `accept_risk.longest_hours` | integer | `0` | The longest an accepted risk stays on after you confirm it, in hours; 0 sets no limit of ours, and a policy may set a shorter one. Counted from the confirmation; the policy file's `longest_hours` caps it too. |

## What holds for the file

- Every setting has a default; the file and every key in it may be absent.
- It is read only from that one path of the daemon's own environment: never from the current folder, a
  project, a run's workspace or environment, a plugin's folder, message or manifest, or a command line.
- It is used only if it is a regular file (not a link), owned by the daemon's user and not writable by
  group or others. Otherwise every default is in force, with the note `settings_unreadable`.
- Nothing in the product writes it, and no model or plugin writes it: a person keeps what a model proposes.
- A key the reader does not know is skipped and reported (`settings_unknown_key`); the others are read.
- A value of the wrong type or outside its range keeps the default (`settings_value_out_of_range`); a
  value is never clamped.
- Rows that must hold together and do not keep their defaults, all of them, with a warning that names each
  row, its value and the rule (`settings_values_do_not_fit`). The rule, in the words of that warning:
  daemon.stop_reserved_local plus daemon.stop_reserved_per_peer may be at most
  daemon.stop_reserved_connections, so that the share kept for this machine and one paired key's share both
  fit.
- On a system without an owner check (Windows) no file is read (`settings_not_read_on_this_system`).
- `python -m recursion_core.settings` shows each setting, its value in force, its default and its source,
  and every note; it takes no argument and writes nothing. The daemon logs the same lines at start.
- The daemon reads the file at start in this build; a later reload may read it again.
- The list of settings is append-only: a row is added, never renamed or given another meaning.

## The risks a person accepts: the table `[accept_risk]`

- A row that lets a risk happen lives in this one table, says in one sentence what it lets happen, and ships off
  (`false`, `[]`, `"off"` or `"refuse"`). This version declares none; `accept_risk.longest_hours` bounds them.
- In this build its value in this file is never in force: accepting a risk is not available yet, and
  `python -m recursion_core.settings --accept <row>` answers with a refusal that says so. No confirmation is read
  from any file; a confirmations file left in the core's state folder (`$XDG_STATE_HOME/recursion/accept_risk/`)
  is ignored, with one status line, and not deleted. Accepting becomes available with a confirming step that
  proves the person is present. `--refuse <row>` records a refusal that no later write undoes; `--risks` lists
  every row with its source, scope, bound and lock.
- A row may be written as its value or as a table with `value` and `until` (a time with its offset, such as
  `2026-12-01T09:00:00Z`); a time without its offset keeps the row off.
- A list row holds ids in the form the plugin loader takes, each once; an empty list is off.
- The organization's policy file (`/etc/recursion/policy.toml`; on macOS `/Library/Application Support/Recursion/`,
  on Windows `%ProgramData%\Recursion\`) may lock a row off (`[accept_risk] <row> = "locked_off"`) and cap every
  bound (`longest_hours`). It counts only when the system account owns it and its folder and no other account can
  write either; otherwise it is ignored and one status line says so.
- While any row is in force, the settings command and the daemon's start log show one line:
  `Risks you accepted: N on (...). See: python -m recursion_core.settings --risks`.

## Fixtures

`fixtures/good/` holds a file read whole with no note; `fixtures/bad/` holds a file whose one value keeps
its default with a note. `core/recursion_core/daemon/tests/test_settings.py` reads both and checks that
this schema declares exactly the reader's table.
