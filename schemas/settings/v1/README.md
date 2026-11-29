# A person's own settings, version 1 (draft)

One owner-only file, `$XDG_CONFIG_HOME/recursion/settings.toml` (`$HOME/.config/recursion/settings.toml`
when the variable is unset), holds the settings a person chooses for their own Recursion. It is TOML, so a
person writes it by hand and may keep the reason for a choice in a comment beside it. `settings.v1.json`
is its shape once parsed (JSON Schema, Draft 2020-12), tagged `1.0-draft.1`.

| Setting | Type | Default | What it does |
|---|---|---|---|
| `plugin_host.gil_check` | boolean | `true` | Whether each plugin host makes its GIL check; on by default, and a person may turn it off. Read by no host yet. |
| `stop.walk_rounds` | integer | `64` | How many rounds Stop walks a unit_only run's processes, stopping each one it finds outside the run's unit, before it gives up on knowing the whole run and answers that it could not confirm the run ended. From 1 to 100000. |
| `stop.held_max` | integer | `512` | How many processes of one run Stop holds a handle to at once; past it Stop opens no more, ends what it holds and answers that it could not confirm the run ended. From 1 to 65536. |
| `stop.mark_resend_every_s` | number | `0.5` | How often, in seconds, a unit_only run's first process sends again the mark that it ended on its own while no daemon answers it (while the daemon is being started again). From 0.01 to 60.0. |
| `stop.mark_resend_for_s` | number | `30.0` | For how long, in seconds, a unit_only run's first process keeps sending that mark while no daemon answers; a mark no daemon took leaves Stop's answer at not confirmed, never stopped. From 0.0 to 3600.0. |
| `run.isolation` | string | `"unit_only"` | How a run is kept apart: 'unit_only' (no namespace; Stop follows what it can and says when it cannot confirm) or 'namespaces' (user, mount, cgroup and pid namespaces of its own, so that no process of the run can leave its unit). Read when the daemon starts, for runs started after that. One of `"unit_only"`, `"namespaces"`. |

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
- On a system without an owner check (Windows) no file is read (`settings_not_read_on_this_system`).
- `python -m recursion_core.settings` shows each setting, its value in force, its default and its source,
  and every note; it takes no argument and writes nothing. The daemon logs the same lines at start.
- The daemon reads the file at start in this build; a later reload may read it again.
- The list of settings is append-only: a row is added, never renamed or given another meaning.

## Fixtures

`fixtures/good/` holds a file read whole with no note; `fixtures/bad/` holds a file whose one value keeps
its default with a note. `core/recursion_core/daemon/tests/test_settings.py` reads both and checks that
this schema declares exactly the reader's table.
