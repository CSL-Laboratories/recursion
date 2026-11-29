# A person's own settings, version 1 (draft)

One owner-only file, `$XDG_CONFIG_HOME/recursion/settings.toml` (`$HOME/.config/recursion/settings.toml`
when the variable is unset), holds the settings a person chooses for their own Recursion. It is TOML, so a
person writes it by hand and may keep the reason for a choice in a comment beside it. `settings.v1.json`
is its shape once parsed (JSON Schema, Draft 2020-12), tagged `1.0-draft.1`.

| Setting | Type | Default | What it does |
|---|---|---|---|
| `plugin_host.gil_check` | boolean | `true` | Whether each plugin host makes its GIL check; on by default, and a person may turn it off. Read by no host yet. |
| `admission.check_time_bound_s` | number | `5.0` | How many seconds the core waits for one plugin's admission check before it refuses the run; a check that has not answered by then refuses, with the plugin's name. The core asks no plugin check until one is registered. From 0.0 to 86400.0 (a day); a value above that, one that is not a finite number, or not a number keeps 5.0, with a note that names the row. |
| `admission.without_quota_check` | string | `"refuse_metered"` | What the core does with a paid route when no quota plugin admitted it: refuse_metered refuses it and names the one step that allows paid runs; admit_metered starts it. A value that is not one of the two refuses. Unmetered routes start either way. |
| `admission.quota_check` | string | `""` | The name of the one plugin whose admission check answers for spend: only its yes lets a paid route start past the core's own rule. Empty: no plugin answers for spend, and the core's own rule decides. A plugin that is not named here and asks to answer for spend is refused. |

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
