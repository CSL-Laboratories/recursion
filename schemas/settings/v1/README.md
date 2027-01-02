# A person's own settings, version 1 (draft)

One owner-only file, `$XDG_CONFIG_HOME/recursion/settings.toml` (`$HOME/.config/recursion/settings.toml`
when the variable is unset), holds the settings a person chooses for their own Recursion. It is TOML, so a
person writes it by hand and may keep the reason for a choice in a comment beside it. `settings.v1.json`
is its shape once parsed (JSON Schema, Draft 2020-12), tagged `1.0-draft.2`; `CHANGES.md` says what each
version added.

| Setting | Type | Default | What it does | Who may change it |
|---|---|---|---|---|
| `plugin_host.gil_check` | boolean | `true` | Whether each plugin host makes its GIL check; on by default, and a person may turn it off. Read by no host yet. | Only you change this |
| `daemon.stop_reserved_connections` | integer | `4` | Connections the daemon keeps for Stop when every ordinary one is taken; 0 keeps none, with daemon.stop_reserved_local and daemon.stop_reserved_per_peer set to 0 too. Allowed: a whole number, 0 or more. | Only you change this |
| `daemon.stop_reserved_local` | integer | `2` | Of those, how many only a Stop from this machine may use; with daemon.stop_reserved_per_peer it may be at most daemon.stop_reserved_connections. Allowed: a whole number, 0 or more. | Only you change this |
| `daemon.stop_reserved_per_peer` | integer | `1` | Of those, how many one paired key may hold at once; 0 keeps every Stop a relay forwards off them. Allowed: a whole number, 0 or more. | Only you change this |
| `daemon.stop_reserved_silent_ms` | integer | `2000` | Milliseconds every connection to the daemon has to send its whole first request; one that has not sent it in this long is closed. Until that request is read a connection holds no connection slot and no connection kept for Stop. Allowed: a whole number from 1 to 30000. | Only you change this |
| `daemon.control_idle_ms` | integer | `30000` | Milliseconds a connection may stay silent between an answer and its next whole request before it is closed. Allowed: a whole number from 100 to 600000. | Only you change this |
| `daemon.control_reading_frame_bytes` | integer | `65536` | The largest first request, in bytes, the daemon reads before a connection holds a slot; a connection whose first request is announced larger is read on an ordinary connection slot, or answered busy when none is free. Allowed: a whole number from 4096 to 1048576. | Only you change this |
| `daemon.control_reading_max` | integer | `512` | How many connections that have not yet sent their whole first request the daemon reads at once; when one more comes, the oldest such connection of the process that holds the most of them is closed with a busy answer (reason reading_full). At start it must be at most the soft limit of open descriptors less 64, or the daemon does not start. Allowed: a whole number from 16 to 65536. | Only you change this |
| `daemon.control_listen_backlog` | integer | `4096` | How many connections may wait to be taken in by the daemon's control socket (its listen queue); the system's own limit (net.core.somaxconn on Linux) still applies. Allowed: a whole number from 16 to 65535. | Only you change this |
| `tui.close_stop_wait_ms` | integer | `2000` | Milliseconds the TUI waits on quit for an in-flight Stop answer before exiting; 0 exits at once. Allowed: a whole number, 0 or more. | Only you change this |
| `accept_risk.longest_hours` | integer | `0` | The longest an accepted risk stays on after you confirm it, in hours; 0 sets no limit of ours, and a policy may set a shorter one. Counted from the confirmation; the policy file's `longest_hours` caps it too. | Only you change this |
| `tiers.first_tier.look` | string | `"model_sets"` | Who may change a plugin's setting of how it shows itself when the plugin does not say: the model may set it (model_sets), the model tunes it as it works (model_tunes) or only you (person_only); what you write here also caps every such setting. | Only you change this |
| `tiers.first_tier.work` | string | `"person_only"` | Who may change a plugin's setting of how it does its work when the plugin does not say: only you (person_only), the model may set it (model_sets) or the model tunes it as it works (model_tunes, only for a bounded setting that harms nothing); what you write here also caps every such setting. | Only you change this |
| `tiers.first_tier.reach` | string | `"person_only"` | Who may change a plugin's setting of what it may reach: only you, always; it is here so that you see the rule. Any other value keeps the default. | Only you change this |
| `tiers.first_tier.risk` | string | `"person_only"` | Who may change a plugin's setting that lets a risk happen: only you, always; it is here so that you see the rule. Any other value keeps the default. | Only you change this |
| `posture.profile` | string | `"casual"` | Suggested customer posture preset (casual, power or enterprise); suggests defaults only and never hides or locks a setting. Read by `recursiond config-view` when no `--preset` is given. | Only you change this |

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
- With no arguments, `python -m recursion_core.settings` shows each setting, its effective value,
  default and source, and every note. This invocation writes nothing. The daemon logs the same
  lines at startup. See the risk options below for `--risks`, `--accept` and `--refuse`.
- The daemon reads the file at start in this build; a later reload may read it again.
- The list of settings is append-only: a row is added, never renamed or given another meaning.

## Who may change a setting

- Every setting says who may change it, in one of three tiers: `model_sets` (the model may set this for you),
  `model_tunes` (the model tunes this as it works) or `person_only` (only you change this). The schema carries
  it on each leaf as the annotation `x-tier`; the table above says it in words. A setting that does not say is
  `person_only`.
- A setting that decides who may change what (tiers, bands, rates, the policy, the bounds of proposals, or what
  plugins or a model may reach) is declared so in the core's table (`meta`); a setting whose name begins
  `tiers.`, `accept_risk.` or `plugins.` must be. Such a setting, a setting that lets a risk happen, and a
  setting marked never for a model are `person_only` by structure: a table that says otherwise is refused when
  the core starts, with words that name the setting.
- A number setting may say which side of it is stricter (`higher_is_stricter` or `lower_is_stricter`); a
  setting of choices, a text or a list has no stricter side.
- A setting a model tunes is bounded (closed choices, or a floor and a ceiling), carries a band inside them,
  harms nothing when its value is wrong, and reaches the work between calls.
- Nothing in this version lets a model change any setting; the tier is the frame such a change is checked
  against.

## Where a plugin's own settings start: the table `[tiers.first_tier]`

- A plugin's own setting belongs to a class: `look` (how it shows itself), `work` (how it does its work),
  `reach` (what it may touch) or `risk` (it lets a risk happen). Where the plugin does not say who may change
  it, the class's row here says: `look` starts at `model_sets`, `work` at `person_only`, `reach` and `risk`
  are `person_only` always.
- A plugin may declare a tier for its own setting up to its class's ceiling: `model_tunes` for `look`;
  `model_tunes` for `work` only when the setting is bounded and declares `harm: none`, else `person_only`;
  `person_only` for `reach` and `risk`. A declaration above it is refused when the plugin loads
  (`plugin_settings_tier_above_class`).
- What you write in this table caps every setting of the class: with `work = "person_only"` no work setting
  of any plugin is moved by a model, whatever the plugin declares. A row left at its shipped value caps
  nothing.
- One plugin only: `[tiers.first_tier.plugins."<plugin id>"]` with `look` or `work` caps that plugin's
  settings of the class and no other plugin's. It only narrows: the class's row you wrote above still caps that
  plugin too, so a plugin's line looser than it changes nothing. An id that names no installed plugin changes
  nothing.
- The organization's policy file may narrow the same classes (`[tiers.first_tier] work = "person_only"`); a
  policy line that would let a model move more than the class's shipped value is skipped, and the start log
  says so with the policy file's path. A policy file that cannot be read caps every class at `person_only`.
- The tier a plugin's setting takes is the strictest of: its declaration (or the class's value), your cap,
  and the policy's cap.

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

## Postures: the table `[posture]`

- `posture.profile` names the posture whose suggested values `recursiond config-view` starts from. A posture
  only suggests: every setting it names can still be set on its own, looser or stricter.
- The organization's policy file may hold settings under every posture. Its table `[posture]` takes `issued_at`
  (required, a quoted RFC 3339 time), `enterprise_lockdown` (`true` floors each ordered setting at its
  enterprise value), `[posture.lock]` (a quoted setting name and its one value) and `[posture.floor]` (a quoted
  setting name and the least strict value allowed). The names are those `recursiond config-view` prints, and
  `effect_cards.algorithms` and `effect_cards.hardware_backed_required`.
- A policy file that cannot be read, or whose `[posture]` table has a fault, holds every ordered setting at least
  as strict as the enterprise posture until it is mended. No posture or policy holds back the Stop of the owner.
- `recursiond config-view --posture-summary` shows the posture with the policy file applied; `--diff-from NAME`
  lists what changes from another posture and names each permission that loosens.

## Fixtures

`fixtures/good/` holds a file read whole with no note; `fixtures/bad/` holds a file whose one value keeps
its default with a note. `core/recursion_core/daemon/tests/test_settings.py` reads both and checks that
this schema declares exactly the reader's table.
