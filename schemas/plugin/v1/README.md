# Plugin records, version 1 (drafts)

The records a plugin package and its install share with the core. Each is a JSON Schema (Draft
2020-12) with fixtures, checked by the client in `conformance/`. Every schema here is tagged
`1.0-draft.N`; a draft may still change, and `CHANGES.md` lists each change.

| File | Record | What it is for | Who must send a fixture |
|---|---|---|---|
| `manifest.v1.json` | `csl-plugin-manifest/1` | The manifest a developer signs: the ten fields of the present manifest, plus `runtime`, `interface` and `files` (every file of the package with its SHA-256) | PLUGIN-SIGN, PLUGIN-HOST, PAGE |
| `install.v1.json` | `install.json` | This install's trusted keys, grants, and the registry label the installer recorded for each manifest's bytes, exactly as the daemon reads the file today | PLUGIN-SIGN, PLUGIN-HOST, INSTALL |
| `api.v1.json` | `csl-plugin-api/1` | The plugin API's entry points as plain data. A skeleton: the shapes are for the lanes that host plugins and draw the page to supply | PLUGIN-HOST, PAGE |
| `revoked-keys.v1.json` | `csl-revoked-keys/1` | The signed list of revoked developer keys. A draft: revocation's details are open | PLUGIN-SIGN |
| `host.v1.json` | `csl-plugin-host/1` | The messages on the channel between the daemon and a plugin host, one channel per loaded plugin | PLUGIN-HOST: the daemon's channel end and the plugin host program |
| `wall.v1.json` | `wall.v1` | The Linux plugin host's checks of its own restrictions before loading plugin code, including the `proven` verdict | PLUGIN-HOST |

## What holds for the plugin API whatever its shapes become

`api.v1.json` states these, and its fixtures check them:

- Every call a plugin makes into the core carries the principal `{kind: plugin, id}`, set by the host
  and never by the plugin.
- `on_event` names the event types it subscribes to, receives engine output only as untrusted text,
  and never receives an approval's private binding.
- A plugin's command or tool is reachable only through the one dispatcher, `plugin.call`.
- A run a plugin owns has that plugin as its owner, set by the host, and its effects pass the same
  approval gate as any other.
- A theme or a layout never reaches the approval area.

## Rules a schema cannot say

The parser enforces these and a validator cannot. A client that only validates must not treat a
record as accepted on the schema's word alone.

Manifest:
- `permissions` are listed in the order `manifest.v1.json` lists them, with no repeats.
- `network_destinations` and `credential_refs` are sorted.
- `files` contains the entry file, and its digest is `artifact_sha256`.
- The bytes are in the restricted canonical form (ASCII, sorted keys, whole numbers, no spaces),
  and the signature is over those bytes.
- No grant may name a destination or a credential name that an effect owner reserved.

Install file:
- No two grants name the same `plugin_id`.
- The file is a regular file of the operator's that no one else can write.
- A registry label applies only when its key is the SHA-256 of the installed `manifest.json` bytes.
  A key for any other bytes is not this manifest's label, and the daemon shows the plugin unlisted.
  The label is not a permission and not a grant.

## Loader admission

To bind a hand-made grant, set `developer_key_id` in its `install.json` grant entry.
A manual grant with no developer key binding is refused before plugin code runs if the
manifest requests permissions, whether the manifest is signed or not. A plugin that asks for no
permissions can still load. `order_after_revoked_key` is null or a developer key ID, the same shape
as `developer_key_id`; any other value is refused.

For a signed version 1 load, every listed path must name a file in the package. The package folder
itself and every folder on a listed path must be a real folder: no symbolic link is followed. Before
any plugin code runs, the loader then reads every listed file: it and every folder on its path must
belong to the user the daemon runs as and must not be writable by a group or other users
(`package_file_untrusted`), and its SHA-256 must be the one the manifest lists
(`package_file_digest_mismatch`). Nothing else may stand in the package folder or in a folder on a
listed path (`package_file_unlisted`): only the listed files and, at the top, `manifest.json` and
`manifest.sig`. A `__pycache__` folder is not exempt, because Python would import its compiled files
in place of the checked source; once it loads from a package folder, the loader turns off the
interpreter's writing of compiled files. For the same reason the load is refused
(`package_compiled_file_prefix`) when, at the moment of the check, the interpreter keeps its
compiled files outside the package, under a prefix set by `PYTHONPYCACHEPREFIX`, by
`-X pycache_prefix` or in the process: Python would import a compiled file from there in place of a
checked listed file, and it checks nothing of who can write that folder. The loader looks at the
prefix (`sys.pycache_prefix`) once per load, after the package checks and before any plugin code
runs; Python reads it again at every import the plugin makes, during the load and for as long as
the plugin runs. Each refusal names the path, or the prefix.

So the signature covers the whole package at the moment of the check, and that is where it stops.
Three cases still run code the signature does not cover. First, the loader runs only `plugin.py`
from the bytes it checked; Python reads every other file again when the plugin imports it, after the
check, and a file changed in between (only a writer with the daemon user's own rights can) runs as
it is then. Second, Python hands the plugin a module of the same name that it finds before the
listed file, and never reads the listed file: one the daemon's process already holds (imported
earlier by another plugin or by the daemon itself), one built into or frozen in the interpreter, or
one in a folder that comes before the package folder on the import path (where the plugin's own code
puts its folder after the others). Third, code already running in the daemon's process (the
daemon's own start, a site file of the interpreter, or a plugin loaded earlier, signed or not and
with no grant) can install a finder or import hook, or set a compiled-file prefix after the loader
has looked at it, and Python then hands the plugin other code for a listed module's name. That code
runs under the plugin's signed name and grants, and the plugin's record still says every listed file
was checked. No check in the loader can hold against it: such code runs with the daemon's rights and
could as well change the loader itself. In this build every plugin runs in the daemon's own process,
so one plugin can run its code under another plugin's signed name and grants until plugins are
contained. An unsigned package is not held to its listing: only `plugin.py` is compared with the
manifest's digest.

The row a person reads of a loaded plugin (the daemon's `route_records`) says which of its files were
checked, from the record's `verified` field and with no second read: `files checked: every file its
signed manifest lists, before any of its code ran (Python reads a file again when the plugin imports
it, after that check)` for a signed version 1 package that passed the checks above; `files checked:
plugin.py only, as its signed manifest lists no other file` for a signed manifest of the older form
`csl-plugin-manifest/vNext`, which names no other file; and `files checked: plugin.py only, as its
manifest is not signed by a trusted key` for an unsigned load. When the plugin imported modules that
no check covered, the row names them: `modules it imported that no check covered: ...`, from the
finding `plugin_imported_unverified_modules`. A listed file of a package whose every listed file was
checked, imported by the plugin itself, is not such a module: it gets the finding
`plugin_imported_listed_files` (info) and the row does not name it, since the row's words already say
that Python read it again after the check. A listed file that the loader cannot open as a regular file
while it checks it (its mode, or the mode of a folder on its path, does not let the daemon's user read
it; it is gone since the presence check; or a folder stands in its place) is refused
`package_file_missing`, naming the path; an input or output error while the opened file is read for its
SHA-256 is refused `package_file_unreadable`, naming the path. Either refusal comes before any plugin
code runs; the daemon records that plugin refused and goes on with the others.

The walk that reads a signed package holds open only the folder in use and the folders above it, so it
holds at most the tree's depth plus two descriptors (the package folder, each folder on the path in
use, and the file it reads), where the depth is the number of folders on the longest listed path,
however many folders the package has. A
folder opened again is compared with the folder first opened at that path (its device and inode);
one replaced in between is refused `package_folder_changed`, naming it, so every step still reads the
folders the first visit saw. If the daemon runs out of open files during the walk for another reason,
the load is refused `package_open_files_exhausted`, whose words say to raise the daemon's limit of
open files, and never as a missing file; the daemon goes on with the other plugins.

## Names held for the core

Each name below is held so that no plugin takes it first, and nothing behind it is built here. A held name
used where it belongs is refused with its code and the words 'reserved; not available in this release' (a
held runtime with its own words); a plugin that declares or offers one is refused at load the same way. A
held record kind has no field that declares it yet, so it is only held; a manifest field named here
belongs to a later step and is listed only, never refused on the channel. The tests hold this table equal to the
schemas and the code, row by row and by count. Every list is only appended to, and reserved is not frozen: a
held name may be corrected until the first build that answers it.

| Name | Kind | Held in |
|---|---|---|
| `run.request` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `computer.open` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `computer.act` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `computer.observe` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `computer.close` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `net.request` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `net.connect` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `run.input` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `unit.stop` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `event.append` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `engine.register` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `routine.propose` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `occurrence.report` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `process.start` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `process.run` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `levers.read` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `levers.move` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `levers.propose` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `levers.propose_rule` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `prefs.put` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `prefs.get` | call a plugin's host sends the daemon | `host.v1.json`, `x-reserved.call_names` |
| `computer.snapshot` | call the daemon sends a plugin's host | `host.v1.json`, `x-reserved.daemon_call_names` |
| `computer.perform` | call the daemon sends a plugin's host | `host.v1.json`, `x-reserved.daemon_call_names` |
| `run.ended` | call the daemon sends a plugin's host | `host.v1.json`, `x-reserved.daemon_call_names` |
| `admission.check` | call the daemon sends a plugin's host | `host.v1.json`, `x-reserved.daemon_call_names` |
| `run.brief` | call the daemon sends a plugin's host | `host.v1.json`, `x-reserved.daemon_call_names` |
| `event` | message type | `host.v1.json`, `x-reserved.message_types` |
| `guard` | message type | `host.v1.json`, `x-reserved.message_types` |
| `surface.update` | message type | `host.v1.json`, `x-reserved.message_types` |
| `trigger` | run origin | `host.v1.json`, `x-reserved.run_origin` |
| `agent` | run origin | `host.v1.json`, `x-reserved.run_origin` |
| `packet` | run origin | `host.v1.json`, `x-reserved.run_origin` |
| `levers.changed` | event type | `host.v1.json`, `x-reserved.event_types` |
| `schedule` | permission | `manifest.v1.json`, `$defs/reserved/$defs/permission` |
| `memory` | permission | `manifest.v1.json`, `$defs/reserved/$defs/permission` |
| `computer` | permission | `manifest.v1.json`, `$defs/reserved/$defs/permission` |
| `levers` | permission | `manifest.v1.json`, `$defs/reserved/$defs/permission` |
| `wasm-component/1` | runtime | `manifest.v1.json`, `$defs/reserved/$defs/runtime` |
| `data/1` | runtime | `manifest.v1.json`, `$defs/reserved/$defs/runtime` |
| `trigger.v1` | record kind | `manifest.v1.json`, `$defs/reserved/$defs/record_kind` |
| `agent.v1` | record kind | `manifest.v1.json`, `$defs/reserved/$defs/record_kind` |
| `memory.lesson.v1` | record kind | `manifest.v1.json`, `$defs/reserved/$defs/record_kind` |
| `work.packet.v1` | record kind | `manifest.v1.json`, `$defs/reserved/$defs/record_kind` |
| `node.v1` | record kind | `manifest.v1.json`, `$defs/reserved/$defs/record_kind` |
| `session.v1` | record kind | `manifest.v1.json`, `$defs/reserved/$defs/record_kind` |
| `routine.record.v1` | record kind | `manifest.v1.json`, `$defs/reserved/$defs/record_kind` |
| `node.receipt.v1` | record kind | `manifest.v1.json`, `$defs/reserved/$defs/record_kind` |
| `tuning_rules` | manifest field, listed only | `manifest.v1.json`, no field yet: a later step of model control |

## What is not decided

- **Recommended, not decided:** that the plugin contract is frozen as version 1 now (as a draft
  until its consumers' fixtures pass) rather than after launch.
- **Recommended, not decided:** the five permission names that are new in version 1 (`surface`,
  `command`, `subscribe`, `tool`, `run`) and their order. An existing name never changes its place:
  permissions are only appended, so the signed bytes for an existing set never change.
- **Decided:** `runtime` is `python-sandboxed/1`, the name for Python run by a host in a process of its
  own outside the daemon; a plugin author writes the same `plugin.py` as before. In this build a plugin
  of either runtime runs in the daemon's own process and nothing is contained yet; the name
  python-sandboxed/1 is accepted so that manifests can be written for the host that follows.
  `python-inprocess/1` retires: every 1.0.x release accepts it and runs it the same way as
  `python-sandboxed/1`, with the finding `runtime_inprocess_retiring`, and from 1.1.0 on it is
  refused `runtime_retired`. Runtimes are only ever appended. Names held for a later release (two
  runtimes, four permissions, eight record kinds) are listed under `$defs/reserved` in
  `manifest.v1.json`; each is refused with its own text, and reserved is not frozen.
- **Not decided:** what an install does with a revoked-key list that has expired or cannot be
  fetched. Until that is answered, the last accepted list stays in force, and the absence of a list
  never means that nothing is revoked.

## What may still change

- The five new permission names and their order (above).
- The pattern for a path in `files` refuses any segment that starts with a dot. That keeps out `.`
  and `..` without a look-ahead, and it also keeps out dot-files; PLUGIN-SIGN confirms.
- `install.json` has no version field, because today's reader refuses a field it does not know.
  The install commands may need more grant fields (a grant bound to the dependency lock or to the
  install scripts); those are additions.
