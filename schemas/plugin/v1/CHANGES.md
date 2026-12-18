# Changes to the plugin records, version 1

Each schema carries its own version in `x-version`. While a schema is `1.0-draft.N`, any change bumps
`N` and is listed here with what it breaks. A schema becomes `1.0` when every consumer lane named for
it in `README.md` has a passing fixture in `fixtures/`.

## `wall.v1.json` is `1.0-draft.15` (2026-12-10)

Each of the five anchored patterns (allow_list digest, the rows not shipped and taken out, filter_program digest,
arch) now refuses a carriage return or a line feed, as common.v1.json asks of every anchored pattern: in a regular
expression read with Python's re.search, '$' also matches before a final line feed, so a digest with a line feed
appended was taken. What it breaks: a record whose digest, row name or arch ends in a line feed is now refused at
that field ('not'); the wall never writes one. A consumer that holds this file to 1.0-draft.14 now reads
1.0-draft.15.

## `host.v1.json` is `1.0-draft.11` (2026-12-09)

An additive step. `load` gains the optional daemon-only field `id` (`$defs/id`): a host answers a load that carries one with one `result` (its value: `offers`, the call names the plugin offers, and `bind_core`: `bound`, `absent` or `failed:<Type>`) or one `refusal`, each carrying that id; a load without an `id` is answered as at draft 10. Under a load with an `id`, a `bind_core` that raises no longer loses the module: the plugin stays loaded and the answer says `failed:<Type>`, so that load is not taken again (a load without an `id` keeps the draft 10 retry). `x-refusal-codes` gains `core_unavailable` before `load_too_large`: the daemon's answer to every `core` request when it has no core boundary (no breaker store), and nothing reaches a core. Three bad fixtures (`b14` to `b16`) hold the form of the load's `id`, and two good ones (`h15`, `h16`) show a load with an `id` and a `core_unavailable` refusal; the schema cannot refuse an `id` of `1.0` or one sent by the host, so the code's own tests hold those. What it breaks: nothing; every draft 10 message still validates. A load with an `id` is up to 22 bytes longer, so a package within that margin of the one-frame edge is `load_too_large` with an `id` and fits without one; a draft 10 host refuses a load with an `id` `message_invalid`, which a daemon that waits for the answer reads as a start that was not made.

## `wall.v1.json` is `1.0-draft.14` (2026-12-08)

Tightens proven write and scope attribution by Landlock ABI. From ABI 6 onward a proven record must carry both distinct scopes (`minItems: 2`, `maxItems: 2`, `uniqueItems: true`). From ABI 3 onward `writes.truncate` must be `refused_by_landlock`; below ABI 3 `writes.truncate` must be `refused_by_filter` alone. Five new bad fixtures (`b33` to `b37`) prove each rule, and four `host.v1` fixtures (`h13`, `h14`, `b12`, `b13`) prove the host `hello.wall` field and `plugin_wall_unproven` refusal code.

## `host.v1.json` is `1.0-draft.10` (2026-12-08)

An additive step: `hello` gains the optional host-only field `wall` (referencing `wall.v1.json`, absent where the probe could not run) and `x-refusal-codes` gains `plugin_wall_unproven` before `load_too_large`. What it breaks: nothing; every draft 9 message still validates.

## Plugin row checked files and bounded package walk (2026-11-28)

The row of a loaded plugin now says which files were checked (every listed file, or `plugin.py`
only, and why) and names the modules the plugin imported that no check covered (`README.md`). A
checked listed file that the plugin imports itself gets the finding `plugin_imported_listed_files`
in place of `plugin_imported_unverified_modules`. A listed file that the loader cannot open as a
regular file while it checks it (its mode, or the mode of a folder on its path, does not let the
daemon's user read it; it is gone since the presence check; or a folder stands in its place) is
refused `package_file_missing`, naming the path; an input or output error while the opened file is
read for its SHA-256 is refused `package_file_unreadable`, naming the path. What it breaks: nothing
that loads.
A reader that matched a loaded row word for word finds more words before its registry label; a load
whose only imports were checked listed files no longer carries `plugin_imported_unverified_modules`;
and a read error on one listed file, which stopped the daemon from listing any plugin, now refuses
that plugin alone. No schema changed.

The walk that reads a signed package no longer keeps every folder it visited open until it ends. A
valid package with many listed folders (601 listed files in 1,200 folders, under a limit of 1,024
open files) was refused `package_file_missing` and loads now; the walk holds at most the tree's depth
plus two descriptors (the package folder, each folder on the path in use, and the file it reads), where
the depth is the number of folders on the longest listed path. A folder replaced between two visits of the walk is refused
`package_folder_changed`, and running out of open files is refused `package_open_files_exhausted`.
What it breaks: nothing that loaded before. No schema changed.

## `wall.v1.json` is `1.0-draft.13` (2026-11-28)

Two fields, each required of a proven record and null where no filter was loaded in the process. `shared_wait`
names the choice of the one futex wait that is not private for the plugin the host carries: `keep` (the shipped
default) or `refuse`. `filter_program` names the seccomp program the wall handed the kernel: `algorithm` (`sha256`),
`digest` (over the program's own bytes as handed, the array of struct sock_filter) and `instructions`. Like every
field, the digest is the host's own word. What it breaks: a draft 12 record that says proven does not validate at
draft 13. The seven proven good fixtures (`h01`, `h02`, `h07`, `h09`, `h20`, `h22` and `h23`) gain both fields,
with the choice and the digest of the program `build_filter` gives for their own machine, Landlock ABI and list.
The generated bad fixtures (`m-`, `u-`, `v-`, `f-`) are made again, each as one good fixture of the index with the
one change its file name names, and nine new bad fixtures each break one rule this draft adds.
A record whose `landlock_abi` is below 6 names no `landlock_scopes` (the wall asks none there), as a proven
record at 6 or above names both: what it also breaks is a record below 6 that names a scope (`b32`).

## `wall.v1.json` stays `1.0-draft.12`: words only (2026-11-25)

The description of the record and that of `proven` each gain one sentence: the record is made and decided by the
host itself, the daemon does not check it, and nothing outside the host can tell a weaker filter from the shipped
one by the record. No field, value, const or rule changes, so the draft number stays. What it breaks: nothing; a
record that validated at draft 12 validates as before.

## `wall.v1.json` is `1.0-draft.12` (2026-11-25)

`limits_of_proven` gains `process_times` (a process started before the wall reads the host's times and state in
/proc, a channel out), required of a proven record, and its description and that of `shared_waits_allowed` say what
each limit is: a way a walled plugin can still signal a cooperating process on the same machine. The shared wait is a
channel both ways with any process that maps the same page of a file, not one bit. A rate named in a reason is a
measurement of one run, not a bound. What it breaks: a draft 11 record that says proven does not validate at draft
12. 1 bad fixture is added; every fixture with limits gains the new one and the reasons of the head.

## `wall.v1.json` is `1.0-draft.11` (2026-11-25)

An additive step: every field and value of draft 10 keeps its meaning, and a record that is not proven still
validates. A record gains `descriptors_counted_by`: `kernel_count` where the kernel gave the count of the
descriptors (the size of /proc/self/fd, from Linux 6.2) that the probe's scan by number reached, null where it gave
none (an older kernel, no /proc), where the probe cannot tell whether it found every descriptor. A proven record
needs `kernel_count`; where the kernel gives no count, `descriptors_open_for_write` and `descriptors_unaccounted` are
null. What it breaks: a draft 10 record that says proven does not validate at draft 11, and a record of a kernel
before 6.2 is no longer proven. 1 good fixture (`h24`) and 3 bad ones are added; every proven fixture of draft 10
gains the field.

## `wall.v1.json` is `1.0-draft.10` (2026-11-25)

An additive step: every field and value of draft 9 keeps its meaning, and a record that is not proven still
validates. A record gains `shared_waits_allowed` (every futex form that is not private the allow list in force lets
through, by its operation; null where no filter was loaded) and `limits_of_proven` (what proven is not true over, each
with its reason: `shared_futex_wait`, the shared wait named with its forms and the one bit another process that maps
the same page of a file can learn through it; `what_the_process_shows`, a process started before the wall and no
longer the host's child is not seen and can read the command line, times and state; `page_cache_residency`, another
process that maps a file the host reads can learn which pages it brought into memory). A proven record names every
limit, the shared wait wherever `shared_waits_allowed` is not empty. What it breaks: a draft 9 record that says
proven does not validate at draft 10. 1 good fixture (`h23`) and 7 bad ones are added; every proven fixture of
draft 9 gains the two fields, so that each still fails for its own reason only.

## `wall.v1.json` is `1.0-draft.9` (2026-11-25)

An additive step: every field and value of draft 8 keeps its meaning, and a record that is not proven still
validates. A record gains `allow_list` (the allow list the seccomp filter let through: `source`, `beside_the_wall` or
`given_by_path`; `shipped`, true only when every row equals the row pinned in the wall's code; the `digest` and the
count of its `rows`; `rows_not_shipped`, every call whose row is not a shipped row; `rows_taken_out`, every shipped
call it holds no row for; null where no filter was loaded) and `proven_over` (`shipped_list` where proven,
`widened_list` where every other part held with a list holding a row not in the shipped list, else null). A proven
record needs both: no row not in the shipped list, and `proven_over` `shipped_list`; a record over a widened list is
never proven and names its rows. What it breaks: a draft 8 record that says proven does not validate at draft 9.
2 good fixtures (`h21`, `h22`) and 16 bad ones are added; every proven fixture of draft 8 gains the two fields, so
that each still fails for its own reason only.

## `wall.v1.json` is `1.0-draft.8` (2026-11-24)

An additive step: every field and value of draft 7 keeps its meaning, and a record that is not proven still
validates. A record gains `descriptors_kept` (the descriptors the wall kept when it closed every other one before its
first change: the host's channel, and 0, 1 and 2 pointed at /dev/null; null where the host named nothing to keep),
`descriptors_not_closed` (every other descriptor the kernel's list held after the wall), `held_objects` (per kind of
object a process can hold from before a wall, `ring`, `datagram_socket`, `stream_socket`, `signal_owner`,
`shared_map` and `namespace`, the outcome of one act tried after the wall: `closed_by_wall`, `refused_by_filter`,
`acted`, `error`, `not_made` or `not_tried`) and `held_objects_not_tried` (the reason of each kind not tried). A proven
record needs all four: a keep list, nothing not closed, every kind closed or refused, `shared_map` and `namespace`
not tried with their reasons, and the ring not tried only where the kernel made none. What it breaks: a draft 7 record
that says proven does not validate at draft 8. 3 good fixtures (`h18` to `h20`) and 29 bad ones
are added; every proven fixture of draft 7 gains the four fields, so that each still fails for its own reason only.

## `wall.v1.json` is `1.0-draft.7` (2026-11-24)

An additive step: every field and value of draft 6 keeps its meaning, and a record that is not proven still
validates. A record gains `descriptors_unaccounted`: every descriptor the host held when the probe began that the
kernel's list of its descriptors, read after the wall, did not hold (one handed in over a connection held from
before the wall), by number and by the kind of file the kernel gives it (`regular_file`, `block_device`,
`character_device`, `pipe`, `socket`, `folder`, `link`, or `other` for an object that is not a file); null where
no wall was applied in the process or not every descriptor could be seen. A proven record now also needs
`descriptors_unaccounted`, empty, and `descriptors_seen_by` set to `kernel_list_after_wall`: a record made in a
process where no wall was applied is never proven. What it breaks: a draft 6 record that says proven does not
validate at draft 7 (it never accounted for a descriptor received after the wall). 2 good fixtures (`h16`,
`h17`) and 9 bad ones are added; every proven fixture of draft 6 gains `descriptors_unaccounted` empty (and
`descriptors_seen_by` where it had none), so that each still fails for its own reason only.

## `wall.v1.json` is `1.0-draft.6` (2026-11-24)

An additive step: every field and value of draft 5 keeps its meaning but one (below), and a record that is not
proven still validates. A record gains `memory_maps_open_for_write` (each map of a file the host held shared
and writable after the wall, by its line in the kernel's list of the process's maps, or null when that list
could not be read) and `descriptors_seen_by` (`kernel_list_after_wall`: the kernel's own lists, opened before
the wall, read after it and closed before the wall's call returned; or `scan_by_number`: no wall was applied in
the process). `writes_not_tried` no longer holds `writable_memory_map`: such maps are now looked for and named.
A proven record now also needs `memory_maps_open_for_write`, and needs it empty. What it breaks: a draft 5
record that says proven does not validate at draft 6 (it never read the list of its maps). 6 bad fixtures are
added (`b12`, `b13` and four that prove the new fields closed, required and of their allowed values), the bad
fixture that proved `writes_not_tried` required `writable_memory_map` is removed with that rule, and the bad
fixture that proves `threads` required of a proven record gains the new field so that it fails for that one
reason only.

## `wall.v1.json` is `1.0-draft.5` (2026-11-24)

An additive step: every field and value of draft 4 keeps its meaning, and a draft 4 record that is not proven
still validates (fixture `h15`). A record gains `threads` (the threads of the host's process when the probe
began) and `descriptors_open_for_write` (each descriptor held open for writing on a regular file or a block
device, by number and kind of file, or null when not every descriptor could be seen); `writes` gains
`make_socket_node` (a socket file made by mknod, now tried); `writes_not_tried` gains `rename_within_folder`,
`change_owner`, `change_times`, `change_extended_attributes`, `write_through_open_descriptor`,
`writable_memory_map` and `write_beneath_other_folder`, each with the reason it is not tried, and no longer
requires `make_socket_node`. A proven record now also needs one thread, no descriptor open for writing, the
socket kind refused by Landlock, every new kind named as not tried and the socket kind not named so, every
kind but truncate refused by Landlock (the filter holds truncation only), and both Landlock scopes from ABI 6
on. What it breaks: a draft 4 record that says proven does not validate at draft 5 (it never counted its
threads, looked for an open descriptor or tried a socket file). Every wall fixture is brought up to the
step; 4 good fixtures (`h12` to `h15`) and 20 bad ones are added, and the bad fixture that proved
`writes_not_tried` required `make_socket_node` is removed with that rule.

## `wall.v1.json` is `1.0-draft.4` (2026-11-23)

A record gains `writes` and `writes_not_tried`, both required. `writes` holds, for each of eleven kinds of
change (open a file for writing, cut it to its own length, make a file, a folder, a named pipe, a symbolic
link, a hard link, a character and a block device, remove a file and a folder), the outcome of trying it
behind the wall on a file and in a folder made for the purpose: `refused_by_landlock`, `refused_by_filter`,
`refused_elsewhere`, `let_through`, `error` or `not_tried`. `proven` needs every kind refused by the part of
the wall that holds it (the filter holds only truncation, below Landlock ABI 3); draft 3 called a wall
proven that left writes open, because it never tried one. `writes_not_tried` names the three kinds the
probe cannot try harmlessly, each with the check that shows it refused instead. What it breaks: a record
without the two fields, so a host built on draft 3 reads as not proven and loads nothing until it hands the
probe a file and a folder. Every wall fixture carries both fields; 4 good fixtures (`h08` to `h11`) and
21 bad ones hold them.

## `wall.v1.json` is `1.0-draft.3` (2026-11-21)

A record gains `landlock_scopes`, required: the Landlock scopes the wall put in force (`abstract_unix_socket`,
`signal`), asked from Landlock ABI 6 on and empty below. `kernel_surface` also tries msgctl, mq_getsetattr,
a signal 0 to the host itself and a lease on a pipe, so a filter that lets any of them through reads not
proven. The description now says what the record is: a check the host's own code makes on itself before any
plugin code runs, which means something only when it is made before the load and read only from frames sent
before it. Draft 2 added `signal_other_ways`, `metadata_change` and `kernel_surface`. What it breaks: a
record without `landlock_scopes`. Every wall fixture carries the field; one good fixture (`h07`) and three
bad ones (`b05`, `m-wall.v1.landlock-scopes`, `v-wall.v1.landlock-scopes`) hold it.

## `manifest.v1.json` is `1.0-draft.4` (2026-11-28)

Names only; no field of a manifest changed: three record kinds join the held record kinds, appended in this
order: `session.v1` (a session a plugin keeps for the runs it asks for), `routine.record.v1` (the person's
routine record: what a routine may start) and `node.receipt.v1` (what one machine reported for one run's
Stop). The five held before keep their words. No field declares record kinds yet, so a validator answers
every manifest as before and nothing is refused for these names here; they are held so that no plugin
claims one first. The permission `levers` joins the held permissions, after `computer`: to read and move
settings for the model a person is working with, inside the tiers the person set. A manifest that asks
for it is refused `permission_reserved` with the words 'levers is reserved; not available in this
release' before its permissions are checked for an unknown name or for their order, and nothing grants
it. What it breaks: a manifest that asked for `levers` was refused `manifest_unknown_permission` and is
now refused `permission_reserved`; a validator refuses it at the same place as before ('enum' at
'/permissions/N'). A consumer that holds this file to `1.0-draft.2` now reads `1.0-draft.4`. Nothing else a
validator or the parser answers changes.

## `host.v1.json` is `1.0-draft.9` (2026-11-28)

Names only: no message, field or code changed. The reserved call names a
plugin's host sends to the daemon grow, appended in this order: `run.input`, `unit.stop`, `event.append`,
`engine.register`, `routine.propose`, `occurrence.report`, `process.start`, `process.run`. Each is refused
`call_reserved` with the words 'reserved; not available in this release' before any other check of the name,
and nothing is built for it: no handler, no record writer, and no permission, since a reservation grants
nothing; `process.start` and `process.run` will need the existing permission `process` when they are built.
A plugin's host whose functions offer a held call name is refused `call_reserved` with the same words before
its end is made. A new list, `x-reserved.daemon_call_names`, holds the call names the daemon is to send a
plugin's host, apart from `call_names`, whose names a host sends: `computer.snapshot` and `computer.perform`
(the daemon to the computer and browser executor), `run.ended` (a run ended, with its usage) and
`admission.check` (whether a run may start; the core's answer is the last). At the host each is refused
`call_reserved` with the same words before any other check of the name; at the daemon each is a name it
does not know. The seam of model control and a plugin's private preferences are held the same way: the
names a host sends grow by `levers.read`, `levers.move`, `levers.propose`, `levers.propose_rule`,
`prefs.put` and `prefs.get`, and the names the daemon sends by `run.brief` (a run's start brief). The
names held for the core are one table in `README.md`. A new list, `x-reserved.event_types`, holds event
types by name: `levers.changed`, model control's one change event; no message carries an event type yet,
so it is held and not refused here. What it breaks: a host that sent one
of these names got `call_unknown` and now gets `call_reserved`, and so does a daemon that sends a host one of
the daemon's names; a plugin whose functions offer one is refused.

## `host.v1.json` is `1.0-draft.8`: what a `host_gil_enabled` refusal says (2026-11-28)

A `host_gil_enabled` refusal now says in its `detail` whether the load or call it answers ran in this host:
`ran` (it ran and the host read its GIL as enabled after it: its effects are not known to the host and its
result is withheld) or `not_run` (the host refused it before it ran: every load and call after the first
such refusal, and work the channel's own checks refused before any plugin code ran). The daemon never sends
work answered `ran` again by itself. No field is added and the `detail`'s form is not narrowed: a refusal of
this code with another detail still validates and is still read, since a newer peer may say more. The
fixtures `h10-host-gil-enabled.json` (`ran`) and `h12-host-gil-enabled-work-not-run.json` (`not_run`) show
both words. The texts of `x-refusal-codes` are the only change to the file; by the rule above any change
bumps `N`, so the file is now `1.0-draft.8` (`1.0-draft.5` and `1.0-draft.6` stand on other branches, and `1.0-draft.7` was this entry's number before its last change). What it breaks: a reader that took every
`host_gil_enabled` refusal for work that never ran reads one whose detail is `ran` wrongly.

`call_failed` now means that the work it answers ran: plugin code ran and failed. At a load before any plugin
code ran in this host (the first, or one retried after artifacts that did not compile), a load whose artifact
does not compile ran no plugin code, and is refused `message_invalid` with the detail
`load: the artifact does not compile` (before, it was `call_failed` naming `SyntaxError`); the host stays up
and a load that compiles may follow. The daemon never sends work answered `call_failed` again by itself.
What it breaks: a reader that took `call_failed` with `SyntaxError` for a load that does not compile.
This holds whatever `compile` raises as an `Exception` (a `SyntaxError`, a `ValueError` for a null byte, a
`RecursionError` or a `MemoryError` for an artifact nested too deep). A `KeyboardInterrupt` or `SystemExit`
raised inside `compile` at such a load is the host's own end: no plugin code has run in the host yet; the host
sends nothing for that load and its process ends with that exception. Once plugin code has run in this host
(a load whose module raised at its top level, or whose `bind_core` raised, may be retried), plugin code it left
behind (a trace or profile function, say) may run inside a later load's `compile` and raise there; the host
cannot tell it from the compiler, so whatever `compile` raises then, an interrupt or an exit too, is answered as
every other failure of plugin code: `call_failed` (with the lock found on, `host_gil_enabled` with `ran`), and
the host stays up. What it breaks: a reader that took a compile failure at a retried load for a load that ran
no plugin code; nothing in the product retries a load today.

`not_run` is said of that load or call only: the host did not enter the plugin's code for it. It does not
say that no plugin code ran in the host at that time (a thread, a finalizer, a signal handler, or a trace or
profile function the plugin set may run then). The daemon by itself sends again no load or call the host
refused, `not_run` work included: the host refuses for the rest of its life, and a new host would load the
plugin again.

## `host.v1.json` is `1.0-draft.4` (2026-11-26)

Words only: no message, field or code changed. A `bye` ends the channel at the end that sent it as at
the end that took it; after it the end answers each later message with one refusal, drops a refusal
unanswered and sends nothing of its own, so two ended ends fall silent. A reader of the daemon's frames up to the load's size hands every body to the decoding that
holds 1 MiB for every type but `load`. The host's side refuses a load whose decoded manifest or file is
over its size with `load_too_large` and the daemon's words. `call_failed` also answers a value whose own
code raised while it was written, a result that would not fit one frame and, at the daemon, a core
answer that would not fit one frame. What it breaks: nothing of a message's form; a host that took an
oversized load now refuses it; a peer that sends a refusal after a bye gets no answer to it.

## `host.v1.json` is `1.0-draft.4` (2026-11-25)

Two changes made side by side, each first written as `1.0-draft.3`, are one draft here: the
`gil_check` field of the daemon's `hello` with the codes `host_gil_enabled` and `host_start_refused`,
and the root's seven message forms with the channel's order and the wider `call_failed` and
`load_too_large`. Each is described below as it was written.

The daemon's first `hello` may carry `gil_check` (`on` or `off`). The host defaults to `on`
and its own `hello` carries only the channel version. With checking on, a host that reads its GIL
as enabled after a load or call refuses that work and every later load or call with
`host_gil_enabled`. A host that cannot start with a clean environment sends one `host_start_refused`
refusal (detail `restart_failed` or `environment_not_clean`) after its `hello` and ends. Existing hello
messages still validate.

Plugin code shares the host's process, so it can read and write the channel's two descriptors itself:
every frame on the channel is the plugin's voice, and the daemon must check each request against that
plugin's grant and take no result on trust.

The root of the file now applies its seven message forms (`oneOf` over `$defs`): before, an outside
validator pointed at the file accepted any value at all. The texts say what is true at this head: the
daemon's end sends no call, and the daemon's own call of a plugin's function through the channel is later
work. The channel's order is written down: a `bye` ends the channel at any time, also before the `hello`;
after a `bye` every later message is refused `message_invalid`; a second `hello` is refused
`message_invalid`. An id is a whole number written without a fraction; the schema cannot decide that, and
says so. A refusal of ours uses only a listed code, while an arriving refusal with an unlisted code is
still read as a refusal. `call_failed` also answers a function that tried to end the host process and a
value that cannot be written as JSON; `load_too_large` also answers a manifest or a file over its own
size. What it breaks: a value that matches none of the seven forms no longer validates at the root; no
message definition changed.

## `host.v1.json` is `1.0-draft.2` (2026-11-18)

`call` and `result` travel both ways: the daemon calls a plugin's function by name, and a plugin's host
calls a broker handle by name; when built, every reserved call name is sent by a host to the daemon, and a
reserved name arriving at the daemon is refused `call_reserved` before any other check of it. A result for
an id the receiver never called is refused. `net.request` and `net.connect` join the reserved call names.
A `load` frame (daemon to host only) may be as large as the daemon's largest package needs, computed from
`MAX_MANIFEST_BYTES` and `MAX_ARTIFACT_BYTES` (now in `plugin_security/limits.py`, which
`daemon/plugins.py` reads); every other frame, and every frame a
host sends, stays at most 1 MiB; a package that still does not fit is refused `load_too_large` (a new code,
appended) on the daemon's side. One channel per loaded plugin: every load names the plugin the channel was
opened for. The four patterns without it gain the line-break guard. What it breaks: nothing merged; inside
this draft, `call` was daemon-only and `result` host-only, and the frame limit was 1 MiB for every frame.
Six more bad fixtures prove the load's file paths and plugin id, the id range, the detail length and the
line-break guard.

## `host.v1.json` is new, `1.0-draft.1` (2026-11-18)

The channel between the daemon and a plugin host: `hello`, `load`, `call`, `core`, `result`, `refusal`
and `bye`, framed as `control_transport/framing.py` frames. A `call` carries a name from one
append-only list (`registry`, `operator`, `surfaces`, `surface`); a name the receiver does not know is
refused `call_unknown`, and a later surface kind is a new name, never a schema break. A message type the
receiver does not know is answered with a typed refusal and the channel stays up. The message names
`event`, `guard` and `surface.update` and the call names `run.request` and `computer.open`, `.act`,
`.observe` and `.close` are reserved: named, answered 'reserved; not available in this release', never
built here. The run-origin values `trigger`, `agent` and `packet` are in the reserved list with no field
yet: a field for a run origin is refused as any unknown field is (`message_invalid`), not answered
'reserved', only on a defined message type that reaches its right receiver; on a reserved message type
(`event`, `guard`, `surface.update`), the reserved answer (`message_reserved`) is given first, and on a
defined message type from the wrong side, `message_wrong_side` is given, both before any field is read.
No message carries a caller: the
daemon sets it from the channel. What it breaks: nothing; no schema before it named these messages.
Forty-nine fixtures prove its rules; `plugin_security/host_channel.py` is its code side and
`plugin_security/tests/test_host_channel.py` holds the two equal.

## Loader admission

A plugin that requests permissions with an unbound manual grant is refused `grant_unbound`
before its code runs, whether its manifest is signed or not. An `order_after_revoked_key` that is
not a developer key ID binds nothing and is refused where a grant is read. A signed version 1 load
is refused `package_file_missing` when a file listed in the manifest is absent. The refusal names
the first missing path in manifest path order. When the package folder itself is missing, is a
symbolic link or is not a folder, the refusal says that instead.

On a signed version 1 load from a package folder, every listed file is then read before any plugin
code runs. A listed file, or a folder on its path, that is not the daemon user's alone is refused
`package_file_untrusted`; a listed file whose SHA-256 is not the manifest's is refused
`package_file_digest_mismatch`; any other name in the package folder or in a folder on a listed
path, except `manifest.json` and `manifest.sig` at the top, is refused `package_file_unlisted`. Each
refusal names the path. A missing file is still named first. What it breaks: a signed version 1
package with a changed or an extra file (a `__pycache__` folder included), or with a file a group or
other users can write, loaded before as signed and is refused now. No schema changed, and an
unsigned package is held to nothing new.

Such a load is also refused `package_compiled_file_prefix` when, at the moment of the check, the
interpreter keeps its compiled files outside the package (`PYTHONPYCACHEPREFIX`, `-X pycache_prefix`
or a value set in the process, read from `sys.pycache_prefix` once per load, after the package
checks), because Python would import a compiled file from that prefix in place of a checked listed
file. The refusal names the prefix and says to start the daemon without it. What it breaks: a
daemon started with such a prefix loads no signed package from a folder until it is started without
it.

What the checks do not cover (`README.md`): a listed file changed after the check, which only a
writer with the daemon user's own rights can do; a module of the same name that Python finds before
the listed file (one the daemon's process already holds, one built into or frozen in the
interpreter, or one earlier on the import path than the package folder); and code already running
in the daemon's process (the daemon's own start, a site file of the interpreter, or a plugin loaded
earlier, signed or not and with no grant), which can install a finder or import hook, or set a
compiled-file prefix after the loader has looked at it, so that Python hands the plugin other code
for a listed module's name. That code runs under the plugin's signed name and grants, and the
plugin's record still says every listed file was checked.

## `manifest.v1.json` is `1.0-draft.2` (2026-11-18)

`runtime` takes `python-sandboxed/1` (the name for a plugin run by a host outside the daemon; in this
build no plugin is contained yet, and a `python-sandboxed/1` load gives the warning `runtime_not_yet_contained`)
beside `python-inprocess/1`, which retires: it is read as `python-sandboxed/1` in every 1.0.x release,
with the finding `runtime_inprocess_retiring`. A new `$defs/reserved` holds the names kept for a later
release, each with a sentence on what it is for: the runtimes `wasm-component/1` and `data/1`, the
permissions `schedule`, `memory` and `computer`, and the record kinds `trigger.v1`, `agent.v1`,
`memory.lesson.v1`, `work.packet.v1` and `node.v1`. The parser refuses a reserved runtime
`runtime_reserved` and a reserved permission `permission_reserved`, each with its own text; any other
runtime is refused `manifest_runtime` with a text that names what this release runs. What it breaks:
nothing that loads today. Every manifest draft 1 accepted is still accepted; a manifest that names a
reserved name was refused before and is refused now, under its own code. One good fixture (`h04`) and
three bad ones (`b12`, `b13`, `b14`) hold it.

## `install.v1.json` `1.0-draft.4`: the `pins` key (2026-11-18)

The install file may carry `pins`, by plugin id the signing key id and version of a plugin installed signed (a closed object of both members); a release of a pinned plugin that is unsigned or fails its check is refused, and `plugin unpin` drops a pin; an omitted map is no pin and today's files are unchanged; one good fixture (`h06`) and one bad fixture (`b11`); the version stays `1.0-draft.4`, which a conformance test of this tree holds.

## `install.v1.json` is `1.0-draft.4` (2026-11-17)

The install file may carry `registry_labels`: a map from the SHA-256 of one installed manifest's bytes
to `verified` or `non_verified`. Draft 3 had no place for that label, and the reader refused any
top-level field it did not know, so a label the installer had seen could not be stored and every plugin
was shown unlisted. What it breaks: a label other than those two, and a key that is not 64 lower-case
hex digits. An omitted map and an empty map are still no label. The label decides nothing: it is not a
permission and not a grant. One good fixture (`h05`) and one bad fixture (`b10`) hold the new list of
values. A label whose key is not the bytes of the manifest now installed is the reader's rule, and a
schema cannot see that file (`README.md`). The developer-key bump stays `1.0-draft.3`; this is the next bump.

## `install.v1.json` is `1.0-draft.3` (2026-11-17)

A grant may name `developer_key_id` as null or as a key id (`ed25519:` and 32 lower-case hex digits). Draft 2
allowed the member and the reader refused it as an unknown grant field, so a file of the schema was not read.
The reader now takes that shape and refuses any other. What it breaks: a `developer_key_id` that is not null
and not a key id. A file that omits the member is unchanged. No rule here ties `developer_key_id` to
`signer_key_id`. The reader checks the shape and does not store the id on the grant.

## `revoked-keys.v1.json` is `1.0-draft.2` (Nov 15, 2026)

Its `timestamp` (a list's `issued_at` and `expires_at`, and each key's `revoked_at`) is now the control
records' timestamp: a real UTC calendar instant, marked by the keyword `x-instant`, which the conformance
client checks, with seconds from 00 to 59 in the pattern and in the check. Draft 1 had neither: a list
that expired on the 31st of February fitted (a reader of the pull request showed it), and so did a second
of 60. No other definition in this folder spells a time: `manifest.v1.json`, `install.v1.json` and
`api.v1.json` hold no time, no `format` keyword and no reference into another file. What it breaks: a
list that names a day that does not exist, or a second of 60. Three bad fixtures (`b07` to `b09`) and two
tests in `conformance/tests.py` hold it; one of them requires the keyword and the seconds of every
timestamp in every folder of schemas.

## `install.v1.json` is `1.0-draft.2` (Nov 13, 2026)

A grant lists only the seven permissions today's reader takes. Draft 1 let a grant list the five names
that are new in the version 1 manifest (`surface`, `command`, `subscribe`, `tool`, `run`), and today's
reader refuses such a file (`daemon/plugins.py`, `read_install`), so the schema's own claim, that a
file written to it is read by today's daemon, was false. What it breaks: an install file that grants
one of the five. Granting them needs the reader to change first; this schema will say so when it does.

## Fixtures that prove every rule (Nov 13, 2026)

No schema changed. Each `additionalProperties: false`, each name in a `required` list, each `enum` and
each `const` is now taken away, one at a time, and a bad fixture must notice (see
`conformance/README.md`). In this folder: 17 closed objects (17 proved before), 54 required fields (6
before), 6 lists of allowed values (3 before) and 8 fixed values (4 before); all 85 are proved now, by
68 generated fixtures (`u-*`, `m-*`, `v-*`, `f-*`: a good fixture with one change) and one more good
fixture written by hand (a run in a worktree).

## 1.0-draft.1 (Nov 13, 2026)

First drafts. Nothing is frozen.

| Schema | Version | Notes |
|---|---|---|
| `manifest.v1.json` | 1.0-draft.1 | The ten present fields, plus `runtime`, `interface`, `files`; five provisional permission names appended |
| `install.v1.json` | 1.0-draft.1 | Today's `install.json`, with nothing added |
| `api.v1.json` | 1.0-draft.1 | A skeleton of the entry points as data, and five rules that hold whatever the shapes become |
| `revoked-keys.v1.json` | 1.0-draft.1 | The minimum: a rising list version, issue and expiry times, the revoked keys, the list key's signature |

### Provisional choices in this draft

Built as recommended and **not decided**:

| Choice | Built as | Alternative | Whose |
|---|---|---|---|
| Freeze the plugin contract as version 1 | Now, as a draft until consumers' fixtures pass | After launch | The owner's |
| New permission names and their order | `surface`, `command`, `subscribe`, `tool`, `run`, appended after `order` | Other names, or none | The owner's |
