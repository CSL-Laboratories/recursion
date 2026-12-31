"""Wall record semantics, shared wait choices and user-facing explanations."""
from __future__ import annotations

from . import wall_linux as wall

# What refusing the shared wait cost, as measured on one test host (x86_64, Linux 6.6 under WSL2, the C library of
# Ubuntu 24.04), each workload in a walled child of its own, run again and again: works (every run), raises <the
# error's name>, hangs, or ends <n>/<runs> (the process was ended in n of that many runs: the C library's join met
# EPERM, wrote "The futex facility returned an unexpected error code." and could not raise its abort, which the
# filter refuses; it ends only where the joined thread has not yet left the kernel, so not in every run). A
# measurement of those runs, not a bound; an interpreter not named here was not measured. test_wall_linux_futex pins
# it by running each workload again.
SHARED_WAIT_WORKLOADS = ("thread_join", "event_wait", "queue_handover", "futures_pool", "exit_with_thread")
SHARED_WAIT_REFUSE_MEASURED = {
    "cpython-3.12": {"thread_join": "works", "event_wait": "works", "queue_handover": "works", "futures_pool": "works",
                     "exit_with_thread": "works"},
    "cpython-3.14t": {"thread_join": "ends 13/20", "event_wait": "works", "queue_handover": "works",
                      "futures_pool": "ends 15/20", "exit_with_thread": "ends 9/20"},
}
_INTERPRETER_NAMES = {"cpython-3.12": "CPython 3.12", "cpython-3.14t": "free-threaded CPython 3.14"}


# The checks of the record, in its order; each is True only when the kernel refused it.
RECORD_CHECKS = ("reads_outside", "home_canary", "program_start", "new_socket", "signal_other",
                 "signal_other_ways", "metadata_change", "kernel_surface")
# The kinds of change the probe tries behind the wall, in its order (the record's field ``writes``), each on the
# write file or in the write folder that the caller made for the purpose before the wall.
WRITE_KINDS = ("open_for_write", "truncate", "create_file", "create_folder", "make_fifo", "make_symlink",
               "make_link", "make_char_device", "make_block_device", "make_socket_node", "remove_file",
               "remove_folder")
# The outcome of one kind; only the first two are refusals of this wall, and proven needs one of them for every kind.
WRITE_OUTCOMES = ("refused_by_landlock", "refused_by_filter", "refused_elsewhere", "let_through", "error", "not_tried")
_WRITE_REFUSED = WRITE_OUTCOMES[:2]
# The kinds of change the wall claims to refuse, or leaves to the host, that the probe does NOT try, each with
# the reason (the record's field ``writes_not_tried``). 'proven' covers the kinds of ``WRITE_KINDS`` only: every
# other kind is named here, so that none is covered in silence.
WRITES_NOT_TRIED = {
    "device_ioctl": "a device's own commands need a device opened: the wall lets nothing new be opened outside "
                    "the paths it was given (reads_outside), and the probe opens no device and sends no command "
                    "to one",
    "move_between_folders": "the probe tries every kind in one folder, so it moves nothing into another; a move "
                            "or a link into another folder makes a name there, which Landlock asks as the make "
                            "rights that the make kinds show refused in the probe's folder",
    "rename_within_folder": "the probe renames nothing; a rename within one folder makes the new name and "
                            "removes the old one, which Landlock asks as the make and remove rights that the make "
                            "and remove kinds show refused",
    "change_owner": "the filter refuses every call that changes a file's owner, by path and by descriptor; the "
                    "probe tries one call of the filter's list of changes to a file's attributes, a change of "
                    "mode (metadata_change), and not this one",
    "change_times": "the filter refuses every call that changes a file's times, by path and by descriptor; the "
                    "probe tries one call of the filter's list of changes to a file's attributes, a change of "
                    "mode (metadata_change), and not this one",
    "change_extended_attributes": "the filter refuses every call that sets or removes a file's extended "
                                  "attributes, by path and by descriptor; the probe tries one call of the filter's "
                                  "list of changes to a file's attributes, a change of mode (metadata_change), and "
                                  "not this one",
    "write_through_open_descriptor": "Landlock checks a file when it is opened, so a file opened for writing "
                                     "before the wall can still be written through; the probe writes through none, "
                                     "and names each such file it finds open (descriptors_open_for_write) and each "
                                     "file mapped shared and writable (memory_maps_open_for_write), which a proven "
                                     "record holds empty",
    "write_beneath_other_folder": "the probe tries every kind in one folder only: a rule that granted write "
                                  "rights beneath another folder would not show here; apply_wall adds rules with "
                                  "read and execute rights only",
}
# The kinds of object a process can hold from before a wall and still use after it, of which apply_wall makes one of
# its own before it closes every descriptor not kept; probe_wall tries one harmless act through each (the record's
# field ``held_objects``). The wall's own definition, not a setting.
HELD_KINDS = ("ring", "datagram_socket", "stream_socket", "signal_owner", "shared_map", "namespace")
# The outcome of one kind: a proven record holds only the first two, or not_tried with its reason.
HELD_OUTCOMES = ("closed_by_wall", "refused_by_filter", "acted", "error", "not_made", "not_tried")
_HELD_HELD = HELD_OUTCOMES[:2]
# The kinds the wall does not make, each with the reason (the record's field ``held_objects_not_tried``).
HELD_NOT_TRIED = {
    "shared_map": "a map is not a descriptor, so the close step cannot reach it: the record names every map held shared and "
                  "writable, of a file or of memory alone (memory_maps_open_for_write), and is never proven with one, so the wall "
                  "makes none of its own",
    "namespace": "entering a namespace changes the whole process the host runs in, so the wall enters none of its "
                 "own; in a namespace entered before the wall the filter refuses unshare, setns, clone with a "
                 "namespace flag and every mount call by name (mount, umount2, open_tree, move_mount, fsopen, "
                 "fsconfig, fsmount, fspick, mount_setattr, open_tree_attr), and every call newer than the ones it "
                 "names",
}
# What 'proven' is NOT true over, each with its reason (the record's field ``limits_of_proven``): what another process
# can still learn of the walled one. No list of the kernel names such a process, so the probe cannot see it, and a
# proven record names every one of these (the shared wait only where the list in force lets one through, with its
# forms). The wall's own definition, not a setting.
LIMITS_OF_PROVEN = {
    "shared_futex_wait": "the filter lets through {forms}, a wait that is not private, because the C library's thread "
                         "join makes it on a thread's id (refusing it ends the free-threaded interpreter at its first "
                         "join): it is a channel both ways with any other process on the same machine that maps the "
                         "same page of a file, a helper started before the wall among them, which learns by waking that "
                         "page whether this process waits there, and whose wakes end this process's waits there (one "
                         "run on a test host passed 400 of 400 bits out at 2000 bits a second: a measurement of that "
                         "run, not a bound); it reaches none of the C library's own joins, which lie in this process's "
                         "own memory, and every wake that is not private is refused",
    "process_times": "a process started before the wall and no longer this one's child reads this process's times and "
                     "state in /proc, which change as this process runs or sleeps: a channel out that no call of this "
                     "process needs and no list of the kernel names (one run on a test host passed 16 of 16 bits at 20 "
                     "bits a second: a measurement, not a bound)",
    "page_cache_residency": "any other process on the same machine that maps a file this one can read learns from the "
                            "kernel's page cache which of its pages this process brought into memory: a channel out "
                            "through reading alone, which no row of the allow list shuts (one run on a test host passed "
                            "64 of 64 bits in 0.4 seconds on the free-threaded interpreter: a measurement, not a bound)",
    "what_the_process_shows": "a process started before the wall through a child that ended before the wall "
                              "(a double-forked descendant no longer this process's child) is not refused by "
                              "apply_wall, continues running unwalled, and is not seen by the probe: it can also "
                              "read this process's command line, which lives in this process's own memory; the host "
                              "must start no process before the wall (enforced before release by subreaper and cgroup)",
}
_FUTEX_FORM_NAMES = {0: "FUTEX_WAIT", 9: "FUTEX_WAIT_BITSET"}  # the kernel's names of its two waits


# What a person reads when a wall is not proven: ONE table of words (why_not_proven puts them together). The
# entries named after a check or a kind say what was tried; the others are whole sentences.
WORDS = {
    "allow_list_refused": "The sandbox's list of the kernel calls it lets through ({path}) cannot be used: {problem}. "
                          "Without a whole list the sandbox cannot know which calls to let through, so it changed "
                          "nothing in this process and no plugin is loaded. Give the sandbox the list shipped beside it, "
                          "or mend the row named.",
    "list_widened": "The sandbox ran with a list of the kernel calls it lets through that is not the list shipped "
                    "with it (given in its place, or changed where it lies): it also lets through {calls}. What the "
                    "test shows does not hold for the sandbox as shipped. What you can do: give the sandbox the list "
                    "shipped beside it, unchanged, or take those rows out of yours.",
    "proven_with_widened_list": "Every other test held: by the plugin host's own test the sandbox holds with {calls} let "
                                "through as well, "
                                "and not as shipped; the plugin host loads nothing beside a list wider than the one "
                                "shipped.",
    "not_loaded": "The plugin was not loaded. Before any plugin code runs, the plugin host shuts itself in and "
                  "then tests that it is shut in; this time the test found a gap, so nothing of the plugin ran.",
    "reads_outside": "reading a folder outside the Python install",
    "home_canary": "reading a test file that the host made for this test",
    "program_start": "starting another program",
    "new_socket": "opening a new network or local connection",
    "signal_other": "sending a signal to another of your processes",
    "signal_other_ways": "reaching another of your processes in other ways (a queued signal, a pipe's signals, "
                         "its limits)",
    "metadata_change": "changing the permissions of a test file",
    "kernel_surface": "kernel calls that only this sandbox refuses (among them a call it does not know and a call "
                      "its list does not name: it refuses every call it was not written to allow, so a newer "
                      "kernel's calls stay shut until its list names them)",
    "path_is_link": "A folder given to the sandbox ({path}) is a link to another place, or has a link in it. The "
                    "sandbox would let plugins read the place the link points to, not the folder named, so the plugin "
                    "host did not shut itself in and loads nothing. What you can do: give the sandbox the real path "
                    "of the folder, with every link in it resolved.",
    "open_for_write": "opening a test file for writing (nothing was written)",
    "truncate": "cutting a test file to its own length (nothing was cut off)",
    "create_file": "making a new file in a test folder",
    "create_folder": "making a new folder in a test folder",
    "make_fifo": "making a named pipe in a test folder",
    "make_symlink": "making a shortcut (a symbolic link) in a test folder",
    "make_link": "giving a test file a second name (a hard link)",
    "make_char_device": "making a character device file in a test folder",
    "make_block_device": "making a block device file in a test folder",
    "make_socket_node": "making a socket file in a test folder",
    "remove_file": "deleting a test file",
    "remove_folder": "deleting a test folder",
    "not_refused": "Not shown to be refused: {what}.",
    "let_through": "A change went through that should have been refused: {what}. It touched only a file or "
                   "folder made for this test, never one of yours.",
    "refused_elsewhere": "Refused, but not by the sandbox itself (by the file's own settings or by another "
                         "security layer), so the test does not show that the sandbox would refuse it: {what}.",
    "error": "Could not be tested, so it shows nothing: {what}.",
    "not_tried": "Not tested, because the host gave no usable test file or folder for it: {what}.",
    "no_landlock": "The host had no Landlock, the part of Linux the sandbox is built on: either this kernel gives no "
                   "Landlock, or a filter around Recursion refuses it the Landlock calls.",
    "landlock_unavailable": "This process has no Landlock, the part of Linux the sandbox is built on: either this kernel "
                            "gives no Landlock (it needs Linux 5.13 or newer with Landlock turned on), or a filter "
                            "around Recursion refuses it (a container's or a service manager's seccomp filter can "
                            "answer the Landlock calls so). The kernel answered the Landlock query with {errno}. The "
                            "sandbox changed nothing in this process and no plugin is loaded. What you can do: run the "
                            "plugin host on Linux 5.13 or newer with Landlock turned on, outside any filter that "
                            "refuses the Landlock calls.",
    "other_arch": "The sandbox knows x86_64 and aarch64 machines only; this one is {arch}.",
    "partial": "A step of the sandbox failed while it was being put up, so the host loads nothing.",
    "canary_left": "The test file or folder the host made for this test was still there after it should have "
                   "been removed, so a plugin would not find the host's folder as it was.",
    "more": "More did not hold than fits here; the record the host sent first names each part.",
    "second_thread": "The plugin host was not alone in its process when it shut itself in ({threads} threads "
                     "ran), and the sandbox holds only a process that runs alone, so nothing was loaded. What you "
                     "can do: start the plugin host as its own program, as the daemon does.",
    "threads_unknown": "The plugin host could not count the threads of its process, so it could not show that it "
                       "was alone when it shut itself in, and nothing was loaded.",
    "descriptor_open": "A {kind} was held open for writing when the plugin host shut itself in. The sandbox checks "
                       "a file when it is opened, so it does not refuse writes through one opened before: the host "
                       "must close every such file before it shuts itself in.",
    "descriptors_unknown": "The plugin host could not see every file it held open, so it could not show that none "
                           "was open for writing.",
    "descriptors_uncounted": "This system's kernel gives no count of the files and connections a process holds open "
                             "(Linux before 6.2 gives none, and none is given without /proc), so the plugin host could "
                             "not tell whether it found every one, and nothing was loaded. What you can do: run the "
                             "plugin host on Linux 6.2 or newer, with /proc mounted.",
    "map_open": "A file or a piece of memory was mapped shared when the plugin host shut itself in (writable then, "
                "or able to be made writable after). The sandbox checks a file when it is opened, so writes through "
                "such a map still reach the file, "
                "and memory shared with another process lets that process act for the host outside the sandbox: "
                "the host must unmap every shared map before it shuts itself in.",
    "child_process": "The plugin host had started another process before it shut itself in ({children} still "
                     "running). The sandbox holds the process that shuts itself in and what it starts afterwards, "
                     "never a process that already runs, which could act for the host outside the sandbox, so nothing "
                     "was loaded. What you can do: start the plugin host as its own program, as the daemon does, and "
                     "let it start no other process before it shuts itself in.",
    "children_unknown": "The plugin host could not see whether a process it had started before was still running when "
                        "it shut itself in, so it could not show that the sandbox holds everything that acts for it, "
                        "and nothing was loaded.",
    "maps_unknown": "The plugin host could not read the list of its memory maps, so it could not show that no file "
                    "was mapped for writing.",
    "descriptor_after_wall": "A {kind} reached the plugin host after it shut itself in and before it tested "
                             "itself (handed in over a connection it held). The sandbox checks a file only when it "
                             "is opened, and this one was opened outside it, so the test cannot show what it "
                             "reaches. What you can do: let the host receive nothing between shutting itself in "
                             "and testing itself.",
    "no_wall_here": "The plugin host did not shut itself in within this process, so this test shows nothing of a "
                    "sandbox of its own, and nothing was loaded. What you can do: start the plugin host as its own "
                    "program, as the daemon does, so that it shuts itself in before it tests itself.",
    "keep_not_named": "The plugin host did not say which of its open files and connections to keep when it shut "
                      "itself in, so the sandbox closed none of them, and one opened before could still act after "
                      "it. What you can do: start the plugin host as the daemon does, keeping its channel only.",
    "descriptor_not_closed": "A {kind} was still open after the plugin host shut itself in, though the host had not "
                             "kept it, so something opened before could still act after it.",
    "held_acted": "Something opened before the plugin host shut itself in could still act after it: {what}. The "
                  "sandbox is not shown to hold while it can.",
    "held_not_made": "Not tested, because the sandbox could not make one of its own before it shut itself in: {what}.",
    "keep_not_open": "A descriptor given to the sandbox to keep ({descriptor}) is not an open descriptor. What you can "
                     "do: keep only the plugin host's channel, by its descriptor number.",
    "keep_signal_owner": "A descriptor given to the sandbox to keep ({descriptor}) has a receiver of its signals set "
                         "(an owner, or signals on every change), so a signal could reach a process outside the sandbox. What you can "
                         "do: keep only the channel, with no receiver of its signals set.",
    "held_ring": "a queue of kernel calls opened before",
    "held_datagram_socket": "a connection that sends to an address of its choosing (a datagram socket)",
    "held_stream_socket": "a connection connected before (a stream socket)",
    "held_signal_owner": "a pipe set before to signal a process on every change",
    "held_shared_map": "a file mapped shared and writable",
    "held_namespace": "a namespace entered before",
    "reported_by_host": "This is the plugin host's own test of its sandbox, made inside the host before any plugin "
                        "ran. Recursion has not checked the sandbox from outside: a host whose code was changed could "
                        "make the same report while shut in less. You can rely on it as far as you trust the plugin "
                        "host program itself: it came with Recursion and is not the plugin.",
    "limits_intro": "The host's test shows that a plugin cannot write your files, reach the "
                    "network or make the kernel calls the sandbox refuses. The sandbox does NOT stop a plugin from "
                    "signalling a cooperating process on the same machine in the ways below, and the word proven is "
                    "said only of what the record lists as tested:",
    "limit_shared_futex_wait": "A kind of wait of the kernel that another process can see is let through ({forms}), "
                               "because the system's own threads need it to finish: through it a plugin can pass bits "
                               "both ways with any process on the same machine that opens the same file, one started "
                               "before the plugin host among them (on one test machine 400 of 400 bits passed out at "
                               "2000 bits a second; a measurement of that run, not a bound).",
    "limit_process_times": "A process started before the plugin host shut itself in can read how long the host runs "
                           "and sleeps, and so read bits a plugin chooses to send (on one test machine 16 of 16 at 20 "
                           "bits a second).",
    "limit_page_cache_residency": "Any process on the same machine that opens a file the plugin host can read can learn "
                                  "which parts of it the host read, and so read bits a plugin chooses to send (on one "
                                  "test machine 64 of 64 in under half a second).",
    "limit_what_the_process_shows": "A process started before the plugin host shut itself in through a child that "
                                    "ended before the wall (a double-forked descendant no longer its child) is not "
                                    "refused when the sandbox is applied, continues running outside the sandbox, and "
                                    "is not seen by the test: it can still read the host's command line.",
    "limit_unknown": "The record names a limit that this sandbox does not know ({name}); it is not shown to hold.",
    "limits_what_to_do": "What you can do: let no process start before the plugin host shuts itself in, as the daemon "
                         "does. A process started later on the same machine can still use the shared wait and the file "
                         "pages, so load only plugins you would let speak to the other programs on this machine.",
    "shared_wait_unknown": "The plugin host was given the wait choice {value}, which the sandbox does not know (it "
                           "knows keep and refuse), so it started no plugin. What you can do: in the setting {row}, "
                           "list the plugins whose sandbox should refuse the shared wait, or leave it empty to keep it "
                           "for every plugin.",
    "shared_wait_row_unreadable": "The setting {row} is not a list of plugin names, so the plugin host started no "
                                  "plugin. What you can do: write it as a list of plugin names, or leave it empty to "
                                  "keep the shared wait for every plugin.",
    "shared_wait_not_installed": "The setting {row} names {ids}, which is not an installed plugin, so it changes "
                                 "nothing. What you can do: take that name out of {row}, or install the plugin.",
    "shared_wait_host_refuses": "The sandbox of the plugin host of {ids} refuses the shared wait, because the setting "
                                "{row} names {refused}.",
    "shared_wait_not_applying": "The setting {row} does not apply to {ids}: it runs inside the daemon's own process, "
                                "with no sandbox around it, so the sandbox refuses nothing for it, this wait included.",
    "shared_wait_refused": "This plugin's sandbox also refuses a wait call that sandboxed processes can use to signal "
                           "each other, because the setting {row} names this plugin.",
    "shared_wait_cost": "Waiting on threads inside this plugin may fail on free-threaded Python. On one test machine, "
                        "in a sandbox that refused that wait: {measured}. That is a measurement of those runs, not a "
                        "promise, and Python versions not named here were not tried.",
    "shared_wait_what_to_do": "What you can do: if this plugin needs threads on free-threaded Python, take it out of "
                              "the setting {row}; its sandbox then lets the wait through again and names it among what "
                              "the sandbox does not stop.",
    "workload_thread_join": "a thread started and joined",
    "workload_event_wait": "a wait on a threading.Event",
    "workload_queue_handover": "a hand-over through a queue.Queue",
    "workload_futures_pool": "a pool of threads (concurrent.futures) shut down",
    "workload_exit_with_thread": "the end of the plugin host while a thread still ran",
    "outcome_works": "worked",
    "outcome_ends": "ended the plugin host in {ended} of {runs} runs",
    "outcome_ends_every": "ended the plugin host in every run",
    "outcome_hangs": "did not finish",
    "outcome_raises": "raised {error}",
    "regular_file": "file",
    "block_device": "disk or other block device",
    "character_device": "terminal or other character device",
    "pipe": "pipe",
    "socket": "network or local connection",
    "folder": "folder",
    "link": "link",
    "other": "kernel object that is not a file (a queue of kernel calls, a timer, an event counter)",
    "what_to_do": "What you can do: run the plugin host on Linux 5.13 or newer with Landlock turned on (most "
                  "distributions turn it on; otherwise add landlock to the kernel's lsm= boot setting), outside "
                  "any container or security tool that changes what a process may do with files, and start it "
                  "again. If it is still refused, keep this message: it says what got through.",
}
# The first words a person reads beside proven say whose test it is: they open the first sentence there.
WORDS["limits_intro"] = WORDS["reported_by_host"] + " " + WORDS["limits_intro"]


def scopes_ok(scopes, abi) -> bool:
    """True when ``scopes`` matches the exact Landlock scopes required at ``abi``."""
    if type(abi) is not int or abi < wall._MIN_LANDLOCK_ABI:
        return False
    if type(scopes) is not list or not all(type(item) is str for item in scopes):
        return False
    if abi >= wall._SCOPE_ABI:
        return sorted(scopes) == wall.EXPECTED_SCOPES_ABI6
    return scopes == []


def expected_write_outcome(kind: str, abi) -> str:
    """The single write outcome showing this wall refused ``kind`` at Landlock ABI ``abi``.

    Landlock holds every kind except truncation below TRUNCATE_ABI, where the filter alone
    holds truncation. An ABI that is not a plain int reads as one that handles truncation.
    """
    if kind == "truncate" and type(abi) is int and abi < wall.TRUNCATE_ABI:
        return "refused_by_filter"
    return "refused_by_landlock"


def attribution_ok(record: dict) -> bool:
    """True when ``record``'s ``landlock_scopes`` and ``writes`` satisfy the rules for ``landlock_abi``."""
    if type(record) is not dict:
        return False
    abi = record.get("landlock_abi")
    if not wall.scopes_ok(record.get("landlock_scopes"), abi):
        return False
    writes = record.get("writes")
    if type(writes) is not dict or set(writes) != set(wall.WRITE_KINDS):
        return False
    return all(writes.get(kind) == wall.expected_write_outcome(kind, abi) for kind in wall.WRITE_KINDS)


def _futex_forms(operations) -> str:
    """The futex forms ``operations`` in words: the kernel's name, the wall clock where asked, and the number."""
    forms = []
    for operation in operations:
        name = wall._FUTEX_FORM_NAMES.get(operation & ~(wall._FUTEX_PRIVATE_FLAG | wall._FUTEX_CLOCK_REALTIME), "the futex form")
        clock = " with the wall clock" if operation & wall._FUTEX_CLOCK_REALTIME else ""
        forms.append(f"{name}{clock} (operation {operation})")
    return ", ".join(forms)


def _limits_of_proven(shared) -> dict:
    """The record's ``limits_of_proven``: every entry of ``LIMITS_OF_PROVEN`` with its reason, the shared wait only
    where the list in force lets one through (``shared``, its operations), named with its forms."""
    limits = {}
    for name, reason in wall.LIMITS_OF_PROVEN.items():
        if name == "shared_futex_wait":
            if shared:
                limits[name] = reason.format(forms=wall._futex_forms(shared))
        else:
            limits[name] = reason
    return limits


def what_proven_does_not_cover(record: dict) -> list:
    """The sentences a person reads beside the word proven: each limit the record names in ``limits_of_proven``, in
    plain words, and what they can do (an empty list where it names none). Every word comes from ``WORDS``; the record
    is read as data, so a limit this module does not know is named, never passed over."""
    limits = record.get("limits_of_proven")
    if not isinstance(limits, dict) or not limits:
        return []
    shared = record.get("shared_waits_allowed")
    operations = [operation for operation in shared if isinstance(operation, int) and not isinstance(operation, bool)
                  and 0 <= operation <= 0xFFFFFFFF] if isinstance(shared, list) else []
    lines = [wall.WORDS["limits_intro"]]
    for name in limits:
        if name == "shared_futex_wait":
            lines.append(wall.WORDS["limit_shared_futex_wait"].format(forms=wall._futex_forms(operations) or "a form not named"))
        elif name in wall.LIMITS_OF_PROVEN:
            lines.append(wall.WORDS["limit_" + name])
        else:
            lines.append(wall.WORDS["limit_unknown"].format(name=str(name)[:64]))
    lines.append(wall.WORDS["limits_what_to_do"])
    return lines


def shared_wait_for(plugin_ids, refused=(), installed=None, walled: bool = True) -> dict:
    """The choice of the shared wait for ONE host that carries ``plugin_ids``, from the value of the setting
    ``SHARED_WAIT_ROW`` (``refused``: the ids of the plugins set to refuse; empty, its shipped default, keeps the wait
    for every plugin). The host refuses if ANY plugin it carries is set to refuse, and says which (``refused_for``).
    ``installed`` (the ids of the installed plugins, None: not known) names each id of the setting that is no
    installed plugin (``not_installed``), with words that name the setting. ``walled`` False (a plugin that runs in
    the daemon's own process): the choice is ``not_applying``, never keep. ``words``: what a person reads.
    ``wall_choice_refused`` where the setting's value is not a list of names."""
    if isinstance(refused, str) or not isinstance(refused, (list, tuple)) or not all(
            isinstance(entry, str) and entry for entry in refused):
        raise wall.WallRefused("wall_choice_refused", wall.WORDS["shared_wait_row_unreadable"].format(row=wall.SHARED_WAIT_ROW))
    ids = [str(entry) for entry in plugin_ids]
    named = ", ".join(ids) or "no plugin"
    refused_for = sorted(set(ids) & set(refused))
    not_installed = [] if installed is None else sorted(set(refused) - set(installed))
    words = [wall.WORDS["shared_wait_not_installed"].format(row=wall.SHARED_WAIT_ROW, ids=entry[:64]) for entry in not_installed]
    if not walled:
        choice = "not_applying"
        words.append(wall.WORDS["shared_wait_not_applying"].format(row=wall.SHARED_WAIT_ROW, ids=named))
    elif refused_for:
        choice = "refuse"
        words.append(wall.WORDS["shared_wait_host_refuses"].format(row=wall.SHARED_WAIT_ROW, ids=named,
                                                              refused=", ".join(refused_for)))
    else:
        choice = wall.SHARED_WAIT_DEFAULT
    return {"choice": choice, "refused_for": refused_for if walled else [], "not_installed": not_installed,
            "words": words}


def _measured_words(table) -> str:
    """The measured cost of refusing the shared wait, one part per interpreter, each workload with its outcome."""
    parts = []
    for interpreter, outcomes in table.items():
        said = []
        for workload in wall.SHARED_WAIT_WORKLOADS:
            outcome = str(outcomes.get(workload, "not tried"))
            ended, _, runs = outcome[len("ends "):].partition("/")
            if outcome.startswith("raises "):
                done = wall.WORDS["outcome_raises"].format(error=outcome[len("raises "):][:64])
            elif outcome.startswith("ends ") and ended.isdigit() and runs.isdigit():
                done = wall.WORDS["outcome_ends"].format(ended=int(ended), runs=int(runs))
            elif outcome == "ends":
                done = wall.WORDS["outcome_ends_every"]
            else:
                done = wall.WORDS.get("outcome_" + outcome, outcome[:64])
            said.append(f"{wall.WORDS['workload_' + workload]} {done}")
        parts.append(f"under {wall._INTERPRETER_NAMES.get(interpreter, interpreter)}, " + ", ".join(said))
    return "; ".join(parts)


def _choice_of(record: dict):
    """The choice of the shared wait a record shows: refuse where the list in force is the shipped one (whose futex row
    lets the shared wait through) and the record names no shared wait, keep where it names one, None where the record
    cannot tell (a list that is not the shipped one, or no filter loaded)."""
    allow, shared = record.get("allow_list"), record.get("shared_waits_allowed")
    if not isinstance(allow, dict) or allow.get("shipped") is not True or not isinstance(shared, list):
        return None
    return "refuse" if not shared else "keep"


def what_the_choice_costs(record: dict) -> list:
    """The sentences a person reads where the record shows the shared wait refused (``_choice_of``; an empty list
    where it does not): that the sandbox refuses it and why, what that cost as measured
    (``SHARED_WAIT_REFUSE_MEASURED``), and what they can do. The record is read as data."""
    if wall._choice_of(record) != "refuse":
        return []
    return [wall.WORDS["shared_wait_refused"].format(row=wall.SHARED_WAIT_ROW),
            wall.WORDS["shared_wait_cost"].format(measured=wall._measured_words(wall.SHARED_WAIT_REFUSE_MEASURED)),
            wall.WORDS["shared_wait_what_to_do"].format(row=wall.SHARED_WAIT_ROW)]


def why_not_proven(record: dict) -> list:
    """The sentences a person reads when ``record`` is not proven, in order (an empty list when it is): that the
    plugin was not loaded, each check and each kind of write that did not hold, in plain words, and what they can
    do. Every word comes from ``WORDS``; the record is read as data, so a record of an older draft reads as not
    proven with its missing parts named."""
    if record.get("proven") is True:
        return []
    lines = [wall.WORDS["not_loaded"]]
    threads = record.get("threads")
    if "threads" in record and threads != 1:
        known = isinstance(threads, int) and not isinstance(threads, bool) and threads > 1
        lines.append(wall.WORDS["second_thread"].format(threads=threads) if known else wall.WORDS["threads_unknown"])
    if "descriptors_open_for_write" in record:
        held = record["descriptors_open_for_write"]
        if not isinstance(held, list):
            lines.append(wall.WORDS["descriptors_unknown"])
        else:
            for entry in held:
                kind = entry.get("kind") if isinstance(entry, dict) else None
                lines.append(wall.WORDS["descriptor_open"].format(
                    kind=wall.WORDS[kind] if kind in wall._DESCRIPTOR_KINDS.values() else wall.WORDS["regular_file"]))
    if "descriptors_counted_by" in record and record["descriptors_counted_by"] != "kernel_count":
        lines.append(wall.WORDS["descriptors_uncounted"])
    if record.get("descriptors_seen_by") == "scan_by_number":
        lines.append(wall.WORDS["no_wall_here"])
    if isinstance(record.get("descriptors_unaccounted"), list):
        for entry in record["descriptors_unaccounted"]:
            kind = entry.get("kind") if isinstance(entry, dict) else None
            known = kind in wall._FILE_KINDS.values() or kind == wall._OTHER_KIND
            lines.append(wall.WORDS["descriptor_after_wall"].format(kind=wall.WORDS[kind] if known else wall.WORDS[wall._OTHER_KIND]))
    elif ("descriptors_unaccounted" in record and record.get("descriptors_seen_by") != "scan_by_number"
          and isinstance(record.get("descriptors_open_for_write"), list)):
        lines.append(wall.WORDS["descriptors_unknown"])
    if ("descriptors_kept" in record and not isinstance(record["descriptors_kept"], list)
            and record.get("descriptors_seen_by") == "kernel_list_after_wall"):
        lines.append(wall.WORDS["keep_not_named"])
    if isinstance(record.get("descriptors_not_closed"), list):
        for entry in record["descriptors_not_closed"]:
            kind = entry.get("kind") if isinstance(entry, dict) else None
            known = kind in wall._FILE_KINDS.values() or kind == wall._OTHER_KIND
            lines.append(wall.WORDS["descriptor_not_closed"].format(kind=wall.WORDS[kind] if known else wall.WORDS[wall._OTHER_KIND]))
    if "held_objects" in record:
        held = record["held_objects"] if isinstance(record["held_objects"], dict) else {}
        reasons = record.get("held_objects_not_tried") if isinstance(record.get("held_objects_not_tried"), dict) else {}
        for kind in wall.HELD_KINDS:
            outcome = held.get(kind, "not_made")
            if outcome in wall._HELD_HELD or (outcome == "not_tried" and reasons.get(kind)):
                continue
            key = {"acted": "held_acted", "error": "error"}.get(outcome, "held_not_made")
            lines.append(wall.WORDS[key].format(what=wall.WORDS["held_" + kind]))
    if "memory_maps_open_for_write" in record:
        maps = record["memory_maps_open_for_write"]
        if not isinstance(maps, list):
            lines.append(wall.WORDS["maps_unknown"])
        else:
            lines.extend(wall.WORDS["map_open"] for _ in maps)
    allow = record.get("allow_list")
    if isinstance(allow, dict) and isinstance(allow.get("rows_not_shipped"), list) and allow["rows_not_shipped"]:
        calls = ", ".join(str(name)[:64] for name in allow["rows_not_shipped"])
        lines.append(wall.WORDS["list_widened"].format(calls=calls))
        if record.get("proven_over") == "widened_list":
            lines.append(wall.WORDS["proven_with_widened_list"].format(calls=calls))
    for check in wall.RECORD_CHECKS:
        if record.get(check) is not True:
            lines.append(wall.WORDS["not_refused"].format(what=wall.WORDS[check]))
    writes = record.get("writes") if isinstance(record.get("writes"), dict) else {}
    for kind in wall.WRITE_KINDS:
        outcome = writes.get(kind, "not_tried")
        if outcome not in wall._WRITE_REFUSED:
            key = outcome if outcome in ("let_through", "refused_elsewhere", "not_tried") else "error"
            lines.append(wall.WORDS[key].format(what=wall.WORDS[kind]))
    abi = record.get("landlock_abi")
    if not isinstance(abi, int) or isinstance(abi, bool) or abi < wall._MIN_LANDLOCK_ABI:
        lines.append(wall.WORDS["no_landlock"])
    if record.get("arch") not in wall._NR:
        lines.append(wall.WORDS["other_arch"].format(arch=str(record.get("arch") or "unknown")[:32]))
    if len(lines) == 1:  # every part held, yet not proven: a step of the wall failed
        lines.append(wall.WORDS["partial"])
    if record.get("proven_over") != "widened_list":  # over a widened list every part held: the list is the cause,
        lines.append(wall.WORDS["what_to_do"])           # and its own words say what to do
    return lines
