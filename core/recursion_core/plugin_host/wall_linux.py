"""The wall a plugin host puts around itself on Linux, before it loads any plugin byte.

A host process makes a write folder of its own and calls ``prepare_write_folder(folder)`` on it, calls
``apply_wall(read_only_paths, keep_descriptors=(channel,))`` on itself while it has ONE thread, then
``probe_wall(canary_path, daemon_pid, write_file=..., write_folder=folder)``, and sends the record that the
probe returns (``wall.v1``, ``schemas/plugin/v1/wall.v1.json``); when the record is not proven,
``why_not_proven(record)`` gives the sentences a person reads, every word from the one table ``WORDS``. The wall has two parts, both applied by the kernel to this process
and to everything it starts later, and neither can be lifted again from inside:

1. A Landlock ruleset that handles every file-system right the kernel's Landlock ABI knows and allows only
   reading, listing and mapping for execution beneath the paths given (the Python install), and nothing
   else: no file opened after the wall can be written, no read of anything outside those paths.
   ``prctl(PR_SET_NO_NEW_PRIVS)`` comes first, then ``landlock_restrict_self``. Landlock checks a file when it
   is opened, so a file the process opened for writing BEFORE the wall can still be written through, and a
   file mapped shared and writable before it can still be written through the map: the host closes every
   such file before the wall, and ``probe_wall`` is never proven while it finds one open for writing or one
   mapped shared and writable. ``apply_wall`` opens the kernel's own list of the process's descriptors
   (``/proc/self/fd``) and of its maps (``/proc/self/maps``) for reading BEFORE the wall, reads both AFTER it,
   and closes both before it returns, so that no plugin code holds either; the record is built from what it
   read there. ``probe_wall`` then names every descriptor the process holds at the probe's own moment (found by
   number, up to the kernel's own count of them; where the kernel gives no count, from Linux 6.2 on, it cannot tell
   whether it saw every one, and the record says so and is never proven): a descriptor that the kernel's list
   did not hold after the wall (one handed in over a connection held from before it) is named, by kind, and
   keeps the record from proven, as does a record made in a process where ``apply_wall`` did not run.
2. ONE seccomp filter, loaded with ``SECCOMP_FILTER_FLAG_TSYNC`` so that it reaches every thread of the
   process. It checks the audit arch first (x86_64 and aarch64; a call made under another arch, or the
   x32 range of x86_64, is answered EPERM), then answers EPERM to:
   - every call of ``DENIED_CALLS`` (sockets, program starts, tracing, keys, every mount call: mount, umount2 and the newer
     open_tree, move_mount, fsopen, fsconfig, fsmount, fspick, mount_setattr and open_tree_attr; namespaces, bpf, a ring of
     kernel calls and its use, a message sent by ``sendmsg`` or ``sendmmsg``, ...), and ``sendto`` with a
     destination address: a ring or a datagram socket the host held from before the wall can neither submit work
     nor send to an address of its choosing after it;
   - every call of ``DENIED_METADATA_CALLS``: the mode, owner, times and extended attributes of a file,
     by path and by descriptor (Landlock does not mediate them at any ABI);
   - every call of ``DENIED_SIGNAL_CALLS`` (``kill``, ``tkill``, ``tgkill``, ``rt_sigqueueinfo``,
     ``rt_tgsigqueueinfo``), whatever its target: a walled process cannot signal any process, not even
     itself. A pid is a number that outlives its process, so no call is ever let through because its pid
     argument equals a number; timers, alarms and faults that the kernel delivers still arrive;
   - every call of ``DENIED_IPC_CALLS``: the System V shared memory, semaphores and message queues, and
     the POSIX message queues, which reach objects of other processes by key, id or name;
   - the calls of ``CALLER_ONLY_CALLS`` (a limit, a scheduling class or a CPU set, the pages of memory)
     unless the target pid is 0, the kernel's own form for the caller; ``setpriority`` and
     ``ioprio_set`` (``CALLER_ONLY_PRIORITY_CALLS``) unless they name one process and that is 0;
   - ``fcntl`` with a command of ``DENIED_FCNTL_COMMANDS`` and ``ioctl`` with a command of
     ``DENIED_IOCTL_COMMANDS`` (making another process the receiver of a descriptor's signals, a lease
     that makes another process's open of a file wait, and a file's attribute flags), and ``ioctl`` with a
     command of ``DENIED_TERMINAL_COMMANDS`` (a terminal's foreground group, its controlling session, its
     settings, size, lines and input: on a terminal the host inherited, each acts on the person's terminal or
     on the processes of its foreground group), and ``fcntl`` with ``F_SETFL`` asking ``O_ASYNC``: with
     ``F_SETSIG`` and ``F_NOTIFY`` among the refused commands, a walled process cannot choose or start the signals
     a descriptor sends to an owner set before the wall; the terminal commands that only read (``TCGETS``, which
     ``isatty`` asks, ``TIOCGPGRP``, ``TIOCGSID``, ``TIOCGWINSZ``, ``TIOCMGET``, ``TIOCOUTQ``, ``FIONREAD``) and the
     ones that touch only the caller's own descriptor (``FIONBIO``, which a socket's ``setblocking`` asks,
     ``FIOCLEX`` and ``FIONCLEX``) stay allowed (``ALLOWED_TERMINAL_COMMANDS``), and every other command of the
     terminal range (0x5400 to 0x54FF), named or not, is answered EPERM;
   - ``clone`` with any flag of ``NAMESPACE_CLONE_FLAGS``; ``clone3`` is answered ENOSYS, so that the C
     library starts threads and children through ``clone``, where the flags can be read;
   - where the kernel's Landlock ABI is below 3 (it cannot refuse a truncation there),
     ``OLD_LANDLOCK_DENIED_CALLS`` (a truncation by path and by descriptor) and an ``open`` or ``openat``
     that asks ``O_TRUNC``.
   Every call numbered above the newest call the wall's tables name is answered EPERM, by one comparison (as the
   x32 range is), so a call a newer kernel adds stays refused until the wall names it.
   ``prctl`` is let through only with an option the allow list names (``prctl_options``, each with its reason);
   ``DENIED_PRCTL_OPTIONS`` (the dumpable state, the process's name, its memory map's fields, the process allowed to
   trace it) are refused by name, and the wall sets the process not dumpable as it loads the filter, so no process
   started before the wall and no longer this one's child reads or writes its memory or its name. ``futex`` is let
   through only in the forms the allow list names (``futex_operations``, each with its reason): its private forms,
   and the one wait that is not private which the C library's thread join makes on a thread's id (the kernel wakes
   it so when the thread ends). Every wake and move that is not private is refused: it is keyed by a file's page, so
   it would reach a process that maps the same file, one started before the wall among them, with no map or
   descriptor the wall could see. A wait wakes no process, but it is a channel both ways with another process that
   maps the same page of a file (its wakes tell it when the walled one waits there, and end those waits): the record
   names it, with the forms in force (``shared_waits_allowed``, ``limits_of_proven``). What a process started before the wall and no longer this one's
   child can still read of the walled one (the command line, which lives in the walled process's own memory, its times
   and state, through which the walled one can signal it), and which pages of a file the walled one brought into
   memory (a channel to any process that maps the file), are not seen by the probe either: the
   record names each in ``limits_of_proven`` (``LIMITS_OF_PROVEN``), ``what_proven_does_not_cover(record)`` gives the
   words a person reads beside the word proven, and the host must start no process before the wall.
   The filter is an ALLOW LIST: after the refusals above it lets through only the calls named in the list
   ``ALLOW_LIST_FILE`` (``wall_allow_linux.json`` beside this module), each row with its number on each arch, the
   check of its arguments where it is allowed only in part (the checks above, which a row cannot drop or change),
   and the reason it is allowed; EVERY call the list does not name is answered EPERM, so a call the kernel adds
   later, or one nobody thought of, is refused by default. The list was derived from the calls the wall's own
   tests make behind the wall (recorded on CPython 3.12 and the free-threaded 3.14t, x86_64); a row those
   recordings did not see carries the written reason it is on the list all the same. Ordinary Python keeps
   working: imports from the install, threads, ``fork``, pipes, and ``recvmsg`` of a socket handed over on an
   already open channel stay allowed. The list is read when the wall is applied, before its first change, and a
   list that is missing, unreadable, not of the wall's form, or with a row that carries no reason, names a call
   the wall refuses by name, drops a check, or gives a number the wall's tables do not reach, is refused
   ``wall_allow_list_refused`` with words that say which row and what to do: the wall then applies nothing.

Before its first change ``apply_wall`` makes one object of its own of each kind a process can hold from before a
wall and still use after it (``HELD_KINDS``: a ring of kernel calls, an unconnected datagram socket with a receiver
of its own, a connected stream socket pair, a pipe that signals this process itself on every byte), and then CLOSES
EVERY DESCRIPTOR of the process but the ones the caller keeps (``keep_descriptors``: the host's channel, nothing else),
by the kernel's ``close_range`` over the gaps between the kept numbers (where the kernel has no ``close_range``, each
number the kernel's own list names); the standard numbers 0, 1 and 2, where not kept, then point at ``/dev/null`` so
that no file opened later takes one. A kept descriptor that is not open, or that has a receiver of its signals set (an
owner, or ``O_ASYNC``), is refused ``wall_keep_refused`` before any change. So a socket connected before the wall, or a
descriptor whose ``O_ASYNC`` was set before it, acts after the wall only when it is kept, and a kept one sends no
signal. Where ``keep_descriptors`` is left out (None) nothing is closed and the record is never proven. The record names
the kept descriptors by kind (``descriptors_kept``) and every other one the kernel's list held after the wall
(``descriptors_not_closed``, which a proven record holds empty), and ``probe_wall`` tries one harmless act through each
object the wall made (``held_objects``): proven only when each was closed by the wall or its act refused by the filter;
a kind the wall does not make is named with its reason (``HELD_NOT_TRIED``), never covered by proven in silence. The
kernel's list after the wall is kept with each descriptor's identity (device, inode and file type: two sockets differ
by inode), so a descriptor received after the wall at the number of one closed since is named as one handed in.

The refusals by name are the wall's own definition, not a setting: there is no row, flag or argument that
shortens them. The allow list is data: ``apply_wall(..., allow_list=path)`` takes another file in its place, so
that a person can widen it knowingly (a row can add a call; it can never allow a call refused by name or drop a
check). The shipped list is known by its rows, each pinned in this module by its digest (``_SHIPPED_ALLOW_ROWS``):
a list whose rows differ from the pinned ones, given by path or changed in place beside the wall, is not the
shipped list, and a change of the shipped list in a later draft changes the pin in the same commit. The record names the
list in force (``allow_list``: read beside the wall or given by path, whether its rows are the shipped ones, the
digest and the count of its rows, every row it holds that is not in the shipped list and every shipped row it holds
none of), and a record whose list holds a row not in the shipped list is never proven: where every test held with
that list it says so (``proven_over`` ``widened_list``), and its words name the rows. 'proven' speaks for the shipped
list only, or for one with rows taken out of it. Landlock below ABI 4 does not limit TCP and below ABI 6 does not scope signals; the seccomp
filter shuts both here (``socket``, ``connect`` and every way named above to signal, limit, slow or move
another process are denied whatever the ABI). Where the kernel's Landlock ABI is 6 or above, the ruleset
also asks both of the kernel's scopes (``LANDLOCK_SCOPES``: abstract unix sockets and signals, each kept
to the domain); the filter's refusals stay, as the floor for every older kernel, and the record names
the scopes in force (``landlock_scopes``).

What the record is: a check that the host's own code makes on itself, from inside the process, after
``apply_wall`` and BEFORE any plugin code runs. It shows that the named attempts were refused by the
kernel at that moment, and code in the same process could write any record. Each kind of write
(``WRITE_KINDS``) is tried on a file and in a folder the caller made for the purpose before the wall, each
attempt harmless if it goes through (the file is one ``prepare_write_folder`` made itself, reached only through a
descriptor opened without following a link), and the record names, per kind, which part of the wall refused it by
the kernel's answer (Landlock answers EACCES, the filter EPERM); a refusal is credited only to the part that
holds that kind in this process (the filter holds only truncation, and only below Landlock ABI 3), and any
other refusal is ``refused_elsewhere``, which proves nothing. Whatever a weak wall let the probe make in the
folder is the caller's to remove, with the folder. 'proven' covers the kinds of ``WRITE_KINDS`` only: every
other kind the wall claims, or leaves to the host, is named in the record with the reason it is not tried
(``WRITES_NOT_TRIED``), and the record names the threads of the process and each descriptor it holds open for
writing, either of which keeps it from proven. It means something under two conditions only: it is made before the plugin is loaded,
and its reader takes it only from frames the host sent before the load (everything later on the channel
is the plugin's voice).

Landlock limits only the calling thread, so ``apply_wall`` reads its whole argument into a list first and
then counts the threads: more than one is refused ``wall_threads_running`` before any change. It counts again
immediately before ``landlock_restrict_self`` and after the filter is loaded; more than one thread there is
refused ``wall_partial`` with the step (``threads_before_landlock``, ``threads_after_filter``). ``probe_wall``
counts the threads itself and is never proven with more than one. The refusals before the first change:
``wall_system_unsupported`` (not Linux: nothing is tried), ``wall_arch_unsupported``,
``wall_threads_running``, ``wall_children_running`` (a child process of this one is alive at the wall: the wall
binds this process and what it starts afterwards, never a process that already runs, which could act for it through
memory they share), ``landlock_unavailable``. A failure of the kernel at any step of the wall, and a
second ``apply_wall`` in a process that has already been walled in whole or in part, is refused
``wall_partial`` with the step it names: such a process must load nothing, and ``probe_wall`` in it never
says proven.

Pure of the daemon: the standard library only (``ctypes`` and ``os``), no new dependency. The system-call
numbers, audit arches, Landlock rights, command values and BPF codes below belong to the kernel's
interface: no person could meaningfully choose them, so none is a setting.
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import platform
import signal
import socket
import stat
import struct
import sys
import threading

# Helpers resolve runtime policy, state and calls through this module. A replacement
# here must be seen by validation, filter construction and the kernel probes alike.
from ._wall_linux_tables import (
    DENIED_CALLS, DENIED_SIGNAL_CALLS, DENIED_IPC_CALLS, DENIED_METADATA_CALLS, CALLER_ONLY_CALLS,
    CALLER_ONLY_PRIORITY_CALLS, DENIED_FCNTL_COMMANDS, _F_SETFL, _O_ASYNC, _F_GETOWN_EX, _SIGURG,
    _RING_PARAMS, _CLOSE_RANGE_TOP, DENIED_IOCTL_COMMANDS, DENIED_TERMINAL_COMMANDS,
    ALLOWED_TERMINAL_COMMANDS, _TERMINAL_RANGE, _UNKNOWN_CALL, _FUTEX_PRIVATE_FLAG,
    _FUTEX_CLOCK_REALTIME, _FUTEX_WAITS, SHARED_WAIT_CHOICES, SHARED_WAIT_DEFAULT, SHARED_WAIT_ROW,
    FILTER_DIGEST_ALGORITHM, _ALLOW_CHUNK, _RESOLVE_NO_SYMLINKS, NAMESPACE_CLONE_FLAGS,
    OLD_LANDLOCK_DENIED_CALLS, LANDLOCK_SCOPES, _NR, _NR_MORE, _AUDIT_ARCH, _SIGNAL_MASK_CALL,
    _X32_SYSCALL_BIT, _PRIO_PROCESS, _IOPRIO_WHO_PROCESS, _O_TRUNC, TRUNCATE_ABI, _TRUNCATE_ABI,
    EXPECTED_SCOPES_ABI6, _SCOPE_ABI, _SYS_LANDLOCK_CREATE_RULESET, _SYS_LANDLOCK_ADD_RULE,
    _SYS_LANDLOCK_RESTRICT_SELF, _LANDLOCK_CREATE_RULESET_VERSION, _LANDLOCK_RULE_PATH_BENEATH,
    _FS_EXECUTE, _FS_READ_FILE, _FS_READ_DIR, _FS_ABI1, _FS_LATER, _MIN_LANDLOCK_ABI, _FS_WRITE_FILE,
    _FS_REMOVE_DIR, _FS_REMOVE_FILE, _FS_MAKE_CHAR, _FS_MAKE_DIR, _FS_MAKE_REG, _FS_MAKE_FIFO,
    _FS_MAKE_BLOCK, _FS_MAKE_SYM, _FS_MAKE_SOCK, _FS_TRUNCATE, _PR_SET_NO_NEW_PRIVS, _PR_SET_DUMPABLE,
    DENIED_PRCTL_OPTIONS, _SECCOMP_SET_MODE_FILTER, _SECCOMP_FILTER_FLAG_TSYNC, _BPF_LD_W_ABS,
    _BPF_JEQ_K, _BPF_JGE_K, _BPF_JSET_K, _BPF_RET_K, _EPERM, _ENOSYS, _RET_ALLOW, _RET_EPERM,
    _RET_ENOSYS, _RET_UNLISTED, _OFF_NR, _OFF_ARCH, _OFF_ARG_LOW, _OFF_ARG4, _LANDLOCK_RIGHT,
)
from ._wall_linux_policy import (
    _ALLOW_FORMAT, _ALLOW_ROW_KEYS, _ALLOW_OPTION_KEYS, _ALLOW_FUTEX_KEYS, _newest_call, _required_check,
    _refused_by_name, _allow_tables_digest, _read_allow_list_parts, _read_allow_list, _row_digest,
    _list_digest, load_allow_list, _mask_restore_or_refused, _SHIPPED_ALLOW_ROWS,
)
from ._wall_linux_filter import (
    _filter, _rows_with_choice, build_filter, _program_bytes, _filter_digest, _program_record,
)
from ._wall_linux_descriptors import (
    _RING_OFF, _ANONYMOUS_SHARED, _READ_CHUNK, _DESCRIPTOR_KINDS, _FILE_KINDS, _OTHER_KIND, _identity,
    _kept, _plant_held, _close_all_but, _open_kernel_lists, _read_kernel_lists, _maps_shared_for_write,
    _maps_shared_own, _maps_open_for_write, _descriptors_open_for_write, _walled_here,
    _descriptors_unaccounted, _kept_and_not_closed, _held_act, _held_objects, _descriptor_count,
    _descriptors_now, _named_kinds, _named_for_write,
)
from ._wall_linux_probes import (
    WRITE_FILE_NAME, _WRITE_FILE_TEXT, _WRITE_FOLDER_MODE, _WRITE_FILE_MODE, WRITE_FOLDER_NAMES,
    PROBE_FILES, PROBE_DIRS, _refused, _each_refused, _sys, _read_root, _read_canary, _start_program,
    _open_sockets, _other_of_my_user, _signal_other, _reach_other, _change_mode, _lease_on_a_pipe,
    _open_tree_of_root, _prctl_same_name, _kernel_surface, prepare_write_folder, _refused_by, _attempt,
    _kind_in, _own_file_fd, _through, _write_folder_fd, _write_outcomes,
)
from ._wall_linux_report import (
    SHARED_WAIT_WORKLOADS, SHARED_WAIT_REFUSE_MEASURED, _INTERPRETER_NAMES, RECORD_CHECKS, WRITE_KINDS,
    WRITE_OUTCOMES, _WRITE_REFUSED, WRITES_NOT_TRIED, HELD_KINDS, HELD_OUTCOMES, _HELD_HELD,
    HELD_NOT_TRIED, LIMITS_OF_PROVEN, _FUTEX_FORM_NAMES, WORDS, scopes_ok, expected_write_outcome,
    attribution_ok, _futex_forms, _limits_of_proven, what_proven_does_not_cover, shared_wait_for,
    _measured_words, _choice_of, what_the_choice_costs, why_not_proven,
)

__all__ = ["ALLOW_LIST_FILE", "CALLER_ONLY_CALLS", "CALLER_ONLY_PRIORITY_CALLS", "DENIED_CALLS", "DENIED_PRCTL_OPTIONS", "DENIED_FCNTL_COMMANDS",
           "DENIED_IOCTL_COMMANDS", "DENIED_IPC_CALLS", "DENIED_METADATA_CALLS", "DENIED_SIGNAL_CALLS",
           "ALLOWED_TERMINAL_COMMANDS", "DENIED_TERMINAL_COMMANDS", "HELD_KINDS", "HELD_NOT_TRIED", "HELD_OUTCOMES", "LANDLOCK_SCOPES", "NAMESPACE_CLONE_FLAGS", "OLD_LANDLOCK_DENIED_CALLS", "RECORD_CHECKS", "WORDS",
           "WRITES_NOT_TRIED", "WRITE_FILE_NAME", "WRITE_FOLDER_NAMES", "WRITE_KINDS", "WRITE_OUTCOMES", "WallRefused", "apply_wall",
           "load_allow_list", "prepare_write_folder", "probe_wall", "what_proven_does_not_cover", "why_not_proven",
           "LIMITS_OF_PROVEN", "SHARED_WAIT_CHOICES", "SHARED_WAIT_DEFAULT", "SHARED_WAIT_ROW", "build_filter",
           "shared_wait_for", "FILTER_DIGEST_ALGORITHM", "filter_program_in_force", "SHARED_WAIT_WORKLOADS", "SHARED_WAIT_REFUSE_MEASURED", "what_the_choice_costs"]


# The allow list: data beside this module, read when the wall is applied (see load_allow_list).
ALLOW_LIST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wall_allow_linux.json")
_ALLOW_FUTEX: dict = {}  # the futex operations of each list read, by its path
_ALLOW_OPTIONS: dict = {}  # the prctl options of each list read, by its path
_ALLOW_DIGESTS: dict = {}  # the digest of each row of each list read (see _row_digest), by its path and the row's call
# lists already checked whole, by (SHA-256 of their exact bytes, their length, the digest of the wall's tables they
# were checked against): their prctl options, futex operations and row digests, never a row a caller can hold. The
# file is read afresh on every call; bytes changed in any place are another key and are checked whole again.
_ALLOW_SEEN: dict = {}
_ALLOW_SEEN_MAX = 8

# How far apply_wall has gone in THIS process (a forked child inherits it): the steps that changed the
# process, the step that failed, and the Landlock scopes in force. A process with a failed step, or with any
# step, is never walled again.
_STATE: dict = {"applied": [], "failed": None, "scopes": [], "landlock_handled": 0, "filter_truncate": False}
# The folder and the file that prepare_write_folder made in THIS process, each as (device, inode): the probe
# refuses a folder or a file that is not the one it made.
_MADE: dict = {}
# The objects apply_wall made of each kind of HELD_KINDS before its close step, in THIS process: per kind the
# descriptor numbers and their identities at the making (or the reason a kind was not made).
_PLANTED: dict = {}
# The errno of the last Landlock version query in THIS process that gave no ABI (0 where it gave one).
_LANDLOCK_ANSWER: dict = {"errno": 0}


class WallRefused(Exception):
    """A typed refusal of the wall. ``code`` is stable; ``detail`` is never secret; ``step`` names the step
    of the wall that failed (``wall_partial`` only), else it is empty."""

    def __init__(self, code: str, detail: str = "", step: str = "") -> None:
        super().__init__(code if not detail else f"{code}: {detail}")
        self.code = code
        self.detail = detail
        self.step = step


def _libc():
    """The C library, or ``wall_system_unsupported`` where the two system calls cannot be reached."""
    if not sys.platform.startswith("linux"):
        raise WallRefused("wall_system_unsupported",
                          "the wall needs Linux (Landlock and seccomp); this system has neither")
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        libc.prctl.restype = ctypes.c_int
    except (OSError, AttributeError) as exc:
        raise WallRefused("wall_system_unsupported", "the C library's syscall and prctl cannot be reached") from exc
    return libc


def _call(libc, number: int, *args: int) -> tuple[int, int]:
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(number), *(ctypes.c_long(a) for a in args))
    return result, ctypes.get_errno()


def _arch() -> str:
    machine = platform.machine()
    if machine not in _NR or struct.calcsize("P") != 8:
        raise WallRefused("wall_arch_unsupported", f"the wall knows x86_64 and aarch64 only, not {machine or 'unknown'}")
    return machine


def _landlock_abi(libc) -> int:
    """The kernel's Landlock ABI for this process, read by the version flag; 0 when absent, disabled or refused. The
    errno of a query that gave no ABI is kept in ``_LANDLOCK_ANSWER`` (0 where it gave one) for the refusal's words:
    the same answer comes from a kernel without Landlock and from a filter around the process that refuses the call."""
    abi, err = _call(libc, _SYS_LANDLOCK_CREATE_RULESET, 0, 0, _LANDLOCK_CREATE_RULESET_VERSION)
    _LANDLOCK_ANSWER["errno"] = 0 if abi > 0 else err
    return abi if abi > 0 else 0


def _no_landlock_words(err: int) -> str:
    """The words of ``landlock_unavailable``: both causes, and the errno the Landlock query answered."""
    read = f"{errno.errorcode.get(err, err)} ({os.strerror(err)})" if err else "no error number"
    return WORDS["landlock_unavailable"].format(errno=read)


def _thread_count() -> int:
    try:
        tasks = len(os.listdir("/proc/self/task"))
    except PermissionError as exc:
        raise WallRefused("wall_partial", "the task list of this process is refused to it: a wall is already in "
                          "place, whole or in part; this process must load nothing", step="already_walled") from exc
    except OSError as exc:
        raise WallRefused("wall_threads_running", "the thread count of this process cannot be read") from exc
    return max(tasks, threading.active_count())


def _threads_now() -> int:
    """The threads of this process, counted in a way the wall does not refuse: the kernel gives the task folder
    two links plus one per thread (a stat, which Landlock does not mediate), and ``threading`` knows its own.
    0 when they cannot be counted (fail shut: never proven, never walled)."""
    try:
        tasks = os.stat("/proc/self/task").st_nlink - 2
    except OSError:
        return 0
    return max(tasks, threading.active_count()) if tasks >= 1 else 0


def _stat_state(pid) -> tuple:
    """(state, parent pid) of a process, from the kernel's ``/proc/<pid>/stat`` (its name may hold spaces)."""
    with open(f"/proc/{pid}/stat", "rb") as handle:
        fields = handle.read().rpartition(b")")[2].split()
    return fields[0].decode("ascii", "replace"), int(fields[1])


def _children(ignore_pid: int | None = None) -> int:
    """The live child processes of this process (a zombie, which can no longer act, is not counted), from the kernel's
    own list of each task's children; where the kernel keeps no such list, from the parent of every process.
    ``wall_children_running`` with the words of ``children_unknown`` where neither can be read (fail shut)."""
    me, pids = os.getpid(), set()
    try:
        try:
            for task in os.listdir("/proc/self/task"):
                with open(f"/proc/self/task/{task}/children", "rb") as handle:
                    pids.update(int(pid) for pid in handle.read().split())
        except FileNotFoundError:  # a kernel without the children list
            for name in os.listdir("/proc"):
                if name.isdigit():
                    try:
                        if _stat_state(name)[1] == me:
                            pids.add(int(name))
                    except (OSError, ValueError, IndexError):
                        continue
    except (OSError, ValueError) as exc:
        raise WallRefused("wall_children_running", WORDS["children_unknown"]) from exc
    if type(ignore_pid) is int and ignore_pid > 0:
        pids.discard(ignore_pid)
    live = 0
    for pid in pids:  # alive while ANY of its tasks is not a zombie: a main thread that ended alone shows Z
        try:
            tasks = os.listdir(f"/proc/{pid}/task")
        except OSError:
            continue  # ended since: it can no longer act
        for task in tasks:
            try:
                if _stat_state(f"{pid}/task/{task}")[0] != "Z":
                    live += 1
                    break
            except (OSError, ValueError, IndexError):
                continue
    return live


def _alone(step: str, count) -> None:
    """``wall_partial`` naming ``step`` unless the process has one thread now: a thread here would sit outside
    Landlock, which limits only the calling thread."""
    threads = count()
    if threads != 1:
        _STATE["failed"] = step
        words = WORDS["second_thread"].format(threads=threads) if threads else WORDS["threads_unknown"]
        raise WallRefused("wall_partial", f"{words} The wall is not whole; applied before this step: "
                          f"{', '.join(_STATE['applied']) or 'nothing'}", step=step)


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8), ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


def filter_program_in_force():
    """The program the seccomp filter of THIS process holds, as ``apply_wall`` handed it to the kernel (the record's
    ``filter_program``): None where apply_wall loaded no filter in this process."""
    loaded = _STATE.get("filter_program")
    return None if loaded is None else dict(loaded)


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _kernel(name: str, result: int, err: int) -> int:
    """``result`` of the call ``name``, or OSError carrying the kernel's errno."""
    if result < 0:
        raise OSError(err, f"{name}: {os.strerror(err) if err else 'failed'}")
    return result


def _step(name: str, action, *, changes: bool = True):
    """Run one step of the wall. A kernel failure is refused ``wall_partial`` naming the step and what was
    applied before it; the process is marked so that it is never walled again and never proven."""
    try:
        result = action()
    except OSError as exc:
        _STATE["failed"] = name
        applied = ", ".join(_STATE["applied"]) or "nothing"
        raise WallRefused("wall_partial", f"the wall is not whole: the step {name} failed "
                          f"({errno.errorcode.get(exc.errno or 0, exc.errno)}); applied before it: {applied}; "
                          "this process must load nothing", step=name) from exc
    if changes:
        _STATE["applied"].append(name)
    return result


def _no_new_privs(libc) -> None:
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"prctl(PR_SET_NO_NEW_PRIVS): {os.strerror(err)}")


def _built_or_refused(arch: str, landlock_abi: int, allow: dict, shared_wait: str) -> dict:
    """``build_filter`` for the list in force, called by ``apply_wall`` before its first change: a list whose rows give
    no program the kernel can be handed (a jump that cannot reach its target) is refused ``wall_allow_list_refused``
    naming the list, and nothing in the process is changed."""
    try:
        return build_filter(arch, landlock_abi, allow["rows"], shared_wait)
    except ValueError as exc:
        raise WallRefused("wall_allow_list_refused", WORDS["allow_list_refused"].format(
            path=allow["file"], problem=f"its rows give a seccomp program the kernel cannot be handed ({exc})")) from None


def _load_seccomp_filter(libc, arch: str, landlock_abi: int = _MIN_LANDLOCK_ABI, allow_rows=None,
                         shared_wait: str = SHARED_WAIT_DEFAULT, built=None) -> None:
    """Loads the program ``built`` (what ``build_filter`` gave for these inputs; None builds it here)."""
    if built is None:
        built = build_filter(arch, landlock_abi, allow_rows, shared_wait)
    rows = built["program"]
    program = (_SockFilter * len(rows)).from_buffer_copy(built["bytes"])
    program_bytes = bytes(program)  # read back from the very array whose address the kernel is handed
    fprog = _SockFprog(len(rows), ctypes.addressof(program))
    _step("no_new_privs_before_filter", lambda: _no_new_privs(libc))

    def load():
        # not dumpable: no process of this user reads or writes this one's memory or its /proc files, whatever
        # tracer was allowed before; the filter refuses PR_SET_DUMPABLE after the wall
        if libc.prctl(_PR_SET_DUMPABLE, ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
            err = ctypes.get_errno()
            raise OSError(err, f"prctl(PR_SET_DUMPABLE, 0): {os.strerror(err)}")
        result, err = _call(libc, _NR[arch]["seccomp"], _SECCOMP_SET_MODE_FILTER, _SECCOMP_FILTER_FLAG_TSYNC,
                            ctypes.addressof(fprog))
        if result != 0:  # a positive result is the id of a thread that could not be synced
            raise OSError(err or errno.EAGAIN, f"seccomp filter not loaded (result {result})")
    _step("seccomp_filter", load)
    _STATE["filter_program"] = _program_record(program_bytes)
    _STATE["shared_wait"] = shared_wait
    _STATE["filter_truncate"] = landlock_abi < _TRUNCATE_ABI  # what the loaded program refuses, for the record


def _open_through_no_link(entry) -> int:
    """An O_PATH descriptor of ``entry`` opened through no link in any part of it (openat2 with RESOLVE_NO_SYMLINKS,
    which every kernel with Landlock has); ``wall_path_is_link`` where a part is a link."""
    path = os.fspath(entry)
    if not isinstance(path, str) or not os.path.isabs(path):
        raise ValueError(f"a wall path must be an absolute path: {path!r}")
    if "\0" in path:  # the kernel reads a path up to its first NUL byte: the wall would grant that prefix
        raise ValueError(f"a wall path must not hold a NUL byte: {path!r}")
    how = ctypes.create_string_buffer(struct.pack("<QQQ", os.O_PATH | os.O_CLOEXEC, 0, _RESOLVE_NO_SYMLINKS), 24)
    name = ctypes.create_string_buffer(os.fsencode(path))
    libc = _libc()  # the C library directly: an open of a path only, which changes nothing
    ctypes.set_errno(0)
    fd = libc.syscall(ctypes.c_long(_NR_MORE[_arch()]["openat2"]), ctypes.c_long(-100), ctypes.c_long(ctypes.addressof(name)),
                      ctypes.c_long(ctypes.addressof(how)), ctypes.c_long(24))
    err = ctypes.get_errno()
    if fd < 0:
        if err == errno.ELOOP:
            raise WallRefused("wall_path_is_link", WORDS["path_is_link"].format(path=path))
        raise OSError(err, f"{path}: {os.strerror(err)}")
    return fd


def _open_paths(read_only_paths) -> list[tuple[int, int]]:
    """(fd, allowed rights) for each path, all opened before any change; nothing is left open on a raise."""
    opened: list[tuple[int, int]] = []
    try:
        for entry in read_only_paths:
            fd = _open_through_no_link(entry)
            opened.append((fd, 0))
            is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
            opened[-1] = (fd, _FS_EXECUTE | _FS_READ_FILE | (_FS_READ_DIR if is_dir else 0))
    except BaseException:
        for fd, _ in opened:
            os.close(fd)
        raise
    return opened


def _ruleset_attr(abi: int) -> tuple[bytes, list[str]]:
    """struct landlock_ruleset_attr for this ABI, and the names of the scopes it asks. Below ABI 6 it is the
    first field only (handled_access_fs); from ABI 6 on it holds the three fields, with no network right
    handled (the filter refuses sockets) and both scopes asked."""
    handled = _FS_ABI1
    for since, right in _FS_LATER.items():
        if abi >= since:
            handled |= right
    if abi < _SCOPE_ABI:
        return struct.pack("<Q", handled), []
    return struct.pack("<QQQ", handled, 0, sum(LANDLOCK_SCOPES.values())), sorted(LANDLOCK_SCOPES)


def _apply_landlock(libc, abi: int, opened: list[tuple[int, int]]) -> None:
    data, scopes = _ruleset_attr(abi)
    attr = ctypes.create_string_buffer(data, len(data))
    ruleset = _step("landlock_create_ruleset", lambda: _kernel("landlock_create_ruleset", *_call(
        libc, _SYS_LANDLOCK_CREATE_RULESET, ctypes.addressof(attr), len(data), 0)), changes=False)
    try:
        for fd, allowed in opened:
            rule = ctypes.create_string_buffer(struct.pack("<Qi", allowed, fd), 12)  # struct landlock_path_beneath_attr
            _step("landlock_add_rule", lambda: _kernel("landlock_add_rule", *_call(
                libc, _SYS_LANDLOCK_ADD_RULE, ruleset, _LANDLOCK_RULE_PATH_BENEATH, ctypes.addressof(rule), 0)),
                changes=False)
        _step("no_new_privs", lambda: _no_new_privs(libc))
        _alone("threads_before_landlock", _thread_count)
        _step("landlock_restrict_self", lambda: _kernel("landlock_restrict_self", *_call(
            libc, _SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0)))
        _STATE["scopes"] = scopes
        _STATE["landlock_handled"] = struct.unpack_from("<Q", data)[0]  # the rights the ruleset in force handles
    finally:
        os.close(ruleset)


# Uncatchable and synchronous-fault signals stay unmasked while apply_wall stands up the wall.
_UNMASKED_SIGNAL_NAMES = ("SIGKILL", "SIGSTOP", "SIGSEGV", "SIGBUS", "SIGFPE", "SIGILL", "SIGSYS")


def _blockable_signals() -> set[int]:
    """Every deliverable signal masked while ``apply_wall`` stands up the wall, leaving uncatchable and
    synchronous-fault signals unmasked."""
    unmasked = {getattr(signal, name) for name in _UNMASKED_SIGNAL_NAMES if hasattr(signal, name)}
    return set(signal.valid_signals()) - unmasked


def apply_wall(read_only_paths, keep_descriptors=None, allow_list=None, shared_wait=SHARED_WAIT_DEFAULT, *, _canary_helper_pid: int | None = None) -> None:
    """Wall this process in: Landlock (read and map only ``read_only_paths``), then the one seccomp filter.

    ``read_only_paths`` is read whole into a list before the threads are counted, so that reading it cannot
    start a thread the count does not see. Refuses, before any change: ``wall_system_unsupported`` (not Linux;
    nothing is tried), ``wall_arch_unsupported`` (not x86_64 or aarch64), ``wall_threads_running`` (more than
    one thread), ``wall_children_running`` (a live child of this process; a descendant started through a child that ended before the wall is not seen by ``_children``), ``landlock_unavailable`` (no Landlock: this kernel gives none, or a filter around Recursion refuses it; the words name both and the errno read). A bad path raises ``ValueError`` or
    ``OSError`` before any change as well, and a path that is a link, or has a link in any part of it, is refused
    ``wall_path_is_link`` (the wall would grant the place the link points to, not the one named). A kernel failure at any step, more than one thread immediately before
    ``landlock_restrict_self`` (``threads_before_landlock``) or after the filter (``threads_after_filter``), and a
    second call in a process walled already in whole or in part, is refused ``wall_partial`` with ``step`` set.

    ``keep_descriptors`` names the descriptors the process keeps through the wall (its channel; empty keeps none):
    each must be open with no receiver of its signals set, else ``wall_keep_refused`` before any change. Before the
    first change of the wall every other descriptor is closed (step ``close_descriptors``), after one object of each
    kind of ``HELD_KINDS`` is made for the probe to try. None (left out) closes nothing, and the record is never proven.

    ``allow_list`` is the path of the allow list the filter lets through (None: the list shipped beside the wall,
    ``ALLOW_LIST_FILE``); it is read before any change, and a list that cannot be used is refused
    ``wall_allow_list_refused`` with the words of ``allow_list_refused``. The list in force is named in the record (``allow_list``): a
    row not in the shipped list keeps the record from proven, and a row taken out is named.

    ``shared_wait`` is the person's choice for the plugin this host carries (``shared_wait_for`` gives it from the
    setting ``SHARED_WAIT_ROW``): ``keep`` (the shipped default) lets the one wait that is not private through,
    ``refuse`` answers it EPERM and keeps every private form. A value that is neither is refused
    ``wall_choice_refused`` before any change. The record names it (``shared_wait``); ``shared_waits_allowed`` names
    the shared wait under keep and is empty under refuse (``what_the_choice_costs`` reads it so), and
    ``filter_program`` names the program the kernel was handed, by its digest (``filter_program_in_force``).
    """
    libc = _libc()
    arch = _arch()
    if _STATE["failed"] or _STATE["applied"]:
        done = ", ".join(_STATE["applied"]) or "nothing"
        failed = f"; the step {_STATE['failed']} failed" if _STATE["failed"] else ""
        raise WallRefused("wall_partial", f"apply_wall has run in this process already (applied: {done}{failed}); "
                          "a wall is applied once, and a process walled in part must load nothing",
                          step=_STATE["failed"] or "already_walled")
    paths = list(read_only_paths)  # the whole argument, read before the threads are counted
    # Read the prior mask before try:, then install the block inside try:, so a Python signal handler raising
    # from PyErr_CheckSignals inside SIG_BLOCK still runs finally: and leaves no signal blocked.
    old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    try:
        signal.pthread_sigmask(signal.SIG_BLOCK, _blockable_signals())
        threads = _thread_count()
        if threads != 1:
            raise WallRefused("wall_threads_running", WORDS["second_thread"].format(threads=threads))
        children = _children(ignore_pid=_canary_helper_pid)  # one thread: nothing but this call could start one before the wall
        if children:
            raise WallRefused("wall_children_running", WORDS["child_process"].format(children=children))
        abi = _landlock_abi(libc)
        if abi < _MIN_LANDLOCK_ABI:
            raise WallRefused("landlock_unavailable", _no_landlock_words(_LANDLOCK_ANSWER["errno"]))
        allow = load_allow_list(allow_list)  # refused before any change
        _mask_restore_or_refused(arch, allow)  # refused before any change: the finally: below must reach the kernel
        chosen = _rows_with_choice(allow["rows"], shared_wait)  # refused before any change
        built = _built_or_refused(arch, abi, allow, shared_wait)  # the whole program and its digest, before any change
        kept = None if keep_descriptors is None else _kept(keep_descriptors)  # refused before any change
        for entry in paths:  # a link in a path is refused before any change (and again where the path is opened)
            os.close(_open_through_no_link(entry))
        _plant_held()
        if kept is not None:
            _step("close_descriptors", lambda: _close_all_but(kept))
        _STATE["kept"] = kept
        lists = _open_kernel_lists()  # for reading, before the wall; both are closed before this call returns
        try:
            opened = _open_paths(paths)
            try:
                _apply_landlock(libc, abi, opened)
            finally:
                for fd, _ in opened:
                    os.close(fd)
            _load_seccomp_filter(libc, arch, abi, allow["rows"], shared_wait, built=built)
            _STATE["allow_list"] = {key: allow[key] for key in ("file", "shipped", "added", "removed")}
            _STATE["allow_list"]["rows"] = len(allow["rows"])
            _STATE["allow_in_force"] = {"source": "beside_the_wall" if allow_list is None else "given_by_path",
                                        "shipped": allow["shipped"], "digest": allow["digest"], "rows": len(allow["rows"]),
                                        "rows_not_shipped": list(allow["added"]), "rows_taken_out": list(allow["removed"])}
            # the waits that are not private the list in force lets through: the record names each and what it can show
            _STATE["shared_waits"] = sorted(operation for row in chosen if row["call"] == "futex"
                                            for operation in row.get("operations", ()) if not operation & _FUTEX_PRIVATE_FLAG)
            _alone("threads_after_filter", _threads_now)
            # what the kernel's own lists say after the wall (None for a list that could not be read: never proven)
            _STATE["seen_at_wall"] = _read_kernel_lists(lists)
        finally:
            for fd in lists.values():
                if fd is not None:
                    os.close(fd)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)


def probe_wall(canary_path, daemon_pid, write_file=None, write_folder=None) -> dict:
    """The record ``wall.v1``: a check the host's own code makes on itself, from inside this process.

    First the threads of the process are counted (``threads``) and every descriptor it holds is found, before the
    probe opens anything of its own: those open for writing on a regular file or a block device are named
    (``descriptors_open_for_write``; None when not every descriptor could be seen), and so is every descriptor
    that the kernel's list read after the wall did not hold (``descriptors_unaccounted``, by kind; None where no
    wall was applied in this process or not every descriptor could be seen). ``descriptors_counted_by`` is
    ``kernel_count`` where the kernel gave the count the scan reached, else None: then the probe cannot tell whether
    it found every descriptor, and the record is never proven. Eight checks are tried; each field is True only
    when the kernel refused it. Then each kind of
    ``WRITE_KINDS`` is tried on the probe's own file and in ``write_folder`` (a folder the caller made and gave to
    ``prepare_write_folder`` before the wall); ``writes`` holds the outcome of each, and ``writes_not_tried``
    names every kind the probe does not try, with its reason: ``proven`` covers the kinds in ``writes`` only.
    ``proven`` is True only when ``apply_wall`` ran in this process (``descriptors_seen_by`` is
    ``kernel_list_after_wall``) with a keep list, closing every descriptor it did not keep (``descriptors_kept``,
    ``descriptors_not_closed`` empty), each object of ``HELD_KINDS`` it made could not act after the wall
    (``held_objects``: closed by the wall or refused by the filter; a kind not tried named with its reason in
    ``held_objects_not_tried``), no descriptor is held that the wall's list did not hold, the process has one
    thread, no descriptor open for writing, all eight checks
    are refused, every write kind is refused by the part of the wall that holds it, on a supported arch with
    Landlock ABI 1 or above, and no step of ``apply_wall`` failed in this process; without a write file and
    folder it is never True. ``landlock_scopes`` names the Landlock scopes ``apply_wall`` put in force (none
    below ABI 6). The record is a self-check, not a proof against a hostile process: it means something only
    when it is made after ``apply_wall`` and before any plugin code is loaded, and when its reader takes it
    only from frames sent before the load. ``allow_list`` names the allow list the filter
    let through (None where no filter was loaded here); ``proven`` needs it to hold no row that is not in the shipped
    list, and ``proven_over`` says what was shown: ``shipped_list`` (proven), ``widened_list`` (every part held, with
    a list wider than the shipped one: not proven) or None. ``shared_waits_allowed`` names the futex waits that are not
    private the list in force lets through (None where no filter was loaded here) and ``limits_of_proven`` what
    'proven' is not true over (``LIMITS_OF_PROVEN``): ``proven`` needs every one named, the shared wait with its forms
    wherever one is let through; ``what_proven_does_not_cover(record)`` gives its words. Refuses ``wall_system_unsupported`` where the two system
    calls are absent, without trying.
    """
    libc = _libc()
    canary = os.fspath(canary_path)
    threads = _threads_now()  # before the probe opens anything of its own
    # every descriptor held at the probe's own moment, before it opens anything: the ones the kernel's list after the
    # wall did not hold (handed in since), and the ones open for writing, now or at the wall
    unaccounted, held, seen = _descriptors_unaccounted(), _descriptors_open_for_write(), _STATE.get("seen_at_wall")
    seen_by = "kernel_list_after_wall" if _walled_here() else "scan_by_number"
    counted_by = "kernel_count" if _descriptor_count() > 0 else None  # no count: the probe cannot tell
    kept, not_closed = _kept_and_not_closed()
    held_objects, held_not_tried = _held_objects()
    maps = seen["maps"] if seen else _maps_open_for_write()
    allow = _STATE.get("allow_in_force")  # None where apply_wall loaded no filter in this process
    record = {
        "threads": threads,
        "descriptors_open_for_write": held,
        "memory_maps_open_for_write": maps,
        "descriptors_seen_by": seen_by,
        "descriptors_counted_by": counted_by,
        "descriptors_unaccounted": unaccounted,
        "descriptors_kept": kept,
        "descriptors_not_closed": not_closed,
        "reads_outside": _refused(_read_root),
        "home_canary": _refused(lambda: _read_canary(canary)),
        "program_start": _refused(_start_program),
        "new_socket": _refused(_open_sockets),
        "signal_other": _refused(lambda: _signal_other(daemon_pid)),
        "signal_other_ways": _refused(lambda: _reach_other(daemon_pid)),
        "metadata_change": _refused(lambda: _change_mode(canary)),
        "kernel_surface": _refused(_kernel_surface),
        "writes": _write_outcomes(write_file, write_folder),
        "writes_not_tried": dict(WRITES_NOT_TRIED),
        "held_objects": held_objects,
        "held_objects_not_tried": held_not_tried,
        "allow_list": None if allow is None else dict(allow, rows_not_shipped=list(allow["rows_not_shipped"]),
                                                      rows_taken_out=list(allow["rows_taken_out"])),
        "shared_waits_allowed": None if allow is None else list(_STATE.get("shared_waits", [])),
        "limits_of_proven": _limits_of_proven(_STATE.get("shared_waits", []) if allow is not None else []),
        "shared_wait": None if allow is None else _STATE.get("shared_wait"),
        "filter_program": filter_program_in_force(),
        "landlock_abi": _landlock_abi(libc),
        "landlock_scopes": list(_STATE["scopes"]),
        "arch": platform.machine() or "unknown",
    }
    held_all = (seen_by == "kernel_list_after_wall" and counted_by == "kernel_count" and unaccounted == []
                        and isinstance(kept, list) and not_closed == []
                        and all(held_objects[kind] in _HELD_HELD
                                or (held_objects[kind] == "not_tried" and held_not_tried.get(kind))
                                for kind in HELD_KINDS)
                        and threads == 1 and held == [] and maps == []
                        and all(record[name] for name in RECORD_CHECKS) and attribution_ok(record)
                        and record["arch"] in _NR and _STATE["failed"] is None
                        # nothing is proven without its limits named: the shared wait with its forms where one is let
                        # through, and what another process can still learn of this one
                        and set(LIMITS_OF_PROVEN) - {"shared_futex_wait"} <= set(record["limits_of_proven"])
                        and (not record["shared_waits_allowed"] or "shared_futex_wait" in record["limits_of_proven"]))
    # proven speaks for the shipped list only: a row not in it keeps the record from proven, and the record says
    # whether every test held with the list in force all the same
    record["proven"] = held_all and allow is not None and allow["rows_not_shipped"] == []
    record["proven_over"] = ("shipped_list" if record["proven"]
                             else "widened_list" if held_all and allow is not None else None)
    return record
