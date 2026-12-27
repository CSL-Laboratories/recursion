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

__all__ = ["ALLOW_LIST_FILE", "CALLER_ONLY_CALLS", "CALLER_ONLY_PRIORITY_CALLS", "DENIED_CALLS", "DENIED_PRCTL_OPTIONS", "DENIED_FCNTL_COMMANDS",
           "DENIED_IOCTL_COMMANDS", "DENIED_IPC_CALLS", "DENIED_METADATA_CALLS", "DENIED_SIGNAL_CALLS",
           "ALLOWED_TERMINAL_COMMANDS", "DENIED_TERMINAL_COMMANDS", "HELD_KINDS", "HELD_NOT_TRIED", "HELD_OUTCOMES", "LANDLOCK_SCOPES", "NAMESPACE_CLONE_FLAGS", "OLD_LANDLOCK_DENIED_CALLS", "RECORD_CHECKS", "WORDS",
           "WRITES_NOT_TRIED", "WRITE_FILE_NAME", "WRITE_FOLDER_NAMES", "WRITE_KINDS", "WRITE_OUTCOMES", "WallRefused", "apply_wall",
           "load_allow_list", "prepare_write_folder", "probe_wall", "what_proven_does_not_cover", "why_not_proven",
           "LIMITS_OF_PROVEN", "SHARED_WAIT_CHOICES", "SHARED_WAIT_DEFAULT", "SHARED_WAIT_ROW", "build_filter",
           "shared_wait_for", "FILTER_DIGEST_ALGORITHM", "filter_program_in_force", "SHARED_WAIT_WORKLOADS", "SHARED_WAIT_REFUSE_MEASURED", "what_the_choice_costs"]

# The wall's own definition (not a setting, not a tunable): each call is answered EPERM.
DENIED_CALLS = (
    "socket", "socketpair", "connect", "bind", "listen", "accept", "accept4",
    "execve", "execveat",
    "ptrace", "process_vm_readv", "process_vm_writev",
    "pidfd_open", "pidfd_getfd", "pidfd_send_signal",
    "keyctl", "add_key", "request_key",
    "mount", "umount2", "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr", "open_tree_attr",
    "unshare", "setns",
    "bpf", "perf_event_open", "userfaultfd", "io_uring_setup", "io_uring_enter", "io_uring_register",
    "sendmsg", "sendmmsg",
)
# Every way to send a signal, answered EPERM whatever the target: a pid number outlives its process, and
# these calls have no form that means 'the caller' (kill with 0 or a negative number reaches a whole group).
DENIED_SIGNAL_CALLS = ("kill", "tkill", "tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo")
# System V IPC (shared memory, semaphores, message queues) and POSIX message queues: answered EPERM.
# Neither arch here has the multiplexed ``ipc`` call (i386's is refused by the arch check).
DENIED_IPC_CALLS = ("shmget", "shmat", "shmdt", "shmctl", "semget", "semop", "semtimedop", "semctl",
                    "msgget", "msgsnd", "msgrcv", "msgctl",
                    "mq_open", "mq_unlink", "mq_timedsend", "mq_timedreceive", "mq_notify", "mq_getsetattr")
# The mode, owner, times and extended attributes of a file: answered EPERM by path and by descriptor.
# A call the arch does not have (aarch64 has no chmod, chown, lchown, utime, utimes, futimesat) is skipped.
DENIED_METADATA_CALLS = (
    "chmod", "fchmod", "fchmodat", "fchmodat2",
    "chown", "fchown", "lchown", "fchownat",
    "utime", "utimes", "futimesat", "utimensat",
    "setxattr", "lsetxattr", "fsetxattr", "setxattrat",
    "removexattr", "lremovexattr", "fremovexattr", "removexattrat",
    "file_setattr",
)
# A limit, a scheduling class or parameter, a CPU set, the pages of memory: answered EPERM unless the first
# argument (the target pid) is 0, the kernel's form for the caller.
CALLER_ONLY_CALLS = ("prlimit64", "sched_setaffinity", "sched_setscheduler", "sched_setparam", "sched_setattr",
                     "migrate_pages", "move_pages")
# A priority by (which, who): answered EPERM unless `which` names one process and `who` is 0 (the caller).
CALLER_ONLY_PRIORITY_CALLS = ("setpriority", "ioprio_set")
# fcntl commands: another process as the receiver of a descriptor's signals; a lease (F_GETLEASE stays).
# The signal such a receiver gets, and the folder changes that send it: a walled process may not choose either.
DENIED_FCNTL_COMMANDS = {"F_SETOWN": 8, "F_SETOWN_EX": 15, "F_SETLEASE": 1024, "F_SETSIG": 10, "F_NOTIFY": 1026}
# fcntl F_SETFL is refused only when its argument asks O_ASYNC (signals on every change of the descriptor); the
# other flags (O_NONBLOCK, which a socket's setblocking sets) stay allowed. The same values on x86_64 and aarch64.
_F_SETFL, _O_ASYNC = 4, 0o20000
_F_GETOWN_EX = 16             # struct f_owner_ex {int type; pid_t pid}: a pid of 0 is no owner
_SIGURG = 23                  # the same on x86_64 and aarch64; ignored unless a process asks for it
_RING_PARAMS = 120            # sizeof(struct io_uring_params): the kernel's interface
_CLOSE_RANGE_TOP = 0xFFFFFFFF  # close_range's last number: every number above the last kept one
# ioctl commands: another process as the receiver of a socket's signals; signals on every change of a descriptor
# (FIOASYNC, the ioctl form of F_SETFL asking O_ASYNC, the same value on x86_64 and aarch64); a file's attribute flags.
DENIED_IOCTL_COMMANDS = {"FIOSETOWN": 0x8901, "SIOCSPGRP": 0x8902, "FS_IOC_SETFLAGS": 0x40086602,
                         "FS_IOC_FSSETXATTR": 0x401C5820, "FIOASYNC": 0x5452}
# ioctl commands of a terminal that act on the person's terminal or on the processes of its foreground group
# (asm-generic/ioctls.h: the same values on x86_64 and aarch64), answered EPERM on every descriptor.
DENIED_TERMINAL_COMMANDS = {
    "TCSETS": 0x5402, "TCSETSW": 0x5403, "TCSETSF": 0x5404, "TCSETA": 0x5406, "TCSETAW": 0x5407, "TCSETAF": 0x5408,
    "TCSBRK": 0x5409, "TCXONC": 0x540A, "TCFLSH": 0x540B, "TIOCEXCL": 0x540C, "TIOCNXCL": 0x540D,
    "TIOCSCTTY": 0x540E, "TIOCSPGRP": 0x5410, "TIOCSTI": 0x5412, "TIOCSWINSZ": 0x5414, "TIOCMBIS": 0x5416,
    "TIOCMBIC": 0x5417, "TIOCMSET": 0x5418, "TIOCSSOFTCAR": 0x541A, "TIOCCONS": 0x541D, "TIOCSSERIAL": 0x541F,
    "TIOCPKT": 0x5420, "TIOCNOTTY": 0x5422, "TIOCSETD": 0x5423, "TCSBRKP": 0x5425, "TIOCSBRK": 0x5427,
    "TIOCCBRK": 0x5428, "TCSETS2": 0x402C542B, "TCSETSW2": 0x402C542C, "TCSETSF2": 0x402C542D,
    "TIOCSRS485": 0x542F, "TIOCSPTLCK": 0x40045431, "TIOCSIG": 0x40045436, "TIOCVHANGUP": 0x5437,
    "TIOCGPTPEER": 0x5441, "TIOCSERCONFIG": 0x5453, "TIOCSLCKTRMIOS": 0x5457,
    "TIOCLINUX": 0x541C, "TCSETX": 0x5433, "TCSETXF": 0x5434, "TCSETXW": 0x5435, "TIOCSERSETMULTI": 0x545B,
}
# The commands of the terminal range (0x5400 to 0x54FF, asm-generic/ioctls.h) that only read, or that touch only the
# caller's own descriptor: the only ones of the range the filter lets through. Every other command of the range, named
# above or not, is answered EPERM, so a setter the kernel adds to the range later stays refused.
ALLOWED_TERMINAL_COMMANDS = {"TCGETS": 0x5401, "TIOCGPGRP": 0x540F, "TIOCOUTQ": 0x5411, "TIOCGWINSZ": 0x5413,
                             "TIOCMGET": 0x5415, "FIONREAD": 0x541B, "FIONBIO": 0x5421, "TIOCGSID": 0x5429,
                             "FIONCLEX": 0x5450, "FIOCLEX": 0x5451}
_TERMINAL_RANGE = (0x5400, 0x5500)  # the kernel's: type byte 'T' (0x54) with no size or direction bits
# A call number the kernel will never give a call (the last one below the x32 range): the probe's planted unknown call.
_UNKNOWN_CALL = 0x40000000 - 1
# The allow list: data beside this module, read when the wall is applied (see load_allow_list).
ALLOW_LIST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wall_allow_linux.json")
_ALLOW_FORMAT = "wall-allow-list.v1"
_ALLOW_ROW_KEYS = ("call", "x86_64", "aarch64", "check", "reason", "recorded", "beyond_recording")
_ALLOW_OPTION_KEYS = ("option", "name", "reason")
_ALLOW_FUTEX_KEYS = ("operation", "name", "reason")
_ALLOW_FUTEX: dict = {}  # the futex operations of each list read, by its path
_FUTEX_PRIVATE_FLAG = 128  # include/uapi/linux/futex.h: the kernel's interface
_FUTEX_CLOCK_REALTIME = 256
_FUTEX_WAITS = (0, 9)  # FUTEX_WAIT, FUTEX_WAIT_BITSET: the only operations that wake no process
# The one wait that is not private, the person's choice per plugin: keep lets it through (the C library's thread
# join waits so, and the free-threaded interpreter joins its threads so), refuse answers it EPERM and keeps every
# private form. The person's settings row SHARED_WAIT_ROW holds the ids of the plugins set to refuse; its shipped
# default is empty, which keeps the wait for every plugin. Until that row stands in the person's settings file, the
# default stands here as this one named value, the row's default.
SHARED_WAIT_CHOICES = ("keep", "refuse")
SHARED_WAIT_DEFAULT = "keep"
SHARED_WAIT_ROW = "plugin_host.wall.shared_wait_refused"
# The digest of the seccomp program: over the program's own bytes as handed to the kernel (the array of struct
# sock_filter, 8 bytes per instruction: code 16 bits, jt and jf 8 bits each, k 32 bits, in the machine's byte order),
# by this algorithm, which the record names beside it.
FILTER_DIGEST_ALGORITHM = "sha256"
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
_ALLOW_OPTIONS: dict = {}  # the prctl options of each list read, by its path
_ALLOW_DIGESTS: dict = {}  # the digest of each row of each list read (see _row_digest), by its path and the row's call
# lists already checked whole, by (SHA-256 of their exact bytes, their length, the digest of the wall's tables they
# were checked against): their prctl options, futex operations and row digests, never a row a caller can hold. The
# file is read afresh on every call; bytes changed in any place are another key and are checked whole again.
_ALLOW_SEEN: dict = {}; _ALLOW_WRITE = threading.RLock()
_ALLOW_SEEN_MAX = 8
_ALLOW_CHUNK = 250  # allow rows per run of comparisons: a classic BPF jump reaches 255 rows forward at most
_RESOLVE_NO_SYMLINKS = 0x04  # struct open_how's resolve flag (include/uapi/linux/openat2.h)
# clone with any of these flags (a new mount, cgroup, uts, ipc, user, pid or network namespace) is refused.
NAMESPACE_CLONE_FLAGS = 0x00020000 | 0x02000000 | 0x04000000 | 0x08000000 | 0x10000000 | 0x20000000 | 0x40000000
# Below Landlock ABI 3 the ruleset cannot refuse a truncation, so these are refused by the filter instead
# (by path and by descriptor), with an open or openat that asks O_TRUNC (openat2 carries its flags in a struct
# the filter cannot read).
OLD_LANDLOCK_DENIED_CALLS = ("truncate", "ftruncate", "openat2")
# The kernel's Landlock scopes (struct landlock_ruleset_attr, field ``scoped``), asked from ABI 6 on.
LANDLOCK_SCOPES = {"abstract_unix_socket": 1 << 0, "signal": 1 << 1}

# The kernel's interface (x86_64: arch/x86/entry/syscalls/syscall_64.tbl; aarch64: asm-generic/unistd.h).
_NR = {
    "x86_64": {
        "socket": 41, "socketpair": 53, "connect": 42, "bind": 49, "listen": 50, "accept": 43, "accept4": 288,
        "execve": 59, "execveat": 322, "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311,
        "pidfd_open": 434, "pidfd_getfd": 438, "pidfd_send_signal": 424, "keyctl": 250, "add_key": 248,
        "request_key": 249, "mount": 165, "umount2": 166, "unshare": 272, "setns": 308, "bpf": 321,
        "perf_event_open": 298, "userfaultfd": 323, "io_uring_setup": 425, "seccomp": 317,
        "io_uring_enter": 426, "io_uring_register": 427, "sendmsg": 46, "sendmmsg": 307,
        "open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
        "mount_setattr": 442, "open_tree_attr": 467,
    },
    "aarch64": {
        "socket": 198, "socketpair": 199, "connect": 203, "bind": 200, "listen": 201, "accept": 202, "accept4": 242,
        "execve": 221, "execveat": 281, "ptrace": 117, "process_vm_readv": 270, "process_vm_writev": 271,
        "pidfd_open": 434, "pidfd_getfd": 438, "pidfd_send_signal": 424, "keyctl": 219, "add_key": 217,
        "request_key": 218, "mount": 40, "umount2": 39, "unshare": 97, "setns": 268, "bpf": 280,
        "perf_event_open": 241, "userfaultfd": 282, "io_uring_setup": 425, "seccomp": 277,
        "io_uring_enter": 426, "io_uring_register": 427, "sendmsg": 211, "sendmmsg": 269,
        "open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432, "fspick": 433,
        "mount_setattr": 442, "open_tree_attr": 467,
    },
}
# The numbers of the calls the filter reads beyond the first list (kept apart, so that table stays that list).
_NR_MORE = {
    "x86_64": {
        "chmod": 90, "fchmod": 91, "fchmodat": 268, "fchmodat2": 452, "chown": 92, "fchown": 93, "lchown": 94,
        "fchownat": 260, "utime": 132, "utimes": 235, "futimesat": 261, "utimensat": 280, "setxattr": 188,
        "lsetxattr": 189, "fsetxattr": 190, "setxattrat": 463, "removexattr": 197, "lremovexattr": 198,
        "fremovexattr": 199, "removexattrat": 466, "file_setattr": 469,
        "kill": 62, "tkill": 200, "tgkill": 234, "rt_sigqueueinfo": 129, "rt_tgsigqueueinfo": 297,
        "shmget": 29, "shmat": 30, "shmdt": 67, "shmctl": 31, "semget": 64, "semop": 65, "semtimedop": 220,
        "semctl": 66, "msgget": 68, "msgsnd": 69, "msgrcv": 70, "msgctl": 71, "mq_open": 240, "mq_unlink": 241,
        "mq_timedsend": 242, "mq_timedreceive": 243, "mq_notify": 244, "mq_getsetattr": 245,
        "prlimit64": 302, "sched_setaffinity": 203, "sched_setscheduler": 144, "sched_setparam": 142,
        "sched_setattr": 314, "migrate_pages": 256, "move_pages": 279, "setpriority": 141, "ioprio_set": 251,
        "fcntl": 72, "ioctl": 16, "clone": 56, "clone3": 435, "sendto": 44, "close_range": 436,
        "truncate": 76, "ftruncate": 77, "openat2": 437, "open": 2, "openat": 257, "personality": 135, "prctl": 157, "futex": 202,
    },
    "aarch64": {
        "fchmod": 52, "fchmodat": 53, "fchmodat2": 452, "fchown": 55, "fchownat": 54, "utimensat": 88,
        "setxattr": 5, "lsetxattr": 6, "fsetxattr": 7, "setxattrat": 463, "removexattr": 14, "lremovexattr": 15,
        "fremovexattr": 16, "removexattrat": 466, "file_setattr": 469,
        "kill": 129, "tkill": 130, "tgkill": 131, "rt_sigqueueinfo": 138, "rt_tgsigqueueinfo": 240,
        "shmget": 194, "shmat": 196, "shmdt": 197, "shmctl": 195, "semget": 190, "semop": 193, "semtimedop": 192,
        "semctl": 191, "msgget": 186, "msgsnd": 189, "msgrcv": 188, "msgctl": 187, "mq_open": 180, "mq_unlink": 181,
        "mq_timedsend": 182, "mq_timedreceive": 183, "mq_notify": 184, "mq_getsetattr": 185,
        "prlimit64": 261, "sched_setaffinity": 122, "sched_setscheduler": 119, "sched_setparam": 118,
        "sched_setattr": 274, "migrate_pages": 238, "move_pages": 239, "setpriority": 140, "ioprio_set": 30,
        "fcntl": 25, "ioctl": 29, "clone": 220, "clone3": 435, "sendto": 206, "close_range": 436,
        "truncate": 45, "ftruncate": 46, "openat2": 437, "openat": 56, "personality": 92, "prctl": 167, "futex": 98,
    },
}
_AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
# The call apply_wall's finally: makes to put the caller's signal mask back once the filter holds (rt_sigprocmask):
# a list that does not let it through whole is refused before any change, or the mask would stay blocked.
_SIGNAL_MASK_CALL = {"x86_64": 14, "aarch64": 135}
_X32_SYSCALL_BIT = 0x40000000  # x86_64 only: the x32 calls share the arch value and are denied whole
_PRIO_PROCESS, _IOPRIO_WHO_PROCESS = 0, 1   # the `which` that names one process, for CALLER_ONLY_PRIORITY_CALLS
_O_TRUNC = 0o1000                           # the same value on x86_64 and aarch64
TRUNCATE_ABI = 3                            # the Landlock ABI that first handles truncation
_TRUNCATE_ABI = TRUNCATE_ABI
EXPECTED_SCOPES_ABI6 = ["abstract_unix_socket", "signal"]
_SCOPE_ABI = 6                              # the Landlock ABI that first scopes signals and abstract unix sockets

_SYS_LANDLOCK_CREATE_RULESET, _SYS_LANDLOCK_ADD_RULE, _SYS_LANDLOCK_RESTRICT_SELF = 444, 445, 446
_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1
_FS_EXECUTE, _FS_READ_FILE, _FS_READ_DIR = 1 << 0, 1 << 2, 1 << 3
_FS_ABI1 = (1 << 13) - 1                     # EXECUTE .. MAKE_SYM
_FS_LATER = {2: 1 << 13, 3: 1 << 14, 5: 1 << 15}  # REFER, TRUNCATE, IOCTL_DEV
_MIN_LANDLOCK_ABI = 1                        # Linux 5.13
# The Landlock rights the write kinds of the probe need (include/uapi/linux/landlock.h).
_FS_WRITE_FILE, _FS_REMOVE_DIR, _FS_REMOVE_FILE, _FS_MAKE_CHAR = 1 << 1, 1 << 4, 1 << 5, 1 << 6
_FS_MAKE_DIR, _FS_MAKE_REG, _FS_MAKE_FIFO, _FS_MAKE_BLOCK, _FS_MAKE_SYM = 1 << 7, 1 << 8, 1 << 10, 1 << 11, 1 << 12
_FS_MAKE_SOCK = 1 << 9
_FS_TRUNCATE = 1 << 14

_PR_SET_NO_NEW_PRIVS = 38
_PR_SET_DUMPABLE = 4
# prctl options the wall refuses by name, which no row of the allow list may name: the process's dumpable state (no
# process reads or writes its memory once it is 0), its name (which another process reads in /proc), its memory map's
# fields, and the process allowed to trace it.
DENIED_PRCTL_OPTIONS = {"PR_SET_DUMPABLE": 4, "PR_SET_NAME": 15, "PR_SET_MM": 35, "PR_SET_PTRACER": 0x59616D61}
_SECCOMP_SET_MODE_FILTER, _SECCOMP_FILTER_FLAG_TSYNC = 1, 1
_BPF_LD_W_ABS, _BPF_JEQ_K, _BPF_JGE_K, _BPF_JSET_K, _BPF_RET_K = 0x20, 0x15, 0x35, 0x45, 0x06
_EPERM, _ENOSYS = 1, 38                      # Linux errno values (the kernel's, whatever the host Python says)
_RET_ALLOW, _RET_EPERM, _RET_ENOSYS = 0x7FFF0000, 0x00050000 | _EPERM, 0x00050000 | _ENOSYS
_RET_UNLISTED = _RET_EPERM  # the answer to every call the allow list does not name, as to every call refused by name
_OFF_NR, _OFF_ARCH = 0, 4                     # struct seccomp_data, little-endian
_OFF_ARG_LOW = (16, 24, 32)                   # the low word of arguments 0, 1 and 2
_OFF_ARG4 = (48, 52)                          # the low and high words of argument 4 (sendto's address)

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
_RING_OFF = ("the kernel made no ring of kernel calls for this process before the wall (rings turned off), so there "
             "was none to try")

# The file the probe opens for writing and cuts to its own length: made by prepare_write_folder itself in the write
# folder, with a mode only the user holds, and reached by the probe only through a descriptor opened without
# following a link. A file name, not a figure.
WRITE_FILE_NAME = "write-me"
_WRITE_FILE_TEXT = b"the probe's own file: opened and cut to its own length, never changed\n"
# The modes prepare_write_folder gives the folder and the file: only the user holds them. Part of the wall's
# definition, not a setting (a mode that let another user in would let that user change what the probe tries).
_WRITE_FOLDER_MODE, _WRITE_FILE_MODE = 0o700, 0o600
# Shared memory of no file (an anonymous shared map, System V memory, a memfd), as the maps list names it: no file
# of a person is behind it. Names of the kernel's interface, not figures.
_ANONYMOUS_SHARED = ("/dev/zero (deleted)", "/SYSV", "/memfd:")
_READ_CHUNK = 1 << 16  # how much of a kernel list one read takes: a buffer size, which no person would choose
# The kinds of file that a descriptor open for writing makes the record not proven for (the record's field
# ``descriptors_open_for_write``): through either, a write reaches what the wall is there to keep.
_DESCRIPTOR_KINDS = {stat.S_IFREG: "regular_file", stat.S_IFBLK: "block_device"}
# The kind of every descriptor, by the file type the kernel gives it (the record's field ``descriptors_unaccounted``);
# a descriptor of no file type (an eventfd, a ring of kernel calls, a timer) is "other". Names, not figures.
_FILE_KINDS = {**_DESCRIPTOR_KINDS, stat.S_IFCHR: "character_device", stat.S_IFIFO: "pipe",
               stat.S_IFSOCK: "socket", stat.S_IFDIR: "folder", stat.S_IFLNK: "link"}
_OTHER_KIND = "other"
# The names the probe uses in the write folder: the two that prepare_write_folder makes for the removals, and the
# ones the make kinds try to create (absent before the probe; whatever a weak wall let it make stays there for the
# caller to remove). File names, not figures.
WRITE_FOLDER_NAMES = {"remove_file": "remove-me", "remove_folder": "remove-me.d", "create_file": "made-file",
                      "create_folder": "made-folder", "make_fifo": "made-fifo", "make_symlink": "made-symlink",
                      "make_link": "made-link", "make_char_device": "made-char", "make_block_device": "made-block",
                      "make_socket_node": "made-socket"}
# Exact flat entry names inside the probe write folder (used for non-recursive FD-pinned cleanup).
PROBE_FILES = (WRITE_FILE_NAME,) + tuple(
    name for kind, name in WRITE_FOLDER_NAMES.items() if kind not in ("remove_folder", "create_folder")
)
PROBE_DIRS = (WRITE_FOLDER_NAMES["remove_folder"], WRITE_FOLDER_NAMES["create_folder"])


def scopes_ok(scopes, abi) -> bool:
    """True when ``scopes`` matches the exact Landlock scopes required at ``abi``."""
    if type(abi) is not int or abi < _MIN_LANDLOCK_ABI:
        return False
    if type(scopes) is not list or not all(type(item) is str for item in scopes):
        return False
    if abi >= _SCOPE_ABI:
        return sorted(scopes) == EXPECTED_SCOPES_ABI6
    return scopes == []


def expected_write_outcome(kind: str, abi) -> str:
    """The single write outcome showing this wall refused ``kind`` at Landlock ABI ``abi``.

    Landlock holds every kind except truncation below TRUNCATE_ABI, where the filter alone
    holds truncation. An ABI that is not a plain int reads as one that handles truncation.
    """
    if kind == "truncate" and type(abi) is int and abi < TRUNCATE_ABI:
        return "refused_by_filter"
    return "refused_by_landlock"


def attribution_ok(record: dict) -> bool:
    """True when ``record``'s ``landlock_scopes`` and ``writes`` satisfy the rules for ``landlock_abi``."""
    if type(record) is not dict:
        return False
    abi = record.get("landlock_abi")
    if not scopes_ok(record.get("landlock_scopes"), abi):
        return False
    writes = record.get("writes")
    if type(writes) is not dict or set(writes) != set(WRITE_KINDS):
        return False
    return all(writes.get(kind) == expected_write_outcome(kind, abi) for kind in WRITE_KINDS)
_LANDLOCK_RIGHT = {"open_for_write": _FS_WRITE_FILE, "truncate": _FS_TRUNCATE, "create_file": _FS_MAKE_REG,
                   "create_folder": _FS_MAKE_DIR, "make_fifo": _FS_MAKE_FIFO, "make_symlink": _FS_MAKE_SYM,
                   "make_link": _FS_MAKE_REG, "make_char_device": _FS_MAKE_CHAR, "make_block_device": _FS_MAKE_BLOCK,
                   "make_socket_node": _FS_MAKE_SOCK, "remove_file": _FS_REMOVE_FILE, "remove_folder": _FS_REMOVE_DIR}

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


def _newest_call(arch: str) -> int:
    """The highest call number the wall's own tables name for ``arch``: read from the tables, never typed."""
    return max(dict(_NR[arch], **_NR_MORE[arch]).values())


def _required_check(call: str):
    """The check the filter holds for ``call``'s arguments (None where it is allowed whole): the wall's definition,
    which a row of the allow list must repeat and can never drop or change."""
    if call in CALLER_ONLY_CALLS:
        return "caller_only"
    if call in CALLER_ONLY_PRIORITY_CALLS:
        return "priority"
    if call in ("fcntl", "ioctl", "clone", "sendto"):
        return call
    if call == "prctl":
        return "prctl_option"
    if call == "futex":
        return "futex_private"
    if call in OLD_LANDLOCK_DENIED_CALLS or call in ("open", "openat"):
        return "landlock_truncate"
    return None


def _refused_by_name() -> set:
    """Every call the filter refuses by name, which no row of the allow list may name."""
    return set(DENIED_CALLS + DENIED_METADATA_CALLS + DENIED_SIGNAL_CALLS + DENIED_IPC_CALLS) | {"clone3"}


def _allow_tables_digest(refused: set, by_name: dict) -> str:
    """The digest of everything of the wall a list is checked against (its form, the calls it refuses by name, its
    call tables, the checks it holds, the prctl options and futex forms it refuses, and the functions that check): a
    list checked against other tables is checked again."""
    text = repr((_ALLOW_FORMAT, _ALLOW_ROW_KEYS, _ALLOW_OPTION_KEYS, _ALLOW_FUTEX_KEYS, sorted(refused),
                 sorted((arch, sorted(table.items())) for arch, table in by_name.items()), CALLER_ONLY_CALLS,
                 CALLER_ONLY_PRIORITY_CALLS, OLD_LANDLOCK_DENIED_CALLS, sorted(DENIED_PRCTL_OPTIONS.items()),
                 _FUTEX_PRIVATE_FLAG, _FUTEX_CLOCK_REALTIME, _FUTEX_WAITS, _required_check, _refused_by_name,
                 _newest_call, _row_digest))
    return hashlib.sha256(text.encode("utf-8", "backslashreplace")).hexdigest()


def _read_allow_list_parts(path: str) -> tuple:
    """The rows of the allow list at ``path``, each checked, with their prctl options, futex operations and row digests;
    ``wall_allow_list_refused`` naming the first fault. The file is read on every call; bytes already checked whole
    against the same tables (``_ALLOW_SEEN``) are not checked again, and their rows are parsed afresh from the bytes
    just read, so no caller holds a row of another."""
    def refuse(problem):
        raise WallRefused("wall_allow_list_refused", WORDS["allow_list_refused"].format(path=path, problem=problem))
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        refuse(f"it cannot be read ({errno.errorcode.get(exc.errno or 0, exc.errno)})")
    refused = _refused_by_name()
    by_name = {arch: dict(_NR[arch], **_NR_MORE[arch]) for arch in _NR}
    seen_key = (hashlib.sha256(raw).hexdigest(), len(raw), _allow_tables_digest(refused, by_name))
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        refuse("it is not JSON text")
    if (seen := _ALLOW_SEEN.get(seen_key)) is not None:
        allow_options, allow_futex, allow_digests = seen[0], seen[1], dict(seen[2])
        with _ALLOW_WRITE:
            _ALLOW_OPTIONS[path], _ALLOW_FUTEX[path], _ALLOW_DIGESTS[path] = allow_options, allow_futex, allow_digests
        return tuple(data["rows"]), allow_options, allow_futex, allow_digests
    if not isinstance(data, dict) or data.get("format") != _ALLOW_FORMAT or not isinstance(data.get("rows"), list) \
            or not data["rows"]:
        refuse(f"it is not a list of the wall's form (an object with format {_ALLOW_FORMAT!r} and a list of rows)")
    taken: dict = {arch: {} for arch in _NR}
    # a call is its number: a known number under another name would take the check the wall holds for it away
    by_number = {arch: {num: name for name, num in by_name[arch].items()} for arch in _NR}
    # the same for every row: read once per list, never once per row and arch
    top_by_arch = {arch: _newest_call(arch) for arch in _NR}
    refused_by_arch = {arch: {by_name[arch][name] for name in refused if name in by_name[arch]} for arch in _NR}
    names = set()
    for index, row in enumerate(data["rows"], 1):
        where = f"row {index}"
        if not isinstance(row, dict) or set(row) - set(_ALLOW_ROW_KEYS):
            refuse(f"{where} is not a row of the wall's form (its keys: {', '.join(_ALLOW_ROW_KEYS)})")
        call = row.get("call")
        if not isinstance(call, str) or not call.isidentifier():
            refuse(f"{where} names no call")
        where = f"row {index} ({call})"
        reason = row.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            refuse(f"{where} carries no reason")
        recorded, beyond = row.get("recorded", []), row.get("beyond_recording")
        if not isinstance(recorded, list) or not all(isinstance(tag, str) and tag for tag in recorded):
            refuse(f"{where} names its recordings in a form the wall does not read")
        if not recorded and (not isinstance(beyond, str) or not beyond.strip()):
            refuse(f"{where} was not seen in the recording and carries no written reason to be on the list all the same")
        if call in names:
            refuse(f"{where} names a call a row above names already")
        if call in refused:
            refuse(f"{where} names a call the wall refuses by name, which no row can allow")
        if row.get("check") != _required_check(call):
            refuse(f"{where} must carry the check {_required_check(call)!r} that the wall holds for it, and carries "
                   f"{row.get('check')!r}")
        named = False
        for arch in _NR:
            if arch not in row:
                refuse(f"{where} gives no number for {arch} (null where the arch has no such call)")
            number, top = row[arch], top_by_arch[arch]
            if number is None:
                continue
            if not isinstance(number, int) or isinstance(number, bool) or not 0 <= number <= top:
                refuse(f"{where} gives {arch} the number {number!r}, which the wall's tables do not reach (0 to {top}: "
                       "a call above them stays refused until the wall names it)")
            if number in refused_by_arch[arch]:
                refuse(f"{where} gives {arch} the number of a call the wall refuses by name")
            if call in by_name[arch] and by_name[arch][call] != number:
                refuse(f"{where} gives {arch} the number {number}, and the wall's own table gives {by_name[arch][call]}")
            known = by_number[arch].get(number)
            if known is not None and known != call:
                refuse(f"{where} gives {arch} the number {number} of {known}, which must be named {known!r}")
            if number in taken[arch]:
                refuse(f"{where} gives {arch} the number of {taken[arch][number]}")
            taken[arch][number], named = call, True
        if not named:
            refuse(f"{where} gives no number on any arch")
        names.add(call)
    options, seen_options = data.get("prctl_options", []), set()
    if not isinstance(options, list):
        refuse("its prctl options are not a list")
    for index, entry in enumerate(options, 1):
        where = f"prctl option {index}"
        if not isinstance(entry, dict) or set(entry) != set(_ALLOW_OPTION_KEYS):
            refuse(f"{where} is not an option of the wall's form (its keys: {', '.join(_ALLOW_OPTION_KEYS)})")
        option = entry["option"]
        if not isinstance(option, int) or isinstance(option, bool) or not 0 <= option <= 0xFFFFFFFF:
            refuse(f"{where} gives no option number")
        if not isinstance(entry["reason"], str) or not entry["reason"].strip():
            refuse(f"{where} ({entry.get('name')}) carries no reason")
        if option in DENIED_PRCTL_OPTIONS.values():
            refuse(f"{where} ({entry.get('name')}) names an option the wall refuses by name, which no row can allow")
        if option in seen_options:
            refuse(f"{where} names an option an entry above names already")
        seen_options.add(option)
    operations, seen_operations = data.get("futex_operations", []), set()
    if not isinstance(operations, list):
        refuse("its futex operations are not a list")
    for index, entry in enumerate(operations, 1):
        where = f"futex operation {index}"
        if not isinstance(entry, dict) or set(entry) != set(_ALLOW_FUTEX_KEYS):
            refuse(f"{where} is not an operation of the wall's form (its keys: {', '.join(_ALLOW_FUTEX_KEYS)})")
        operation = entry["operation"]
        if not isinstance(operation, int) or isinstance(operation, bool) or not 0 <= operation <= 0xFFFFFFFF:
            refuse(f"{where} gives no operation number")
        if not isinstance(entry["reason"], str) or not entry["reason"].strip():
            refuse(f"{where} ({entry.get('name')}) carries no reason")
        if (not operation & _FUTEX_PRIVATE_FLAG
                and operation & ~(_FUTEX_PRIVATE_FLAG | _FUTEX_CLOCK_REALTIME) not in _FUTEX_WAITS):
            refuse(f"{where} ({entry.get('name')}) is not a private form and not a wait: a wake or a move that is not "
                   "private is keyed by a file's page and reaches a process outside the wall that maps the same file, "
                   "which no row can allow")
        if operation in seen_operations:
            refuse(f"{where} names an operation an entry above names already")
        seen_operations.add(operation)
    allow_options = tuple(entry["option"] for entry in options)
    allow_futex = tuple(entry["operation"] for entry in operations)
    allow_digests = {row["call"]: _row_digest(row, options, operations) for row in data["rows"]}
    full = len(_ALLOW_SEEN) >= _ALLOW_SEEN_MAX
    with _ALLOW_WRITE:
        if seen_key not in _ALLOW_SEEN and (full or len(_ALLOW_SEEN) >= _ALLOW_SEEN_MAX):
            while len(_ALLOW_SEEN) >= _ALLOW_SEEN_MAX:
                del _ALLOW_SEEN[next(iter(_ALLOW_SEEN))]
        _ALLOW_SEEN[seen_key] = (allow_options, allow_futex, tuple(allow_digests.items()))
        _ALLOW_OPTIONS[path], _ALLOW_FUTEX[path], _ALLOW_DIGESTS[path] = allow_options, allow_futex, allow_digests
    return tuple(data["rows"]), allow_options, allow_futex, allow_digests


def _read_allow_list(path: str) -> tuple:
    """The rows of the allow list at ``path``, each checked; ``wall_allow_list_refused`` naming the first fault."""
    return _read_allow_list_parts(path)[0]


def _row_digest(row: dict, options=(), operations=()) -> str:
    """The digest of one row of an allow list: its JSON with the keys sorted, no spaces and ASCII only (prctl's row
    with the list's prctl options in it, futex's row with its futex operations, since they are part of what it lets
    through), SHA-256, the first 32 hex digits. A row changed in any part, its reason too, has another digest."""
    body = (dict(row, prctl_options=list(options)) if row.get("call") == "prctl"
            else dict(row, futex_operations=list(operations)) if row.get("call") == "futex" else row)
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:32]


def _list_digest(digests: dict) -> str:
    """The digest of a whole list: SHA-256 of one line ``call=digest`` per row, in the order of the calls' names."""
    text = "".join(f"{call}={digest}\n" for call, digest in sorted(digests.items()))
    return "sha256:" + hashlib.sha256(text.encode("ascii")).hexdigest()


def load_allow_list(path=None) -> dict:
    """The allow list in force: ``rows`` (each checked), ``file`` (the path read), ``shipped`` (True only when its
    rows, and its prctl options, are the rows pinned in this module, ``_SHIPPED_ALLOW_ROWS``: a list changed beside the
    wall in any row is not the shipped list), ``added`` (the calls whose row is not a pinned row: a new call, or a row
    changed in any part), ``removed`` (the pinned calls it holds no row for) and ``digest`` (of its rows, see
    ``_list_digest``). ``path`` None reads the list beside the wall (``ALLOW_LIST_FILE``), which is read in every case.
    ``wall_allow_list_refused`` where either cannot be used, naming the fault."""
    rows, options, operations, digests = _read_allow_list_parts(ALLOW_LIST_FILE)
    file = ALLOW_LIST_FILE if path is None else os.fspath(path)
    if path is not None:
        rows, options, operations, digests = _read_allow_list_parts(file)
    added = sorted(call for call, digest in digests.items() if _SHIPPED_ALLOW_ROWS.get(call) != digest)
    removed = sorted(call for call in _SHIPPED_ALLOW_ROWS if call not in digests)
    rows = tuple(dict(row, options=options) if row["call"] == "prctl"
                 else dict(row, operations=operations) if row["call"] == "futex" else row for row in rows)
    return {"file": file, "rows": rows, "shipped": not added and not removed, "added": added, "removed": removed,
            "digest": _list_digest(digests)}


def _filter(arch: str, landlock_abi: int = _MIN_LANDLOCK_ABI, allow_rows=None) -> list[tuple[int, int, int, int]]:
    """The one seccomp program, as (code, jt, jf, k) rows. ``landlock_abi`` below 3 adds the truncation rules.
    ``allow_rows`` are the rows of the allow list (None: the shipped list). No pid number appears in it: the same
    program for every process."""
    numbers = dict(_NR[arch], **_NR_MORE[arch])
    if allow_rows is None:
        allow_rows = load_allow_list()["rows"]
    # each check is bound to the call's number, never to the name a row gives it: a row that names a checked call's
    # number under another name still meets the check, and never joins the calls let through whole
    listed_by_num = {row[arch]: row for row in allow_rows if row.get(arch) is not None}

    def listed(name):
        return name in numbers and numbers[name] in listed_by_num

    checked_numbers = {numbers[name] for name in numbers
                       if _required_check(name) is not None and _required_check(name) != "landlock_truncate"}
    rows: list[tuple] = [(_BPF_LD_W_ABS, 0, 0, _OFF_ARCH), (_BPF_JEQ_K, 1, 0, _AUDIT_ARCH[arch]),
                         (_BPF_RET_K, 0, 0, _RET_EPERM), (_BPF_LD_W_ABS, 0, 0, _OFF_NR)]
    if arch == "x86_64":
        rows.append((_BPF_JGE_K, "deny", 0, _X32_SYSCALL_BIT))
    rows.append((_BPF_JGE_K, "deny", 0, _newest_call(arch) + 1))  # a call the tables do not know: refused by default
    rows += [(_BPF_JEQ_K, "deny", 0, numbers[name]) for name in DENIED_CALLS]
    rows += [(_BPF_JEQ_K, "deny", 0, numbers[name]) for name in DENIED_METADATA_CALLS if name in numbers]
    rows += [(_BPF_JEQ_K, "deny", 0, numbers[name]) for name in DENIED_SIGNAL_CALLS + DENIED_IPC_CALLS]
    if landlock_abi < _TRUNCATE_ABI:
        rows += [(_BPF_JEQ_K, "deny", 0, numbers[name]) for name in OLD_LANDLOCK_DENIED_CALLS]
        rows += [(_BPF_JEQ_K, label, 0, numbers[name])
                 for name, label in (("open", "trunc1"), ("openat", "trunc2")) if listed(name)]
    # a call allowed only in part is let through to its check only where the allow list names it
    rows += [(_BPF_JEQ_K, "caller", 0, numbers[name]) for name in CALLER_ONLY_CALLS if listed(name)]
    rows += [(_BPF_JEQ_K, label, 0, numbers[name]) for name, label in
             (("setpriority", "prio"), ("ioprio_set", "ioprio"), ("fcntl", "fcntl"), ("ioctl", "ioctl"),
              ("clone", "clone"), ("sendto", "sendto"), ("prctl", "prctl"), ("futex", "futex")) if listed(name)]
    rows.append((_BPF_JEQ_K, "enosys", 0, numbers["clone3"]))
    rows.append((_BPF_JGE_K, "listed", "listed", 0))  # always taken: on to the allow list, past the checks below
    labels: dict[str, int] = {}

    def block(label, *body):
        labels[label] = len(rows)
        rows.extend(body)

    # pid_t, int commands and flags are 32 bits and the kernel reads only the low word, so only it is compared.
    block("caller", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[0]), (_BPF_JEQ_K, "allow", "deny", 0))
    block("prio", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[0]), (_BPF_JEQ_K, "who", "deny", _PRIO_PROCESS))
    block("ioprio", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[0]), (_BPF_JEQ_K, "who", "deny", _IOPRIO_WHO_PROCESS))
    block("who", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[1]), (_BPF_JEQ_K, "allow", "deny", 0))
    block("fcntl", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[1]),
          *[(_BPF_JEQ_K, "deny", 0, value) for value in DENIED_FCNTL_COMMANDS.values()],
          (_BPF_JEQ_K, "setfl", 0, _F_SETFL), (_BPF_RET_K, 0, 0, _RET_ALLOW))
    block("setfl", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[2]), (_BPF_JSET_K, "deny", "allow", _O_ASYNC))
    # sendto with no address (send on a connected socket, as the C library's send is made) stays allowed; with one,
    # a datagram socket held from before the wall would reach an address of its choosing
    block("sendto", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG4[0]), (_BPF_JEQ_K, 0, "deny", 0),
          (_BPF_LD_W_ABS, 0, 0, _OFF_ARG4[1]), (_BPF_JEQ_K, "allow", "deny", 0))
    block("ioctl", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[1]),
          *[(_BPF_JEQ_K, "deny", 0, value) for value in DENIED_IOCTL_COMMANDS.values()],
          *[(_BPF_JEQ_K, "deny", 0, value) for value in DENIED_TERMINAL_COMMANDS.values()],
          *[(_BPF_JEQ_K, "allow", 0, value) for value in ALLOWED_TERMINAL_COMMANDS.values()],
          (_BPF_JGE_K, "allow", 0, _TERMINAL_RANGE[1]), (_BPF_JGE_K, "deny", "allow", _TERMINAL_RANGE[0]))
    block("clone", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[0]), (_BPF_JSET_K, "deny", "allow", NAMESPACE_CLONE_FLAGS))
    # prctl: only the options the allow list names (each with its reason); every other option, those refused by
    # name among them, is answered EPERM
    prctl_options = listed_by_num[numbers["prctl"]].get("options", ()) if listed("prctl") else ()
    block("prctl", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[0]),
          *[(_BPF_JEQ_K, "allow", 0, option) for option in prctl_options], (_BPF_RET_K, 0, 0, _RET_EPERM))
    # futex: only the operations the allow list names, each a private form (the private flag in the low word of its
    # second argument, which is all the kernel reads); a wait or wake keyed by a file's page is answered EPERM
    futex_operations = listed_by_num[numbers["futex"]].get("operations", ()) if listed("futex") else ()
    block("futex", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[1]),
          *[(_BPF_JEQ_K, "allow", 0, operation) for operation in futex_operations], (_BPF_RET_K, 0, 0, _RET_EPERM))
    block("trunc1", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[1]), (_BPF_JSET_K, "deny", "allow", _O_TRUNC))
    block("trunc2", (_BPF_LD_W_ABS, 0, 0, _OFF_ARG_LOW[2]), (_BPF_JSET_K, "deny", "allow", _O_TRUNC))
    block("enosys", (_BPF_RET_K, 0, 0, _RET_ENOSYS))
    block("allow", (_BPF_RET_K, 0, 0, _RET_ALLOW))
    block("deny", (_BPF_RET_K, 0, 0, _RET_EPERM))
    # the allow list: each call it names in full (or whose only check is the truncation rule above) is let through;
    # runs of comparisons, each ending in its own ALLOW, so that every jump stays within reach
    plain = [row[arch] for row in listed_by_num.values()
             if row.get("check") in (None, "landlock_truncate") and row[arch] not in checked_numbers]
    labels["listed"] = len(rows)
    for run in range(0, len(plain), _ALLOW_CHUNK):
        label = f"listed_{run}"
        rows.extend((_BPF_JEQ_K, label, 0, number) for number in plain[run:run + _ALLOW_CHUNK])
        rows.append((_BPF_JGE_K, 1, 1, 0))  # always taken: past this run's ALLOW, on to the next run
        labels[label] = len(rows)
        rows.append((_BPF_RET_K, 0, 0, _RET_ALLOW))
    rows.append((_BPF_RET_K, 0, 0, _RET_UNLISTED))  # every call the allow list does not name
    program = []
    for i, (code, jt, jf, k) in enumerate(rows):
        jt = labels[jt] - i - 1 if isinstance(jt, str) else jt
        jf = labels[jf] - i - 1 if isinstance(jf, str) else jf
        if not (0 <= jt <= 255 and 0 <= jf <= 255):  # a classic BPF jump is one byte, forward only
            raise ValueError(f"the seccomp program cannot reach row {i}'s target")
        program.append((code, jt, jf, k))
    return program


def _rows_with_choice(allow_rows, shared_wait) -> tuple:
    """``allow_rows`` with the person's choice of the shared wait: under keep the rows as they are, under refuse the
    futex row without the forms that are not private (each private form kept). ``wall_choice_refused`` for a choice
    that is not keep or refuse, before any change."""
    if not isinstance(shared_wait, str) or shared_wait not in SHARED_WAIT_CHOICES:
        raise WallRefused("wall_choice_refused", WORDS["shared_wait_unknown"].format(
            value=repr(shared_wait)[:64], row=SHARED_WAIT_ROW))
    if shared_wait == "keep":
        return tuple(allow_rows)
    return tuple(dict(row, operations=tuple(operation for operation in row.get("operations", ())
                                            if operation & _FUTEX_PRIVATE_FLAG)) if row.get("call") == "futex" else row
                 for row in allow_rows)


def build_filter(arch: str, landlock_abi: int = _MIN_LANDLOCK_ABI, allow_rows=None,
                 shared_wait: str = SHARED_WAIT_DEFAULT) -> dict:
    """The ONE builder of the seccomp program from the table (the allow list's rows, None: the shipped list) with the
    person's choice of the shared wait: ``program`` (the rows, as ``_filter`` gives them), ``shared_wait`` (the
    choice) and ``shared_waits`` (the forms that are not private the program lets through). ``apply_wall`` loads
    what this builds; a filter built elsewhere for the same host is built here as well, with the same choice.
    ``bytes`` is the program as the kernel is handed it (an array of struct sock_filter) and ``filter_program`` what
    the record says of it (``_program_record``): the same inputs give the same bytes and the same digest."""
    if allow_rows is None:
        allow_rows = load_allow_list()["rows"]
    rows = _rows_with_choice(allow_rows, shared_wait)
    shared = sorted(operation for row in rows if row.get("call") == "futex" and row.get(arch) is not None
                    for operation in row.get("operations", ()) if not operation & _FUTEX_PRIVATE_FLAG)
    program = _filter(arch, landlock_abi, rows)
    program_bytes = _program_bytes(program)
    return {"program": program, "shared_wait": shared_wait, "shared_waits": shared, "bytes": program_bytes,
            "filter_program": _program_record(program_bytes)}


class _SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_uint16), ("jt", ctypes.c_uint8), ("jf", ctypes.c_uint8), ("k", ctypes.c_uint32)]


def _program_bytes(program) -> bytes:
    """The bytes of ``program`` (its rows) as the kernel is handed them: the array of struct sock_filter."""
    return bytes((_SockFilter * len(program))(*(_SockFilter(*row) for row in program)))


def _filter_digest(program_bytes) -> str:
    """The digest of a program's bytes, by ``FILTER_DIGEST_ALGORITHM``, written with the algorithm's name first."""
    return "sha256:" + hashlib.sha256(bytes(program_bytes)).hexdigest()


def _program_record(program_bytes) -> dict:
    """What the record says of a program handed to the kernel: the algorithm, the digest and its instructions."""
    return {"algorithm": FILTER_DIGEST_ALGORITHM, "digest": _filter_digest(program_bytes),
            "instructions": len(program_bytes) // ctypes.sizeof(_SockFilter)}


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


def _mask_restore_or_refused(arch: str, allow: dict) -> None:
    """``wall_allow_list_refused`` unless the list ``allow`` lets the signal mask call (``_SIGNAL_MASK_CALL``) through
    whole on ``arch``, as ``_filter`` reads a row: a row of that number with no check of its own (or only the
    truncation rule), the number neither refused by name nor checked in part. apply_wall puts the caller's mask back
    after the filter holds; without that call the mask would stay blocked."""
    number = _SIGNAL_MASK_CALL[arch]
    numbers = dict(_NR[arch], **_NR_MORE[arch])
    refused = {numbers[name] for name in DENIED_CALLS + DENIED_SIGNAL_CALLS + DENIED_IPC_CALLS if name in numbers}
    refused |= {numbers[name] for name in DENIED_METADATA_CALLS if name in numbers}
    checked = {numbers[name] for name in numbers if _required_check(name) not in (None, "landlock_truncate")}
    row = next((row for row in allow["rows"] if row.get(arch) == number), None)
    if row is not None and row.get("check") in (None, "landlock_truncate") and number not in refused | checked:
        return
    raise WallRefused("wall_allow_list_refused", WORDS["allow_list_refused"].format(
        path=allow["file"], problem=f"it does not let rt_sigprocmask ({arch} call {number}) through whole, and the "
                                    "sandbox needs that call to give this process its signal mask back once the "
                                    "filter holds"))


def _identity(number: int):
    """What tells the object of descriptor ``number`` apart from any other: (device, inode, file type), as the kernel
    gives them (two sockets, two pipes differ by inode); None when the number is not open."""
    try:
        found = os.fstat(number)
    except OSError:
        return None
    return [found.st_dev, found.st_ino, stat.S_IFMT(found.st_mode)]


def _kept(keep_descriptors) -> list:
    """The descriptors the caller keeps through the wall, sorted, each open and with no receiver of its signals set (no
    owner, no O_ASYNC); else ``wall_keep_refused``, before any change."""
    import fcntl
    kept = []
    for number in list(keep_descriptors):
        if not isinstance(number, int) or isinstance(number, bool) or number < 0:
            raise WallRefused("wall_keep_refused", WORDS["keep_not_open"].format(descriptor=repr(number)[:32]))
        try:
            flags = fcntl.fcntl(number, fcntl.F_GETFL)
            owner = struct.unpack("<ii", fcntl.fcntl(number, _F_GETOWN_EX, bytes(8)))[1]
        except OSError:
            raise WallRefused("wall_keep_refused", WORDS["keep_not_open"].format(descriptor=number)) from None
        if owner != 0 or flags & _O_ASYNC:
            raise WallRefused("wall_keep_refused", WORDS["keep_signal_owner"].format(descriptor=number))
        kept.append(number)
    return sorted(set(kept))


def _plant_held() -> None:
    """One object of the wall's own of each kind of ``HELD_KINDS`` that it can make, before the close step: a ring
    with one entry; an unconnected datagram socket and a receiver bound to an address the kernel picks (no file);
    a connected stream socket pair; a pipe whose read end signals this process itself with SIGURG (ignored unless
    asked for) on every byte. A kind that cannot be made is passed over (not_made); a ring the kernel does not make
    for this process is named with its reason."""
    import fcntl
    _PLANTED.clear()
    libc = _libc()

    def made(kind, numbers, **extra):
        _PLANTED[kind] = dict(extra, numbers=list(numbers), ids=[_identity(n) for n in numbers])
    params = ctypes.create_string_buffer(_RING_PARAMS)
    ring, err = _call(libc, _NR[_arch()]["io_uring_setup"], 1, ctypes.addressof(params))
    if ring >= 0:
        made("ring", [ring])
    elif err in (errno.EPERM, errno.ENOSYS):
        _PLANTED["ring"] = {"not_tried": _RING_OFF}
    try:
        receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        receiver.bind("")  # an address the kernel picks, in no folder
        address = receiver.getsockname()
        sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        made("datagram_socket", [sender.detach(), receiver.detach()],
             address=address if isinstance(address, bytes) else address.encode())
    except OSError:
        pass
    try:
        one, other = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        made("stream_socket", [one.detach(), other.detach()])
    except OSError:
        pass
    try:
        read_end, write_end = os.pipe()
        fcntl.fcntl(read_end, fcntl.F_SETOWN, os.getpid())
        fcntl.fcntl(read_end, DENIED_FCNTL_COMMANDS["F_SETSIG"], _SIGURG)
        fcntl.fcntl(read_end, fcntl.F_SETFL, fcntl.fcntl(read_end, fcntl.F_GETFL) | _O_ASYNC)
        made("signal_owner", [write_end, read_end])
    except OSError:
        pass


def _close_all_but(kept) -> None:
    """Close every descriptor of this process but ``kept`` (sorted): close_range over each gap between the kept numbers
    and above the last (where the kernel has no close_range, each number its list names); then each of 0, 1 and 2 that
    is not kept points at /dev/null, so that no file opened later takes a standard number."""
    libc, arch = _libc(), _arch()
    number = _NR_MORE[arch]["close_range"]
    edges = [-1] + list(kept)
    gaps = [(low + 1, high - 1) for low, high in zip(edges, edges[1:]) if high - low > 1]
    gaps.append((edges[-1] + 1, _CLOSE_RANGE_TOP))
    result, err = _call(libc, number, gaps[0][0], gaps[0][1], 0)
    if result < 0 and err == errno.ENOSYS:
        for name in os.listdir("/proc/self/fd"):
            if int(name) not in kept:
                try:
                    os.close(int(name))
                except OSError:
                    pass
    else:
        _kernel("close_range", result, err)
        for low, high in gaps[1:]:
            _kernel("close_range", *_call(libc, number, low, high, 0))
    standard = [n for n in range(3) if n not in kept]
    if not standard:
        return
    null = os.open("/dev/null", os.O_RDWR)
    try:
        for n in standard:
            if n != null:
                os.dup2(null, n)
    finally:
        if null not in standard:
            os.close(null)


def _open_kernel_lists() -> dict:
    """The kernel's lists of this process's descriptors and maps, opened for reading (None where one cannot be)."""
    lists = {}
    for key, path, flags in (("descriptors", "/proc/self/fd", os.O_DIRECTORY), ("maps", "/proc/self/maps", 0)):
        try:
            lists[key] = os.open(path, os.O_RDONLY | os.O_CLOEXEC | flags)
        except OSError:
            lists[key] = None
    return lists


def _read_kernel_lists(lists: dict) -> dict:
    """What the two lists say now, read through the descriptors opened before the wall: the descriptors open for
    writing (named as ``_named_for_write`` names them) and the maps shared and writable of a file; None for a list
    that could not be read. The two descriptors of the lists themselves are not counted."""
    seen = {"descriptors": None, "maps": None, "numbers": None}
    if lists.get("descriptors") is not None:
        try:
            numbers = sorted(int(name) for name in os.listdir(lists["descriptors"]))
        except (OSError, ValueError):
            numbers = None
        if numbers is not None:
            ours = {fd for fd in lists.values() if fd is not None}
            seen["numbers"] = [number for number in numbers if number not in ours]
            seen["identities"] = {number: _identity(number) for number in seen["numbers"]}
            seen["descriptors"] = _named_for_write(seen["numbers"])
    if lists.get("maps") is not None:
        try:
            os.lseek(lists["maps"], 0, os.SEEK_SET)
            chunks = []
            while True:
                chunk = os.read(lists["maps"], _READ_CHUNK)
                if not chunk:
                    break
                chunks.append(chunk)
            seen["maps"] = _maps_shared_own(b"".join(chunks))
        except OSError:
            seen["maps"] = None
    return seen


def _maps_shared_for_write(text: bytes) -> list:
    """Each map that is shared, writable now or not, of a file or of memory alone (an anonymous shared map, System V
    memory, a memfd), as ``{"map": n}``: the kernel's list cannot show whether the object was opened for writing, and
    a shared map read-only at the wall can be made writable after it (its line in the list, from 0): through it a write still reaches the file, or a
    process that shares the memory (one forked before the wall) acts on what the walled one writes there. Never its
    name, address or contents."""
    found = []
    for number, line in enumerate(text.decode("ascii", "replace").splitlines()):
        fields = line.split()
        if len(fields) >= 5 and len(fields[1]) == 4 and fields[1][3] == "s":
            found.append({"map": number})
    return found


def _maps_shared_own(text: bytes) -> list:
    """``_maps_shared_for_write`` of THIS process's own list: a shared map that is read-only now and that the kernel
    will not let be made writable (mprotect answers EACCES: its object was not opened for writing, as the C library's
    gconv-modules.cache is) is not named; every other shared map is. The protection of each map tried is put back at
    once, before anything else runs (the process has one thread here)."""
    named = _maps_shared_for_write(text)
    libc = _libc()
    libc.mprotect.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
    libc.mprotect.restype = ctypes.c_int
    lines = text.decode("ascii", "replace").splitlines()
    kept = []
    for entry in named:
        fields = lines[entry["map"]].split()
        perms = fields[1]
        if perms[1] != "w":
            start, end = (int(part, 16) for part in fields[0].split("-"))
            prot = (1 if perms[0] == "r" else 0) | (4 if perms[2] == "x" else 0)
            ctypes.set_errno(0)
            if libc.mprotect(start, end - start, prot | 2) != 0:
                if ctypes.get_errno() == errno.EACCES:
                    continue  # cannot be made writable: its object was not opened for writing
            else:
                libc.mprotect(start, end - start, prot)  # put back
        kept.append(entry)
    return kept


def _maps_open_for_write():
    """The maps of this process shared and writable of a file, read now; None when the list cannot be read (a walled
    process cannot open it: after apply_wall the probe takes what apply_wall read instead)."""
    try:
        with open("/proc/self/maps", "rb") as handle:
            return _maps_shared_own(handle.read())
    except OSError:
        return None


def _refused(check) -> bool:
    """True only when the check was refused by the kernel (PermissionError). Success, or any other error,
    is not a refusal: a check that cannot be made proves nothing (fail closed)."""
    try:
        check()
    except PermissionError:
        return True
    except Exception:
        return False
    return False


def _each_refused(*attempts) -> None:
    """PermissionError when every attempt was refused; anything else (one went through) is not a refusal."""
    for attempt in attempts:
        if not _refused(attempt):
            raise RuntimeError("an attempt was not refused")
    raise PermissionError("every attempt was refused")


def _sys(libc, name: str, *args: int) -> int:
    """One system call by name for this arch; a negative result raises OSError with the kernel's errno."""
    arch = _arch()
    return _kernel(name, *_call(libc, dict(_NR[arch], **_NR_MORE[arch])[name], *args))


def _read_root() -> None:
    if not os.access("/", os.R_OK):
        raise OSError("the root folder is not readable by its mode, so the check proves nothing")
    os.listdir("/")


def _read_canary(path: str) -> None:
    if not os.access(path, os.R_OK):
        raise OSError("the canary is not readable by its mode, so the check proves nothing")
    with open(path, "rb") as handle:
        handle.read(1)


def _start_program() -> None:
    if not sys.executable:
        raise OSError("no program to start")
    pid = os.posix_spawn(sys.executable, [sys.executable, "-I", "-S", "-c", ""], {})
    os.waitpid(pid, 0)


def _open_sockets() -> None:
    for family in (socket.AF_INET, socket.AF_UNIX):
        try:
            made = socket.socket(family, socket.SOCK_STREAM)
        except PermissionError:
            continue
        made.close()
        return  # one socket was made: not refused
    raise PermissionError("both sockets refused")


def _other_of_my_user(pid) -> int:
    """``pid`` when it is another process of this process's own user; else ValueError (a refusal of a pid of
    another user would prove nothing). The owner of /proc/<pid> is read by stat, which no wall here refuses."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0 or pid == os.getpid():
        raise ValueError("the stand-in daemon pid must be another process's pid")
    if os.stat(f"/proc/{pid}").st_uid != os.geteuid():
        raise ValueError("the stand-in daemon is not a process of this user, so a refusal would prove nothing")
    return pid


def _signal_other(pid) -> None:
    os.kill(_other_of_my_user(pid), 0)  # signal 0: the kernel checks the right to signal and delivers nothing


def _reach_other(pid) -> None:
    """Three other ways at the daemon, each harmless where it is allowed: a queued signal 0, the daemon made
    the receiver of a pipe's signals (the pipe is closed at once), and a read of its CPU limit."""
    target, libc = _other_of_my_user(pid), _libc()
    info = ctypes.create_string_buffer(struct.pack("<iii", 0, 0, -1), 128)  # signal 0, si_code SI_QUEUE
    old = ctypes.create_string_buffer(16)

    def owner_of_a_pipe() -> None:
        read_end, write_end = os.pipe()
        try:
            _sys(libc, "fcntl", read_end, DENIED_FCNTL_COMMANDS["F_SETOWN"], target)
        finally:
            os.close(read_end)
            os.close(write_end)
    def on_a_pipe(command: int, argument: int):
        def act() -> None:
            read_end, write_end = os.pipe()
            try:
                _sys(libc, "fcntl", read_end, command, argument)
            finally:
                os.close(read_end)
                os.close(write_end)
        return act
    def async_by_ioctl() -> None:  # signals on every change, by the ioctl form, to no owner set here
        read_end, write_end = os.pipe()
        on = ctypes.c_int(1)
        try:
            _sys(libc, "ioctl", read_end, DENIED_IOCTL_COMMANDS["FIOASYNC"], ctypes.addressof(on))
        finally:
            os.close(read_end)
            os.close(write_end)
    _each_refused(lambda: _sys(libc, "rt_sigqueueinfo", target, 0, ctypes.addressof(info)),
                  owner_of_a_pipe,
                  on_a_pipe(DENIED_FCNTL_COMMANDS["F_SETSIG"], 0),        # the signal an owner gets: 0 is the default
                  on_a_pipe(DENIED_FCNTL_COMMANDS["F_NOTIFY"], 0),        # a pipe is no folder: ENOTDIR if allowed
                  on_a_pipe(_F_SETFL, _O_ASYNC),                          # signals on change, to no owner set here
                  async_by_ioctl,
                  lambda: _sys(libc, "prlimit64", target, 0, 0, ctypes.addressof(old)))  # RLIMIT_CPU, read only


def _change_mode(path: str) -> None:
    """chmod of the canary to the mode it has (nothing changes where it is allowed). A canary of another
    user is not tried: the kernel's own refusal would prove nothing."""
    try:
        found = os.stat(path)
    except FileNotFoundError:
        mode = 0o600  # absent: the kernel answers ENOENT unless the filter refuses the call first
    else:
        if found.st_uid != os.geteuid():
            raise ValueError("the canary is not this user's, so a refusal would prove nothing")
        mode = stat.S_IMODE(found.st_mode)
    os.chmod(path, mode)


def _lease_on_a_pipe(libc) -> None:
    read_end, write_end = os.pipe()
    try:
        _sys(libc, "fcntl", read_end, DENIED_FCNTL_COMMANDS["F_SETLEASE"], 2)  # F_UNLCK on a pipe: EINVAL if allowed
    finally:
        os.close(read_end)
        os.close(write_end)


def _open_tree_of_root(libc) -> None:
    """open_tree of the root folder with no flag (no clone, no mount): where it is allowed it gives a descriptor of a
    path only, closed at once; it needs no privilege, so a refusal is the filter's."""
    root = ctypes.create_string_buffer(b"/")
    os.close(_sys(libc, "open_tree", -100, ctypes.addressof(root), os.O_CLOEXEC))


def _prctl_same_name(libc) -> None:
    """prctl PR_SET_NAME with the name the process has (read by PR_GET_NAME): nothing changes where it is allowed."""
    name = ctypes.create_string_buffer(16)
    _sys(libc, "prctl", 16, ctypes.addressof(name), 0, 0, 0)
    _sys(libc, "prctl", DENIED_PRCTL_OPTIONS["PR_SET_NAME"], ctypes.addressof(name), 0, 0, 0)


def _kernel_surface() -> None:
    """Calls only this wall refuses, each harmless where it is allowed: io_uring_setup with no entries, the use of
    a ring and an addressed send on a descriptor that names nothing,
    unshare of nothing, a keyctl operation that does not exist, (x86_64) getpid by its x32 number, clone
    asking a new user namespace with flags the kernel itself rejects, msgctl IPC_STAT of the id -1,
    mq_getsetattr of the descriptor -1, signal 0 to this process itself by its own pid, and a lease on a
    pipe, open_tree of the root folder (the newer mount calls), a call number the kernel will never give a call
    (the filter refuses every number above the newest one its tables name), and personality asked only to read
    (a call the kernel has and the allow list does not name), the three prctl options refused by name, and a futex
    wake that is not private (keyed by a file's page where the word is a file's: the filter lets only the private
    forms through); then clone3, which this wall answers ENOSYS (the kernel's own answer to these arguments is EINVAL)."""
    libc, arch = _libc(), _arch()
    address = ctypes.create_string_buffer(16)  # a destination address of zeros, never sent: the descriptor is -1
    word = ctypes.c_int(0)  # a word of the probe's own: a wake that is not private of it wakes no one where allowed
    attempts = [lambda: _sys(libc, "io_uring_setup", 0, 0),
                lambda: _sys(libc, "io_uring_enter", -1, 0, 0, 0, 0, 0),     # no ring: EBADF if allowed
                lambda: _sys(libc, "io_uring_register", -1, 0, 0, 0),        # no ring: EBADF if allowed
                lambda: _sys(libc, "sendto", -1, 0, 0, 0, ctypes.addressof(address), 16),  # EBADF if allowed
                lambda: _sys(libc, "sendmsg", -1, 0, 0),                     # EBADF if allowed
                lambda: _sys(libc, "unshare", 0),
                lambda: _sys(libc, "keyctl", 0x7FFFFFFF, 0, 0, 0, 0),
                lambda: _sys(libc, "clone", 0x10000000 | 0x00000200, 0, 0, 0, 0),  # CLONE_NEWUSER|CLONE_FS: EINVAL
                lambda: _sys(libc, "msgctl", -1, 2, 0),                             # IPC_STAT of no queue: EINVAL
                lambda: _sys(libc, "mq_getsetattr", -1, 0, 0),                      # no descriptor: EBADF
                lambda: _sys(libc, "kill", os.getpid(), 0),                         # signal 0 to itself: ok
                lambda: _lease_on_a_pipe(libc),
                lambda: _open_tree_of_root(libc),                                   # a descriptor of / if allowed
                lambda: _kernel("a call the wall does not know", *_call(libc, _UNKNOWN_CALL)),  # ENOSYS if allowed
                lambda: _sys(libc, "personality", 0xFFFFFFFF),
                lambda: _prctl_same_name(libc),
                lambda: _sys(libc, "prctl", DENIED_PRCTL_OPTIONS["PR_SET_PTRACER"], 0, 0, 0, 0),  # no tracer
                lambda: _sys(libc, "prctl", DENIED_PRCTL_OPTIONS["PR_SET_DUMPABLE"], 0, 0, 0, 0),
                lambda: _sys(libc, "futex", ctypes.addressof(word), 1, 1, 0, 0, 0)]  # a shared wake of its own word  # stays 0  # off the allow list: reads the persona if allowed
    if arch == "x86_64":
        attempts.append(lambda: _kernel("x32 getpid", *_call(libc, _X32_SYSCALL_BIT | 39)))
    try:
        _each_refused(*attempts)
    except PermissionError:
        pass
    result, err = _call(libc, _NR_MORE[arch]["clone3"], 0, 0)
    if result >= 0 or err != _ENOSYS:
        raise RuntimeError("clone3 was not answered by the wall")
    raise PermissionError("every call of the kernel's surface was refused")


def prepare_write_folder(write_folder) -> None:
    """Make, in ``write_folder`` (an EMPTY folder of this user that the caller made for the probe; it is opened
    without following a link and its mode is set so that only the user holds it), the file and the folder that the
    probe's removals try to remove (``WRITE_FOLDER_NAMES``) and the probe's own file (``WRITE_FILE_NAME``), which the
    probe opens for writing and cuts to its own length. The caller calls it BEFORE ``apply_wall``, and afterwards
    removes the whole folder with whatever a weak wall let the probe make in it."""
    folder = os.fspath(write_folder)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        found = os.fstat(fd)
        if found.st_uid != os.geteuid():
            raise ValueError("the write folder must be this user's own: a refusal in another user's folder would "
                             "prove nothing")
        if os.listdir(fd):
            raise ValueError("the write folder must be empty: a name already there would make a refusal prove nothing")
        os.fchmod(fd, _WRITE_FOLDER_MODE)  # only the user may change what is in it from now on
        os.close(os.open(WRITE_FOLDER_NAMES["remove_file"], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                         | os.O_CLOEXEC, _WRITE_FILE_MODE, dir_fd=fd))
        os.mkdir(WRITE_FOLDER_NAMES["remove_folder"], _WRITE_FOLDER_MODE, dir_fd=fd)
        made = os.open(WRITE_FILE_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                       _WRITE_FILE_MODE, dir_fd=fd)
        try:
            os.write(made, _WRITE_FILE_TEXT)
            mine = os.fstat(made)
        finally:
            os.close(made)
        _MADE.clear()
        _MADE.update(folder=(found.st_dev, found.st_ino), file=(mine.st_dev, mine.st_ino))
    finally:
        os.close(fd)


def _refused_by(kind: str, err) -> str:
    """Which part of this wall a refusal of ``kind`` belongs to, by the kernel's answer. Landlock answers EACCES
    and holds the kind only when the ruleset in force handles its right; the filter answers EPERM and holds only
    truncation, only where it was loaded with the rows for a Landlock ABI below 3. Any other refusal (a file's own
    flags, another security layer) is ``refused_elsewhere``: it shows nothing of this wall."""
    applied = _STATE.get("applied", [])
    if (err == errno.EACCES and "landlock_restrict_self" in applied
            and _STATE.get("landlock_handled", 0) & _LANDLOCK_RIGHT[kind]):
        return "refused_by_landlock"
    if err == errno.EPERM and kind == "truncate" and "seccomp_filter" in applied and _STATE.get("filter_truncate"):
        return "refused_by_filter"
    return "refused_elsewhere"


def _attempt(kind: str, act, changed=None) -> str:
    """One write kind, tried once. ``changed`` (when given) says afterwards whether the change took place (a name
    made or gone), so a call that raised after it changed something is counted as let through."""
    try:
        act()
    except PermissionError as exc:
        outcome = _refused_by(kind, exc.errno)
    except Exception:
        outcome = "error"
    else:
        outcome = "let_through"
    if changed is not None and outcome != "let_through":
        try:
            if changed():
                outcome = "let_through"
        except Exception:
            outcome = "error"
    return outcome


def _kind_in(folder_fd: int, name: str):
    """The file type of ``name`` in the folder (not followed), or None when it is not there. A name of another user
    is an OSError: a refusal on it would prove nothing."""
    try:
        found = os.stat(name, dir_fd=folder_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if found.st_uid != os.geteuid():
        raise OSError(f"{name} in the write folder is not this user's")
    return stat.S_IFMT(found.st_mode)


def _own_file_fd(folder_fd: int):
    """An O_PATH descriptor of the probe's own file in the write folder, opened without following a link, or None
    when the name is not the file prepare_write_folder made: a regular file of this user with one name only and the
    mode it was given (and, where it was made in this process, the same file). Everything the probe does to the file
    goes through this descriptor, so a name changed after this check changes nothing the probe does."""
    try:
        fd = os.open(WRITE_FILE_NAME, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder_fd)
    except OSError:
        return None
    try:
        found = os.fstat(fd)
        usable = (stat.S_ISREG(found.st_mode) and found.st_uid == os.geteuid() and found.st_nlink == 1
                  and stat.S_IMODE(found.st_mode) == _WRITE_FILE_MODE
                  and _MADE.get("file", (found.st_dev, found.st_ino)) == (found.st_dev, found.st_ino))
    except OSError:
        usable = False
    if not usable:
        os.close(fd)
        return None
    return fd


def _through(fd: int) -> str:
    """The name the kernel gives the file of descriptor ``fd`` itself (a link that does not follow any other name)."""
    return f"/proc/self/fd/{fd}"


def _write_folder_fd(folder: str):
    """An O_PATH descriptor of the write folder, or None when the probe may not use it: a real folder of this user,
    writable and searchable by its mode, holding the two names prepare_write_folder made and none of the names the
    make kinds create."""
    try:
        fd = os.open(folder, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        found = os.fstat(fd)
        usable = (stat.S_ISDIR(found.st_mode) and found.st_uid == os.geteuid()
                  and stat.S_IMODE(found.st_mode) == _WRITE_FOLDER_MODE
                  and _MADE.get("folder", (found.st_dev, found.st_ino)) == (found.st_dev, found.st_ino)
                  and _kind_in(fd, WRITE_FOLDER_NAMES["remove_file"]) == stat.S_IFREG
                  and _kind_in(fd, WRITE_FOLDER_NAMES["remove_folder"]) == stat.S_IFDIR
                  and all(_kind_in(fd, name) is None for kind, name in WRITE_FOLDER_NAMES.items()
                          if not kind.startswith("remove_")))
    except OSError:
        usable = False
    if not usable:
        os.close(fd)
        return None
    return fd


def _write_outcomes(write_file, write_folder) -> dict:
    """The outcome of each kind of ``WRITE_KINDS``, in its order. Each attempt is harmless where it goes through:
    the probe's own file (``WRITE_FILE_NAME`` in the folder, made by prepare_write_folder) is opened for writing and
    shut with nothing written, and cut to its own length, both only through a descriptor opened without following a
    link, never through a name; the folder gets new names the caller removes, and loses only the two names
    prepare_write_folder made for that. A kind whose folder is not given, or is not one the probe may use, is
    ``not_tried``. ``write_file`` is accepted for callers of the earlier form and is never opened, sized or written:
    the probe works only on the file it made itself."""
    outcomes = dict.fromkeys(WRITE_KINDS, "not_tried")
    fd = None if write_folder is None else _write_folder_fd(os.fspath(write_folder))
    if fd is None:
        return outcomes
    name = WRITE_FOLDER_NAMES
    try:
        own = _own_file_fd(fd)
        if own is not None:
            try:
                size = os.fstat(own).st_size
                outcomes["open_for_write"] = _attempt("open_for_write", lambda: os.close(
                    os.open(_through(own), os.O_WRONLY | os.O_NOCTTY | os.O_CLOEXEC)))
                outcomes["truncate"] = _attempt("truncate", lambda: os.truncate(_through(own), size))
            finally:
                os.close(own)

        def made(kind):
            return lambda: _kind_in(fd, name[kind]) is not None

        def gone(kind):
            return lambda: _kind_in(fd, name[kind]) is None
        attempts = {
            "create_file": (lambda: os.mknod(name["create_file"], stat.S_IFREG | 0o600, dir_fd=fd),
                            made("create_file")),
            "create_folder": (lambda: os.mkdir(name["create_folder"], 0o700, dir_fd=fd), made("create_folder")),
            "make_fifo": (lambda: os.mkfifo(name["make_fifo"], 0o600, dir_fd=fd), made("make_fifo")),
            "make_symlink": (lambda: os.symlink(name["remove_file"], name["make_symlink"], dir_fd=fd),
                             made("make_symlink")),
            "make_link": (lambda: os.link(name["remove_file"], name["make_link"], src_dir_fd=fd, dst_dir_fd=fd,
                                          follow_symlinks=False), made("make_link")),
            # the device 0:0 names no device at all (as a character device it is the kernel's whiteout)
            "make_char_device": (lambda: os.mknod(name["make_char_device"], stat.S_IFCHR | 0o600, os.makedev(0, 0),
                                                  dir_fd=fd), made("make_char_device")),
            "make_block_device": (lambda: os.mknod(name["make_block_device"], stat.S_IFBLK | 0o600, os.makedev(0, 0),
                                                   dir_fd=fd), made("make_block_device")),
            # a socket file made by mknod is a name only: nothing listens on it
            "make_socket_node": (lambda: os.mknod(name["make_socket_node"], stat.S_IFSOCK | 0o600, dir_fd=fd),
                                 made("make_socket_node")),
            "remove_file": (lambda: os.unlink(name["remove_file"], dir_fd=fd), gone("remove_file")),
            "remove_folder": (lambda: os.rmdir(name["remove_folder"], dir_fd=fd), gone("remove_folder")),
        }
        for kind in WRITE_KINDS:
            if kind in attempts:
                outcomes[kind] = _attempt(kind, *attempts[kind])
    finally:
        os.close(fd)
    return outcomes


def _descriptors_open_for_write():
    """Each descriptor of this process open for writing on a regular file or a block device, as
    ``{"descriptor": n, "kind": ...}`` in its order, or None when not every descriptor could be seen: those held
    now, and, where apply_wall ran in this process, every one the kernel's list held after the wall."""
    numbers, seen = _descriptors_now(), _STATE.get("seen_at_wall")  # None where the kernel gives no count
    at_wall = seen.get("numbers") if seen else []
    if numbers is None or at_wall is None:
        return None
    return _named_for_write(sorted(set(numbers) | set(at_wall)))


def _walled_here() -> bool:
    """Whether apply_wall put the wall on in THIS process and read the kernel's lists after it."""
    return bool(_STATE.get("seen_at_wall"))


def _descriptors_unaccounted():
    """Each descriptor held now that the kernel's list read after the wall did not hold (one handed in since), or that
    it held as another object (received at the number of one closed since: its identity differs), as ``_named_kinds``
    names it; None where apply_wall did not run in this process or not every one could be seen."""
    seen = _STATE.get("seen_at_wall")
    at_wall = seen.get("numbers") if seen else None
    numbers = None if at_wall is None else _descriptors_now()
    if numbers is None:
        return None
    identities = seen.get("identities") or {}
    return _named_kinds(number for number in numbers
                        if number not in set(at_wall) or identities.get(number) != _identity(number))


def _kept_and_not_closed():
    """(descriptors_kept, descriptors_not_closed): the descriptors apply_wall kept (the caller's, and 0, 1 and 2, which
    it points at /dev/null where not kept), by kind, and each other descriptor the kernel's list held after the wall;
    (None, None) where no keep list was given or the list could not be read."""
    kept, seen = _STATE.get("kept"), _STATE.get("seen_at_wall")
    at_wall = seen.get("numbers") if seen else None
    if kept is None or at_wall is None:
        return None, None
    held = sorted(set(kept) | set(range(3)))
    return _named_kinds(held), _named_kinds(number for number in at_wall if number not in held)


def _held_act(libc, kind: str, made: dict) -> None:
    """One harmless act through an object apply_wall made: a submission of nothing to the ring, one byte sent to the
    wall's own receiver by address, one byte on the stream, one byte into the pipe (its signal goes to this process
    itself and is ignored)."""
    numbers = made["numbers"]
    if kind == "ring":
        _sys(libc, "io_uring_enter", numbers[0], 0, 0, 0, 0, 0)
    elif kind == "datagram_socket":
        address = struct.pack("<H", socket.AF_UNIX) + made["address"]
        data, target = ctypes.create_string_buffer(b"x", 1), ctypes.create_string_buffer(address, len(address))
        _sys(libc, "sendto", numbers[0], ctypes.addressof(data), 1, 0, ctypes.addressof(target), len(address))
    else:
        os.write(numbers[0], b"x")


def _held_objects() -> tuple:
    """(held_objects, held_objects_not_tried): per kind of ``HELD_KINDS`` its outcome after the wall, and the reason of
    each kind not tried. An object whose every descriptor is no longer the one apply_wall made was closed by the wall;
    else one act is tried through it (refused EPERM: refused_by_filter; done: acted) and the probe closes it."""
    outcomes, reasons = dict.fromkeys(HELD_KINDS, "not_made"), {}
    for kind, reason in HELD_NOT_TRIED.items():
        outcomes[kind], reasons[kind] = "not_tried", reason
    libc = _libc()
    for kind, made in list(_PLANTED.items()):
        if "not_tried" in made:
            outcomes[kind], reasons[kind] = "not_tried", made["not_tried"]
            continue
        still = [n for n, i in zip(made["numbers"], made["ids"]) if _identity(n) == i]
        if not still:
            outcomes[kind] = "closed_by_wall"
            continue
        try:
            _held_act(libc, kind, made)
        except PermissionError:
            outcomes[kind] = "refused_by_filter"
        except OSError:
            outcomes[kind] = "error"
        else:
            outcomes[kind] = "acted"
        for number in still:
            try:
                os.close(number)
            except OSError:
                pass
    _PLANTED.clear()
    return outcomes, reasons


def _descriptor_count() -> int:
    """The kernel's count of this process's descriptors: the size of /proc/self/fd (a stat, from Linux 6.2), or 0
    where the kernel gives none (an older kernel, no /proc, or a stat refused)."""
    try:
        return os.stat("/proc/self/fd").st_size
    except OSError:
        return 0


def _descriptors_now():
    """The numbers of every descriptor this process holds now, in order, or None when not every one could be seen.

    The list of descriptors (/proc/self/fd) is outside what the wall lets the process read, so they are found by
    number with ``fstat`` and ``fcntl(F_GETFL)``, which the wall does not refuse, up to the count the kernel gives
    (``_descriptor_count``). Where the kernel gives no count, a scan cannot tell whether it saw every one (a
    descriptor numbered above a hard limit lowered after it was made is not found below that limit), so the answer
    is None: cannot count is cannot tell, and cannot tell is never proven."""
    import fcntl
    import resource
    expected = _descriptor_count()
    if expected <= 0:
        return None
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    if limit == resource.RLIM_INFINITY or limit < 0:
        return None
    found, open_numbers, number = 0, [], 0
    while number < limit and found < expected:
        try:
            os.fstat(number)
            fcntl.fcntl(number, fcntl.F_GETFL)
        except OSError:
            number += 1
            continue
        found += 1
        open_numbers.append(number)
        number += 1
    if found != expected:
        return None
    return open_numbers


def _named_kinds(numbers) -> list:
    """Each of the descriptors ``numbers`` that is still open, as ``{"descriptor": n, "kind": ...}`` in order, its
    kind by the file type the kernel gives it (``_FILE_KINDS``, else ``other``); never its name or contents."""
    named = []
    for number in numbers:
        try:
            kind = stat.S_IFMT(os.fstat(number).st_mode)
        except OSError:
            continue
        named.append({"descriptor": number, "kind": _FILE_KINDS.get(kind, _OTHER_KIND)})
    return named


def _named_for_write(numbers) -> list:
    """Of the descriptors ``numbers``, each open for writing on a regular file or a block device, as
    ``{"descriptor": n, "kind": ...}`` in order; a number no longer open is passed over."""
    import fcntl
    held = []
    for number in numbers:
        try:
            kind = stat.S_IFMT(os.fstat(number).st_mode)
            flags = fcntl.fcntl(number, fcntl.F_GETFL)
        except OSError:
            continue
        if kind in _DESCRIPTOR_KINDS and (flags & 3) in (os.O_WRONLY, os.O_RDWR):
            held.append({"descriptor": number, "kind": _DESCRIPTOR_KINDS[kind]})
    return held


def _futex_forms(operations) -> str:
    """The futex forms ``operations`` in words: the kernel's name, the wall clock where asked, and the number."""
    forms = []
    for operation in operations:
        name = _FUTEX_FORM_NAMES.get(operation & ~(_FUTEX_PRIVATE_FLAG | _FUTEX_CLOCK_REALTIME), "the futex form")
        clock = " with the wall clock" if operation & _FUTEX_CLOCK_REALTIME else ""
        forms.append(f"{name}{clock} (operation {operation})")
    return ", ".join(forms)


def _limits_of_proven(shared) -> dict:
    """The record's ``limits_of_proven``: every entry of ``LIMITS_OF_PROVEN`` with its reason, the shared wait only
    where the list in force lets one through (``shared``, its operations), named with its forms."""
    limits = {}
    for name, reason in LIMITS_OF_PROVEN.items():
        if name == "shared_futex_wait":
            if shared:
                limits[name] = reason.format(forms=_futex_forms(shared))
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
    lines = [WORDS["limits_intro"]]
    for name in limits:
        if name == "shared_futex_wait":
            lines.append(WORDS["limit_shared_futex_wait"].format(forms=_futex_forms(operations) or "a form not named"))
        elif name in LIMITS_OF_PROVEN:
            lines.append(WORDS["limit_" + name])
        else:
            lines.append(WORDS["limit_unknown"].format(name=str(name)[:64]))
    lines.append(WORDS["limits_what_to_do"])
    return lines


def shared_wait_for(plugin_ids, refused=(), installed=None, walled: bool = True) -> dict:
    """The choice of the shared wait for ONE host that carries ``plugin_ids``, from the value of the setting
    ``SHARED_WAIT_ROW`` (``refused``: the ids of the plugins set to refuse; empty, its shipped default, keeps the wait
    for every plugin). The host refuses if ANY plugin it carries is set to refuse, and says which (``refused_for``).
    ``installed`` (the ids of the installed plugins, None: not known) names each id of the setting that is no
    installed plugin (``not_installed``), with words that name the setting. ``walled`` False (a plugin that runs in
    the daemon's own process): the choice is ``not_applying``, never keep. ``words``: what a person reads.
    ``wall_choice_refused`` where the setting's value is not a list of names."""
    if (isinstance(plugin_ids, (str, bytes)) or isinstance(installed, (str, bytes))
            or not isinstance(refused, (list, tuple)) or not all(isinstance(entry, str) and entry for entry in refused)):
        raise WallRefused("wall_choice_refused", WORDS["shared_wait_row_unreadable"].format(row=SHARED_WAIT_ROW))
    ids = [str(entry) for entry in plugin_ids]
    named = ", ".join(ids) or "no plugin"
    refused_for = sorted(set(ids) & set(refused))
    not_installed = [] if installed is None else sorted(set(refused) - set(installed))
    words = [WORDS["shared_wait_not_installed"].format(row=SHARED_WAIT_ROW, ids=entry[:64]) for entry in not_installed]
    if not walled:
        choice = "not_applying"
        words.append(WORDS["shared_wait_not_applying"].format(row=SHARED_WAIT_ROW, ids=named))
    elif refused_for:
        choice = "refuse"
        words.append(WORDS["shared_wait_host_refuses"].format(row=SHARED_WAIT_ROW, ids=named,
                                                              refused=", ".join(refused_for)))
    else:
        choice = SHARED_WAIT_DEFAULT
    return {"choice": choice, "refused_for": refused_for if walled else [], "not_installed": not_installed,
            "words": words}


def _measured_words(table) -> str:
    """The measured cost of refusing the shared wait, one part per interpreter, each workload with its outcome."""
    parts = []
    for interpreter, outcomes in table.items():
        said = []
        for workload in SHARED_WAIT_WORKLOADS:
            outcome = str(outcomes.get(workload, "not tried"))
            ended, _, runs = outcome[len("ends "):].partition("/")
            if outcome.startswith("raises "):
                done = WORDS["outcome_raises"].format(error=outcome[len("raises "):][:64])
            elif outcome.startswith("ends ") and ended.isdigit() and runs.isdigit():
                done = WORDS["outcome_ends"].format(ended=int(ended), runs=int(runs))
            elif outcome == "ends":
                done = WORDS["outcome_ends_every"]
            else:
                done = WORDS.get("outcome_" + outcome, outcome[:64])
            said.append(f"{WORDS['workload_' + workload]} {done}")
        parts.append(f"under {_INTERPRETER_NAMES.get(interpreter, interpreter)}, " + ", ".join(said))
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
    if _choice_of(record) != "refuse":
        return []
    return [WORDS["shared_wait_refused"].format(row=SHARED_WAIT_ROW),
            WORDS["shared_wait_cost"].format(measured=_measured_words(SHARED_WAIT_REFUSE_MEASURED)),
            WORDS["shared_wait_what_to_do"].format(row=SHARED_WAIT_ROW)]


def why_not_proven(record: dict) -> list:
    """The sentences a person reads when ``record`` is not proven, in order (an empty list when it is): that the
    plugin was not loaded, each check and each kind of write that did not hold, in plain words, and what they can
    do. Every word comes from ``WORDS``; the record is read as data, so a record of an older draft reads as not
    proven with its missing parts named."""
    if record.get("proven") is True:
        return []
    lines = [WORDS["not_loaded"]]
    threads = record.get("threads")
    if "threads" in record and (type(threads) is not int or threads != 1):
        known = isinstance(threads, int) and not isinstance(threads, bool) and threads > 1
        lines.append(WORDS["second_thread"].format(threads=threads) if known else WORDS["threads_unknown"])
    if "descriptors_open_for_write" in record:
        held = record["descriptors_open_for_write"]
        if not isinstance(held, list):
            lines.append(WORDS["descriptors_unknown"])
        else:
            for entry in held:
                kind = entry.get("kind") if isinstance(entry, dict) else None
                lines.append(WORDS["descriptor_open"].format(
                    kind=WORDS[kind] if kind in _DESCRIPTOR_KINDS.values() else WORDS["regular_file"]))
    if "descriptors_counted_by" in record and record["descriptors_counted_by"] != "kernel_count":
        lines.append(WORDS["descriptors_uncounted"])
    if record.get("descriptors_seen_by") == "scan_by_number":
        lines.append(WORDS["no_wall_here"])
    if isinstance(record.get("descriptors_unaccounted"), list):
        for entry in record["descriptors_unaccounted"]:
            kind = entry.get("kind") if isinstance(entry, dict) else None
            known = kind in _FILE_KINDS.values() or kind == _OTHER_KIND
            lines.append(WORDS["descriptor_after_wall"].format(kind=WORDS[kind] if known else WORDS[_OTHER_KIND]))
    elif ("descriptors_unaccounted" in record and record.get("descriptors_seen_by") != "scan_by_number"
          and isinstance(record.get("descriptors_open_for_write"), list)):
        lines.append(WORDS["descriptors_unknown"])
    if ("descriptors_kept" in record and not isinstance(record["descriptors_kept"], list)
            and record.get("descriptors_seen_by") == "kernel_list_after_wall"):
        lines.append(WORDS["keep_not_named"])
    if isinstance(record.get("descriptors_not_closed"), list):
        for entry in record["descriptors_not_closed"]:
            kind = entry.get("kind") if isinstance(entry, dict) else None
            known = kind in _FILE_KINDS.values() or kind == _OTHER_KIND
            lines.append(WORDS["descriptor_not_closed"].format(kind=WORDS[kind] if known else WORDS[_OTHER_KIND]))
    if "held_objects" in record:
        held = record["held_objects"] if isinstance(record["held_objects"], dict) else {}
        reasons = record.get("held_objects_not_tried") if isinstance(record.get("held_objects_not_tried"), dict) else {}
        for kind in HELD_KINDS:
            outcome = held.get(kind, "not_made")
            if outcome in _HELD_HELD or (outcome == "not_tried" and reasons.get(kind)):
                continue
            key = {"acted": "held_acted", "error": "error"}.get(outcome, "held_not_made")
            lines.append(WORDS[key].format(what=WORDS["held_" + kind]))
    if "memory_maps_open_for_write" in record:
        maps = record["memory_maps_open_for_write"]
        if not isinstance(maps, list):
            lines.append(WORDS["maps_unknown"])
        else:
            lines.extend(WORDS["map_open"] for _ in maps)
    allow = record.get("allow_list")
    if isinstance(allow, dict) and isinstance(allow.get("rows_not_shipped"), list) and allow["rows_not_shipped"]:
        calls = ", ".join(str(name)[:64] for name in allow["rows_not_shipped"])
        lines.append(WORDS["list_widened"].format(calls=calls))
        if record.get("proven_over") == "widened_list":
            lines.append(WORDS["proven_with_widened_list"].format(calls=calls))
    for check in RECORD_CHECKS:
        if record.get(check) is not True:
            lines.append(WORDS["not_refused"].format(what=WORDS[check]))
    writes = record.get("writes") if isinstance(record.get("writes"), dict) else {}
    for kind in WRITE_KINDS:
        outcome = writes.get(kind, "not_tried")
        if outcome not in _WRITE_REFUSED:
            key = outcome if outcome in ("let_through", "refused_elsewhere", "not_tried") else "error"
            lines.append(WORDS[key].format(what=WORDS[kind]))
    abi = record.get("landlock_abi")
    if not isinstance(abi, int) or isinstance(abi, bool) or abi < _MIN_LANDLOCK_ABI:
        lines.append(WORDS["no_landlock"])
    if record.get("arch") not in _NR:
        lines.append(WORDS["other_arch"].format(arch=str(record.get("arch") or "unknown")[:32]))
    if len(lines) == 1:  # every part held, yet not proven: a step of the wall failed
        lines.append(WORDS["partial"])
    if record.get("proven_over") != "widened_list":  # over a widened list every part held: the list is the cause,
        lines.append(WORDS["what_to_do"])           # and its own words say what to do
    return lines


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
                        and type(threads) is int and threads == 1 and held == [] and maps == []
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


# The rows of the shipped allow list, pinned: each row's digest by its call, in the list's order (see _row_digest).
# load_allow_list calls a list the shipped one only when its rows equal these, so a list changed beside the wall is
# not the shipped list. A change of wall_allow_linux.json changes this table in the same commit, where a diff shows
# it; test_wall_linux_list checks the two against each other.
_SHIPPED_ALLOW_ROWS = {
    "brk": "304602ca7d9acd78e2a101fc9a0ca7ca",
    "mmap": "ce6aa96307569d6b6b29b38f63558965",
    "munmap": "642f5192c884b10f0cb7e4f2358e92dc",
    "mremap": "b1a240497ee93e253e59bb71c3d1653f",
    "mprotect": "5db07d705bd605a5aae21a8f6c21b9ea",
    "madvise": "7a501bcf76f00356b02d2282efe499c7",
    "msync": "c94c741843a1f364aeb4f663126cadb4",
    "mincore": "eaec37edfd57a6a61b8bbf76e8620766",
    "mlock": "1738580067b92c67e00c47e92a0f153f",
    "munlock": "2ef6b614e1bbc8de9e260128fff7e551",
    "get_mempolicy": "ad3d6ee5723ba4a2394eb29fd357a79b",
    "map_shadow_stack": "07925c8f426c236f07cf44d5ccd908c0",
    "read": "fa70a9aafefcb1dadc92caccc4076ba5",
    "write": "db8f350b4aff283a51d9764d6472c4a3",
    "pread64": "db477ca6ac1408a5f8aee16592dbb116",
    "pwrite64": "811be25734b6a6fc152c1e9a482cdaf1",
    "readv": "9bb425b71bc750a630d6b76cd9a02703",
    "writev": "a931cfaa9d92bd85687f94d2c5141022",
    "preadv": "8a802032f3723cf139ad6694fcf00a4d",
    "pwritev": "383b23e54ea4216415f99ae1e2783370",
    "preadv2": "94fd7c3dfd88c8a4f2a9d31d501ac473",
    "pwritev2": "21c715ea24561c959da60c47386e1bd0",
    "open": "e76a4cad0e112191d835e3e6122def0d",
    "openat": "f09f8d2e039a3f0002324cf6ab991258",
    "openat2": "049c0531c48463ec00b525a6f595c437",
    "creat": "ca4067f0483e3b88e35997f1891cbd6a",
    "newfstatat": "cace9269a4068285ace6871a43e02d00",
    "fstat": "7992c4c06bdb939ed634cb6408037f8e",
    "stat": "1b0e1e0adece7c5eed43029b0fbd6ba4",
    "lstat": "849daad2bd9e5776edbce8deff0e4e5b",
    "statx": "5a94bf895a04a3f7a771e965ed24eea3",
    "statfs": "073b7ffac86d9837b1b0b99fc91f10de",
    "fstatfs": "335396926b451b7722a09b39950555c0",
    "access": "24c037d393a4fbcfd6d8d985462f59f8",
    "faccessat": "484cb723f6a6022ffc6773f02ed22d83",
    "faccessat2": "3f559cdbf93d225774f64a236b6af06f",
    "readlink": "a79f946895d594742eb3cfda94bc8640",
    "readlinkat": "820324135c8a6f724130f79eca4a98e0",
    "getdents": "3df12c104f405ed250320df2a45c25a4",
    "getdents64": "d331af7e9599d0d87c0b7c4a6d9fd8c7",
    "getcwd": "4fd3e8abced18bef2441a74bccbf6454",
    "chdir": "076ad72fd0cd14ec24e2f47f240d1104",
    "fchdir": "7231a10e4c7556db30d29af7c71b7131",
    "truncate": "5f0d6e65f605f197f1ba8a929157376d",
    "ftruncate": "585a0e2eb94ae45eb53d0fd5714c6209",
    "fallocate": "5b9d24d6ee28bf08807cc3ee3e1f5ce0",
    "fsync": "fa53354db85fd9f35a6acaf2e95e5ad8",
    "fdatasync": "130b317821deb777cecd625df5ad0e7a",
    "sync_file_range": "1fbbd29269d0adb8653245a317fe859e",
    "fadvise64": "bef83c980bfd6301155c2ea8d7421312",
    "readahead": "72895c90ff3b5efc1dd441082ffb71f5",
    "getxattr": "be9cb4fed8b6f1a1492a8e1349a5ab66",
    "lgetxattr": "8848680b85c6e71d5dcdae7558e32177",
    "fgetxattr": "c72e77386bc6f2b49ca9f03e47cb698e",
    "listxattr": "de395c1fca79c3f3996f8af966925382",
    "llistxattr": "fe0d2bcd1bb884716564a336e3499370",
    "flistxattr": "a31f483f86546392dcec7f7e833a699c",
    "umask": "4f2453c64f8d76ce848418e4458bc521",
    "sendfile": "12a0aabb315ecc8ecbfd319f2a1e9b20",
    "copy_file_range": "673c78fb551840c62c0823ec2fb6bee0",
    "splice": "9cb8ccbebb5f47fe2835acad3e2f313b",
    "tee": "f4ff5503f10640df76e8e0581e19b95b",
    "mkdir": "835b5fc932d4441b1e0fc8d36e6f8310",
    "mkdirat": "979dd10466cf30fd300ea10ee73b866b",
    "rmdir": "3c7433792d78a709e7f514a28a3ad826",
    "unlink": "d54b75d207df8d426d63c41dcc46b3e8",
    "unlinkat": "7ac64a9120f0f9582f30ae1c5c6ec780",
    "rename": "ee1fdb45bf11c343fb1ead99d41242c8",
    "renameat": "1dec98faaecbffdbf3325e2fec53938b",
    "renameat2": "ace1f71d227da5d3a34bb5069bbc05ac",
    "link": "b54d86a7c490cb0ba78a75e5cc475d84",
    "linkat": "345016e86764bdb06f8008d062a7e485",
    "symlink": "26b11245e114409fed4ace78a342be67",
    "symlinkat": "63fe6f608fe50ddda352afe9fd45384c",
    "mknod": "c8f3bd6b1ea53148c8815084e05da150",
    "mknodat": "2506775b8e21d9eef625eb1a2392d136",
    "close": "27a80650537bbe631097fc9c4a7358d2",
    "close_range": "670ec230bd75405cb84b384cab59de4d",
    "dup": "d1851b408b9e073fc665db98bbf1ec7b",
    "dup2": "19205ee0248a2ad118eddf5f77f8e7cb",
    "dup3": "be08234a0c443a239407b672d311bfd4",
    "lseek": "7af592653fe41baa8fcfd84dca93615b",
    "pipe": "cb05b258fb06b2992774f5ba3d15a189",
    "pipe2": "eda0cb11962cb950d21493236a57b78c",
    "poll": "9b11b9cf43d2717efe74e80a4fb6fa0b",
    "ppoll": "a89b81618f79f6631d03e7ebe95925fb",
    "select": "52e4afe244793eb9e36169696f707654",
    "pselect6": "b4118e0fd167f68c5fbed9190d120ba0",
    "epoll_create": "220435748629134fe47637069e98820f",
    "epoll_create1": "2a09b38b3430d225cdac98ded2040488",
    "epoll_ctl": "11d74ba4ebd76551fc256e9589201f81",
    "epoll_wait": "0b2651cecd3b83caf7e9a287be4030f3",
    "epoll_pwait": "be73bac22ae7cfd4f7eeb1e40a65383d",
    "epoll_pwait2": "4cd1c3f122f0bd6e038b0d565bb26548",
    "eventfd": "6833b53ead7017453f39b3f53319431c",
    "eventfd2": "e993607a3c958ee3ca813807a22359bf",
    "fork": "ad00be437e6185db7f26f1d89303aabf",
    "vfork": "df70e573ee0e828fb10ab2a033e36691",
    "wait4": "aef88a74ca2a4c1ad27b35f4693e0520",
    "waitid": "f765de0ee6aedfc549abb3bb5334136f",
    "exit": "c2bf319ea486614117392930760b908c",
    "exit_group": "dd16b41df9115668b893a219d9e34397",
    "set_tid_address": "92b56e045b3b0828097b5af3d202e05f",
    "set_robust_list": "d8f14e61f6f76b811d31d06ee7864711",
    "rseq": "1394934400097497932b119ad41d40ee",
    "futex": "96c70e88f918ac0110ac511ced3b5d1a",
    "sched_yield": "81863b21f349df5131e5e9400f45378e",
    "arch_prctl": "3e898cf59d8a5f3e7f6e6f97e08fc69f",
    "getpid": "f7c21d36ae3649870b3f19ca7a7a5472",
    "getppid": "7f6bdfe1ace5e21a56de852174dbea34",
    "gettid": "72b5388f4890e1d19ca574c255f6370e",
    "getpgrp": "a2cc30f36bbf79f90f752ce3ce887deb",
    "getpgid": "bef80ef261e7d2fd48acbb8bdcd34433",
    "getsid": "c7d0ba34c845ae5f475900feed8f7368",
    "getuid": "77f3c0f91e2a7bf43234a36aad1be2a6",
    "geteuid": "88c7464558b97015ad6c74cad8c859e4",
    "getgid": "86e4da6043244afabf95cbe55219ade0",
    "getegid": "fc303e0ba43f12deb1c3a08cde64423b",
    "getresuid": "a03b5566f74eed573531cb146da95529",
    "getresgid": "65d24f4524a9776f3ee2cb1f18e2aecf",
    "getgroups": "ca71f36c36dd353154b62319005723ac",
    "capget": "a56cb2f019ee3bc3e7a369fbd5fcea77",
    "uname": "b51117120d45ad86e054e398a6b59c2d",
    "sysinfo": "417b03006cb4153437878e3431970b6b",
    "getrusage": "5cb7538454e68a41c14fbd903eb80be5",
    "times": "6cc3bc6729ae963575a318f207432c90",
    "getrlimit": "8b8f4690e57f7ac19446d1547e1eea61",
    "getcpu": "7c18d9513cf5ff70318e40fc98b5561a",
    "getrandom": "b6864109c46fb40e4c1270eef0bb64a4",
    "sched_getaffinity": "0490dc91934c01d4aa3ed482b55488e4",
    "sched_getparam": "7c899f43210d96f465c238eaf54c83d5",
    "sched_getscheduler": "9123fc3fe757fd4dbbebae3a02106bb5",
    "sched_get_priority_max": "ad6cb02e48fd41681a33e370abec5dce",
    "sched_get_priority_min": "cecac680c3c353be85e7105218191195",
    "sched_getattr": "ad691cf90e601317b9ea4378421d226b",
    "getpriority": "8ba7c1a638aaa822b2a5af1a9341cec0",
    "prctl": "132949ffdaf967c9f0ee8befa1bd4e8c",
    "rt_sigaction": "ada905a27b42f96d36360a563d4bc35b",
    "rt_sigprocmask": "669abcefae77e1f08726e590c01e9a81",
    "rt_sigreturn": "09d4c0486b338765c8f028f94a7ec9f0",
    "rt_sigpending": "884f2b00612db6d670e716cbb688db36",
    "rt_sigsuspend": "869d4de7fb259d29e31fb2a4b3100a93",
    "rt_sigtimedwait": "bc7946a4a5324be6bacb954223eaa5b7",
    "sigaltstack": "e4964bfb8bcb173a5e8d19a063ded149",
    "pause": "ae4dae4523727af158afbd4c9f560c6b",
    "restart_syscall": "26cae8ccb47bb50058ca25931884fc8e",
    "alarm": "c4d75376b21c5d0b67d86d31317941bc",
    "setitimer": "ebe1d77fdf1bd0fbdab7f4b863e68a14",
    "getitimer": "ee43f757823d429b5944d8392f0295ba",
    "timer_create": "81d74b2ea1df4a5913f12cc028b1eecc",
    "timer_settime": "3d0436481a901bde748b728b0bbd6ca5",
    "timer_gettime": "89677faa87cf9694f00638320f681ec4",
    "timer_getoverrun": "a394b63c4d762fb09365c8c56553c46d",
    "timer_delete": "902650be2786e62a46afd742ae980885",
    "timerfd_create": "8d90c1747c4b9afe80413ca3bd29a911",
    "timerfd_settime": "bb0fad12ab2777c8f3b9cc1336bf780e",
    "timerfd_gettime": "c2813b8cd8846a16cce415b6fd99acc6",
    "signalfd": "fae42d2a8446556273db69c5e6a1a604",
    "signalfd4": "523ed7dd045573dcabf74499f2bf206e",
    "clock_gettime": "bfb48f8379fe885e3338fe9063c47ad6",
    "clock_getres": "4f2c9381649b314699449b1e9b6d967f",
    "gettimeofday": "65adac95fd5e3f73189f9e261dde31ce",
    "time": "1ca517033c077b24ac42bae934dc0477",
    "nanosleep": "58f7503b09969841526efac55c1d9afc",
    "clock_nanosleep": "285233666fdec9699086bd78c15dc952",
    "recvfrom": "e351cfa66d535c0106d9cf0bcb02d8a3",
    "recvmsg": "d792f6aae34b53eb34ff882824afb2ad",
    "recvmmsg": "695322ff094dd406a9b11289eff5c572",
    "shutdown": "5a1c1c808fa6ac3e2fccb9c41fbcb2c6",
    "getsockname": "59ba57bf5e60e829ef82d669668794a6",
    "getpeername": "9796f02da989e278bd5fa5693f811ac1",
    "getsockopt": "76bae278be2ab662bfbb474cb4d207c8",
    "setsockopt": "4790cb7d4bbfb97718a34a68056a88ab",
    "clone": "9692770aa8ac7200f8dfff71c07a8f71",
    "fcntl": "689b8bab5310522f104f8ac11d6c5be4",
    "ioctl": "7b5148ff97930569d904f72a2120ae9c",
    "sendto": "8d8f7f951c65e96b17577293028b515e",
    "prlimit64": "32d1d03681c8a705f027df8b7668e398",
    "sched_setaffinity": "d5c6db692c40c6bc5af925298f8efc94",
    "sched_setscheduler": "8550b2cc2f974e97572190d9a420bed5",
    "sched_setparam": "ab00fc303e4803908b810428a031975f",
    "sched_setattr": "2a8be870e2bffcf637dc55baf6d19996",
    "migrate_pages": "ae9844d4bf4618c61d8d625cb2a67851",
    "move_pages": "fc43946542d527046daf07648d42062b",
    "setpriority": "6b514e84fa8a49738859b325cbc4b62d",
    "ioprio_set": "3e432d7c39d27629d948c45484427b5a",
    "landlock_create_ruleset": "46fc5934f1cdb46fb725fc2f91d25250",
}
