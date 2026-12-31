"""Linux syscall numbers, rights, argument masks and seccomp instruction constants."""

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


_LANDLOCK_RIGHT = {"open_for_write": _FS_WRITE_FILE, "truncate": _FS_TRUNCATE, "create_file": _FS_MAKE_REG,
                   "create_folder": _FS_MAKE_DIR, "make_fifo": _FS_MAKE_FIFO, "make_symlink": _FS_MAKE_SYM,
                   "make_link": _FS_MAKE_REG, "make_char_device": _FS_MAKE_CHAR, "make_block_device": _FS_MAKE_BLOCK,
                   "make_socket_node": _FS_MAKE_SOCK, "remove_file": _FS_REMOVE_FILE, "remove_folder": _FS_REMOVE_DIR}
