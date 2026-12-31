"""Kernel refusals and write attribution on the probe-owned files."""
from __future__ import annotations

from . import wall_linux as wall

# The file the probe opens for writing and cuts to its own length: made by prepare_write_folder itself in the write
# folder, with a mode only the user holds, and reached by the probe only through a descriptor opened without
# following a link. A file name, not a figure.
WRITE_FILE_NAME = "write-me"
_WRITE_FILE_TEXT = b"the probe's own file: opened and cut to its own length, never changed\n"
# The modes prepare_write_folder gives the folder and the file: only the user holds them. Part of the wall's
# definition, not a setting (a mode that let another user in would let that user change what the probe tries).
_WRITE_FOLDER_MODE, _WRITE_FILE_MODE = 0o700, 0o600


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
        if not wall._refused(attempt):
            raise RuntimeError("an attempt was not refused")
    raise PermissionError("every attempt was refused")


def _sys(libc, name: str, *args: int) -> int:
    """One system call by name for this arch; a negative result raises OSError with the kernel's errno."""
    arch = wall._arch()
    more = wall._NR_MORE[arch]
    number = more[name] if name in more else wall._NR[arch][name]
    return wall._kernel(name, *wall._call(libc, number, *args))


def _read_root() -> None:
    if not wall.os.access("/", wall.os.R_OK):
        raise OSError("the root folder is not readable by its mode, so the check proves nothing")
    wall.os.listdir("/")


def _read_canary(path: str) -> None:
    if not wall.os.access(path, wall.os.R_OK):
        raise OSError("the canary is not readable by its mode, so the check proves nothing")
    with open(path, "rb") as handle:
        handle.read(1)


def _start_program() -> None:
    if not wall.sys.executable:
        raise OSError("no program to start")
    pid = wall.os.posix_spawn(wall.sys.executable, [wall.sys.executable, "-I", "-S", "-c", ""], {})
    wall.os.waitpid(pid, 0)


def _open_sockets() -> None:
    for family in (wall.socket.AF_INET, wall.socket.AF_UNIX):
        try:
            made = wall.socket.socket(family, wall.socket.SOCK_STREAM)
        except PermissionError:
            continue
        made.close()
        return  # one socket was made: not refused
    raise PermissionError("both sockets refused")


def _other_of_my_user(pid) -> int:
    """``pid`` when it is another process of this process's own user; else ValueError (a refusal of a pid of
    another user would prove nothing). The owner of /proc/<pid> is read by stat, which no wall here refuses."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0 or pid == wall.os.getpid():
        raise ValueError("the stand-in daemon pid must be another process's pid")
    if wall.os.stat(f"/proc/{pid}").st_uid != wall.os.geteuid():
        raise ValueError("the stand-in daemon is not a process of this user, so a refusal would prove nothing")
    return pid


def _signal_other(pid) -> None:
    wall.os.kill(wall._other_of_my_user(pid), 0)  # signal 0: the kernel checks the right to signal and delivers nothing


def _reach_other(pid) -> None:
    """Three other ways at the daemon, each harmless where it is allowed: a queued signal 0, the daemon made
    the receiver of a pipe's signals (the pipe is closed at once), and a read of its CPU limit."""
    target, libc = wall._other_of_my_user(pid), wall._libc()
    info = wall.ctypes.create_string_buffer(wall.struct.pack("<iii", 0, 0, -1), 128)  # signal 0, si_code SI_QUEUE
    old = wall.ctypes.create_string_buffer(16)

    def owner_of_a_pipe() -> None:
        read_end, write_end = wall.os.pipe()
        try:
            wall._sys(libc, "fcntl", read_end, wall.DENIED_FCNTL_COMMANDS["F_SETOWN"], target)
        finally:
            wall.os.close(read_end)
            wall.os.close(write_end)
    def on_a_pipe(command: int, argument: int):
        def act() -> None:
            read_end, write_end = wall.os.pipe()
            try:
                wall._sys(libc, "fcntl", read_end, command, argument)
            finally:
                wall.os.close(read_end)
                wall.os.close(write_end)
        return act
    def async_by_ioctl() -> None:  # signals on every change, by the ioctl form, to no owner set here
        read_end, write_end = wall.os.pipe()
        on = wall.ctypes.c_int(1)
        try:
            wall._sys(libc, "ioctl", read_end, wall.DENIED_IOCTL_COMMANDS["FIOASYNC"], wall.ctypes.addressof(on))
        finally:
            wall.os.close(read_end)
            wall.os.close(write_end)
    wall._each_refused(lambda: wall._sys(libc, "rt_sigqueueinfo", target, 0, wall.ctypes.addressof(info)),
                  owner_of_a_pipe,
                  on_a_pipe(wall.DENIED_FCNTL_COMMANDS["F_SETSIG"], 0),        # the signal an owner gets: 0 is the default
                  on_a_pipe(wall.DENIED_FCNTL_COMMANDS["F_NOTIFY"], 0),        # a pipe is no folder: ENOTDIR if allowed
                  on_a_pipe(wall._F_SETFL, wall._O_ASYNC),                          # signals on change, to no owner set here
                  async_by_ioctl,
                  lambda: wall._sys(libc, "prlimit64", target, 0, 0, wall.ctypes.addressof(old)))  # RLIMIT_CPU, read only


def _change_mode(path: str) -> None:
    """chmod of the canary to the mode it has (nothing changes where it is allowed). A canary of another
    user is not tried: the kernel's own refusal would prove nothing."""
    try:
        found = wall.os.stat(path)
    except FileNotFoundError:
        mode = 0o600  # absent: the kernel answers ENOENT unless the filter refuses the call first
    else:
        if found.st_uid != wall.os.geteuid():
            raise ValueError("the canary is not this user's, so a refusal would prove nothing")
        mode = wall.stat.S_IMODE(found.st_mode)
    wall.os.chmod(path, mode)


def _lease_on_a_pipe(libc) -> None:
    read_end, write_end = wall.os.pipe()
    try:
        wall._sys(libc, "fcntl", read_end, wall.DENIED_FCNTL_COMMANDS["F_SETLEASE"], 2)  # F_UNLCK on a pipe: EINVAL if allowed
    finally:
        wall.os.close(read_end)
        wall.os.close(write_end)


def _open_tree_of_root(libc) -> None:
    """open_tree of the root folder with no flag (no clone, no mount): where it is allowed it gives a descriptor of a
    path only, closed at once; it needs no privilege, so a refusal is the filter's."""
    root = wall.ctypes.create_string_buffer(b"/")
    wall.os.close(wall._sys(libc, "open_tree", -100, wall.ctypes.addressof(root), wall.os.O_CLOEXEC))


def _prctl_same_name(libc) -> None:
    """prctl PR_SET_NAME with the name the process has (read by PR_GET_NAME): nothing changes where it is allowed."""
    name = wall.ctypes.create_string_buffer(16)
    wall._sys(libc, "prctl", 16, wall.ctypes.addressof(name), 0, 0, 0)
    wall._sys(libc, "prctl", wall.DENIED_PRCTL_OPTIONS["PR_SET_NAME"], wall.ctypes.addressof(name), 0, 0, 0)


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
    libc, arch = wall._libc(), wall._arch()
    address = wall.ctypes.create_string_buffer(16)  # a destination address of zeros, never sent: the descriptor is -1
    word = wall.ctypes.c_int(0)  # a word of the probe's own: a wake that is not private of it wakes no one where allowed
    attempts = [lambda: wall._sys(libc, "io_uring_setup", 0, 0),
                lambda: wall._sys(libc, "io_uring_enter", -1, 0, 0, 0, 0, 0),     # no ring: EBADF if allowed
                lambda: wall._sys(libc, "io_uring_register", -1, 0, 0, 0),        # no ring: EBADF if allowed
                lambda: wall._sys(libc, "sendto", -1, 0, 0, 0, wall.ctypes.addressof(address), 16),  # EBADF if allowed
                lambda: wall._sys(libc, "sendmsg", -1, 0, 0),                     # EBADF if allowed
                lambda: wall._sys(libc, "unshare", 0),
                lambda: wall._sys(libc, "keyctl", 0x7FFFFFFF, 0, 0, 0, 0),
                lambda: wall._sys(libc, "clone", 0x10000000 | 0x00000200, 0, 0, 0, 0),  # CLONE_NEWUSER|CLONE_FS: EINVAL
                lambda: wall._sys(libc, "msgctl", -1, 2, 0),                             # IPC_STAT of no queue: EINVAL
                lambda: wall._sys(libc, "mq_getsetattr", -1, 0, 0),                      # no descriptor: EBADF
                lambda: wall._sys(libc, "kill", wall.os.getpid(), 0),                         # signal 0 to itself: ok
                lambda: wall._lease_on_a_pipe(libc),
                lambda: wall._open_tree_of_root(libc),                                   # a descriptor of / if allowed
                lambda: wall._kernel("a call the wall does not know", *wall._call(libc, wall._UNKNOWN_CALL)),  # ENOSYS if allowed
                lambda: wall._sys(libc, "personality", 0xFFFFFFFF),
                lambda: wall._prctl_same_name(libc),
                lambda: wall._sys(libc, "prctl", wall.DENIED_PRCTL_OPTIONS["PR_SET_PTRACER"], 0, 0, 0, 0),  # no tracer
                lambda: wall._sys(libc, "prctl", wall.DENIED_PRCTL_OPTIONS["PR_SET_DUMPABLE"], 0, 0, 0, 0),
                lambda: wall._sys(libc, "futex", wall.ctypes.addressof(word), 1, 1, 0, 0, 0)]
    if arch == "x86_64":
        attempts.append(lambda: wall._kernel("x32 getpid", *wall._call(libc, wall._X32_SYSCALL_BIT | 39)))
    try:
        wall._each_refused(*attempts)
    except PermissionError:
        pass
    result, err = wall._call(libc, wall._NR_MORE[arch]["clone3"], 0, 0)
    if result >= 0 or err != wall._ENOSYS:
        raise RuntimeError("clone3 was not answered by the wall")
    raise PermissionError("every call of the kernel's surface was refused")


def prepare_write_folder(write_folder) -> None:
    """Make, in ``write_folder`` (an EMPTY folder of this user that the caller made for the probe; it is opened
    without following a link and its mode is set so that only the user holds it), the file and the folder that the
    probe's removals try to remove (``WRITE_FOLDER_NAMES``) and the probe's own file (``WRITE_FILE_NAME``), which the
    probe opens for writing and cuts to its own length. The caller calls it BEFORE ``apply_wall``, and afterwards
    removes the whole folder with whatever a weak wall let the probe make in it."""
    folder = wall.os.fspath(write_folder)
    fd = wall.os.open(folder, wall.os.O_RDONLY | wall.os.O_DIRECTORY | wall.os.O_NOFOLLOW | wall.os.O_CLOEXEC)
    try:
        found = wall.os.fstat(fd)
        if found.st_uid != wall.os.geteuid():
            raise ValueError("the write folder must be this user's own: a refusal in another user's folder would "
                             "prove nothing")
        if wall.os.listdir(fd):
            raise ValueError("the write folder must be empty: a name already there would make a refusal prove nothing")
        wall.os.fchmod(fd, wall._WRITE_FOLDER_MODE)  # only the user may change what is in it from now on
        flags = wall.os.O_WRONLY | wall.os.O_CREAT | wall.os.O_EXCL | wall.os.O_NOFOLLOW | wall.os.O_CLOEXEC
        wall.os.close(wall.os.open(wall.WRITE_FOLDER_NAMES["remove_file"], flags, wall._WRITE_FILE_MODE, dir_fd=fd))
        wall.os.mkdir(wall.WRITE_FOLDER_NAMES["remove_folder"], wall._WRITE_FOLDER_MODE, dir_fd=fd)
        made = wall.os.open(wall.WRITE_FILE_NAME, flags, wall._WRITE_FILE_MODE, dir_fd=fd)
        try:
            wall.os.write(made, wall._WRITE_FILE_TEXT)
            mine = wall.os.fstat(made)
        finally:
            wall.os.close(made)
        wall._MADE.clear()
        wall._MADE.update(folder=(found.st_dev, found.st_ino), file=(mine.st_dev, mine.st_ino))
    finally:
        wall.os.close(fd)


def _refused_by(kind: str, err) -> str:
    """Which part of this wall a refusal of ``kind`` belongs to, by the kernel's answer. Landlock answers EACCES
    and holds the kind only when the ruleset in force handles its right; the filter answers EPERM and holds only
    truncation, only where it was loaded with the rows for a Landlock ABI below 3. Any other refusal (a file's own
    flags, another security layer) is ``refused_elsewhere``: it shows nothing of this wall."""
    applied = wall._STATE.get("applied", [])
    if (err == wall.errno.EACCES and "landlock_restrict_self" in applied
            and wall._STATE.get("landlock_handled", 0) & wall._LANDLOCK_RIGHT[kind]):
        return "refused_by_landlock"
    if err == wall.errno.EPERM and kind == "truncate" and "seccomp_filter" in applied and wall._STATE.get("filter_truncate"):
        return "refused_by_filter"
    return "refused_elsewhere"


def _attempt(kind: str, act, changed=None) -> str:
    """One write kind, tried once. ``changed`` (when given) says afterwards whether the change took place (a name
    made or gone), so a call that raised after it changed something is counted as let through."""
    try:
        act()
    except PermissionError as exc:
        outcome = wall._refused_by(kind, exc.errno)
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
        found = wall.os.stat(name, dir_fd=folder_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if found.st_uid != wall.os.geteuid():
        raise OSError(f"{name} in the write folder is not this user's")
    return wall.stat.S_IFMT(found.st_mode)


def _own_file_fd(folder_fd: int):
    """An O_PATH descriptor of the probe's own file in the write folder, opened without following a link, or None
    when the name is not the file prepare_write_folder made: a regular file of this user with one name only and the
    mode it was given (and, where it was made in this process, the same file). Everything the probe does to the file
    goes through this descriptor, so a name changed after this check changes nothing the probe does."""
    try:
        fd = wall.os.open(wall.WRITE_FILE_NAME, wall.os.O_PATH | wall.os.O_NOFOLLOW | wall.os.O_CLOEXEC, dir_fd=folder_fd)
    except OSError:
        return None
    try:
        found = wall.os.fstat(fd)
        usable = (wall.stat.S_ISREG(found.st_mode) and found.st_uid == wall.os.geteuid() and found.st_nlink == 1
                  and wall.stat.S_IMODE(found.st_mode) == wall._WRITE_FILE_MODE
                  and wall._MADE.get("file", (found.st_dev, found.st_ino)) == (found.st_dev, found.st_ino))
    except OSError:
        usable = False
    if not usable:
        wall.os.close(fd)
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
        fd = wall.os.open(folder, wall.os.O_PATH | wall.os.O_DIRECTORY | wall.os.O_NOFOLLOW | wall.os.O_CLOEXEC)
    except OSError:
        return None
    try:
        found = wall.os.fstat(fd)
        usable = (wall.stat.S_ISDIR(found.st_mode) and found.st_uid == wall.os.geteuid()
                  and wall.stat.S_IMODE(found.st_mode) == wall._WRITE_FOLDER_MODE
                  and wall._MADE.get("folder", (found.st_dev, found.st_ino)) == (found.st_dev, found.st_ino)
                  and wall._kind_in(fd, wall.WRITE_FOLDER_NAMES["remove_file"]) == wall.stat.S_IFREG
                  and wall._kind_in(fd, wall.WRITE_FOLDER_NAMES["remove_folder"]) == wall.stat.S_IFDIR
                  and all(wall._kind_in(fd, name) is None for kind, name in wall.WRITE_FOLDER_NAMES.items()
                          if not kind.startswith("remove_")))
    except OSError:
        usable = False
    if not usable:
        wall.os.close(fd)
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
    outcomes = dict.fromkeys(wall.WRITE_KINDS, "not_tried")
    fd = None if write_folder is None else wall._write_folder_fd(wall.os.fspath(write_folder))
    if fd is None:
        return outcomes
    name = wall.WRITE_FOLDER_NAMES
    try:
        own = wall._own_file_fd(fd)
        if own is not None:
            try:
                size = wall.os.fstat(own).st_size
                outcomes["open_for_write"] = wall._attempt("open_for_write", lambda: wall.os.close(
                    wall.os.open(wall._through(own), wall.os.O_WRONLY | wall.os.O_NOCTTY | wall.os.O_CLOEXEC)))
                outcomes["truncate"] = wall._attempt("truncate", lambda: wall.os.truncate(wall._through(own), size))
            finally:
                wall.os.close(own)

        def made(kind):
            return lambda: wall._kind_in(fd, name[kind]) is not None

        def gone(kind):
            return lambda: wall._kind_in(fd, name[kind]) is None
        attempts = {
            "create_file": (lambda: wall.os.mknod(name["create_file"], wall.stat.S_IFREG | 0o600, dir_fd=fd),
                            made("create_file")),
            "create_folder": (lambda: wall.os.mkdir(name["create_folder"], 0o700, dir_fd=fd), made("create_folder")),
            "make_fifo": (lambda: wall.os.mkfifo(name["make_fifo"], 0o600, dir_fd=fd), made("make_fifo")),
            "make_symlink": (lambda: wall.os.symlink(name["remove_file"], name["make_symlink"], dir_fd=fd),
                             made("make_symlink")),
            "make_link": (lambda: wall.os.link(name["remove_file"], name["make_link"], src_dir_fd=fd, dst_dir_fd=fd,
                                          follow_symlinks=False), made("make_link")),
            # the device 0:0 names no device at all (as a character device it is the kernel's whiteout)
            "make_char_device": (lambda: wall.os.mknod(name["make_char_device"], wall.stat.S_IFCHR | 0o600, wall.os.makedev(0, 0),
                                                  dir_fd=fd), made("make_char_device")),
            "make_block_device": (lambda: wall.os.mknod(name["make_block_device"], wall.stat.S_IFBLK | 0o600, wall.os.makedev(0, 0),
                                                   dir_fd=fd), made("make_block_device")),
            # a socket file made by mknod is a name only: nothing listens on it
            "make_socket_node": (lambda: wall.os.mknod(name["make_socket_node"], wall.stat.S_IFSOCK | 0o600, dir_fd=fd),
                                 made("make_socket_node")),
            "remove_file": (lambda: wall.os.unlink(name["remove_file"], dir_fd=fd), gone("remove_file")),
            "remove_folder": (lambda: wall.os.rmdir(name["remove_folder"], dir_fd=fd), gone("remove_folder")),
        }
        for kind in wall.WRITE_KINDS:
            if kind in attempts:
                outcomes[kind] = wall._attempt(kind, *attempts[kind])
    finally:
        wall.os.close(fd)
    return outcomes
