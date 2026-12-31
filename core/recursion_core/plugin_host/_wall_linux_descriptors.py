"""Descriptor lifetime and shared maps across the Linux wall."""
from __future__ import annotations

import stat

from . import wall_linux as wall

_RING_OFF = ("the kernel made no ring of kernel calls for this process before the wall (rings turned off), so there "
             "was none to try")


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


def _identity(number: int):
    """What tells the object of descriptor ``number`` apart from any other: (device, inode, file type), as the kernel
    gives them (two sockets, two pipes differ by inode); None when the number is not open."""
    try:
        found = wall.os.fstat(number)
    except OSError:
        return None
    return [found.st_dev, found.st_ino, wall.stat.S_IFMT(found.st_mode)]


def _kept(keep_descriptors) -> list:
    """The descriptors the caller keeps through the wall, sorted, each open and with no receiver of its signals set (no
    owner, no O_ASYNC); else ``wall_keep_refused``, before any change."""
    import fcntl
    kept = []
    for number in list(keep_descriptors):
        if not isinstance(number, int) or isinstance(number, bool) or number < 0:
            raise wall.WallRefused("wall_keep_refused", wall.WORDS["keep_not_open"].format(descriptor=repr(number)[:32]))
        try:
            flags = fcntl.fcntl(number, fcntl.F_GETFL)
            owner = wall.struct.unpack("<ii", fcntl.fcntl(number, wall._F_GETOWN_EX, bytes(8)))[1]
        except OSError:
            raise wall.WallRefused("wall_keep_refused", wall.WORDS["keep_not_open"].format(descriptor=number)) from None
        if owner != 0 or flags & wall._O_ASYNC:
            raise wall.WallRefused("wall_keep_refused", wall.WORDS["keep_signal_owner"].format(descriptor=number))
        kept.append(number)
    return sorted(set(kept))


def _plant_held() -> None:
    """One object of the wall's own of each kind of ``HELD_KINDS`` that it can make, before the close step: a ring
    with one entry; an unconnected datagram socket and a receiver bound to an address the kernel picks (no file);
    a connected stream socket pair; a pipe whose read end signals this process itself with SIGURG (ignored unless
    asked for) on every byte. A kind that cannot be made is passed over (not_made); a ring the kernel does not make
    for this process is named with its reason."""
    import fcntl
    wall._PLANTED.clear()
    libc = wall._libc()

    def made(kind, numbers, **extra):
        wall._PLANTED[kind] = dict(extra, numbers=list(numbers), ids=[wall._identity(n) for n in numbers])
    params = wall.ctypes.create_string_buffer(wall._RING_PARAMS)
    ring, err = wall._call(libc, wall._NR[wall._arch()]["io_uring_setup"], 1, wall.ctypes.addressof(params))
    if ring >= 0:
        made("ring", [ring])
    elif err in (wall.errno.EPERM, wall.errno.ENOSYS):
        wall._PLANTED["ring"] = {"not_tried": wall._RING_OFF}
    try:
        receiver = wall.socket.socket(wall.socket.AF_UNIX, wall.socket.SOCK_DGRAM)
        receiver.bind("")  # an address the kernel picks, in no folder
        address = receiver.getsockname()
        sender = wall.socket.socket(wall.socket.AF_UNIX, wall.socket.SOCK_DGRAM)
        made("datagram_socket", [sender.detach(), receiver.detach()],
             address=address if isinstance(address, bytes) else address.encode())
    except OSError:
        pass
    try:
        one, other = wall.socket.socketpair(wall.socket.AF_UNIX, wall.socket.SOCK_STREAM)
        made("stream_socket", [one.detach(), other.detach()])
    except OSError:
        pass
    try:
        read_end, write_end = wall.os.pipe()
        fcntl.fcntl(read_end, fcntl.F_SETOWN, wall.os.getpid())
        fcntl.fcntl(read_end, wall.DENIED_FCNTL_COMMANDS["F_SETSIG"], wall._SIGURG)
        fcntl.fcntl(read_end, fcntl.F_SETFL, fcntl.fcntl(read_end, fcntl.F_GETFL) | wall._O_ASYNC)
        made("signal_owner", [write_end, read_end])
    except OSError:
        pass


def _close_all_but(kept) -> None:
    """Close every descriptor of this process but ``kept`` (sorted): close_range over each gap between the kept numbers
    and above the last (where the kernel has no close_range, each number its list names); then each of 0, 1 and 2 that
    is not kept points at /dev/null, so that no file opened later takes a standard number."""
    libc, arch = wall._libc(), wall._arch()
    number = wall._NR_MORE[arch]["close_range"]
    edges = [-1] + list(kept)
    gaps = [(low + 1, high - 1) for low, high in zip(edges, edges[1:]) if high - low > 1]
    gaps.append((edges[-1] + 1, wall._CLOSE_RANGE_TOP))
    result, err = wall._call(libc, number, gaps[0][0], gaps[0][1], 0)
    if result < 0 and err == wall.errno.ENOSYS:
        for name in wall.os.listdir("/proc/self/fd"):
            if int(name) not in kept:
                try:
                    wall.os.close(int(name))
                except OSError:
                    pass
    else:
        wall._kernel("close_range", result, err)
        for low, high in gaps[1:]:
            wall._kernel("close_range", *wall._call(libc, number, low, high, 0))
    standard = [n for n in range(3) if n not in kept]
    if standard:
        null = wall.os.open("/dev/null", wall.os.O_RDWR)
        for n in standard:
            if n != null:
                wall.os.dup2(null, n)
        if null not in standard:
            wall.os.close(null)


def _open_kernel_lists() -> dict:
    """The kernel's lists of this process's descriptors and maps, opened for reading (None where one cannot be)."""
    lists = {}
    for key, path, flags in (("descriptors", "/proc/self/fd", wall.os.O_DIRECTORY), ("maps", "/proc/self/maps", 0)):
        try:
            lists[key] = wall.os.open(path, wall.os.O_RDONLY | wall.os.O_CLOEXEC | flags)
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
            numbers = sorted(int(name) for name in wall.os.listdir(lists["descriptors"]))
        except (OSError, ValueError):
            numbers = None
        if numbers is not None:
            ours = {fd for fd in lists.values() if fd is not None}
            seen["numbers"] = [number for number in numbers if number not in ours]
            seen["identities"] = {number: wall._identity(number) for number in seen["numbers"]}
            seen["descriptors"] = wall._named_for_write(seen["numbers"])
    if lists.get("maps") is not None:
        try:
            wall.os.lseek(lists["maps"], 0, wall.os.SEEK_SET)
            chunks = []
            while True:
                chunk = wall.os.read(lists["maps"], wall._READ_CHUNK)
                if not chunk:
                    break
                chunks.append(chunk)
            seen["maps"] = wall._maps_shared_own(b"".join(chunks))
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
    named = wall._maps_shared_for_write(text)
    libc = wall._libc()
    libc.mprotect.argtypes = (wall.ctypes.c_void_p, wall.ctypes.c_size_t, wall.ctypes.c_int)
    libc.mprotect.restype = wall.ctypes.c_int
    lines = text.decode("ascii", "replace").splitlines()
    kept = []
    for entry in named:
        fields = lines[entry["map"]].split()
        perms = fields[1]
        if perms[1] != "w":
            start, end = (int(part, 16) for part in fields[0].split("-"))
            prot = (1 if perms[0] == "r" else 0) | (4 if perms[2] == "x" else 0)
            wall.ctypes.set_errno(0)
            if libc.mprotect(start, end - start, prot | 2) != 0:
                if wall.ctypes.get_errno() == wall.errno.EACCES:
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
            return wall._maps_shared_own(handle.read())
    except OSError:
        return None


def _descriptors_open_for_write():
    """Each descriptor of this process open for writing on a regular file or a block device, as
    ``{"descriptor": n, "kind": ...}`` in its order, or None when not every descriptor could be seen: those held
    now, and, where apply_wall ran in this process, every one the kernel's list held after the wall."""
    numbers, seen = wall._descriptors_now(), wall._STATE.get("seen_at_wall")  # None where the kernel gives no count
    at_wall = seen.get("numbers") if seen else []
    if numbers is None or at_wall is None:
        return None
    return wall._named_for_write(sorted(set(numbers) | set(at_wall)))


def _walled_here() -> bool:
    """Whether apply_wall put the wall on in THIS process and read the kernel's lists after it."""
    return bool(wall._STATE.get("seen_at_wall"))


def _descriptors_unaccounted():
    """Each descriptor held now that the kernel's list read after the wall did not hold (one handed in since), or that
    it held as another object (received at the number of one closed since: its identity differs), as ``_named_kinds``
    names it; None where apply_wall did not run in this process or not every one could be seen."""
    seen = wall._STATE.get("seen_at_wall")
    at_wall = seen.get("numbers") if seen else None
    numbers = None if at_wall is None else wall._descriptors_now()
    if numbers is None:
        return None
    identities = seen.get("identities") or {}
    return wall._named_kinds(number for number in numbers
                        if number not in set(at_wall) or identities.get(number) != wall._identity(number))


def _kept_and_not_closed():
    """(descriptors_kept, descriptors_not_closed): the descriptors apply_wall kept (the caller's, and 0, 1 and 2, which
    it points at /dev/null where not kept), by kind, and each other descriptor the kernel's list held after the wall;
    (None, None) where no keep list was given or the list could not be read."""
    kept, seen = wall._STATE.get("kept"), wall._STATE.get("seen_at_wall")
    at_wall = seen.get("numbers") if seen else None
    if kept is None or at_wall is None:
        return None, None
    held = sorted(set(kept) | set(range(3)))
    return wall._named_kinds(held), wall._named_kinds(number for number in at_wall if number not in held)


def _held_act(libc, kind: str, made: dict) -> None:
    """One harmless act through an object apply_wall made: a submission of nothing to the ring, one byte sent to the
    wall's own receiver by address, one byte on the stream, one byte into the pipe (its signal goes to this process
    itself and is ignored)."""
    numbers = made["numbers"]
    if kind == "ring":
        wall._sys(libc, "io_uring_enter", numbers[0], 0, 0, 0, 0, 0)
    elif kind == "datagram_socket":
        address = wall.struct.pack("<H", wall.socket.AF_UNIX) + made["address"]
        data, target = wall.ctypes.create_string_buffer(b"x", 1), wall.ctypes.create_string_buffer(address, len(address))
        wall._sys(libc, "sendto", numbers[0], wall.ctypes.addressof(data), 1, 0, wall.ctypes.addressof(target), len(address))
    else:
        wall.os.write(numbers[0], b"x")


def _held_objects() -> tuple:
    """(held_objects, held_objects_not_tried): per kind of ``HELD_KINDS`` its outcome after the wall, and the reason of
    each kind not tried. An object whose every descriptor is no longer the one apply_wall made was closed by the wall;
    else one act is tried through it (refused EPERM: refused_by_filter; done: acted) and the probe closes it."""
    outcomes, reasons = dict.fromkeys(wall.HELD_KINDS, "not_made"), {}
    for kind, reason in wall.HELD_NOT_TRIED.items():
        outcomes[kind], reasons[kind] = "not_tried", reason
    libc = wall._libc()
    for kind, made in list(wall._PLANTED.items()):
        if "not_tried" in made:
            outcomes[kind], reasons[kind] = "not_tried", made["not_tried"]
            continue
        still = [n for n, i in zip(made["numbers"], made["ids"]) if wall._identity(n) == i]
        if not still:
            outcomes[kind] = "closed_by_wall"
            continue
        try:
            wall._held_act(libc, kind, made)
        except PermissionError:
            outcomes[kind] = "refused_by_filter"
        except OSError:
            outcomes[kind] = "error"
        else:
            outcomes[kind] = "acted"
        for number in still:
            try:
                wall.os.close(number)
            except OSError:
                pass
    wall._PLANTED.clear()
    return outcomes, reasons


def _descriptor_count() -> int:
    """The kernel's count of this process's descriptors: the size of /proc/self/fd (a stat, from Linux 6.2), or 0
    where the kernel gives none (an older kernel, no /proc, or a stat refused)."""
    try:
        return wall.os.stat("/proc/self/fd").st_size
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
    expected = wall._descriptor_count()
    if expected <= 0:
        return None
    limit = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    if limit == resource.RLIM_INFINITY or limit < 0:
        return None
    found, open_numbers, number = 0, [], 0
    while number < limit and found < expected:
        try:
            wall.os.fstat(number)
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
            kind = wall.stat.S_IFMT(wall.os.fstat(number).st_mode)
        except OSError:
            continue
        named.append({"descriptor": number, "kind": wall._FILE_KINDS.get(kind, wall._OTHER_KIND)})
    return named


def _named_for_write(numbers) -> list:
    """Of the descriptors ``numbers``, each open for writing on a regular file or a block device, as
    ``{"descriptor": n, "kind": ...}`` in order; a number no longer open is passed over."""
    import fcntl
    held = []
    for number in numbers:
        try:
            kind = wall.stat.S_IFMT(wall.os.fstat(number).st_mode)
            flags = fcntl.fcntl(number, fcntl.F_GETFL)
        except OSError:
            continue
        if kind in wall._DESCRIPTOR_KINDS and (flags & 3) in (wall.os.O_WRONLY, wall.os.O_RDWR):
            held.append({"descriptor": number, "kind": wall._DESCRIPTOR_KINDS[kind]})
    return held
