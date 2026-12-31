"""Classic BPF assembly and the exact sock_filter image recorded by the wall."""
from __future__ import annotations

import struct

from . import wall_linux as wall
from ._wall_linux_tables import SHARED_WAIT_DEFAULT, _MIN_LANDLOCK_ABI

_INSTRUCTION = struct.Struct("@HBBI")


def _filter(arch: str, landlock_abi: int = _MIN_LANDLOCK_ABI, allow_rows=None) -> list[tuple[int, int, int, int]]:
    """The one seccomp program, as (code, jt, jf, k) rows. ``landlock_abi`` below 3 adds the truncation rules.
    ``allow_rows`` are the rows of the allow list (None: the shipped list). No pid number appears in it: the same
    program for every process."""
    numbers = wall._NR[arch] | wall._NR_MORE[arch]
    if allow_rows is None:
        allow_rows = wall.load_allow_list()["rows"]
    # each check is bound to the call's number, never to the name a row gives it: a row that names a checked call's
    # number under another name still meets the check, and never joins the calls let through whole
    listed_by_num = {row[arch]: row for row in allow_rows if row.get(arch) is not None}

    def listed(name):
        return name in numbers and numbers[name] in listed_by_num

    checked_numbers = {number for name, number in numbers.items()
                       if wall._required_check(name) not in (None, "landlock_truncate")}
    load, equal, ge, test, ret = (wall._BPF_LD_W_ABS, wall._BPF_JEQ_K, wall._BPF_JGE_K,
                                  wall._BPF_JSET_K, wall._BPF_RET_K)
    rows: list[tuple] = [(load, 0, 0, wall._OFF_ARCH), (equal, 1, 0, wall._AUDIT_ARCH[arch]),
                         (ret, 0, 0, wall._RET_EPERM), (load, 0, 0, wall._OFF_NR)]
    if arch == "x86_64":
        rows.append((ge, "deny", 0, wall._X32_SYSCALL_BIT))
    rows.append((ge, "deny", 0, wall._newest_call(arch) + 1))  # a call the tables do not know: refused by default
    rows += [(equal, "deny", 0, numbers[name]) for name in wall.DENIED_CALLS]
    rows += [(equal, "deny", 0, numbers[name]) for name in wall.DENIED_METADATA_CALLS if name in numbers]
    rows += [(equal, "deny", 0, numbers[name]) for name in wall.DENIED_SIGNAL_CALLS + wall.DENIED_IPC_CALLS]
    if landlock_abi < wall._TRUNCATE_ABI:
        rows += [(equal, "deny", 0, numbers[name]) for name in wall.OLD_LANDLOCK_DENIED_CALLS]
        rows += [(equal, label, 0, numbers[name])
                 for name, label in (("open", "trunc1"), ("openat", "trunc2")) if listed(name)]
    # a call allowed only in part is let through to its check only where the allow list names it
    rows += [(equal, "caller", 0, numbers[name]) for name in wall.CALLER_ONLY_CALLS if listed(name)]
    rows += [(equal, label, 0, numbers[name]) for name, label in
             (("setpriority", "prio"), ("ioprio_set", "ioprio"), ("fcntl", "fcntl"), ("ioctl", "ioctl"),
              ("clone", "clone"), ("sendto", "sendto"), ("prctl", "prctl"), ("futex", "futex")) if listed(name)]
    rows.append((equal, "enosys", 0, numbers["clone3"]))
    rows.append((ge, "listed", "listed", 0))  # always taken: on to the allow list, past the checks below
    labels: dict[str, int] = {}

    def block(label, *body):
        labels[label] = len(rows)
        rows.extend(body)

    # pid_t, int commands and flags are 32 bits and the kernel reads only the low word, so only it is compared.
    block("caller", (load, 0, 0, wall._OFF_ARG_LOW[0]), (equal, "allow", "deny", 0))
    block("prio", (load, 0, 0, wall._OFF_ARG_LOW[0]), (equal, "who", "deny", wall._PRIO_PROCESS))
    block("ioprio", (load, 0, 0, wall._OFF_ARG_LOW[0]), (equal, "who", "deny", wall._IOPRIO_WHO_PROCESS))
    block("who", (load, 0, 0, wall._OFF_ARG_LOW[1]), (equal, "allow", "deny", 0))
    block("fcntl", (load, 0, 0, wall._OFF_ARG_LOW[1]),
          *[(equal, "deny", 0, value) for value in wall.DENIED_FCNTL_COMMANDS.values()],
          (equal, "setfl", 0, wall._F_SETFL), (ret, 0, 0, wall._RET_ALLOW))
    block("setfl", (load, 0, 0, wall._OFF_ARG_LOW[2]), (test, "deny", "allow", wall._O_ASYNC))
    # sendto with no address (send on a connected socket, as the C library's send is made) stays allowed; with one,
    # a datagram socket held from before the wall would reach an address of its choosing
    block("sendto", (load, 0, 0, wall._OFF_ARG4[0]), (equal, 0, "deny", 0),
          (load, 0, 0, wall._OFF_ARG4[1]), (equal, "allow", "deny", 0))
    block("ioctl", (load, 0, 0, wall._OFF_ARG_LOW[1]),
          *[(equal, "deny", 0, value) for value in wall.DENIED_IOCTL_COMMANDS.values()],
          *[(equal, "deny", 0, value) for value in wall.DENIED_TERMINAL_COMMANDS.values()],
          *[(equal, "allow", 0, value) for value in wall.ALLOWED_TERMINAL_COMMANDS.values()],
          (ge, "allow", 0, wall._TERMINAL_RANGE[1]), (ge, "deny", "allow", wall._TERMINAL_RANGE[0]))
    block("clone", (load, 0, 0, wall._OFF_ARG_LOW[0]), (test, "deny", "allow", wall.NAMESPACE_CLONE_FLAGS))
    # prctl: only the options the allow list names (each with its reason); every other option, those refused by
    # name among them, is answered EPERM
    prctl_options = listed_by_num[numbers["prctl"]].get("options", ()) if listed("prctl") else ()
    block("prctl", (load, 0, 0, wall._OFF_ARG_LOW[0]),
          *[(equal, "allow", 0, option) for option in prctl_options], (ret, 0, 0, wall._RET_EPERM))
    # futex: only the operations the allow list names, each a private form (the private flag in the low word of its
    # second argument, which is all the kernel reads); a wait or wake keyed by a file's page is answered EPERM
    futex_operations = listed_by_num[numbers["futex"]].get("operations", ()) if listed("futex") else ()
    block("futex", (load, 0, 0, wall._OFF_ARG_LOW[1]),
          *[(equal, "allow", 0, operation) for operation in futex_operations], (ret, 0, 0, wall._RET_EPERM))
    block("trunc1", (load, 0, 0, wall._OFF_ARG_LOW[1]), (test, "deny", "allow", wall._O_TRUNC))
    block("trunc2", (load, 0, 0, wall._OFF_ARG_LOW[2]), (test, "deny", "allow", wall._O_TRUNC))
    block("enosys", (ret, 0, 0, wall._RET_ENOSYS))
    block("allow", (ret, 0, 0, wall._RET_ALLOW))
    block("deny", (ret, 0, 0, wall._RET_EPERM))
    labels["listed"] = len(rows)
    for i, (code, jt, jf, k) in enumerate(rows):
        if isinstance(jt, str):
            jt = labels[jt] - i - 1
        if isinstance(jf, str):
            jf = labels[jf] - i - 1
        if not (0 <= jt <= 255 and 0 <= jf <= 255):
            raise ValueError(f"the seccomp program cannot reach row {i}'s target")
        rows[i] = (code, jt, jf, k)

    # Each run jumps over its remaining comparisons and one unconditional skip to its own ALLOW.
    plain = [row[arch] for number, row in listed_by_num.items()
             if row.get("check") in (None, "landlock_truncate") and number not in checked_numbers]
    chunk = wall._ALLOW_CHUNK
    for start in range(0, len(plain), chunk):
        run = plain[start:start + chunk]
        length = len(run)
        if length > 255:
            raise ValueError(f"the seccomp program cannot reach row {len(rows)}'s target")
        rows += [(equal, length - i, 0, number) for i, number in enumerate(run)]
        rows.append((ge, 1, 1, 0))
        rows.append((ret, 0, 0, wall._RET_ALLOW))
    rows.append((ret, 0, 0, wall._RET_UNLISTED))
    return rows


def _rows_with_choice(allow_rows, shared_wait) -> tuple:
    """``allow_rows`` with the person's choice of the shared wait: under keep the rows as they are, under refuse the
    futex row without the forms that are not private (each private form kept). ``wall_choice_refused`` for a choice
    that is not keep or refuse, before any change."""
    if not isinstance(shared_wait, str) or shared_wait not in wall.SHARED_WAIT_CHOICES:
        raise wall.WallRefused("wall_choice_refused", wall.WORDS["shared_wait_unknown"].format(
            value=repr(shared_wait)[:64], row=wall.SHARED_WAIT_ROW))
    if shared_wait == "keep":
        return tuple(allow_rows)
    return tuple(dict(row, operations=tuple(operation for operation in row.get("operations", ())
                                            if operation & wall._FUTEX_PRIVATE_FLAG)) if row.get("call") == "futex" else row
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
        allow_rows = wall.load_allow_list()["rows"]
    rows = wall._rows_with_choice(allow_rows, shared_wait)
    shared = sorted(operation for row in rows if row.get("call") == "futex" and row.get(arch) is not None
                    for operation in row.get("operations", ()) if not operation & wall._FUTEX_PRIVATE_FLAG)
    program = wall._filter(arch, landlock_abi, rows)
    program_bytes = wall._program_bytes(program)
    return {"program": program, "shared_wait": shared_wait, "shared_waits": shared, "bytes": program_bytes,
            "filter_program": wall._program_record(program_bytes)}


def _program_bytes(program) -> bytes:
    """The bytes of ``program`` (its rows) as the kernel is handed them: the array of struct sock_filter."""
    size = _INSTRUCTION.size
    data = bytearray(size * len(program))
    pack = _INSTRUCTION.pack_into
    for i, row in enumerate(program):
        offset = i * size
        row = tuple(row)
        try:
            code, jt, jf, k = row
            pack(data, offset, code, jt, jf, k)
        except (struct.error, ValueError):
            # Direct callers can supply short rows or integers that ctypes narrows to the field width.
            data[offset:offset + size] = bytes(wall._SockFilter(*row))
    return bytes(data)


def _filter_digest(program_bytes) -> str:
    """The digest of a program's bytes, by ``FILTER_DIGEST_ALGORITHM``, written with the algorithm's name first."""
    return "sha256:" + wall.hashlib.sha256(bytes(program_bytes)).hexdigest()


def _program_record(program_bytes) -> dict:
    """What the record says of a program handed to the kernel: the algorithm, the digest and its instructions."""
    return {"algorithm": wall.FILTER_DIGEST_ALGORITHM, "digest": wall._filter_digest(program_bytes),
            "instructions": len(program_bytes) // wall.ctypes.sizeof(wall._SockFilter)}
