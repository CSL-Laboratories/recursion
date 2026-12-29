"""The one reader of the kernel's mount table (``/proc/self/mountinfo``); every product module that reads it takes it.

Standard library only; it imports nothing of ``recursion_core``, so ``daemon`` (``held_cgroup2_mount``) and any
``daemon_install`` module can take it without either importing the other's modules (CSL-973).

The table is read as bytes and split only where the kernel splits it: a line ends at a newline and a field ends at
an ASCII space. The kernel writes a space, tab, newline or backslash inside a name as a three-digit octal escape and
every other byte as it is, so a mount point that holds a carriage return, a Unicode line break or a no-break space
starts no line and adds no field. Text splitting (``str.splitlines`` or ``str.split`` with no argument) would break
a line or a field at each of those, so nothing here decodes the table.
"""

from __future__ import annotations

import errno
import os
import re
import stat
from typing import Iterator, NamedTuple

MOUNTINFO = "/proc/self/mountinfo"
MAX_MOUNTINFO_BYTES = 16 * 1024 * 1024
_READ_CHUNK_BYTES = 65536
_ESCAPE = re.compile(rb"\\([0-3][0-7][0-7])")


class MountLine(NamedTuple):
    """One line of the table, each field as the kernel wrote it (bytes, escapes kept)."""

    mount_id: bytes
    parent_id: bytes
    device: bytes  # major:minor
    root: bytes
    mount_point: bytes
    fstype: bytes
    mount_options: bytes = b""
    optional_fields: tuple[bytes, ...] = ()
    mount_source: bytes = b""
    super_options: bytes = b""


def _is_win32_reparse_or_link(target: str | bytes, lst: os.stat_result) -> bool:
    reparse_bit = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    mount_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
    if (
        stat.S_ISLNK(lst.st_mode)
        or bool((getattr(lst, "st_file_attributes", 0) or 0) & reparse_bit)
        or ((getattr(lst, "st_reparse_tag", 0) or 0) == mount_tag)
    ):
        return True
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is None:
        return False
    try:
        return bool(isjunction(target))
    except AttributeError:
        return False


def read_mountinfo(source=None, *, max_bytes: int = MAX_MOUNTINFO_BYTES) -> bytes:
    """The table's bytes: ``source`` (a path), or this process's ``/proc/self/mountinfo``. Errors are the caller's."""

    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    target = os.fspath(MOUNTINFO if source is None else source)
    if os.name == "nt":
        lst = os.lstat(target)
        if _is_win32_reparse_or_link(target, lst):
            raise OSError(errno.ELOOP, "mountinfo source cannot be a link or reparse point", target)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(target, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "mountinfo source must be a regular file", target)
        buf = bytearray()
        while True:
            want = min(_READ_CHUNK_BYTES, (max_bytes + 1) - len(buf))
            chunk = os.read(fd, want)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise OSError(errno.EFBIG, f"mountinfo exceeds {max_bytes} bytes", target)
        return bytes(buf)
    finally:
        os.close(fd)


def mount_lines(raw: bytes) -> Iterator[MountLine]:
    """Each line of ``raw`` that has the separator ``-`` at field 7 or later and a type after it, in order.

    id parent major:minor root mount-point options [optional fields] - type source options
    """

    for line in raw.split(b"\n"):
        fields = line.split(b" ")
        try:
            separator = fields.index(b"-", 6)
        except ValueError:
            continue
        if len(fields) > separator + 1 and fields[separator + 1]:
            yield MountLine(
                fields[0],
                fields[1],
                fields[2],
                fields[3],
                fields[4],
                fields[separator + 1],
                fields[5],
                tuple(fields[6:separator]),
                fields[separator + 2] if len(fields) > separator + 2 else b"",
                fields[separator + 3] if len(fields) > separator + 3 else b"",
            )


def unescape(field: bytes) -> bytes:
    """``field`` with each three-digit octal escape the kernel writes (``\\040`` for a space) put back as its byte."""

    return _ESCAPE.sub(lambda match: bytes((int(match.group(1), 8),)), field)
