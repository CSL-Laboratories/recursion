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

import io
import re
from typing import Iterator, NamedTuple

MOUNTINFO = "/proc/self/mountinfo"
_ESCAPE = re.compile(rb"\\([0-3][0-7][0-7])")


class MountLine(NamedTuple):
    """One line of the table, each field as the kernel wrote it (bytes, escapes kept)."""

    mount_id: bytes
    parent_id: bytes
    device: bytes  # major:minor
    root: bytes
    mount_point: bytes
    fstype: bytes


def read_mountinfo(source=None) -> bytes:
    """The table's bytes: ``source`` (a path), or this process's ``/proc/self/mountinfo``. Errors are the caller's."""

    with open(MOUNTINFO if source is None else source, "rb") as handle:
        return handle.read()


def mount_lines(raw: bytes) -> Iterator[MountLine]:
    """Each line of ``raw`` that has the separator ``-`` at field 7 or later and a type after it, in order.

    id parent major:minor root mount-point options [optional fields] - type source options
    """

    # Stream immutable input. Keep split's snapshot and field types for other inputs.
    lines = io.BytesIO(raw) if type(raw) is bytes else raw.split(b"\n")
    for line in lines:
        fields = line.rstrip(b"\n").split(b" ")
        try:
            separator = fields.index(b"-", 6)
        except ValueError:
            continue
        if len(fields) > separator + 1:
            yield MountLine(fields[0], fields[1], fields[2], fields[3], fields[4], fields[separator + 1])


def unescape(field: bytes) -> bytes:
    """``field`` with each three-digit octal escape the kernel writes (``\\040`` for a space) put back as its byte."""

    return _ESCAPE.sub(lambda match: bytes((int(match.group(1), 8),)), field)
