"""Bounded cgroup walks and removal checks using held directory descriptors."""
from __future__ import annotations

import errno
import os
import stat

from recursion_core import daemon
from . import _override, _with_mount_table


def _read_held_file(dir_fd, name):
    """The text of ``name`` in the directory ``dir_fd`` holds, '' when it is not there.

    Opened relative to ``dir_fd`` with ``O_NOFOLLOW``. Anything but a regular file raises.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0)
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return ''
        raise
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, 'not a regular file')
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                return b''.join(chunks).decode()
            chunks.append(chunk)
    finally:
        os.close(fd)


def read_held_cgroup(parent_fd, name, identity):
    """Read a cgroup leaf through the parent descriptor a removal used, never by a path.

    The leaf ``name`` is opened relative to ``parent_fd``. Its ``cgroup.procs``, its
    ``cgroup.events`` and each child directory are opened relative to their own directory's
    descriptor, each with ``O_NOFOLLOW``, so a path changed after the parent was opened is
    not read. The walk is depth first and opens a child directory only when it descends
    into it. Each level it stands in keeps one descriptor and the names it has not visited
    yet, so at most ``CGROUP_WALK_MAX_DEPTH + 1`` of its directory descriptors are open at
    once, however many child directories a level holds, and one more only while a level's
    file is read. Both walk bounds are checked before a child is opened, and every
    descriptor the walk opened is shut before it answers.
    Returns ``(pids, populated)`` for the leaf and its descendants, ``'absent'`` when the
    held parent no longer holds ``name``, or None when the read cannot be made: a link, a
    leaf that is not ``identity`` ``(st_dev, st_ino)``, a read error, a cycle, or a tree
    past the walk bounds.
    """
    nofollow = getattr(os, 'O_NOFOLLOW', 0)
    directory_flag = getattr(os, 'O_DIRECTORY', 0)
    if not nofollow or not directory_flag:
        return None
    flags = os.O_RDONLY | directory_flag | nofollow | getattr(os, 'O_CLOEXEC', 0)
    try:
        entered = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        return 'absent' if exc.errno == errno.ENOENT else None
    except (ValueError, TypeError, OverflowError, NotImplementedError):
        return None
    # One frame per level the walk stands in: its descriptor, its depth, and the names of
    # the level not visited yet. ``entered`` is a directory opened but not yet read.
    frames = []
    depth = 0
    seen = set()
    nodes = 0
    pids = []
    populated = False
    try:
        info = os.fstat(entered)
        if (info.st_dev, info.st_ino) != identity:
            return None
        while True:
            if entered is not None:
                nodes += 1
                if depth > daemon.CGROUP_WALK_MAX_DEPTH or nodes > daemon.CGROUP_WALK_MAX_NODES:
                    return None
                current = os.fstat(entered)
                ident = (current.st_dev, current.st_ino)
                if not stat.S_ISDIR(current.st_mode) or ident in seen:
                    return None
                seen.add(ident)
                for token in _override("_read_held_file", _read_held_file)(entered, 'cgroup.procs').split():
                    if not token.isdigit():
                        return None
                    pids.append(int(token))
                events = _override("_read_held_file", _read_held_file)(entered, 'cgroup.events')
                fields = dict(line.split() for line in events.splitlines() if line.strip())
                if fields.get('populated') not in (None, '0', '1'):
                    return None
                populated = populated or fields.get('populated') == '1'
                frames.append((entered, depth, os.listdir(entered)))
                entered = None
            if not frames:
                return pids, populated
            fd, level, names = frames[-1]
            if not names:
                frames.pop()
                os.close(fd)
                continue
            entry = names.pop()
            try:
                child = os.stat(entry, dir_fd=fd, follow_symlinks=False)
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ESRCH):
                    continue
                return None
            if stat.S_ISLNK(child.st_mode):
                return None
            if not stat.S_ISDIR(child.st_mode):
                continue
            if level + 1 > daemon.CGROUP_WALK_MAX_DEPTH or nodes + 1 > daemon.CGROUP_WALK_MAX_NODES:
                return None
            depth = level + 1
            entered = os.open(entry, flags, dir_fd=fd)
    except (OSError, ValueError, TypeError, OverflowError, NotImplementedError):
        return None
    finally:
        while entered is not None or frames:
            fd = entered if entered is not None else frames.pop()[0]
            entered = None
            try:
                os.close(fd)
            except (OSError, OverflowError):
                pass


def held_leaf_gone(parent_fd, name):
    """True only when the held parent descriptor no longer holds ``name``. Any other answer is False."""
    try:
        os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError as exc:
        return exc.errno == errno.ENOENT
    except (ValueError, TypeError, OverflowError, NotImplementedError):
        return False
    return False


@_with_mount_table
def held_cgroup2_mount(dir_fd, read_lines):
    """True only when the directory ``dir_fd`` holds lies on a cgroup2 file system.

    Match the held directory's device against a cgroup2 entry in the shared
    mount table. An unreadable table or an invalid descriptor proves nothing.
    """
    major_of = getattr(os, 'major', None)
    minor_of = getattr(os, 'minor', None)
    if major_of is None or minor_of is None:
        return False
    try:
        info = os.fstat(dir_fd)
        if not stat.S_ISDIR(info.st_mode):
            return False
        wanted = f'{major_of(info.st_dev)}:{minor_of(info.st_dev)}'.encode('ascii')
        lines = read_lines()
    except (OSError, ValueError, TypeError, OverflowError):
        return False
    return any(line.device == wanted and line.fstype == b'cgroup2' for line in lines)
