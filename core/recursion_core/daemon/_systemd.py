"""Systemd user services, process attestation and operator checks."""
from __future__ import annotations

import errno
import os
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

from recursion_core import daemon
from . import _override
from ._cgroup import _read_held_file, held_cgroup2_mount, held_leaf_gone, parse_level, read_held_cgroup
from ._daemon import UnitNotLoaded
from ._state import require_posix


# What ``observe`` reads of a unit, in the order its command line names them.
_OBSERVED = ('LoadState', 'ActiveState', 'SubState', 'ControlGroup', 'Job', 'InvocationID',
             'ExecMainStartTimestampMonotonic', 'MainPID')
# One unit's own name. systemctl reads ``*``, ``?`` and ``[`` as a pattern over every loaded unit and a
# name with ``/`` as a path, so neither is ever passed to it as a unit.
_ONE_UNIT = re.compile(r'[A-Za-z0-9:_.\\@-]{1,255}')


def _one_unit(unit):
    if type(unit) is not str or _ONE_UNIT.fullmatch(unit) is None:
        raise ValueError('Invalid unit name')
    return unit


class _RecordedKillWait:
    """Read the package default unless the manager overrides it."""

    def __get__(self, instance, owner):
        return daemon.RECORDED_KILL_WAIT_S


class SystemdUserManager:
    """Independent transient user services: no PartOf/BindsTo daemon relationship."""
    def __init__(self, cgroup_root=Path('/sys/fs/cgroup')):
        _override("require_posix", require_posix)()
        self.cgroup_root = cgroup_root

    def _call(self, argv):
        return _override("subprocess", subprocess).run(
            argv, check=True, text=True, capture_output=True, timeout=15).stdout

    def start(self, unit, argv):
        """Start ``argv`` verbatim as the transient service ``unit``.

        systemd expands ``$NAME`` (split into words) and ``${NAME}`` in the arguments from the user
        manager's environment, and reads ``$$`` as one ``$``. Each ``$`` is doubled, so the service gets
        the text it was given on every systemd. The executable is looked up as written, so it has no ``$``.
        """
        if not argv:
            raise ValueError('Empty launch')
        if (not isinstance(argv, (list, tuple)) or not all(type(arg) is str and '\0' not in arg for arg in argv)
                or not argv[0] or '$' in argv[0]):
            raise ValueError('Invalid launch')
        self._call(['systemd-run', '--user', '--unit=' + _one_unit(unit), '--service-type=exec',
                    '--property=KillMode=control-group', '--property=Delegate=yes',
                    '--property=RemainAfterExit=yes', '--', argv[0],
                    *(arg.replace('$', '$$') for arg in argv[1:])])

    def stop(self, unit):
        try:
            self._call(['systemctl', '--user', 'stop', '--', _one_unit(unit)])
        except _override("subprocess", subprocess).CalledProcessError as exc:
            # systemctl exits 5 with "Failed to stop <unit>: Unit <unit> not loaded." for a
            # unit systemd has no record of. Anything else stays a plain stop failure.
            if exc.returncode == 5 and f'Unit {unit} not loaded' in (exc.stderr or ''):
                raise UnitNotLoaded(unit) from exc
            raise

    def pid_alive(self, pid):
        """True when alive, False when gone, None when the read did not say.

        Only ENOENT and ESRCH mean the process is gone. A zombie is gone. Any
        other error, including EACCES and EIO, is unknown and must not be treated
        as death, and neither must a value that is not a positive pid. The process
        chooses its own name in ``stat``, so its bytes need not be text.
        """
        if type(pid) is str and pid.isascii() and pid.isdecimal() and len(pid) <= 10:
            pid = int(pid)
        if type(pid) is not int or pid <= 0:
            return None
        try:
            text = Path(f'/proc/{pid}/stat').read_text(encoding='ascii', errors='replace')
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                return False
            return None
        try:
            state = text[text.rindex(')') + 2:].split()[0]
        except (ValueError, IndexError):
            return True
        return state not in ('Z', 'X')

    def _read_level(self, directory: Path):
        """Return (pids, populated) for one cgroup directory, or None if unreadable.

        A missing ``cgroup.procs`` is an empty level, not an error. Any other
        read error is an incomplete look at this level, and so is a file that is a
        link or not a regular file. ``populated`` is True only when this directory's
        own ``cgroup.events`` says so.
        """
        read = _override("_read_held_file", _read_held_file)
        try:
            return parse_level(read(None, directory / 'cgroup.procs'), read(None, directory / 'cgroup.events'))
        except (OSError, ValueError):
            return None

    def _cgroup_identity(self, directory: Path):
        """Return a stable identity for a real directory, or None if unusable.

        A symlink is not followed. The same identity seen twice is a cycle.
        """
        try:
            info = directory.lstat()
        except OSError:
            return None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return None
        return (info.st_dev, info.st_ino)

    def _cgroup_children(self, directory: Path):
        """Return child directories, [] if this directory vanished, or None if unreadable.

        A symlink child fails the walk. Children are not descended into here.
        """
        try:
            entries = list(directory.iterdir())
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                return []
            return None
        children = []
        for entry in entries:
            try:
                info = entry.lstat()
            except OSError as exc:
                if exc.errno in (errno.ENOENT, errno.ESRCH):
                    continue
                return None
            if stat.S_ISLNK(info.st_mode):
                return None
            if stat.S_ISDIR(info.st_mode) and entry.name not in ('.', '..'):
                children.append(entry)
        return children

    def _subtree(self, directory: Path):
        """Return (pids, any_populated) for this cgroup and its descendants.

        None means the walk could not be finished: a read error, a symlink, a
        cycle, or a tree past the depth or node bound. The walk is iterative.
        Delegate= lets a run create child cgroups, and a pid in one of those is
        still inside the unit.
        """
        stack = [(directory, 0)]
        seen = set()
        nodes = 0
        pids = []
        populated = False
        while stack:
            current, depth = stack.pop()
            nodes += 1
            if depth > daemon.CGROUP_WALK_MAX_DEPTH or nodes > daemon.CGROUP_WALK_MAX_NODES:
                return None
            identity = self._cgroup_identity(current)
            if identity is None or identity in seen:
                return None
            seen.add(identity)
            level = self._read_level(current)
            if level is None:
                return None
            level_pids, level_populated = level
            pids.extend(level_pids)
            populated = populated or level_populated
            children = self._cgroup_children(current)
            if children is None:
                return None
            for child in children:
                stack.append((child, depth + 1))
        return pids, populated

    def _process_still_live(self, props, group):
        """True when a listed pid is alive, False when all are gone, None if unknown.

        ``populated 0`` on the unit cgroup is not enough. Every descendant
        cgroup is walked, and each directory's populated bit is rechecked.
        An incomplete walk, a hierarchical populated bit with no confirmed
        death, or an unreadable /proc entry is None: not attested death.
        """
        pids = []
        subtree_populated = False
        if group:
            walked = self._subtree(self.cgroup_root / group.lstrip('/'))
            if walked is None:
                return None
            pids, subtree_populated = walked
        main = props.get('MainPID', '')
        if str(main).isdigit() and int(main) > 0:
            main_pid = int(main)
            if main_pid not in pids:
                pids.append(main_pid)
        unknown = False
        for pid in pids:
            alive = self.pid_alive(pid)
            if alive is True:
                return True
            if alive is None:
                unknown = True
        if unknown or subtree_populated:
            return None
        return False

    recorded_kill_wait_s = _RecordedKillWait()

    def recorded_cgroup_clear(self, unit, group):
        """Read the cgroup a run was recorded with, for a unit systemd no longer knows.

        True: the directory is absent, or its whole subtree was walked with no populated
        bit and no listed pid alive. False: a process is still alive there. None: the path
        does not name this unit, or the walk could not be finished.

        The caller holds a recorded Stop and systemd has no unit left to stop, so processes
        found here are killed through the cgroup: ``cgroup.kill`` where the kernel has it,
        otherwise SIGKILL by pidfd to each pid of ``cgroup.procs`` that /proc still places
        in this cgroup. The subtree is then re-read until it is empty or the wait runs out.
        """
        if type(group) is not str or not group.startswith('/') or '\0' in group or type(unit) is not str:
            return None
        parts = [part for part in group.split('/') if part not in ('', '.')]
        if '..' in parts or not daemon.UNIT.fullmatch(unit) or parts[-1:] != [unit]:
            return None
        group = '/' + '/'.join(parts)  # as /proc spells it: _kill_member compares the two
        directory = self.cgroup_root / group.lstrip('/')
        live = self._recorded_cgroup_live(directory, group)
        if live is not True:
            return None if live is None else not live
        method = self._kill_recorded_cgroup(directory, group)
        if not method:
            return False
        clock = _override("time", time)
        deadline = clock.monotonic() + self.recorded_kill_wait_s
        while True:
            live = self._recorded_cgroup_live(directory, group)
            if live is False:
                return True
            if clock.monotonic() >= deadline:
                return None if live is None else False
            if live and method == 'pidfd':
                # A member can fork between the subtree read and signal delivery.
                self._kill_members(directory, group)
            clock.sleep(0.05)

    def _identity_matches(self, info, identity):
        """True when no inode was recorded, or ``info`` is that inode. A bad identity is doubt."""
        if identity is None:
            return True
        if not isinstance(identity, dict):
            return False
        dev, ino = identity.get('st_dev'), identity.get('st_ino')
        if type(dev) is not int or type(ino) is not int or dev < 0 or ino < 0:
            return False
        return info.st_dev == dev and info.st_ino == ino

    def _removal_directory(self, unit, group):
        """The leaf Path, ``absent`` when a proved parent is already gone, or None on doubt.

        The path must sit under this cgroup root, inside the supervised slice, and be this
        unit. A symlink at any component is doubt. ``..`` is doubt. The leaf itself is
        stat'd by the caller so a missing leaf can be told from a refused path.
        """
        root = self.cgroup_root
        if not isinstance(root, Path):
            try:
                root = Path(root)
            except TypeError:
                return None
        if not root.is_absolute():
            return None
        try:
            root_info = root.lstat()
        except OSError:
            return None
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            return None
        if (not isinstance(group, str) or not group.startswith('/') or '\x00' in group
                or '..' in Path(group).parts or not daemon.UNIT.fullmatch(unit)
                or Path(group).name != unit):
            return None
        parts = [part for part in group.split('/') if part]
        if not parts or any(part in ('.', '..') for part in parts):
            return None
        if daemon._SUPERVISED_SLICE not in parts[:-1]:
            return None
        directory = root
        try:
            for part in parts[:-1]:
                directory = directory / part
                info = directory.lstat()
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                    return None
            directory = directory / parts[-1]
            directory.relative_to(root)
        except OSError as exc:
            return 'absent' if exc.errno == errno.ENOENT else None
        except ValueError:
            return None
        return directory

    def _open_nofollow(self, root, parts):
        """An fd for ``root / parts``. Each component is opened with ``O_DIRECTORY|O_NOFOLLOW``.

        The caller releases the fd. A symlink at any component raises ``OSError`` and every fd
        opened on the way is released here.
        """
        nofollow = getattr(os, 'O_NOFOLLOW', 0)
        directory_flag = getattr(os, 'O_DIRECTORY', 0)
        if not nofollow or not directory_flag:
            raise OSError(errno.ELOOP, 'directory open would follow a link')
        flags = os.O_RDONLY | directory_flag | nofollow | getattr(os, 'O_CLOEXEC', 0)
        fd = os.open(root, flags)
        try:
            for part in parts:
                next_fd = os.open(part, flags, dir_fd=fd)
                # A failed close may already have released the previous descriptor.
                previous, fd = fd, next_fd
                os.close(previous)
            held = fd
            fd = -1
            return held
        finally:
            if fd >= 0:
                os.close(fd)

    def _opened_parent_matches(self, root, parts, parent_fd):
        """True when the path still names the directory the fd has open."""
        try:
            info = root.lstat() if not parts else root.joinpath(*parts).lstat()
        except OSError:
            return False
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return False
        opened = os.fstat(parent_fd)
        return info.st_dev == opened.st_dev and info.st_ino == opened.st_ino

    def _held_cgroup_live(self, parent_fd, name, info):
        """The re-read after a refused rmdir, through the held parent fd, never by a path.

        True when a listed pid is alive, False when the leaf's subtree reads clear, None when
        the leaf is gone from the held parent, the read cannot be made, a populated bit has no
        confirmed death, or a pid's read did not say.
        """
        walked = _override("read_held_cgroup", read_held_cgroup)(parent_fd, name, (info.st_dev, info.st_ino))
        if walked is None or walked == 'absent':
            # A leaf gone under its name after a refused rmdir may have been renamed with a
            # live process still in it, so its absence is doubt, never a clear read.
            return None
        pids, populated = walked
        unknown = False
        for pid in pids:
            alive = self.pid_alive(pid)
            if alive is True:
                return True
            if alive is None:
                unknown = True
        if unknown or populated:
            return None
        return False

    def remove_cleared_cgroup(self, unit, group, *, marker=None, identity=None):
        """Remove the recorded cgroup directory after a walk found it empty.

        ``removed`` only when this call's ``rmdir`` of the leaf name relative to the held
        parent succeeded, the held parent no longer holds the leaf name, and the recorded path
        still names that parent. The rmdir removes the name, not the checked inode: a leaf
        renamed in its parent and replaced by an empty folder between the identity stat and
        the rmdir is not told apart.
        ``absent`` when the proved directory was already gone. This call did not remove it.
        ``populated`` when a re-read shows a live process, the leaf is gone from the held
        parent at the re-read, the re-read could not be made, or after the removal call the
        held parent still holds the leaf name or the recorded path no longer names the held
        parent. Also when the leaf is gone at the removal call or was removed but the held
        parent is not shown to lie on a cgroup2 mount: only that kernel keeps a cgroup from
        being moved out of its parent, so without it nothing is proved.
        ``empty`` when the directory stays, including every doubt and a clear re-read after
        ``rmdir`` answers anything other than ``ENOENT``.
        The parent is opened with ``O_DIRECTORY|O_NOFOLLOW`` and the leaf name is removed
        relative to that fd, so a symlink swapped in for a parent is not followed. The re-read
        after a refused rmdir and the check after a done one go through that same fd.
        A symlink is not removed. Entries inside the directory are not unlinked.
        """
        if not isinstance(marker, str) or not marker:
            return 'empty'
        found = self._removal_directory(unit, group)
        if found is None:
            return 'empty'
        if found == 'absent':
            return 'absent'
        directory = found
        root = self.cgroup_root
        if not isinstance(root, Path):
            try:
                root = Path(root)
            except TypeError:
                return 'empty'
        try:
            parents = directory.relative_to(root).parts[:-1]
        except ValueError:
            return 'empty'
        parent_fd = None
        try:
            try:
                parent_fd = self._open_nofollow(root, parents)
            except OSError as exc:
                return 'absent' if exc.errno == errno.ENOENT else 'empty'
            if not self._opened_parent_matches(root, parents, parent_fd):
                return 'empty'
            try:
                info = os.stat(directory.name, dir_fd=parent_fd, follow_symlinks=False)
            except OSError as exc:
                return 'absent' if exc.errno == errno.ENOENT else 'empty'
            except (ValueError, TypeError):
                return 'empty'
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                return 'empty'
            if not self._identity_matches(info, identity):
                return 'empty'
            try:
                os.rmdir(directory.name, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return 'absent' if _override("held_cgroup2_mount", held_cgroup2_mount)(parent_fd) else 'populated'
                # ENOENT is the only rmdir error that means the directory is gone.
                # Every other error is re-read through the held parent fd, never by a path
                # built again. Only a finished clear re-read is empty.
                live = self._held_cgroup_live(parent_fd, directory.name, info)
                if live is False:
                    return 'empty'
                return 'populated'
            except (ValueError, TypeError):
                return 'empty'
            if not _override("held_leaf_gone", held_leaf_gone)(parent_fd, directory.name):
                return 'populated'
            if not self._opened_parent_matches(root, parents, parent_fd):
                return 'populated'  # the removed leaf's parent is no longer at the recorded path
            if not _override("held_cgroup2_mount", held_cgroup2_mount)(parent_fd):
                return 'populated'  # a removed folder that is not shown to be a cgroup proves nothing
            return 'removed'
        finally:
            if parent_fd is not None:
                os.close(parent_fd)

    def _recorded_cgroup_live(self, directory, group):
        try:
            directory.lstat()
        except OSError as exc:
            # The kernel removes a cgroup directory only once it holds no process.
            return False if exc.errno == errno.ENOENT else None
        return self._process_still_live({}, group)

    def _kill_recorded_cgroup(self, directory, group):
        """Return the kill method used, or None if no signal was delivered."""
        try:  # O_NONBLOCK: never wait for the reader of a FIFO standing at this name
            fd = os.open(directory / 'cgroup.kill',
                         os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC | getattr(os, 'O_NONBLOCK', 0))
        except OSError:
            fd = None
        if fd is not None:
            try:
                if stat.S_ISREG(os.fstat(fd).st_mode):
                    os.write(fd, b'1')
                    return 'cgroup.kill'
            except OSError:
                pass  # fall back to the pids
            finally:
                os.close(fd)
        return 'pidfd' if self._kill_members(directory, group) else None

    def _kill_members(self, directory, group):
        walked = self._subtree(directory)
        delivered = False
        for pid in (walked[0] if walked else ()):
            delivered = self._kill_member(pid, group) or delivered
        return delivered

    def _kill_member(self, pid, group):
        """SIGKILL ``pid`` by pidfd, only while /proc still places it inside ``group``."""
        try:
            fd = os.pidfd_open(pid)
        except OSError:
            return False
        try:
            # A run names its own child cgroups, so the line need not be text.
            lines = Path(f'/proc/{pid}/cgroup').read_text(encoding='utf-8', errors='surrogateescape').split('\n')
            paths = [line.split(':', 2)[-1] for line in lines if line.startswith('0::')]
            if not any(path == group or path.startswith(group + '/') for path in paths):
                return False  # the number was reused, or the cgroup file is not the kernel's
            signals = _override("signal", signal)
            signals.pidfd_send_signal(fd, signals.SIGKILL)
            return True
        except OSError:
            return False
        finally:
            os.close(fd)

    def processes_gone(self, unit):
        """Attest the unit's processes are gone. A scripted observe() string is not this."""
        try:
            return self.observe(unit) in ('empty', 'gone')
        except (OSError, ValueError, _override("subprocess", subprocess).SubprocessError):
            return False

    def observe(self, unit):
        """Read systemd's view of the unit.

        systemd prunes a unit's cgroup once it is empty and the unit is inactive, failed
        or (RemainAfterExit) active/exited, so ControlGroup= is then blank: a loaded unit
        in one of those states with no cgroup is ended, but only with evidence that it
        ran (an InvocationID or a main-process start time), no queued job, and no live
        MainPID. A unit whose start job is still queued (systemd-run timed out, or the
        daemon died mid-launch) also reads loaded/inactive/dead with no cgroup; that is
        unknown. A cgroup that still exists is read directly, including every
        descendant cgroup (Delegate= child cgroups stay inside the unit).
        ``populated 0`` is ended only when the whole subtree was walked, no
        directory still says populated, and no listed pid was alive. Not-found
        is gone (garbage-collected or never launched).
        """
        try:
            text = self._call(['systemctl', '--user', 'show', '--property=' + ','.join(_OBSERVED), '--',
                               _one_unit(unit)])
            props = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
        except (OSError, ValueError, _override("subprocess", subprocess).SubprocessError):
            return 'unknown'
        return self._observed(props)

    def _observed(self, props):
        """What ``observe`` decides from systemd's view of one unit, read by it or by ``observe_many``."""
        try:
            group = props.get('ControlGroup', '')
            if not group:
                load, active = props.get('LoadState'), props.get('ActiveState')
                if load == 'not-found' and active == 'inactive':
                    # Not-found is "gone" only when no MainPID is still alive. A
                    # scripted not-found line with a live listener is not an end.
                    if self._process_still_live(props, '') is not False:
                        return 'unknown'
                    return 'gone'
                ran = (props.get('InvocationID', '').strip('0')
                       or props.get('ExecMainStartTimestampMonotonic', '0') not in ('', '0'))
                if (load == 'loaded' and ran and props.get('Job', '') in ('', '0')
                        and (active in ('inactive', 'failed')
                             or (active == 'active' and props.get('SubState') == 'exited'))):
                    if self._process_still_live(props, '') is not False:
                        return 'unknown'
                    return 'empty'
                return 'unknown'
            if not group.startswith('/') or '..' in Path(group).parts:
                return 'unknown'
            events = (self.cgroup_root / group.lstrip('/') / 'cgroup.events').read_text()
            populated = dict(line.split() for line in events.splitlines()).get('populated')
            if populated == '0':
                if props.get('Job', '') not in ('', '0') or props.get('ActiveState') in ('activating', 'reloading'):
                    return 'unknown'
                if self._process_still_live(props, group) is not False:
                    return 'unknown'
                return 'empty'
            if populated == '1' and props.get('ActiveState') == 'active':
                return 'running'
        except (OSError, ValueError, _override("subprocess", subprocess).SubprocessError):
            pass
        return 'unknown'

    def observe_many(self, units):
        """``observe`` of each of ``units`` from ONE ``systemctl show``: a dict by unit of running, empty, gone or
        unknown, each decided by ``observe``'s own code from the same eight properties.

        Optional (``ServiceManager`` does not name it): the sweep asks for it by name. Only what the read showed
        whole is answered. A unit missing from it, shown twice, or shown without one of the eight is left out,
        and so is every unit when the read fails; the caller observes those one at a time, so one missing or
        transient unit never turns the others unknown. A stand-in that scripts ``_call``, ``observe`` or
        ``_observed`` (by subclass or on the instance) answers nothing here and is observed per unit, as before.
        """
        units = [unit for unit in dict.fromkeys(units) if type(unit) is str and _ONE_UNIT.fullmatch(unit)]
        if not units or not self._reads_systemd_itself():
            return {}
        try:
            text = self._call(['systemctl', '--user', 'show', '--property=Id,' + ','.join(_OBSERVED), '--', *units])
        except (OSError, ValueError, _override("subprocess", subprocess).SubprocessError):
            return {}
        wanted, shown, twice = set(units), {}, set()
        for block in text.split('\n\n'):
            props = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
            unit = props.pop('Id', '')
            if unit in shown:
                twice.add(unit)
            elif unit in wanted and all(name in props for name in _OBSERVED):
                shown[unit] = props
        return {unit: self._observed(props) for unit, props in shown.items() if unit not in twice}

    def _reads_systemd_itself(self):
        cls = type(self)
        return (cls._call is SystemdUserManager._call and cls.observe is SystemdUserManager.observe
                and cls._observed is SystemdUserManager._observed
                and not {'_call', 'observe', '_observed'} & set(vars(self)))

    def owned_units(self):
        text = self._call(['systemctl', '--user', 'list-units', '--all', '--plain',
                           '--no-legend', 'recursion-run-*.service'])
        return {line.split()[0] for line in text.splitlines() if line.split()}


def check_operator_linger(user, call=None):
    """Read-only B9 check for the operator only; never enables or disables lingering.

    Operator Linger=yes keeps the operator's user manager, and so this daemon and its
    run units, alive after the last SSH session closes. It is never required of an
    engine user: a lingering engine user manager can start units outside an operator
    leaf (owner-reported host evidence on CSL-728/CSL-738, Nov 7), so the future
    cross-uid path requires the engine user to have no user manager during runs.

    A caller that passes ``call`` passes the loginctl read, and gets that read on
    every host. With no ``call``, Darwin runs the LaunchAgent read and every other
    platform the loginctl read. On win32, main refuses in require_posix before it
    calls this, with the same text as before.
    """
    from recursion_core.hostos import select

    # main and the doctor pass no call. The daemon tests pass a loginctl stand in and
    # run on the macOS jobs too, so an injected read is never swapped for launchctl.
    if call is None and sys.platform == 'darwin':
        return select('darwin').check_operator(user)
    return select('linux').check_operator(user, call)


def refuse_engine_user(environ):
    """Nov 11 is same-uid only (CSL-728 B6). A configured engine user is refused, not checked."""
    engine = environ.get('RECURSION_ENGINE_USER', '').strip()
    if engine:
        raise RuntimeError(
            f'RECURSION_ENGINE_USER={engine[:64]!a} is not supported: the cross-uid path is not '
            'implemented (B7, CSL-734 picks its spawn path), and it will require the engine '
            'user to have no user manager (Linger=no, user@<engine uid>.service inactive, '
            'no /run/user/<uid>/systemd/private) during runs; see engine_user.py')
