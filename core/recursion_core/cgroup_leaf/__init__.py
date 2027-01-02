"""Same-uid cgroup v2 leaf launch with kill-tree on every exit path (CSL-728).

The launcher creates a leaf under an operator-owned, delegated cgroup v2 root and
starts the child through a trampoline that joins the leaf before it execs the target,
so no target code runs outside the leaf. Every exit path (normal return, exception,
launch failure, cancellation) kills the leaf with ``cgroup.kill`` and books
``leaf_empty`` only on positive evidence: ``populated 0`` and the main process's exit
seen through its pidfd and ``waitpid``. Anything else is ``running`` (populated) or
``unknown``.

This launcher never books ``terminated``. A same-uid process can leave the leaf
unseen, and the leaf then reads empty while it lives, so an empty leaf is not proof
that the tree ended (PRODUCT.md 055cc7a5 section 3.4 S5 and the Stop bullet, C1-27:
never ``terminated`` for a tree with an unobservable escapee). ``terminated`` is
reserved for a launch path that can observe escapes; every outcome here carries
``escape_observable=False``.

Same uid only, and no cross-uid kill path. A process of the same uid can leave the
leaf, for example through ``systemd-run --user`` into its user manager, so this is not
a containment or security boundary. The later cross-uid path must require that the
engine user has no user manager during runs (no linger, no running user@ service):
engine linger plus an operator leaf is not containment (the owner, 2026-11-07, on B6 and B9).
"""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
import contextvars
import stat
import logging
import math
import os
from os import PathLike, fspath
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

log = logging.getLogger(__name__)

LEAF_NAME = re.compile(r'run-[a-zA-Z0-9_-]{1,64}')
CLEANUP_ATTEMPTS = 5  # bounded: an interrupt storm leaves the leaf to the sweep

# Runs in the child: join the leaf, then exec. On any failure it reports through
# the error pipe and exits without exec, so the target never runs outside the leaf.
TRAMPOLINE = '''import os, sys
procs, err = int(sys.argv[1]), int(sys.argv[2])
try:
    os.write(procs, str(os.getpid()).encode())
    os.close(procs)
    os.set_inheritable(err, False)
    os.execvp(sys.argv[3], sys.argv[3:])
except BaseException as exc:
    os.write(err, repr(exc).encode()[:4000] or b'?')
    os._exit(127)
'''


# The leaf a launch's make_leaf created, in a record that launch() sets for the thread that runs make_leaf.
# It is a context variable, not an attribute of the filesystem object, so two launches on one object never
# read or erase each other's. make_leaf records on the thread that calls it: a make_leaf that hands its mkdir
# to another thread may write into another launch's record or into none.
_LEAF_MADE = contextvars.ContextVar('cgroup_leaf_made')


def _record_made(leaf, info=None):
    """make_leaf calls this right after its mkdir: the leaf goes into the record of the launch running it."""
    made = _LEAF_MADE.get(None)
    if made is not None:
        if info is None:
            info = os.stat(leaf, follow_symlinks=False)
        made.append((leaf, _identity(info)))


class LaunchError(RuntimeError):
    """The target did not start inside the leaf."""


class PlatformUnsupported(LaunchError):
    """No cgroup v2, pidfd or uid ownership here (Windows). Nothing was launched."""


def require_linux_calls():
    """Refuse with a typed error where the calls this launcher needs are missing, instead of AttributeError."""
    missing = [name for name in ('getuid', 'pidfd_open', 'pipe2', 'O_CLOEXEC', 'O_NOFOLLOW')
               if not hasattr(os, name)]
    if os.name == 'nt' or missing:
        raise PlatformUnsupported('platform_unsupported: the cgroup v2 leaf launcher needs Linux '
                                  f'(missing: {", ".join(missing) or "POSIX"})')


def _timeout(value, name):
    if (type(value) is not float and type(value) is not int) or not 0 <= value <= threading.TIMEOUT_MAX:
        raise LaunchError(f'{name} must be a finite number of seconds, 0 or more')
    return float(value)


def _kill_timeout(value):
    return _timeout(value, 'kill_timeout')


FD_SETSIZE = 1024


def _readable(fd, left):
    """Wait up to ``left`` seconds for ``fd`` to be readable. select() cannot take a number of
    FD_SETSIZE (1024 with glibc) or more, so a daemon holding many descriptors used to fail here with ValueError (E26)."""
    if fd < FD_SETSIZE:
        return bool(select.select([fd], [], [], left)[0])
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return bool(poller.poll(min(2**31 - 1, math.ceil(left * 1000))))


class CleanupIncomplete(RuntimeError):
    def __init__(self, outcome):
        super().__init__(f'leaf cleanup incomplete: {outcome}')
        self.outcome = outcome


@dataclass(frozen=True)
class Outcome:
    state: str  # leaf_empty | empty | running | unknown; never terminated (S5, C1-27)
    returncode: int | None
    populated: bool | None
    main_exit_seen: bool
    errors: tuple[str, ...] = ()
    escape_observable: bool = False  # same uid: a process that left the leaf is unseen


def _path(value):
    raw = fspath(value)
    if type(raw) is not str or '\0' in raw or not raw.startswith('/') or '..' in raw.split('/'):
        raise PermissionError('Expected an absolute cgroup path without traversal')
    return Path(raw)


def _owner(info):
    uid = os.getuid()
    return type(uid) is int and 0 <= uid < 0xffffffff and type(info.st_uid) is int and info.st_uid == uid


def _plain(info):
    return not getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def _identity(info):
    return info.st_dev, info.st_ino


# Carry only the expected identity, never a borrowed descriptor, across filesystem callbacks.
_EXPECTED = contextvars.ContextVar('expected_leaf', default=None)


def _open_directory(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for part in _path(path).parts[1:]:
            parent, fd = fd, os.open(part, flags, dir_fd=fd)
            os.close(parent)
            if not _plain(os.fstat(fd)):
                raise PermissionError('Reparse point in cgroup path')
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def _directory(path):
    fd = _open_directory(path)
    try:
        info = os.fstat(fd)
        if not _owner(info) or not stat.S_ISDIR(info.st_mode):
            raise PermissionError('Cgroup directory not owned by this uid')
        expected = _EXPECTED.get()
        if expected and path == expected[0] and _identity(info) != expected[1]:
            raise PermissionError('Leaf changed')
        yield fd
    finally:
        os.close(fd)


def _regular(info, name):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not _plain(info):
        raise PermissionError(f'Unsafe {name}')


def _read_small(fd):
    with os.fdopen(fd, 'rb', closefd=False) as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError('Cgroup record too large')
    return data


class Cgroup2:
    """cgroup v2 filesystem operations. Tests substitute a fake."""
    def __init__(self, mount=Path('/sys/fs/cgroup')):
        require_linux_calls()
        self.mount = _path(mount)
        if Path(os.path.realpath(self.mount)) != self.mount:
            raise PermissionError('Invalid cgroup mount')

    def _leaf(self, leaf):
        leaf = _path(leaf)
        if not leaf.is_relative_to(self.mount) or not LEAF_NAME.fullmatch(leaf.name) or leaf == self.mount:
            raise PermissionError('Invalid cgroup leaf')
        return leaf

    def make_leaf(self, leaf: Path):
        leaf = self._leaf(leaf)
        with _directory(leaf.parent) as parent:
            os.mkdir(leaf.name, 0o755, dir_fd=parent)
            made = os.stat(leaf.name, dir_fd=parent, follow_symlinks=False)
            _record_made(leaf, made)

    def _control(self, leaf, name, mode):
        fd = None
        try:
            with _directory(self._leaf(leaf)) as parent:
                before = os.stat(name, dir_fd=parent, follow_symlinks=False)
                _regular(before, name)
                fd = os.open(name, mode | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                opened = os.fstat(fd)
                _regular(opened, name)
                if (_identity(before) != _identity(opened) or opened.st_dev != os.fstat(parent).st_dev
                        or (name == 'cgroup.procs' and not _owner(opened))):
                    raise PermissionError(f'Unsafe {name}')
            return fd
        except BaseException:
            if fd is not None:
                os.close(fd)
            raise

    def open_procs(self, leaf: Path) -> int:
        return self._control(leaf, 'cgroup.procs', os.O_WRONLY)

    def kill(self, leaf: Path):
        fd = self._control(leaf, 'cgroup.kill', os.O_WRONLY)
        try:
            if os.write(fd, b'1') != 1:
                raise OSError('Short cgroup.kill write')
        finally:
            os.close(fd)

    def populated(self, leaf: Path) -> bool | None:
        try:
            fd = self._control(leaf, 'cgroup.events', os.O_RDONLY)
            try:
                text = _read_small(fd).decode('ascii')
            finally:
                os.close(fd)
            fields = {}
            for line in text.splitlines():
                key, value = line.split()
                if key in fields or not value.isdigit():
                    return None
                fields[key] = value
            return {'0': False, '1': True}.get(fields.get('populated'))
        except (OSError, ValueError):
            return None

    def member(self, pid: int) -> Path | None:
        """Only one unambiguous unified hierarchy entry can establish membership."""
        if type(pid) is not int or not 0 < pid < 2**31:
            return None
        try:
            fd = os.open(f'/proc/{pid}/cgroup', os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                _regular(os.fstat(fd), 'proc cgroup')
                lines = _read_small(fd).decode('utf-8').splitlines()
            finally:
                os.close(fd)
            entry, = (line[3:] for line in lines if line.startswith('0::'))
            if not entry.startswith('//') and str(_path(entry)) == entry:
                return self.mount / entry[1:]
        except (OSError, ValueError):
            pass
        return None

    def remove(self, leaf: Path):
        """Remove directories only, rooted at the checked leaf."""
        leaf = self._leaf(leaf)
        with _directory(leaf.parent) as parent, _directory(leaf) as held:
            for _, dirs, _, fd in os.fwalk('.', topdown=False, follow_symlinks=False, dir_fd=held):
                for name in dirs:
                    os.rmdir(name, dir_fd=fd)
            if _identity(os.stat(leaf.name, dir_fd=parent, follow_symlinks=False)) != _identity(os.fstat(held)):
                raise PermissionError('Leaf changed before removal')
            os.rmdir(leaf.name, dir_fd=parent)


class DelegatedRoot:
    """An operator-owned cgroup v2 directory delegated to this uid.

    The launcher process must itself live inside this subtree: cgroup v2 only lets an
    unprivileged writer migrate a process when it can write the common ancestor's
    cgroup.procs.
    """
    def __init__(self, path, fs: Cgroup2 | None = None):
        require_linux_calls()
        self.fs = fs or Cgroup2()
        path = _path(path)
        real = Path(os.path.realpath(path))
        if not path.is_absolute() or real != path:
            raise PermissionError('Delegated root must be an absolute path without symlinks')
        if real == self.fs.mount or not real.is_relative_to(self.fs.mount):
            raise PermissionError('Delegated root must be below the cgroup v2 mount')
        self.path = real
        with self._root_directory() as parent:
            info = os.lstat(real) if parent is None else os.fstat(parent)
            if not _owner(info):
                raise PermissionError('Delegated root is not owned by this uid')
            self._identity = _identity(info)
            try:
                name = real / 'cgroup.kill' if parent is None else 'cgroup.kill'
                kill = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                raise PermissionError('cgroup.kill missing: no kill path, refusing to launch') from None
            if parent is None:
                procs = os.lstat(real / 'cgroup.procs')
            else:
                procs = os.stat('cgroup.procs', dir_fd=parent, follow_symlinks=False)
                _regular(kill, 'cgroup.kill')
                _regular(procs, 'cgroup.procs')
            if not _owner(procs):
                raise PermissionError('Delegated root is not owned by this uid')

    def _root_directory(self):
        # Cgroup2 pins the full directory chain. Other backends use the original path interface.
        return _directory(self.path) if isinstance(self.fs, Cgroup2) else nullcontext()

    def _check_root(self):
        with self._root_directory() as parent:
            info = os.lstat(self.path) if parent is None else os.fstat(parent)
            if not _owner(info) or _identity(info) != self._identity:
                raise PermissionError('Delegated root changed')

    def leaf(self, name: str) -> Path:
        if type(name) is not str or not LEAF_NAME.fullmatch(name):
            raise ValueError('Leaf name must match run-[A-Za-z0-9_-]{1,64}')
        return self.path / name

    def launch(self, name, argv, *, env=None, cwd=None, stdin=None, stdout=None,
               stderr=None, start_timeout=30.0, kill_timeout=5.0):
        """Start argv inside a new leaf. Returns a LeafRun; use it as a context manager."""
        start_timeout = _timeout(start_timeout, 'start_timeout')
        if type(argv) is not list and type(argv) is not tuple:
            raise ValueError('Expected an argument list')
        argv = list(argv)
        if env is not None:
            if type(env) is not dict and env is not os.environ:
                raise ValueError('Expected an environment mapping')
            env = dict(env)
        if not argv:
            raise ValueError('Empty launch')
        leaf = self.leaf(name)
        kill_timeout = _kill_timeout(kill_timeout)  # before the leaf exists
        self._check_root()
        existed = os.path.lexists(leaf)
        made = []  # this call's own record of the leaf its make_leaf created
        try:
            token = _LEAF_MADE.set(made)
            try:
                self.fs.make_leaf(leaf)
            finally:
                _LEAF_MADE.reset(token)
            # An interrupt after mkdir, while the ownership check or LeafRun() runs,
            # still has to drop a leaf this call created.
            info = os.lstat(leaf)
            if not stat.S_ISDIR(info.st_mode) or not _owner(info) or not _plain(info):
                raise PermissionError('Leaf is not an operator-owned directory')
            run = LeafRun(self.fs, leaf, kill_timeout)
            run._pin_leaf()  # the handle holds its own leaf: a later leaf of the same name is never killed by it
        except BaseException as exc:
            # make_leaf can create the directory and then be interrupted, before spawn.
            # Drop only a directory this call created. An OSError from removal is noted on exc.
            # An interrupt during removal propagates, with exc as its cause.
            self._drop_leaf_this_call_created(leaf, existed, made, exc)
            raise
        try:
            if made and (leaf, run._identity) not in made:
                raise PermissionError('Created leaf changed')
            with run._expected():
                run._spawn(argv, env, cwd, stdin, stdout, stderr, start_timeout)
        except BaseException as exc:
            try:
                if not made or (leaf, run._identity) in made:
                    run._cleanup_after(exc)
            finally:
                run._abandon(exc)
            raise
        return run

    def _drop_leaf_this_call_created(self, leaf, existed, made, exc):
        """Remove a leaf this call's mkdir recorded.

        An interrupt during removal propagates, with ``exc`` as its cause. Any other
        removal failure is noted on ``exc`` and does not take its place.
        """
        if isinstance(exc, FileExistsError) or not os.path.lexists(leaf):
            return
        # Sampled before make_leaf. A leaf that was already there is not this call's,
        # even when this call's record names it.
        if existed:
            return
        # Recorded only after this call's own mkdir, in a record no other launch writes.
        # An interrupt before that leaves another creator's leaf in place.
        if not made:
            return
        try:
            if (leaf, _identity(os.lstat(leaf))) in made:
                self.fs.remove(leaf)
        except (KeyboardInterrupt, SystemExit) as cleanup:
            raise cleanup from exc
        except BaseException as cleanup:
            exc.add_note(f'leaf removal raised: {cleanup!r}')

    def adopt(self, name, kill_timeout=5.0):
        """Re-adopt a registered leaf after a restart: a handle that can kill it later.

        The pid is not this process's child, so its exit can never be seen here; the
        best close() can book is ``empty`` (S5: never terminated without a seen exit).
        """
        leaf = self.leaf(name)
        self._check_root()
        if leaf.is_symlink() or not leaf.is_dir() or not _owner(os.lstat(leaf)):
            raise PermissionError('Leaf is not an operator-owned directory')
        run = LeafRun(self.fs, leaf, kill_timeout)
        run._pin_leaf()
        return run

    def sweep(self, keep, kill_timeout=5.0):
        """Kill leftover leaves that the durable run registry does not list.

        ``keep`` is required and must be every leaf name the registry still owns
        (runs to re-adopt and runs of any other launcher on this root). Those leaves
        are not touched; re-adopt them with adopt(). There is deliberately no
        kill-everything default: a daemon restart or upgrade must not end live runs
        (PRODUCT.md 055cc7a5 section 3.1, grill Q38 / O53). Exits of swept leaves are
        unseen, so they are never booked terminated.
        """
        if isinstance(keep, (str, bytes)):
            raise TypeError('keep must be a collection of leaf names, not a string')
        kill_timeout = _kill_timeout(kill_timeout)
        self._check_root()
        keep = tuple(keep)
        for name in keep:
            self.leaf(name)  # validate: a malformed name cannot match a leaf
        keep = set(keep)
        outcomes = {}
        for leaf in sorted(self.path.iterdir()):
            if leaf.name in keep:
                continue
            if leaf.is_dir() and not leaf.is_symlink() and LEAF_NAME.fullmatch(leaf.name):
                run = LeafRun(self.fs, leaf, kill_timeout)
                try:
                    try:
                        run._pin_leaf()
                    except PermissionError:
                        outcomes[leaf.name] = Outcome('unknown', None, None, False, ('leaf not pinned',))
                        continue
                    outcomes[leaf.name] = run.close()
                finally:
                    run._unpin()  # Only caller-owned runs retain a pin for retries.
        return outcomes


class LeafRun:
    def __init__(self, fs: Cgroup2, leaf: Path, kill_timeout: float):
        require_linux_calls()
        self.fs, self.kill_timeout = fs, _kill_timeout(kill_timeout)
        if isinstance(fs, Cgroup2):
            self.leaf = fs._leaf(leaf)
        else:
            self.leaf = _path(leaf) if isinstance(leaf, (str, bytes, PathLike)) else leaf
        self.proc = None
        self.pidfd = None
        self._pin = None  # an adopted handle's open directory: the identity of the leaf it adopted (E02)
        self.outcome = None
        self.removing = self.removed = False
        self.lock = threading.Lock()

    @property
    def pid(self):
        return self.proc.pid if self.proc else None

    def _pin_leaf(self):
        """Hold the leaf's directory open. The name of a removed leaf can be given to a new run, and a handle
        that holds only the name would then kill that run; a directory held open cannot be given to another
        leaf, so the handle can tell its own leaf from a later one (E02)."""
        try:
            if self._pin is not None:
                return
            if isinstance(self.fs, Cgroup2):
                fd = _open_directory(self.leaf)
            else:
                fd = os.open(self.leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as exc:
            raise PermissionError('Leaf is not an operator-owned directory') from exc
        try:
            info = os.fstat(fd)
            if not _owner(info) or (isinstance(self.fs, Cgroup2) and not stat.S_ISDIR(info.st_mode)):
                raise PermissionError('Leaf is not an operator-owned directory')
            self._identity = _identity(info)
            self._pin = fd
        except BaseException:
            if self._pin is not fd:
                os.close(fd)
            raise

    @contextmanager
    def _expected(self):
        token = _EXPECTED.set((self.leaf, self._identity) if self._pin is not None else None)
        try:
            yield
        finally:
            _EXPECTED.reset(token)

    def _abandon(self, exc):
        """A failed launch has no caller who could retry or release its handles."""
        fd, self.pidfd = self.pidfd, None
        actions = [self._unpin]
        if fd is not None:
            actions.append(lambda: os.close(fd))
        if self.proc is not None:
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                if stream is not None:
                    actions.append(stream.close)
        for action in actions:
            try:
                action()
            except BaseException as cleanup:
                exc.add_note(f'launch cleanup raised: {cleanup!r}')

    def _kill_own_child(self, errors):
        """SIGKILL this handle's own unreaped child: through its pidfd, opened now if the spawn did not get
        that far, or through Popen (an unreaped child's pid cannot be reused)."""
        if self.proc is None or self.proc.returncode is not None:
            return
        if self.pidfd is None:
            try:
                self.pidfd = os.pidfd_open(self.proc.pid)
            except OSError:
                self.pidfd = None
        try:
            if self.pidfd is not None:
                signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
            else:
                self.proc.kill()
        except ProcessLookupError:
            pass
        except OSError as exc:
            errors.setdefault(f'pidfd_send_signal: {exc!r}' if self.pidfd is not None else f'kill: {exc!r}')

    def _unpin(self):
        fd, self._pin = self._pin, None  # detach first, so an interrupt leaks the number rather than closing it twice
        if fd is not None:
            os.close(fd)

    def _names_pinned_leaf(self):
        try:
            named = os.stat(self.leaf, follow_symlinks=False)
        except (FileNotFoundError, NotADirectoryError):
            return False
        held = os.fstat(self._pin)
        return (named.st_dev, named.st_ino) == (held.st_dev, held.st_ino)

    def _spawn(self, argv, env, cwd, stdin, stdout, stderr, start_timeout):
        procs = self.fs.open_procs(self.leaf)
        read_end = write_end = -1
        try:
            read_end, write_end = os.pipe2(os.O_CLOEXEC)
            self.proc = subprocess.Popen(
                [sys.executable, '-I', '-S', '-c', TRAMPOLINE, str(procs), str(write_end), *argv],
                pass_fds=(procs, write_end), close_fds=True, start_new_session=True,
                env=env, cwd=cwd, stdin=stdin, stdout=stdout, stderr=stderr)
            fd, write_end = write_end, -1  # detach first: an interrupt inside the close must not close the number again
            os.close(fd)
            # Unreaped child: its pid cannot be reused, so this pidfd names exactly it.
            self.pidfd = os.pidfd_open(self.proc.pid)
            message = self._read_status(read_end, start_timeout)
        finally:
            # Nested, so an interrupt inside one close still closes the others.
            try:
                if procs >= 0:
                    os.close(procs)
            finally:
                try:
                    if read_end >= 0:
                        os.close(read_end)
                finally:
                    if write_end >= 0:
                        os.close(write_end)
        if message:
            raise LaunchError(f'trampoline failed before exec: {message}')
        where = self.fs.member(self.proc.pid)
        if where != self.leaf:
            raise LaunchError(f'process is not in the leaf (seen in {where})')

    @staticmethod
    def _read_status(fd, timeout):
        """EOF without data means exec succeeded (the pipe closed on exec)."""
        data, deadline = b'', time.monotonic() + _timeout(timeout, 'start_timeout')
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not _readable(fd, left) or time.monotonic() > deadline:  # a late EOF is no confirmation
                raise LaunchError('trampoline did not report exec in time')
            chunk = os.read(fd, 4001 - len(data))
            if len(data) + len(chunk) > 4000 or time.monotonic() > deadline:
                raise LaunchError('invalid or late trampoline status')
            if not chunk:
                return data.decode(errors='replace')
            data += chunk

    def wait(self, timeout=None):
        """Wait for the main process. Descendants are handled by close()."""
        return self.proc.wait(None if timeout is None else _timeout(timeout, 'timeout'))

    def close(self) -> Outcome:
        """Kill the leaf and collect evidence. Never raises for kill errors.

        A final outcome (the leaf was removed) is cached and returned again. Any other
        outcome keeps the leaf and, while the main exit is unseen, the pidfd, so a
        later close() (or the startup sweep) retries the kill.
        """
        with self.lock:
            if self.outcome is None or not self.removed:
                with self._expected():
                    self.outcome = self._terminate()
            return self.outcome

    def _terminate(self):
        if self.removing and not os.path.lexists(self.leaf):
            self.removed = True  # interrupted inside or after the rmdir
        if self.removed:  # the leaf was empty and is gone: rebuild the outcome
            self._unpin()
            seen = self.proc is not None and self.proc.returncode is not None
            return Outcome('leaf_empty' if seen else 'empty',
                           self.proc.returncode if self.proc else None, False, seen)
        errors = {}  # distinct messages, first-seen order; the loop retries
        deadline = time.monotonic() + self.kill_timeout
        populated = None
        gone = False
        while True:
            if not gone and self._pin is not None and not self._names_pinned_leaf():
                if self.proc is None:
                    # The leaf this handle adopted is gone and its name is another run's now: kill nothing (E02). The
                    # check and the kill are two steps; the window is the time between them, not the time since the
                    # adopt.
                    self.removed = True
                    self._unpin()
                    return Outcome('empty', None, False, False)
                gone = True  # a launched handle: never kill by the name again, still end its own child
            if not gone:
                try:
                    self.fs.kill(self.leaf)
                except OSError as exc:
                    errors.setdefault(f'cgroup.kill: {exc!r}')
            self._kill_own_child(errors)
            if self.proc is not None:
                self.proc.poll()
            populated = False if gone else self.fs.populated(self.leaf)
            seen = self.proc is not None and self.proc.returncode is not None
            if populated is False and (seen or self.proc is None):
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(0.01)
        seen = self.proc is not None and self.proc.returncode is not None
        if seen and self.pidfd is not None:
            # Close only once the exit is seen: until then the pidfd is the kill handle.
            # Detach first, so an interrupt leaks the fd rather than closing it twice.
            fd, self.pidfd = self.pidfd, None
            os.close(fd)
        if populated is False and seen:
            state = 'leaf_empty'  # not 'terminated': a same-uid escapee would be unseen
        elif populated is False and self.proc is None:
            state = 'empty'  # sweep, or no process started: empty, but no exit was seen
        elif populated is True:
            state = 'running'
        else:
            state = 'unknown'  # includes populated 0 with the main exit unseen
        if gone:  # the name is another leaf's now: nothing of it is read, killed or removed
            if seen:
                self.removed = True
                self._unpin()
            return Outcome(state, self.proc.returncode, False, seen, tuple(errors))
        if state in ('leaf_empty', 'empty'):
            # rmdir uses the name. A new leaf can take that name after the last
            # identity check in the loop, and only an empty new leaf would be removed.
            if self._pin is not None and not self._names_pinned_leaf():
                self.removed = True
                self._unpin()
                return Outcome('empty', None, False, False)
            self.removing = True
            try:
                self.fs.remove(self.leaf)
                self.removed = True
                self._unpin()
            except OSError as exc:
                errors.setdefault(f'rmdir: {exc!r}')
        outcome = Outcome(state, self.proc.returncode if self.proc else None, populated,
                          seen, tuple(errors))
        if state not in ('leaf_empty', 'empty') or errors:
            log.error('leaf %s: %s', self.leaf, outcome)
        return outcome

    def _close_retrying(self):
        """close(), retried when an interrupt lands inside it (C2-10: finally can be
        interrupted). Returns (outcome or None, interrupts). If every attempt is
        interrupted the leaf stays on disk for the startup sweep."""
        interrupts = []
        for _ in range(CLEANUP_ATTEMPTS):
            try:
                return self.close(), interrupts
            except BaseException as cleanup:
                interrupts.append(cleanup)
                log.exception('leaf %s cleanup interrupted', self.leaf)
        return None, interrupts

    def _cleanup_after(self, exc):
        """Clean up after a failure without hiding the original exception."""
        outcome, interrupts = self._close_retrying()
        for cleanup in interrupts:
            exc.add_note(f'leaf cleanup raised: {cleanup!r}')
        if outcome is None:
            exc.add_note(f'leaf cleanup abandoned after {CLEANUP_ATTEMPTS} interrupted '
                         'attempts; leaf kept for the startup sweep')
        elif outcome.state not in ('leaf_empty', 'empty') or outcome.errors:
            exc.add_note(f'leaf cleanup incomplete: {outcome}')

    def __enter__(self):
        return self

    def __exit__(self, kind, exc, tb):
        if exc is not None:
            self._cleanup_after(exc)
            return False
        try:
            outcome = self.close()
        except BaseException as interrupt:
            log.exception('leaf %s cleanup interrupted', self.leaf)
            self._cleanup_after(interrupt)  # retries; the interrupt still propagates
            raise
        expected = 'empty' if self.proc is None else 'leaf_empty'
        if outcome.state != expected or outcome.errors:
            raise CleanupIncomplete(outcome)
        return False
