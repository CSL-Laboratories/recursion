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

import contextvars
import logging
import math
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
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


def _record_made(leaf):
    """make_leaf calls this right after its mkdir: the leaf goes into the record of the launch running it."""
    made = _LEAF_MADE.get(None)
    if made is not None:
        made.append(leaf)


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


def _seconds(value, name='kill_timeout'):
    """``value`` as seconds: a finite number of 0 or more. A string left the child alive after the context
    exited, and NaN or infinity took the bound off the kill loop (E25)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise LaunchError(f'{name} must be a finite number of seconds')
    try:
        seconds = float(value)
    except OverflowError:
        seconds = math.inf
    if not math.isfinite(seconds) or seconds < 0:
        raise LaunchError(f'{name} must be a finite number of seconds, 0 or more')
    return seconds


FD_SETSIZE = 1024
_POLL_MS = 2**31 - 1
_STATUS_BYTES = 64 * 1024


def _readable(fd, left):
    """Wait up to ``left`` seconds for ``fd`` to be readable. select() cannot take a number of
    FD_SETSIZE (1024 with glibc) or more, so a daemon holding many descriptors used to fail here with ValueError (E26)."""
    if type(fd) is not int or fd < 0:
        raise ValueError('invalid descriptor')
    if type(left) not in (int, float) or (type(left) is float and not math.isfinite(left)):
        left = 0
    left = min(max(0, left), _POLL_MS / 1000)
    if fd < FD_SETSIZE:
        return bool(select.select([fd], [], [], left)[0])
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    return bool(poller.poll(min(_POLL_MS, math.ceil(left * 1000))))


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


class Cgroup2:
    """cgroup v2 filesystem operations. Tests substitute a fake."""
    def __init__(self, mount=Path('/sys/fs/cgroup')):
        require_linux_calls()
        self.mount = Path(os.path.realpath(mount))

    def make_leaf(self, leaf: Path):
        os.mkdir(leaf, 0o755)  # exclusive: an existing leaf is never reused
        _record_made(leaf)  # only after mkdir: a raise before it did not create this leaf

    def open_procs(self, leaf: Path) -> int:
        return os.open(leaf / 'cgroup.procs', os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW)

    @staticmethod
    @contextmanager
    def _control(path, access):
        fd = os.open(path, access | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError('invalid cgroup control file')
            yield fd
        finally:
            os.close(fd)

    def kill(self, leaf: Path):
        with self._control(leaf / 'cgroup.kill', os.O_WRONLY) as fd:
            os.write(fd, b'1')

    def populated(self, leaf: Path) -> bool | None:
        try:
            with self._control(leaf / 'cgroup.events', os.O_RDONLY) as fd:
                data = os.read(fd, 4096)
                if len(data) == 4096 or os.read(fd, 1):
                    return None
            rows = [line.split() for line in data.decode('ascii').splitlines()]
            events = dict(rows)
            if len(events) != len(rows):
                return None
            value = events.get('populated')
        except (OSError, ValueError):
            return None
        return {'0': False, '1': True}.get(value)

    def member(self, pid: int) -> Path | None:
        """The cgroup v2 directory holding pid, or None when unreadable."""
        if type(pid) is not int or not 0 < pid <= 2**31 - 1:
            return None
        try:
            for line in Path(f'/proc/{pid}/cgroup').read_text().splitlines():
                if line.startswith('0::/'):
                    path = Path(line[4:].lstrip('/'))
                    if '..' in path.parts or path.anchor:
                        return None
                    return self.mount / path
        except (OSError, UnicodeError):
            pass
        return None

    def remove(self, leaf: Path):
        """rmdir the leaf and any sub-cgroups bottom-up; never unlinks files."""
        for parent, dirs, _ in os.walk(leaf, topdown=False, followlinks=False):
            for name in dirs:
                os.rmdir(Path(parent) / name)
        os.rmdir(leaf)


def _check_mode(entry, expected_dir: bool, label: str):
    mode = getattr(entry, 'st_mode', None)
    if type(mode) is not int:
        return
    if stat.S_ISLNK(mode) or (not stat.S_ISDIR(mode) if expected_dir else not stat.S_ISREG(mode)):
        raise PermissionError(label)


class DelegatedRoot:
    """An operator-owned cgroup v2 directory delegated to this uid.

    The launcher process must itself live inside this subtree: cgroup v2 only lets an
    unprivileged writer migrate a process when it can write the common ancestor's
    cgroup.procs.
    """
    def __init__(self, path, fs: Cgroup2 | None = None):
        require_linux_calls()
        self.fs = fs or Cgroup2()
        path = Path(path)
        real = Path(os.path.realpath(path))
        if not path.is_absolute() or real != path:
            raise PermissionError('Delegated root must be an absolute path without symlinks')
        if real == self.fs.mount or not real.is_relative_to(self.fs.mount):
            raise PermissionError('Delegated root must be below the cgroup v2 mount')
        info = os.lstat(real)
        _check_mode(info, True, 'Delegated root must be a directory')
        procs = os.lstat(real / 'cgroup.procs')
        _check_mode(procs, False, 'cgroup.procs must be a regular file')
        if info.st_uid != os.getuid() or procs.st_uid != os.getuid():
            raise PermissionError('Delegated root is not owned by this uid (same uid only)')
        try:
            kill_stat = os.stat(real / 'cgroup.kill')
            kill_lstat = os.lstat(real / 'cgroup.kill')
        except FileNotFoundError:
            raise PermissionError('cgroup.kill missing: no kill path, refusing to launch') from None
        # Delegation does not require ownership of this file at the root.
        _check_mode(kill_lstat, False, 'cgroup.kill must be a regular file')
        _check_mode(kill_stat, False, 'cgroup.kill must be a regular file')
        self.path = real

    def leaf(self, name: str) -> Path:
        if not isinstance(name, str) or not LEAF_NAME.fullmatch(name):
            raise ValueError('Leaf name must match run-[A-Za-z0-9_-]{1,64}')
        return self.path / name

    def launch(self, name, argv, *, env=None, cwd=None, stdin=None, stdout=None,
               stderr=None, start_timeout=30.0, kill_timeout=5.0):
        """Start argv inside a new leaf. Returns a LeafRun; use it as a context manager."""
        start_timeout = _seconds(start_timeout, 'start_timeout')
        kill_timeout = _seconds(kill_timeout)
        if isinstance(argv, (str, bytes, bytearray)):
            raise ValueError('argv must be a sequence of arguments')
        argv = list(argv)
        if not argv or not argv[0]:
            raise ValueError('Empty launch')
        for arg in argv:
            if type(arg) not in (str, bytes) or ('\0' in arg if type(arg) is str else b'\0' in arg):
                raise ValueError('invalid launch argument')
        leaf = self.leaf(name)
        existed = os.path.lexists(leaf)
        made = []  # this call's own record of the leaf its make_leaf created
        run = None
        spawning = False
        try:
            token = _LEAF_MADE.set(made)
            try:
                self.fs.make_leaf(leaf)
            finally:
                _LEAF_MADE.reset(token)
            # An interrupt after mkdir, while the ownership check or LeafRun() runs,
            # still has to drop a leaf this call created.
            if leaf.is_symlink() or os.lstat(leaf).st_uid != os.getuid():
                raise PermissionError('Leaf is not an operator-owned directory')
            run = LeafRun(self.fs, leaf, kill_timeout)
            run._pin_leaf()  # the handle holds its own leaf: a later leaf of the same name is never killed by it
            spawning = True
            run._spawn(argv, env, cwd, stdin, stdout, stderr, start_timeout)
            return run
        except BaseException as exc:
            if spawning:
                try:
                    run._cleanup_after(exc)
                finally:
                    # The caller never receives this handle, even if the sweep must retry.
                    try:
                        run._release('pidfd')
                    finally:
                        run._unpin()
            else:
                try:
                    if run is not None:
                        run._unpin()
                finally:
                    self._drop_leaf_this_call_created(leaf, existed, made, exc)
            raise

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
        if leaf not in made:
            return
        try:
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
        kill_timeout = _seconds(kill_timeout)
        leaf = self.leaf(name)
        if leaf.is_symlink() or not leaf.is_dir() or os.lstat(leaf).st_uid != os.getuid():
            raise PermissionError('Leaf is not an operator-owned directory')
        run = LeafRun(self.fs, leaf, kill_timeout)
        try:
            run._pin_leaf()
            return run
        except BaseException:
            run._unpin()
            raise

    def sweep(self, keep, kill_timeout=5.0):
        """Kill leftover leaves that the durable run registry does not list.

        ``keep`` is required and must be every leaf name the registry still owns
        (runs to re-adopt and runs of any other launcher on this root). Those leaves
        are not touched; re-adopt them with adopt(). There is deliberately no
        kill-everything default: a daemon restart or upgrade must not end live runs
        (PRODUCT.md 055cc7a5 section 3.1, grill Q38 / O53). Exits of swept leaves are
        unseen, so they are never booked terminated.
        """
        kill_timeout = _seconds(kill_timeout)
        if isinstance(keep, (str, bytes)):
            raise TypeError('keep must be a collection of leaf names, not a string')
        keep = set(keep)
        for name in keep:
            self.leaf(name)  # validate: a malformed name cannot match a leaf
        outcomes = {}
        for leaf in sorted(self.path.iterdir()):
            if leaf.name in keep:
                continue
            if leaf.is_dir() and not leaf.is_symlink() and LEAF_NAME.fullmatch(leaf.name):
                run = LeafRun(self.fs, leaf, kill_timeout)
                try:
                    try:
                        run._pin_leaf()
                    except PermissionError as exc:
                        outcomes[leaf.name] = Outcome('unknown', None, None, False, (str(exc),))
                        continue
                    outcomes[leaf.name] = run.close()
                finally:
                    run._unpin()  # Only caller-owned runs retain a pin for retries.
        return outcomes


class LeafRun:
    def __init__(self, fs: Cgroup2, leaf: Path, kill_timeout: float):
        require_linux_calls()
        self.fs, self.leaf, self.kill_timeout = fs, leaf, _seconds(kill_timeout)
        self.proc = None
        self.pidfd = None
        self._pin = None  # an adopted handle's open directory: the identity of the leaf it adopted (E02)
        self.outcome = None
        self.removing = self.removed = False
        self.lock = threading.RLock()

    @property
    def pid(self):
        return self.proc.pid if self.proc else None

    def _pin_leaf(self):
        """Hold the leaf's directory open. The name of a removed leaf can be given to a new run, and a handle
        that holds only the name would then kill that run; a directory held open cannot be given to another
        leaf, so the handle can tell its own leaf from a later one (E02)."""
        try:
            fd = os.open(self.leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as exc:
            raise PermissionError('Leaf is not an operator-owned directory') from exc
        try:
            if os.fstat(fd).st_uid != os.getuid():
                raise PermissionError('Leaf is not an operator-owned directory')
            with self.lock:
                if self._pin is not None:
                    raise LaunchError('leaf already pinned')
                self._pin = fd
        except BaseException:
            if self._pin is not fd:
                os.close(fd)
            raise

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
        self._release('_pin')

    def _release(self, name):
        with self.lock:
            fd = getattr(self, name)
            setattr(self, name, None)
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
        timeout = _seconds(timeout, 'start_timeout')
        data, deadline = bytearray(), time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not _readable(fd, left) or time.monotonic() > deadline:  # a late EOF is no confirmation
                raise LaunchError('trampoline did not report exec in time')
            chunk = os.read(fd, 4096)
            if not chunk:
                return data.decode(errors='replace')
            if len(data) + len(chunk) > _STATUS_BYTES:
                raise LaunchError('trampoline status too large')
            data.extend(chunk)

    def wait(self, timeout=None):
        """Wait for the main process. Descendants are handled by close()."""
        if self.proc is None:
            raise LaunchError('no child process to wait for')
        return self.proc.wait(None if timeout is None else _seconds(timeout, 'timeout'))

    def close(self) -> Outcome:
        """Kill the leaf and collect evidence. Never raises for kill errors.

        A final outcome (the leaf was removed) is cached and returned again. Any other
        outcome keeps the leaf and, while the main exit is unseen, the pidfd, so a
        later close() (or the startup sweep) retries the kill.
        """
        with self.lock:
            if self.outcome is None or not self.removed:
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
        if seen:
            self._release('pidfd')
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
                return Outcome(state, self.proc.returncode if seen else None, False, seen, tuple(errors))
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
