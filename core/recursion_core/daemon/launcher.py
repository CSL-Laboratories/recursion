"""Production engine launcher and cleanup layer for the daemon (CSL-738 composition).

This is the launcher the route adapters (``recursion_core.routes``) were written against
and until now only ever received as a fake. One engine child is one same-uid transient
``systemd-run --user`` unit in the operator's user manager (``engine_user.SPAWN_PATH``),
so the run lives outside the daemon's own unit and survives the daemon closing or
crashing (PRODUCT.md d84cdd26, CSLR-D-012, section 3.1 lines 459-469).

* The child environment is whatever ``child_env.build_child_env`` (B1, on master) accepts,
  with the adapter's environment as its only input. It reaches the child through a FIFO
  and ``engine_exec.py``, never through argv or a unit property.
* stdout and stderr are files in the run's private directory, not pipes owned by the
  daemon: a daemon that dies does not hand the engine a broken pipe (section 11.3 line
  3041: Codex panics on its next write after EPIPE). stdin is a FIFO; closing it is EOF
  for the engine and is never used as cancellation (section 11.3 line 3040).
* Stop is the #916 procedure (section 11.3 lines 3039-3041): the unit carries
  ``KillSignal=SIGINT``, ``TimeoutStopSec=2s`` and ``KillMode=control-group``, so one
  ``systemctl --user stop`` sends SIGINT to the whole cgroup, waits about two seconds and
  SIGKILLs whatever is left, including descendants in delegated child cgroups.
* ``UnitKillTree.confirm`` answers ``empty`` only when the daemon's sweep attested the
  termination (``Daemon._termination_attested``). Everything else is ``populated``,
  ``timeout`` or ``unknown``, which the control API reports as ``pending`` (section 3.4
  S6, line 888; section 3.3 lines 798-799).

Linux and same uid only. ``fence`` and Stop both go through ``Daemon.stop``, which records
the durable Stop intent before it touches the unit, so a daemon restart replays it.
"""
from __future__ import annotations

import errno
try:
    import fcntl
except ImportError:  # Windows: the launcher refuses in require_launcher_platform()
    fcntl = None
import json
import logging
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
try:
    import termios
except ImportError:  # Windows, as above
    termios = None
import threading
import time

from recursion_core.child_env import ENGINE_PROFILES, ChildRoute, EnvRefused, build_child_env, profile_for
from recursion_core.child_env import policy as _env_policy
from recursion_core.child_env.launch import _resolve_executable
from recursion_core.control.registry import EMPTY, POPULATED, REMOVED, TIMEOUT, UNKNOWN
from recursion_core.routes import contract as c
from recursion_core.routes.launch import OutputLimit, ReadTimeout

from . import TERMINAL, UNIT, PlatformUnsupported, SystemdUserManager, require_posix
from .engine_exec import MAX_ENV_BYTES

log = logging.getLogger(__name__)

ENGINE_EXEC = Path(__file__).with_name('engine_exec.py')
# The #916 procedure as unit properties (PRODUCT.md d84cdd26 section 11.3, lines 3039-3041).
STOP_PROPERTIES = ('KillSignal=SIGINT', 'TimeoutStopSec=2s', 'SendSIGKILL=yes')
MAX_LINE_BYTES = 16 * 1024 * 1024
# How far a stdout read cursor may run into its buffer before the taken front is cut away.
_COMPACT_BYTES = 64 * 1024
SEND_TIMEOUT_S = 30.0
# D47: how many bytes one run may write to each of stdout.jsonl and stderr.log, the default and the floor of the row
# runs.max_output_bytes. The floor is four of the largest lines, so a line of the largest size always fits below it.
MAX_OUTPUT_BYTES = 1024 * 1024 * 1024
MIN_OUTPUT_BYTES = 4 * MAX_LINE_BYTES
OUTPUT_LIMIT_FILE = 'output.limit.json'
STDERR_CHECK_S = 0.25  # how often a reader looks at the size of stderr.log, which nothing else reads
# systemd-run expands $VAR, ${VAR} and $$ in the command line unless told not to, and it can be
# told only since v254 (--expand-environment=). An older systemd-run is refused, not worked around.
VERBATIM_ARGV_MIN_SYSTEMD = 254
# systemd's message id for "A process of this unit has been killed by the OOM killer." (sd-messages.h,
# SD_MESSAGE_UNIT_OUT_OF_MEMORY). Part of systemd's journal format, so not a setting of ours.
OOM_MESSAGE_ID = 'fe6faa94e7774663a0da52717891d8ef'
_PATH_SAFE = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+@,')

_current = threading.local()


def refused(detail):
    return c.RouteError(c.LAUNCH_REFUSED, detail)


def require_launcher_platform():
    """Refuse where the engine launcher's Linux calls are missing (Windows, macOS).

    A typed ``PlatformUnsupported`` before any directory, FIFO or unit exists, never an
    AttributeError or ImportError part-way through a launch.
    """
    require_posix()
    if (termios is None or not hasattr(termios, 'FIONREAD') or not hasattr(os, 'mkfifo')
            or not hasattr(os, 'pidfd_open') or not hasattr(os, 'geteuid')):
        raise PlatformUnsupported('platform_unsupported: the engine launcher needs Linux '
                                  '(FIFO stdio, FIONREAD, pidfd, systemd user units)')


class RunContext:
    """One control-API run while its route request is in flight. Set by the starter, read by the launcher."""

    def __init__(self, run_id, *, breaker=None):
        self.run_id = run_id
        self.breaker = breaker
        self.admitted = None
        self.bound = False
        self.cgroup = None
        self.process = None
        self.result = None
        self.cancelled = False
        self.launches = 0
        self.changed = threading.Condition()

    def launched(self, cgroup, process):
        """Publish the launch. False when the start was abandoned first: nothing is published then.

        Publishing and abandoning are decided under one lock, so exactly one of them wins. A launch
        is never both answered as timed out and left running where no Stop can find it.
        """
        with self.changed:
            if self.cancelled:
                return False
            self.cgroup, self.process = cgroup, process
            self.changed.notify_all()
            return True

    def abandon(self):
        """Give the launch up, as a start that ran out of time does. False when the launch was
        published first: the run started and is not abandoned."""
        with self.changed:
            if self.cgroup is not None:
                return False
            self.cancelled = True
            return True

    def finished(self, result):
        with self.changed:
            self.result = result
            self.changed.notify_all()

    def wait_started(self, timeout_s):
        """True when the launch is recorded, False when the request ended or the wait ran out first."""
        deadline = time.monotonic() + timeout_s
        with self.changed:
            while self.cgroup is None and self.result is None:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self.changed.wait(left)
            return self.cgroup is not None


class bound_run:
    """``with bound_run(ctx):`` makes ``ctx`` the run every launch on this thread belongs to."""

    def __init__(self, ctx):
        self.ctx = ctx

    def __enter__(self):
        _current.ctx = self.ctx
        return self.ctx

    def __exit__(self, *_):
        _current.ctx = None


def private_dir(path):
    """Create ``path`` (and missing parents) at 0700, or check an existing one is ours and 0700. Each folder is
    opened without following a link and tightened through that descriptor, so a link put in its place is
    refused, never followed."""
    require_launcher_platform()
    path = Path(path)
    missing = []
    current = path
    while not current.exists() and not current.is_symlink():
        missing.append(current)
        current = current.parent
    for item in reversed(missing):
        created = False
        try:
            os.mkdir(item, 0o700)
            created = True
        except FileExistsError:
            pass
        _hold_private(item, created=created)
    _hold_private(path)
    return path


def _repair_created_dir(item):
    """Restore 0700 on a directory ``private_dir`` just created when a restrictive umask cleared user-read bits,
    verifying it is a same-uid directory without following a symlink."""
    if hasattr(os, 'O_PATH'):
        pfd = os.open(item, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(pfd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                raise PermissionError(f'{item} must be an operator-owned directory')
            os.chmod(f'/proc/self/fd/{pfd}', 0o700)
        finally:
            os.close(pfd)
        return
    info = os.lstat(item)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise PermissionError(f'{item} must be an operator-owned directory')
    if os.chmod not in os.supports_follow_symlinks:
        raise PermissionError(f'{item} must be an operator-owned directory')
    os.chmod(item, 0o700, follow_symlinks=False)


def _hold_private(item, *, created: bool = False):
    """Check ``item`` is our own directory, through a descriptor opened without following a link, and make it
    0700 through that descriptor."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(item, flags)
    except OSError as exc:
        if not (created and exc.errno == errno.EACCES):
            raise PermissionError(f'{item} must be an operator-owned directory') from exc
        try:
            _repair_created_dir(item)
            fd = os.open(item, flags)
        except OSError as repair_exc:
            raise PermissionError(f'{item} must be an operator-owned directory') from repair_exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise PermissionError(f'{item} must be an operator-owned directory')
        if (info.st_mode & 0o077) or (created and stat.S_IMODE(info.st_mode) != 0o700):
            os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def _unit_path_ok(path):
    """A path that can sit in a unit property without quoting. Anything else is refused, not escaped."""
    text = str(path)
    return os.path.isabs(text) and all(ch in _PATH_SAFE for ch in text) and '..' not in Path(text).parts


# A piped unit (a plugin host) takes from a caller ONLY the properties named here, each with its reason: an allow list,
# a definition and not a setting. Every other name is refused before any unit is made, so a property nobody thought
# of, a later systemd's new key among them, never reaches a host. What stays out, and why, one sentence each:
# * restart rules (Restart=, RestartSec=, RestartSteps=, RestartMaxDelaySec=, RestartForceExitStatus=,
#   RestartPreventExitStatus=): with one, the system starts the host again after Stop has killed it, and that new host
#   is one the daemon neither knows nor holds a channel to;
# * activation: a host unit's name is the daemon's own (recursion-host-...) and is never handed to a socket, path or
#   timer unit, and no property that names such a unit (Sockets=, say) is taken, so nothing but the daemon's own start
#   starts a host;
# * dependencies (Wants=, Requires=, Requisite=, BindsTo=, PartOf=, Upholds=, OnFailure=, OnSuccess= and their kin):
#   each lets the system start a unit because of another unit's state, the host's own or one tied to it, outside the
#   daemon's Stop.
# A name is the text before the first '=' of the property, compared exactly as systemd compares it: case kept and no
# space taken away. So 'restart=always' or ' Restart=always' is not a name on the list, and is refused like any other.
PIPED_UNIT_ALLOWED = (
    ('MemoryMax', 'a hard bound on the memory of the host and everything it starts'),
    ('MemoryHigh', 'a soft bound on that memory: above it the system slows the host down'),
    ('MemorySwapMax', 'a bound on the swap the host may take'),
    ('CPUQuota', 'a bound on the processor time the host may take'),
    ('CPUWeight', "the host's share of the processor beside other units"),
    ('TasksMax', 'a bound on the processes and threads of the host'),
    ('RuntimeMaxSec', 'a bound on how long the host may run: past it the system stops the host, and Restart=no, '
                      'written last, keeps it stopped, so a bound on its life never brings an ended host back'),
    ('IOWeight', "the host's share of the disks beside other units"),
)
_PIPED_ALLOWED_NAMES = frozenset(name for name, _ in PIPED_UNIT_ALLOWED)
# What a piped unit needs from systemd and a caller may never change: name, and why (said in the refusal of the name).
_STOP_WHY = 'Stop ends a host by the kill of its whole control group, which the launcher sets up'
PIPED_UNIT_OWN = {
    'RemainAfterExit': 'with it the unit stays active after the host has ended and systemd-run keeps its copy of the '
                       'channel open, so the daemon would never see the host end',
    'KillMode': _STOP_WHY, 'Delegate': _STOP_WHY,
    **{item.partition('=')[0]: _STOP_WHY for item in STOP_PROPERTIES},
    'Type': 'the start waits for the host process itself to run, as the launcher sets it',
    'StandardInput': "the channel is the unit's standard input and output",
    'StandardOutput': "the channel is the unit's standard input and output",
    'Restart': 'with any rule but no, the system starts the host again after Stop has killed it',
}
# The launcher's own properties, written again AFTER the caller's, so a property that slipped past the check still
# loses: for each of these systemd keeps the last value it is given.
PIPED_UNIT_LAST = ('KillMode=control-group', 'Delegate=yes', *STOP_PROPERTIES, 'RemainAfterExit=no', 'Restart=no')
_PIPED_WHY = ('only the properties the launcher lists may be given to a plugin host, so that a host the daemon ends '
              'stays ended and nothing else can start it again')


class PipedUnitPropertyRefused(ValueError):
    """A caller's property that a piped unit cannot carry. ``name``: the property's name, as the caller wrote it."""

    def __init__(self, name, why=_PIPED_WHY):
        step = f'Take {name} out of the properties given to the plugin hosts'
        if name not in PIPED_UNIT_OWN:
            step += f', or ask for {name} to be added to the launcher\'s list (PIPED_UNIT_ALLOWED)'
        super().__init__(f'a plugin host unit cannot carry the property {name}: {why}. {step}')
        self.name = name


def check_piped_properties(properties):
    """The caller's properties for a piped unit as a tuple. Each must be NAME=VALUE with NAME on PIPED_UNIT_ALLOWED,
    compared exactly; any other is refused by its name, before any unit is made."""
    items = tuple(properties)
    for item in items:
        if not isinstance(item, str):
            raise PipedUnitPropertyRefused(repr(item)[:80], 'a property is a text NAME=VALUE')
        name, equals, _ = item.partition('=')
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in item):
            raise PipedUnitPropertyRefused(repr(name)[:80], 'a property holds no control character')
        if name in PIPED_UNIT_OWN:
            raise PipedUnitPropertyRefused(name, f'{PIPED_UNIT_OWN[name]}; {_PIPED_WHY}')
        if not equals or name not in _PIPED_ALLOWED_NAMES:
            raise PipedUnitPropertyRefused(name)
    return items


def unit_shows_ended(state):
    """True when what systemd shows of a unit (``EngineUnitManager.unit_state``) says it has ended and will not start
    again by itself: gone (not loaded, as ``--collect`` leaves it), or inactive or failed with no restart pending and
    no job queued. Nothing read is never ended."""
    if not state:
        return False
    if state.get('LoadState') == 'not-found':
        return True
    return (state.get('ActiveState') in ('inactive', 'failed') and state.get('SubState') != 'auto-restart'
            and not str(state.get('Job', '')).strip())


class EngineUnitManager(SystemdUserManager):
    """``SystemdUserManager`` whose run units carry the #916 Stop properties and file stdio."""

    def __init__(self, cgroup_root=Path('/sys/fs/cgroup')):
        super().__init__(cgroup_root)
        self._pending = {}
        self._pending_lock = threading.Lock()
        self._verbatim_argv = False

    def prepare(self, unit, *, properties=(), working_directory=None):
        with self._pending_lock:
            self._pending[unit] = (tuple(properties), working_directory)

    def discard(self, unit):
        with self._pending_lock:
            self._pending.pop(unit, None)

    def start(self, unit, argv):
        if not argv:
            raise ValueError('Empty launch')
        with self._pending_lock:
            properties, cwd = self._pending.pop(unit, ((), None))
        self.require_verbatim_argv()
        command = ['systemd-run', '--user', '--quiet', '--unit=' + unit, '--service-type=exec',
                   '--expand-environment=no',
                   '--property=KillMode=control-group', '--property=Delegate=yes',
                   '--property=RemainAfterExit=yes']
        command += ['--property=' + item for item in (*STOP_PROPERTIES, *properties)]
        if cwd is not None:
            command.append('--working-directory=' + str(cwd))
        self._call([*command, '--', *argv])

    def start_piped(self, unit, argv, channel, *, properties=(), working_directory=None):
        """Start ``unit`` with ``channel`` (one socket) as its standard input and output; return systemd-run's process.

        The unit path ``start`` builds (``KillMode=control-group``, ``Delegate=yes``, ``STOP_PROPERTIES``, the argv
        verbatim) with ``--pipe``: systemd-run hands the unit its own standard input and output and stays running
        until the unit has ended, then exits. So such a unit carries no ``RemainAfterExit=yes``: with it the unit stays
        active after its process ends, and systemd-run, with its copy of the channel, stays too. ``--collect`` unloads
        the unit once it has ended, killed or not. ``_call`` is not used: it waits for systemd-run to return.
        """
        if not argv:
            raise ValueError('Empty launch')
        properties = check_piped_properties(properties)  # a name off the allow list is refused by name
        self.require_verbatim_argv()
        command = ['systemd-run', '--user', '--quiet', '--unit=' + unit, '--service-type=exec',
                   '--expand-environment=no', '--pipe', '--collect',
                   '--property=KillMode=control-group', '--property=Delegate=yes']
        # The launcher's own come last too: a property that slipped past the check still loses (Restart=no wins).
        command += ['--property=' + item for item in (*STOP_PROPERTIES, *properties, *PIPED_UNIT_LAST)]
        if working_directory is not None:
            command.append('--working-directory=' + str(working_directory))
        return subprocess.Popen([*command, '--', *argv], stdin=channel, stdout=channel,
                                stderr=subprocess.DEVNULL, close_fds=True)

    def kill_cgroup(self, group, unit):
        """SIGKILL every process in ``unit``'s cgroup ``group`` now. True when a kill was delivered.

        ``cgroup.kill`` where the kernel has it, otherwise by pidfd to each pid still in the cgroup (the path a
        recorded Stop already takes). Waits for nothing: the processes are gone once the kernel has delivered it.
        """
        if (not isinstance(group, str) or not group.startswith('/') or '..' in Path(group).parts
                or Path(group).name != unit):
            return False
        return self._kill_recorded_cgroup(self.cgroup_root / group.lstrip('/'), group)

    def unit_state(self, unit, timeout_s):
        """What systemd shows of ``unit`` now (LoadState, ActiveState, SubState and Job, blank for none), read within
        ``timeout_s``. A read that fails raises (OSError or SubprocessError): the caller takes it as nothing shown."""
        text = subprocess.run(['systemctl', '--user', 'show', '--property=LoadState,ActiveState,SubState,Job', '--',
                               unit], check=True, text=True, capture_output=True, timeout=timeout_s).stdout
        return dict(line.split('=', 1) for line in text.splitlines() if '=' in line)

    def unit_states(self, units, timeout_s):
        """What systemd shows of each unit of ``units`` now, in ONE read within ``timeout_s``: a dict by unit of what
        ``unit_state`` reads of one (LoadState, ActiveState, SubState and Job) and its ControlGroup, blank for none. A
        read that fails raises (OSError or SubprocessError), and so does one that does not show every unit it was asked
        about (ValueError): the caller takes it as nothing shown of any of them."""
        units = list(units)
        if not units:
            return {}
        text = subprocess.run(['systemctl', '--user', 'show',
                               '--property=Id,LoadState,ActiveState,SubState,Job,ControlGroup', '--', *units],
                              check=True, text=True, capture_output=True, timeout=timeout_s).stdout
        shown = {}
        for block in text.split('\n\n'):
            props = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
            if props.get('Id'):
                shown[props.pop('Id')] = props
        missing = [unit for unit in units if unit not in shown]
        if missing:
            raise ValueError(f'the system showed nothing of {missing[0]}')
        return {unit: shown[unit] for unit in units}

    def stop_units(self, units, timeout_s):
        """The system's own stop of every unit of ``units`` in ONE request, by each unit's kill rules (the launcher's:
        the whole control group), which also cancels a start the system has queued for it. Waits at most ``timeout_s``
        for all of them together."""
        subprocess.run(['systemctl', '--user', 'stop', '--', *units], check=True, text=True, capture_output=True,
                       timeout=timeout_s)

    def listed_units(self, pattern, timeout_s):
        """The names of the units of the user manager that match ``pattern``, loaded or not, read within ``timeout_s``."""
        text = subprocess.run(['systemctl', '--user', 'list-units', '--all', '--plain', '--no-legend', '--', pattern],
                              check=True, text=True, capture_output=True, timeout=timeout_s).stdout
        return [line.split()[0] for line in text.splitlines() if line.split()]

    def require_verbatim_argv(self):
        """Refuse the launch unless this systemd-run can hand the engine its argv unchanged (ADV1-11).

        Without ``--expand-environment=no`` an argument such as ``$HOME`` reaches the engine as the
        user manager's value for it. A systemd-run too old to know the flag, or one whose version
        cannot be read, gets a typed refusal; the flag is never dropped to make the launch work.
        """
        if self._verbatim_argv:
            return
        try:
            text = self._call(['systemd-run', '--version'])
        except (OSError, subprocess.SubprocessError):
            text = ''
        found = re.match(r'systemd (\d+)', text or '')
        if found is None or int(found.group(1)) < VERBATIM_ARGV_MIN_SYSTEMD:
            raise refused('systemd_run_cannot_pass_argv_verbatim')
        self._verbatim_argv = True

    def unit_identity(self, unit, timeout_s=None):
        """(cgroup path, main pid) as systemd reports them now; blank or 0 when it reports none.

        ``timeout_s``: how long the read may take (the time its caller has left); past it subprocess.TimeoutExpired.
        None: the manager's own wait."""
        argv = ['systemctl', '--user', 'show', '--property=ControlGroup,MainPID', '--', unit]
        if timeout_s is None:
            text = self._call(argv)
        else:
            text = subprocess.run(argv, check=True, text=True, capture_output=True, timeout=timeout_s).stdout
        props = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
        group = props.get('ControlGroup', '')
        if not group.startswith('/') or '..' in Path(group).parts:
            group = ''
        main = props.get('MainPID', '')
        return group, int(main) if main.isdigit() else 0

    def open_main_pidfd(self, group, pid):
        """A pidfd for ``pid`` only while it is still a member of ``group``; otherwise None."""
        if not group or pid <= 0:
            return None
        try:
            fd = os.pidfd_open(pid)
        except OSError:
            return None
        try:
            lines = Path(f'/proc/{pid}/cgroup').read_text().splitlines()
        except OSError:
            lines = []
        if not any(line.split(':', 2)[-1] == group for line in lines if line.startswith('0::')):
            os.close(fd)  # the pid was reused, or the main process already left the unit
            return None
        return fd

    def read_end(self, unit):
        """How the run's unit ended: systemd's Result, the main process's exit, and how many processes of
        the run the kernel ended for lack of memory (``memory_kills``).

        The daemon reads this once, when it first sees the end. A run whose main process exited has no
        cgroup left by then (systemd removes it as the main process ends), so the count comes from two
        places and the larger is kept: ``memory.events`` of the unit's cgroup (``oom_kill``, and
        ``oom_group_kill`` where present) while that cgroup still stands, and systemd's own record. The
        user manager reads that same file when it handles the main process's exit and each time the
        kernel changes it, before it removes the cgroup, and writes one journal entry
        (``OOM_MESSAGE_ID``) each time it sees the count rise; that entry outlives the cgroup and a
        restart of this daemon. A journal that holds no entry of this unit at all, or one that cannot be
        read, gives no count: ``memory_kills`` is None and ``memory_kills_unknown`` says why. What this
        cannot see: a kill whose entry the journal dropped (a rate limit on the user manager's messages)
        while it kept the run's other entries, after the cgroup is gone.
        """
        end = {'unit_result': None, 'exit': None, 'memory_kills': None, 'memory_kills_unknown': None}
        try:
            text = self._call(['systemctl', '--user', 'show', '--property=LoadState,Result,ExecMainCode,'
                               'ExecMainStatus,ControlGroup', '--', unit])
            props = dict(line.split('=', 1) for line in text.splitlines() if '=' in line)
        except (OSError, subprocess.SubprocessError):
            props = {}
        if props.get('LoadState') == 'loaded':  # a unit systemd no longer knows shows defaults, not its end
            end['unit_result'] = props.get('Result') or None
            end['exit'] = _main_exit(props.get('ExecMainCode', ''), props.get('ExecMainStatus', ''))
        kernel = self._cgroup_kills(props.get('ControlGroup', ''))
        counts = [] if kernel is None else [kernel]
        journal, why = self._journal_kills(unit)
        if journal is not None:
            counts.append(journal)
        if counts:
            end['memory_kills'] = max(counts)
        else:
            end['memory_kills_unknown'] = why
        return end

    def _cgroup_kills(self, group):
        """The kernel's kill count in ``group``'s ``memory.events``; None when the cgroup is gone or unread."""
        if not group or not group.startswith('/') or '..' in Path(group).parts:
            return None
        try:
            text = (self.cgroup_root / group.lstrip('/') / 'memory.events').read_text()
            fields = dict(line.split() for line in text.splitlines() if line.strip())
            return max(int(fields.get('oom_kill', '0')), int(fields.get('oom_group_kill', '0')))
        except (OSError, ValueError):
            return None

    def _journal_kills(self, unit):
        """``(count, '')`` of systemd's memory kill entries for ``unit``, or ``(None, why)``."""
        if not UNIT.fullmatch(unit):
            return None, 'the unit name is not a run unit'
        base = ['journalctl', '--user', '--no-pager', '--quiet', '--output=cat', 'USER_UNIT=' + unit]
        try:
            if not self._call([*base, '--lines=1']).strip():
                return None, 'the journal holds no entry of this run'
            text = self._call([*base, 'MESSAGE_ID=' + OOM_MESSAGE_ID])
        except (OSError, subprocess.SubprocessError) as exc:
            return None, f'the journal could not be read ({type(exc).__name__})'
        return sum(1 for line in text.splitlines() if line.strip()), ''


def _main_exit(code, status):
    """The main process's exit as systemd shows it: '0' for an exit code, 'signal 9' for a signal."""
    if not status.isdigit():
        return None
    return {'1': status, '2': f'signal {status}', '3': f'signal {status}, core dumped'}.get(code)


def freeze_cgroup(cgroup_root, group):
    """Write 1 to ``group``'s cgroup.freeze (cgroup v2), so every task of the run stops writing at once. False where it
    cannot be: no root or group, a path that is not a run unit's own, no such file (no cgroup v2), or refused. The fence
    that follows ends the run either way, only later."""
    if cgroup_root is None or not isinstance(group, str) or '\x00' in group or not group.startswith('/') \
            or '..' in Path(group).parts or not UNIT.fullmatch(Path(group).name):
        return False
    try:
        fd = os.open(Path(cgroup_root) / group.lstrip('/') / 'cgroup.freeze', os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except (OSError, ValueError):                # ValueError: a path the file system cannot be given (a lone surrogate)
        return False
    try:
        os.write(fd, b'1')
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def record_output_limit(run_dir, record):
    """``run_dir``/output.limit.json, durably and once per run: an O_EXCL temp file, fsync, rename, then the folder's
    fsync, as the end record is written. A record already there is kept: the first limit of a run is the one recorded.
    False, and logged, when it could not be written; the fence that follows still records its own Stop intent."""
    path = Path(run_dir) / OUTPUT_LIMIT_FILE
    if os.path.lexists(path):
        return True
    tmp = Path(run_dir) / f'.{OUTPUT_LIMIT_FILE}.tmp-{os.getpid()}-{threading.get_ident()}'
    data = json.dumps(record, sort_keys=True).encode('utf-8')
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        folder = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
        return True
    except OSError:
        log.exception('output.limit.json of %s could not be written', run_dir)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False


class UnitEngineProcess:
    """``routes.launch.EngineProcess`` over one run unit: FIFO stdin, a tailed stdout file, a pidfd."""

    def __init__(self, daemon, run_id, stdin_fd, stdout_path, pidfd, *, poll_s=0.05, group=None, run_dir=None,
                 cap=None, cgroup_root=None):
        require_launcher_platform()
        # D47 runs.max_output_bytes: with ``cap``, stdout.jsonl and stderr.log may each hold ``cap`` bytes. Past it the
        # run's cgroup ``group`` (under ``cgroup_root``) is frozen, ``run_dir``/output.limit.json is written and the run
        # is fenced, once; read_line returns the whole lines below the cap, then raises OutputLimit, never None.
        # ``cap=None``, as every caller but the launcher passes: no cap, as before.
        if cap is not None and (type(cap) is not int or cap < 1):
            raise ValueError('cap is a whole number of bytes, 1 or more')
        self._daemon, self.run_id = daemon, run_id
        self._stdin, self._pidfd, self._poll_s = stdin_fd, pidfd, poll_s
        self._out = os.open(stdout_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        # Read stdout not yet returned is self._buffer[self._cursor:]; self._buffer[self._cursor:self._scan]
        # holds no newline, so each find starts at the new bytes and a line costs its own length, not the buffer's.
        self._buffer = bytearray()
        self._cursor = self._scan = 0
        self._liveness_at = 0.0
        self._ended_seen = False
        self.fenced = []
        self._lock = threading.Lock()
        self._cap, self._group, self._run_dir, self._cgroup_root = cap, group, run_dir, cgroup_root
        self._read_total = 0               # stdout bytes read; never more than the cap
        self._over = None                  # (stream, size when seen) once a stream passed the cap
        self._err, self._err_checked = None, None
        if cap is not None and run_dir is not None:
            try:
                self._err = os.open(Path(run_dir) / 'stderr.log', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except BaseException:
                os.close(self._out)
                raise

    def send(self, line):
        data = line.encode('utf-8') + b'\n'
        deadline = time.monotonic() + SEND_TIMEOUT_S
        with self._lock:
            if self._stdin is None:
                raise BrokenPipeError(errno.EPIPE, 'engine stdin is closed')
            while data:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError(errno.ETIMEDOUT, 'engine did not read its stdin')
                if not select.select([], [self._stdin], [], min(left, 1.0))[1]:
                    continue
                try:
                    written = os.write(self._stdin, data)
                except BlockingIOError:
                    continue
                data = data[written:]

    def close_stdin(self):
        with self._lock:
            fd, self._stdin = self._stdin, None
        if fd is not None:
            os.close(fd)

    def _ended(self):
        """True once the unit's main process is gone (pidfd), or the sweep recorded a terminal state."""
        if self._ended_seen:
            return True
        if self._pidfd is not None:
            self._ended_seen = bool(select.select([self._pidfd], [], [], 0)[0])
            return self._ended_seen
        now = time.monotonic()
        if now - self._liveness_at < 0.5:
            return False
        self._liveness_at = now
        try:
            self._ended_seen = self._daemon.reconcile(self.run_id).state in TERMINAL
        except Exception:  # noqa: BLE001 - an unreadable registry is not an ended engine
            log.exception('liveness read for %s failed', self.run_id)
        return self._ended_seen

    def _take(self, end, after):
        """The held bytes up to ``end``, as bytes; the next read starts at ``after``.

        The buffer is dropped once all of it is taken, and its taken front is cut once that front is at
        least ``_COMPACT_BYTES`` and at least half of it, so memory stays bounded by what is still held."""
        line = bytes(self._buffer[self._cursor:end])
        if after >= len(self._buffer):
            self._buffer = bytearray()
            after = 0
        elif after >= _COMPACT_BYTES and 2 * after >= len(self._buffer):
            del self._buffer[:after]
            after = 0
        self._cursor = self._scan = after
        return line

    def read_line(self, timeout_s):
        deadline = time.monotonic() + timeout_s
        while True:
            cut = self._buffer.find(b'\n', self._scan)
            if cut >= 0:
                return self._take(cut, cut + 1).decode('utf-8', 'replace')
            self._scan = len(self._buffer)
            if self._scan - self._cursor > MAX_LINE_BYTES:
                if self._over is not None:
                    raise OutputLimit(self._over[0], self._cap, self._over[1])
                raise OSError(errno.EMSGSIZE, 'engine stdout line is too long')
            if self._over is not None and self._read_total >= self._cap:
                # Every byte below the cap was read and each whole line in it returned; no byte after the cap is read.
                raise OutputLimit(self._over[0], self._cap, self._over[1])
            ended = self._ended()  # read liveness first, so output written before the exit is not missed
            chunk = os.read(self._out, 65536 if self._cap is None else min(65536, self._cap - self._read_total))
            self._check_limits(force=ended and not chunk)  # at the exit, stderr is looked at now, not when due
            if chunk:
                self._buffer += chunk
                self._read_total += len(chunk)
                continue
            if self._over is not None:
                # Nothing more below the cap can arrive once a stream is over (the run is frozen and fenced): the line
                # that runs past the cap, or one cut short by the freeze, is never returned.
                raise OutputLimit(self._over[0], self._cap, self._over[1])
            if ended:
                if self._scan > self._cursor:
                    return self._take(self._scan, self._scan).decode('utf-8', 'replace')
                return None
            left = deadline - time.monotonic()
            if left <= 0:
                raise ReadTimeout()
            time.sleep(min(self._poll_s, left))

    def _check_limits(self, force=False):
        """D47: one fstat of stdout per read, and of stderr once each STDERR_CHECK_S; past the cap, ``_limit`` at once,
        even while this reader is still behind the cap, so the disk is bounded by when it is seen, not by delivery."""
        if self._cap is None or self._over is not None:
            return
        size = os.fstat(self._out).st_size
        if size > self._cap:
            self._limit('stdout', size)
            return
        if self._err is not None:
            now = time.monotonic()
            if force or self._err_checked is None or now - self._err_checked >= STDERR_CHECK_S:
                self._err_checked = now
                size = os.fstat(self._err).st_size
                if size > self._cap:
                    self._limit('stderr', size)

    def _limit(self, stream, size):
        """A stream passed the cap: freeze the run (its writes stop at once), record output.limit.json, then fence,
        which records the Stop intent durably and runs the #916 stop. A frozen task cannot run its SIGINT handler, so
        that stop ends in SIGKILL after TimeoutStopSec=2s (D47 sub-choice S1). Once per process object."""
        self._over = (stream, size)
        frozen = freeze_cgroup(self._cgroup_root, self._group)
        if self._run_dir is not None:
            record_output_limit(self._run_dir, {'stream': stream, 'limit_bytes': self._cap, 'size_at_detect': size,
                                                'detected_at': time.time(), 'frozen': frozen})
        self.fence('output_limit:' + stream)

    def output_limit(self):
        """The OutputLimit of this run once a stream passed the cap, else None. Both streams are looked at first,
        stderr without the STDERR_CHECK_S wait: a route that took its terminal line below the cap answers the limit,
        not that line, as read_line would have raised it on the next call."""
        if self._out is not None:
            self._check_limits(force=True)
        return None if self._over is None else OutputLimit(self._over[0], self._cap, self._over[1])

    def fence(self, reason):
        """End the run's whole tree: durable Stop intent, then the #916 stop of the unit's cgroup."""
        self.fenced.append(reason)
        try:
            self._daemon.stop(self.run_id)
        except Exception:  # noqa: BLE001 - the Stop intent is replayed by the sweep when it was recorded
            log.exception('fence (%s) of %s did not finish', reason, self.run_id)

    def close(self):
        self.close_stdin()
        for name in ('_out', '_pidfd', '_err'):
            fd = getattr(self, name)
            setattr(self, name, None)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


class ProductionLauncher:
    """``launcher(argv, *, env, shell=False) -> EngineProcess`` for one engine's route adapter."""

    def __init__(self, engine, daemon, manager, state_dir, *, python=None, start_timeout_s=10.0,
                 max_output_bytes=MAX_OUTPUT_BYTES):
        require_launcher_platform()
        if profile_for(engine) is None:
            raise ValueError(engine)
        self.engine, self._daemon, self._manager = engine, daemon, manager
        self._state = Path(state_dir)
        self._python = python or sys.executable
        self._start_timeout_s = start_timeout_s
        self._max_output_bytes = max_output_bytes  # D47; the row runs.max_output_bytes passes it (D47-PR2)

    # -- the pieces a test can check without systemd -------------------------------------------
    def child_environment(self, env):
        """The adapter's environment through the B1 policy. Returns a ``ValidatedEnv`` or refuses.

        The adapter's environment is the policy's ``parent``: a name reaches the child only when both
        the adapter and the policy allow it. The route's vendor key and cloud switches are lifted out
        and handed to the policy as the route (``ChildRoute``), which is the only way it sets them.
        A credential-like name the adapter selected and the policy would drop refuses the launch:
        the child would otherwise run on a different sign-in than the route names.
        """
        profile = profile_for(self.engine)
        if profile is None:
            raise ValueError(self.engine)
        parent = {str(k): v for k, v in dict(env).items()}
        key = parent.pop(profile.key_name, None) if profile.key_name else None
        switches = tuple(name for name in profile.provider_switches if name in parent)
        for name in switches:
            parent.pop(name)
        if key is not None and switches:
            raise refused('child_env:route:key_and_cloud_provider')
        mode = 'api_key' if key is not None else 'cloud_provider' if switches else 'subscription'
        home = private_dir(self._state / 'homes' / self.engine)
        try:
            validated = build_child_env(self.engine, home=str(home), auth_mode=mode,
                                        route=ChildRoute(api_key=key, provider_switches=switches),
                                        parent=parent)
        except EnvRefused as exc:
            raise refused(f'child_env:{exc.name or "-"}:{exc.cause}') from None
        lost = sorted(name for name in parent
                      if name not in validated and name != 'HOME' and _env_policy._DENIED.search(name))
        if lost:
            raise refused(f'child_env:{lost[0]}:not_carried_by_policy')
        return validated

    def unit_argv(self, executable, argv, env_fifo):
        return [self._python, '-I', '-S', str(ENGINE_EXEC), str(env_fifo), '--', executable, *argv[1:]]

    def unit_properties(self, run_dir):
        return ('StandardInput=file:%s' % (run_dir / 'stdin.fifo'),
                'StandardOutput=append:%s' % (run_dir / 'stdout.jsonl'),
                'StandardError=append:%s' % (run_dir / 'stderr.log'))

    # -- launch --------------------------------------------------------------------------------
    def _prepare_run_context(self, argv):
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and '\0' not in a for a in argv):
            raise refused('argv_malformed')
        ctx = getattr(_current, 'ctx', None)
        if ctx is None:
            raise refused('no_run_context')
        if ctx.cancelled:
            raise refused('start_abandoned')
        if ctx.launches:
            # One unit per run id. A second launch for the same run (a fallback route) needs its own
            # run record, which the control API does not have yet.
            raise refused('run_already_launched')
        if ctx.breaker is not None and ctx.admitted is None:
            # The run is bound to what the breaker admitted, and the route service asks the breaker
            # before every launch, so an admission is always on record here. If a path ever arrives
            # without one, the launch is refused: an engine is never started unbound beside a breaker.
            raise refused('breaker_admission_missing')
        if ctx.breaker is not None and ctx.admitted is not None and not ctx.bound:
            error = ctx.breaker.bind_run(ctx.run_id, ctx.admitted[0], self.engine, ctx.admitted[1])
            if error is not None:
                raise refused('breaker_bind_failed:' + error)
            ctx.bound = True
            if ctx.cancelled:
                # The bind can wait on the store for longer than the start waits. The start has then
                # given up and been answered: launch nothing for it.
                raise refused('start_abandoned')
        return ctx

    def __call__(self, argv, *, env, shell=False, **options):
        if shell is not False or options:
            raise refused('launch_option_denied')
        ctx = self._prepare_run_context(argv)
        validated = self.child_environment(env)
        try:
            executable = _resolve_executable(argv[0], validated)
        except EnvRefused as exc:
            raise refused(f'child_env:{exc.name or "-"}:{exc.cause}') from None
        home = self._state / 'homes' / self.engine
        return self._spawn_unit(ctx, executable, argv, validated.to_dict(), home)

    def _spawn_unit(self, ctx, executable, argv, env_dict, home):
        payload = json.dumps(env_dict).encode('utf-8')
        if len(payload) > MAX_ENV_BYTES:
            raise refused('child_env:-:environment_too_large')
        run_dir = private_dir(self._state / 'runs' / ctx.run_id)
        if not _unit_path_ok(run_dir) or not _unit_path_ok(home):
            raise refused('state_path_not_unit_safe')
        unit = f'recursion-run-{ctx.run_id}.service'
        if not UNIT.fullmatch(unit):
            raise refused('run_id')
        stdin_fd = env_fd = pidfd = None
        process = None
        try:
            for name in ('stdin.fifo', 'env.fifo'):
                os.mkfifo(run_dir / name, 0o600)
            for name in ('stdout.jsonl', 'stderr.log'):
                os.close(os.open(run_dir / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600))
            # O_RDWR: the open never blocks, and bytes written before the child opens its end are kept.
            flags = os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
            stdin_fd = os.open(run_dir / 'stdin.fifo', flags)
            env_fd = os.open(run_dir / 'env.fifo', flags)
            self._manager.prepare(unit, properties=self.unit_properties(run_dir), working_directory=home)
            ctx.launches += 1
            try:
                self._daemon.start(ctx.run_id, self.unit_argv(executable, argv, run_dir / 'env.fifo'))
            finally:
                self._manager.discard(unit)
            # engine_exec is now the unit's main process, blocked on the environment FIFO: the cgroup
            # is populated and systemd names it, before any engine code has run.
            group, main_pid = self._manager.unit_identity(unit)
            if not group:
                raise OSError(errno.ESRCH, 'unit has no control group after start')
            pidfd = self._manager.open_main_pidfd(group, main_pid)
            process = UnitEngineProcess(self._daemon, ctx.run_id, stdin_fd, run_dir / 'stdout.jsonl', pidfd,
                                        group=group, run_dir=run_dir, cap=self._max_output_bytes,
                                        cgroup_root=getattr(self._manager, 'cgroup_root', None))
            stdin_fd = None
            os.write(env_fd, b'%d\n' % len(payload) + payload)
            self._wait_env_read(env_fd)
            sent_fd, env_fd = env_fd, None
            os.close(sent_fd)
            if ctx.cancelled:
                raise OSError(errno.ECANCELED, 'start was abandoned while the unit launched')
        except BaseException:
            # Anything after the registry row exists ends the tree: no half-launched engine is left.
            if process is not None:
                process.fence('launch_failed')
                process.close()
            else:
                self._fence_quietly(ctx.run_id)
                if pidfd is not None:
                    os.close(pidfd)
            if stdin_fd is not None:
                os.close(stdin_fd)
            raise
        finally:
            if env_fd is not None:
                os.close(env_fd)
            try:
                os.unlink(run_dir / 'env.fifo')
            except OSError:
                pass
        if not ctx.launched(group, process):
            # The start was abandoned after the check above and has been answered as timed out. The
            # launch is not published, and its tree is ended like any other launch that failed.
            process.fence('launch_failed')
            process.close()
            raise OSError(errno.ECANCELED, 'start was abandoned as the unit launched')
        return process

    def _wait_env_read(self, fd):
        deadline = time.monotonic() + self._start_timeout_s
        unread = bytearray(4)
        while True:
            fcntl.ioctl(fd, termios.FIONREAD, unread)
            if int.from_bytes(unread, sys.byteorder) == 0:
                return
            if time.monotonic() >= deadline:
                raise TimeoutError(errno.ETIMEDOUT, 'engine_exec did not read the environment')
            time.sleep(0.01)

    def _fence_quietly(self, run_id):
        try:
            self._daemon.registry.get(run_id)
        except KeyError:
            return  # the launch never reached the registry: there is no unit
        except Exception:  # noqa: BLE001
            log.exception('registry read for %s failed during launch cleanup', run_id)
        try:
            self._daemon.stop(run_id)
        except Exception:  # noqa: BLE001
            log.exception('cleanup of failed launch %s did not finish', run_id)


_GUARDED_ENGINE_NAME = re.compile(r'[a-z][a-z0-9_]*')
_GUARDED_ROUTE_CREDS = ('ANTHROPIC_API_KEY', 'OPENAI_API_KEY')


class GuardedProductionLauncher(ProductionLauncher):
    """Production unit launcher for fleet engines whose child env is validated by subscription_routes or a
    dedicated fleet policy rather than ``child_env.ENGINE_PROFILES`` / ``ROUTE_PROFILES``."""

    def __init__(self, engine, daemon, manager, state_dir, *, python=None, start_timeout_s=10.0,
                 max_output_bytes=MAX_OUTPUT_BYTES):
        require_launcher_platform()
        if not isinstance(engine, str) or not _GUARDED_ENGINE_NAME.fullmatch(engine):
            raise ValueError(engine)
        self.engine, self._daemon, self._manager = engine, daemon, manager
        self._state = Path(state_dir)
        self._python = python or sys.executable
        self._start_timeout_s = start_timeout_s
        self._max_output_bytes = max_output_bytes

    def _guarded_environment(self, env):
        parent = {str(k): v for k, v in dict(env).items()}
        if self.engine == 'devin':
            devin_key = parent.pop('DEVIN_API_KEY', None)
            if devin_key is not None and (not isinstance(devin_key, str) or not devin_key or '\0' in devin_key):
                raise refused('child_env:DEVIN_API_KEY:route_key_malformed')
            home = private_dir(self._state / 'homes' / self.engine)
            try:
                validated = build_child_env('codex', home=str(home), auth_mode='subscription', parent=parent)
            except EnvRefused as exc:
                raise refused(f'child_env:{exc.name or "-"}:{exc.cause}') from None
            lost = sorted(name for name in parent
                          if name not in validated and name != 'HOME' and _env_policy._DENIED.search(name))
            if lost:
                raise refused(f'child_env:{lost[0]}:not_carried_by_policy')
            launched = validated.to_dict()
            if devin_key is not None:
                launched['DEVIN_API_KEY'] = devin_key
            return validated, launched, home
        from recursion_core.subscription_routes.validated_launch import launch_env

        route_home = parent.get('HOME')
        if not isinstance(route_home, str) or not route_home or '\0' in route_home:
            raise refused('child_env:HOME:home_unsafe')
        opencode_no_update = None
        if self.engine == 'opencode' and parent.get('OPENCODE_DISABLE_AUTOUPDATE') == '1':
            opencode_no_update = parent.pop('OPENCODE_DISABLE_AUTOUPDATE')
        creds = [name for name in _GUARDED_ROUTE_CREDS if name in parent]
        if len(creds) > 1:
            raise refused('child_env:route:extra_credential_env')
        cred_name = creds[0] if creds else ''
        try:
            validated, launched = launch_env(parent, route_home=route_home, credential_env=cred_name)
        except EnvRefused as exc:
            raise refused(f'child_env:{exc.name or "-"}:{exc.cause}') from None
        if opencode_no_update is not None:
            launched['OPENCODE_DISABLE_AUTOUPDATE'] = opencode_no_update
        return validated, launched, Path(route_home)

    def __call__(self, argv, *, env, shell=False, engine_config=(), model='', **options):
        if shell is not False or options:
            raise refused('launch_option_denied')
        ctx = self._prepare_run_context(argv)
        validated, launched, home = self._guarded_environment(env)
        try:
            executable = _resolve_executable(argv[0], validated)
        except EnvRefused as exc:
            raise refused(f'child_env:{exc.name or "-"}:{exc.cause}') from None
        return self._spawn_unit(ctx, executable, argv, launched, home)


class UnitKillTree:
    """``control.registry.KillTree`` over the daemon: #916 stop of the unit, attested confirmation."""

    def __init__(self, daemon, *, poll_s=0.25, clock=time.monotonic, sleep=time.sleep):
        require_launcher_platform()
        self._daemon, self._poll_s, self._clock, self._sleep = daemon, poll_s, clock, sleep

    @staticmethod
    def run_id_of(cgroup):
        """The run a cgroup path names, by its unit. A path that names no run unit raises ValueError."""
        if not isinstance(cgroup, str) or not cgroup.startswith('/') or '..' in Path(cgroup).parts:
            raise ValueError('cgroup')
        unit = Path(cgroup).name
        if not UNIT.fullmatch(unit):
            raise ValueError('cgroup')
        return unit[len('recursion-run-'):-len('.service')]

    def request_stop(self, cgroup):
        # Durable Stop intent first, then systemctl stop (SIGINT, about 2 s, SIGKILL the rest). The
        # path goes with it: a launch whose control record was never written has no other one to walk.
        self._daemon.stop(self.run_id_of(cgroup), cgroup=cgroup)

    def confirm(self, cgroup, timeout_s):
        """``REMOVED`` when this Stop removed the cgroup directory after an empty walk.
        ``EMPTY`` when the row is ``terminated`` and the directory was already absent, or is still
        on disk with no live process. Anything else is not an attested stop.

        The row alone is not enough. It ends on what was seen of the unit and of the cgroup on the
        control record, and a sweep or a fence can end it for a run whose record carries no cgroup
        without ever looking at this path. The receipt names this path, so this path is walked.
        """
        run_id = self.run_id_of(cgroup)
        deadline = self._clock() + timeout_s
        while True:
            run = self._daemon.reconcile(run_id, cgroup=cgroup)
            clear = None
            if run.state == 'terminated':
                clear = self._daemon.cgroup_clear(run_id, cgroup)
                if clear is True:
                    remove = getattr(self._daemon, 'remove_cleared_cgroup', None)
                    outcome = remove(run_id, cgroup) if callable(remove) else 'absent'
                    if outcome == 'removed':
                        return REMOVED
                    if outcome == 'populated':
                        return POPULATED
                    return EMPTY  # absent, still on disk, or this daemon does not remove
            if run.state == 'lost_reboot':
                return UNKNOWN  # nothing saw the tree end; the registry does not call that terminated
            if self._clock() >= deadline:
                if run.state in ('running', 'stopping') or clear is False:
                    return POPULATED
                return TIMEOUT if run.state == 'starting' else UNKNOWN
            self._sleep(self._poll_s)
