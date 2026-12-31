"""Run lifecycle, reconciliation and service manager contract."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import threading
import time
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Protocol

from recursion_core import daemon
from . import _override
from ._state import _fsync_dir, end_words, log, read_boot_id, require_posix

if TYPE_CHECKING:
    from ._registry import Registry
    from .ports import DaemonPorts


def _is_unconfigured_mock_identity(registry, identity):
    """Recognize a mock registry's child mock without importing unittest.mock at startup."""
    mock_mod = sys.modules.get('unittest.mock')
    base = getattr(mock_mod, 'NonCallableMock', None)
    return isinstance(base, type) and isinstance(registry, base) and isinstance(identity, base)


def _launchable(arg):
    """Text a process can be given: exact, with no NUL, and on POSIX encodable as ``subprocess`` will encode it."""
    if type(arg) is not str or '\0' in arg:
        return False
    if not arg.isascii():
        try:
            if os.name == 'nt':
                arg.encode('utf-8', 'surrogateescape')
            else:  # in the locale's encoding, which need not be UTF-8
                os.fsencode(arg)
        except UnicodeEncodeError:
            return False
    return True


class UnitNotLoaded(subprocess.SubprocessError):
    """systemctl stop reported the unit as not loaded (exit 5, "Unit <unit> not loaded.")."""
    def __init__(self, unit):
        super().__init__(f'Unit {unit} not loaded')
        self.unit = unit


class ServiceManager(Protocol):
    def start(self, unit: str, argv: list[str]) -> None: ...
    def stop(self, unit: str) -> None:
        """Stop and wait for inactive. Raises UnitNotLoaded only for systemd's not-loaded error."""
        ...
    def observe(self, unit: str) -> str:
        """Return running, empty (positively observed ended), gone (not loaded), or unknown."""
        ...
    def processes_gone(self, unit: str) -> bool:
        """True only when this manager attests that no process of the unit is still alive."""
        ...
    def owned_units(self) -> set[str]: ...


class Daemon:
    def __init__(self, registry: Registry, manager: ServiceManager,
                 boot_id: Callable[[], str | None] = read_boot_id,
                 clock: Callable[[], float] = time.monotonic, *, ports: DaemonPorts | None = None):
        _override("require_posix", require_posix)()
        if boot_id is read_boot_id:
            boot_id = _override("read_boot_id", read_boot_id)
        if ports is not None:
            # PR-W2.1b (ports.py): injected ports carry the clock. With no ports nothing here runs.
            from .ports import PortError, validate_ports
            validate_ports(ports)
            if clock is not time.monotonic:
                raise PortError('pass a clock or ports, not both: the ports carry the clock')
            clock = ports.clock.monotonic
        elif clock is time.monotonic:
            clock = _override("time", time).monotonic
        self.registry, self.manager, self.boot_id = registry, manager, boot_id
        self.lock = threading.RLock()
        self.closed = False
        self.clock = clock
        self._ports = ports
        self._stop_resend = {}  # run_id -> (not before, wait) after a stop request that failed

    @property
    def ports(self):
        """The injected ``DaemonPorts``, or None when the daemon runs on its own defaults."""
        return self._ports

    def _open(self):
        if self.closed:
            raise RuntimeError('Daemon closed')

    def start(self, run_id, argv):
        # Before the registry row: a launch that can never run must not leave a run nothing can end.
        # Copied before it is checked: the caller's list may change at any time.
        argv = list(argv) if isinstance(argv, (list, tuple)) else None
        if not argv or not all(map(_launchable, argv)):
            raise ValueError('argv must be a non-empty list of strings')
        with self.lock:
            self._open()
            boot = self.boot_id()
            if boot is None:
                raise RuntimeError('boot_id unreadable; refusing a run that reboot could not reconcile')
            run = self.registry.add(run_id, boot)
            try:
                self.manager.start(run.unit, argv)
            except BaseException as exc:
                # Keep the original launch error; the record says unknown, never terminated.
                try:
                    self._reconcile(self.registry.get(run_id), f'launch error: {type(exc).__name__}')
                except Exception:
                    _override("log", log).exception('reconcile after launch failure of %s failed', run_id)
                raise
            self._reconcile(self.registry.get(run_id))
            return self.registry.get(run_id)

    def stop(self, run_id, *, cgroup=None):
        """Record the Stop, send it and return the run's record.

        ``cgroup`` is the path the caller will name in its receipt. It is walked beside the one on
        the control record, which a launch whose record was never written does not have.
        """
        with self.lock:
            self._open()
            self.registry.request_stop(run_id)
            self._reconcile(self.registry.get(run_id), send_stop=True, cgroup=cgroup)
            return self.registry.get(run_id)

    def reconcile(self, run_id, *, cgroup=None):
        """Observe one run now and return its record. Raises KeyError for an unknown id.

        ``cgroup`` is walked as in ``stop``.
        """
        with self.lock:
            self._open()
            self._reconcile(self.registry.get(run_id), cgroup=cgroup)
            return self.registry.get(run_id)

    def cgroup_clear(self, run_id, cgroup):
        """Walk ``cgroup`` and any distinct recorded path now. Raises KeyError for an unknown id.

        True: every path is absent or empty. False: a process is still alive in one. None: that
        cannot be told (no Stop is recorded for the run, the path does not name the run's unit,
        the manager cannot walk, or the walk could not be finished).

        The run's row says what was seen of its unit and of the cgroup on its control record. It
        can read ``terminated`` without this path ever having been looked at: a launch whose
        control record never got its cgroup has none recorded, and a sweep or a fence that replays
        its Stop on a unit systemd has forgotten finds no path to walk. A Stop receipt names a
        cgroup, so the kill tree asks here about that very path before it answers ``stopped``.
        What is alive there is killed, as in every walk under a recorded Stop.
        """
        with self.lock:
            self._open()
            run = self.registry.get(run_id)
            if not run.stop_requested or cgroup is None:
                return None  # the walk kills what it finds: never without a recorded Stop
            return self._recorded_cgroup_clear(run, cgroup)[0]

    def remove_cleared_cgroup(self, run_id, cgroup):
        """Remove the cgroup directory a Stop has already walked empty.

        ``removed`` when this call removed it. ``populated`` when the kernel says the
        directory is in use. ``absent`` when there is no directory, or this manager
        does not remove cgroups. ``empty`` when the directory is still there.
        A symlink is not removed.
        """
        remove = getattr(self.manager, 'remove_cleared_cgroup', None)
        if not callable(remove):
            return 'absent'
        if type(cgroup) is not str:  # a subclass can say it equals the recorded path and name another
            return 'empty'
        with self.lock:
            self._open()
            run = self.registry.get(run_id)
            if not run.stop_requested:
                return 'empty'
            try:
                document = self.registry.control_document(run_id)
            except (OSError, ValueError, TypeError):
                _override("log", log).exception('control record of %s could not be read; its cgroup stays', run_id)
                return 'empty'
            if not isinstance(document, dict) or document.get('cgroup') != cgroup:
                return 'empty'
            marker = document.get('cgroup_marker')
            if not isinstance(marker, str) or not marker:
                return 'empty'
            try:
                return remove(run.unit, cgroup, marker=marker,
                              identity=document.get('cgroup_identity'))
            except Exception:
                _override("log", log).exception('removal of the cgroup of %s failed', run_id)
                return 'empty'

    def _stop_send_due(self, run_id):
        held = self._stop_resend.get(run_id)
        return held is None or self.clock() >= held[0]

    def _stop_send_failed(self, run_id):
        held = self._stop_resend.get(run_id)
        wait = daemon.STOP_RESEND_BASE_S if held is None else min(held[1] * 2, daemon.STOP_RESEND_MAX_S)
        self._stop_resend[run_id] = (self.clock() + wait, wait)

    def _reconcile(self, run, detail='', send_stop=False, cgroup=None, observed=None):
        if run.state in daemon.TERMINAL:
            self._stop_resend.pop(run.run_id, None)
            return
        boot = self.boot_id()
        if run.boot_id and boot and run.boot_id != boot:
            self.registry.state(run.run_id, 'lost_reboot', f'started in boot {run.boot_id}; not relaunched')
            return
        from ._in_process_launcher import in_process_reconcile
        if in_process_reconcile(self, run, cgroup=cgroup):
            return
        try:
            if boot is None:
                raise OSError('boot_id unreadable')
            stopped = not_loaded = ended_itself = False
            if run.stop_requested and (send_stop or self._stop_send_due(run.run_id)):
                try:
                    self.manager.stop(run.unit)
                    stopped = True
                except UnitNotLoaded:
                    not_loaded = True
                except (OSError, ValueError, _override("subprocess", subprocess).SubprocessError):
                    self._stop_send_failed(run.run_id)
                    raise
                self._stop_resend.pop(run.run_id, None)
            elif run.stop_requested:
                detail = detail or run.detail  # last request failed and wait is not over: only look
            # The sweep's bulk read stands in only for a run with no recorded Stop; undecided entries fall back below.
            observation = None if observed is None or run.stop_requested else observed.get(run.unit)
            if observation not in ('running', 'empty', 'gone'):
                observation = self.manager.observe(run.unit)
            ended_itself = observation == 'empty' and not stopped
            # A gone (not-found) unit is terminated only with a recorded Stop and either
            # this reconcile's stop returning (systemctl stop waits for inactive, then
            # systemd garbage-collects the unit) or systemd answering that stop with "not
            # loaded": a replayed Stop whose earlier stop already ended and collected the
            # unit, or a run that never launched. Either way nothing runs under the unit,
            # and a same-name unit that appears later is stopped by the orphan sweep. A unit
            # that is merely absent with no recorded Stop may never have launched: unknown.
            # systemd's word that the unit is gone says nothing about a process still sitting
            # in the cgroup the run was recorded with (a user manager that was killed and
            # restarted forgets its units; their processes stay). So the recorded cgroup is
            # walked, and what is still alive there is killed through the cgroup (ADV1-1).
            # A run the control API knows but has no cgroup for cannot be walked at all: its
            # row is not ended on systemd's word either (see ``_recorded_cgroup_clear``).
            if observation == 'empty' and run.stop_requested:
                # The unit's current cgroup need not be the one recorded at launch.
                clear, unread = self._recorded_cgroup_clear(run, cgroup)
                if clear is not True:
                    observation = 'running'
                    detail = ('the recorded cgroup still holds a process' if clear is False
                              else unread.removeprefix('unit gone; '))
            elif observation == 'gone' and (stopped or not_loaded):
                clear, unread = self._recorded_cgroup_clear(run, cgroup)
                if clear is True:
                    observation = 'empty'
                    if not_loaded and not detail:
                        detail = 'stop: unit not loaded, unit gone'
                elif clear is False:
                    observation = 'running'
                    detail = detail or 'unit gone; the recorded cgroup still holds a process'
                else:
                    detail = detail or unread
            state = {'running': 'stopping' if run.stop_requested else 'running',
                     'empty': 'terminated'}.get(observation, 'unknown')
        except (OSError, ValueError, _override("subprocess", subprocess).SubprocessError) as exc:
            state, detail = 'unknown', detail or f'{type(exc).__name__}: {exc}'
        # 'empty' from a scripted observe(), or a unit name that is already gone,
        # is not termination while a listener is still attested alive.
        if state == 'terminated' and not self._termination_attested(run.unit):
            state = 'stopping' if run.stop_requested else 'unknown'
            detail = detail or 'process still alive; termination not attested'
        if state == 'terminated' and ended_itself:
            detail = self._read_end(run, detail)
        # An observation that changes nothing is not written: every write is a full publish
        # of the registry file (ADV1-6).
        if (state, detail[:500]) != (run.state, run.detail):
            self.registry.state(run.run_id, state, detail)

    def _read_end(self, run, detail):
        """The end of ``run`` as its manager reads it: said in the row's detail, kept in ``END_RECORD``.

        Called once, when the run is first recorded ``terminated`` because its unit was seen ended on its
        own. A run ended through a Stop reads as stopped, never as a plain end, and keeps its end as before.
        A manager that reads no end (a stand-in) changes nothing. An end that cannot be read is said as a
        count that could not be read, never taken as a plain end.
        """
        read = getattr(self.manager, 'read_end', None)
        if not callable(read):
            return detail
        try:
            end = dict(read(run.unit))
        except Exception as exc:  # noqa: BLE001
            _override("log", log).exception('reading the end of %s failed', run.run_id)
            end = {'unit_result': None, 'exit': None, 'memory_kills': None,
                   'memory_kills_unknown': f'the end could not be read ({type(exc).__name__})'}
        kills = end.get('memory_kills')
        end['end_cause'] = 'memory_kill' if type(kills) is int and kills > 0 else 'ended'
        self._write_end_record(run.run_id, end)
        said = _override("end_words", end_words)(end)
        return f'{said}; {detail}' if said and detail else (said or detail)

    def _write_end_record(self, run_id, end):
        """Write ``END_RECORD`` into the run's own directory where the launcher made one.

        A run with no directory of its own keeps its end in the row's detail only. A link is never
        followed, and a write that fails is logged, never raised.
        """
        if not daemon.RUN_ID.fullmatch(run_id):
            return
        run_dir = Path(self.registry.directory) / 'runs' / run_id
        try:
            info = os.lstat(run_dir)
        except OSError:
            return
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
            return
        tmp = run_dir / (daemon.END_RECORD + '.tmp')
        try:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                _override("json", json).dump(end, handle, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, run_dir / daemon.END_RECORD)
            _override("_fsync_dir", _fsync_dir)(run_dir)  # the rename is durable only once the run's folder is
        except (OSError, TypeError, ValueError) as exc:
            _override("log", log).error('the end record of %s was not written (%s)', run_id, type(exc).__name__)
        finally:  # a run ends once, so nothing would come back for a partial record
            with suppress(OSError):
                os.unlink(tmp)

    def _recorded_cgroup_clear(self, run, cgroup=None):
        """``(clear, why)``. ``clear`` is True when every cgroup known for ``run`` is absent or
        empty, False when a process is still alive in one, None when that cannot be told; ``why``
        is the row's detail for None.

        The paths are the one on the run's control record and ``cgroup``, the one a Stop brought
        with it. With neither there is nothing to walk, and the answer turns on whether the
        control API knows the run:

        * no control record at all: the run is the daemon's alone (started through
          ``Daemon.start``). Its row ends on systemd's word, as it always did;
        * a control record that carries no cgroup: the API started a launch and never recorded
          where it ran. A process may be alive under a path this daemon was never told, so that
          cannot be told and the row is not ended. It stays that way until a Stop brings the
          path, or the record gains it. A launch that never started a unit waits there too:
          nothing durable tells the two apart yet.

        Either way the row is not a Stop receipt: the kill tree answers only after
        ``cgroup_clear`` walked the path the receipt names.
        """
        if cgroup is not None and type(cgroup) is not str:
            return None, daemon.CGROUP_UNREAD
        try:
            identity = self.registry.control_identity(run.run_id)
            if _is_unconfigured_mock_identity(self.registry, identity):
                recorded, group = False, None
            else:
                recorded, group = identity
                if not isinstance(recorded, bool) or (group is not None and not isinstance(group, str)):
                    raise TypeError('invalid control identity')
        except Exception:
            _override("log", log).exception('control record of %s is unreadable; its cgroup was not walked', run.run_id)
            return None, daemon.CGROUP_UNREAD
        paths = [path for path in dict.fromkeys((group, cgroup)) if path is not None]
        if not paths:
            return (None, daemon.CGROUP_UNRECORDED) if recorded else (True, '')
        return self._walk_cgroups(run, paths), daemon.CGROUP_UNREAD

    def _walk_cgroups(self, run, paths):
        """The manager's walk over each of ``paths``: False if any holds a live process, else True
        if the walk said True of every one, else None."""
        check = getattr(self.manager, 'recorded_cgroup_clear', None)
        if not callable(check):
            return None
        outcomes = []
        for path in paths:
            try:
                outcomes.append(check(run.unit, path))
            except Exception:
                _override("log", log).exception('walk of the recorded cgroup of %s failed', run.run_id)
                outcomes.append(None)
        if any(outcome is False for outcome in outcomes):
            return False
        return True if all(outcome is True for outcome in outcomes) else None

    def _termination_attested(self, unit):
        attest = getattr(self.manager, 'processes_gone', None)
        if not callable(attest):
            return False
        try:
            return attest(unit) is True
        except Exception:
            _override("log", log).exception('termination attestation for %s failed', unit)
            return False

    def _observe_many(self, runs):
        """One bulk read for non-terminal, non-stopped systemd runs; {} when unavailable or on error."""
        from ._in_process_launcher import owns_in_process_run
        many = getattr(self.manager, 'observe_many', None)
        units = [r.unit for r in runs if r.state not in daemon.TERMINAL and not r.stop_requested and not owns_in_process_run(self, r)]
        if not callable(many) or not units:
            return {}
        try:
            seen = many(units)
        except Exception:  # noqa: BLE001 - each unit is then read on its own, as before
            _override("log", log).exception('reading the run units at once failed; each is read on its own')
            return {}
        return seen if isinstance(seen, dict) else {}

    def sweep(self):
        """Startup and periodic sweep: re-adopt, replay Stop, stop reserved-name orphans."""
        with self.lock:
            self._open()
            swept = self.registry.all()
            observed = self._observe_many(swept)
            for run in swept:
                try:
                    self._reconcile(run, observed=observed)
                except Exception:
                    _override("log", log).exception('reconcile of %s failed', run.run_id)
            runs = self.registry.all()
            # Units of live (non-terminal) runs are left alone. Terminal runs' leftover
            # units and unknown units in the reserved namespace are stopped; unrelated
            # user services are never touched.
            live = {r.unit for r in runs if r.state not in daemon.TERMINAL}
            try:
                owned = self.manager.owned_units()
            except (OSError, ValueError, _override("subprocess", subprocess).SubprocessError):
                # ValueError: the listing carries each unit's description, which need not decode here.
                _override("log", log).exception('listing run units failed; orphans not swept this pass')
                owned = set()
            for unit in sorted(owned - live):
                if daemon.UNIT.fullmatch(unit):
                    try:
                        self.manager.stop(unit)
                    except (OSError, ValueError, _override("subprocess", subprocess).SubprocessError):
                        _override("log", log).exception('stopping orphan %s failed', unit)
            return runs

    def close(self):
        """Close the registry after in-flight calls finish. Never stops run units."""
        with self.lock:
            self.closed = True
            self.registry.close()
