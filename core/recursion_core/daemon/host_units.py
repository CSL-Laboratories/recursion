"""Plugin hosts as run units on Linux: one host per plugin, ended by the system's kill.

Each plugin host (``python -I -c START_CODE <core folder>``, the code of ``recursion_core.plugin_host``) is one transient
unit in the operator's user manager, started by ``EngineUnitManager.start_piped``: the launcher's own unit path
(``KillMode=control-group``, ``Delegate=yes``, the #916 ``STOP_PROPERTIES``, the argv passed verbatim) with ``--pipe``.
The host reads no variable of its environment, so the folder that holds Recursion's own code is handed to it as an
argument: by default the folder this daemon's own code was imported from.

* The channel is ONE socket pair (``AF_UNIX``, ``SOCK_STREAM``). One end is the unit's standard input AND standard
  output, and the daemon closes its own copy of that end as soon as systemd-run holds it. systemd-run stays running
  for the host's whole life and ends with it, so once the host has ended no copy of its end is left: the daemon's
  next read sees the end of the channel and its next send fails at once (``EPIPE``), and a send that was waiting on
  a host that read nothing more is released the same way.
* Stop of a host is ``cgroup.kill`` of its unit (by pidfd where the kernel has no ``cgroup.kill``), never a message
  to it. It waits on nothing the host does: a host that loops and swallows every exception and signal ends the same
  way as any other. Then Stop PROVES it: within its bound (plugin_host.stop_confirm_s) it reads what the system shows
  of the unit until the unit is gone, or inactive with no restart pending and no start queued. A host is recorded
  ended only then, from what the system shows, never from the daemon's own intent. Past the bound the daemon asks the
  system's own stop of the unit, records the host's Stop as unconfirmed, says so in the log and in ``status``, and
  ``status`` reads such a unit again each time until the system shows it ended. A host unit carries only the
  properties the launcher's allow list names (``launcher.PIPED_UNIT_ALLOWED``), and ``Restart=no`` is written last,
  so nothing can make the system start a host again after its Stop.
* Nothing watches a host between calls. A host that has ended by itself is found by the next call into it, and that
  call fails with ``ended``; a host that has not answered a call by its deadline is ended, and that call fails with
  ``timed_out``. Either way the call runs Stop's bounded proof (plugin_host.stop_confirm_s) without waiting on the
  host, marks its plugin degraded, and fails without starting a replacement. The kill is given under the plugin's
  turn and the proof runs once that turn is let go, so a slow proof never holds the plugin's next start or call
  (CSL-941). A new unit is started for it with the
  plugin's next call, inside that call's deadline, with the package of its last
  start. The mark goes when the plugin answers a call again, as the in-process operator deadline in ``plugins.py``
  does for a plugin in the daemon's process. The calls of one plugin start at most plugin_host.restarts_max such
  hosts within plugin_host.restarts_window_s: past it a call starts none and ends ``not_started`` with words that name
  both rows, until the window has passed or the plugin is started again.
* The daemon's own time on a message of the host (a slow core request, say) does not count against the call's
  deadline: the deadline moves on by that time, up to a bound of its own (plugin_host.call_daemon_time_max_s): past it
  the call ends ``timed_out`` and says that row, also while a core request of the host is still running: the
  request then goes on alone in a thread of its own and its answer is dropped (CSL-942). And before a call is said
  to have timed out, a frame the host had already written is read without waiting and taken, so a host that answered in time is never ended as timed out.
* A call whose own message the channel refuses (an argument name it does not take, say) is not sent: it fails with
  ``CallRefused`` (``call_invalid``), and the host is not touched. ``ended`` is said only of what the host's end
  does; an answer of the daemon's that the channel refuses (a core answer over the frame limit, say) reaches the
  host as a refusal of its message, and the call goes on.
* A second ``start`` of a plugin ends its running host before it waits for the plugin's turn, as ``stop`` does: a
  call that waits on that host (one with no deadline, say) ends at once with ``replaced``, and so does a start of
  the plugin still under way. Then the new host starts.
* ``stop`` and ``close`` (the daemon's own Stop) end every host the same way, a host that is still starting
  included (its start ends with ``stopped``), and wait on no host, only on the system's proof. Each read they make
  of the system is ONE read of every unit it asks about (``EngineUnitManager.unit_states``), never one read per host.
  The control groups of the hosts still starting that the system had not yet shown are read in one such read, and
  the proof of every host is one such read each round, all within one bound (plugin_host.stop_confirm_s); a read
  begun at that bound's end is given one poll (plugin_host.stop_confirm_poll_s). The hosts it did not confirm get ONE
  system stop together, within a second bound, and ONE more read of all of them, within a third. So the daemon's
  Stop waits at most three Stop bounds and one poll, whatever the count of hosts; both are rows of the settings. A
  start that begins after the daemon's Stop has begun, or that reaches the making of its unit after it, is refused
  (``stopped``, 'the daemon is closing') and makes no unit. A start whose unit the system was making as a Stop began
  is waited for, within the proof's bound and no longer: the host it records is ended and proven with the rest. A
  start still making its unit when that bound ends is NAMED, in the Stop's answer, in the log and in ``status``
  (``starts_still_making``): its host may still appear, its own start ends it and proves it as soon as it records it,
  and that start ends ``stopped`` and hands the host to no caller. The name stays in ``status`` until that host's own
  record says what the system showed of it, so nothing is called stopped that the system has not shown ended.
* A start inside a call is held to what is left of the call's deadline in the read of the unit's control group and
  in the wait for the host's hello, or to the start deadline where the call has none (the launcher's one read of
  systemd-run's version, made once per manager, keeps the manager's own wait).
* ``sweep_strays``, for the daemon's own start: a plugin host unit that this daemon did not start (left by an earlier
  life) and that the system shows active, starting again or queued is stopped by the system's stop and reported, so
  a host never outlives the daemon's Stop unseen.

Not here: which plugins go to a host (the daemon still runs every plugin in its own process), the wall around a
host, and handing a descriptor to a host.
"""
from __future__ import annotations

from collections.abc import Mapping
import contextlib
import functools
import itertools
import logging
import math
import os
from pathlib import Path
import re
import reprlib
import secrets
import select
import socket
import subprocess
import sys
import threading
import time

from recursion_core.control_transport.errors import FrameError
from recursion_core.control_transport.framing import HEADER
from recursion_core.plugin_host import DEFAULT_GIL_CHECK, START_CODE, START_REFUSED
from recursion_core.plugin_security import host_channel as hc

# The helpers look up collaborators on daemon.host_units at call time so overrides here apply throughout.
from ._host_units_calls import (_HostCalls, _bound, _core_folder, _count, _daemon_time_words, _deadline, _ready,
                                _reply_frame, _within, host_argv)
from ._host_units_stop import _HostStop
from .launcher import (_COMPACT_BYTES, _unit_path_ok, check_piped_properties, private_dir, require_launcher_platform,
                       unit_shows_ended)
from .plugins import OPERATOR_DEADLINE_S

log = logging.getLogger(__name__)

# Each of these two becomes a row of the person's own settings file, read through its one reader. Until that file is
# at this base each stands here once, as its shipped default. None means no deadline; any other value is a number of
# seconds above zero, and a number too large for a float is a wait that no clock reaches. Any other value is refused
# when the PluginHostUnits is made, before anything starts.
# plugin_host.call_deadline_s: how long a call into a host may go unanswered before the host is ended and started
# again. Shipped default: the deadline of an operator call into a plugin in the daemon's process.
CALL_DEADLINE_S = OPERATOR_DEADLINE_S
# plugin_host.start_deadline_s: how long a new host may take to say hello. Shipped default: the engine launcher's
# own start wait.
START_DEADLINE_S = 10.0
# plugin_host.call_daemon_time_max_s: the most of the daemon's own time (its answers to the host's core requests) one
# call may take; that time moves the call's deadline on, so without a bound a host that keeps the daemon busy would
# hold the call, its thread and the plugin's turn for ever. Shipped default 300 s. None means no bound: in the person's
# settings file it is written none, the no-limit word of the settings (NO_LIMIT in code). Past it the call ends
# timed_out, and its words name this row.
CALL_DAEMON_TIME_MAX_S = 300.0

# plugin_host.restarts_max: how many new hosts the calls of one plugin may start (each after its host ended by itself,
# or was ended for no answer) within plugin_host.restarts_window_s; past it a call starts none and ends not_started with
# words that name both rows, and a start of the plugin counts again from nothing. Shipped default 5; a whole number, 0
# or more (0: a call never starts a host again). None means no bound: in the person's settings file it is written
# none, the no-limit word of the settings (NO_LIMIT in code).
RESTARTS_MAX = 5
# plugin_host.restarts_window_s: the window over which those starts are counted. Shipped default 60 s; a number of
# seconds above zero, or None for no window: every such start since the plugin's last start counts.
RESTARTS_WINDOW_S = 60.0

# plugin_host.stop_confirm_s: how long Stop waits, after the kill, for the system to show a host's unit ended and not
# about to start again. Shipped default 5 s. A number of seconds above zero; no limit is NOT offered for this row: a
# Stop with no bound on its proof is no Stop.
STOP_CONFIRM_S = 5.0
# plugin_host.stop_confirm_poll_s: how long Stop waits between two reads of the unit's state while it waits for that
# proof. Shipped default 0.05 s, a number of seconds above zero.
STOP_CONFIRM_POLL_S = 0.05
# What a host's record of its life says: one of these, in this order. ``ended`` is said only from what the system shows.
STARTING, RUNNING, ENDING, LIFE_ENDED, UNCONFIRMED = 'starting', 'running', 'ending', 'ended', 'unconfirmed'

# The longest single wait the platform takes (Python's own figure, not a setting): a longer deadline is waited in
# slices of it. poll takes at most a C int of milliseconds (the platform's own figure, not a setting).
_LONGEST_WAIT_S = threading.TIMEOUT_MAX
_LONGEST_POLL_S = (2 ** 31 - 1) / 1000
# Internal retention bound for unsolicited refusals recorded on one HostUnit.
_REFUSALS_MAX = 64

HOST_UNIT = re.compile(r'recursion-host-[0-9a-f]{16}\.service')
# The interpreter and this argv start every host, and the core folder comes last. No switch forces the interpreter's
# lock off: a free-threaded build starts with it off, and only without such a switch does an extension that is not
# marked safe without the lock turn it on where the host's own check sees it (plugin_security/runtime.py).
HOST_ARGV = ('-I', '-c', START_CODE)
# The folder that holds the recursion_core this daemon runs: the one a host is handed unless another is given.
CORE_FOLDER = str(Path(__file__).resolve().parents[2])
_POSIX_PATH = Path if os.name == 'posix' else None
STOPPED, ENDED, TIMED_OUT, NOT_STARTED = 'stopped', 'ended', 'timed_out', 'not_started'
# A host that a new start of its plugin ended: what a call or a start on it ends with. Never counted as degraded.
REPLACED = 'replaced'
# What a call ended ``replaced`` says.
REPLACED_DETAIL = ('a new start of the plugin ended the host this call waited on; the call was not answered and may be '
                   'sent again')
# A call the daemon did not send because the channel refuses the daemon's own message (CallRefused).
CALL_INVALID = 'call_invalid'
# Every bound a call or a Stop meets, by the row it comes from: the one place an end of a call names its bound.
ROWS = {'call_deadline_s': 'plugin_host.call_deadline_s', 'start_deadline_s': 'plugin_host.start_deadline_s',
        'call_daemon_time_max_s': 'plugin_host.call_daemon_time_max_s',
        'stop_confirm_s': 'plugin_host.stop_confirm_s', 'stop_confirm_poll_s': 'plugin_host.stop_confirm_poll_s',
        'restarts_max': 'plugin_host.restarts_max', 'restarts_window_s': 'plugin_host.restarts_window_s'}
# What a person reads when a call got no answer from its host, by the reason.
_NO_ANSWER = {TIMED_OUT: 'did not answer the call by its deadline', ENDED: 'ended during the call'}


def _shown(state):
    """What the system showed of a unit, in words."""
    if not state:
        return 'nothing that could be read'
    if state.get('LoadState') == 'not-found':
        return 'the unit gone'
    active = state.get('ActiveState') or '?'
    sub = state.get('SubState') or '?'
    job = str(state.get('Job', ''))
    queued = ' with a job queued' if job and not job.isspace() else ''
    return f'the unit {active} ({sub}){queued}'


def _group_shown(state, unit):
    """The control group a read of the system shows for ``unit`` (checked as unit_identity checks it), or ''."""
    group = state.get('ControlGroup', '') if isinstance(state, Mapping) else ''
    if not isinstance(group, str) or not group.startswith('/'):
        return ''
    # A normal POSIX leaf needs no path components allocated. Let Path handle trailing separators and dots.
    if Path is _POSIX_PATH and type(group) is str and type(unit) is str and not group.endswith(('/', '/.', '/..')):
        if '/../' in group or not group.endswith(unit):
            return ''
        return group if group.rfind('/') == len(group) - len(unit) - 1 else ''
    path = Path(group)
    return '' if '..' in path.parts or path.name != unit else group


class HostUnavailable(Exception):
    """A call or start that got no answer from its host. ``reason``: stopped, replaced, ended, timed_out or
    not_started."""

    def __init__(self, plugin_id, reason, detail=''):
        super().__init__(f'{plugin_id}: {reason}' + (f': {detail}' if detail else ''))
        self.plugin_id, self.reason, self.detail = plugin_id, reason, detail


class CallRefused(ValueError):
    """A call the daemon did not send, because the channel refuses the daemon's own message for it.

    ``reason`` is ``call_invalid``; ``code`` and ``detail`` are the channel's refusal (an argument name it does not
    take, say). The host was not touched: it keeps running, is not marked degraded and answers the next call."""

    def __init__(self, plugin_id, code, detail=''):
        super().__init__(f'{plugin_id}: {CALL_INVALID}: the call was not sent, because the host channel refuses it ('
                         + code + (f': {detail}' if detail else '') + '). The host is still running: correct the '
                         'call and send it again')
        self.plugin_id, self.reason, self.code, self.detail = plugin_id, CALL_INVALID, code, detail


class _HostWentAway(Exception):
    def __init__(self, reason, detail=''):
        super().__init__(reason)
        self.reason, self.detail = reason, detail


class HostUnit:
    """One host unit: its name, its cgroup, the systemd-run process that holds its channel, and the daemon's end."""

    def __init__(self, plugin_id, unit, sock, process, end):
        self.plugin_id, self.unit, self.group = plugin_id, unit, ''
        self.end = end  # host_channel.DaemonEnd: answers what the host asks of the core
        self.ended = self.stopped = self.replaced = False  # ended: the kill was claimed (life says what is shown)
        self._kill_done = threading.Event()
        self.life = STARTING  # the host's one record of its life: starting, running, ending, ended or unconfirmed
        self.stop_words = ''  # what a person reads when the system did not confirm this host's Stop
        self.refusals = []  # refusals that answered no call (a load the host refused, say), capped at _REFUSALS_MAX
        self.refusals_dropped = 0  # unsolicited refusals discarded once self.refusals reaches _REFUSALS_MAX
        self.wall = None  # the wall record the host's hello carried (the host's own word), or None
        self.load_answer = None  # with confirm_load: the value of the host's result to the load
        self._sock, self._process = sock, process
        # What the host wrote that no read has taken yet is self._buffer[self._cursor:]: a frame taken moves the cursor
        # instead of copying the rest, so a read costs the frame's own length, not the buffer's.
        self._buffer = bytearray()
        self._cursor = 0
        self._at_end = False  # the end of the channel was read by a read that did not wait
        self._io_lock = threading.Lock()
        self._io_users = 0
        self._close_wanted = False

    def send(self, message, deadline=None):
        self.send_frame(hc.encode(hc.check_message(message, receiver='host')), deadline)

    def send_frame(self, frame, deadline=None):
        """Write one frame. With no deadline, wait as long as the host takes to read it."""
        with self._io_lock:
            if self._close_wanted:
                raise BrokenPipeError('host channel closed')
            self._io_users += 1
        try:
            if deadline is None:
                self._sock.sendall(frame)
                return
            view = memoryview(frame)
            while view:
                if not _ready(self._sock, True, deadline):
                    raise TimeoutError('the host did not read its channel')
                try:
                    view = view[self._sock.send(view, socket.MSG_DONTWAIT):]
                except BlockingIOError:
                    continue
        finally:
            self._io_done()

    def receive(self, deadline=None):
        """The next message from the host, or None at the end of the channel; TimeoutError past ``deadline``.

        Before it says the deadline has passed it reads, without waiting, what the host had already written: a
        frame that was on the channel in time is taken, never lost to the timeout."""
        with self._io_lock:
            if self._close_wanted:
                self._at_end = True
                return self._end_of_channel()
            self._io_users += 1
        try:
            while True:
                held = len(self._buffer) - self._cursor
                if held >= HEADER.size:
                    (length,) = HEADER.unpack_from(self._buffer, self._cursor)
                    if length > hc.frame_limit('host'):
                        raise hc.ChannelRefusal('message_invalid', 'frame_too_large')
                    if held >= HEADER.size + length:
                        return hc.decode(self._take(length), sender='host')
                if self._at_end:
                    return self._end_of_channel()
                if deadline is not None and not _ready(self._sock, False, deadline):
                    if not self._read_written():
                        raise TimeoutError('the host did not answer')
                    continue
                chunk = self._sock.recv(1 << 16)
                if not chunk:
                    self._at_end = True
                    return self._end_of_channel()
                self._buffer += chunk
        finally:
            self._io_done()

    def _take(self, length):
        """The body of the whole frame at the cursor, as bytes; the cursor moves past it.

        The buffer is dropped once all of it is taken, and its taken front is cut once that front is at least
        ``_COMPACT_BYTES`` and at least half of it, so memory stays bounded by what is still held."""
        begin = self._cursor + HEADER.size
        after = begin + length
        if type(length) is int and length >= 65536 and type(self._buffer) is bytearray:
            # Release the view before compacting the buffer.
            with memoryview(self._buffer)[begin:after] as view:
                body = bytes(view)
        else:
            body = bytes(self._buffer[begin:after])
        if after >= len(self._buffer):
            self._buffer = bytearray()
            after = 0
        elif after >= _COMPACT_BYTES and 2 * after >= len(self._buffer):
            del self._buffer[:after]
            after = 0
        self._cursor = after
        return body

    def _end_of_channel(self):
        """None at the end of the channel; a frame cut short there is refused as ``frame_truncated``."""
        left = len(self._buffer) - self._cursor
        if left:
            self._buffer, self._cursor = bytearray(), 0
            raise hc.ChannelRefusal('message_invalid', f'frame_truncated: the channel ended {left} bytes into a frame')
        return None

    def _read_written(self):
        """Read what the host has already written, without waiting, up to one whole frame. True if one is ready."""
        while True:
            held = len(self._buffer) - self._cursor
            if held >= HEADER.size:
                (length,) = HEADER.unpack_from(self._buffer, self._cursor)
                if length > hc.frame_limit('host') or held >= HEADER.size + length:
                    return True  # one whole frame (or one too large to read): receive takes it from here
            try:
                chunk = self._sock.recv(1 << 16, socket.MSG_DONTWAIT)
            except BlockingIOError:
                return False
            if not chunk:
                self._at_end = True
                return True
            self._buffer += chunk

    def start_refusal(self):
        """The host's refusal to start (``host_start_refused``) when it has sent one already, else None.

        Waits on nothing and keeps every frame it read for ``receive``."""
        room = max(0, hc.frame_limit('host') + HEADER.size - (len(self._buffer) - self._cursor))
        try:
            while room:
                chunk = self._sock.recv(min(1 << 16, room), socket.MSG_DONTWAIT)
                if not chunk:
                    break
                self._buffer += chunk
                room -= len(chunk)
        except OSError:
            pass
        view, at = self._buffer, self._cursor
        while len(view) - at >= HEADER.size:
            (length,) = HEADER.unpack_from(view, at)
            if length > hc.frame_limit('host') or len(view) - at < HEADER.size + length:
                return None
            try:
                message = hc.decode(bytes(view[at + HEADER.size:at + HEADER.size + length]), sender='host')
            except hc.ChannelRefusal:
                return None
            if (type(message) is dict and message.get('type') == 'refusal' and message.get('code') == START_REFUSED
                    and type(message.get('detail')) is str):
                return message
            at += HEADER.size + length
        return None

    def wake(self):
        """Wake a thread of the daemon's that waits on this channel: it reads the end of the channel at once."""
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _io_done(self):
        close_now = False
        with self._io_lock:
            self._io_users -= 1
            if self._io_users == 0 and self._close_wanted:
                close_now = True
        if close_now:
            self._close_sock()

    def _close_sock(self):
        try:
            self._sock.close()
        except OSError:
            pass

    def close(self):
        close_now = False
        with self._io_lock:
            self._close_wanted = True
            if self._io_users == 0:
                close_now = True
        if close_now:
            self._close_sock()
        if self._process.poll() is None:
            log.info('systemd-run for %s is still running after its unit was ended', self.unit)


class _Making:
    # Every Stop that saw this start keeps the same token until its own proof.
    host: HostUnit | None = None


class PluginHostUnits(_HostCalls, _HostStop):
    """The daemon's plugin hosts on Linux: ``start``, ``call``, ``stop`` and ``close``, one host per plugin."""

    def __init__(self, manager, state_dir, core, *, python=None, gil_check=DEFAULT_GIL_CHECK,
                 call_deadline_s=CALL_DEADLINE_S, start_deadline_s=START_DEADLINE_S, properties=(), core_folder=None,
                 stop_confirm_s=STOP_CONFIRM_S, stop_confirm_poll_s=STOP_CONFIRM_POLL_S,
                 call_daemon_time_max_s=CALL_DAEMON_TIME_MAX_S, restarts_max=RESTARTS_MAX,
                 restarts_window_s=RESTARTS_WINDOW_S, confirm_load=False):
        require_launcher_platform()
        if type(confirm_load) is not bool:
            raise ValueError(f'confirm_load = {reprlib.repr(confirm_load)} is not True or False')
        # confirm_load: the load carries an id and a start waits for its one answer (host.v1.json draft 11); a
        # refusal, or no answer within the start's bound, ends the host and the start is not_started. False sends
        # the load of draft 10 and reads nothing after it, as before.
        self._confirm_load = confirm_load
        self._manager, self._state, self._core = manager, Path(state_dir), core
        self._python = python or sys.executable
        self._core_folder = _core_folder(CORE_FOLDER if core_folder is None else core_folder)
        self._gil_check = gil_check
        self._call_deadline_s = _deadline('call_deadline_s', call_deadline_s)
        self._start_deadline_s = _deadline('start_deadline_s', start_deadline_s)
        self._call_daemon_time_max_s = _deadline('call_daemon_time_max_s', call_daemon_time_max_s)
        self._stop_confirm_s = _bound('stop_confirm_s', stop_confirm_s)
        self._stop_confirm_poll_s = _bound('stop_confirm_poll_s', stop_confirm_poll_s)
        self._restarts_max = _count('restarts_max', restarts_max)
        self._restarts_window_s = _deadline('restarts_window_s', restarts_window_s)
        self._properties = check_piped_properties(properties)
        self._lock = threading.Lock()
        self._made_or_failed = threading.Condition(self._lock)  # a start's making of its unit has ended, either way
        self._turns = {}       # plugin id -> lock: one call at a time on a host's channel
        self._local = threading.local()  # per thread: the hosts ended under a turn it holds, proven once let go
        self._packages = {}    # plugin id -> (manifest, files): what a restart loads again
        self._units = {}       # plugin id -> the running HostUnit
        self._starting = {}    # plugin id -> the HostUnit whose start is under way
        self._making = {}      # token -> plugin id: a start inside the making of its unit, its host not yet recorded
        self.starts_still_making = {}  # token -> what a Stop says of a start it could not see record its host in time
        self._replacements = {}  # plugin id -> how many starts have replaced its host: a start begun before is late
        self._stopped = set()  # plugin ids whose host was stopped: not started again by a call
        self._waiting_starts = {}  # plugin id -> starts entered and not yet holding the turn: a call starts no host
        self._restarts = {}    # plugin id -> when each host a call started since the plugin's last start began
        self._ended = []       # HostUnits ended and not yet closed
        self._ending = {}      # unit -> HostUnit whose teardown is in progress until confirmed
        self._ids = itertools.count(1)
        self._closed = False
        self.degraded = {}     # plugin id -> calls that ended with no answer since the last answer
        self._lives = {}       # plugin id -> its latest HostUnit, whose life status shows
        self._made = set()     # the unit of every host started in this life and not yet shown ended: sweep_strays
        # leaves these alone. A unit the system has shown ended is taken out (CSL-943), so a daemon that runs for
        # months keeps one name per host still alive or unproven, never one per host it ever started.
        self.unconfirmed = {}  # unit -> HostUnit whose Stop the system has not confirmed (status reads it again)
        self.stops_unconfirmed = {}  # plugin id -> how many of its hosts' Stops were not confirmed within the bound
        self.strays = []       # words of every host unit of an earlier life that sweep_strays found and stopped

    def start(self, plugin_id, manifest, files):
        """Start the host of ``plugin_id`` and load its package (checked before, as bytes). Returns its HostUnit.

        A host the plugin already has is ended BEFORE this start waits for the plugin's turn, as ``stop`` does: a call
        that waits on that host (one with no deadline, say) ends at once with ``replaced`` and gives the turn up, and
        a start of the plugin still under way ends with ``replaced`` too."""
        package = (bytes(manifest), dict(files))
        with self._lock:
            if self._closed:
                raise HostUnavailable(plugin_id, STOPPED, 'the daemon is closing')
            self._stopped.discard(plugin_id)
            self._restarts.pop(plugin_id, None)  # a start counts the hosts its calls start again from nothing
            turn = self._turns.setdefault(plugin_id, threading.Lock())
            self._replacements[plugin_id] = self._replacements.get(plugin_id, 0) + 1
            running = self._units.pop(plugin_id, None)
            starting = self._starting.get(plugin_id)
            self._waiting_starts[plugin_id] = self._waiting_starts.get(plugin_id, 0) + 1
        with contextlib.ExitStack() as stack:
            try:
                for host in (running, starting):
                    if host is not None:
                        self._replace(host, now=True)
                stack.enter_context(self._holding(turn))
            finally:
                self._took_turn(plugin_id)
            if running is not None:
                self._discard(running)  # this start holds the plugin's turn now: nothing else reads that channel
            with self._lock:
                self._packages[plugin_id] = package  # under the turn: the last start's package is what a call loads again
                old = self._units.pop(plugin_id, None)
            if old is not None:  # a host that started while this start waited for the turn
                self._replace(old)
                self._discard(old)
            return self._start(plugin_id, package)

    def unit_of(self, plugin_id):
        """The running HostUnit of ``plugin_id``, or None."""
        with self._lock:
            return self._units.get(plugin_id)

    def call(self, plugin_id, name, args):
        """Call one function of the plugin in its host. Returns the host's ``result`` or ``refusal`` message.

        No answer by the deadline (plugin_host.call_deadline_s), or the end of the host, ends the host (running Stop's
        bounded proof under plugin_host.stop_confirm_s without waiting on the host), marks the plugin degraded, and
        raises HostUnavailable without starting a replacement. The deadline moves on by the daemon's own time on
        the host's core requests, and that time has a bound of its own (plugin_host.call_daemon_time_max_s): past it
        the call ends ``timed_out`` the same way. Arguments that are not a mapping, or a call whose message the channel
        refuses, are not sent: CallRefused (``call_invalid``), and the host is not touched. A plugin whose host has
        ended gets a new one with its next call, started inside that call's deadline. A stopped host is not started
        again here, and a call that finds no host while a new start of the plugin waits for its turn starts none and
        ends ``replaced``.
        """
        number = next(self._ids)
        try:  # the daemon's own message, checked before anything is sent: a refusal here is the caller's
            if not isinstance(args, Mapping):
                raise hc.ChannelRefusal('message_invalid', 'the arguments of a call are a mapping of names to values, '
                                        f'not {type(args).__name__}')
            message = {'type': 'call', 'id': number, 'name': name, 'args': dict(args)}
            checked = hc.check_message(message, receiver='host')
            hc.check_call(checked)  # the call's names and the arguments the channel types: refused here, never sent
            frame = hc.encode(checked)
        except hc.ChannelRefusal as exc:
            raise CallRefused(plugin_id, exc.code, exc.detail) from None
        except (FrameError, ValueError, TypeError) as exc:  # not written as one frame of JSON: too large, a set, NaN
            raise CallRefused(plugin_id, 'message_invalid', f'{type(exc).__name__}: {exc}') from None
        with self._lock:
            turn = self._turns.setdefault(plugin_id, threading.Lock())
        with self._holding(turn):
            with self._lock:
                host = self._units.get(plugin_id)
                if self._closed or plugin_id in self._stopped:
                    raise HostUnavailable(plugin_id, STOPPED)
                package = self._packages.get(plugin_id)
                if package is None:
                    raise HostUnavailable(plugin_id, NOT_STARTED, 'no host was started for this plugin')
                if host is None and self._waiting_starts.get(plugin_id):
                    raise HostUnavailable(plugin_id, REPLACED, REPLACED_DETAIL)  # the start runs the new package
                if host is None:
                    refused = self._restart_refused(plugin_id)
                    if refused:  # no host and no answer: degraded, as every call with no answer
                        self.degraded[plugin_id] = self.degraded.get(plugin_id, 0) + 1
                        raise HostUnavailable(plugin_id, NOT_STARTED, refused)
            deadline = None if self._call_deadline_s is None else time.monotonic() + self._call_deadline_s
            if host is None:
                try:
                    host = self._start(plugin_id, package, deadline)
                except HostUnavailable as exc:
                    if exc.reason == NOT_STARTED:  # no answer by the call's deadline: degraded, whatever the cause
                        with self._lock:
                            self.degraded[plugin_id] = self.degraded.get(plugin_id, 0) + 1
                    if exc.reason == REPLACED:  # every replaced end of a call says it may be sent again
                        raise HostUnavailable(plugin_id, REPLACED, REPLACED_DETAIL) from None
                    raise
            try:
                answer = self._exchange(host, message, frame, deadline)
            except _HostWentAway as gone:
                reason = REPLACED if host.replaced else STOPPED if host.stopped else gone.reason
                self._end(host)
                self._discard(host)  # this call holds the plugin's turn: nothing else reads this channel now
                if reason not in (STOPPED, REPLACED):
                    with self._lock:
                        self.degraded[plugin_id] = self.degraded.get(plugin_id, 0) + 1
                    log.error('plugin %s: its host %s %s and was ended. The call was not answered, so it may be sent '
                              'again; a new host is started for the plugin with its next call', plugin_id, host.unit,
                              _NO_ANSWER.get(reason, reason))
                raise HostUnavailable(plugin_id, reason, REPLACED_DETAIL if reason == REPLACED else gone.detail) from None
            except BaseException:
                # The interrupted exchange may have left a partial frame on the channel.
                try:
                    self._end(host)
                finally:
                    self._discard(host)
                raise
            with self._lock:
                self.degraded.pop(plugin_id, None)
            if host.ended:  # ended during the call (a Stop): this call holds the turn, so it closes the host's channel
                self._discard(host)
            return answer

    def stop(self, plugin_id):
        """End the host of ``plugin_id`` by the system's kill of its unit, then prove it within the Stop bound
        (plugin_host.stop_confirm_s): the host is recorded ended only when the system shows its unit ended and not
        about to start again, else its Stop is recorded unconfirmed and said so. Sends the host nothing and waits on
        nothing it does. A start of the plugin that was making its unit as this Stop began is waited for within the
        same bound, and the host it records is ended and proven with the rest. Returns the words of each start still
        making its unit when that bound ended (named in the log and in ``status`` too), or an empty list."""
        with self._lock:
            self._stopped.add(plugin_id)
            host = self._units.pop(plugin_id, None)
            starting = self._starting.get(plugin_id)
            ending = [item for item in self._ending.values() if item.plugin_id == plugin_id]
            making = self._watch(lambda making_id: making_id == plugin_id)
        named = self._end_all([host] if host is not None else [], [starting] if starting is not None else [],
                              making, ending)
        with self._lock:
            turn = self._turns.get(plugin_id)
        if turn is None or turn.acquire(blocking=False):
            try:
                with self._lock:
                    to_close = [item for item in self._ended if item.plugin_id == plugin_id]
                for item in to_close:
                    self._discard(item)
            finally:
                if turn is not None:
                    turn.release()
        return named

    def close(self):
        """The daemon's own Stop: every host is ended by the system's kill, then proven ended as ``stop`` does. Each
        read of the system is one read of all the units it asks about: the proof of every host shares one Stop bound
        (plugin_host.stop_confirm_s, a read begun at its end given one poll, plugin_host.stop_confirm_poll_s); the
        hosts it did not confirm get one system stop together and one more read of all of them, each within one more
        bound. So the whole set waits at most three Stop bounds and one poll, whatever its count; no host is waited
        on. A start that begins after this, or reaches the making of its unit after it, is refused and makes no unit.
        A start whose unit was being made as this began is waited for within the first bound, and the host it records
        is ended and proven with the rest. Returns the words of each start still making its unit when that bound ended
        (named in the log and in ``status`` too: its own start ends that host as soon as it records it), or an empty
        list."""
        with self._lock:
            self._closed = True
            hosts = list(self._units.values())
            self._units.clear()
            starting = list(self._starting.values())
            ending = list(self._ending.values())
            making = self._watch(lambda making_id: True)
        named = self._end_all(hosts, starting, making, ending)
        with self._lock:
            ended, self._ended = self._ended, []
        for host in ended:
            turn = self._turns.get(host.plugin_id)
            if turn is None or turn.acquire(blocking=False):
                try:
                    host.close()
                finally:
                    if turn is not None:
                        turn.release()
            else:
                with self._lock:
                    self._ended.append(host)  # a call still holds it; that call closes it
        return named

    def status(self):
        """What a person reads of the plugin hosts: each plugin's latest host by its life (starting, running, ending,
        ended or unconfirmed) and its unit, the calls with no answer since its last answer, how many of its hosts'
        Stops the system did not confirm in time; every host whose Stop is still unconfirmed, with the words that say
        so; every start a Stop named because it was still making its unit (``starts_still_making``); the strays
        ``sweep_strays`` found; and the bounds by the rows they come from. A host whose Stop is
        unconfirmed is read again here first: it is said to be ended only once the system shows it so."""
        with self._lock:
            pending = list(self.unconfirmed.values()) if self.unconfirmed else ()
        if pending:
            self._check_stops(pending, time.monotonic() + self._stop_confirm_s)
        with self._lock:
            plugins = self._lives.copy()
            for counts in (self.degraded, self.stops_unconfirmed):
                for plugin_id in counts:
                    plugins.setdefault(plugin_id, None)
            for plugin_id, host in plugins.items():
                plugins[plugin_id] = {'life': host.life if host else None, 'unit': host.unit if host else None,
                                      'degraded': self.degraded.get(plugin_id, 0),
                                      'stops_unconfirmed': self.stops_unconfirmed.get(plugin_id, 0)}
            return {'bounds': self.bounds(),
                    'plugins': plugins,
                    'stop_unconfirmed': [{'plugin': host.plugin_id, 'unit': host.unit, 'words': host.stop_words}
                                         for host in self.unconfirmed.values()],
                    'starts_still_making': [dict(entry) for entry in self.starts_still_making.values()],
                    'strays': list(self.strays)}

    def bounds(self):
        """Every bound a call or a Stop meets, by the row it comes from (ROWS): what status shows."""
        return {row: getattr(self, '_' + key) for key, row in ROWS.items()}

    def sweep_strays(self):
        """For the daemon's own start: stop every plugin host unit the user manager shows that this PluginHostUnits
        did not start and that is active, starting again or queued, and report it. Returns the words of each (also
        kept for ``status``), so a host of an earlier life can never outlive the daemon's Stop unseen."""
        try:
            names = self._manager.listed_units('recursion-host-*.service', self._stop_confirm_s)
        except Exception as exc:  # noqa: BLE001 - said to the person, never dropped
            found = [f'the daemon could not list the plugin host units ({type(exc).__name__}), so a host of an earlier '
                     'life may still run: look with systemctl --user list-units recursion-host-*']
            log.error('%s', found[0])
        else:
            found = []
            for name in names:
                with self._lock:
                    ours = name in self._made
                if ours or not HOST_UNIT.fullmatch(name):
                    continue
                before = self._unit_state(name, time.monotonic() + self._stop_confirm_s)
                if unit_shows_ended(before):
                    continue
                did = self._system_stop([name])
                after = self._unit_state(name, time.monotonic() + self._stop_confirm_s)
                words = (f'a plugin host unit {name} that this daemon did not start was found with {_shown(before)}; '
                         f'the daemon {did}, and the system now shows {_shown(after)}')
                if not unit_shows_ended(after):
                    words += f'. Do not trust that host: stop it with systemctl --user stop {name}'
                log.error('%s', words)
                found.append(words)
        with self._lock:
            self.strays.extend(found)
        return found
