"""Start a plugin host, bound its exchanges and account for restarts."""

from __future__ import annotations

from .. import daemon


def _daemon_time_words(most):
    """What a call ended at its bound on the daemon's own time says (plugin_host.call_daemon_time_max_s)."""
    h = daemon.host_units
    return (f"the daemon's own time on this host's requests passed its bound of {most:g} s "
            f"({h.ROWS['call_daemon_time_max_s']}); the call was not answered and may be sent again")


def _within(work, seconds):
    """``(True, work())`` when ``work`` returns within ``seconds``, else ``(False, None)``: then ``work`` goes on
    alone in a daemon thread of its own, which ends when ``work`` returns, and what it returns is dropped. ``seconds``
    None is no bound: ``work`` runs in this thread, as it always did. A bound already spent (0 or less) runs nothing.
    What ``work`` raises in time is raised here. The wait is on the monotonic clock, and a wait longer than the
    platform's longest is waited in slices of it."""
    h = daemon.host_units
    if seconds is None:
        return True, work()
    if seconds <= 0:
        return False, None
    end = h.time.monotonic() + seconds
    box, done = {}, h.threading.Event()

    def run():
        try:
            box['value'] = work()
        except BaseException as exc:  # noqa: BLE001 - raised again in the caller's thread
            box['error'] = exc
        finally:
            done.set()

    h.threading.Thread(target=run, name='recursion-host-core-request', daemon=True).start()
    while not done.is_set():
        left = end - h.time.monotonic()
        if left <= 0:
            return False, None
        done.wait(min(left, h._LONGEST_WAIT_S))
    if 'error' in box:
        raise box.pop('error')
    return True, box.get('value')


def _deadline(name, value):
    """Seconds as a float, or None for no deadline. A whole number too large for a float waits like infinity."""
    h = daemon.host_units
    if value is None:
        return None
    number = isinstance(value, (int, float)) and not isinstance(value, bool)
    if not number or value != value or value <= 0 or value == h.math.inf:
        raise ValueError(f'{name} = {h.reprlib.repr(value)} is not a deadline: write a number of seconds above zero, '
                         'or None for no deadline')
    try:
        return float(value)
    except OverflowError:
        return h.math.inf  # more seconds than a float holds: waited in slices, so no clock ever reaches it


def _bound(name, value):
    """Seconds as a float for a bound that must hold: None, and a number no clock reaches, are refused."""
    h = daemon.host_units
    try:
        seconds = None if value is None else h._deadline(name, value)
    except ValueError:
        seconds = None
    if seconds is None or seconds == h.math.inf:
        raise ValueError(f'{name} = {h.reprlib.repr(value)} is not a bound: write a number of seconds above zero. No '
                         'limit is not offered here: a Stop with no bound on its proof is no Stop')
    return seconds


def _count(name, value):
    """A whole number, 0 or more, or None for no bound."""
    h = daemon.host_units
    if value is None or (isinstance(value, int) and not isinstance(value, bool) and value >= 0):
        return value
    raise ValueError(f'{name} = {h.reprlib.repr(value)} is not a count: write a whole number, 0 or more, '
                     'or None for no bound')


def _core_folder(value):
    """The folder a host is handed for Recursion's own code: an absolute path of a folder, as a string."""
    h = daemon.host_units
    folder = h.os.fspath(value) if isinstance(value, (str, h.os.PathLike)) else None
    if not isinstance(folder, str) or not h.os.path.isabs(folder) or not h.os.path.isdir(folder):
        raise ValueError(f'core_folder = {h.reprlib.repr(value)} is not a folder a plugin host can be given: '
                         'write the absolute path of the folder that holds recursion_core')
    return folder


def host_argv(python, core_folder):
    """The argv of one host: the interpreter, HOST_ARGV and the folder of Recursion's own code."""
    h = daemon.host_units
    return [python, *h.HOST_ARGV, core_folder]


def _ready(sock, writing, deadline):
    """True once ``sock`` can be written (or read); False once ``deadline`` has passed first.

    By poll, which takes a descriptor of any number. An error of the wait itself is an OSError, which every caller
    takes as the end of that host."""
    h = daemon.host_units
    try:
        poller = h.select.poll()
        poller.register(sock, h.select.POLLOUT if writing else h.select.POLLIN)
        while True:
            left = deadline - h.time.monotonic()
            if left <= 0:
                return False
            if poller.poll(h.math.ceil(min(left, h._LONGEST_WAIT_S, h._LONGEST_POLL_S) * 1000)):
                return True
    except (ValueError, OverflowError, TypeError) as exc:
        raise OSError(f'the wait on the host channel failed: {exc}') from None


def _reply_frame(received, reply):
    """The frame of the daemon's answer to one message of the host. An answer the channel refuses (a core answer
    over the frame limit, say) is the daemon's own fault, never the host's: the host gets a refusal of its message
    instead, with the channel's code, and the call goes on."""
    h = daemon.host_units
    try:
        return h.hc.encode(h.hc.check_message(reply, receiver='host'))
    except h.hc.ChannelRefusal as exc:
        refused = exc
    except (h.FrameError, ValueError, TypeError) as exc:
        refused = h.hc.ChannelRefusal('message_invalid', f'the daemon could not write its answer: {exc}')
    return h.hc.encode(h.hc.check_message(h.hc.refusal(received, refused), receiver='host'))


class _HostCalls:
    def _start(self, plugin_id, package, limit=None):
        """Start one host unit and load ``package``. The caller holds the plugin's turn.

        ``limit``: a deadline of the caller's (a call's own) that the start does not pass, whatever the start
        deadline is."""
        h = daemon.host_units
        manifest, files = package
        with self._lock:
            replacements = self._replacements.get(plugin_id, 0)  # a start of the plugin after this makes it late
        end = h.hc.DaemonEnd(plugin_id, self._core)
        load_id = next(self._ids) if self._confirm_load else None  # one counter with the calls: no id is used twice
        load = end.load(plugin_id, manifest, files, id_=load_id)
        token = h.secrets.token_hex(8)
        unit = f'recursion-host-{token}.service'
        if not h.HOST_UNIT.fullmatch(unit):
            raise h.HostUnavailable(plugin_id, h.NOT_STARTED, 'unit name')
        making = h._Making()
        with self._lock:
            if self._closed:  # the daemon's Stop has begun: no unit is made
                raise h.HostUnavailable(plugin_id, h.STOPPED, 'the daemon is closing')
            self._making[making] = plugin_id  # from here a Stop that begins waits for this start, within its bound
        try:
            target = self._state / 'plugin-hosts' / token
            if not h._unit_path_ok(target):
                raise h.HostUnavailable(plugin_id, h.NOT_STARTED, 'state_path_not_unit_safe')
            folder = h.private_dir(target)  # the host's empty working folder
            if not h._unit_path_ok(folder):
                try:
                    h.os.rmdir(folder)
                except OSError:
                    pass
                raise h.HostUnavailable(plugin_id, h.NOT_STARTED, 'state_path_not_unit_safe')
            try:
                ours, theirs = h.socket.socketpair(h.socket.AF_UNIX, h.socket.SOCK_STREAM)
                try:
                    process = self._manager.start_piped(unit, h.host_argv(self._python, self._core_folder), theirs,
                                                        properties=self._properties, working_directory=folder)
                except BaseException:
                    ours.close()
                    raise
                finally:
                    theirs.close()  # the daemon keeps no copy of the host's end
                host = h.HostUnit(plugin_id, unit, ours, process, end)
            except BaseException:
                try:
                    h.os.rmdir(folder)
                except OSError:
                    pass
                raise
        except BaseException:
            with self._lock:
                del self._making[making]  # no host recorded: a name a Stop gave it stays, as nothing was proven
                self._made_or_failed.notify_all()
            raise
        with self._lock:
            del self._making[making]
            making.host = host
            named = making in self.starts_still_making
            self._made_or_failed.notify_all()
            self._starting[plugin_id] = host  # from here stop and close see this host
            self._lives[plugin_id] = host
            self._made.add(unit)
            late = self._closed or plugin_id in self._stopped
            if self._replacements.get(plugin_id, 0) != replacements:
                host.replaced = late = True
        if late:
            self._end_start(host)
        if named:  # a Stop named this start: the host's own record now says what the system showed of it
            with self._lock:
                self.starts_still_making.pop(making, None)
        deadline = None if self._start_deadline_s is None else h.time.monotonic() + self._start_deadline_s
        row = h.ROWS['start_deadline_s']  # the row of the bound this start is held to
        if limit is not None and (deadline is None or limit < deadline):
            deadline, row = limit, h.ROWS['call_deadline_s']
        try:
            hello = host.receive(deadline)
            if type(hello) is not dict or hello.get('type') != 'hello' or hello.get('channel') != h.hc.CHANNEL:
                raise h.HostUnavailable(plugin_id, h.NOT_STARTED, 'the host did not say hello')
            if host.start_refusal() is not None:  # a hello that came with the host's refusal to start
                raise h.HostUnavailable(plugin_id, h.NOT_STARTED, h.START_REFUSED)
            try:  # within what is left of the start (or of the call it runs in), never a figure of its own; a
                # wait longer than the platform's longest is waited as that longest (the platform's figure)
                group, _ = self._manager.unit_identity(unit, timeout_s=None if deadline is None else min(
                    max(deadline - h.time.monotonic(), 0.0), h._LONGEST_WAIT_S, h._LONGEST_POLL_S))
            except h.subprocess.TimeoutExpired:
                raise h.HostUnavailable(plugin_id, h.NOT_STARTED, "the system did not show the unit's control group "
                                        f'before the deadline ({row}), so no plugin code ran') from None
            if not group or h.Path(group).name != unit:
                raise h.HostUnavailable(plugin_id, h.NOT_STARTED, 'the unit has no control group')
            host.group = group
            host.wall = hello.get('wall') if type(hello.get('wall')) is dict else None
            host.send({'type': 'hello', 'channel': h.hc.CHANNEL, 'gil_check': self._gil_check}, deadline)
            if load_id is None:
                host.send_frame(load, deadline)
            else:
                host.load_answer = self._await_load_answer(host, load_id, load, deadline, row)
        except BaseException as exc:
            refused = host.start_refusal() if isinstance(exc, (OSError, h.HostUnavailable)) else None
            with self._lock:
                self._starting.pop(plugin_id, None)
            self._end(host)
            self._discard(host)
            if host.replaced and isinstance(exc, Exception):
                raise h.HostUnavailable(plugin_id, h.REPLACED, 'a later start of the plugin replaced this host '
                                        'while it was starting; that start runs the plugin') from None
            if host.stopped and isinstance(exc, Exception):
                raise h.HostUnavailable(plugin_id, h.STOPPED, 'the host was stopped while it was starting; start the '
                                        'plugin again to run it') from None
            if refused is not None:
                h.log.error('plugin %s: its host %s refused to start, and no plugin code ran: %s', plugin_id, unit,
                            refused['detail'])
                raise h.HostUnavailable(plugin_id, h.NOT_STARTED, refused['detail']) from None
            if isinstance(exc, (OSError, h.hc.ChannelRefusal)):
                raise h.HostUnavailable(plugin_id, h.NOT_STARTED, type(exc).__name__) from None
            raise
        with self._lock:
            self._starting.pop(plugin_id, None)
            if not self._closed and plugin_id not in self._stopped and not host.stopped:
                self._units[plugin_id] = host
                host.life = h.RUNNING
                return host
        host.stopped = True
        self._end(host)
        self._discard(host)
        if host.replaced:
            raise h.HostUnavailable(plugin_id, h.REPLACED, 'a later start of the plugin replaced this host '
                                    'while it was starting; that start runs the plugin')
        raise h.HostUnavailable(plugin_id, h.STOPPED)

    def _await_load_answer(self, host, load_id, load, deadline, row):
        """Send the load (``load``, its frame, carrying ``load_id``) and read until its one answer, answering what the
        host asks of the core on the way. Returns the value of the host's result. A refusal of the load, a refusal
        that answers nothing (nothing else is in flight during a start), the end of the channel, or no answer within
        the start's bound (``row``) is HostUnavailable(not_started), never a private exception."""
        h = daemon.host_units
        try:
            answer = self._exchange(host, {'id': load_id}, load, deadline, row=row, starting=True)
        except h._HostWentAway as gone:
            raise h.HostUnavailable(host.plugin_id, h.NOT_STARTED, gone.detail or gone.reason) from None
        if answer['type'] == 'refusal':
            raise h.HostUnavailable(host.plugin_id, h.NOT_STARTED, f"{answer['code']}: {answer['detail']}")
        value = answer['value']
        if (type(value) is not dict or type(value.get('offers')) is not list
                or not all(type(name) is str for name in value['offers']) or type(value.get('bind_core')) is not str):
            raise h.HostUnavailable(host.plugin_id, h.NOT_STARTED, "the host's answer to its load is not a load answer")
        return value

    def _exchange(self, host, message, frame, deadline, *, row=None, starting=False):
        """Send one call (``frame``, checked before) and read until its answer, answering what the host asks of the
        core on the way. ``starting``: the frame is a start's load, so a refusal that answers nothing ends the
        exchange at once, and ``row`` (the settings row the start's ``deadline`` comes from) is named when that
        bound passes."""
        h = daemon.host_units
        daemon_time = 0.0
        most = self._call_daemon_time_max_s
        bounded = most is not None and most != h.math.inf  # a bound no clock reaches is waited as none
        try:
            host.send_frame(frame, deadline)
            while True:
                received = host.receive(deadline)
                if received is None:
                    raise h._HostWentAway(h.ENDED)
                kind = received.get('type') if type(received) is dict else None
                if kind in ('result', 'refusal') and received.get('id') == message['id']:
                    return h.hc.check_message(received, receiver='daemon')
                if deadline is not None and h.time.monotonic() >= deadline:
                    raise TimeoutError('the host did not answer')
                if kind == 'refusal' and received.get('id') is None:
                    began = h.time.monotonic()
                    checked = h.hc.check_message(received, receiver='daemon')
                    if starting:  # a load the host could not read: nothing else is in flight, so no answer comes
                        raise h._HostWentAway(h.ENDED, f"{checked['code']}: {checked['detail']}")
                    if len(host.refusals) < h._REFUSALS_MAX:
                        host.refusals.append(checked)
                    else:
                        host.refusals_dropped += 1
                    daemon_time += h.time.monotonic() - began
                    if most is not None and daemon_time > most:
                        raise h._HostWentAway(h.TIMED_OUT, h._daemon_time_words(most))
                    continue
                began = h.time.monotonic()
                if kind == 'core' and bounded:
                    # A core request runs within what is left of the bound on the daemon's time, not past it: the
                    # core client takes bytes only, so no deadline can be handed down to it (CSL-942).
                    answered, reply = h._within(h.functools.partial(host.end.receive, received), most - daemon_time)
                    if not answered:
                        raise h._HostWentAway(h.TIMED_OUT, h._daemon_time_words(most))
                else:  # no bound to hold, or no core request: answered in this thread, as always
                    reply = host.end.receive(received)
                reply = None if reply is None else h._reply_frame(received, reply)
                took = h.time.monotonic() - began
                daemon_time += took
                if deadline is not None and kind != 'refusal':
                    # The daemon's own time on the host's message (a slow core request, say) is not the host's: the
                    # call's deadline moves on by it, so a host is never ended for the daemon's slowness.
                    deadline += took
                if most is not None and daemon_time > most:
                    raise h._HostWentAway(h.TIMED_OUT, h._daemon_time_words(most))
                if reply is not None:
                    host.send_frame(reply, deadline)
        except TimeoutError:
            if starting:
                raise h._HostWentAway(h.TIMED_OUT, f"the host did not answer its load within the start's bound "
                                      f"({row}), so the load was not confirmed") from None
            raise h._HostWentAway(h.TIMED_OUT, f"the host did not answer by the call's deadline of "
                                  f"{self._call_deadline_s:g} s ({h.ROWS['call_deadline_s']})") from None
        except h.hc.ChannelRefusal as exc:
            raise h._HostWentAway(h.ENDED, exc.code + (f': {exc.detail}' if exc.detail else '')) from None
        except OSError as exc:
            raise h._HostWentAway(h.ENDED, type(exc).__name__) from None

    def _restart_refused(self, plugin_id):
        """Words that refuse a call's start of a new host past plugin_host.restarts_max within
        plugin_host.restarts_window_s, or '' when the call may start one (and it is counted). The caller holds the
        lock."""
        h = daemon.host_units
        most, window = self._restarts_max, self._restarts_window_s
        if most is None:
            return ''
        now = h.time.monotonic()
        began = [at for at in self._restarts.get(plugin_id, []) if window is None or now - at < window]
        if len(began) < most:
            self._restarts[plugin_id] = [*began, now]
            return ''
        self._restarts[plugin_id] = began
        timed = window is not None and window != h.math.inf
        return (f'a call started a new host for this plugin {len(began)} times '
                + (f'within {window:g} s' if timed else 'since its last start')
                + f", the most {h.ROWS['restarts_max']} allows within {h.ROWS['restarts_window_s']}, so this call "
                'starts none and was not answered. Start the plugin again'
                + (', or send the call again once that window has passed' if timed else '')
                + '; if its host keeps ending, look at why before you raise those rows')

    def _took_turn(self, plugin_id):
        """A start that was waiting for the plugin's turn holds it now (or gave up): one fewer start waits."""
        with self._lock:
            left = self._waiting_starts.get(plugin_id, 0) - 1
            if left > 0:
                self._waiting_starts[plugin_id] = left
            else:
                self._waiting_starts.pop(plugin_id, None)
