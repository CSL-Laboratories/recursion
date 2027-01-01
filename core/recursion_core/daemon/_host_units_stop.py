"""Kill plugin hosts and confirm their unit state within the shared Stop deadline."""

from __future__ import annotations

import contextlib

from .. import daemon


class _HostStop:
    def _discard(self, host):
        """Close an ended host's channel. Only the holder of the plugin's turn (or ``close``) calls this."""
        with self._lock:
            if host in self._ended:
                self._ended.remove(host)
        host.close()

    def _replace(self, host, now=False):
        """End a host that a new start of its plugin replaces, wake whoever waits on its channel, then prove it
        (``_prove``; with ``now``, ``_confirm`` at once, whatever turn this thread holds)."""
        host.replaced = host.stopped = True
        first = self._kill(host)
        host.wake()
        if first:
            if now:
                self._confirm(host)
            else:
                self._prove(host)

    def _end_start(self, host, deadline=None):
        """End a host whose start is under way and wake that start, which then ends with ``stopped``; then prove it.

        A unit that shows no cgroup yet has run no plugin byte (the package is sent only after the cgroup check):
        its systemd-run is ended, and the host's own code ends at the end of its channel, which ``wake`` makes.
        """
        host.stopped = True
        first = self._kill(host)
        host.wake()
        if first:
            self._prove(host, deadline)

    def _watch(self, mine):
        """The starts inside the making of a unit, of the plugins ``mine`` takes, that a Stop now beginning waits
        for. The caller holds the lock."""
        return [token for token, plugin_id in self._making.items() if mine(plugin_id)]

    def _end_all(self, hosts, starting, making=(), ending=()):
        """``stop`` and ``close``: kill every host first, then prove them ended together (``_confirm_all``). The
        control groups of the hosts still starting that the system had not yet shown are read in ONE read, after the
        running hosts are killed and within the same bound as the proof. Then the starts of ``making`` (inside the
        making of their units as the Stop began) are waited for within that bound, and each host they recorded is
        killed (its control group read in one more read, if the bound has time left) and proven with the rest,
        whichever of the Stop and its own start gave the kill. At most three Stop bounds and one poll for the whole
        set, whatever its count. Returns the words of each start still making its unit at the bound."""
        h = daemon.host_units
        deadline = h.time.monotonic() + self._stop_confirm_s
        killed = []
        for host in hosts:
            host.stopped = True
            self._kill(host, deadline=deadline)
            killed.append(host)  # Stop proves its whole snapshot, whoever claimed the kill.
        self._kill_starting(starting, deadline, killed)
        named = []
        if making:
            with self._lock:
                self._made_or_failed.wait_for(lambda: not any(token in self._making for token in making),
                                              timeout=max(deadline - h.time.monotonic(), 0.0))
                made = []
                for token in making:
                    host = token.host
                    if token in self._making:
                        plugin_id = self._making[token]
                        words = (f'a start of {plugin_id} was making its unit as a Stop began and had not recorded '
                                 f'its host within {self._stop_confirm_s:g} s (plugin_host.stop_confirm_s), so that '
                                 'Stop could not end it: its host may still appear, and that start ends it and proves '
                                 'it as soon as it records it. Do not take it as stopped until the status shows that '
                                 'host ended')
                        self.starts_still_making[token] = {'plugin': plugin_id, 'words': words}
                        named.append(words)
                    elif host is not None:
                        made.append(host)
            for words in named:
                h.log.error('%s', words)
            self._kill_starting(made, deadline, killed, proven_here=True)
        seen = {host.unit for host in killed}
        for host in ending:
            if host.unit not in seen:
                killed.append(host)
                seen.add(host.unit)
        if killed:
            self._confirm_all(killed, deadline)
        return named

    def _kill_starting(self, starting, deadline, killed, *, proven_here=False):
        """Kill each host of ``starting`` and wake its start; the control groups the system had not yet shown are
        read in ONE read by ``deadline`` (none once it has passed: nothing shown). Stop proves every such host."""
        h = daemon.host_units
        unknown = [host.unit for host in starting if not host.group]
        shown = ({} if not unknown else self._unit_states(unknown, deadline) if deadline > h.time.monotonic()
                 else {unit: {} for unit in unknown})
        for host in starting:
            host.stopped = True
            self._kill(host, shown.get(host.unit), deadline=deadline)
            killed.append(host)
            host.wake()

    def _end(self, host, deadline=None):
        """SIGKILL the unit's whole cgroup now, once, then prove it ended (``_prove``). Waits on nothing the host
        does."""
        if self._kill(host):
            self._prove(host, deadline)

    @contextlib.contextmanager
    def _holding(self, turn):
        """Hold the plugin's ``turn``: one call at a time on a host's channel. A host ended under it is killed under
        it, so nothing else reads that channel; the system's proof that it ended (``_confirm_all``: up to three Stop
        bounds and one poll, reads of the system only) runs once the turn is let go and before this caller goes on,
        so it never keeps the plugin's next start or call waiting (CSL-941). Each thread keeps its own list, and a
        list held by an outer ``_holding`` of the same thread is put back as it was."""
        outer = getattr(self._local, 'proofs', None)
        proofs = self._local.proofs = []
        try:
            with turn:
                yield
        finally:
            self._local.proofs = outer
            if proofs:
                self._confirm_all(proofs)

    def _prove(self, host, deadline=None):
        """``_confirm`` of ``host`` now; or, inside ``_holding`` on this thread with no deadline of its own, once
        that turn is let go."""
        proofs = getattr(self._local, 'proofs', None)
        if proofs is None or deadline is not None:
            self._confirm(host, deadline)
        else:
            proofs.append(host)

    def _unit_state(self, unit, deadline):
        """What the system shows of ``unit``, read by ``deadline`` (one read is given at least the poll's time); a read
        that fails shows nothing, which is never taken as ended."""
        h = daemon.host_units
        try:
            return dict(self._manager.unit_state(unit, max(deadline - h.time.monotonic(), self._stop_confirm_poll_s)))
        except Exception:  # noqa: BLE001 - nothing shown is never ended
            return {}

    def _unit_states(self, units, deadline):
        """What the system shows of each unit of ``units``, in ONE read by ``deadline`` (given at least the poll's
        time): a dict by unit. A read that fails shows nothing of any of them, which is never taken as ended."""
        h = daemon.host_units
        units = list(units)
        if not units:
            return {}
        try:
            shown = self._manager.unit_states(units, max(deadline - h.time.monotonic(), self._stop_confirm_poll_s))
            return {unit: dict(shown.get(unit) or {}) for unit in units}
        except Exception:  # noqa: BLE001 - nothing shown is never ended
            return {unit: {} for unit in units}

    def _system_stop(self, units):
        """The system's own stop of ``units``, ONE request for all of them within the Stop bound, in words of what the
        daemon did."""
        try:
            self._manager.stop_units(list(units), self._stop_confirm_s)
        except Exception as exc:  # noqa: BLE001 - said in the words, never dropped
            return f'asked the system to stop it, which failed ({type(exc).__name__})'
        return 'asked the system to stop it'

    def _confirm(self, host, deadline=None):
        """``_confirm_all`` of one host."""
        return self._confirm_all([host], deadline)

    def _check_stops(self, pending, deadline):
        """Read one round for Stop or status. Only the system's proof permits retiring a unit."""
        h = daemon.host_units
        shown = self._unit_states([host.unit for host in pending], deadline)
        remaining = []
        for host in pending:
            if not h.unit_shows_ended(shown[host.unit]):
                remaining.append(host)
                continue
            with self._lock:
                host.life, host.stop_words = h.LIFE_ENDED, ''
                self._ending.pop(host.unit, None)
                self.unconfirmed.pop(host.unit, None)
                self._made.discard(host.unit)
        return remaining, shown

    def _confirm_all(self, hosts, deadline=None):
        """After the kill: read what the system shows of the hosts' units, ONE read of all of them each round, until
        each shows its unit ended and not about to start again, every host within ONE ``deadline`` (by default the Stop
        bound from now; a read begun at its end is given one poll). Past it the units not shown ended get ONE system
        stop together (within the Stop bound) and then ONE more read of all of them (within one more bound), and each
        such host's Stop is recorded unconfirmed and said so, in the log and in ``status``; never dropped silently. So
        the set waits at most three Stop bounds and one poll, whatever its count. True when every host was shown
        ended."""
        h = daemon.host_units
        if deadline is None:
            deadline = h.time.monotonic() + self._stop_confirm_s
        pending = list({host.unit: host for host in hosts}.values())
        while pending:
            pending, shown = self._check_stops(pending, deadline)
            left = deadline - h.time.monotonic()
            if not pending or left <= 0:
                break
            del shown
            h.time.sleep(min(self._stop_confirm_poll_s, left))
        if not pending:
            return True
        did = self._system_stop([host.unit for host in pending])
        last = self._unit_states([host.unit for host in pending], h.time.monotonic() + self._stop_confirm_s)
        for host in pending:
            after = last[host.unit]
            words = (f'the daemon ended the host of {host.plugin_id} but could not confirm within '
                     f'{self._stop_confirm_s:g} s (plugin_host.stop_confirm_s) that the system will not start it again: '
                     f'the system showed {h._shown(shown[host.unit])}. The daemon then {did} ({host.unit}), and the system '
                     f'now shows {h._shown(after)}. Do not trust this host until the status shows it ended')
            with self._lock:
                if host.life == h.LIFE_ENDED:
                    self._ending.pop(host.unit, None)
                    continue
                once = host.unit not in self.unconfirmed  # a Stop and the host's own start may both prove it
                host.life, host.stop_words = h.UNCONFIRMED, words
                self.unconfirmed[host.unit] = host
                self._ending.pop(host.unit, None)
                if once:
                    self.stops_unconfirmed[host.plugin_id] = self.stops_unconfirmed.get(host.plugin_id, 0) + 1
            h.log.error('plugin %s: %s', host.plugin_id, words)
        return False

    def _kill(self, host, shown=None, deadline=None):
        """SIGKILL the unit's whole cgroup now, once. True for the one caller that gave the kill. ``shown``: what one
        read of the system already showed of the unit (``_end_all``), whose control group is taken with no read of its
        own."""
        h = daemon.host_units
        with self._lock:
            first, host.ended = not host.ended, True
            if self._units.get(host.plugin_id) is host:
                del self._units[host.plugin_id]
            if first:
                self._ended.append(host)
                self._ending[host.unit] = host
                host.life = h.ENDING
        if not first:
            wait_s = self._stop_confirm_s if deadline is None else max(deadline - h.time.monotonic(), 0.0)
            if wait_s > 0:
                host._kill_done.wait(min(wait_s, h._LONGEST_WAIT_S))
            return False
        try:
            group = host.group
            if not group and shown is not None:
                group = h._group_shown(shown, host.unit)
            elif not group:
                try:
                    group, _ = self._manager.unit_identity(host.unit, timeout_s=self._stop_confirm_s)
                except Exception:  # noqa: BLE001 - no cgroup known: the unit never ran
                    group = ''
            if not (group and h.Path(group).name == host.unit and self._manager.kill_cgroup(group, host.unit)):
                if host._process.poll() is None:
                    host._process.kill()  # our own systemd-run, whose unit never got a cgroup
            with h.contextlib.suppress(OSError):
                h.os.rmdir(self._state / 'plugin-hosts' / host.unit[len('recursion-host-'):-len('.service')])
        finally:
            host._kill_done.set()
        return True
