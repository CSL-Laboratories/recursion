"""The daemon's side of a plugin that runs in a process of its own: one broker, one session per plugin.

A session starts ``python -I -c START_CODE <core folder>`` and goes on only when the host's ``hello`` carries a proven
``wall.v1`` record. What the host writes later is the plugin's voice: each message goes through
``host_channel.DaemonEnd``, which binds the caller to the channel, and no result is trusted beyond its form.

``monotonic_grant_intersection`` of the worker's ceiling, the manifest's request and the installer's grant gates the
session's network and credential uses, its hand-overs and its core requests (the core knows only the install grant).

What fails closed: a system without the wall, a record that is not proven, a broker with no reserved effects or no
approval gate, an effect family with no permission mapped to it, and a timeout or a broken frame, which end the
session (a late answer could be taken for the next call's). ``transport_factory`` stands in for the child process in
tests; it lifts the system check and nothing else.

Hand-overs need a Unix stream socket to the host: the two pipes of the channel carry no descriptor, so the caller
names one. The host program of this release does not read it, and ``handover`` refuses a host whose user namespace
the daemon may not read (``user_namespace_unreadable``): a walled host is one, unless the daemon may trace it.
"""

from __future__ import annotations

import contextlib
import ipaddress
import itertools
import math
import os
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from recursion_core.control_transport.errors import FrameError
from recursion_core.control_transport.framing import HEADER
from recursion_core.plugin_security import confirm as confirmations
from recursion_core.plugin_security import destinations, handover
from recursion_core.plugin_security import host_channel as hc
from recursion_core.plugin_security.canonical import canonical, parse
from recursion_core.plugin_security.capability_diff import INVALID_HOST_RING
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.manifest import PERMISSIONS_V1, ReservedEffects
from recursion_core.plugin_security.protocol import PROTOCOL_VERSION

from . import DEFAULT_GIL_CHECK, START_CODE, START_REFUSED, WALL_UNPROVEN, _unproven_detail, _wall_missing

__all__ = ["BrokerPolicy", "BrokerSession", "BrokeredCallResult", "OutOfProcessPluginBroker",
           "monotonic_grant_intersection"]

CORE_FOLDER = str(Path(__file__).resolve().parents[2])
HOST_ENDED, HOST_TIMEOUT = "host_ended", "host_timeout"
_POLL_SLICE_S, _READ_CHUNK = 0.05, 65536
_START_REFUSAL_S = 0.5  # for a host with no wall record to say why it could not start: both frames are one write
_EFFECT_OPS = ("effect.request", "effect.authorize")


def _names(what: str, value: object) -> tuple[str, ...]:
    """One snapshot of one list of names, or a refusal. A text or a mapping is never read as its parts."""
    if type(value) not in (tuple, list, set, frozenset):
        raise Refused("grant_invalid", f"{what}: a list of names")
    names = tuple(value)
    if any(type(item) is not str or not item or not item.isascii() or not item.isprintable() or " " in item
           for item in names):
        raise Refused("grant_invalid", f"{what}: a name is printable ASCII text without spaces")
    return names


def _layer(what: str, value: object) -> frozenset:
    names = _names(what, value)
    if any(item.upper().rpartition(":")[2] == "S0" for item in names):
        raise Refused(INVALID_HOST_RING, f"{what}: S0 is the host's own ring and no plugin may hold it")
    return frozenset(names)


def monotonic_grant_intersection(worker_ceiling, manifest_perms, install_grant) -> tuple[str, ...]:
    """The permissions all three layers name, in the manifest's canonical order, then any other name sorted. Pure.
    ``S0`` in any layer, also one the others would have dropped, refuses the grant with ``INVALID_HOST_RING``."""
    held = (_layer("worker_ceiling", worker_ceiling) & _layer("manifest_perms", manifest_perms)
            & _layer("install_grant", install_grant))
    return (*(name for name in PERMISSIONS_V1 if name in held), *sorted(held.difference(PERMISSIONS_V1)))


@dataclass(frozen=True)
class BrokerPolicy:
    """What one broker allows. The defaults grant nothing: the ceiling and the effect map are the daemon's to name.
    ``effect_permissions`` maps an effect kind's family to the permission it needs, as ``CoreService`` holds it."""
    worker_ceiling: tuple = ()
    effect_permissions: Mapping = field(default_factory=dict)
    allow_private_addresses: bool = field(default=False, repr=False)
    gil_check: str = DEFAULT_GIL_CHECK
    max_sessions: int = 32
    start_timeout_s: float = 10.0
    call_timeout_s: float = 30.0
    stop_timeout_s: float = 2.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "worker_ceiling", tuple(sorted(_layer("worker_ceiling", self.worker_ceiling))))
        effects = dict(self.effect_permissions)
        if not all(type(text) is str for pair in effects.items() for text in pair):
            raise TypeError("effect_permissions maps text to text")
        object.__setattr__(self, "effect_permissions", MappingProxyType(effects))
        if (type(self.allow_private_addresses) is not bool or self.gil_check not in ("on", "off")
                or type(self.max_sessions) is not int or self.max_sessions < 1):
            raise ValueError("allow_private_addresses is a bool, gil_check 'on' or 'off', max_sessions 1 or more")
        for name in ("start_timeout_s", "call_timeout_s", "stop_timeout_s"):
            value = getattr(self, name)
            if type(value) not in (int, float) or not 0 < value <= 86400:
                raise ValueError(f"{name} is a number of seconds above 0, at most a day")


@dataclass(frozen=True)
class BrokeredCallResult:
    """The end of one load or call: ``value`` when ``ok``, else a typed ``code`` and its ``detail``."""
    ok: bool
    value: object = None
    code: str | None = None
    detail: str = ""


class _Over(Refused):
    """The channel cannot be used any more; the session ends with this code."""


class _PipeTransport:
    """The child host process and its two pipes. Linux only: the broker asks for the system first."""

    def __init__(self, core_folder: str) -> None:
        self.pidfd, self._process, self._ended, self._aborted = None, None, False, False
        self._ending, self._pidfd_lock = threading.Lock(), threading.Lock()
        self._folder = tempfile.mkdtemp(prefix="recursion-plugin-host-")
        try:
            # An empty environment: the host needs none, and nothing of the daemon's own reaches plugin code.
            self._process = subprocess.Popen(
                [sys.executable, "-I", "-c", START_CODE, core_folder], stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0, cwd=self._folder, env={},
                close_fds=True, start_new_session=True)
            self._in, self._out = self._process.stdin.fileno(), self._process.stdout.fileno()
            os.set_blocking(self._in, False)
            os.set_blocking(self._out, False)
            with contextlib.suppress(AttributeError, OSError):  # without one: no hand-over, and killed at once
                self.pidfd = os.pidfd_open(self._process.pid)
        except BaseException:
            self.terminate(0)
            self.release()
            raise

    def _wait(self, fd: int, event: int, deadline: float) -> None:
        poller = select.poll()
        poller.register(fd, event)
        while not self._aborted:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            if poller.poll(math.ceil(min(left, _POLL_SLICE_S) * 1000)):
                return
        raise BrokenPipeError

    def write(self, data: bytes, deadline: float) -> None:
        pending = memoryview(data)
        while pending:
            self._wait(self._in, select.POLLOUT, deadline)
            with contextlib.suppress(BlockingIOError):
                pending = pending[os.write(self._in, pending):]

    def read(self, size: int, deadline: float) -> bytes:
        while True:
            self._wait(self._out, select.POLLIN, deadline)
            with contextlib.suppress(BlockingIOError):
                return os.read(self._out, size)

    def terminate(self, grace_s: float) -> None:
        """End the host and its process group; wait up to ``grace_s`` first for it to end by itself."""
        with self._ending:
            if self._process is not None and not self._ended:
                if self.pidfd is not None and grace_s > 0:
                    with contextlib.suppress(TimeoutError):
                        self._wait(self.pidfd, select.POLLIN, time.monotonic() + grace_s)
                with contextlib.suppress(ProcessLookupError):  # before the reap: the number is still its own
                    os.killpg(self._process.pid, signal.SIGKILL)
                self._process.wait()
                self._ended = True
        self._aborted = True  # a process that left the group can still hold the pipes: no reader waits for it

    def pin_pidfd(self) -> int | None:
        """A duplicate of the host's process descriptor, the caller's to close. None without one, or once released."""
        with self._pidfd_lock:
            return None if self.pidfd is None else os.dup(self.pidfd)

    def release(self) -> None:
        """Close what the daemon holds. Only once no thread reads or writes here; a pinned duplicate stays open."""
        with self._pidfd_lock:
            pidfd, self.pidfd = self.pidfd, None
            if pidfd is not None:
                os.close(pidfd)
        for stream in (self._process.stdin, self._process.stdout) if self._process is not None else ():
            stream.close()
        shutil.rmtree(self._folder, ignore_errors=True)


class _GrantedCore:
    """The core as one session reaches it: an effect outside the session's grant never arrives there."""

    def __init__(self, core, permissions: tuple, effect_permissions: Mapping) -> None:
        self._core, self._permissions, self._effects = core, permissions, effect_permissions

    def client_for(self, plugin_id: str) -> Callable[[bytes], bytes]:
        client = self._core.client_for(plugin_id)

        def call(request: bytes) -> bytes:
            code = self._refusal(request)
            return client(request) if code is None else canonical(
                {"protocol": PROTOCOL_VERSION, "ok": False, "refusal": {"code": code}})
        return call

    def _refusal(self, request: bytes) -> str | None:
        try:
            message = parse(request)
        except Refused as exc:
            return exc.code  # what the broker cannot read never reaches the core
        if type(message) is not dict or message.get("op") not in _EFFECT_OPS:
            return None
        try:
            needed = self._effects[message["args"]["effect"]["kind"].split(".", 1)[0]]
        except (KeyError, TypeError, AttributeError):
            return "effect_kind_unmapped"
        return None if needed in self._permissions else "permission_required"


def _endpoint(address: str, port: int) -> tuple:
    """One address and port in one spelling, so that a socket's peer compares with the admitted address."""
    ip = ipaddress.ip_address(address)
    return getattr(ip, "ipv4_mapped", None) or ip, port


class BrokerSession:
    """One plugin's host and channel, from ``open_session``. One load or call at a time; any thread may close it."""

    def __init__(self, broker: OutOfProcessPluginBroker, plugin_id: str, permissions: tuple, origin: str | None,
                 network: tuple, credentials: tuple) -> None:
        self._broker, self._policy = broker, broker.policy
        self._end = hc.DaemonEnd(plugin_id, None if broker.core is None else _GrantedCore(
            broker.core, permissions, self._policy.effect_permissions))
        self.plugin_id, self.permissions, self.origin = plugin_id, permissions, origin
        self.network_destinations, self.credential_refs = network, credentials
        self._ids, self._buffer = itertools.count(), bytearray()
        self._work, self._owner, self._close_lock = threading.Lock(), None, threading.Lock()
        self.wall, self.offers, self.closed, self._done = None, (), False, False
        self._broken = False  # the channel failed: the host is ended without a bye it would not read
        self._transport, self._admitted = None, set()

    def _write(self, frame: bytes, deadline: float, *, load: bool = False) -> None:
        limit = min(hc.frame_limit("daemon"), hc.MAX_LOAD_FRAME_BYTES if load else hc.MAX_FRAME_BYTES)
        if len(frame) - HEADER.size > limit:
            raise _Over("load_too_large" if load else "message_invalid", "frame_too_large")
        try:
            self._transport.write(frame, deadline)
        except TimeoutError:
            raise _Over(HOST_TIMEOUT, "the host did not read by the deadline") from None
        except (OSError, ValueError):
            raise _Over(HOST_ENDED, "the host's channel is closed") from None

    def _take(self, size: int, deadline: float) -> bytes:
        while len(self._buffer) < size:
            try:
                chunk = self._transport.read(_READ_CHUNK, deadline)
            except TimeoutError:
                raise _Over(HOST_TIMEOUT, "the host did not answer by the deadline") from None
            except (OSError, ValueError):
                chunk = b""
            if not chunk:
                raise _Over(HOST_ENDED, "the host's channel ended")
            self._buffer += chunk
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data

    def _receive(self, deadline: float) -> dict:
        (length,) = HEADER.unpack(self._take(HEADER.size, deadline))
        if not 0 < length <= hc.frame_limit("host"):
            raise _Over("message_invalid", "frame_too_large")
        return hc.decode(self._take(length, deadline), sender="host")

    def _answer(self, id_: int, deadline: float) -> BrokeredCallResult:
        while True:
            if time.monotonic() >= deadline:  # a host that keeps talking never runs into the transport's own wait
                raise _Over(HOST_TIMEOUT, "the host did not answer by the deadline")
            message = self._receive(deadline)
            kind = message.get("type")
            if kind in ("result", "refusal") and type(message.get("id")) is int and message["id"] == id_:
                hc.check_message(message, receiver="daemon")
                if kind == "result":
                    return BrokeredCallResult(True, message["value"])
                return BrokeredCallResult(False, None, message["code"], message["detail"])
            answer = self._end.receive(message)
            if self.closed or (kind == "bye" and answer is None):
                raise _Over(HOST_ENDED, "the session was closed" if self.closed else "the host said bye")
            if answer is not None:
                self._write(hc.encode(answer), deadline)

    def _enter(self) -> None:
        if self._owner == threading.get_ident():
            raise Refused("session_busy", "a load or call of this session is running on this thread")
        self._work.acquire()
        if self.closed:
            self._work.release()
            raise Refused("session_closed", self.plugin_id)
        self._owner = threading.get_ident()

    def _leave(self) -> None:
        self._owner = None
        self._work.release()
        if self.closed:
            self.close()

    def _exchange(self, build: Callable[[int], bytes], *, load: bool = False) -> BrokeredCallResult:
        self._enter()
        try:
            id_, deadline = next(self._ids), time.monotonic() + self._policy.call_timeout_s
            try:
                frame = build(id_)
            except (hc.ChannelRefusal, FrameError, TypeError, ValueError) as exc:  # nothing was sent: it goes on
                code, detail = getattr(exc, "code", "message_invalid"), getattr(exc, "detail", type(exc).__name__)
                return BrokeredCallResult(False, None, code, detail)
            self._write(frame, deadline, load=load)
            result = self._answer(id_, deadline)
            if load and result.ok:
                self.offers = self._offers(result.value)
            return result
        except BaseException as exc:
            self.closed = self._broken = True  # stopped part way: the next answer here could be this one's
            if isinstance(exc, (_Over, hc.ChannelRefusal)):
                return BrokeredCallResult(False, None, exc.code, exc.detail)
            raise
        finally:
            self._leave()

    @staticmethod
    def _offers(value: object) -> tuple:
        if type(value) is dict and set(value) == {"offers", "bind_core"} and type(value["bind_core"]) is str:
            offers = value["offers"]
            if type(offers) is list and all(type(name) is str and name in hc.CALL_NAMES for name in offers):
                return tuple(offers)
        raise _Over("message_invalid", "load: the host's answer is not in its form")

    def _start(self, factory: Callable[[str], object], core_folder: str) -> None:
        self._enter()
        try:
            deadline = time.monotonic() + self._policy.start_timeout_s
            self._transport = factory(core_folder)
            if self.closed:
                raise _Over("session_closed", self.plugin_id)
            hello = self._receive(deadline)
            if hello.get("type") != "hello" or self._end.receive(hello) is not None:
                raise _Over("message_invalid", "the host's first message is its hello")
            self.wall = hello.get("wall")
            missing = _wall_missing(self.wall, "")
            if missing:
                raise self._unproven(missing, min(deadline, time.monotonic() + _START_REFUSAL_S))
            message = {"type": "hello", "channel": hc.CHANNEL, "gil_check": self._policy.gil_check}
            self._write(hc.encode(hc.check_message(message, receiver="host")), deadline)
        except BaseException as exc:
            self.closed = self._broken = True
            if isinstance(exc, (_Over, hc.ChannelRefusal)):
                raise Refused(exc.code, exc.detail) from None
            if isinstance(exc, OSError):  # the child could not be started
                raise Refused(START_REFUSED, type(exc).__name__) from None
            raise
        finally:
            self._leave()

    def _unproven(self, missing: list, deadline: float) -> _Over:
        """A host that could not start has no record either; its own reason is the better one to give."""
        with contextlib.suppress(_Over, hc.ChannelRefusal):
            said = self._receive(deadline) if self.wall is None else {}
            if said.get("code") == START_REFUSED and hc.check_message(said, receiver="daemon"):
                return _Over(START_REFUSED, said["detail"])
        return _Over(WALL_UNPROVEN, _unproven_detail(self.wall, missing))

    def load(self, manifest: bytes, files: Mapping[str, bytes]) -> BrokeredCallResult:
        """Send the package the caller has already verified; its answer names the calls the plugin offers."""
        return self._exchange(lambda id_: self._end.load(self.plugin_id, manifest, files, id_=id_), load=True)

    def call(self, name: str, args: Mapping | None = None) -> BrokeredCallResult:
        """Call one function the loaded plugin offers."""
        def build(id_: int) -> bytes:
            message = {"type": "call", "id": id_, "name": name, "args": dict(args or {})}
            hc.check_call(hc.check_message(message, receiver="host"))
            if name not in self.offers:
                raise hc.ChannelRefusal("call_not_offered", name)
            return hc.encode(message)
        return self._exchange(build)

    def close(self, reason: str = "closed") -> None:
        """End the host and cut every socket handed to it. Returns once no load or call of this session runs.
        Idempotent. From inside a core request of this session it ends the host; the call around it does the rest."""
        self.closed = True
        if self._owner == threading.get_ident():
            if self._transport is not None:
                self._transport.terminate(0)
            return
        with self._close_lock:
            if self._done:
                return
            try:
                self._broker.handovers.cut_host(self.plugin_id)
            finally:
                self._shut(reason)
                self._done = True
                self._broker._forget(self)

    def _shut(self, reason: str) -> None:
        grace = 0.0
        if self._transport is not None and not self._broken and self._work.acquire(blocking=False):
            try:
                with contextlib.suppress(_Over, ValueError):  # the channel is gone or had its bye: ended without one
                    self._write(self._end.bye(reason[:200]), time.monotonic() + self._policy.stop_timeout_s)
                    grace = self._policy.stop_timeout_s
            finally:
                self._work.release()
        if self._transport is not None:
            self._transport.terminate(grace)
        with self._work:  # a start that was still making the transport has put it here by now
            if self._transport is not None:
                self._transport.terminate(0)
                self._transport.release()


class OutOfProcessPluginBroker:
    """Starts, bounds and ends plugin hosts, and answers each sensitive use a plugin asks for."""

    def __init__(self, policy: BrokerPolicy | None = None, *, core=None, gate=None,
                 wait: Callable[[str, str], None] | None = None, reserved: ReservedEffects | None = None,
                 core_folder: str = CORE_FOLDER, transport_factory: Callable[[str], object] | None = None) -> None:
        self.policy = BrokerPolicy() if policy is None else policy
        self.core, self._gate, self._wait, self._reserved = core, gate, wait, reserved
        self._core_folder, self._factory = core_folder, transport_factory
        self.handovers, self.first_uses = handover.HandoverTable(), confirmations.NetworkFirstUses()
        self._lock, self._sessions, self._stopped = threading.Lock(), {}, False

    def open_session(self, plugin_id: str, *, manifest_perms, install_grant, origin: str | None = None,
                     network_destinations=(), credential_refs=()) -> BrokerSession:
        """Start one plugin's host behind a proven wall, or ``Refused``. Nothing is loaded yet."""
        permissions = monotonic_grant_intersection(self.policy.worker_ceiling, manifest_perms, install_grant)
        network, credentials = _names("network", network_destinations), _names("credentials", credential_refs)
        if self._factory is None and not sys.platform.startswith("linux"):
            raise Refused(handover.PLATFORM_CODE, "a plugin host is walled in on Linux only; none is started here")
        session = BrokerSession(self, plugin_id, permissions, origin, network, credentials)
        with self._lock:
            if self._stopped:
                raise Refused("unavailable", "plugin_broker_stopped")
            if plugin_id in self._sessions:
                raise Refused("session_exists", plugin_id)
            if len(self._sessions) >= self.policy.max_sessions:
                raise Refused("session_limit", str(self.policy.max_sessions))
            self._sessions[plugin_id] = session
        session._start(self._factory or _PipeTransport, self._core_folder)
        return session

    def _forget(self, session: BrokerSession) -> None:
        with self._lock:
            if self._sessions.get(session.plugin_id) is session:
                del self._sessions[session.plugin_id]

    def _require(self, session: BrokerSession, permission: str) -> None:
        with self._lock:
            if self._sessions.get(session.plugin_id) is not session or session.closed:
                raise Refused("session_closed", session.plugin_id)
        if permission not in session.permissions:
            raise Refused("permission_required", permission)

    def _confirm(self, session: BrokerSession, handle: str, target: str, run_id: str, connection: str,
                 lifted: bool) -> str:
        answer = confirmations.decide(session.origin, handle, target, lifted=lifted, first_uses=self.first_uses,
                                      plugin_id=session.plugin_id)
        if answer != confirmations.GO and (self._gate is None or self._wait is None):
            raise Refused("approval_required", "no approval gate is configured for plugin uses")
        why = confirmations.confirm(
            self._gate, self._wait, origin=session.origin, handle=handle, target=target,
            plugin_id=session.plugin_id, run_id=run_id, connection=connection, lifted=lifted,
            first_uses=self.first_uses)
        self._require(session, handle)  # the person may have taken a while: the session can be gone by now
        return why

    def admit_network_use(self, session: BrokerSession, destination: str, addresses, *, run_id: str,
                          connection: str, lifted: bool = False) -> str:
        """The one address, of those a lookup of ``destination`` gave, the plugin may be connected to, or ``Refused``.
        Connect to the address answered, never to the name again: a second lookup can give another one."""
        self._require(session, "network")
        if self._reserved is None:
            raise Refused("reserved_effects_unconfigured")
        address = destinations.check_destination(
            destination, session.network_destinations, self._reserved, addresses,
            allow_private_addresses=self.policy.allow_private_addresses)
        self._confirm(session, "network", destination, run_id, connection, lifted)
        session._admitted.add(_endpoint(address, int(destination.partition(":")[2] or 443)))
        return address

    def admit_sensitive_handle(self, session: BrokerSession, handle: str, target: str, *, run_id: str,
                               connection: str, lifted: bool = False) -> str:
        """Why one ``credential`` or ``process`` use may go, or ``Refused``. Asked again on each use."""
        if handle not in ("credential", "process"):
            raise ValueError("handle is 'credential' or 'process'; a network use goes through admit_network_use")
        self._require(session, handle)
        if handle == "credential":
            if self._reserved is None:
                raise Refused("reserved_effects_unconfigured")
            if type(target) is not str or target not in session.credential_refs:
                raise Refused("credential_not_granted")
            if self._reserved.credential_reserved(target):
                raise Refused("credential_reserved")
        return self._confirm(session, handle, target, run_id, connection, lifted)

    def handover_socket(self, session: BrokerSession, channel: socket.socket, sock: socket.socket,
                        payload: bytes) -> handover.HandoverResult:
        """Hand ``sock``, whose peer ``admit_network_use`` answered, to the session's host. Every error closes it."""
        if not isinstance(sock, socket.socket):
            raise TypeError("channel and sock must be sockets")
        admitted, pidfd = False, None
        try:
            pidfd = session._transport.pin_pidfd()  # first: a close on another thread releases the transport's own
            self._require(session, "network")
            with contextlib.suppress(OSError, ValueError, TypeError, IndexError, AttributeError):
                peer = sock.getpeername()  # not connected, or not an internet socket: not admitted
                admitted = _endpoint(peer[0].partition("%")[0], peer[1]) in session._admitted
            if not admitted:
                raise Refused("destination_not_granted", "the socket's peer was not admitted for this session")
            if pidfd is None:
                raise Refused(handover.PLATFORM_CODE, handover.NOT_SHOWN)
            result = self.handovers.hand_over(session.plugin_id, channel, sock, payload, host_pidfd=pidfd)
        except BaseException:
            sock.close()
            raise
        finally:
            if pidfd is not None:
                os.close(pidfd)
        if session.closed and result.handle is not None:
            self.handovers.cut(session.plugin_id, result.handle)  # the session's own cut may have come before it
            raise Refused("session_closed", session.plugin_id)
        return result

    def stop(self) -> None:
        """End every session and cut every hand-over. Idempotent; no session opens afterwards."""
        with self._lock:
            self._stopped = True
            sessions = [self._sessions[name] for name in sorted(self._sessions)]
        errors = []
        for session in sessions:
            try:
                session.close("the broker stopped")
            except Exception as exc:  # noqa: BLE001 - the others are still ended; the first error is raised after
                errors.append(exc)
        if errors:
            raise errors[0]
