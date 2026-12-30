"""Dependency-injection ports of the user daemon (PR-W2.1b): a clock, a durable store, a wire and an effect sink.

``Daemon`` takes an optional ``ports=DaemonPorts(...)``. With no ports it runs exactly as before. With ports, its
monotonic clock is ``ports.clock.monotonic``. ``DaemonPortController`` binds the same ``DaemonPorts`` into a pure
control layer with no POSIX call, so a deterministic simulation runs the same on Linux, Windows and macOS.

What each port promises:

* ``ClockPort``: ``now_ns()`` integer nanoseconds and ``monotonic()`` float seconds, never decreasing.
* ``DurablePort``: ``append_intent`` and ``record_approval`` give contiguous ``seq`` values from 1. A retry with
  the identical body returns the first ``seq``; the same id with another body raises ``DurableConflict``.
  Every record is hash-chained; ``verify_chain()`` recomputes the chain and raises ``ChainBroken`` on a mismatch.
* ``WirePort``: framed bytes, at most ``MAX_PORT_FRAME_BYTES`` each (a larger frame raises ``FrameTooLarge``).
  Stop frames travel in a reserved lane that a saturated data lane cannot block, and are received first.
* ``EffectSinkPort``: ``dispatch`` runs an effect only with a durable approval for the current Stop epoch, at
  most once per ``effect_id``. After ``stop()`` every dispatch is refused with no side effect.

The adapters here open no socket, start no process, read no wall clock and never use the module ``random``.
``InMemoryDurablePort`` keeps its records in memory: it is the store's contract, not a crash-durable store.

Lock order (G9). Every port owns exactly one lock. ``GuardedEffectSinkPort`` holds its fence lock while it reads
approvals from its durable port, so the fence lock comes before the durable lock, never after. The durable, wire,
clock and generator locks are leaves: nothing is called out while one is held. A fault-injecting wrapper may hold
its own lock while it calls its inner port, so a wrapper's lock comes before its inner port's lock.
``DaemonPortController`` holds its own lock only to append to its event log, never across a port call.
The daemon's own lock is never taken here.
"""
from __future__ import annotations

import errno
import hashlib
import json
import re
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Protocol, runtime_checkable

MAX_PORT_FRAME_BYTES = 1 << 20
# A Stop frame starts with these bytes; a data frame is canonical JSON and so never starts with a NUL byte.
STOP_FRAME_PREFIX = b'\x00recursion-stop\x00'
STOP_LANE_CAPACITY = 64
DEFAULT_WIRE_CAPACITY = 1024
GENESIS = '0' * 64
NAME_MAX = 256
_MASK64 = (1 << 64) - 1
_ENCODER = json.JSONEncoder(sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)
# One JSON string, an unterminated one to the end; the same, but an unterminated one is group 1; one with no escape.
_JSON_STRING = re.compile(r'"[^"\\]*+(?:\\.[^"\\]*+)*+"?', re.DOTALL)
_JSON_CLOSED = re.compile(r'"[^"\\]*+(?:\\.[^"\\]*+)*+"|(".*)', re.DOTALL)
_JSON_PLAIN = re.compile(r'"[^"]*+"')


class PortError(RuntimeError):
    """A port or a value given to a port was refused. Nothing was recorded, sent or run."""


class ClockRewind(PortError):
    """A simulated clock was asked to move backwards."""


class DurableConflict(PortError):
    """An id is already recorded with another body. The first record stands."""


class ChainBroken(PortError):
    """A durable record does not match its hash chain."""


class FrameTooLarge(PortError):
    """A frame is longer than the wire's bound."""


class SimulatedCrash(PortError):
    """A crash injected by ``FaultInjectingDurablePort``, before or after the inner write."""


def _scan_items(items: Any, depth: int = 0) -> int:
    """The nesting depth after ``items``, read one by one; refused as soon as it exceeds 100."""
    quoted = escaped = False
    for char in items:
        if quoted:
            quoted, escaped = escaped or char != '"', not escaped and char == '\\'
        elif char in '[{':
            depth += 1
            if depth > 100:
                raise PortError('JSON nesting exceeds 100 containers')
        elif char in ']}':
            depth -= 1
        elif char == '"':
            quoted = True
    return depth


def _scan_text(text: str) -> None:
    """The same check of an exact ``str``, by bounded windows: cut the strings out, then count the brackets."""
    depth = end = 0
    while end < len(text):
        head, quote, window = text[end:end + 4096].partition('"')
        depth, end = _scan_plain(head, depth), min(end + 4096, len(text))
        window = _JSON_CLOSED.sub(r'\1', quote + window) if '\\' in window else _JSON_PLAIN.sub('', quote + window)
        window, quote, rest = window.partition('"')
        depth = _scan_plain(window, depth)
        if quote:  # the window ends inside a string: only now, with all before it in bounds, read to its end
            end = _JSON_STRING.match(text, end - len(rest) - 1).end()


def _scan_plain(text: str, depth: int) -> int:
    """``_scan_items`` of text with no string in it, counted by parts."""
    for start in range(0, len(text), 128):
        part = text[start:start + 128]
        peak = depth + part.count('[') + part.count('{')  # past 100, the bound may be crossed inside this part
        depth = _scan_items(part, depth) if peak > 100 else peak - part.count(']') - part.count('}')
    return depth


def _bounded_json(text: str) -> Any:
    """Reject nesting beyond 100 containers before invoking the JSON decoder."""
    if type(text) is not str:  # a subclass may answer any str method in its own way
        _scan_items(text)
    elif len(text) > 100:  # 100 openings or fewer cannot nest deeper
        opens = 0
        for start in range(0, len(text), 8192):
            opens += text.count('[', start, start + 8192) + text.count('{', start, start + 8192)
            if opens > 100:
                _scan_text(text)
                break
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise PortError(f'not JSON ({type(exc).__name__})') from None


def _result_copy(value: Any, depth: int = 0) -> Any:
    """Copy supported result values, preserving tuples and isolating every mutable container."""
    if depth > 100:
        raise PortError('result nesting exceeds 100 containers')
    if type(value) in (type(None), bool, int, float, str):
        return value
    if type(value) is dict:
        if any(type(key) is not str for key in value):
            raise PortError('result keys must be strings')
        return {key: _result_copy(item, depth + 1) for key, item in value.items()}
    if type(value) in (list, tuple):
        return type(value)(_result_copy(item, depth + 1) for item in value)
    raise PortError('unsupported result type')


def canonical(value: Any) -> str:
    """``value`` as canonical ASCII JSON; refused when JSON would not give the same value back."""
    try:
        text = _ENCODER.encode(value)
    except (TypeError, ValueError, RecursionError) as exc:
        raise PortError(f'not canonical JSON ({type(exc).__name__})') from None
    if _bounded_json(text) != value:
        raise PortError('not canonical JSON (a key or a value would change on the way back)')
    return text


def _name(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value or len(value) > NAME_MAX:
        raise PortError(f'{what} must be a non-empty str of at most {NAME_MAX} characters')
    return value


def _count(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PortError(f'{what} must be a non-negative int')
    return value


def _positive(value: Any, what: str) -> int:
    if _count(value, what) == 0:
        raise PortError(f'{what} must be a positive int')
    return value


def _payload(value: Any) -> dict:
    if not isinstance(value, dict):
        raise PortError('payload must be a dict')
    return json.loads(canonical(value))


def _threshold(rate: Any, what: str) -> int:
    """A probability in [0, 1] as an integer threshold on 32 random bits: no float is compared per draw."""
    if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not 0 <= rate <= 1:
        raise PortError(f'{what} must be a probability between 0 and 1')
    return int(rate * (1 << 32))


@runtime_checkable
class ClockPort(Protocol):
    def now_ns(self) -> int: ...
    def monotonic(self) -> float: ...


@runtime_checkable
class DurablePort(Protocol):
    def append_intent(self, intent_id: str, kind: str, payload: dict) -> int: ...
    def record_approval(self, effect_id: str, stop_epoch: int, approved: bool) -> int: ...
    def durable_seq(self) -> int: ...
    def snapshot_state(self) -> dict: ...
    def verify_chain(self) -> int: ...


@runtime_checkable
class WirePort(Protocol):
    @property
    def closed(self) -> bool: ...
    def send(self, frame: bytes) -> bool: ...
    def recv(self) -> bytes | None: ...
    def is_stop_frame(self, frame: bytes) -> bool: ...


@runtime_checkable
class EffectSinkPort(Protocol):
    @property
    def stop_epoch(self) -> int: ...
    def dispatch(self, effect_id: str, stop_epoch: int, payload: dict) -> dict: ...
    def stop(self) -> int: ...


@dataclass(frozen=True, slots=True)
class DaemonPorts:
    """The four ports a daemon or a simulation runs on. Check a bundle with ``validate_ports``."""
    clock: ClockPort
    durable: DurablePort
    wire: WirePort
    sink: EffectSinkPort


# (field, protocol, methods that must be callable)
_PORT_MEMBERS = (
    ('clock', ClockPort, ('now_ns', 'monotonic')),
    ('durable', DurablePort, ('append_intent', 'record_approval', 'durable_seq', 'snapshot_state', 'verify_chain')),
    ('wire', WirePort, ('send', 'recv', 'is_stop_frame')),
    ('sink', EffectSinkPort, ('dispatch', 'stop')),
)


def validate_ports(ports: Any) -> DaemonPorts:
    """Return ``ports`` when it is a complete ``DaemonPorts``; raise ``PortError`` otherwise (fail closed)."""
    if not isinstance(ports, DaemonPorts):
        raise PortError(f'ports must be a DaemonPorts, not {type(ports).__name__}')
    for field, protocol, methods in _PORT_MEMBERS:
        member = getattr(ports, field, None)
        if member is None:
            raise PortError(f'ports.{field} is None')
        if isinstance(member, type) or not isinstance(member, protocol):
            raise PortError(f'ports.{field} ({type(member).__name__}) is not a {protocol.__name__}')
        for method in methods:
            if not callable(getattr(member, method, None)):
                raise PortError(f'ports.{field}.{method} is not callable')
    if not isinstance(ports.wire.closed, bool):
        raise PortError('ports.wire.closed must be a bool')
    epoch = ports.sink.stop_epoch
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise PortError('ports.sink.stop_epoch must be a non-negative int')
    bound = getattr(ports.sink, 'durable', None)
    if bound is not None and bound is not ports.durable:
        raise PortError('ports.sink reads its approvals from another durable port than ports.durable')
    return ports


class SeededRng:
    """SplitMix64 with its own state: the same seed gives the same draws on every interpreter and platform.

    Never reads the module ``random``, ``PYTHONHASHSEED`` or a clock.
    """

    def __init__(self, seed: int):
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise PortError('seed must be an int')
        self._state = seed & _MASK64
        self._lock = threading.Lock()

    def next_u64(self) -> int:
        with self._lock:
            self._state = (self._state + 0x9E3779B97F4A7C15) & _MASK64
            z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK64
        return z ^ (z >> 31)

    def below(self, bound: int) -> int: return self.next_u64() % _positive(bound, 'bound')

    def chance(self, threshold: int) -> bool:
        """True with probability ``threshold / 2**32``. Always draws, so the stream never depends on the rate."""
        return (self.next_u64() >> 32) < threshold


class SystemClockPort:
    """The host's monotonic clock: ``time.monotonic_ns()`` and ``time.monotonic()``. Stateless, so thread-safe."""
    __slots__ = ()

    def now_ns(self) -> int: return time.monotonic_ns()
    def monotonic(self) -> float: return time.monotonic()


class SimClockPort:
    """A simulated clock in integer nanoseconds. It moves only when told, and never backwards."""

    def __init__(self, start_ns: int = 0):
        self._ns = _count(start_ns, 'start_ns')
        self._lock = threading.Lock()

    def now_ns(self) -> int:
        with self._lock:
            return self._ns

    def monotonic(self) -> float: return self.now_ns() / 1e9

    def advance(self, delta_ns: int) -> int:
        if isinstance(delta_ns, bool) or not isinstance(delta_ns, int):
            raise PortError('delta_ns must be an int number of nanoseconds')
        if delta_ns < 0:
            raise ClockRewind(f'the simulated clock never runs backwards (advance by {delta_ns} ns)')
        with self._lock:
            self._ns += delta_ns
            return self._ns

    def set_ns(self, target_ns: int) -> int:
        _count(target_ns, 'target_ns')
        with self._lock:
            if target_ns < self._ns:
                raise ClockRewind(f'the simulated clock never runs backwards ({self._ns} -> {target_ns} ns)')
            self._ns = target_ns
            return self._ns


def _record_hash(record: dict) -> str:
    fields = {key: record[key] for key in ('seq', 'type', 'key', 'body', 'prev')}
    return hashlib.sha256(canonical(fields).encode('ascii')).hexdigest()


class InMemoryDurablePort:
    """An append-only, hash-chained record of intents and approvals, guarded by one lock.

    The contract of a durable port, kept in memory: a lightweight adapter and a deterministic simulation target.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._records: list[dict] = []
        self._intents: dict[str, tuple[int, str, str]] = {}  # intent_id -> (seq, kind, canonical payload)
        self._approvals: dict[str, tuple[int, int, bool]] = {}  # effect_id -> (seq, stop_epoch, approved)

    def append_intent(self, intent_id: str, kind: str, payload: dict) -> int:
        _name(intent_id, 'intent_id')
        _name(kind, 'kind')
        body = canonical(_payload(payload))
        with self._lock:
            existing = self._intents.get(intent_id)
            if existing is not None:
                if existing[1:] != (kind, body):
                    raise DurableConflict(f'intent {intent_id!r} is already recorded with another body')
                return existing[0]
            seq = self._append('intent', intent_id, canonical({'kind': kind, 'payload': json.loads(body)}))
            self._intents[intent_id] = (seq, kind, body)
            return seq

    def record_approval(self, effect_id: str, stop_epoch: int, approved: bool) -> int:
        _name(effect_id, 'effect_id')
        _count(stop_epoch, 'stop_epoch')
        if not isinstance(approved, bool):
            raise PortError('approved must be a bool')
        with self._lock:
            existing = self._approvals.get(effect_id)
            if existing is not None:
                if existing[1:] != (stop_epoch, approved):
                    raise DurableConflict(f'the approval of {effect_id!r} is already recorded with another verdict')
                return existing[0]
            seq = self._append('approval', effect_id, canonical({'approved': approved, 'stop_epoch': stop_epoch}))
            self._approvals[effect_id] = (seq, stop_epoch, approved)
            return seq

    def _append(self, kind: str, key: str, body: str) -> int:
        """Append one chained record. The caller holds the lock."""
        seq = len(self._records) + 1
        record = {'seq': seq, 'type': kind, 'key': key, 'body': body,
                  'prev': self._records[-1]['hash'] if self._records else GENESIS}
        record['hash'] = _record_hash(record)
        self._records.append(record)
        return seq

    def durable_seq(self) -> int:
        with self._lock:
            return len(self._records)

    def get_approval(self, effect_id: str) -> dict | None:
        """Targeted O(1) approval lookup for one ``effect_id``; returns a fresh dict or None."""
        _name(effect_id, 'effect_id')
        with self._lock:
            row = self._approvals.get(effect_id)
            if row is None:
                return None
            seq, epoch, approved = row
            return {'seq': seq, 'stop_epoch': epoch, 'approved': approved}

    def snapshot_state(self) -> dict:
        """A copy of what is recorded; changing it changes nothing here."""
        with self._lock:
            return {
                'seq': len(self._records),
                'head': self._records[-1]['hash'] if self._records else GENESIS,
                'intents': {key: {'seq': seq, 'kind': kind, 'payload': json.loads(body)}
                            for key, (seq, kind, body) in self._intents.items()},
                'approvals': {key: {'seq': seq, 'stop_epoch': epoch, 'approved': approved}
                              for key, (seq, epoch, approved) in self._approvals.items()},
            }

    def verify_chain(self) -> int:
        """Recompute every record's link and hash; return the number of records, or raise ``ChainBroken``."""
        with self._lock:
            if type(self._records) is not list:
                raise ChainBroken('invalid record collection')
            records = list(self._records)
            try:
                prev = GENESIS
                intents, approvals = {}, {}
                for index, record in enumerate(records, 1):
                    if not isinstance(record, dict) or set(record) != {'seq', 'type', 'key', 'body', 'prev', 'hash'}:
                        raise ChainBroken('invalid record structure')
                    if type(record['seq']) is not int or record['seq'] != index or record['prev'] != prev:
                        raise ChainBroken('invalid record sequence or link')
                    if any(type(record[key]) is not str for key in ('type', 'key', 'body', 'prev', 'hash')):
                        raise ChainBroken('invalid record field type')
                    key = _name(record['key'], 'record key')
                    body = _bounded_json(record['body'])
                    if not isinstance(body, dict) or canonical(body) != record['body']:
                        raise ChainBroken('invalid record body')
                    if record['hash'] != _record_hash(record):
                        raise ChainBroken('invalid record hash')
                    if record['type'] == 'intent':
                        if set(body) != {'kind', 'payload'} or key in intents:
                            raise ChainBroken('invalid intent structure')
                        intents[key] = (index, _name(body['kind'], 'kind'), canonical(_payload(body['payload'])))
                    elif record['type'] == 'approval':
                        if set(body) != {'stop_epoch', 'approved'} or key in approvals:
                            raise ChainBroken('invalid approval structure')
                        if type(body['approved']) is not bool:
                            raise ChainBroken('invalid approval verdict')
                        approvals[key] = (index, _count(body['stop_epoch'], 'stop_epoch'), body['approved'])
                    else:
                        raise ChainBroken('unknown record type')
                    prev = record['hash']
                if (intents != self._intents or approvals != self._approvals
                        or _ENCODER.encode((intents, approvals)) != _ENCODER.encode((self._intents, self._approvals))):
                    raise ChainBroken('record projections disagree')
            except (PortError, KeyError, TypeError, ValueError, RecursionError) as exc:
                raise ChainBroken(f'invalid durable chain ({type(exc).__name__})') from None
            return len(records)


def make_stop_frame(stop_epoch: int) -> bytes:
    """The Stop frame for ``stop_epoch``: the reserved prefix, then canonical JSON."""
    return STOP_FRAME_PREFIX + canonical({'stop_epoch': _count(stop_epoch, 'stop_epoch')}).encode('ascii')


def encode_effect_frame(effect_id: str, stop_epoch: int, payload: dict) -> bytes:
    """A data frame asking for one effect at the Stop epoch the sender saw."""
    message = {'effect_id': _name(effect_id, 'effect_id'), 'stop_epoch': _count(stop_epoch, 'stop_epoch'),
               'payload': _payload(payload)}
    return canonical(message).encode('ascii')


def decode_effect_frame(frame: bytes) -> dict:
    """The message of a data frame; ``PortError`` for anything that is not exactly one."""
    try:
        message = _bounded_json(frame.decode('ascii'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise PortError('a data frame is not ASCII JSON') from None
    if not isinstance(message, dict) or set(message) != {'effect_id', 'stop_epoch', 'payload'}:
        raise PortError('a data frame must hold exactly effect_id, stop_epoch and payload')
    _name(message['effect_id'], 'effect_id')
    _count(message['stop_epoch'], 'stop_epoch')
    _payload(message['payload'])
    return message


class LoopbackQueueWirePort:
    """A bounded in-memory framed wire with a reserved Stop lane. No socket, no thread, no file.

    ``send`` answers False when the frame's lane is full or the wire is closed. A Stop frame goes to its own lane,
    so a saturated data lane never blocks it, and ``recv`` hands out every queued Stop frame first.
    """

    def __init__(self, capacity: int = DEFAULT_WIRE_CAPACITY, *, stop_capacity: int = STOP_LANE_CAPACITY,
                 max_frame: int = MAX_PORT_FRAME_BYTES):
        self._capacity, self._stop_capacity = _positive(capacity, 'capacity'), _positive(stop_capacity, 'stop_capacity')
        if _positive(max_frame, 'max_frame') > MAX_PORT_FRAME_BYTES:
            raise PortError(f'max_frame may not exceed MAX_PORT_FRAME_BYTES ({MAX_PORT_FRAME_BYTES})')
        self._max_frame = max_frame
        self._lock = threading.Lock()
        self._lane: deque[bytes] = deque()
        self._stop_lane: deque[bytes] = deque()
        self._closed = False

    @property
    def max_frame(self) -> int: return self._max_frame

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    def close(self) -> None:
        with self._lock:
            self._closed = True

    def is_stop_frame(self, frame: bytes) -> bool:
        return isinstance(frame, bytes) and frame.startswith(STOP_FRAME_PREFIX)

    def send(self, frame: bytes) -> bool:
        if not isinstance(frame, bytes):
            raise PortError('a frame must be bytes')
        if len(frame) > self._max_frame:
            raise FrameTooLarge(f'a frame of {len(frame)} bytes is over the bound of {self._max_frame}')
        stop = self.is_stop_frame(frame)
        with self._lock:
            if self._closed:
                return False
            lane = self._stop_lane if stop else self._lane
            limit = self._stop_capacity if lane is self._stop_lane else self._capacity
            if len(lane) >= limit:
                return False
            lane.append(frame)
            return True

    def recv(self) -> bytes | None:
        with self._lock:
            lane = self._stop_lane or self._lane  # Stop frames first
            return lane.popleft() if lane else None

    def pending(self) -> tuple[int, int]:
        """(queued Stop frames, queued data frames)."""
        with self._lock:
            return len(self._stop_lane), len(self._lane)


def _frame_tag(frame: bytes) -> str: return hashlib.sha256(frame).hexdigest()[:16]


class FaultInjectingWirePort:
    """A wire wrapper that drops, duplicates, reorders and partitions data frames from a seeded generator.

    Stop frames pass straight to the inner wire's reserved lane: faults are injected on the data lane only.
    While partitioned, every data frame is dropped. Same seed, same calls: the same faults and the same log.
    """

    def __init__(self, inner: WirePort, *, seed: int, drop: float = 0.0, dup: float = 0.0, reorder: float = 0.0,
                 partition: float = 0.0, heal: float = 0.0):
        if isinstance(inner, type) or not isinstance(inner, WirePort):
            raise PortError('inner must be a WirePort')
        self._inner, self._rng = inner, SeededRng(seed)
        self._drop, self._dup = _threshold(drop, 'drop'), _threshold(dup, 'dup')
        self._reorder = _threshold(reorder, 'reorder')
        self._partition, self._heal = _threshold(partition, 'partition'), _threshold(heal, 'heal')
        self._lock = threading.Lock()
        self._partitioned = False
        self._held: bytes | None = None
        self._events: list[list[str]] = []
        self.counts = {'drop': 0, 'dup': 0, 'reorder': 0, 'partition': 0, 'heal': 0, 'partition_drop': 0}

    def _note(self, kind: str, frame: bytes) -> None:
        """Count and log one fault. The caller holds the lock."""
        self.counts[kind] += 1
        self._events.append([kind, _frame_tag(frame)])

    @property
    def max_frame(self) -> int:
        inner_bound = getattr(self._inner, 'max_frame', None)
        if isinstance(inner_bound, int) and not isinstance(inner_bound, bool) and 0 < inner_bound <= MAX_PORT_FRAME_BYTES:
            return inner_bound
        return MAX_PORT_FRAME_BYTES

    @property
    def closed(self) -> bool: return self._inner.closed

    def is_stop_frame(self, frame: bytes) -> bool: return self._inner.is_stop_frame(frame)

    def send(self, frame: bytes) -> bool:
        if not isinstance(frame, bytes):
            raise PortError('a frame must be bytes')
        bound = self.max_frame
        if len(frame) > bound:
            raise FrameTooLarge(f'a frame of {len(frame)} bytes is over the bound of {bound}')
        with self._lock:
            if self._inner.closed:
                self._held = None
                return False
            if self._inner.is_stop_frame(frame):
                return self._inner.send(frame)
            if self._partitioned:
                if self._rng.chance(self._heal):
                    self._partitioned = False
                    self._note('heal', frame)
            elif self._rng.chance(self._partition):
                self._partitioned = True
                self._note('partition', frame)
            if self._partitioned:  # a partitioned link carries no data frame
                self._note('partition_drop', frame)
                return False
            if self._rng.chance(self._drop):
                self._note('drop', frame)
                return False
            if self._rng.chance(self._reorder) and self._held is None:
                self._held = frame
                self._note('reorder', frame)
                return True
            sent = self._inner.send(frame)
            if self._rng.chance(self._dup) and sent:
                self._note('dup', frame)
                self._inner.send(frame)
            self._release_held()
            return sent

    def _release_held(self) -> None:
        """Send a frame held back for reordering, now behind a later one. The caller holds the lock."""
        if self._inner.closed:
            self._held = None
        elif not self._partitioned and self._held is not None:
            held = self._held
            try:
                if self._inner.send(held):
                    self._held = None
            except FrameTooLarge:
                self._held = None
                raise

    def recv(self) -> bytes | None:
        with self._lock:
            if self._inner.closed:
                self._held = None
            frame = self._inner.recv()
            if frame is None and self._held is not None:
                self._release_held()
                frame = self._inner.recv()
            return frame

    def events(self) -> list[list[str]]:
        with self._lock:
            return [list(event) for event in self._events]


class FaultInjectingDurablePort:
    """A durable wrapper that injects seeded ``crash`` and ``ENOSPC`` faults on writes. Reads never fault.

    ENOSPC raises ``OSError(errno.ENOSPC)`` before the write. A crash raises ``SimulatedCrash`` either before the
    inner write or after it (a lost acknowledgement), so a retry must be idempotent.
    """

    def __init__(self, inner: DurablePort, *, seed: int, crash: float = 0.0, enospc: float = 0.0):
        if isinstance(inner, type) or not isinstance(inner, DurablePort):
            raise PortError('inner must be a DurablePort')
        self._inner, self._rng = inner, SeededRng(seed)
        self._crash, self._enospc = _threshold(crash, 'crash'), _threshold(enospc, 'enospc')
        self._lock = threading.Lock()
        self._events: list[list[str]] = []
        self.counts = {'enospc': 0, 'crash_before': 0, 'crash_after': 0}

    def _fault(self, op: str, key: str) -> str | None:
        with self._lock:
            if self._rng.chance(self._enospc):
                self.counts['enospc'] += 1
                self._events.append(['enospc', op, key])
                raise OSError(errno.ENOSPC, 'No space left on device (injected)')
            if self._rng.chance(self._crash):
                when = 'after' if self._rng.next_u64() & 1 else 'before'
                self.counts['crash_' + when] += 1
                self._events.append(['crash_' + when, op, key])
                return when
            return None

    def append_intent(self, intent_id: str, kind: str, payload: dict) -> int:
        when = self._fault('intent', intent_id)
        if when == 'before':
            raise SimulatedCrash(f'injected crash before the intent {intent_id!r} was written')
        seq = self._inner.append_intent(intent_id, kind, payload)
        if when == 'after':
            raise SimulatedCrash(f'injected crash after the intent {intent_id!r} was written')
        return seq

    def record_approval(self, effect_id: str, stop_epoch: int, approved: bool) -> int:
        when = self._fault('approval', effect_id)
        if when == 'before':
            raise SimulatedCrash(f'injected crash before the approval of {effect_id!r} was written')
        seq = self._inner.record_approval(effect_id, stop_epoch, approved)
        if when == 'after':
            raise SimulatedCrash(f'injected crash after the approval of {effect_id!r} was written')
        return seq

    def durable_seq(self) -> int: return self._inner.durable_seq()

    def get_approval(self, effect_id: str) -> dict | None:
        _name(effect_id, 'effect_id')
        lookup = getattr(self._inner, 'get_approval', None)
        if callable(lookup):
            return lookup(effect_id)
        return self._inner.snapshot_state()['approvals'].get(effect_id)

    def snapshot_state(self) -> dict: return self._inner.snapshot_state()
    def verify_chain(self) -> int: return self._inner.verify_chain()

    def events(self) -> list[list[str]]:
        with self._lock:
            return [list(event) for event in self._events]


def _refused(reason: str, effect_id: str, stop_epoch: int) -> dict:
    return {'status': 'refused', 'reason': reason, 'effect_id': effect_id, 'stop_epoch': stop_epoch}


class GuardedEffectSinkPort:
    """Runs an effect handler behind a Stop fence, a durable approval and an execution-uniqueness set.

    One lock (the fence) covers the whole decision and the handler call, so:

    * the Stop check and the execution commit happen under the same lock: an effect that passed the fence
      finishes before ``stop()`` returns, and none starts after it;
    * an effect runs only with an approval recorded on the durable port, approved, for the current Stop epoch,
      and only when the caller's ``stop_epoch`` is the current one (a stale epoch is refused);
    * an ``effect_id`` runs at most once, across retries and threads. A handler that raised is not run again;
    * ``stop()`` advances the epoch once and latches: every later dispatch is refused, with no side effect.

    The handler runs under the fence and must not call this sink (that is refused, never a deadlock).
    """

    def __init__(self, durable: DurablePort, handler: Callable[[str, dict], Any], *, stop_epoch: int = 0):
        if isinstance(durable, type) or not isinstance(durable, DurablePort):
            raise PortError('durable must be a DurablePort')
        if not callable(handler):
            raise PortError('handler must be callable')
        self._durable, self._handler = durable, handler
        self._stop_epoch = _count(stop_epoch, 'stop_epoch')
        self._stopped = False
        self._lock = threading.Lock()
        self._executed: dict[str, dict] = {}
        self._handler_thread: int | None = None

    @property
    def durable(self) -> DurablePort: return self._durable

    @property
    def stop_epoch(self) -> int:
        self._not_reentrant('stop_epoch')
        with self._lock:
            return self._stop_epoch

    @property
    def stopped(self) -> bool:
        self._not_reentrant('stopped')
        with self._lock:
            return self._stopped

    def _not_reentrant(self, what: str) -> None:
        # Only this thread ever writes its own id here, so the unlocked read is exact for this thread.
        if self._handler_thread == threading.get_ident():
            raise PortError(f'an effect handler called {what} on its own sink; nothing was done')

    def stop(self) -> int:
        self._not_reentrant('stop')
        with self._lock:
            if not self._stopped:
                self._stopped = True
                self._stop_epoch += 1
            return self._stop_epoch

    def dispatch(self, effect_id: str, stop_epoch: int, payload: dict) -> dict:
        _name(effect_id, 'effect_id')
        _count(stop_epoch, 'stop_epoch')
        body = _payload(payload)
        self._not_reentrant('dispatch')
        with self._lock:
            current = self._stop_epoch
            if self._stopped:
                return _refused('stopped', effect_id, current)
            if stop_epoch != current:
                return _refused('stale_epoch', effect_id, current)
            if effect_id in self._executed:
                return {'status': 'deduped', 'effect_id': effect_id, 'stop_epoch': current,
                        'result': _result_copy(self._executed[effect_id]['result'])}
            lookup = getattr(self._durable, 'get_approval', None)
            approval = (lookup(effect_id) if callable(lookup) else self._durable.snapshot_state()['approvals'].get(effect_id)) or {}
            if not approval or approval.get('approved') is not True:
                return _refused('unapproved' if not approval else 'denied', effect_id, current)
            if approval.get('stop_epoch') != current:
                return _refused('approval_epoch', effect_id, current)
            self._executed[effect_id] = {'status': 'in_flight', 'result': None}
            self._handler_thread = threading.get_ident()
            try:
                outcome = {'status': 'executed', 'result': _result_copy(self._handler(effect_id, body))}
            except Exception as exc:
                outcome = {'status': 'failed', 'result': {'error': type(exc).__name__}}
            finally:
                self._handler_thread = None
            self._executed[effect_id] = outcome
            return {'status': outcome['status'], 'effect_id': effect_id, 'stop_epoch': current,
                    'result': _result_copy(outcome['result'])}

    def executions(self) -> int:
        """How many effects were run (or are running): each counted once."""
        self._not_reentrant('executions')
        with self._lock:
            return len(self._executed)


def _record_only(effect_id: str, payload: dict) -> None:
    """The default handler: the effect is recorded as run and nothing else happens."""


def default_ports(*, handler: Callable[[str, dict], Any] | None = None,
                  capacity: int = DEFAULT_WIRE_CAPACITY) -> DaemonPorts:
    """The production adapters: the host clock, an in-memory durable port, a loopback wire and a guarded sink."""
    durable = InMemoryDurablePort()
    return validate_ports(DaemonPorts(SystemClockPort(), durable, LoopbackQueueWirePort(capacity),
                                      GuardedEffectSinkPort(durable, _record_only if handler is None else handler)))


class DaemonPortController:
    """A pure control layer over one ``DaemonPorts``: no POSIX call, so it runs the same on every OS.

    ``request`` puts an effect on the wire with the Stop epoch seen now; ``pump`` takes frames off the wire and
    hands them to the sink; a Stop frame stops the sink. Every step is logged with the port clock's time.
    """

    def __init__(self, ports: DaemonPorts):
        self._ports = validate_ports(ports)
        self._lock = threading.Lock()
        self._events: list[dict] = []

    @property
    def ports(self) -> DaemonPorts: return self._ports

    def _log(self, event: str, **fields: Any) -> None:
        entry = {'t': self._ports.clock.now_ns(), 'event': event, **fields}
        with self._lock:
            self._events.append(entry)

    def submit(self, intent_id: str, kind: str, payload: dict) -> int:
        seq = self._ports.durable.append_intent(intent_id, kind, payload)
        self._log('intent', intent_id=intent_id, seq=seq)
        return seq

    def approve(self, effect_id: str, approved: bool = True) -> int:
        epoch = self._ports.sink.stop_epoch
        seq = self._ports.durable.record_approval(effect_id, epoch, approved)
        self._log('approval', effect_id=effect_id, approved=approved, stop_epoch=epoch, seq=seq)
        return seq

    def request(self, effect_id: str, payload: dict) -> bool:
        frame = encode_effect_frame(effect_id, self._ports.sink.stop_epoch, payload)
        sent = self._ports.wire.send(frame)
        self._log('request', effect_id=effect_id, frame=_frame_tag(frame), sent=sent)
        return sent

    def stop(self) -> int:
        epoch = self._ports.sink.stop()
        sent = self._ports.wire.send(make_stop_frame(epoch))
        self._log('stop', stop_epoch=epoch, sent=sent)
        return epoch

    def pump(self, limit: int = DEFAULT_WIRE_CAPACITY) -> list[dict]:
        outcomes = []
        for _ in range(_positive(limit, 'limit')):
            frame = self._ports.wire.recv()
            if frame is None:
                break
            if self._ports.wire.is_stop_frame(frame):
                epoch = self._ports.sink.stop()
                self._log('stop_frame', frame=_frame_tag(frame), stop_epoch=epoch)
                outcomes.append({'status': 'stopped', 'stop_epoch': epoch})
                continue
            try:
                message = decode_effect_frame(frame)
            except PortError:
                self._log('bad_frame', frame=_frame_tag(frame))
                outcomes.append({'status': 'refused', 'reason': 'bad_frame'})
                continue
            outcome = self._ports.sink.dispatch(message['effect_id'], message['stop_epoch'], message['payload'])
            self._log('dispatch', frame=_frame_tag(frame), effect_id=message['effect_id'],
                      status=outcome['status'], reason=outcome.get('reason'))
            outcomes.append(outcome)
        return outcomes

    def events(self) -> list[dict]:
        with self._lock:
            return [dict(entry) for entry in self._events]

    def digest(self) -> str:
        """SHA-256 of the canonical event log."""
        return hashlib.sha256(canonical(self.events()).encode('ascii')).hexdigest()


__all__ = [
    'ChainBroken', 'ClockPort', 'ClockRewind', 'DaemonPortController', 'DaemonPorts', 'DurableConflict',
    'DurablePort', 'EffectSinkPort', 'FaultInjectingDurablePort', 'FaultInjectingWirePort', 'FrameTooLarge',
    'GuardedEffectSinkPort', 'InMemoryDurablePort', 'LoopbackQueueWirePort', 'MAX_PORT_FRAME_BYTES', 'PortError',
    'STOP_FRAME_PREFIX', 'SeededRng', 'SimClockPort', 'SimulatedCrash', 'SystemClockPort', 'WirePort',
    'canonical', 'decode_effect_frame', 'default_ports', 'encode_effect_frame', 'make_stop_frame',
    'validate_ports',
]
