"""A 120 Hz frame budget for the full-screen TUI (CSL-238, W1.2, candidate). Opt-in: ``frame_hz=120``.

One presentation slot is ``SLOT_NS_120HZ`` nanoseconds (1e9 / 120, rounded down). ``FrameScheduler`` hands
out a fixed number of work units ("ops") per slot to five fixed-priority FIFO lanes, served strictly in the
order of ``LANES``: ``input_echo``, ``stop_approve``, ``viewport``, ``prefetch``, ``housekeeping``. A lane is
served only when every lane before it is empty.

Each slice of a piece of work is given ``min(remaining, quantum, unspent_ops, time_left_ops)``: what the
work still needs, the per-slice quantum, what is left of this frame's op budget and (when a cost per op is
given) how many ops still fit before the slot's deadline by the clock. Work that is not finished is put back
at the HEAD of its lane with its offset kept, so it continues where it stopped, before anything queued
behind it.

Stop is an epoch fence. ``stop()`` retires the active epoch: queued work of that epoch is dropped, every
later offer naming it is refused for good, and ``resume()`` always opens a new epoch, never the stopped one.
The next presentation after a stop is a full repaint (``take_full_repaint``).

Token updates for the viewport coalesce: however many arrive before a frame, the frame runs one viewport
patch. The counters (slots elapsed, late completions, skipped slots, ops per frame, tokens, patches,
coalesced tokens, refused offers) are what ``frame_oracle`` reads from a ``hz120.frames.v1`` sidecar.

Pure standard library; no I/O. The clock is injected (``VirtualClock`` in tests), in nanoseconds.
"""

from __future__ import annotations

import collections
import sys
import threading
import time
from collections.abc import Callable, Iterator

SLOT_NS_120HZ = 8_333_333  # one 120 Hz slot in nanoseconds (a 60 Hz slot would be 16_666_667)
FRAME_HZ = 120
DEFAULT_BUDGET_OPS = 2048  # ops per frame when no cost per op is given
DEFAULT_QUANTUM = 256  # the largest slice one share gives

INPUT_ECHO = "input_echo"
STOP_CONFIRM = "stop_approve"
VIEWPORT = "viewport"
PREFETCH = "prefetch"
HOUSEKEEPING = "housekeeping"
LANES = (INPUT_ECHO, STOP_CONFIRM, VIEWPORT, PREFETCH, HOUSEKEEPING)  # strict priority, first served first

Run = Callable[[int, int], None]  # run(offset, count): do ``count`` ops starting at ``offset``


def _positive(name: str, value: object, note: str = "") -> int:
    """``value`` as a plain ``int`` above 0: a subclass may do its own arithmetic, and hold a lane up for ever."""

    if isinstance(value, bool) or not isinstance(value, int) or int.__index__(value) <= 0:
        raise ValueError(f"{name} must be a positive integer{note}")
    return int.__index__(value)


class VirtualClock:
    """A clock for tests: ``clock()`` is the time in nanoseconds; only ``advance`` moves it."""

    def __init__(self, start_ns: int = 0) -> None:
        if isinstance(start_ns, bool) or not isinstance(start_ns, int):
            raise ValueError("start_ns must be an integer")
        self.now_ns = int.__index__(start_ns)

    def __call__(self) -> int:
        return self.now_ns

    def advance(self, ns: int) -> int:
        if isinstance(ns, bool) or not isinstance(ns, int):  # 0.9 would move it by nothing, and say nothing
            raise ValueError("ns must be an integer")
        if int.__index__(ns) < 0:
            raise ValueError("a clock does not go back")
        self.now_ns += int.__index__(ns)
        return self.now_ns


class Work:
    """One piece of work in a lane: ``total`` ops, ``offset`` of them done, in epoch ``epoch``. ``patch`` marks the
    scheduler's own viewport patch: comparing ``run`` to tell would call the ``__eq__`` of a caller's object."""

    __slots__ = ("lane", "key", "total", "offset", "epoch", "run", "patch")

    def __init__(self, lane: str, key: object, total: int, epoch: int, run: Run, *, patch: bool = False) -> None:
        self.lane, self.key, self.total, self.offset, self.epoch, self.run = lane, key, total, 0, epoch, run
        self.patch = patch


class _RetiredEpochs:
    """Live view of retired epochs. The caller holds the scheduler lock for mutations."""

    __slots__ = ("_scheduler",)

    def __init__(self, scheduler: FrameScheduler) -> None:
        self._scheduler = scheduler

    def __contains__(self, epoch: object) -> bool:
        return type(epoch) is int and 1 <= epoch <= self._scheduler._retired_up_to

    def __iter__(self) -> Iterator[int]:
        return iter(range(1, self._scheduler._retired_up_to + 1))

    def __len__(self) -> int:
        return self._scheduler._retired_up_to

    def __bool__(self) -> bool:
        return self._scheduler._retired_up_to > 0

    def discard(self, epoch: object) -> None:
        if type(epoch) is int and epoch > 0 and epoch == self._scheduler._retired_up_to:
            self._scheduler._retired_up_to -= 1


class FrameScheduler:
    """Fixed-priority FIFO lanes with a per-frame op budget, a stop epoch fence and frame counters.

    ``offer`` and ``note_token`` may be called from any thread; ``run_frame`` runs on the presenting thread.
    The work callables run outside the scheduler's lock, so one may offer more work; ``run_frame`` called while
    a frame is under way (from a callable, say) does nothing. What the scheduler lets go of, it lets go outside
    its lock too: the last reference to a key or a callable may run a finalizer that calls back in here. Nor does
    it compare, hash or convert a caller's object under the lock: its own methods may call back in just the same."""

    def __init__(self, period_ns: int = SLOT_NS_120HZ, cost_ns_per_op: int | None = None,
                 clock: Callable[[], int] | None = None, *, budget_ops: int | None = None,
                 quantum: int = DEFAULT_QUANTUM, history: int = 65536) -> None:
        period_ns, quantum = _positive("period_ns", period_ns), _positive("quantum", quantum)
        if cost_ns_per_op is not None:
            cost_ns_per_op = _positive("cost_ns_per_op", cost_ns_per_op, " or None")
        if cost_ns_per_op is not None and cost_ns_per_op > period_ns:  # no op would ever fit: every lane would starve
            raise ValueError("cost_ns_per_op must fit in period_ns")
        # None would keep every frame for the life of the process.
        if isinstance(history, bool) or not isinstance(history, int) or not 0 <= history <= sys.maxsize:
            raise ValueError("history must be a non-negative integer")
        self.period_ns = period_ns
        self.cost_ns_per_op = cost_ns_per_op
        self._clock = clock or time.monotonic_ns
        if budget_ops is None:
            budget_ops = max(1, period_ns // cost_ns_per_op) if cost_ns_per_op else DEFAULT_BUDGET_OPS
        self.budget_ops = _positive("budget_ops", budget_ops)
        self.quantum = quantum
        self._lock = threading.Lock()
        self._idle = threading.Condition(self._lock)
        self._running: tuple[int, int] | None = None  # epoch and presenting thread
        self._in_frame = False  # one frame at a time: its budget and its counts are the scheduler's own
        self._lanes: dict[str, collections.deque[Work]] = {name: collections.deque() for name in LANES}
        self._epochs = 1  # the last epoch opened
        self.active: int | None = 1  # the epoch offers join; None while stopped
        self._retired_up_to = 0  # epochs start at 1 and retire in order
        self._force_full = True  # the first presentation paints everything
        self._patch_pending = False
        self._frame_patch_count = 0  # viewport patches run in the frame under way
        self._last_slot: int | None = None
        self._slot_spent = 0
        # counters
        self.attempts = 0  # frames run
        self.slots_elapsed = 0
        self.late = 0  # frames whose work ended after their slot's deadline
        self.skipped = 0  # slots that passed with no frame run in them
        self.refused = 0  # offers refused by the epoch fence
        self.dropped = 0  # queued work dropped because its epoch was stopped
        self.tokens = 0
        self.coalesced = 0  # tokens that joined a viewport patch already queued
        self.patches = 0
        self.frame_ops: collections.deque[int] = collections.deque(maxlen=history)
        self.frame_patches: collections.deque[int] = collections.deque(maxlen=history)
        self.slices: collections.deque[tuple[str, object, int, int]] = collections.deque(maxlen=history)
        self.on_patch: Callable[[], None] | None = None

    def _now(self) -> int:
        """One reading of the clock. A NaN kept as the last slot would compare false with every later slot,
        so the budget would never open again: a reading that is not a finite number is refused instead."""

        now = self._clock()
        if isinstance(now, bool) or not isinstance(now, (int, float)):
            raise ValueError("the clock must give a number of nanoseconds")
        try:
            return int(now)
        except (OverflowError, ValueError):
            raise ValueError("the clock must give a finite number of nanoseconds") from None

    # -- offers (any thread) --------------------------------------------------------------------
    def _open(self, epoch: int | None) -> int | None:
        """The epoch an offer joins, or None when the fence refuses it. Called under the lock."""

        chosen = self.active if epoch is None else epoch
        if type(chosen) is not bool and issubclass(type(chosen), int):  # isinstance() may ask the object itself
            chosen = int.__index__(chosen)  # a plain int: a subclass may answer any comparison as it likes
            if chosen == self.active and chosen > self._retired_up_to:
                return chosen
        self.refused += 1
        return None

    def offer(self, lane: str, key: object, ops: int, run: Run, *, epoch: int | None = None) -> bool:
        """Queue ``ops`` ops of work at the tail of ``lane``; False when the epoch fence refuses it."""

        if lane not in self._lanes:
            raise ValueError(f"unknown lane {lane!r}")
        lane = LANES[LANES.index(lane)]  # a plain str: a subclass may hash and compare as it likes
        ops = _positive("ops", ops)
        if not callable(run):  # refused to the caller here, not raised on the presenting thread in a later frame
            raise TypeError("run must be callable")
        with self._lock:
            chosen = self._open(epoch)
            if chosen is None:
                return False
            self._lanes[lane].append(Work(lane, key, ops, chosen, run))
            return True

    def note_token(self, *, epoch: int | None = None) -> bool:
        """A token update for the viewport. Every token before the next frame shares one viewport patch."""

        with self._lock:
            chosen = self._open(epoch)
            if chosen is None:
                return False
            self.tokens += 1
            if self._patch_pending:
                self.coalesced += 1
                return True
            self._patch_pending = True
            self._lanes[VIEWPORT].append(Work(VIEWPORT, "patch", 1, chosen, self._patch, patch=True))
            return True

    def _patch(self, _offset: int, _count: int) -> None:
        with self._lock:
            self._patch_pending = False
            self._frame_patch_count += 1  # joins ``patches`` when the frame is counted, in one step
        if self.on_patch is not None:
            self.on_patch()

    # -- the epoch fence ------------------------------------------------------------------------
    def stop(self) -> int | None:
        """Retire the active epoch for good; its queued work is dropped. Returns the epoch retired."""

        discarded: list[collections.deque[Work]] = []  # let go of below, outside the lock
        with self._idle:
            stopped = self.active
            if stopped is not None:
                self._retired_up_to = stopped
                for name, lane in self._lanes.items():
                    discarded.append(lane)
                    self._lanes[name] = collections.deque(w for w in lane if w.epoch != stopped)
                    self.dropped += len(lane) - len(self._lanes[name])
                self.active = None
                self._patch_pending = False
                self._force_full = True
            self._wait_idle()
        discarded.clear()
        return stopped

    def _wait_idle(self) -> None:
        # A callback may stop itself; it is already executing and cannot wait for itself.
        # External callers wait even when another caller already retired the epoch.
        while (self._running is not None and self._running[0] <= self._retired_up_to
               and self._running[1] != threading.get_ident()):
            self._idle.wait()

    def resume(self) -> int:
        """Open a new epoch after a stop (a stopped epoch never opens again); the active one otherwise."""

        with self._lock:
            if self.active is None:
                self._epochs += 1
                self.active = self._epochs
            return self.active

    @property
    def _retired(self) -> _RetiredEpochs:
        return _RetiredEpochs(self)

    def retired(self, epoch: int) -> bool:
        if isinstance(epoch, bool) or not isinstance(epoch, int):  # True is not epoch 1
            return False
        epoch = int.__index__(epoch)
        with self._lock:
            return 1 <= epoch <= self._retired_up_to

    def take_full_repaint(self) -> bool:
        """True once for the first presentation and once for the first presentation after each stop."""

        with self._lock:
            full, self._force_full = self._force_full, False
            return full

    # -- frames (the presenting thread) ---------------------------------------------------------
    def pending(self) -> int:
        with self._lock:
            return sum(len(lane) for lane in self._lanes.values())

    def _next(self, stale: list[Work]) -> Work | None:
        """The head of the first lane that has work, in ``LANES`` order. Called under the lock; what it drops goes
        to ``stale``, for the caller to let go of outside the lock."""

        for name in LANES:
            lane = self._lanes[name]
            while lane:
                if lane[0].patch and self._frame_patch_count:
                    break  # tokens received during painting belong to the next frame
                work = lane.popleft()
                if work.epoch <= self._retired_up_to:  # stopped while queued
                    self.dropped += 1
                    stale.append(work)
                    continue
                return work
        return None

    def run_frame(self) -> int:
        """Run one frame's work in the current slot; returns the ops spent.

        A clock that steps back by one slot (jitter at a boundary) stays in the slot it left, with what that
        slot has spent. One that steps back further opens a new slot, or nothing would run until it caught up.

        A call made while a frame is under way runs nothing, counts nothing and returns 0: the work it would have
        run is served by the frame under way, from that frame's budget, or by the next one."""

        mine = False
        try:
            with self._lock:
                if self._in_frame:
                    return 0
                mine = self._in_frame = True
            return self._frame()
        finally:
            if mine:
                self._in_frame = False

    def _frame(self) -> int:
        slot, last = self._now() // self.period_ns, self._last_slot
        if last is not None and slot == last - 1:
            slot = last  # its deadline too, not that of the slot the clock slipped back to
        elapsed = 0  # slots this frame adds to the count; published with the frame, below
        if slot != last:
            elapsed = slot - last if last is not None and slot > last else 1
            self._slot_spent = 0
        self._last_slot = slot
        deadline = (slot + 1) * self.period_ns
        spent = 0
        self._frame_patch_count = 0
        stale: list[Work] = []
        try:
            while True:
                work = None  # the piece served before this one goes here, not under the lock
                with self._lock:
                    work = self._next(stale)
                stale.clear()
                if work is None:
                    break
                remaining = work.total - work.offset
                unspent_ops = max(0, self.budget_ops - self._slot_spent - spent)
                if self.cost_ns_per_op:
                    try:
                        time_left_ops = max(0, (deadline - self._now()) // self.cost_ns_per_op)
                    except BaseException:  # the clock failed, not the work: it waits at its lane's head
                        self._put_back(work)
                        raise
                else:
                    time_left_ops = remaining
                share = min(remaining, self.quantum, unspent_ops, time_left_ops)
                if share <= 0:  # nothing more fits this frame: the work waits at its lane's head
                    self._put_back(work)
                    break
                start_at = work.offset
                with self._idle:
                    if work.epoch <= self._retired_up_to:
                        self.dropped += 1
                        continue
                    self._running = (work.epoch, threading.get_ident())
                try:
                    work.run(start_at, share)
                finally:
                    with self._idle:
                        self._running = None
                        self._idle.notify_all()
                work.offset = start_at + share
                spent += share
                self.slices.append((work.lane, work.key, start_at, share))
                if work.offset < work.total:
                    self._put_back(work)  # continuation: the lane's head, offset kept
        finally:
            self._slot_spent += spent
            late = False
            try:
                late = self._now() > deadline
            finally:  # the frame ran, so it is counted even when the clock fails at its end
                with self._lock:  # one step for stats(), which any thread may call
                    self.attempts += 1
                    self.slots_elapsed += elapsed
                    self.skipped += max(0, elapsed - 1)
                    self.late += late
                    self.patches += self._frame_patch_count
                    self.frame_ops.append(spent)
                    self.frame_patches.append(self._frame_patch_count)
        return spent

    def _put_back(self, work: Work) -> None:
        with self._lock:
            if work.epoch > self._retired_up_to:
                self._lanes[work.lane].appendleft(work)

    def stats(self) -> dict:
        """The counters, as a ``hz120.frames.v1`` sidecar carries them (less the results binding)."""

        with self._lock:  # a frame may end on another thread while the ops are copied
            return {"period_ns": self.period_ns, "budget_ops": self.budget_ops, "attempts": self.attempts,
                    "slots_elapsed": self.slots_elapsed, "late": self.late, "skipped": self.skipped,
                    "refused": self.refused, "dropped": self.dropped, "tokens": self.tokens,
                    "coalesced": self.coalesced, "patches": self.patches, "frame_ops": list(self.frame_ops)}
