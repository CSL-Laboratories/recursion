"""Scheduling, outbox, stream-write, and worker startup-gate primitives shared by ``McpClient``."""

from __future__ import annotations

import collections
import heapq
import math
import threading
from collections.abc import Callable
from typing import Any, BinaryIO

# Message, answer byte charge, encoded line, request id (only for outgoing requests).
_Entry = tuple[dict, int, bytes, int | None]


def check_deadline(deadline_s: float) -> float:
    """Validate a caller-supplied deadline in seconds, rejecting NaN and non-real values."""

    if isinstance(deadline_s, bool) or not isinstance(deadline_s, (int, float)) or math.isnan(deadline_s):
        raise ValueError("deadline_s must be a real number, not NaN")
    return float(deadline_s)


def write_all(out: BinaryIO, data: bytes) -> bool:
    """Write ``data`` completely (retrying short writes) and flush; ``False`` if the stream failed."""

    try:
        view = memoryview(data)
        while view:
            taken = out.write(view)
            if not taken or taken < 0:  # 0, None (would block) or negative count
                return False
            view = view[taken:]
        out.flush()
        return True
    except Exception:  # noqa: BLE001 - a pipe the server stopped reading, or a stream already shut
        return False


class _Outbox:
    """One FIFO under the client's condition, with O(1) peek and allocation-free request dropping."""

    def __init__(self) -> None:
        self._entries: collections.OrderedDict[object, _Entry] = collections.OrderedDict()
        self._req_ids: set[int] = set()

    def __iter__(self):
        return iter(self._entries.values())

    def __len__(self) -> int:
        return len(self._entries)

    def append(self, entry: _Entry) -> None:
        # Notices and answers can share wire ids with requests or with each other.
        request_id = entry[3]
        key = object() if request_id is None else request_id
        self._entries[key] = entry
        if request_id is not None:
            self._req_ids.add(request_id)

    def peekleft(self) -> _Entry:
        return next(iter(self._entries.values()))

    def popleft(self) -> _Entry:
        entry = self._entries.popitem(last=False)[1]
        if entry[3] is not None:
            self._req_ids.discard(entry[3])
        return entry

    def discard(self, request_id: int) -> None:
        self._req_ids.discard(request_id)
        self._entries.pop(request_id, None)

    def drop_requests(self) -> None:
        while self._req_ids:
            self._entries.pop(self._req_ids.pop(), None)


def pop_pending(pending: dict[int, Any], deadlines: list[tuple[float, int]], request_id: int) -> Any:
    """Under the client's condition lock, retire a request and bound stale heap timers."""

    item = pending.pop(request_id, None)
    if not pending:
        deadlines.clear()
    elif len(deadlines) > 2 * len(pending) + 32:
        deadlines[:] = [pair for pair in deadlines if pair[1] in pending]
        heapq.heapify(deadlines)
    return item


def collect_due(
    deadlines: list[tuple[float, int]],
    pending: dict[int, Any],
    now: float,
    *,
    writing_id: int | None = None,
) -> tuple[list[int], float, bool]:
    """Under the lock, pop overdue timer entries in creation order.

    Returns ``(due_ids, next_deadline, deferred_active_write)``. If the request currently
    blocked inside ``_write`` is overdue, its expiration is deferred until ``_write`` returns.
    """

    first = math.inf
    due: list[int] = []
    deferred = False
    while deadlines:
        deadline, request_id = deadlines[0]
        item = pending.get(request_id)
        if item is None:
            heapq.heappop(deadlines)
        elif deadline > now:
            first = deadline
            break
        elif item.deadline > now:  # extended by progress since it was queued
            heapq.heapreplace(deadlines, (item.deadline, request_id))
        else:
            heapq.heappop(deadlines)
            if writing_id is not None and request_id == writing_id:
                deferred = True
            else:
                due.append(request_id)
    if due:
        due.sort()  # preserve request creation order for cancellations and breach records
    return due, first, deferred


def claim_next_write(
    outbox: _Outbox,
    pending: dict[int, Any],
    now: float,
) -> tuple[list[int], _Entry | None]:
    """Under the lock, claim the next eligible outbox frame without transmitting overdue requests.

    Any retired unsent request at the head of ``outbox`` is discarded silently. Any overdue
    cancellable unsent request at the head of ``outbox`` is popped without marking ``written``
    and returned in ``due`` so the caller settles it as ``CALL_TIMEOUT`` before writing further
    frames.
    """

    expired_unsent: list[int] = []
    while outbox:
        entry = outbox.peekleft()
        request_id = entry[3]
        if request_id is None:
            if expired_unsent:
                expired_unsent.sort()
                return expired_unsent, None
            return [], outbox.popleft()
        taken = pending.get(request_id)
        if taken is None:
            outbox.popleft()  # already settled or abandoned: never transmit
            continue
        if taken.cancel and taken.deadline <= now:
            outbox.popleft()  # overdue before write: drop unsent, never mark written
            expired_unsent.append(request_id)
            continue
        if expired_unsent:
            expired_unsent.sort()
            return expired_unsent, None
        outbox.popleft()
        taken.written = True
        return [], entry
    if expired_unsent:
        expired_unsent.sort()
        return expired_unsent, None
    return [], None


def next_job_locked(
    client: Any,
    clock: Callable[[], float],
    *,
    track_writing: bool = False,
) -> tuple[list[int], _Entry | None]:
    """Under ``client._cond``, wait for overdue request ids (due-before-write) or the next write."""

    while True:
        if track_writing and (client._due_claimed or client._settling_timeouts > 0):
            client._cond.wait()
            continue
        now = clock()
        due, first, deferred = collect_due(client._deadlines, client._pending, now, writing_id=client._writing_id)
        if deferred:
            client._writing_deferred = True
            client._cond.notify_all()
        if due:
            if track_writing:
                client._due_claimed.update(due)
            return due, None
        expired_unsent, entry = claim_next_write(client._outbox, client._pending, now)
        if expired_unsent:
            if track_writing:
                client._due_claimed.update(expired_unsent)
            return expired_unsent, None
        if entry is not None:
            if track_writing and entry[3] is not None:
                client._writing_id = entry[3]
                client._writing_deferred = False
            return [], entry
        if client.ending is not None:
            return [], None
        client._cond.wait(None if first == math.inf else max(0.0, first - now))


def next_due_locked(client: Any, clock: Callable[[], float]) -> list[int] | None:
    """Under ``client._cond``, wait for overdue request ids or ``None`` once the session has ended."""

    while True:
        if client.ending is not None:
            return None
        if client._due_claimed or client._settling_timeouts > 0:
            client._cond.wait()
            continue
        now = clock()
        due, first, deferred = collect_due(client._deadlines, client._pending, now, writing_id=client._writing_id)
        if deferred:
            client._writing_deferred = True
            client._cond.notify_all()
        if due:
            client._due_claimed.update(due)
            return due
        client._cond.wait(None if first == math.inf else max(0.0, first - now))


def settle_waiting(
    waiting: list[Any],
    ending: str,
    ended_exc: Callable[[str], BaseException],
    fallback: BaseException,
) -> None:
    """Give each retired caller its own terminal exception instance and always signal ``done``."""

    for pending in waiting:
        try:
            pending.failure = ended_exc(ending)
        except MemoryError:
            pending.failure = fallback
        finally:
            pending.done.set()


def run_due_batch(client: Any, due: list[int], *, error_ending: str) -> None:
    """Settle a claimed due batch exclusively, ending the session before releasing claims on error."""

    failed = False
    try:
        for request_id in due:
            client._time_out(request_id)
    except BaseException:
        failed = True
        try:
            client._end(error_ending)
        finally:
            with client._cond:
                client._due_claimed.difference_update(due)
                client._cond.notify_all()
        raise
    finally:
        if not failed:
            with client._cond:
                client._due_claimed.difference_update(due)
                client._cond.notify_all()


def finish_write_locked(client: Any, size: int, request_id: int | None) -> None:
    """Under ``client._cond``, account for one completed write and requeue any deferred timer."""

    if size:
        client._unsent_answer_bytes -= size
    if request_id is not None and client._writing_id == request_id:
        client._writing_id = None
        if client._writing_deferred:
            client._writing_deferred = False
            pending = client._pending.get(request_id)
            if client.ending is None and pending is not None and pending.cancel and pending.deadline < math.inf:
                heapq.heappush(client._deadlines, (pending.deadline, request_id))
                client._cond.notify_all()


def _has_native_handle_ident(thread: threading.Thread) -> bool:
    handle = getattr(thread, "_handle", getattr(thread, "_os_thread_handle", None))
    ident = getattr(handle, "ident", 0)
    return isinstance(ident, int) and ident != 0


class StartupGate:
    """Synchronizes worker launch, ownership publication, rollback, and concurrent ``close()``.

    Workers wait in ``wait_ready()`` before touching ``instream`` or ``outstream``. On rollback,
    ``abort()`` releases every started worker to exit immediately without performing stream I/O,
    while ``finish_abort()`` signals concurrent ``close()`` only once every join completes.
    """

    def __init__(self, cond: threading.Condition) -> None:
        self._cond = cond
        self.state = "idle"  # idle -> starting -> ready | aborting -> aborted | abort_incomplete
        self.opener_ident: int | None = None
        self.deadline: threading.Thread | None = None
        self.reader: threading.Thread | None = None
        self.writer: threading.Thread | None = None
        self._launched: set[str] = set()
        self._bootstrapped: set[str] = set()
        self._entered: set[str] = set()
        self._exited: set[str] = set()

    def begin(self, opener_ident: int) -> None:
        self.state = "starting"
        self.opener_ident = opener_ident

    def register(self, role: str, worker: threading.Thread) -> None:
        setattr(self, role, worker)

    def wrap(self, role: str, target: Callable[[], Any]) -> Callable[[], Any]:
        def _runner() -> None:
            with self._cond:
                self._entered.add(role)
                self._cond.notify_all()
            try:
                target()
            finally:
                with self._cond:
                    self._exited.add(role)
                    self._cond.notify_all()

        return _runner

    def _start_worker(self, role: str, worker: threading.Thread) -> None:
        orig_boot = getattr(worker, "_bootstrap", None)
        if callable(orig_boot):
            def _boot_wrapper() -> None:
                with self._cond:
                    self._bootstrapped.add(role)
                    self._cond.notify_all()
                orig_boot()

            worker._bootstrap = _boot_wrapper  # type: ignore[method-assign]
        started_ev = getattr(worker, "_started", None)
        if isinstance(started_ev, threading.Event):
            real_wait = started_ev.wait

            def _mark_and_wait(*args: Any, **kwargs: Any) -> bool:
                with self._cond:
                    self._launched.add(role)
                return real_wait(*args, **kwargs)

            started_ev.wait = _mark_and_wait  # type: ignore[method-assign]
        worker.start()
        with self._cond:
            self._launched.add(role)

    def commit(self) -> None:
        self.state = "ready"
        self.opener_ident = None
        self._cond.notify_all()

    def abort(self) -> None:
        if self.state not in ("ready", "aborted"):
            self.state = "aborting"
            self._cond.notify_all()

    def finish_abort(self) -> None:
        if self.state != "ready":
            self.state = "aborted"
            self.opener_ident = None
            self._cond.notify_all()

    def fail_abort(self) -> None:
        if self.state not in ("ready", "aborted"):
            self.state = "abort_incomplete"
            self.opener_ident = None
            self._cond.notify_all()

    def workers(self) -> tuple[tuple[str, threading.Thread | None], ...]:
        return (("deadline", self.deadline), ("reader", self.reader), ("writer", self.writer))

    def wait_ready(self) -> bool:
        with self._cond:
            while self.state == "starting":
                self._cond.wait()
            return self.state == "ready"

    def _is_launched_locked(self, role: str, thread: threading.Thread) -> bool:
        return (
            role in self._launched
            or role in self._bootstrapped
            or role in self._entered
            or thread.ident is not None
            or _has_native_handle_ident(thread)
        )

    def join_thread(self, role: str, thread: threading.Thread | None) -> None:
        if thread is None or thread is threading.current_thread():
            return
        started_ev = getattr(thread, "_started", None)
        if isinstance(started_ev, threading.Event):
            if not started_ev.is_set():
                with self._cond:
                    while not started_ev.is_set() and role not in self._exited:
                        if not self._is_launched_locked(role, thread):
                            break
                        self._cond.wait(0.005)
            if started_ev.is_set():
                thread.join()
                return
        elif thread.ident is not None or role in self._entered:
            try:
                thread.join()
                return
            except RuntimeError:
                pass
        with self._cond:
            if getattr(self, role) is thread:
                setattr(self, role, None)

    def join_started(self, workers: tuple[tuple[str, threading.Thread | None], ...]) -> bool:
        all_joined = True
        for role, thread in workers:
            try:
                self.join_thread(role, thread)
            except BaseException:
                all_joined = False
        return all_joined

    def rollback(self, client: Any, shut_code: str, ended_exc: Callable[[str], BaseException]) -> None:
        """Abort startup, settle any pending waiters, close output, and join every started worker."""

        fallback, waiting = client._fallback_ended(shut_code), []
        workers: tuple[tuple[str, threading.Thread | None], ...] = ()
        all_joined = False
        try:
            try:
                with self._cond:
                    client._writer_started = False
                    self.abort()
                    workers = self.workers()
                    client._end_locked(shut_code, waiting)
            finally:
                settle_waiting(waiting, shut_code, ended_exc, fallback)
            try:
                client._close_out_once()
            except BaseException:
                pass
            all_joined = self.join_started(workers)
        except BaseException:
            all_joined = False
        finally:
            with self._cond:
                self.finish_abort() if all_joined else self.fail_abort()

    def launch_workers(
        self,
        client: Any,
        specs: tuple[tuple[str, Callable[[], Any], str], ...],
        make_thread: Callable[[Callable[[], Any], str], threading.Thread],
        ended_exc: Callable[[str], BaseException],
        shut_code: str,
    ) -> None:
        """Start worker threads under ``StartupGate`` and commit writer ownership atomically."""

        owned = False
        try:
            with self._cond:
                if client._started:
                    raise RuntimeError("open is called once")
                client._started = owned = True
                self.begin(threading.get_ident())
                if client.ending is not None:
                    raise ended_exc(client.ending)
            for role, target, name in specs:
                with self._cond:
                    if client.ending is not None or self.state != "starting":
                        raise ended_exc(client.ending or shut_code)
                    worker = make_thread(self.wrap(role, target), name)
                    self.register(role, worker)
                self._start_worker(role, worker)
            with self._cond:
                if client.ending is not None or self.state != "starting":
                    raise ended_exc(client.ending or shut_code)
                client._writer_started = True
                self.commit()
        except BaseException:
            if owned:
                with self._cond:
                    ready = self.state == "ready"
                client.close() if ready else client._rollback_startup()
            raise
