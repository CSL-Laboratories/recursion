"""Bounded warm daemon worker pool for parallel Win32 signed-plugin preparation."""

from __future__ import annotations

import collections
import contextvars
import os
import threading

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

_REAL_THREAD = threading.Thread
_THREAD_HAS_CONTEXT = "context" in _REAL_THREAD.__init__.__code__.co_varnames
_WIN32_POOL_LOCK = threading.Lock()
_WIN32_POOL: _Win32PluginPool | None = None

_LAUNCH_PENDING = 0
_LAUNCH_COMMITTED = 1
_LAUNCH_ABORTED = 2


class _TaskHandle:
    """Authoritative ownership and exactly-once settlement record for one task."""

    __slots__ = ("_fn", "_args", "_results", "_errors", "_idx", "_done", "_lock", "_settled")

    def __init__(
        self,
        fn: Any,
        args: tuple[Any, ...],
        results: list[Any],
        errors: list[BaseException | None],
        idx: int,
        done: threading.Semaphore,
    ) -> None:
        self._fn: Any = fn
        self._args: tuple[Any, ...] | None = args
        self._results: list[Any] | None = results
        self._errors: list[BaseException | None] | None = errors
        self._idx = idx
        self._done: threading.Semaphore | None = done
        self._lock = threading.Lock()
        self._settled = False

    def _claim_done(self) -> threading.Semaphore | None:
        with self._lock:
            if self._settled:
                return None
            self._settled = True
            done = self._done
            self._fn = None
            self._args = None
            self._results = None
            self._errors = None
            self._done = None
            return done

    def run(self) -> None:
        with self._lock:
            if self._settled:
                return
            fn, args = self._fn, self._args
            results, errors, idx = self._results, self._errors, self._idx
            self._fn = None
            self._args = None
        try:
            assert results is not None and args is not None
            results[idx] = contextvars.Context().run(fn, *args)
        except BaseException as exc:  # noqa: BLE001
            if errors is not None:
                errors[idx] = exc
        finally:
            done = self._claim_done()
            if done is not None:
                done.release()

    def fail(self, exc: BaseException) -> None:
        with self._lock:
            if self._settled:
                return
            self._settled = True
            errors, idx, done = self._errors, self._idx, self._done
            self._fn = None
            self._args = None
            self._results = None
            self._errors = None
            self._done = None
        try:
            if errors is not None:
                errors[idx] = exc
        except BaseException:  # noqa: BLE001
            pass
        finally:
            if done is not None:
                done.release()


class _Launch:
    __slots__ = ("task", "gate", "state", "worker_exc")

    def __init__(self, task: _TaskHandle) -> None:
        self.task: _TaskHandle | None = task
        self.gate = threading.Lock()
        self.gate.acquire()
        self.state = _LAUNCH_PENDING
        self.worker_exc: BaseException | None = None

    def open_gate(self) -> None:
        try:
            self.gate.release()
        except RuntimeError:
            pass


class _IdleSlot:
    __slots__ = ("sem", "task")

    def __init__(self) -> None:
        self.sem = threading.Semaphore(0)
        self.task: _TaskHandle | None = None


def _supports_thread_context(thread_cls: Any) -> bool:
    if not _THREAD_HAS_CONTEXT:
        return False
    if thread_cls is _REAL_THREAD:
        return True
    return getattr(thread_cls, "__init__", None) is _REAL_THREAD.__init__


def _new_worker_thread(target: Any, args: tuple[Any, ...]) -> threading.Thread:
    kwargs: dict[str, Any] = {
        "target": target,
        "args": args,
        "name": "csl-win32-plug",
        "daemon": True,
    }
    if _supports_thread_context(threading.Thread):
        kwargs["context"] = contextvars.Context()
    return threading.Thread(**kwargs)


def _exec_task(task: _TaskHandle) -> None:
    task.run()


def _fail_tasks(tasks: list[_TaskHandle], exc: BaseException) -> None:
    for handle in tasks:
        handle.fail(exc)


class _Win32PluginPool:
    """Zero-overhead Semaphore-woken warm daemon pool eliminating Future overhead on 3.14t."""

    def __init__(self, *, max_workers: int = 4, idle_timeout_s: float = 30.0) -> None:
        if max_workers < 1:
            raise ValueError("max_workers must be >= 1")
        if not (idle_timeout_s >= 0):
            raise ValueError("idle_timeout_s must be >= 0")
        self._max_workers = max_workers
        self._idle_timeout_s = idle_timeout_s
        self._lock = threading.Lock()
        self._idle: list[_IdleSlot] = []
        self._queue: collections.deque[_TaskHandle] = collections.deque()
        self._active_launches: set[_Launch] = set()
        self._starting_launches: set[_Launch] = set()

    @property
    def _active(self) -> int:
        return len(self._active_launches)

    @property
    def _starting(self) -> int:
        return len(self._starting_launches)

    @property
    def _workers(self) -> int:
        return len(self._active_launches) + len(self._starting_launches)

    def submit(
        self,
        fn: Any,
        args: tuple[Any, ...],
        results: list[Any],
        errors: list[BaseException | None],
        idx: int,
        done: threading.Semaphore,
        *,
        accepted: list[bool] | None = None,
    ) -> None:
        handle = _TaskHandle(fn, args, results, errors, idx, done)
        launch: _Launch | None = None
        try:
            with self._lock:
                if self._idle:
                    slot = self._idle.pop()
                    try:
                        slot.sem.release()
                        slot.task = handle
                        if accepted is not None:
                            accepted[idx] = True
                    except BaseException:
                        slot.task = None
                        self._idle.append(slot)
                        if accepted is not None:
                            accepted[idx] = False
                        raise
                    return
                if len(self._active_launches) + len(self._starting_launches) >= self._max_workers:
                    try:
                        self._queue.append(handle)
                        if accepted is not None:
                            accepted[idx] = True
                    except BaseException:
                        if self._queue and self._queue[-1] is handle:
                            self._queue.pop()
                        if accepted is not None:
                            accepted[idx] = False
                        raise
                    return
                launch = _Launch(handle)
                self._starting_launches.add(launch)
            _new_worker_thread(self._run, (launch,)).start()
            with self._lock:
                if launch.worker_exc is not None:
                    exc = launch.worker_exc
                    launch.worker_exc = None
                    raise exc
                try:
                    launch.state = _LAUNCH_COMMITTED
                    if accepted is not None:
                        accepted[idx] = True
                except BaseException:
                    launch.state = _LAUNCH_PENDING
                    if accepted is not None:
                        accepted[idx] = False
                    raise
                launch.open_gate()
        except BaseException as exc:
            if launch is None:
                raise
            stranded: list[_TaskHandle] = []
            with self._lock:
                if launch in self._starting_launches:
                    self._starting_launches.remove(launch)
                    launch.state = _LAUNCH_ABORTED
                    launch.task = None
                    if accepted is not None:
                        accepted[idx] = False
                    launch.open_gate()
                    if not self._active_launches and not self._starting_launches and self._queue:
                        stranded = list(self._queue)
                        self._queue.clear()
                else:
                    launch.open_gate()
            if stranded:
                _fail_tasks(stranded, exc)
            raise

    def _run(self, launch: _Launch) -> None:
        task: _TaskHandle | None = None
        slot: _IdleSlot | None = None
        try:
            slot = _IdleSlot()
            launch.gate.acquire()
            with self._lock:
                if launch.state != _LAUNCH_COMMITTED or launch not in self._starting_launches:
                    self._starting_launches.discard(launch)
                    launch.task = None
                    return
                task = launch.task
                launch.task = None
                self._starting_launches.remove(launch)
                self._active_launches.add(launch)
            while task is not None:
                _exec_task(task)
                task = None
                with self._lock:
                    if self._queue:
                        task = self._queue.popleft()
                        continue
                    slot.task = None
                    self._idle.append(slot)
                acquired = slot.sem.acquire(timeout=self._idle_timeout_s)
                with self._lock:
                    if slot.task is not None:
                        task = slot.task
                        slot.task = None
                        if not acquired:
                            slot.sem.acquire(blocking=False)
                        continue
                    if slot in self._idle:
                        self._idle.remove(slot)
                    if self._queue:
                        task = self._queue.popleft()
                        continue
                    self._active_launches.discard(launch)
                    return
        except BaseException as exc:
            stranded: list[_TaskHandle] = []
            with self._lock:
                if slot is not None:
                    if slot in self._idle:
                        self._idle.remove(slot)
                    if slot.task is not None:
                        stranded.append(slot.task)
                        try:
                            slot.task = None
                        except BaseException:  # noqa: BLE001
                            pass
                if task is not None:
                    stranded.append(task)
                    task = None
                self._active_launches.discard(launch)
                if launch in self._starting_launches:
                    self._starting_launches.remove(launch)
                    if launch.state == _LAUNCH_COMMITTED:
                        if launch.task is not None:
                            stranded.append(launch.task)
                            try:
                                launch.task = None
                            except BaseException:  # noqa: BLE001
                                pass
                    elif launch.state == _LAUNCH_PENDING:
                        launch.worker_exc = exc
                        try:
                            launch.task = None
                        except BaseException:  # noqa: BLE001
                            pass
                if not self._active_launches and not self._starting_launches and self._queue:
                    stranded.extend(self._queue)
                    self._queue.clear()
            if stranded:
                _fail_tasks(stranded, exc)
            raise


def _get_win32_pool() -> _Win32PluginPool:
    global _WIN32_POOL
    pool = _WIN32_POOL
    if pool is None:
        with _WIN32_POOL_LOCK:
            pool = _WIN32_POOL
            if pool is None:
                pool = _Win32PluginPool(max_workers=min(4, max(2, os.cpu_count() or 2)), idle_timeout_s=30.0)
                _WIN32_POOL = pool
    return pool
