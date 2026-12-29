"""The competition supervisor: seeds, fresh work folders, the turn cap, the deadline and the run order.

* Seeds are derived, never drawn: SHA-256 over a domain tag and the length-prefixed fields
  ``recipe_digest, task_id, suite, attempt_index, replay_kind``. An attempt's sampling seed is the value for
  ``replay_kind="primary"``; its three diagnostic replays reuse that seed (same-seed replays), and each run's
  identity (``run_id``) is the value for its own ``replay_kind``.
* Every attempt and every replay gets its own new temporary work folder, removed after teardown; none is
  ever reused.
* The turn cap is exact: a policy is asked for at most ``task.turns`` actions, ``finish`` included.
* The deadline is the parent's and spans setup, every turn, grading and teardown on the attempt's clock.
* The lifecycle is parent-owned: setup -> turns -> snapshot -> grade -> teardown (always). The grade comes
  only from the grader over the parent's snapshot; the agent's verdict file is kept as ``agent_claim``.
* ``run_suite`` runs jobs on 1 or more worker threads and returns receipts in job order, so a serial and a
  parallel run give byte-identical receipts. It refuses more workers than live-attempt slots, and a failing
  job aborts the others without waiting for them; each job keeps the suite scratch until it returns.
"""
from __future__ import annotations

import copy
import hashlib
import threading
import time
import shutil
import tempfile
from concurrent.futures import FIRST_EXCEPTION, Future, ThreadPoolExecutor, wait as wait_futures
from pathlib import Path

from eval.competition import attribution
from eval.competition.task_protocol import SimClock, Snapshot, TaskSpec, TurnContext

RECEIPT_SCHEMA = "recursion-competition-receipt/1"
SEED_DOMAIN = b"recursion-competition-seed/1\x00"
REPLAY_KINDS = ("primary", "control", "tool_repair", "history_trim")
HISTORY_TRIM_KEEP = 4  # the history-trim replay shows a policy only its last four observations
MAX_WORKERS = 64
MAX_LIVE_ATTEMPTS = 256


class _ScratchLease:
    """Reference-counted ownership of a suite scratch root across live attempts."""

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._holders = 1
        self._removed = False

    def acquire(self) -> bool:
        with self._lock:
            if self._holders <= 0 or self._removed:
                return False
            self._holders += 1
            return True

    def release(self) -> None:
        remove = False
        with self._lock:
            if self._holders <= 0:
                return
            self._holders -= 1
            if self._holders == 0 and not self._removed:
                self._removed = True
                remove = True
        if remove:
            shutil.rmtree(self.path, ignore_errors=True)


class _AttemptOwnership:
    """One attempt's acquired resources, released exactly once: by the parent until a worker claims them."""

    def __init__(self):
        self._lock = threading.Lock()
        self._held: list = []
        self._owner = "parent"

    def take(self, resource) -> bool:
        """Acquire ``resource`` (a scratch lease or live-attempt cap) for the parent; None needs nothing."""
        if resource is None:
            return True
        with self._lock:
            if self._owner != "parent" or not resource.acquire():
                return False
            self._held.append(resource)
            return True

    def claim(self) -> bool:
        """The worker's first act: take ownership unless the parent has already given it up."""
        with self._lock:
            if self._owner != "parent":
                return False
            self._owner = "worker"
            return True

    def release(self, by: str) -> None:
        """Release every held resource once, and only while ``by`` ("parent" or "worker") owns them."""
        with self._lock:
            if self._owner != by:
                return
            self._owner = "released"
            held, self._held = self._held, []
        for resource in reversed(held):
            resource.release()


class _LiveAttemptCap:
    """Non-blocking cap on concurrently alive attempt threads (including timed-out ones)."""

    def __init__(self, limit: int):
        self.limit = limit
        self._lock = threading.Lock()
        self._active = 0

    def acquire(self) -> bool:
        with self._lock:
            if self._active >= self.limit:
                return False
            self._active += 1
            return True

    def release(self) -> None:
        with self._lock:
            if self._active > 0:
                self._active -= 1


def _infra_outcome(run_id_hex: str, seed_hex: str, replay_kind: str, error: str, *,
                   turns: int = 0, elapsed: int = 0, cost: int = 0) -> dict:
    return {"run_id": run_id_hex, "seed": seed_hex, "replay_kind": replay_kind, "status": "infra_error",
            "error": error, "passed": False, "agent_claim": None, "turns_used": turns,
            "elapsed_ms": elapsed, "cost_micros": cost}


def derive_seed(task: TaskSpec, attempt_index: int, replay_kind: str) -> int:
    """A 64-bit seed from SHA-256 over the domain tag and the length-prefixed identifying fields."""
    if replay_kind not in REPLAY_KINDS:
        raise ValueError(f"unknown replay kind: {replay_kind!r}")
    if isinstance(attempt_index, bool) or not isinstance(attempt_index, int) or attempt_index < 0:
        raise ValueError("attempt_index must be a non-negative int")
    fields = (task.recipe_digest, task.id, task.suite, str(attempt_index), replay_kind)
    digest = hashlib.sha256(SEED_DOMAIN)
    for field in fields:
        data = field.encode("utf-8")
        digest.update(len(data).to_bytes(8, "big") + data)
    return int.from_bytes(digest.digest()[:8], "big")


def fresh_policy(policy):
    """Factories, explicit clone methods, and deepcopy-able policy instances are supported."""
    if isinstance(policy, type) or (callable(policy) and not hasattr(policy, "act")):
        return policy()
    return policy.clone() if hasattr(policy, "clone") else copy.deepcopy(policy)


def run_once(adapter, task: TaskSpec, policy, attempt_index: int, replay_kind: str, scratch: Path, *,
             _lease: _ScratchLease | None = None, _live_budget: _LiveAttemptCap | None = None,
             _abort: threading.Event | None = None) -> dict:
    """Refuse a late worker at a parent monotonic deadline; never grade its partial state.

    Threads support local fixture closures. A timed-out call cannot be forcibly killed in Python:
    the worker remains responsible for teardown when the call returns, holding its scratch lease
    and live-attempt slot until exit. Cancellation fences every subsequent lifecycle call,
    including snapshot capture. Untrusted live adapters need a process sandbox; this offline
    runner does not admit them. Ownership of the slot and lease passes to the worker exactly once,
    when it starts running; an interrupted start releases them in the parent only if it never did.
    """
    run_id_hex = f"{derive_seed(task, attempt_index, replay_kind):016x}"
    seed_hex = f"{derive_seed(task, attempt_index, 'primary'):016x}"
    owner = _AttemptOwnership()
    if not owner.take(_live_budget):
        return _infra_outcome(run_id_hex, seed_hex, replay_kind, "LiveAttemptCapExceeded")
    cancelled = None
    try:
        if not owner.take(_lease):
            owner.release("parent")
            return _infra_outcome(run_id_hex, seed_hex, replay_kind, "ScratchUnavailable")
        deadline = time.monotonic() + task.time_ms / 1000
        cancelled = threading.Event()
        acct_lock = threading.Lock()
        acct = {"turns_used": 0, "cost_micros": 0, "clock_ms": 0}
        mailbox: Future = Future()

        def check():
            if cancelled.is_set() or (_abort is not None and _abort.is_set()) or time.monotonic() > deadline:
                raise TimeoutError("parent_deadline")

        def work():
            if not owner.claim():
                return
            try:
                outcome = _run_once(adapter, task, policy, attempt_index, replay_kind, scratch, check, acct_lock,
                                    acct)
            except Exception as err:
                with acct_lock:
                    turns = acct["turns_used"]
                    cost = acct["cost_micros"]
                    elapsed = acct["clock_ms"]
                if not mailbox.done():
                    mailbox.set_result(_infra_outcome(run_id_hex, seed_hex, replay_kind, type(err).__name__,
                                                      turns=turns, elapsed=elapsed, cost=cost))
            except BaseException as err:
                if not mailbox.done():
                    mailbox.set_exception(err)
            else:
                if not mailbox.done():
                    mailbox.set_result(outcome)
            finally:
                owner.release("worker")

        worker = threading.Thread(target=work, daemon=True)
        worker.start()
    except BaseException as err:
        if cancelled is not None:
            cancelled.set()
        owner.release("parent")
        if isinstance(err, Exception):
            return _infra_outcome(run_id_hex, seed_hex, replay_kind, type(err).__name__)
        raise
    try:
        worker.join(max(0.0, deadline - time.monotonic()))
    except BaseException:
        cancelled.set()
        raise
    if worker.is_alive() or time.monotonic() > deadline:
        cancelled.set()
        with acct_lock:
            turns = acct["turns_used"]
            cost = acct["cost_micros"]
            elapsed = max(acct["clock_ms"], task.time_ms)
        return {"run_id": run_id_hex, "seed": seed_hex, "replay_kind": replay_kind,
                "status": "timeout", "error": None, "passed": False, "agent_claim": None,
                "turns_used": turns, "elapsed_ms": elapsed, "cost_micros": cost}
    if mailbox.done():
        return mailbox.result()
    with acct_lock:
        turns = acct["turns_used"]
        cost = acct["cost_micros"]
        elapsed = acct["clock_ms"]
    return _infra_outcome(run_id_hex, seed_hex, replay_kind, "WorkerNoResult",
                          turns=turns, elapsed=elapsed, cost=cost)


def _run_once(adapter, task, policy, attempt_index, replay_kind, scratch, check, acct_lock, acct) -> dict:
    """One attempt or replay under the parent-owned lifecycle; returns its outcome (no paths, no wall time)."""
    seed = derive_seed(task, attempt_index, "primary")  # every replay of an attempt reuses its seed
    run_id = derive_seed(task, attempt_index, replay_kind)
    workdir = Path(tempfile.mkdtemp(prefix="attempt-", dir=scratch))
    clock = SimClock()
    status, error, passed, claim, turns_used, cost = "finished", None, False, None, 0, 0
    env = None

    def sync_acct():
        with acct_lock:
            acct["turns_used"] = turns_used
            acct["cost_micros"] = cost
            acct["clock_ms"] = clock.ms

    try:
        check()
        policy = fresh_policy(policy)
        check()
        env = adapter.new_environment(task, repair_tools=replay_kind == "tool_repair")
        if hasattr(env, "_flaky"):
            env._flaky = bool(adapter.flaky_first and attempt_index == 0 and replay_kind == "primary")
        check()
        grader = adapter.new_grader(task)
        check()
        env.setup(workdir, clock)
        sync_acct()
        check()
        history = []
        for turn in range(task.turns):
            visible = tuple(history[-HISTORY_TRIM_KEEP:]) if replay_kind == "history_trim" else tuple(history)
            action = policy.act(TurnContext(task=task, seed=seed, turn=turn, history=visible))
            check()
            turns_used += 1
            cost += action.cost
            sync_acct()
            if action.is_finish:
                break
            observation = env.step(action)
            sync_acct()
            check()
            history.append((action.tool, observation.ok, observation.text))
            if clock.ms > task.time_ms:
                break
        else:
            status = "turn_cap"
        check()
        env.stop_writers()
        check()
        snapshot = Snapshot.capture(workdir)  # parent-owned and immutable; taken after the last turn
        check()
        claim = snapshot.agent_claim()  # audit only
        clock.advance(getattr(adapter, "grade_ms", 3))
        sync_acct()
        passed = bool(grader.grade(task, snapshot))
        check()
    except TimeoutError:
        status, error, passed = "timeout", None, False
    except Exception as err:  # a fault of the environment, policy or grader is an infra failure, not a pass
        status, error, passed = "infra_error", type(err).__name__, False
    finally:
        if env is not None:
            try:
                env.teardown()
            except Exception as err:
                if status != "infra_error":
                    status, error, passed = "infra_error", type(err).__name__, False
        shutil.rmtree(workdir, ignore_errors=True)
    if clock.ms > task.time_ms and status != "infra_error":
        status, passed = "timeout", False
    elapsed = max(clock.ms, task.time_ms) if status == "timeout" else clock.ms
    return {"run_id": f"{run_id:016x}", "seed": f"{seed:016x}", "replay_kind": replay_kind, "status": status,
            "error": error, "passed": passed, "agent_claim": claim, "turns_used": turns_used,
            "elapsed_ms": elapsed, "cost_micros": cost}


def run_job(adapter, task: TaskSpec, policy, attempt_index: int, scratch: Path, *, arm: str,
            attribution_mode: str = "local", rerun_reason=None, _lease: _ScratchLease | None = None,
            _live_budget: _LiveAttemptCap | None = None, _abort: threading.Event | None = None) -> dict:
    """A primary attempt, its same-seed diagnostic replays when it failed, and its receipt."""
    primary = run_once(adapter, task, policy, attempt_index, "primary", scratch,
                       _lease=_lease, _live_budget=_live_budget, _abort=_abort)

    def replay(kind: str):
        outcome = run_once(adapter, task, policy, attempt_index, kind, scratch,
                           _lease=_lease, _live_budget=_live_budget, _abort=_abort)
        return None if outcome["status"] == "infra_error" else outcome["passed"]

    primary_ok = None if primary["status"] == "infra_error" else primary["passed"]
    verdict = attribution.attribute(primary_ok, replay, mode=attribution_mode)
    receipt = {"schema": RECEIPT_SCHEMA, "marker": adapter.offline_marker, "arm": arm,
               "policy": getattr(policy, "name", "factory"),
               "suite": task.suite, "task_id": task.id, "task_digest": task.digest(),
               "recipe_digest": task.recipe_digest, "attempt_index": attempt_index,
               "attempt_kind": "primary" if rerun_reason is None else "rerun", "rerun_reason": rerun_reason,
               "turn_cap": task.turns, "time_ms": task.time_ms, "attribution": verdict}
    receipt.update({key: value for key, value in primary.items() if key != "replay_kind"})
    return receipt


def jobs_for(adapters, k: int) -> list:
    """The run order: adapters as given, tasks in their order, attempts 0..k-1."""
    if isinstance(k, bool) or not isinstance(k, int) or k < 1:
        raise ValueError("k must be a positive int")
    return [(adapter, task, index) for adapter in adapters for task in adapter.tasks() for index in range(k)]


def run_suite(adapters, policy, *, arm: str, k: int, workers: int = 1, attribution_mode: str = "local",
              scratch_root=None, max_live_attempts: int | None = None) -> list:
    """Every job's receipt, in job order, whatever the number of workers.

    ``max_live_attempts`` must be at least ``workers``: each worker runs one attempt at a time, so only a
    timed-out attempt still unwinding can exhaust the cap, and scheduling alone never changes a receipt.
    A job that raises aborts the run at once: queued jobs are cancelled, running ones are fenced at
    their next lifecycle check, and none is waited for; each keeps the suite scratch until it returns.
    """
    if isinstance(workers, bool) or not isinstance(workers, int) or not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"workers must be an int in 1..{MAX_WORKERS}")
    if max_live_attempts is None:
        live_cap = min(MAX_LIVE_ATTEMPTS, max(4, workers * 2))
    else:
        if (isinstance(max_live_attempts, bool) or not isinstance(max_live_attempts, int)
                or not 1 <= max_live_attempts <= MAX_LIVE_ATTEMPTS):
            raise ValueError(f"max_live_attempts must be an int in 1..{MAX_LIVE_ATTEMPTS}")
        if max_live_attempts < workers:
            raise ValueError("max_live_attempts must be at least workers")
        live_cap = max_live_attempts
    jobs = jobs_for(adapters, k)
    scratch = Path(tempfile.mkdtemp(prefix="competition-", dir=scratch_root))
    lease = _ScratchLease(scratch)
    live_budget = _LiveAttemptCap(live_cap)
    abort = threading.Event()
    try:
        def one(job):
            if abort.is_set() or not lease.acquire():
                return None
            try:
                adapter, task, index = job
                return run_job(adapter, task, policy, index, scratch, arm=arm, attribution_mode=attribution_mode,
                               _lease=lease, _live_budget=live_budget, _abort=abort)
            finally:
                lease.release()

        if workers == 1:
            return [one(job) for job in jobs]
        pool = ThreadPoolExecutor(max_workers=workers)
        try:
            futures = [pool.submit(one, job) for job in jobs]
            done, pending = wait_futures(futures, return_when=FIRST_EXCEPTION)
            if pending:  # a job raised while others still run: raise the first failure in job order
                raise next(f for f in futures if f in done and f.exception() is not None).exception()
            receipts = [future.result() for future in futures]
        except BaseException:
            abort.set()
            pool.shutdown(wait=False, cancel_futures=True)
            raise
        pool.shutdown(wait=True)
        return receipts
    finally:
        lease.release()
