"""Collect and replay LeaseCommitPoint events. Error steps are zero-based."""

import argparse
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from contextlib import closing, nullcontext
from importlib.util import find_spec
from pathlib import Path

TRACE_REJECT_CODE = "E_AV_TRACE_REJECT"
SLABS = ("s1", "s2", "s3")
MAX_EPOCH = 3
MAX_PINS = 2
MAX_CRASHES = 2
MAX_SEQ = 3
SLAB_ACTIONS = ("Acquire", "Write", "Commit", "Deliver", "Abort", "Reclaim")
ACTIONS = SLAB_ACTIONS + ("Pin", "Unpin", "Advance", "Retire", "Crash", "Recover")
_ledger_lock = threading.Lock()


class TraceValidationError(ValueError):
    def __init__(self, code: str, step: int, detail: str):
        self.code, self.step, self.detail = code, step, detail
        super().__init__(f"{code} at step {step}: {detail}")


def _decode(event, index, slabs=SLABS):
    if not isinstance(event, dict) or event.keys() - {"action", "slab", "epoch", "seq"}:
        raise TraceValidationError(TRACE_REJECT_CODE, index, "expected an event object with known fields")
    action, slab, epoch, seq = map(event.get, ("action", "slab", "epoch", "seq"))
    if action not in ACTIONS:
        raise TraceValidationError(TRACE_REJECT_CODE, index, f"unknown action {action!r}")
    if (action in SLAB_ACTIONS) != ("slab" in event) or ("slab" in event and slab not in slabs):
        raise TraceValidationError(TRACE_REJECT_CODE, index, f"invalid slab for {action}")
    if "epoch" in event or action == "Unpin":
        if type(epoch) is not int or epoch < 0 or action in ("Crash", "Recover"):
            raise TraceValidationError(TRACE_REJECT_CODE, index, f"invalid epoch for {action}")
    if "seq" in event and (not slab or type(seq) is not int or seq < 1):
        raise TraceValidationError(TRACE_REJECT_CODE, index, f"invalid seq for {action}")
    return action, slab, epoch, seq


class LeaseCommitStateMachine:
    def __init__(self, slabs=SLABS, max_epoch=MAX_EPOCH, max_pins=MAX_PINS,
                 max_crashes=MAX_CRASHES, max_seq=MAX_SEQ):
        self.slabs, self.max_epoch, self.max_pins = tuple(slabs), max_epoch, max_pins
        self.max_crashes, self.max_seq = max_crashes, max_seq
        self.st = dict.fromkeys(self.slabs, "free")
        self.ep, self.commits, self.slab_seq = (dict.fromkeys(self.slabs, 0) for _ in range(3))
        self.cur, self.retired, self.step_idx = 1, 0, 0
        self.pins = dict.fromkeys(range(max_epoch + 1), 0)
        self.crashed, self.crashes, self.next_seq = False, 0, 1
        self.committed_seqs, self.delivered_seqs = set(), set()
        self._check(0, set())

    def _require(self, condition, reason):
        if not condition:
            raise TraceValidationError(TRACE_REJECT_CODE, self.step_idx, reason)

    def _check(self, previous, durable):
        def bounded(x, limit, low=0):
            return type(x) is int and low <= x <= limit

        self._require(
            self.st.keys() == self.ep.keys() == self.commits.keys() == self.slab_seq.keys() == set(self.slabs)
            and self.pins.keys() == set(range(self.max_epoch + 1))
            and all(v in ("free", "leased", "written", "committed") for v in self.st.values())
            and all(bounded(e, self.max_epoch) for e in self.ep.values())
            and bounded(self.cur, self.max_epoch, 1) and bounded(self.retired, self.max_epoch)
            and all(bounded(n, self.max_pins) for n in self.pins.values())
            and all(bounded(n, 1) for n in self.commits.values())
            and type(self.crashed) is bool and bounded(self.crashes, self.max_crashes)
            and bounded(self.next_seq, self.max_seq + 1, 1)
            and all(bounded(n, self.max_seq) for n in self.slab_seq.values())
            and all(type(group) is set and all(bounded(n, self.max_seq, 1) for n in group)
                    for group in (self.committed_seqs, self.delivered_seqs)), "TypeOK")
        self._require(all(n <= 1 for n in self.commits.values()), "CommitOnce")
        self._require(self.delivered_seqs <= self.committed_seqs, "CommitPoint")
        self._require(all(self.slab_seq[s] not in self.committed_seqs and self.slab_seq[s] < self.next_seq
                          for s in self.slabs if self.st[s] in ("leased", "written")), "NoSeqReissue")
        self._require(all(self.pins[e] == 0 for e in range(1, self.retired + 1)), "NoReclaimPinned")
        self._require(self.retired < self.cur, "RetireBelowCur")
        self._require(self.retired >= previous, "RetireMonotone")
        self._require(durable <= self.committed_seqs, "CommittedDurable")

    def _enabled(self):
        if self.crashed:
            yield "Recover", None, None
            return
        if self.crashes < self.max_crashes:
            yield "Crash", None, None
        for s in self.slabs:
            state, born, seq = self.st[s], self.ep[s], self.slab_seq[s]
            if state == "free" and self.next_seq <= self.max_seq:
                yield "Acquire", s, self.cur
            if state == "leased":
                yield "Write", s, born
            if state == "written" and born == self.cur and seq not in self.committed_seqs:
                yield "Commit", s, born
            if state in ("leased", "written") and born != self.cur:
                yield "Abort", s, born
            if state == "committed":
                if seq in self.committed_seqs and seq not in self.delivered_seqs:
                    yield "Deliver", s, born
                if born <= self.retired and seq in self.delivered_seqs:
                    yield "Reclaim", s, born
        if self.pins[self.cur] < self.max_pins:
            yield "Pin", None, self.cur
        for e, count in self.pins.items():
            if count > 0:
                yield "Unpin", None, e
        if self.cur < self.max_epoch:
            yield "Advance", None, self.cur + 1
        if self.retired + 1 < self.cur and self.pins[self.retired + 1] == 0:
            yield "Retire", None, self.retired + 1

    def step(self, event: dict) -> None:
        action, s, epoch, seq = _decode(event, self.step_idx, self.slabs)
        previous, durable = self.retired, self.committed_seqs.copy()
        if seq is not None:
            self._require(seq == (self.next_seq if action == "Acquire" else self.slab_seq[s]), "wrong seq")
        self._require(any(a == action and slab == s and (epoch is None or epoch == e)
                          for a, slab, e in self._enabled()), f"disabled {event!r}")
        if action == "Acquire":
            self.st[s], self.ep[s], self.slab_seq[s] = "leased", self.cur, self.next_seq
            self.next_seq += 1
        elif action == "Write":
            self.st[s] = "written"
        elif action == "Commit":
            self.st[s] = "committed"
            self.commits[s] += 1
            self.committed_seqs.add(self.slab_seq[s])
        elif action == "Deliver":
            self.delivered_seqs.add(self.slab_seq[s])
        elif action in ("Abort", "Reclaim"):
            self.st[s], self.slab_seq[s], self.commits[s] = "free", 0, 0
        elif action == "Pin":
            self.pins[self.cur] += 1
        elif action == "Unpin":
            self.pins[epoch] -= 1
        elif action == "Advance":
            self.cur += 1
        elif action == "Retire":
            self.retired += 1
        elif action == "Crash":
            self.crashed, self.crashes = True, self.crashes + 1
            for slab in self.slabs:
                if self.st[slab] in ("leased", "written"):
                    self.st[slab], self.slab_seq[slab] = "free", 0
        elif action == "Recover":
            self.crashed = False
        self._check(previous, durable)
        self.step_idx += 1


def validate_trace_python(events: list[dict], *, slabs=SLABS, max_epoch=MAX_EPOCH, max_pins=MAX_PINS,
                          max_crashes=MAX_CRASHES, max_seq=MAX_SEQ) -> dict:
    machine = LeaseCommitStateMachine(slabs, max_epoch, max_pins, max_crashes, max_seq)
    for event in events:
        machine.step(event)
    return {"ok": True, "steps": len(events), "engine": "python"}


def _runtime(optional=False):
    core = Path(__file__).resolve().parents[2] / "core"
    if (core / "recursion_core").is_dir() and str(core) not in sys.path:
        sys.path.insert(0, str(core))
    if optional and find_spec("recursion_core") is None:
        return None
    from recursion_core.plugin_host import shm_ring
    from recursion_core.plugin_host.ring_lease import SlabPool
    from recursion_core.workspace import replay
    return shm_ring, SlabPool, replay


def _resume(replay, gate_cls, epoch, payload):
    """Run the gate twice, routing only this gate's ledger to memory."""
    gate = gate_cls("trace-ledger")
    oids = dict(workspace_tree_oid="1" * 64, check_spec_oid="2" * 64)
    digest = replay.compute_verdict_binding_digest(epoch_id=epoch, **oids)
    token = replay.ResumeToken("trace", "ring", payload[:16].hex(), epoch, digest)
    ledger = {}

    def read(path, latch):
        return nullcontext(ledger.copy()) if path is gate._path else locked(path, latch)

    def write(path, state, latch, **options):
        if path is gate._path:
            return ledger.update(state)
        return publish(path, state, latch, **options)

    with _ledger_lock:
        locked, publish = replay.locked_ledger, replay.publish_ledger
        replay.locked_ledger, replay.publish_ledger = read, write
        try:
            status = replay.classify_terminal_status(0, False)
            if status != "ABORTED_UNTERMINATED" or gate.consume(token, **oids) != token:
                return False
            try:
                gate.consume(token, **oids)
            except replay.DurableIOError as exc:
                return exc.code == "E_DIO_RESUME_REPLAYED"
            return False
        finally:
            replay.locked_ledger, replay.publish_ledger = locked, publish


def _push(ring, kind, view, buf, offset):
    head_before, seq_before = ring._words[8], ring._words[9]
    words, start = ring._words, offset + head_before + 32

    class Watch:
        def __getitem__(self, i):
            return words[i]

        def __setitem__(self, i, value):
            if i == 8 and buf[start:start + len(view)] != view:
                raise ValueError("head published before payload")
            words[i] = value

    ring._words = Watch()
    try:
        seq = ring.push(kind, view)
    except (RuntimeError, ValueError):
        return None
    finally:
        ring._words = words
    head_after, seq_after = ring._words[8], ring._words[9]
    if type(seq) is int and seq == seq_before and head_after > head_before and seq_after == seq_before + 1:
        return seq


def _observe(shm, ring, buf, pool, replay, gate_cls, rng, index, steps):
    events, aborted = [], 0
    extra_pins = max(0, ((steps or 18) - 17) // 2) + (rng.randrange(2) if index else 0)

    def observe(ok, action, **fields):
        if not ok:
            raise TraceValidationError(TRACE_REJECT_CODE, len(events), f"inconsistent {action}")
        events.append(dict(action=action, **fields))

    def acquire():
        handle = pool.alloc()
        slot, generation = handle
        fields = dict(slab=SLABS[slot], epoch=pool.slot_epoch(slot))
        observe(fields["epoch"] == pool.epoch and generation == pool.generation(slot), "Acquire", **fields)
        return handle, fields

    def unpin(handle, born):
        observe(pool.unpin(*handle) == 0 == pool._pins[handle[0]], "Unpin", epoch=born)

    for frame in range(2):
        handle, fields = acquire()
        born, payload = fields["epoch"], rng.randbytes(64)
        with pool.view(*handle) as view:
            view[:] = payload
            observe(view == payload, "Write", **fields)
            seq = _push(ring, shm.KIND_CONTROL, view, buf, shm.DATA_OFF)
        failure = events + [dict(action="Deliver", **fields)]
        if seq != frame:
            return failure
        events.append(dict(action="Commit", seq=seq + 1 + aborted, **fields))
        if (index == 0 or rng.randrange(2)) and (steps is None or len(events) + 2 <= steps):
            observe(_resume(replay, gate_cls, born, payload), "Crash")
            observe(ring.prod_seq == seq + 1 and ring.cons_seq == seq, "Recover")
        lease = (index + frame) % 2 and ring.mode != shm.ExecutionMode.PY_VALIDATED
        try:
            item = ring.pop_lease() if lease else ring.pop()
        except (RuntimeError, ValueError):
            return failure
        if item is None:
            return failure
        with item if lease else nullcontext(item):
            if item.seq != seq or item.epoch != born or item.data != payload or item.kind != shm.KIND_CONTROL:
                return failure
            events.append(dict(action="Deliver", seq=item.seq + 1 + aborted, **fields))
            observe(pool.pin(*handle) == 1 == pool._pins[handle[0]], "Pin", epoch=born)
            for _ in range(extra_pins if frame == 0 else 0):
                observe(pool.pin(*handle) == 2 == pool._pins[handle[0]], "Pin", epoch=born)
                observe(pool.unpin(*handle) == 1 == pool._pins[handle[0]], "Unpin", epoch=born)
        if ring.cons_seq != seq + 1 or ring.tail != ring.head:
            return failure
        stale = frame == 0 and (index == 0 or rng.randrange(2))
        if stale:
            unused, old = acquire()
        pinned_across_advance = rng.randrange(2)
        if not pinned_across_advance:
            unpin(handle, born)
        epoch = pool.advance_epoch()
        observe(epoch == born + 1 == ring.advance_prod_epoch() == ring.advance_cons_epoch()
                == pool.epoch == ring.prod_epoch == ring.cons_epoch, "Advance", epoch=epoch)
        if pinned_across_advance:
            unpin(handle, born)
        if stale:
            pool.free(*unused)
            observe(pool.generation(unused[0]) == unused[1] + 1, "Abort", **old)
            aborted += 1
        observe(pool.retire(born) and pool._retired_epoch == ring.retire(born) == ring.retire_epoch == born,
                "Retire", epoch=born)
        pool.reclaim(*handle)
        observe(pool.generation(handle[0]) == handle[1] + 1, "Reclaim", **fields)
    return events[:steps]


def _collect(runtime, rng, count, steps, ring_cls=None, slab_pool_cls=None, resume_gate_cls=None):
    shm, pool_type, replay = runtime
    buf, traces = bytearray(shm.DATA_OFF + shm.MIN_DATA_LEN), []
    while len(traces) < count:
        with closing((ring_cls or shm.ShmRing).create(buf, ring_id=1)) as ring:
            reset = buf[:shm.DATA_OFF + 4096]
            while len(traces) < count:
                buf[:len(reset)] = reset
                pool = (slab_pool_cls or pool_type)(slot_count=len(SLABS), slot_size=64)
                traces.append(_observe(shm, ring, buf, pool, replay, resume_gate_cls or replay.ConsumeOnceResumeGate,
                                       rng, len(traces), steps))
                if ring.mode == shm.ExecutionMode.NATIVE:
                    break
    return traces


def record_live_shm_ring_trace(*, ring_cls=None, slab_pool_cls=None, resume_gate_cls=None) -> list[dict]:
    return _collect(_runtime(), random.Random(0), 1, None, ring_cls, slab_pool_cls, resume_gate_cls)[0]


def generate_clean_traces(count=200, *, seed=20261225, steps_per_trace=18):
    if count < 0 or steps_per_trace < 0:
        raise ValueError("negative trace size")
    rng = random.Random(seed)
    if runtime := _runtime(optional=True):
        return _collect(runtime, rng, count, steps_per_trace)
    traces = []
    for _ in range(count):
        machine, trace = LeaseCommitStateMachine(), []
        for _ in range(steps_per_trace):
            a, s, e = rng.choice(list(machine._enabled()))
            event = {k: v for k, v in dict(action=a, slab=s, epoch=e).items() if v is not None}
            machine.step(event)
            trace.append(event)
        traces.append(trace)
    return traces


_FAULTS = {
    "commit_before_write": ("Acquire", "Commit"),
    "duplicate_commit": ("Acquire", "Write", "Commit", "Commit"),
    "stale_epoch_commit": ("Acquire", "Write", "Advance", "Commit"),
    "reclaim_pinned": ("Acquire", "Write", "Commit", "Pin", "Advance", "Reclaim"),
    "reclaim_unretired": ("Acquire", "Write", "Commit", "Reclaim"),
    "deliver_uncommitted": ("Acquire", "Write", "Deliver"),
    "resume_uncommitted_after_crash": ("Acquire", "Write", "Crash", "Recover", "Commit"),
    "retire_non_monotone": ("Advance", "Retire", "Pin", "Retire"),
}


def inject_commit_point_violation(trace: list[dict], kind: str = "commit_before_write") -> list[dict]:
    """Splice in a witness with a legal prefix even when the trace is empty or exhausted."""
    if kind not in _FAULTS:
        raise ValueError(f"unknown violation {kind!r}")
    slab = next((e["slab"] for e in trace if e["action"] == "Acquire"), SLABS[0])
    witness = [dict(action=a, slab=slab) if a in SLAB_ACTIONS else dict(action=a) for a in _FAULTS[kind]]
    if kind == "retire_non_monotone":
        witness[1]["epoch"], witness[-1]["epoch"] = 1, 0
    return witness + [event.copy() for event in trace[len(witness) - 1:]]


def record_ring_trace_ndjson(events: list[dict], out_path: Path) -> Path:
    with Path(out_path).open("w", encoding="ascii", newline="\n") as stream:
        stream.writelines(json.dumps(e, sort_keys=True, allow_nan=False) + "\n" for e in events)
    return Path(out_path)


def load_trace_ndjson(path: Path) -> list[dict]:
    events = []
    with Path(path).open("rb") as stream:
        for index, line in enumerate(stream):
            try:
                event = json.loads(line.decode("utf-8"))
            except ValueError as exc:
                raise TraceValidationError(TRACE_REJECT_CODE, index, str(exc)) from exc
            _decode(event, index)
            events.append(event)
    return events


def _tla_action(event, index):
    action, slab, epoch, seq = _decode(event, index)
    if action == "Unpin":
        return rf"({epoch} \in 0..MaxEpoch /\ Unpin({epoch}))"
    call = f"{action}({slab})" if slab else action
    guards = []
    if epoch is not None:
        observed = {"Acquire": "cur", "Pin": "cur", "Advance": "cur + 1",
                    "Retire": "retired + 1"}.get(action, f"ep[{slab}]")
        guards.append(f"{observed} = {epoch}")
    if seq is not None:
        observed = "nextSeq" if action == "Acquire" else f"slabSeq[{slab}]"
        guards.append(f"{observed} = {seq}")
    return "(" + r" /\ ".join(guards + [call]) + ")"


def _batch_module(traces):
    actions, rows = {}, []
    for trace in traces:
        row = [str(actions.setdefault(_tla_action(e, i), len(actions) + 1)) for i, e in enumerate(trace)]
        rows.append("<<" + ",".join(row) + ">>")
    table = ",\n    ".join(rows)
    cases = "\n    [] ".join(f"Traces[t][p] = {i} -> {call}" for call, i in actions.items())
    dispatch = f"CASE {cases}\n    [] OTHER -> FALSE" if cases else "FALSE"
    return rf"""---------------- MODULE TraceBatchCheck ----------------
EXTENDS LeaseCommitPoint, Sequences
CONSTANTS {", ".join(SLABS)}
VARIABLES tid, pc
Traces == << {table} >>
TraceStep(t, p) ==
    {dispatch}
traceVars == <<vars, tid, pc>>
TraceInit == Init /\ tid \in 1..Len(Traces) /\ pc = 1
TraceFinish ==
    IF crashed THEN Recover
    ELSE IF committedSeqs = deliveredSeqs THEN UNCHANGED vars
    ELSE \E s \in Slabs : Deliver(s)
TraceNext ==
    \/ (pc <= Len(Traces[tid]) /\ TraceStep(tid, pc) /\ pc' = pc + 1 /\ UNCHANGED tid)
    \/ (pc > Len(Traces[tid]) /\ UNCHANGED <<tid, pc>> /\ TraceFinish)
TraceSpec == TraceInit /\ [][TraceNext]_traceVars /\ WF_traceVars(TraceNext)
TraceBounds == tid \in 1..Len(Traces) /\ pc \in 1..(Len(Traces[tid]) + 1)
=========================================================
"""


def validate_traces_tlc(traces: list[list[dict]], *, tla_jar: Path, tla_dir: Path | None = None,
                        java_bin: str = "java", timeout_s: int = 120, **limits) -> dict:
    result = dict(ok=True, engine="tlc", traces=len(traces), steps=sum(map(len, traces)))
    if not traces:
        return result
    source = Path(tla_dir) if tla_dir is not None else Path(__file__).resolve().parent
    config = (source / "LeaseCommitPoint.cfg").read_text(encoding="ascii")
    module = _batch_module(traces)
    config = config.replace("SPECIFICATION Spec", "SPECIFICATION TraceSpec")
    # Only explicit overrides may change the model bounds during replay.
    for key, value in limits.items():
        if key not in ("max_epoch", "max_pins", "max_crashes", "max_seq") or type(value) is not int or value < 0:
            raise ValueError(f"invalid bound {key}={value!r}")
        name = key.title().replace("_", "")
        config = re.sub(rf"{name} = \d+", f"{name} = {value}", config)
    config = config.replace("CONSTANTS", "CONSTANTS" + "".join(f"\n  {s} = {s}" for s in SLABS))
    config = config.replace("INVARIANTS", "INVARIANTS\n  TraceBounds")
    if java_bin == "java" and not shutil.which(java_bin) and os.getenv("JAVA_HOME"):
        java_bin = str(Path(os.environ["JAVA_HOME"]) / "bin" / java_bin)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        shutil.copyfile(source / "LeaseCommitPoint.tla", root / "LeaseCommitPoint.tla")
        (root / "TraceBatchCheck.tla").write_text(module, encoding="ascii", newline="\n")
        (root / "TraceBatchCheck.cfg").write_text(config, encoding="ascii", newline="\n")
        cmd = [java_bin, "-XX:+UseParallelGC", f"-Djava.io.tmpdir={root}",
               "-cp", str(Path(tla_jar).resolve()), "tlc2.TLC", "-workers", "auto",
               "-metadir", str(root / "states"), "-cleanup", "TraceBatchCheck"]
        proc = subprocess.run(cmd, cwd=root, timeout=timeout_s, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
    output = proc.stdout
    if proc.returncode == 0 and "Model checking completed. No error has been found." in output:
        return result
    failure = re.search(r"Error: (Deadlock reached\.|(?:Invariant|Action property) .*? is violated.*)", output)
    if failure:
        pcs = re.findall(r"\bpc = (\d+)", output)
        tids = re.findall(r"\btid = (\d+)", output)
        index = int(pcs[-1]) - 1 if pcs else 0
        detail = f"trace {tids[-1] if tids else '?'}: {failure[1]}"
        raise TraceValidationError(TRACE_REJECT_CODE, index, detail)
    raise RuntimeError(f"TLC failed (exit {proc.returncode}): {output[-2000:]}")


def _validate_batch(traces, args):
    results, errors = {}, {}
    try:
        steps = sum(validate_trace_python(t)["steps"] for t in traces)
        results["python"] = dict(ok=True, engine="python", traces=len(traces), steps=steps)
    except TraceValidationError as exc:
        errors["python"] = exc
    if args.tla_jar is not None:
        try:
            results["tlc"] = validate_traces_tlc(traces, tla_jar=args.tla_jar, java_bin=args.java_bin)
        except TraceValidationError as exc:
            errors["tlc"] = exc
    if errors:
        if results or len({(e.code, e.step) for e in errors.values()}) != 1:
            raise RuntimeError(f"engine disagreement: {results!r}, {errors!r}")
        raise errors["python"]
    return results


def _self_test(args):
    if args.count < 1:
        raise ValueError("--count must be positive")
    clean, rejected = generate_clean_traces(args.count), {}
    engines = _validate_batch(clean, args)
    for kind, actions in _FAULTS.items():
        try:
            _validate_batch([inject_commit_point_violation(clean[0], kind)], args)
        except TraceValidationError as exc:
            if exc.code != TRACE_REJECT_CODE or exc.step != len(actions) - 1:
                raise
            rejected[kind] = exc.code
        else:
            raise RuntimeError(f"accepted {kind}")
    return dict(ok=True, engines=engines, clean_traces=len(clean), clean_rejected=0,
                real_ring_traces=sum(any(e["action"] == "Commit" and "seq" in e for e in t) for t in clean),
                injected=len(_FAULTS), rejected=len(rejected), violations=rejected)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--trace", type=Path, metavar="NDJSON")
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--tla-jar", type=Path, help="also replay through tlc2.TLC")
    parser.add_argument("--java-bin", default="java")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            summary = _self_test(args)
        else:
            events = load_trace_ndjson(args.trace)
            summary = dict(ok=True, steps=len(events), engines=_validate_batch([events], args))
    except TraceValidationError as exc:
        summary = dict(ok=False, code=exc.code, step=exc.step, detail=exc.detail)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        summary = dict(ok=False, detail=str(exc))
    print(json.dumps(summary, sort_keys=True, indent=None if args.json else 2))
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
