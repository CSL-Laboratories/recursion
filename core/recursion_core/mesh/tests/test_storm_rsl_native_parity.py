"""Native RSL dispatch must match the Python reference in value, refusal and event.

A fake extension drives every branch on any host. An installed wheel runs the same cases."""
from __future__ import annotations

import contextvars, hashlib, importlib.util, json, os, subprocess, sys, threading, time, timeit, types, unittest
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from recursion_core import _native
from recursion_core.mesh import E_MESH_OFFLINE_EGRESS, E_RSL_FENCE_STALE, MeshError, storm_rsl as rsl
from recursion_core.mesh import two_store_sync as sync
from recursion_core.plugin_security import _native_dispatch as nd

CORE = Path(__file__).resolve().parents[3]
SHADOW, CHAIN, FENCE = "RECURSION_NATIVE_SHADOW", "rsl_verify_chain", "rsl_fence_check"
STATE = dict(_CACHE=(None,) * 4, _GIL_REENABLED=False, _GIL_LATCH_FN=None, _SHADOW_DISABLED=False,
             _LAST_SHADOW_DIVERGENCE=None)
# Every (switch, shadow) pair, and those where one link is worth a native call.
MODES = ((None, False), ("1", False), (None, True), ("1", True))
FENCE_MODES = MODES[1:]
CAP, CLEAN_ENV = 9362, {k: v for k, v in os.environ.items() if k not in (_native.SWITCH, SHADOW)}
LIVE = importlib.import_module(_native.MODULE) if importlib.util.find_spec(_native.MODULE) else None


class NativeContractError(ValueError):
    def __init__(self, code, detail=""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}")


def make_chain(count):
    ref_hash, prev, chain = hashlib.sha256(b"refs/heads/main").digest(), bytes(32), []
    for seq in range(1, count + 1):
        chain.append(rsl.RslEntry(seq, 1 + seq // 16, ref_hash, seq.to_bytes(32, "big"), prev))
        prev = rsl.rsl_entry_digest(chain[-1])
    return chain


def reference_context(flag):
    context = contextvars.copy_context()
    context.run(flag.set, True)
    return context


def reference_op(fn):
    """The reference as an extension export, with the wheel's own error type and detail."""
    def op(*args):
        try:
            return reference_context(rsl._IN_REFERENCE).run(fn, *args)
        except MeshError as exc:
            raise NativeContractError(exc.code, "mesh") from None
    return op


FAKE_OPS = {
    CHAIN: reference_op(lambda rows: rsl.verify_rsl_chain_offline([rsl.RslEntry(*row) for row in rows])),
    FENCE: reference_op(lambda a, b: rsl.rsl_fence_check(rsl.RslEntry(*a), rsl.RslEntry(*b))),
}


def extension(calls, ops=None, **attrs):
    def export(name, fn): return lambda *args: (calls.append(name), fn(*args))[1]
    mod, tag = types.ModuleType(_native.MODULE), _native.build_tag()
    vars(mod).update(BUILD_TAG=tag, NATIVE_VERSION=f"csl-native/{nd._effective_root_version()}/{tag}",
                     is_fork_poisoned=lambda: False)
    vars(mod).update({name: export(name, fn) for name, fn in (ops or FAKE_OPS).items()} | attrs)
    return mod


def outcome(fn, *args, **kwargs):
    events = []
    try:
        result = fn(*args, plane_b_sink=events.append, **kwargs)
    except Exception as exc:
        result = (type(exc), str(exc), getattr(exc, "code", None), getattr(exc, "detail", None))
    return result, events


class StormRslNativeParityTests(unittest.TestCase):
    long = make_chain(CAP + 1)
    valid = ((rsl.verify_rsl_chain_offline, (long[:64],)), (rsl.rsl_fence_check, tuple(long[:2])))

    def setUp(self):
        self.calls = []

    @contextmanager
    def backend(self, module, switch=None, shadow=False):
        """Install one extension, or none, with a fresh admission state."""
        env = CLEAN_ENV | ({_native.SWITCH: switch} if switch else {}) | ({SHADOW: "1"} if shadow else {})
        before = {k: v for k, v in sys.modules.copy().items() if k == _native.MODULE}
        with patch.dict(os.environ, env, clear=True), patch.multiple(nd, **STATE), patch.dict(nd._DIAGNOSTICS):
            sys.modules[_native.MODULE] = module
            self.calls.clear()
            try:
                yield
            finally:
                del sys.modules[_native.MODULE]
                sys.modules.update(before)

    def extensions(self):
        yield "fake", extension(self.calls)
        if LIVE is not None:
            yield "live", extension(self.calls, {name: getattr(LIVE, name) for name in FAKE_OPS},
                                    NativeContractError=LIVE.NativeContractError)

    def parity(self, fn, *args, op=None, switch=None, shadow=False, **kwargs):
        """Compare with NATIVE=0. op names the one export that must have run, if any."""
        with self.backend(extension(self.calls), "0"):
            expected = outcome(fn, *args, **kwargs)
            self.assertEqual(self.calls, [])
        for label, module in self.extensions():
            with self.subTest(extension=label, switch=switch, shadow=shadow), self.backend(module, switch, shadow):
                self.assertEqual(outcome(fn, *args, **kwargs), expected)
                self.assertEqual(self.calls, [op] if op else [])
                self.assertIsNone(nd._LAST_SHADOW_DIVERGENCE)
        return expected

    def test_boundary_lengths_and_sequence_types(self):
        for size in (0, 1, 7, 8, 15, 16, 64, 512, CAP, CAP + 1):
            for switch in (None, "1"):
                offload = size <= CAP and (size >= 16 or switch == "1")
                for kind in (list, tuple):
                    with self.subTest(size=size, kind=kind.__name__):
                        result, events = self.parity(rsl.verify_rsl_chain_offline, kind(self.long[:size]),
                                                     op=CHAIN if offload else None, switch=switch)
                        self.assertEqual(result if size else result[3],
                                         rsl.rsl_entry_digest(self.long[size - 1]) if size else "missing genesis")
                        self.assertEqual(len(events), 0 if size else 1)

    def test_dispatch_is_gated_on_the_snapshot_length(self):
        """Resize the list after the call starts, just before the snapshot is taken."""
        def capped(rows):
            if len(rows) > 8:
                raise NativeContractError(E_RSL_FENCE_STALE, "bounded sequence")
            return FAKE_OPS[CHAIN](rows)
        for start, end, switch, op in ((8, 8, None, CHAIN), (8, 10, None, None), (8, 10, "1", None),
                                       (8, 7, None, None), (8, 7, "1", CHAIN), (10, 8, None, CHAIN)):
            shared = self.long[:start]

            def snapshot(value=(), shared=shared, end=end):
                if value is shared:
                    shared[:] = self.long[:end]
                return tuple(value)
            with (self.subTest(start=start, end=end, switch=switch),
                  self.backend(extension(self.calls, {CHAIN: capped}), switch),
                  patch.multiple(rsl, _MIN_NATIVE_RSL_ENTRIES=8, _MAX_NATIVE_RSL_ENTRIES=8),
                  patch.object(rsl, "tuple", snapshot, create=True)):
                self.assertEqual(outcome(rsl.verify_rsl_chain_offline, shared),
                                 (rsl.rsl_entry_digest(self.long[end - 1]), []))
                self.assertEqual((len(shared), self.calls), (end, [op] if op else []))

    def test_fence_check_dispatches_only_when_strict_or_shadowed(self):
        for prev, nxt in (self.long[:2], self.long[:3:2]):
            for switch, shadow in MODES:
                self.parity(rsl.rsl_fence_check, prev, nxt, switch=switch, shadow=shadow,
                            op=FENCE if (switch, shadow) in FENCE_MODES else None)
            self.parity(rsl.rsl_fence_check, prev, nxt, switch="0", shadow=True)

    def test_native_receives_exact_tuples(self):
        spies = {name: Mock(side_effect=fn) for name, fn in FAKE_OPS.items()}
        rows = tuple((e.seq, e.epoch, e.ref_name_hash, e.target_oid, e.prev_digest) for e in self.long[:64])
        with self.backend(extension(self.calls, spies), "1"):
            for kind in (list, tuple):
                rsl.verify_rsl_chain_offline(kind(self.long[:64]))
                (sent,) = spies[CHAIN].call_args.args
                self.assertEqual(({type(sent), *map(type, sent)}, sent), ({tuple}, rows))
            rsl.rsl_fence_check(*self.long[:2])
            self.assertEqual(spies[FENCE].call_args.args, rows[:2])

    def test_shadow_mode_never_recurses(self):
        for switch in (None, "1"):
            for size in (64, 512):
                self.parity(rsl.verify_rsl_chain_offline, self.long[:size], op=CHAIN, switch=switch, shadow=True)
            bad = [*self.long[:63], replace(self.long[63], epoch=0)]
            self.parity(rsl.verify_rsl_chain_offline, bad, op=CHAIN, switch=switch, shadow=True)

    def test_reference_flags_force_the_python_loop(self):
        with self.backend(extension(self.calls), "1"):
            for flag in (rsl._IN_REFERENCE, sync._REFERENCE_ONLY):
                context = reference_context(flag)
                self.assertTrue(context.run(rsl._in_reference))
                for fn, args in self.valid:
                    context.run(fn, *args)
            self.assertEqual((rsl._in_reference(), self.calls), (False, []))
            # Another thread may still be importing two_store_sync.
            with patch.object(sync, "_REFERENCE_ONLY"):
                del sync._REFERENCE_ONLY
                self.assertFalse(rsl._in_reference())

    def test_fault_classes_match_detail_and_event(self):
        base, other = self.long[:16], b"\x12" * 32
        genesis, link, field = "invalid genesis link", "ref or predecessor mismatch", "invalid entry fields"
        cases = [(0, {"seq": 2}, genesis), (0, {"prev_digest": other}, genesis),
                 (0, {"seq": True}, "invalid genesis fields"), (9, {"seq": 12}, "sequence discontinuity"),
                 (15, {"epoch": 0}, "epoch rollback"), (9, {"ref_name_hash": other}, link),
                 (9, {"prev_digest": other}, link), (9, {"target_oid": b"short"}, field),
                 (9, {"epoch": 1 << 64}, field)]
        for index, change, detail in cases:
            bad = replace(base[index], **change)
            runs = [(rsl.verify_rsl_chain_offline, ([*base[:index], bad, *base[index + 1:]],), CHAIN, MODES)]
            if index:
                runs.append((rsl.rsl_fence_check, (base[index - 1], bad), FENCE, FENCE_MODES))
            for fn, args, op, native in runs:
                for mode in MODES:
                    with self.subTest(change=change, fn=fn.__name__):
                        result, events = self.parity(fn, *args, op=op if mode in native else None,
                                                     switch=mode[0], shadow=mode[1])
                        self.assertEqual(result[1:], (f"{E_RSL_FENCE_STALE}: {detail}", E_RSL_FENCE_STALE, detail))
                        self.assertEqual(events, [{"event": "rsl_fence", "code": E_RSL_FENCE_STALE, "ok": False}])

    def test_egress_refusal_precedes_dispatch(self):
        for guard in (lambda: True, Mock(side_effect=OSError("monitor"))):
            result, events = self.parity(rsl.verify_rsl_chain_offline, self.long[:64], switch="1", egress_guard=guard)
            self.assertEqual(result[2], E_MESH_OFFLINE_EGRESS)
            self.assertEqual(events, [{"event": "rsl_verify", "code": E_MESH_OFFLINE_EGRESS, "ok": False}])
        self.parity(rsl.verify_rsl_chain_offline, self.long[:64], op=CHAIN, egress_guard=lambda: False)

    def test_unsupported_containers_and_items_stay_in_python(self):
        chain = self.long[:64]
        with self.backend(extension(self.calls), "1"):
            for value in (iter(chain), (e for e in chain), deque(chain), type("Entries", (list,), {})(chain)):
                self.assertEqual(rsl.verify_rsl_chain_offline(value), rsl.rsl_entry_digest(chain[-1]))
            self.assertEqual(self.calls, [])
        row = (2, 1, *(bytes(32),) * 3)
        self.parity(rsl.verify_rsl_chain_offline, [*chain[:20], row, *chain[21:]], switch="1")
        self.parity(rsl.rsl_fence_check, chain[0], row, switch="1")

    def test_patched_hash_or_digest_stays_in_python(self):
        chain = self.long[:64]
        for target, name in ((hashlib, "sha256"), (rsl, "rsl_entry_digest")):
            with self.subTest(name=name), self.backend(extension(self.calls), "1"):
                with patch.object(target, name, side_effect=getattr(target, name)) as spy:
                    rsl.verify_rsl_chain_offline(chain)
                    rsl.rsl_fence_check(*chain[:2])
                self.assertEqual((spy.call_count, self.calls), (len(chain) + 2, []))

    def test_ref_hash_hook_survives_native_verification(self):
        chain = self.long[:16]
        with (self.backend(extension(self.calls)),
              patch.object(rsl, "_ref_hash", return_value=chain[0].ref_name_hash) as hook):
            fence = rsl.RslRefFence(rsl.InMemoryEtcdCas(), chain, ref_key="refs/heads/alias")
            self.assertEqual((fence.rsl_entries, self.calls), (tuple(chain), [CHAIN]))
            hook.assert_called_once_with("refs/heads/alias")

    def refused(self, code):
        for fn, args in self.valid:
            with self.subTest(code=code, fn=fn.__name__):
                result, events = outcome(fn, *args)
                self.assertEqual((result[2], events), (code, []))

    def test_strict_mode_propagates_admission_faults(self):
        for module, code in ((None, "E_NATIVE_REQUIRED"),
                             (extension(self.calls, NATIVE_VERSION="csl-native/9.9.9/cp312"), nd.E_NATIVE_VERSION_SKEW),
                             (extension(self.calls, is_fork_poisoned=lambda: True), "E_NATIVE_FORK_POISONED")):
            with self.backend(module, "1"):
                self.refused(code)
            self.python_only(module)
        with (patch.object(_native, "free_threaded_build", return_value=True),
              patch.object(sys, "_is_gil_enabled", return_value=True, create=True),
              self.assertLogs(nd.__name__, "ERROR")):
            with self.backend(extension(self.calls), "1"):
                self.refused(nd.E_FT_GIL_REENABLED)
            self.python_only(extension(self.calls))

    def python_only(self, module):
        with self.backend(module):
            for fn, args in self.valid:
                self.assertEqual(fn(*args), rsl.rsl_entry_digest((args[0] if len(args) == 1 else args)[-1]))
            self.assertEqual(self.calls, [])

    def test_runtime_faults_divergence_and_false_refusal(self):
        def refuse(code):
            op = Mock(side_effect=NativeContractError(code, "mesh"))
            return extension(self.calls, {CHAIN: op, FENCE: op})
        for code in ("E_NATIVE_FORK_POISONED", "E_FT_GIL_REENABLED"):
            with self.backend(refuse(code), "1"):
                self.refused(code)
        wrong = extension(self.calls, dict.fromkeys(FAKE_OPS, lambda *_args: bytes(32)))
        for fn, args in self.valid:
            for switch in (None, "1"):
                with self.backend(wrong, switch, shadow=True):
                    result, events = outcome(fn, *args)
                    self.assertEqual((result[2], events), (nd.E_NATIVE_SHADOW_DIVERGENCE, []))
            # A native refusal stands even when the reference accepts the input.
            with self.backend(refuse(E_RSL_FENCE_STALE), "1"):
                result, events = outcome(fn, *args)
                self.assertEqual((result[0], result[3], len(events)), (MeshError, "native stale refusal", 1))
        # In auto mode a faulty wheel reaches long chains, but never a single link.
        for module, code in ((refuse("E_NATIVE_FORK_POISONED"), "E_NATIVE_FORK_POISONED"),
                             (refuse(E_RSL_FENCE_STALE), E_RSL_FENCE_STALE)):
            with self.backend(module):
                self.assertEqual(rsl.rsl_fence_check(*self.long[:2]), rsl.rsl_entry_digest(self.long[1]))
                self.assertEqual(self.calls, [])
                self.assertEqual(outcome(rsl.verify_rsl_chain_offline, self.long[:64])[0][2], code)

    def test_cold_import_loads_no_dispatch(self):
        script = ("import json, sys; sys.path.insert(0, sys.argv[1]); from recursion_core.mesh import storm_rsl as r\n"
                  "a = r.RslEntry(1, 1, bytes(32), bytes(32), bytes(32)); d = r.rsl_entry_digest(a)\n"
                  "b = r.RslEntry(2, 1, bytes(32), bytes(32), d); r.rsl_fence_check(a, b)\n"
                  "r.verify_rsl_chain_offline([a, b]); print(json.dumps(list(sys.modules)))")
        flags = ["-X", "gil=0"] if _native.free_threaded_build() else []
        done = subprocess.run([sys.executable, "-I", "-B", *flags, "-c", script, str(CORE)], env=CLEAN_ENV,
                              capture_output=True, text=True, timeout=60, check=True)
        watched = {rsl.__name__, sync.__name__, nd.__name__, _native.MODULE}
        self.assertEqual(watched.intersection(json.loads(done.stdout)), {rsl.__name__})

    def run_threads(self, work, count=4):
        barrier = threading.Barrier(count)

        def body(index):
            barrier.wait(30)
            start = time.perf_counter()
            work(index)
            return start, time.perf_counter()
        with ThreadPoolExecutor(count) as pool:
            spans = list(pool.map(body, range(count)))
        return max(end for _, end in spans) - min(start for start, _ in spans)

    def test_four_thread_stress(self):
        chain, head, second = self.long[:64], *map(rsl.rsl_entry_digest, (self.long[63], self.long[1]))
        bad, loops = [*chain[:63], replace(chain[63], epoch=0)], 40

        def work(_index):
            for _ in range(loops):
                self.assertEqual((rsl.verify_rsl_chain_offline(chain), rsl.rsl_fence_check(*chain[:2])), (head, second))
                self.assertEqual(outcome(rsl.verify_rsl_chain_offline, bad)[0][3], "epoch rollback")
        for mode in MODES:
            for label, module in self.extensions():
                with self.subTest(extension=label, mode=mode), self.backend(module, *mode):
                    self.run_threads(work)
                    self.assertEqual((self.calls.count(CHAIN), self.calls.count(FENCE)),
                                     (8 * loops, 4 * loops if mode in FENCE_MODES else 0))
        self.assertFalse(getattr(sys.flags, "gil", None) == 0 and sys._is_gil_enabled())

    def test_live_extension_speedup(self):
        """Report timings. Without the wheel, report the baseline and prove dispatch on the fake."""
        chain, head = self.long[:512], rsl.rsl_entry_digest(self.long[511])

        def best(rounds=40):
            return min(timeit.repeat(lambda: rsl.verify_rsl_chain_offline(chain), number=1, repeat=rounds)) * 1e6
        with self.backend(LIVE, "0"):
            pure = best()
        if LIVE is None:
            with self.backend(extension(self.calls)):
                best(4)
                self.assertEqual(self.calls, [CHAIN] * 4)
            print(f"\nRSL 512: python {pure:.0f} us, native not installed, 4 of 4 fake dispatches", file=sys.stderr)
            return
        for switch, shadow in MODES:
            with self.backend(LIVE, switch, shadow):
                self.assertEqual(rsl.verify_rsl_chain_offline(chain), head)
                self.assertEqual(rsl.rsl_fence_check(*chain[:2]), rsl.rsl_entry_digest(chain[1]))
        private = [make_chain(512) for _ in range(4)]

        def work(index):
            for _ in range(400):
                rsl.verify_rsl_chain_offline(private[index])
        with self.backend(LIVE):
            native = best()
            one, four = (min(self.run_threads(work, count) for _ in range(3)) for count in (1, 4))
        print(f"\nRSL 512: python {pure:.0f} us, native {native:.0f} us, speedup {pure / native:.2f}x, "
              f"4-thread scaling {4 * one / four:.2f}x", file=sys.stderr)
        self.assertLess(native, pure)


if __name__ == "__main__":
    unittest.main()
