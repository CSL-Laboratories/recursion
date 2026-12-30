"""The nesting bound of ports._bounded_json, and the bounded run records of the cross-OS starter.

``reference_bounded_json`` is the per-character scan that the compiled one replaced. Every input here must give the
same value, or the same error type and message, from both. ``RECURSION_RUN_BENCH=1`` also times the two.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import random
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.daemon import crossos_runtime as rt
from recursion_core.daemon import ports as P
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.events.db import sqlite_wal_refusal

FUZZ_CASES = 64_000
CAP = 8


def reference_bounded_json(text):
    depth, quoted, escaped = 0, False, False
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in '[{':
            depth += 1
            if depth > 100:
                raise P.PortError('JSON nesting exceeds 100 containers')
        elif char in ']}':
            depth -= 1
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise P.PortError(f'not JSON ({type(exc).__name__})') from None


def outcome(function, value):
    try:
        return 'value', repr(function(value))
    except Exception as exc:  # noqa: BLE001 - the type and the message are what is compared
        return type(exc), str(exc)


def random_json(rng, depth=0):
    kind = rng.randrange(8 if depth < 4 else 5)
    if kind < 3:
        return ''.join(rng.choice('[]{}"\\a\n\ud800\u00e9') for _ in range(rng.randrange(9)))
    if kind == 3:
        return rng.choice((None, True, False, 0, -7, 1.5))
    if kind == 4:
        return rng.choice(([], {}, ''))
    if kind == 5:
        return {f'k{n}[{{"': random_json(rng, depth + 1) for n in range(rng.randrange(4))}
    return [random_json(rng, depth + 1) for _ in range(rng.randrange(4))]


def fuzz_input(rng, number):
    kind = number % 4
    if kind == 0:  # noise that opens, closes, quotes and escapes at random
        return ''.join(rng.choices('[{]}"\\a,:1 \n\ud800', (6, 6, 3, 3, 2, 2, 1, 1, 1, 1, 1, 1, 1), k=rng.randrange(260)))
    if kind == 1:  # nesting on both sides of the bound, around a string that holds brackets
        depth = rng.randrange(95, 107)
        inner = json.dumps(random_json(rng), ensure_ascii=rng.random() < 0.5)
        return '[' * depth + inner + ']' * (depth + rng.choice((0, 0, 0, 1, -1)))
    if kind == 2:  # many openings, mostly shallow or inside a string, sometimes cut short
        quote = rng.choice(('"', '"', '\\"', ''))
        text = '[' + '[],' * rng.randrange(120) + quote + rng.choice('[{') * rng.randrange(130) + quote + ']'
        return text[:rng.randrange(len(text) + 1)] if rng.random() < 0.3 else text
    text = json.dumps(random_json(rng), ensure_ascii=rng.random() < 0.5)
    return text if rng.random() < 0.5 else text[:rng.randrange(len(text) + 1)] + rng.choice(('', '\\', '"', ']'))


class BoundedJsonParityTests(unittest.TestCase):
    def check(self, value):
        expected = outcome(reference_bounded_json, value)
        self.assertEqual(outcome(P._bounded_json, value), expected, repr(value)[:300])
        return expected

    def test_fuzzed_text_parity(self):
        rng, seen = random.Random(24), {}
        for number in range(FUZZ_CASES):
            kind, detail = self.check(fuzz_input(rng, number))
            key = 'value' if kind == 'value' else detail
            seen[key] = seen.get(key, 0) + 1
        self.assertEqual(set(seen), {'value', 'not JSON (JSONDecodeError)', 'JSON nesting exceeds 100 containers'})
        self.assertGreater(min(seen.values()), 5000, seen)

    def test_boundary_and_string_edges(self):
        for depth in (1, 99, 100, 101, 102, 5000):
            for left, right in ('[]', '{}'):
                self.check(left * depth + right * depth)
                self.check(json.dumps(left * depth))
                self.check('"\\"' + left * depth + '"')
                self.check('"\\\\"' + left * depth)
                self.check('"' + left * depth)
                self.check('"' + left * depth + '\\')
                self.check('\\"' + left * depth + '"' + left * depth)
                self.check(right * depth + left * depth * 2)
                self.check('"\\\n' + left * depth + '"')
                self.check('\ud800' + left * depth)
                self.check('["\ud800",' + left * depth + right * depth + ']')
        self.assertEqual(P._bounded_json('[' * 100 + ']' * 100), json.loads('[' * 100 + ']' * 100))
        with self.assertRaisesRegex(P.PortError, 'JSON nesting exceeds 100 containers'):
            P._bounded_json('[' * 101 + ']' * 101)

    def test_oversized_strings(self):
        for body in ('a', '[', '\\"', '\\\\', '\u00e9', '"[]",'):
            size = 300_000 // len(body)
            for text in ('"' + body * size + '"', '"' + body * size, '[' * 101 + '"' + body * size + '"',
                         '[' + '[],' * 200 + '"' + body * size + '"]'):
                self.check(text)

    def test_non_text_parity(self):
        class Text(str):
            pass

        many = ['['] * 101
        for value in (None, True, 5, 1.5, object, b'', b'[]', b'[' * 200, bytearray(b'{}'), bytearray(), memoryview(b'1'),
                      [], [1], ['['], many, tuple(many), many[:100], many[:100] + [5], many + [5], ['"'] + many,
                      ['"', 5, *many], ['"', '\\', '"', *many, '"'], ['"', '\\', '\\', '"', *many], ['"', '"', *many],
                      [''] * 101, ['[{'] * 101, ['}{'] * 101, ['\\', '"', *many], {}, {'[': 1}, set(), range(3),
                      Text('[1]'), Text('[' * 101), Text('"' + '[' * 200 + '"')):
            self.check(value)
        rng = random.Random(7)
        for _ in range(4000):
            self.check(rng.choices(('[', '{', ']', '"', '\\', '', 'ab', '[{', 5),
                                   (90, 90, 5, 3, 3, 3, 3, 3, rng.random()), k=rng.randrange(280)))

    def test_adversarial_text_stays_linear(self):
        for text in ('"' * 400_000, '\\"' * 200_000, '"' + '\\"' * 200_000, '[' * 100 + '"\\' * 200_000):
            text += '[]' * 101
            start = time.perf_counter()
            outcome(P._bounded_json, text)
            self.assertLess(time.perf_counter() - start, 10)

    @unittest.skipUnless(os.environ.get('RECURSION_RUN_BENCH') == '1', 'set RECURSION_RUN_BENCH=1 to time the scan')
    def test_benchmark(self):
        filler = 256 * 1024
        cases = {
            '256 KiB string': json.dumps({'effect_id': 'e', 'text': 'x' * filler}),
            '256 KiB string, 200 brackets in it': json.dumps({'text': '[' * 200 + 'x' * filler}),
            '256 KiB of small containers': json.dumps([[1]] * (filler // 5)),
            'small frame': json.dumps({'effect_id': 'e', 'stop_epoch': 0, 'payload': {'a': [1, 2, 3]}}),
        }
        for name, text in cases.items():
            best = []
            loops = 1 if len(text) > 1000 else 2000
            for function in (reference_bounded_json, P._bounded_json):
                samples = []
                for _ in range(25):
                    start = time.perf_counter_ns()
                    for _ in range(loops):
                        function(text)
                    samples.append((time.perf_counter_ns() - start) / loops)
                best.append(sorted(samples)[len(samples) // 2])
            print(f'\nBENCH {name}: {best[0] / 1000:.2f} us -> {best[1] / 1000:.2f} us ({best[0] / best[1]:.1f}x)')
            self.assertGreater(best[0], best[1])


class StarterBoundsTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(rt, '_MAX_RUN_RECORDS', CAP))
        self.starter = rt._CrossOSStarter()
        self.seen = []
        self.starter.add_result_observer(lambda run_id, result: self.seen.append(run_id))

    def wire_registry(self):
        if sqlite_wal_refusal() is not None:
            self.skipTest('this host refuses the SQLite WAL store')
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='w4j-bounds-'))).resolve()
        if os.name == 'nt':
            root = Path(rt.persistence_for('win32').verify_state_root(str(root), create=True, repair=True).path)
        registry = rt.DurableLocalRunRegistry(root)
        self.addCleanup(registry.close)
        kill_tree = mock.Mock(_lock=threading.Lock(), _runs={})
        self.starter.set_reconciler(rt.CrossOSExitReconciler(registry, kill_tree, self.starter))
        return root, registry

    def settle(self, *numbers):
        for number in numbers:
            self.starter.record_result_and_notify(f'run-{number}', {'status': 'ok', 'n': number})

    def test_settled_results_evict_oldest_first(self):
        self.settle(*range(CAP * 5))
        newest = [f'run-{n}' for n in range(CAP * 4, CAP * 5)]
        self.assertEqual(list(self.starter.results), newest)
        self.assertEqual(self.starter._notified_results, set(newest))
        self.assertEqual(self.starter._notifying_results, set())
        self.assertEqual(self.seen, [f'run-{n}' for n in range(CAP * 5)])
        self.settle(CAP * 5 - 1)
        self.assertEqual(len(self.seen), CAP * 5, 'a kept run is still delivered once')

    def test_restored_results_are_bounded(self):
        for number in range(CAP * 3):
            self.starter.restore_persisted_result(f'run-{number}', {'n': number})
        self.starter.restore_persisted_result(f'run-{CAP * 3 - 1}', {'n': 'again'})
        self.assertEqual(len(self.starter.results), CAP)
        self.assertEqual(len(self.starter._notified_results), CAP)
        self.assertEqual(self.starter.results[f'run-{CAP * 3 - 1}'], {'n': 'again'})

    def test_a_run_in_flight_is_never_evicted(self):
        self.assertTrue(self.starter.claim_result('claimed', {'status': 'claimed'}))
        self.settle(*range(CAP * 3))
        self.assertEqual(self.starter.results['claimed'], {'status': 'claimed'})
        self.assertFalse(self.starter.claim_result('claimed', {'status': 'other'}))
        self.starter.record_result_and_notify('claimed', {'status': 'other'})
        self.assertEqual(self.seen[-1], 'claimed')
        self.assertEqual(self.starter.results['claimed'], {'status': 'claimed'}, 'just settled, so kept')
        self.assertEqual(len(self.starter.results), CAP)
        self.settle(*range(100, 100 + CAP))
        self.assertNotIn('claimed', self.starter.results)

    def test_an_evicted_result_is_still_answered_from_the_registry(self):
        root, registry = self.wire_registry()
        for number in range(CAP * 2):
            registry.save_process_meta(f'run-{number}', pid=None, process_create_time=None, pgid=None,
                                       cgroup=f'local-run:run-{number}', observed={'state': 'terminated'})
        self.settle(*range(CAP * 2))
        self.assertNotIn('run-0', self.starter.results)
        self.assertEqual(self.starter.results.get('run-0'), {'status': 'ok', 'n': 0})
        self.assertEqual(self.starter.results.get('never', 'default'), 'default')
        self.assertIsNone(self.starter.results.get('never'))
        control = DaemonControl(None, registry, None, self.starter, root)
        for number in (0, CAP * 2 - 1):
            self.assertEqual(control._result(f'run-{number}'), {'status': 'ok', 'n': number})
            self.assertEqual(control._observed_result(f'run-{number}', full=True)['status'], 'ok')
        self.assertEqual(len(self.starter.results), CAP, 'a read does not bring the record back')

    def test_an_evicted_run_is_not_settled_again(self):
        _root, registry = self.wire_registry()
        registry.put({'run_id': 'run-0', 'state': 'running', 'cgroup': 'local-run:run-0'})
        registry.save_process_meta('run-0', pid=None, process_create_time=None, pgid=None,
                                   cgroup='local-run:run-0', observed={'state': 'running'})
        self.settle(*range(CAP * 2))
        self.assertFalse(self.starter.has_recorded_result('run-0'))
        self.starter._reconciler._record_natural_exit('run-0', 'local-run:run-0', 1)
        self.assertEqual(self.seen.count('run-0'), 1)
        self.assertEqual(registry.get_meta_field('run-0', 'result'), {'status': 'ok', 'n': 0})

    def test_registry_is_not_read_before_anything_can_be_evicted(self):
        reconciler = mock.Mock()
        self.starter.set_reconciler(reconciler)
        self.settle(*range(CAP - 1))
        self.assertIsNone(self.starter.results.get('absent'))
        reconciler._registry.get_meta_field.assert_not_called()

    def test_start_failures_are_bounded_and_keep_the_latest(self):
        for number in range(CAP * 3):
            with self.assertRaises(rt.StartRefused) as caught:
                self.starter({'run_id': f'run-{number}', 'engine': 'none'})
            self.assertEqual((caught.exception.code, caught.exception.detail), ('route_not_configured', 'none'))
        self.assertEqual(list(self.starter.failures), [f'run-{n}' for n in range(CAP * 2, CAP * 3)])
        with self.assertRaises(rt.StartRefused):
            self.starter({'run_id': f'run-{CAP * 2}', 'engine': 'other'})
        self.assertEqual(list(self.starter.failures)[-1], f'run-{CAP * 2}')
        self.assertEqual(self.starter.failures[f'run-{CAP * 2}'], {'code': 'route_not_configured', 'detail': 'other'})
        self.assertEqual(len(self.starter.failures), CAP)

    def test_route_starter_refusal_is_recorded_and_reraised(self):
        refusal = rt.StartRefused('launch_timeout', 'slow')
        self.starter._route_starter = mock.Mock(_routes={'demo': {}}, side_effect=refusal)
        with self.assertRaises(rt.StartRefused) as caught:
            self.starter({'run_id': 'run-a', 'engine': 'demo'})
        self.assertIs(caught.exception, refusal)
        self.assertEqual(self.starter.failures, {'run-a': {'code': 'launch_timeout', 'detail': 'slow'}})

    def test_concurrent_settlement_delivers_each_run_once(self):
        workers, each = 8, 60
        barrier = threading.Barrier(workers)

        def work(base):
            barrier.wait()
            for offset in range(each):
                self.settle(base * each + offset)
                with self.assertRaises(rt.StartRefused):
                    self.starter({'run_id': f'run-{base * each + offset}', 'engine': 'none'})

        errors = []
        self.enterContext(mock.patch.object(threading, 'excepthook', errors.append))
        threads = [threading.Thread(target=work, args=(base,)) for base in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual(errors, [])
        self.assertEqual(sorted(self.seen), sorted(f'run-{n}' for n in range(workers * each)))
        self.assertEqual(set(self.starter.results), self.starter._notified_results)
        self.assertEqual((len(self.starter.results), len(self.starter.failures)), (CAP, CAP))


if __name__ == '__main__':
    unittest.main()
