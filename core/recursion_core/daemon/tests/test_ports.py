"""The daemon's dependency-injection ports (PR-W2.1b): validation, clock, durable store, wire, effect sink.

Every case runs on Linux, Windows and macOS: the ports and their controller make no POSIX call. The one Linux-only
fact (``Daemon`` itself) is asserted on both sides: the seam on Linux, the typed refusal on Windows. Nothing here
opens a socket; ``test_ports_no_new_network_or_listeners`` counts every socket call and expects none.
Check C (``tools/check_c_w2_1b_ports.py``) cuts one line of ports.py at a time and names the test that kills it.
"""
from __future__ import annotations

import ast
import dataclasses
import errno
import hashlib
import inspect
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import types
import unittest
from unittest import mock

import recursion_core
import recursion_core.daemon as daemon_module
from recursion_core.daemon import Daemon, PlatformUnsupported
from recursion_core.daemon import ports as P

CORE = str(Path(recursion_core.__file__).resolve().parents[1])
GIL_OFF = sys._xoptions.get('gil') == '0' or os.environ.get('PYTHON_GIL') == '0'
THREADS = 16
SIM_SEED = 238
SIM_STEPS = 160
# The event digest of run_simulation(SIM_SEED). It is the same on every interpreter, platform and hash seed.
PINNED_SIM_DIGEST = '5cf7c01a68c7084e98716d8ade72a0f9c9e0946b0c7a96a2701109c08d58f0bf'
CHILD = ('import sys\nfrom recursion_core.daemon.tests.test_ports import run_simulation\n'
         'print(run_simulation(int(sys.argv[1]))["digest"])\n')
# Network and process modules ports.py must never import.
BARRED_IMPORTS = {'socket', 'ssl', 'http', 'urllib', 'asyncio', 'selectors', 'subprocess', 'random',
                  'recursion_telemetry', 'multiprocessing'}

_AUDIT = {'on': False, 'events': []}


def _audit(event, args):
    if _AUDIT['on'] and event.startswith('socket.'):
        _AUDIT['events'].append(event)


def _child_flags():
    return ['-X', 'gil=0'] if GIL_OFF else []


def run_simulation(seed: int, steps: int = SIM_STEPS) -> dict:
    """One seeded run through every simulation adapter. Returns its event digest, violations and fault counts."""
    clock = P.SimClockPort(start_ns=1_000_000)
    durable = P.FaultInjectingDurablePort(P.InMemoryDurablePort(), seed=seed, crash=0.08, enospc=0.05)
    wire = P.FaultInjectingWirePort(P.LoopbackQueueWirePort(capacity=16), seed=seed + 1, drop=0.08, dup=0.1,
                                    reorder=0.1, partition=0.06, heal=0.25)
    executions = []

    def handler(effect_id, payload):
        executions.append([effect_id, clock.now_ns(), payload['n']])
        return {'n': payload['n']}

    sink = P.GuardedEffectSinkPort(durable, handler)
    controller = P.DaemonPortController(P.DaemonPorts(clock, durable, wire, sink))
    rng = P.SeededRng(seed ^ 0xC52)
    faults = []
    stop_at = None
    for step in range(steps):
        clock.advance(1 + rng.below(997))
        if step == steps * 3 // 4:
            controller.stop()
            stop_at = clock.now_ns()
        effect = f'effect-{rng.below(24)}'
        choice = rng.below(8)
        try:
            if choice < 3:
                controller.approve(effect, approved=rng.below(5) != 0)
            elif choice < 4:
                controller.submit(f'intent-{step}', 'run.start', {'effect': effect, 'n': step})
            else:
                controller.request(effect, {'n': step})
        except P.SimulatedCrash:
            faults.append(['crash', step])
        except P.DurableConflict:
            faults.append(['conflict', step])
        except OSError as exc:
            if exc.errno != errno.ENOSPC:
                raise
            faults.append(['enospc', step])
        if rng.below(3) == 0:
            controller.pump()
    controller.pump()
    controller.pump()
    snapshot = durable.snapshot_state()
    violations = []
    executed = [effect for effect, _, _ in executions]
    if len(executed) != len(set(executed)):
        violations.append('an effect ran twice')
    for effect, at, _ in executions:
        approval = snapshot['approvals'].get(effect)
        if not approval or approval['approved'] is not True or approval['stop_epoch'] != 0:
            violations.append(f'{effect} ran without an approval for its epoch')
        if stop_at is not None and at >= stop_at:
            violations.append(f'{effect} ran after the Stop')
    if durable.verify_chain() != durable.durable_seq() or snapshot['seq'] != durable.durable_seq():
        violations.append('the durable chain does not cover every record')
    dropped = {tag for kind, tag in wire.events() if kind == 'partition_drop'}
    received = {event['frame'] for event in controller.events() if event['event'] == 'dispatch'}
    if dropped & received:
        violations.append('a frame dropped by the partition was received')
    record = {'events': controller.events(), 'wire': wire.events(), 'durable': durable.events(),
              'executions': executions, 'head': snapshot['head'], 'faults': faults}
    digest = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()
    outcomes = [event.get('reason') or event['status'] for event in controller.events() if event['event'] == 'dispatch']
    counts = dict(wire.counts, **durable.counts, executed=len(executions), stopped=outcomes.count('stopped'),
                  deduped=outcomes.count('deduped'), sink_stopped=int(sink.stopped))
    return {'digest': digest, 'violations': violations, 'counts': counts}


def _approved_sink(*effects, epoch=0):
    durable = P.InMemoryDurablePort()
    for effect in effects:
        durable.record_approval(effect, epoch, True)
    calls = []
    lock = threading.Lock()

    def handler(effect_id, payload):
        with lock:
            calls.append(effect_id)
        return {'ran': effect_id}

    return durable, P.GuardedEffectSinkPort(durable, handler), calls


class PortsTests(unittest.TestCase):
    maxDiff = None

    def test_ports_validation_fail_closed(self):
        good = P.default_ports()
        look_alike = types.SimpleNamespace(clock=good.clock, durable=good.durable, wire=good.wire, sink=good.sink)
        with self.assertRaises(P.PortError):
            P.validate_ports(look_alike)
        for bad in (None, object(), (good.clock, good.durable, good.wire, good.sink), dict(clock=good.clock)):
            with self.assertRaises(P.PortError):
                P.validate_ports(bad)
        self.assertIs(P.validate_ports(good), good)
        for field in ('clock', 'durable', 'wire', 'sink'):
            for member in (None, object(), 'text', type(getattr(good, field))):
                with self.assertRaises(P.PortError):
                    P.validate_ports(dataclasses.replace(good, **{field: member}))

        class HalfClock:
            def now_ns(self):
                return 0

        class OddWire(P.LoopbackQueueWirePort):
            closed = 'no'

        class LateSink(P.GuardedEffectSinkPort):
            dispatch = None

        with self.assertRaises(P.PortError):
            P.validate_ports(dataclasses.replace(good, clock=HalfClock()))
        with self.assertRaises(P.PortError):
            P.validate_ports(dataclasses.replace(good, wire=OddWire()))
        with self.assertRaises(P.PortError):
            P.validate_ports(dataclasses.replace(good, sink=LateSink(good.durable, lambda e, p: None)))
        other = P.GuardedEffectSinkPort(P.InMemoryDurablePort(), lambda e, p: None)
        with self.assertRaises(P.PortError):
            P.validate_ports(dataclasses.replace(good, sink=other))
        with self.assertRaises(dataclasses.FrozenInstanceError):
            good.clock = P.SimClockPort()
        self.assertIsInstance(good.clock, P.SystemClockPort)
        self.assertIsInstance(good.durable, P.InMemoryDurablePort)
        self.assertIsInstance(good.wire, P.LoopbackQueueWirePort)
        self.assertIsInstance(good.sink, P.GuardedEffectSinkPort)
        self.assertIs(good.sink.durable, good.durable)
        for adapter, protocol in ((P.SimClockPort(), P.ClockPort), (P.SystemClockPort(), P.ClockPort),
                                  (P.InMemoryDurablePort(), P.DurablePort),
                                  (P.FaultInjectingDurablePort(P.InMemoryDurablePort(), seed=1), P.DurablePort),
                                  (P.LoopbackQueueWirePort(), P.WirePort),
                                  (P.FaultInjectingWirePort(P.LoopbackQueueWirePort(), seed=1), P.WirePort),
                                  (good.sink, P.EffectSinkPort)):
            self.assertIsInstance(adapter, protocol)
        for build in (lambda: P.GuardedEffectSinkPort(object(), lambda e, p: None),
                      lambda: P.GuardedEffectSinkPort(P.InMemoryDurablePort(), 'not callable'),
                      lambda: P.FaultInjectingWirePort(object(), seed=1),
                      lambda: P.FaultInjectingDurablePort(P.InMemoryDurablePort(), seed=True),
                      lambda: P.FaultInjectingWirePort(P.LoopbackQueueWirePort(), seed=1, drop=1.5),
                      lambda: P.DaemonPortController(look_alike)):
            with self.assertRaises(P.PortError):
                build()

    def test_sim_clock_monotonic_refuses_rewind(self):
        clock = P.SimClockPort(start_ns=10)
        self.assertEqual(clock.advance(5), 15)
        with self.assertRaises(P.ClockRewind):
            clock.advance(-1)
        self.assertEqual(clock.now_ns(), 15)
        for bad in (True, False, 1.5, '1', None):
            with self.assertRaises(P.PortError):
                clock.advance(bad)
        self.assertEqual(clock.now_ns(), 15)
        with self.assertRaises(P.ClockRewind):
            clock.set_ns(14)
        self.assertEqual(clock.set_ns(15), 15)
        self.assertEqual(clock.set_ns(2_000_000_000), 2_000_000_000)
        self.assertIs(type(clock.now_ns()), int)
        self.assertEqual(clock.monotonic(), 2.0)
        for bad in (-1, True, 0.0):
            with self.assertRaises(P.PortError):
                P.SimClockPort(start_ns=bad)
        rng = P.SeededRng(7)
        readings = [clock.now_ns()]
        for _ in range(200):
            clock.advance(rng.below(1000))
            readings.append(clock.now_ns())
        self.assertEqual(readings, sorted(readings))
        system = P.SystemClockPort()
        ns = [system.now_ns() for _ in range(500)]
        seconds = [system.monotonic() for _ in range(500)]
        self.assertTrue(all(type(value) is int for value in ns))
        self.assertEqual(ns, sorted(ns))
        self.assertEqual(seconds, sorted(seconds))
        shared = P.SimClockPort()
        barrier = threading.Barrier(THREADS, timeout=30)

        def tick():
            barrier.wait()
            for _ in range(500):
                shared.advance(3)

        threads = [threading.Thread(target=tick) for _ in range(THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(shared.now_ns(), THREADS * 500 * 3)

    def test_durable_port_contiguous_seq_idempotent_and_conflict(self):
        durable = P.InMemoryDurablePort()
        self.assertEqual((durable.durable_seq(), durable.verify_chain()), (0, 0))
        self.assertEqual(durable.append_intent('i1', 'run.start', {'a': 1, 'b': [1, 2]}), 1)
        self.assertEqual(durable.append_intent('i2', 'run.stop', {}), 2)
        self.assertEqual(durable.append_intent('i1', 'run.start', {'b': [1, 2], 'a': 1}), 1)
        with self.assertRaises(P.DurableConflict):
            durable.append_intent('i1', 'run.start', {'a': 2, 'b': [1, 2]})
        with self.assertRaises(P.DurableConflict):
            durable.append_intent('i1', 'run.stop', {'a': 1, 'b': [1, 2]})
        self.assertEqual(durable.durable_seq(), 2)
        self.assertEqual(durable.record_approval('e1', 0, True), 3)
        self.assertEqual(durable.record_approval('e1', 0, True), 3)
        with self.assertRaises(P.DurableConflict):
            durable.record_approval('e1', 0, False)
        with self.assertRaises(P.DurableConflict):
            durable.record_approval('e1', 1, True)
        for bad in (lambda: durable.append_intent('', 'k', {}), lambda: durable.append_intent('i9', 'k', []),
                    lambda: durable.append_intent('i9', 'k', {'x': float('nan')}),
                    lambda: durable.append_intent('i9', 'k', {1: 'int key'}),
                    lambda: durable.append_intent('i9', 'k', {'t': (1, 2)}),
                    lambda: durable.record_approval('e9', -1, True), lambda: durable.record_approval('e9', 0, 1),
                    lambda: durable.record_approval('e9', True, True)):
            with self.assertRaises(P.PortError):
                bad()
        self.assertEqual(durable.durable_seq(), 3)
        self.assertEqual(durable.verify_chain(), 3)
        snapshot = durable.snapshot_state()
        self.assertEqual(snapshot['intents']['i1'], {'seq': 1, 'kind': 'run.start', 'payload': {'a': 1, 'b': [1, 2]}})
        self.assertEqual(snapshot['approvals'], {'e1': {'seq': 3, 'stop_epoch': 0, 'approved': True}})
        snapshot['approvals']['e1']['approved'] = False
        self.assertIs(durable.snapshot_state()['approvals']['e1']['approved'], True)
        self.assertEqual(snapshot['head'], durable._records[-1]['hash'])

        shared = P.InMemoryDurablePort()
        barrier = threading.Barrier(THREADS, timeout=30)
        seqs = [[] for _ in range(THREADS)]

        def append(index):
            barrier.wait()
            for n in range(40):
                seqs[index].append(shared.append_intent(f't{index}-{n}', 'run.start', {'n': n}))
                seqs[index].append(shared.append_intent(f't{index}-{n}', 'run.start', {'n': n}))

        threads = [threading.Thread(target=append, args=(index,)) for index in range(THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        distinct = sorted({seq for row in seqs for seq in row})
        self.assertEqual(distinct, list(range(1, THREADS * 40 + 1)))
        self.assertEqual(shared.verify_chain(), THREADS * 40)

        tampered = P.InMemoryDurablePort()
        for n in range(3):
            tampered.append_intent(f'i{n}', 'run.start', {'n': n})
        tampered._records[1] = dict(tampered._records[1], body='{"kind":"run.start","payload":{"n":9}}')
        with self.assertRaises(P.ChainBroken):
            tampered.verify_chain()
        relinked = P.InMemoryDurablePort()
        for n in range(3):
            relinked.append_intent(f'i{n}', 'run.start', {'n': n})
        del relinked._records[1]
        with self.assertRaises(P.ChainBroken):
            relinked.verify_chain()

    def test_sink_accessors_and_controller_reentry_are_bounded(self):
        actions = ('stop_epoch', 'stopped', 'executions', 'dispatch', 'stop', 'approve', 'request', 'controller_stop')
        for action in actions:
            with self.subTest(action=action):
                def handler(effect, payload):
                    if action in ('stop_epoch', 'stopped'):
                        return getattr(ports.sink, action)
                    if action == 'dispatch':
                        return ports.sink.dispatch('nested', 0, {})
                    if action == 'controller_stop':
                        return controller.stop()
                    if action == 'approve':
                        return controller.approve('nested')
                    if action == 'request':
                        return controller.request('nested', {})
                    return getattr(ports.sink, action)()

                ports = P.default_ports(handler=handler)
                controller = P.DaemonPortController(ports)
                controller.approve('outer')
                results = []
                worker = threading.Thread(target=lambda: results.append(ports.sink.dispatch('outer', 0, {})),
                                          daemon=True)
                worker.start()
                worker.join(5)
                self.assertFalse(worker.is_alive(), action)
                self.assertEqual(results[0]['status'], 'failed')
                self.assertEqual(results[0]['result'], {'error': 'PortError'})
                self.assertEqual(ports.sink.executions(), 1)
                self.assertFalse(ports.sink.stopped)

    def test_sink_result_snapshots_isolate_handler_and_callers(self):
        retained = {'items': [{'n': 1}], 'tuple': ([2],), 'primitive': None}
        calls = []

        def handler(effect, payload):
            calls.append(effect)
            return retained

        ports = P.default_ports(handler=handler)
        ports.durable.record_approval('e', 0, True)
        first = ports.sink.dispatch('e', 0, {})
        retained['items'][0]['n'] = 99
        retained['tuple'][0].append(3)
        first['result']['items'].append('caller')
        first['result']['tuple'][0].append(4)
        expected = {'items': [{'n': 1}], 'tuple': ([2],), 'primitive': None}
        second = ports.sink.dispatch('e', 0, {})
        self.assertEqual(second['result'], expected)
        second['result']['items'][0]['n'] = 88
        self.assertEqual(ports.sink.dispatch('e', 0, {})['result'], expected)
        self.assertEqual(calls, ['e'])

    def test_reordered_frames_survive_saturation_and_drain(self):
        inner = P.LoopbackQueueWirePort(capacity=1)
        wire = P.FaultInjectingWirePort(inner, seed=1, reorder=1)
        self.assertTrue(wire.send(b'first'))
        self.assertTrue(wire.send(b'second'))
        self.assertEqual(inner.pending(), (0, 1))
        self.assertEqual([wire.recv(), wire.recv(), wire.recv()], [b'second', b'first', None])

    def test_partition_retains_held_frame_until_healed(self):
        inner = P.LoopbackQueueWirePort(capacity=2)
        wire = P.FaultInjectingWirePort(inner, seed=1, reorder=1)
        self.assertTrue(wire.send(b'held'))
        wire._partition = 1 << 32
        self.assertFalse(wire.send(b'partition'))
        self.assertIsNone(wire.recv())
        self.assertEqual(inner.pending(), (0, 0))
        self.assertEqual(wire._held, b'held')
        wire._heal = 1 << 32
        self.assertTrue(wire.send(b'healing'))
        self.assertEqual([wire.recv(), wire.recv()], [b'healing', b'held'])

    def test_reorder_refuses_closed_wire_and_discards_held_frame(self):
        for operation in ('send', 'recv', 'stop'):
            with self.subTest(operation=operation):
                inner = P.LoopbackQueueWirePort()
                wire = P.FaultInjectingWirePort(inner, seed=1, reorder=1)
                self.assertTrue(wire.send(b'held'))
                inner.close()
                if operation == 'stop':
                    self.assertFalse(wire.send(P.make_stop_frame(0)))
                elif operation == 'send':
                    self.assertFalse(wire.send(b'later'))
                else:
                    self.assertIsNone(wire.recv())
                self.assertIsNone(wire._held)
                self.assertFalse(wire.send(b'new'))
                self.assertIsNone(wire.recv())

    def test_json_depth_refusal_and_pump_continuation(self):
        ports = P.default_ports()
        controller = P.DaemonPortController(ports)
        controller.approve('valid')
        for depth in (101, 5000):
            nested = b'[' * depth + b']' * depth
            with self.assertRaises(P.PortError):
                P.decode_effect_frame(nested)
            self.assertTrue(ports.wire.send(nested))
        self.assertTrue(controller.request('valid', {}))
        self.assertEqual([item.get('reason', item['status']) for item in controller.pump()],
                         ['bad_frame', 'bad_frame', 'executed'])
        quoted = {'text': ('[{}]' + chr(34) + chr(92)) * 200}
        self.assertEqual(json.loads(P.canonical(quoted)), quoted)
        value = []
        for _ in range(5000):
            value = [value]
        with self.assertRaises(P.PortError):
            P.canonical(value)
        with self.assertRaises(P.PortError):
            P.canonical(json.loads('[' * 101 + ']' * 101))

    def test_durable_chain_replay_detects_projection_and_structure_corruption(self):
        def build():
            durable = P.InMemoryDurablePort()
            durable.append_intent('i', 'kind', {'n': 1})
            durable.record_approval('e', 0, True)
            self.assertEqual(durable.verify_chain(), 2)
            return durable

        mutations = (
            lambda d: setattr(d, '_records', None),
            lambda d: d._records.pop(),
            lambda d: d._records[0].pop('body'),
            lambda d: d._records.__setitem__(0, None),
            lambda d: d._records[0].__setitem__('seq', True),
            lambda d: d._intents.clear(),
            lambda d: d._approvals.__setitem__('e', (2, 0, 1)),
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                durable = build()
                mutate(durable)
                with self.assertRaises(P.ChainBroken):
                    durable.verify_chain()
        for body in ('[]', '{"approved":1,"stop_epoch":0}', '{"approved":true}',
                     '{"approved":true,"stop_epoch":false}'):
            with self.subTest(body=body):
                durable = build()
                durable._records[-1]['body'] = body
                durable._records[-1]['hash'] = P._record_hash(durable._records[-1])
                with self.assertRaises(P.ChainBroken):
                    durable.verify_chain()

    def test_default_ports_preserves_falsey_callable(self):
        class Handler:
            def __bool__(self):
                return False

            def __call__(self, effect, payload):
                return {'called': effect}

        ports = P.default_ports(handler=Handler())
        ports.durable.record_approval('e', 0, True)
        self.assertEqual(ports.sink.dispatch('e', 0, {})['result'], {'called': 'e'})

    def test_wire_port_frame_bound_and_stop_priority(self):
        made = []
        with mock.patch.object(socket, 'socket', side_effect=lambda *a, **k: made.append(a)):
            wire = P.LoopbackQueueWirePort(capacity=4)
            self.assertIs(wire.closed, False)
            self.assertEqual(P.MAX_PORT_FRAME_BYTES, 1 << 20)
            largest = b'x' * P.MAX_PORT_FRAME_BYTES
            self.assertTrue(wire.send(largest))
            with self.assertRaises(P.FrameTooLarge):
                wire.send(b'x' * (P.MAX_PORT_FRAME_BYTES + 1))
            self.assertEqual(wire.recv(), largest)
            self.assertIsNone(wire.recv())
            frames = [P.encode_effect_frame(f'e{n}', 0, {'n': n}) for n in range(5)]
            self.assertEqual([wire.send(frame) for frame in frames], [True, True, True, True, False])
            stop = P.make_stop_frame(3)
            self.assertTrue(wire.is_stop_frame(stop))
            self.assertFalse(any(wire.is_stop_frame(frame) for frame in frames))
            self.assertTrue(wire.send(stop))
            self.assertEqual(wire.pending(), (1, 4))
            self.assertEqual(wire.recv(), stop)
            self.assertEqual([wire.recv() for _ in range(5)], frames[:4] + [None])
            for bad in (bytearray(b'x'), 'text', None, memoryview(b'x')):
                with self.assertRaises(P.PortError):
                    wire.send(bad)
            for bad in (lambda: P.LoopbackQueueWirePort(0), lambda: P.LoopbackQueueWirePort(max_frame=(1 << 20) + 1),
                        lambda: P.LoopbackQueueWirePort(stop_capacity=True)):
                with self.assertRaises(P.PortError):
                    bad()
            faulty = P.FaultInjectingWirePort(P.LoopbackQueueWirePort(capacity=2), seed=1, partition=1.0)
            with self.assertRaises(P.FrameTooLarge):
                faulty.send(b'x' * (P.MAX_PORT_FRAME_BYTES + 1))
            self.assertFalse(faulty.send(frames[0]))
            self.assertTrue(faulty.send(stop))
            self.assertEqual((faulty.recv(), faulty.recv()), (stop, None))
            wire.close()
            self.assertIs(wire.closed, True)
            self.assertFalse(wire.send(frames[0]))
            self.assertFalse(wire.send(stop))
            with self.assertRaises(P.PortError):
                P.decode_effect_frame(b'{"effect_id":"e"}')
            self.assertEqual(P.decode_effect_frame(frames[1]),
                             {'effect_id': 'e1', 'stop_epoch': 0, 'payload': {'n': 1}})
        self.assertEqual(made, [])

    def test_effect_sink_requires_durable_approval_before_dispatch(self):
        durable, sink, calls = _approved_sink()
        out = sink.dispatch('e1', 0, {})
        self.assertEqual(calls, [])
        self.assertEqual(out, {'status': 'refused', 'reason': 'unapproved', 'effect_id': 'e1', 'stop_epoch': 0})
        durable.record_approval('e2', 0, False)
        out = sink.dispatch('e2', 0, {})
        self.assertEqual(calls, [])
        self.assertEqual(out['reason'], 'denied')
        durable.record_approval('e3', 1, True)
        self.assertEqual(sink.dispatch('e3', 0, {})['reason'], 'approval_epoch')
        durable.append_intent('e5', 'effect', {'x': 1})
        self.assertEqual(sink.dispatch('e5', 0, {'x': 1})['reason'], 'unapproved')
        self.assertEqual(calls, [])
        self.assertEqual(sink.executions(), 0)
        durable.record_approval('e4', 0, True)
        payload = {'list': [1]}
        out = sink.dispatch('e4', 0, payload)
        self.assertEqual(out, {'status': 'executed', 'effect_id': 'e4', 'stop_epoch': 0, 'result': {'ran': 'e4'}})
        self.assertEqual(calls, ['e4'])
        self.assertEqual(sink.dispatch('e1', 0, {})['reason'], 'unapproved')
        self.assertEqual(calls, ['e4'])
        for bad in (lambda: sink.dispatch('', 0, {}), lambda: sink.dispatch('e4', -1, {}),
                    lambda: sink.dispatch('e4', 0, []), lambda: sink.dispatch('e4', True, {})):
            with self.assertRaises(P.PortError):
                bad()
        failing = P.GuardedEffectSinkPort(durable, lambda e, p: 1 / 0)
        self.assertEqual(failing.dispatch('e4', 0, {})['status'], 'failed')
        self.assertEqual(failing.dispatch('e4', 0, {})['status'], 'deduped')

        holder = {}

        def reentrant(effect_id, payload):
            try:
                holder['sink'].dispatch('e4', 0, {})
            except P.PortError:
                return 'refused reentry'
            return 'reentered'

        holder['sink'] = P.GuardedEffectSinkPort(durable, reentrant)
        self.assertEqual(holder['sink'].dispatch('e4', 0, {})['result'], 'refused reentry')

    def test_effect_sink_stop_dominance_and_late_effect_refused(self):
        durable, sink, calls = _approved_sink('a', 'b')
        self.assertEqual(sink.dispatch('a', 0, {})['status'], 'executed')
        out = sink.dispatch('b', 5, {})
        self.assertEqual(calls, ['a'])
        self.assertEqual(out['reason'], 'stale_epoch')
        self.assertEqual(sink.stop(), 1)
        self.assertEqual(sink.stop(), 1)
        self.assertIs(sink.stopped, True)
        out = sink.dispatch('b', 0, {})
        self.assertEqual(calls, ['a'])
        self.assertEqual(out, {'status': 'refused', 'reason': 'stopped', 'effect_id': 'b', 'stop_epoch': 1})
        durable.record_approval('c', 1, True)
        self.assertEqual(sink.dispatch('c', 1, {})['reason'], 'stopped')
        self.assertEqual(sink.dispatch('a', 1, {})['reason'], 'stopped')
        self.assertEqual(calls, ['a'])

        late = []
        barrier = threading.Barrier(THREADS, timeout=30)

        def late_dispatch(index):
            barrier.wait()
            late.append(sink.dispatch('b', index % 2, {}).get('reason'))

        threads = [threading.Thread(target=late_dispatch, args=(index,)) for index in range(THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(late, ['stopped'] * THREADS)
        self.assertEqual(calls, ['a'])

        # A Stop waits for the effect already past the fence, and no effect starts after it.
        durable, sink, _ = _approved_sink('slow')
        entered, release, order = threading.Event(), threading.Event(), []

        def slow(effect_id, payload):
            entered.set()
            release.wait(30)
            order.append('effect')

        sink = P.GuardedEffectSinkPort(durable, slow)
        runner = threading.Thread(target=sink.dispatch, args=('slow', 0, {}))
        runner.start()
        self.assertTrue(entered.wait(30))
        stopper = threading.Thread(target=lambda: order.append(('stop', sink.stop())))
        stopper.start()
        stopper.join(0.2)
        self.assertTrue(stopper.is_alive())
        release.set()
        runner.join(30)
        stopper.join(30)
        self.assertEqual(order, ['effect', ('stop', 1)])

        # Through the controller: frames queued before the Stop are refused when they arrive.
        ports = P.default_ports(handler=lambda e, p: calls.append(e))
        controller = P.DaemonPortController(ports)
        controller.approve('q1')
        controller.request('q1', {})
        self.assertEqual(controller.stop(), 1)
        outcomes = controller.pump()
        self.assertEqual([o.get('reason', o['status']) for o in outcomes], ['stopped', 'stopped'])
        self.assertEqual(calls, ['a'])

    def test_effect_sink_execution_uniqueness_16_threads(self):
        if GIL_OFF:
            self.assertIs(sys._is_gil_enabled(), False)
        durable, sink, calls = _approved_sink('same', *[f'own-{n}' for n in range(THREADS)])
        barrier = threading.Barrier(THREADS, timeout=30)
        results = [None] * THREADS

        def race(index):
            barrier.wait()
            try:
                results[index] = sink.dispatch('same', 0, {'i': index})['status']
            except Exception as exc:
                results[index] = type(exc).__name__
            sink.dispatch(f'own-{index}', 0, {})
            sink.dispatch(f'own-{index}', 0, {})

        threads = [threading.Thread(target=race, args=(index,)) for index in range(THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(calls.count('same'), 1)
        self.assertEqual(sorted(results), ['deduped'] * (THREADS - 1) + ['executed'])
        self.assertEqual(len(calls), THREADS + 1)
        self.assertEqual(sorted(set(calls)), sorted(calls))
        self.assertEqual(sink.executions(), THREADS + 1)
        self.assertEqual(sink.dispatch('same', 0, {})['status'], 'deduped')
        if GIL_OFF:
            self.assertIs(sys._is_gil_enabled(), False)

        wire = P.LoopbackQueueWirePort(capacity=THREADS * 50)
        barrier = threading.Barrier(THREADS, timeout=30)

        def send(index):
            barrier.wait()
            for n in range(50):
                wire.send(P.encode_effect_frame(f'w{index}', 0, {'n': n}))
            wire.send(P.make_stop_frame(index))

        threads = [threading.Thread(target=send, args=(index,)) for index in range(THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        received = []
        while (frame := wire.recv()) is not None:
            received.append(frame)
        self.assertEqual(sum(wire.is_stop_frame(frame) for frame in received[:THREADS]), THREADS)
        self.assertEqual(len(set(received)), THREADS * 51)

    def test_deterministic_fault_simulation_reproducible(self):
        first = run_simulation(SIM_SEED)
        second = run_simulation(SIM_SEED)
        self.assertEqual([first['digest']], [second['digest']])
        self.assertEqual([first['digest']], [PINNED_SIM_DIGEST])
        self.assertEqual(first['violations'], [])
        counts = first['counts']
        for kind in ('drop', 'dup', 'reorder', 'partition', 'heal', 'partition_drop', 'enospc', 'crash_before',
                     'crash_after', 'executed', 'stopped', 'deduped', 'sink_stopped'):
            self.assertGreater(counts[kind], 0, kind)
        self.assertNotEqual([run_simulation(SIM_SEED + 1)['digest']], [first['digest']])
        for hash_seed in ('0', '4242'):
            env = {key: value for key, value in os.environ.items() if not key.startswith('PYTHON')}
            env.update(PYTHONPATH=CORE, PYTHONHASHSEED=hash_seed)
            done = subprocess.run([sys.executable, '-B', *_child_flags(), '-c', CHILD, str(SIM_SEED)],
                                  capture_output=True, text=True, timeout=120, env=env, cwd=CORE, check=False)
            self.assertEqual([done.returncode, done.stdout.strip()], [0, first['digest']])

    def test_daemon_optional_ports_seam_and_windows_honesty(self):
        ports = P.default_ports()
        parameter = inspect.signature(Daemon.__init__).parameters['ports']
        self.assertEqual((parameter.kind, parameter.default), (inspect.Parameter.KEYWORD_ONLY, None))
        if os.name == 'nt':
            for build in (lambda: Daemon(object(), object()), lambda: Daemon(object(), object(), ports=ports),
                          lambda: Daemon(object(), object(), ports=object())):
                with self.assertRaisesRegex(PlatformUnsupported, 'platform_unsupported'):
                    build()
        else:
            plain = Daemon(object(), object())
            self.assertIsNone(plain.ports)
            self.assertIs(plain.clock, time.monotonic)
            ported = Daemon(object(), object(), ports=ports)
            self.assertIs(ported.ports, ports)
            self.assertEqual(ported.clock, ports.clock.monotonic)
        # The seam itself, past the platform check, on every OS.
        with mock.patch.object(daemon_module, 'require_posix', lambda: None):
            plain = Daemon(object(), object(), lambda: 'boot-a')
            self.assertIsNone(plain.ports)
            self.assertIs(plain.clock, time.monotonic)
            self.assertIsNone(Daemon(object(), object(), ports=None).ports)
            clock = P.SimClockPort(start_ns=5_000_000_000)
            sim_ports = dataclasses.replace(ports, clock=clock)
            ported = Daemon(object(), object(), ports=sim_ports)
            self.assertIs(ported.ports, sim_ports)
            self.assertEqual(ported.clock(), 5.0)
            ported._stop_send_failed('run-1')
            self.assertFalse(ported._stop_send_due('run-1'))
            clock.advance(29_999_999_999)
            self.assertFalse(ported._stop_send_due('run-1'))
            clock.advance(1)
            self.assertTrue(ported._stop_send_due('run-1'))
            for bad in (object(), dataclasses.replace(ports, wire=None), (ports.clock,)):
                with self.assertRaises(P.PortError):
                    Daemon(object(), object(), ports=bad)
            with self.assertRaises(P.PortError):
                Daemon(object(), object(), clock=lambda: 0.0, ports=ports)
            with self.assertRaises(AttributeError):
                ported.ports = ports

    def test_ports_no_new_network_or_listeners(self):
        tree = ast.parse(Path(P.__file__).read_text(encoding='ascii'))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add((node.module or '').split('.')[0])
        self.assertEqual(sorted(imported & BARRED_IMPORTS), [])
        calls = []

        def refuse(name):
            def call(*args, **kwargs):
                calls.append(name)
                raise OSError(f'{name} refused by the test')
            return call

        if not _AUDIT.get('hooked'):
            sys.addaudithook(_audit)
            _AUDIT['hooked'] = True
        patches = [mock.patch.object(socket.socket, name, refuse(name)) for name in ('bind', 'listen', 'connect',
                                                                                      'connect_ex')]
        patches += [mock.patch.object(socket, name, refuse(name)) for name in ('create_connection',
                                                                               'create_server', 'socketpair')]
        for patch in patches:
            patch.start()
        _AUDIT['events'].clear()
        _AUDIT['on'] = True
        try:
            result = run_simulation(SIM_SEED, steps=60)
            ports = P.default_ports(handler=lambda e, p: 'done')
            controller = P.DaemonPortController(ports)
            controller.submit('i1', 'run.start', {})
            controller.approve('x')
            controller.request('x', {'k': 1})
            outcomes = controller.pump()
            controller.stop()
            controller.pump()
        finally:
            _AUDIT['on'] = False
            for patch in reversed(patches):
                patch.stop()
        self.assertEqual(result['violations'], [])
        self.assertEqual([o['status'] for o in outcomes], ['executed'])
        self.assertEqual(calls, [])
        self.assertEqual(_AUDIT['events'], [])

    def test_fault_wire_validates_inner_max_frame_before_reordering(self):
        inner = P.LoopbackQueueWirePort(capacity=8, max_frame=10)
        faulty = P.FaultInjectingWirePort(inner, seed=7, reorder=1.0)
        nested = P.FaultInjectingWirePort(faulty, seed=9, reorder=1.0)
        self.assertEqual(inner.max_frame, 10)
        self.assertEqual(faulty.max_frame, 10)
        self.assertEqual(nested.max_frame, 10)
        with self.assertRaises(P.FrameTooLarge):
            faulty.send(b'x' * 11)
        with self.assertRaises(P.FrameTooLarge):
            nested.send(b'x' * 11)
        self.assertEqual(faulty.counts['reorder'], 0)
        self.assertEqual(nested.counts['reorder'], 0)
        self.assertIsNone(faulty.recv())
        self.assertTrue(faulty.send(b'first'))
        self.assertTrue(faulty.send(b'second'))
        self.assertEqual(faulty.recv(), b'second')
        self.assertEqual(faulty.recv(), b'first')
        self.assertIsNone(faulty.recv())

        # Controller pump stays healthy after an oversized request is refused on send.
        small = P.encode_effect_frame('ok1', 0, {'k': 1})
        bounded_inner = P.LoopbackQueueWirePort(capacity=8, max_frame=len(small))
        bounded_wire = P.FaultInjectingWirePort(bounded_inner, seed=11, reorder=1.0)
        durable = P.InMemoryDurablePort()
        ran = []
        sink = P.GuardedEffectSinkPort(durable, lambda eid, payload: ran.append(eid) or eid)
        ctrl = P.DaemonPortController(P.DaemonPorts(P.SimClockPort(), durable, bounded_wire, sink))
        ctrl.approve('ok1')
        with self.assertRaises(P.FrameTooLarge):
            ctrl.request('big1', {'pad': 'z' * 64})
        self.assertTrue(ctrl.request('ok1', {'k': 1}))
        outcomes = ctrl.pump()
        self.assertEqual([o['status'] for o in outcomes], ['executed'])
        self.assertEqual(ran, ['ok1'])

        # Even if a custom WirePort omits max_frame and raises FrameTooLarge late, _held is cleared.
        class OpaqueSmallWire:
            closed = False

            def __init__(self):
                self._items = []

            def is_stop_frame(self, frame: bytes) -> bool:
                return False

            def send(self, frame: bytes) -> bool:
                if len(frame) > 4:
                    raise P.FrameTooLarge('too big')
                self._items.append(frame)
                return True

            def recv(self) -> bytes | None:
                return self._items.pop(0) if self._items else None

        opaque = P.FaultInjectingWirePort(OpaqueSmallWire(), seed=13, reorder=1.0)
        self.assertTrue(opaque.send(b'12345'))
        with self.assertRaises(P.FrameTooLarge):
            opaque.recv()
        self.assertTrue(opaque.send(b'ok'))
        self.assertEqual(opaque.recv(), b'ok')
        self.assertIsNone(opaque.recv())

    def test_effect_sink_targeted_approval_lookup_avoids_snapshot_state(self):
        durable = P.InMemoryDurablePort()
        pad = 'a' * 1024
        for idx in range(500):
            durable.append_intent(f'hist-{idx}', 'noop', {'pad': pad})
        durable.record_approval('hit', 0, True)
        durable.record_approval('nope', 0, False)

        # Returned approval dict is isolated from internal store state.
        copy = durable.get_approval('hit')
        self.assertEqual(copy, {'seq': 501, 'stop_epoch': 0, 'approved': True})
        copy['approved'] = False
        self.assertEqual(durable.get_approval('hit')['approved'], True)
        self.assertIsNone(durable.get_approval('missing'))

        faulty_durable = P.FaultInjectingDurablePort(durable, seed=17, crash=0.0, enospc=0.0)
        self.assertEqual(faulty_durable.get_approval('hit'), {'seq': 501, 'stop_epoch': 0, 'approved': True})

        with mock.patch.object(durable, 'snapshot_state', side_effect=AssertionError('snapshot_state must not be called')):
            sink = P.GuardedEffectSinkPort(durable, lambda eid, payload: {'eid': eid})
            self.assertEqual(sink.dispatch('missing', 0, {})['reason'], 'unapproved')
            self.assertEqual(sink.dispatch('nope', 0, {})['reason'], 'denied')
            self.assertEqual(sink.dispatch('hit', 0, {})['status'], 'executed')

            faulty_sink = P.GuardedEffectSinkPort(faulty_durable, lambda eid, payload: {'eid': eid})
            self.assertEqual(faulty_sink.dispatch('hit', 0, {})['status'], 'executed')

        # Custom DurablePort without get_approval still falls back cleanly to snapshot_state().
        class MinimalDurable:
            def append_intent(self, intent_id: str, kind: str, payload: dict) -> int:
                return 1

            def record_approval(self, effect_id: str, stop_epoch: int, approved: bool) -> int:
                return 1

            def durable_seq(self) -> int:
                return 1

            def snapshot_state(self) -> dict:
                return {'seq': 1, 'head': P.GENESIS, 'intents': {},
                        'approvals': {'legacy': {'seq': 1, 'stop_epoch': 0, 'approved': True}}}

            def verify_chain(self) -> int:
                return 1

        legacy_sink = P.GuardedEffectSinkPort(MinimalDurable(), lambda eid, payload: 'ok')
        self.assertEqual(legacy_sink.dispatch('legacy', 0, {})['status'], 'executed')


if __name__ == '__main__':
    unittest.main()
