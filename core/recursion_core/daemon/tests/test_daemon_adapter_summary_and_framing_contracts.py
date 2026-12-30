"""Contracts of the daemon's summary cache, control adapter, result delivery and control framing.

Every collaborator is in memory: no socket is opened, no process is started and no file is written,
so each test runs on Windows, macOS and Linux without a skip.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import stat
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from recursion_core.control.api import ControlAPI
from recursion_core.control.registry import InMemoryRunRegistry
from recursion_core.control_transport import _unix_server_lifecycle as lifecycle
from recursion_core.control_transport import framing, unix
from recursion_core.control_transport.errors import FrameError, PeerNotAdmitted, TransportBusy
from recursion_core.daemon import RUN_ID
from recursion_core.daemon import _flight_bridge as bridge
from recursion_core.daemon import _summary_cache as summary
from recursion_core.daemon import control_adapter as adapter
from recursion_core.daemon import crossos_runtime as runtime

THREADS = 8
WAIT_S = 30


def file_info(version=1):
    return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=1, st_ino=7, st_mtime_ns=version,
                           st_ctime_ns=version, st_birthtime_ns=version, st_size=10)


def refusal(call, *args, **kwargs):
    """The value of ``call``, or the text of the FrameError it raised."""
    try:
        return call(*args, **kwargs)
    except FrameError as exc:
        return f'refused:{exc}'


def in_parallel(work):
    """Run ``work(index)`` on THREADS threads released together and return the results."""
    gate = threading.Barrier(THREADS)

    def released(index):
        gate.wait(WAIT_S)
        return work(index)

    with ThreadPoolExecutor(THREADS) as pool:
        return [future.result(WAIT_S) for future in [pool.submit(released, i) for i in range(THREADS)]]


class GuardedCache(summary.SummaryCache):
    """Records whether the shared lock was held each time the cache was used."""

    def __init__(self, lock, held):
        super().__init__(8, 1000)
        self._shared, self._held = lock, held

    def get(self, *args):
        self._held.append(self._shared.locked())
        return super().get(*args)

    def put(self, *args):
        self._held.append(self._shared.locked())
        return super().put(*args)


class CacheRig:
    """``observe_cached_result`` over scripted stat and read answers."""

    def __init__(self):
        self.lock, self.cache_held, self.io_held = threading.Lock(), [], []
        self.lists, self.statuses = (GuardedCache(self.lock, self.cache_held) for _ in range(2))
        self.infos, self.reads, self.live, self.on_read = [file_info()], 0, {}, lambda: None

    def lstat(self, _path):
        self.io_held.append(self.lock.locked())
        return self.infos.pop(0) if len(self.infos) > 1 else self.infos[0]

    def read(self, _path, sig):
        self.io_held.append(self.lock.locked())
        self.reads += 1
        self.on_read()
        return sig, ({'status': 'brief'}, 5), ({'status': 'full'}, 9)

    def poll(self, run_id='run-a', *, full=False):
        return summary.observe_cached_result(
            run_id, full=full, state_dir=Path('unused'), starter_results=self.live, run_id_re=RUN_ID,
            lock=self.lock, list_cache=self.lists, status_cache=self.statuses, lstat_fn=self.lstat,
            read_fn=self.read, live_summary_fn=lambda kept, wide: ('live', kept, wide))

    def sizes(self):
        return [(len(cache.entries), cache.size) for cache in (self.lists, self.statuses)]


class SummaryCacheContracts(unittest.TestCase):
    def test_byte_budget_is_inclusive_and_an_oversize_entry_evicts_nobody_else(self):
        cache = summary.SummaryCache(8, 10)
        for name, size in (('a', 4), ('b', 4), ('c', 2)):
            cache.put(name, (1,), {}, size)
        self.assertEqual((list(cache.entries), cache.size), (['a', 'b', 'c'], 10))
        cache.put('d', (1,), {}, 1)
        self.assertEqual((list(cache.entries), cache.size), (['b', 'c', 'd'], 7))
        cache.put('b', (2,), {}, 11)
        self.assertEqual((list(cache.entries), cache.size), (['c', 'd'], 3))
        cache.put('c', None, {}, 1)  # an anonymous file has no identity to cache under
        self.assertEqual((list(cache.entries), cache.size), (['d'], 1))

    def test_only_a_whole_signature_match_hits_and_only_a_hit_protects_from_eviction(self):
        sig = (1, 2, 3, 4, 5)
        cache = summary.SummaryCache(2, 100)
        cache.put('old', sig, {'v': 'old'}, 1)
        cache.put('new', sig, {'v': 'new'}, 1)
        for part in range(len(sig)):
            other = tuple(value + (index == part) for index, value in enumerate(sig))
            self.assertIsNone(cache.get('old', other), part)
        self.assertEqual(list(cache.entries), ['old', 'new'])
        self.assertEqual(cache.get('old', sig), {'v': 'old'})
        cache.put('last', sig, {}, 1)
        self.assertEqual(list(cache.entries), ['old', 'last'])

    def test_a_file_replaced_during_its_read_is_answered_but_never_cached(self):
        rig = CacheRig()
        rig.infos = [file_info(1), file_info(2)]  # the stat before the read, then every later one
        self.assertEqual(rig.poll(), {'status': 'brief'})
        self.assertEqual(rig.sizes(), [(0, 0), (0, 0)])
        self.assertEqual(rig.poll(), {'status': 'brief'})
        self.assertEqual(rig.sizes(), [(1, 5), (1, 9)])
        self.assertEqual(rig.poll(full=True), {'status': 'full'})
        self.assertEqual(rig.reads, 2)

    def test_a_corrupt_read_drops_both_views_and_the_next_good_read_recovers(self):
        for error in (ValueError('torn json'), OSError('gone'), RecursionError('deep')):
            with self.subTest(error=type(error).__name__):
                rig = CacheRig()
                self.assertEqual(rig.poll(full=True), {'status': 'full'})
                self.assertEqual(rig.sizes(), [(1, 5), (1, 9)])
                rig.infos, rig.on_read = [file_info(2)], mock.Mock(side_effect=error)
                self.assertIsNone(rig.poll())
                self.assertEqual(rig.sizes(), [(0, 0), (0, 0)])
                rig.on_read = lambda: None
                self.assertEqual(rig.poll(), {'status': 'brief'})

    def test_the_lock_covers_every_cache_use_and_no_file_access(self):
        rig = CacheRig()
        for full in (False, True, False):
            rig.poll(full=full)
        self.assertEqual((rig.reads, len(rig.io_held)), (1, 5))
        self.assertEqual(set(rig.io_held), {False})
        self.assertEqual((len(rig.cache_held), set(rig.cache_held)), (5, {True}))

    def test_unsafe_run_ids_touch_no_file_and_a_live_result_wins(self):
        rig = CacheRig()
        for run_id in ('../escape', 'a/b', 'a\\b', '..', '', 'run-a\n', 'run-a\x00'):
            self.assertIsNone(rig.poll(run_id), run_id)
        rig.live['../escape'] = 'kept'
        self.assertEqual(rig.poll('../escape', full=True), ('live', 'kept', True))
        self.assertEqual((rig.io_held, rig.reads), ([], 0))

    def test_concurrent_polls_keep_the_byte_count_exact_and_never_mix_runs(self):
        lock, lists, statuses = threading.Lock(), summary.SummaryCache(4, 10 ** 9), summary.SummaryCache(3, 10 ** 9)

        def polls(index):
            wrong = 0
            for step in range(150):
                run_id, version = f'run-{(index + step // 3) % 6}', step // 21 + 1  # a read, then two likely hits
                view = {'status': [run_id, version]}
                got = summary.observe_cached_result(
                    run_id, full=bool(step % 2), state_dir=Path('unused'), starter_results={}, run_id_re=RUN_ID,
                    lock=lock, list_cache=lists, status_cache=statuses, live_summary_fn=None,
                    lstat_fn=lambda _path: file_info(version),
                    read_fn=lambda _path, sig: (sig, (view, 10 + version), (view, 20 + version)))
                wrong += got != {'status': [run_id, version]}
                got['status'].append('changed by its reader')
            return wrong

        self.assertEqual(in_parallel(polls), [0] * THREADS)
        for cache, capacity in ((lists, 4), (statuses, 3)):
            self.assertEqual(len(cache.entries), capacity)
            self.assertEqual(cache.size, sum(entry[2] for entry in cache.entries.values()))


class ControlAdapterContracts(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.enterContext(mock.patch.object(bridge, 'log'))  # refusals under test are logged as errors

    def control(self, call=None, **options):
        call = call or (lambda method, params: self.calls.append((method, params)) or {'code': 'ok'})
        return adapter.DaemonControl(SimpleNamespace(call=call), None, SimpleNamespace(registry={}),
                                     SimpleNamespace(results={}, failures={}), 'unused', **options)

    @staticmethod
    def handle(control, message, *, engine=False):
        with mock.patch.object(adapter, 'peer_is_engine', return_value=engine):
            return control.handle(message, SimpleNamespace(peer=SimpleNamespace(pid=4242)))

    def test_a_malformed_frame_is_refused_before_anything_is_called(self):
        control = self.control()
        for op in (None, 'CONTROL', 'control ', 7, 'ping'):
            self.assertEqual(self.handle(control, {'op': op, 'method': 'run.stop', 'params': {}}),
                             {'ok': False, 'error': {'code': 'unknown_op', 'op': op}})
        for method, params in ((None, {}), (['run.stop'], {}), (7, {}), ('run.stop', []), ('run.stop', 'run-a'),
                               ('run.stop', 0), ('run.stop', False)):
            self.assertEqual(self.handle(control, {'op': 'control', 'method': method, 'params': params}),
                             {'ok': False, 'error': {'code': 'request_invalid'}}, (method, params))
        self.assertEqual(self.calls, [])
        self.assertEqual(self.handle(control, {'op': 'control', 'method': 'run.stop'}),
                         {'ok': True, 'result': {'code': 'ok'}})
        self.assertEqual(self.calls, [('run.stop', {})])

    def test_a_relayed_request_is_never_taken_for_a_request_of_this_machine(self):
        control, seen = self.control(), []
        control._answer = lambda method, params, reserved, principal: seen.append(principal) or {'code': 'ok'}
        message = {'op': 'control', 'method': 'run.stop', 'params': {}}
        for name in ('', '-a', '.a', 'a b', 'a\n', 'a/b', '\u00e9', 'a' * 129, None, 7, True, ['a'],
                     adapter.UNNAMED_PEER, type('Text', (str,), {})('a')):
            answer = self.handle(control, {**message, 'relayed_for': name})
            self.assertEqual((answer['ok'], answer.get('error', {}).get('code')), (False, 'request_invalid'), name)
        self.assertEqual(seen, [])
        for name in ('a', '7', 'device-1', 'label-A.b_c', 'a' * 128):
            self.assertTrue(self.handle(control, {**message, 'relayed_for': name})['ok'], name)
        self.assertEqual(seen, [adapter.RELAYED_PEER] * 5)
        self.handle(control, message)
        self.assertIs(seen[-1], adapter.control_hooks.OWNER)

    def test_a_peer_inside_a_run_or_unreadable_gets_no_control(self):
        answer = self.handle(self.control(), {'op': 'control', 'method': 'run.stop', 'params': {}}, engine=True)
        self.assertEqual((answer['ok'], answer.get('error', {}).get('code')), (False, 'scope_refused'))
        self.assertEqual(self.calls, [])
        inside = '0::/user.slice/recursion-run-a.service/leaf\n'
        for read, engine in ((lambda: '0::/user.slice/shell.scope\n', False), (lambda: inside, True),
                             (mock.Mock(side_effect=PermissionError), True)):
            with mock.patch.object(adapter, 'Path', return_value=SimpleNamespace(read_text=read)):
                self.assertIs(adapter.peer_is_engine(4242), engine)
                self.assertEqual([adapter.peer_is_engine(pid) for pid in (None, 0, -1, '4242')], [True] * 4)

    def test_only_exact_method_names_are_served_and_core_names_cannot_be_taken(self):
        starts = mock.Mock()
        control = self.control(ControlAPI(InMemoryRunRegistry([]), None, starts, lambda: 0.0).call)
        for method in ('RUN.LIST', 'run.list ', 'run.start\x00', 'run.*', '', '__init__', 'flight.probe'):
            self.assertEqual(control.call(method, {})['code'], 'method_unknown', method)
        starts.assert_not_called()
        core = {'run.start', 'run.status', 'run.list', 'run.stop', 'route.list', 'plugin.list', 'plugin.status',
                'methods.list'}
        self.assertEqual(bridge.RESERVED_CONTROL_METHODS, core)
        for method in (*sorted(core), '', None):
            with self.assertRaises(ValueError, msg=method):
                control.register_control_method(method, lambda *_: {'code': 'hijacked'})
        probe = mock.Mock(return_value={'code': 'ok'})
        control.register_control_method('flight.probe', probe)
        control.unregister_control_method('flight.probe', starts)  # another owner's handler: nothing is removed
        self.assertEqual(control.call('flight.probe', {}), {'code': 'ok'})
        control.unregister_control_method('flight.probe', probe)
        self.assertEqual(control.call('flight.probe', {})['code'], 'method_unknown')

    def test_a_failing_service_handler_is_answered_typed_and_never_reached_by_a_relay(self):
        control, handler = self.control(), mock.Mock()
        control.register_control_method('flight.probe', handler)
        message = {'op': 'control', 'method': 'flight.probe', 'params': None}
        relayed = self.handle(control, {**message, 'relayed_for': 'device-1'})
        self.assertEqual(relayed, {'ok': True, 'result': {'code': 'scope_refused', 'detail': 'relayed'}})
        handler.assert_not_called()
        for bad in (None, [], 'ok', {}, {'code': ''}, {'code': 7}, {'code': None}):
            handler.return_value = bad
            self.assertEqual(self.handle(control, message)['result'],
                             {'code': 'unavailable', 'detail': 'handler:invalid_answer'}, bad)
        handler.side_effect = KeyError('secret words')
        self.assertEqual(self.handle(control, message)['result'],
                         {'code': 'unavailable', 'detail': 'handler:KeyError'})
        self.assertEqual(self.calls, [])

    def test_every_list_page_is_the_longest_that_fits_beside_the_echoed_id(self):
        names = [f'run-{n}' for n in range(7)]

        def api(_method, params):
            rest = [name for name in names if name > params.get('after', '')]
            return {'code': 'ok', 'runs': [{'run_id': name, 'pad': 'x' * 40} for name in rest]}

        for budget in range(150, 420, 7):
            control = self.control(api, list_reply_bytes=budget)
            for echo in ({}, {'id': 'i' * 30}):
                room = budget - len(',"id":""' + 'i' * 30) * bool(echo)
                seen, params = [], {}
                while len(seen) < len(names):
                    message = {'op': 'control', 'method': 'run.list', 'params': params, **echo}
                    page = self.handle(control, message)['result']
                    runs = page['runs']
                    size = summary.wire_size({'code': 'ok', 'runs': runs})
                    self.assertTrue(size <= room or len(runs) == 1, (budget, size, room))
                    seen += [run['run_id'] for run in runs]
                    self.assertEqual('next_after' in page, len(seen) < len(names))
                    if 'next_after' in page:  # all runs are one size: one more and its comma would not have fitted
                        self.assertGreater(size + summary.wire_size(runs[0]) + 1, room)
                        params = {'after': page['next_after']}
                self.assertEqual(seen, names)


class ResultDeliveryContracts(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(runtime, 'log'))
        self.starter, self.seen = runtime._CrossOSStarter(), []
        self.starter.add_result_observer(lambda run_id, result: self.seen.append((run_id, dict(result))))

    def test_the_first_result_is_delivered_once_and_never_replaced(self):
        def report_again(run_id, _result):
            if len(self.seen) < 3:
                self.starter.record_result_and_notify(run_id, {'code': 'from inside its own delivery'})

        self.starter.add_result_observer(report_again)
        first = {'code': 'first'}
        self.starter.record_result_and_notify('run-a', first)
        first['code'] = 'changed by its caller'
        self.starter.record_result_and_notify('run-a', {'code': 'second'})
        self.assertEqual(self.seen, [('run-a', {'code': 'first'})])
        self.assertEqual(self.starter.results, {'run-a': {'code': 'first'}})
        self.starter.restore_persisted_result('run-b', {'code': 'from disk'})
        self.starter.record_result_and_notify('run-b', {'code': 'again'})
        self.assertEqual((len(self.seen), self.starter.results['run-b']), (1, {'code': 'from disk'}))

    def test_an_interrupted_delivery_is_released_and_can_be_made_once_more(self):
        interrupted = type('Interrupted', (BaseException,), {})
        hook = mock.Mock(side_effect=[interrupted, None, None])
        self.starter.add_result_observer(hook)
        with self.assertRaises(interrupted):
            self.starter.record_result_and_notify('run-a', {'code': 'ok'})
        self.assertFalse(self.starter.claim_result('run-a', {'code': 'other'}))
        for _ in range(2):
            self.starter.record_result_and_notify('run-a', {'code': 'late'})
        self.assertEqual(hook.call_args_list, [mock.call('run-a', {'code': 'ok'})] * 2)

    def test_failing_sinks_never_stop_delivery_and_the_fallback_store_is_used_once(self):
        saved = mock.Mock()
        self.starter.set_reconciler(SimpleNamespace(_registry=SimpleNamespace(save_observation=saved)))
        self.starter._revoke_grant = mock.Mock(side_effect=RuntimeError('grant store closed'))
        self.starter._result_observers._observers.insert(0, mock.Mock(side_effect=ValueError('bad observer')))
        for run_id, persist, fallbacks in (('run-a', {'return_value': True}, 0), ('run-b', {'return_value': False}, 1),
                                           ('run-c', {'side_effect': OSError('disk full')}, 0)):
            with self.subTest(run_id=run_id):
                saved.reset_mock()
                self.starter._daemon_registry = SimpleNamespace(persist_in_process_result=mock.Mock(**persist))
                self.starter.record_result_and_notify(run_id, {'code': run_id})
                self.assertEqual(saved.call_args_list,
                                 [mock.call(run_id, observed=None, result={'code': run_id})] * fallbacks)
                self.assertEqual(self.seen[-1:], [(run_id, {'code': run_id})])
        self.assertEqual((len(self.seen), self.starter._revoke_grant.call_count), (3, 3))

    def test_a_claim_is_exclusive_and_only_its_holder_can_give_it_back(self):
        mine, other = {'code': 'mine'}, {'code': 'other'}
        self.assertTrue(self.starter.claim_result('run-a', mine))
        self.assertFalse(self.starter.claim_result('run-a', other))
        self.starter.unclaim_result('run-a', other)
        self.assertEqual(self.starter.results, {'run-a': mine})
        self.starter.unclaim_result('run-a', mine)
        self.assertTrue(self.starter.claim_result('run-a', other))
        self.starter.record_result_and_notify('run-a', mine)
        self.starter.unclaim_result('run-a', other)  # delivered: no longer anyone's to give back
        self.assertEqual((self.seen, self.starter.results), ([('run-a', other)], {'run-a': other}))
        self.starter._route_starter = SimpleNamespace(active=lambda run_id: run_id == 'run-b')
        self.assertFalse(self.starter.claim_result('run-b', mine))

    def test_racing_reports_of_one_run_deliver_one_result_and_one_claim(self):
        runs = [f'run-{n}' for n in range(25)]

        def report(index):
            won = 0
            for run_id in runs:
                won += self.starter.claim_result(f'claim-{run_id}', {'code': index})
                self.starter.record_result_and_notify(run_id, {'code': index})
            return won

        self.assertEqual(sum(in_parallel(report)), len(runs))
        self.assertEqual(sorted(run_id for run_id, _ in self.seen), sorted(runs))
        for run_id, result in self.seen:
            self.assertEqual(self.starter.results[run_id], result)

    def test_a_launch_that_cannot_be_stopped_is_ended_refused_and_its_pid_released(self):
        ended, given = [], []
        tree = SimpleNamespace(is_retired_cgroup=lambda *_: False, prune_exited=lambda: None,
                               register=mock.Mock(side_effect=RuntimeError('tree closed')))
        for alive, detail in ((None, 'stoppable_handle_required'), (lambda: True, 'tree closed')):
            def launch(params):
                given.append(params['env'])
                return {'pid': 4321, 'terminate': lambda: ended.append(detail), 'is_alive': alive}

            starter = runtime._CrossOSStarter({'probe': {'starter': launch}}, kill_tree=tree)
            env = {'KEEP': '1', 'RECURSION_CONTROL_SOCKET': 'x', 'RECURSION_LOCAL_ENDPOINT': 'y'}
            with self.assertRaises(runtime.StartRefused) as caught:
                starter({'run_id': 'run-a', 'engine': 'probe', 'env': env})
            self.assertEqual((caught.exception.code, caught.exception.detail), ('launch_refused', detail))
            self.assertEqual(starter.failures, {'run-a': {'code': 'launch_refused', 'detail': detail}})
            self.assertEqual(starter.active_pids(), frozenset())
        self.assertEqual(ended, ['stoppable_handle_required', 'tree closed'])
        self.assertEqual(given, [{'KEEP': '1'}] * 2)

    def test_the_local_handler_checks_a_frame_before_reconciling_and_names_its_principal(self):
        answered, reconciled = [], mock.Mock()
        reconciled.reconcile_run.side_effect = RuntimeError('registry busy')
        control = SimpleNamespace(_answer=lambda *args: answered.append(args) or {'code': 'ok'})
        handle = runtime._make_control_handler(control, 'loopback', reconciler=reconciled)
        status = {'op': 'control', 'method': 'run.status', 'params': {'run_id': 'run-a'}}
        with mock.patch.object(runtime, 'sys', SimpleNamespace(platform='darwin')):
            for change, code in (({'op': 'run.status'}, 'unknown_op'), ({'method': None}, 'request_invalid'),
                                 ({'params': ['run-a']}, 'request_invalid'), ({'relayed_for': ''}, 'request_invalid')):
                answer = handle({**status, **change}, None)
                self.assertEqual((answer['ok'], answer.get('error', {}).get('code')), (False, code), change)
            self.assertEqual((answered, reconciled.mock_calls), ([], []))
            self.assertEqual(handle({**status, 'id': 'abc'}, None), {'ok': True, 'result': {'code': 'ok'}})
            handle({**status, 'relayed_for': 'device-1'}, None)
        self.assertEqual(reconciled.mock_calls, [mock.call.reconcile_run('run-a')] * 2)
        self.assertEqual([args[2:] for args in answered],
                         [(len(',"id":"abc"'), runtime.CROSSOS_LOCAL_PRINCIPAL), (0, adapter.RELAYED_PEER)])


class ScriptedPeer:
    """The bytes a peer sent, handed out at most ``step`` at a time. It is not a socket."""

    def __init__(self, data, step=1 << 20):
        self.data, self.step, self.taken, self.sent, self.closed, self.shut = data, step, 0, b'', 0, 0

    def recv(self, size):
        chunk = self.data[self.taken:self.taken + min(size, self.step)]
        self.taken += len(chunk)
        return chunk

    def sendall(self, data): self.sent += data
    def settimeout(self, _seconds): pass
    def close(self): self.closed += 1
    def shutdown(self, _how): self.shut += 1


class FramingAndTransportContracts(unittest.TestCase):
    def test_the_frame_limit_counts_utf8_bytes_and_a_body_is_strict_json(self):
        message = {'text': '\u00e9' * 20}
        frame = framing.encode_frame(message)
        size = len(frame) - framing.HEADER.size
        self.assertEqual(refusal(framing.encode_frame, message, max_bytes=size), frame)
        self.assertEqual(refusal(framing.encode_frame, message, max_bytes=size - 1), 'refused:frame_too_large')
        self.assertEqual(refusal(framing.encode_frame, [message]), 'refused:frame_not_object')
        self.assertEqual(framing.decode_body(b'{"a":"\\ud83d\\ude00"}'), {'a': '\U0001f600'})
        for body in (b'', b'{', b'{}{}', b'\xff', b'{"a":NaN}', b'{"a":1e999}', b'{"a":1,"a":2}', b'{"a":"\\ud800"}'):
            self.assertEqual(refusal(framing.decode_body, body), 'refused:frame_not_json', body)
        for body in (b'[]', b'null', b'1', b'"run.stop"'):
            self.assertEqual(refusal(framing.decode_body, body), 'refused:frame_not_object', body)
        self.assertEqual(refusal(framing.decode_body, b'[' * 200_000), 'refused:frame_too_deep')

    def test_a_frame_cut_at_any_byte_is_truncated_and_never_a_clean_close(self):
        frame = framing.encode_frame({'op': 'ping'})
        for read in (framing.read_frame, lambda peer: framing.read_frame_buffered(peer, bytearray())):
            for step in (1, 3, len(frame)):
                for cut in range(len(frame) + 1):
                    want = {0: None, len(frame): {'op': 'ping'}}.get(cut, 'refused:frame_truncated')
                    self.assertEqual(refusal(read, ScriptedPeer(frame[:cut], step)), want, (read, step, cut))

    def test_an_oversize_frame_is_refused_on_its_header_alone(self):
        exact, too_large = framing.encode_frame({'a': 1}), 'refused:frame_too_large'  # a 7 byte body
        self.assertEqual(refusal(framing.read_frame, ScriptedPeer(exact), max_bytes=7), {'a': 1})
        for length, limit in ((8, 7), (framing.MAX_FRAME_BYTES + 1, framing.MAX_FRAME_BYTES), (0xFFFFFFFF, 1 << 20)):
            data = framing.HEADER.pack(length) + b'{"a":1 }'
            plain, split, rest = ScriptedPeer(data), ScriptedPeer(data, 2), ScriptedPeer(data[4:])
            whole_buf, split_buf = bytearray(), bytearray()
            self.assertEqual(refusal(framing.read_frame, plain, max_bytes=limit), too_large)
            self.assertEqual(refusal(framing.read_frame_buffered, split, split_buf, max_bytes=limit), too_large)
            self.assertEqual(refusal(framing.try_decode_chunk, data, whole_buf, max_bytes=limit), too_large)
            self.assertEqual(refusal(unix._first_request, rest, unix._Prefix(data[:4], length, None), limit), too_large)
            self.assertEqual((plain.taken, split.taken, rest.taken), (4, 4, 0))
            self.assertEqual((split_buf, whole_buf), (b'', b''))

    def test_pipelined_frames_come_out_whole_and_in_order_however_they_are_split(self):
        messages = [{'id': 1, 'text': 'x' * 30}, {}, {'id': 3}, {'id': 4, 'text': '\u00e9'}]
        stream = b''.join(framing.encode_frame(message) for message in messages)
        for step in range(1, len(stream) + 1):
            peer, buf = ScriptedPeer(stream, step), bytearray()
            got = [refusal(framing.read_frame_buffered, peer, buf) for _ in range(len(messages) + 1)]
            self.assertEqual((got, buf), ([*messages, None], b''), step)

    def test_a_handler_cannot_forge_the_transports_not_delivered_frames(self):
        for frame, kind in ((unix.BUSY_FRAME, TransportBusy), (unix.NOT_ADMITTED_FRAME, PeerNotAdmitted)):
            genuine = framing.decode_body(frame[framing.HEADER.size:])
            self.assertIsInstance(unix._transport_refusal(genuine), kind)
            forged = unix._handler_reply(genuine)
            self.assertIsNone(unix._transport_refusal(forged))
            self.assertEqual(forged['error'], {**genuine['error'], 'layer': 'handler', 'delivered': True})

    def test_a_reply_to_another_request_closes_the_client_for_good(self):
        def client(reply):
            made, peer = object.__new__(unix.UnixControlClient), ScriptedPeer(framing.encode_frame(reply))
            made._sock, made._lock, made._timeout_s, made._max_frame_bytes = peer, threading.Lock(), 60.0, 4096
            return made, peer

        for reply in ({'ok': True}, {'id': 2}, {'id': '1'}, {'id': None}, {'id': True}):
            made, peer = client(reply)
            self.assertEqual(refusal(made.request, {'op': 'ping', 'id': 1}), 'refused:reply_id_mismatch', reply)
            self.assertEqual(peer.closed, 1)
            with self.assertRaisesRegex(ConnectionError, 'client closed'):
                made.request({'op': 'ping', 'id': 1})
        made, peer = client({'ok': True, 'id': 1})
        self.assertEqual(made.request({'op': 'ping', 'id': 1}), {'ok': True, 'id': 1})
        self.assertEqual((peer.closed, peer.sent), (0, framing.encode_frame({'op': 'ping', 'id': 1})))

    def test_a_close_asked_by_a_handler_is_finished_by_the_last_worker_to_retire(self):
        me, other = threading.current_thread(), threading.Thread()
        mine, theirs, listener, closed = ScriptedPeer(b''), ScriptedPeer(b''), ScriptedPeer(b''), []
        server = SimpleNamespace(
            _lock=threading.Lock(), _cleanup_lock=threading.Lock(), _stop=threading.Event(), _thread=None,
            _workers={me, other}, _worker_conns={me: mine, other: theirs}, _conns={mine, theirs}, _sock=listener,
            _bound=None, _lock_fd=99, _close_on_retire=None, _idle_timeout_s=0.0)
        with mock.patch.object(lifecycle, 'os', SimpleNamespace(close=closed.append)):
            lifecycle.close_server(server)
            self.assertEqual((mine.shut, theirs.shut), (0, 1))  # the reply of the asking handler still goes out
            lifecycle.release_server_lock(server)
            lifecycle.retire_server_thread(server, mine)
            self.assertEqual((listener.closed, closed, server._lock_fd), (0, [], 99))
            server._workers.discard(other)
            for _ in range(2):
                lifecycle.retire_server_thread(server, theirs)
        self.assertEqual((listener.closed, closed), (1, [99]))

    def test_reserved_stop_slots_hold_each_peer_and_all_peers_to_their_shares(self):
        server = SimpleNamespace(_reserved_counts=(4, 1, 2), _reserved_names=unix.RESERVED_NAMES, _peer_held={},
                                 _peer_room=3, _lock=threading.Lock())
        take, give = unix.UnixControlServer._take_share, unix.UnixControlServer._give_share
        answers = [take(server, peer) for peer in ('a', 'a', 'a', 'b', 'b')]
        reasons = [answer and answer['error']['reason'] for answer in answers]
        self.assertEqual(reasons, [None, None, 'peer_share_in_use', None, 'peer_shares_in_use'])
        self.assertEqual(server._peer_held, {'a': 2, 'b': 1})
        for peer in ('a', 'a', 'b'):
            give(server, peer)
        self.assertEqual(server._peer_held, {})
        answers = in_parallel(lambda index: take(server, 'ab'[index % 2]))
        self.assertEqual((answers.count(None), sum(server._peer_held.values())), (3, 3))


if __name__ == '__main__':
    unittest.main()
