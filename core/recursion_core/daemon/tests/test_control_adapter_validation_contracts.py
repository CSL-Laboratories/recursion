"""Control request and reply contracts with no listener, unit manager or run files."""

import json
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.api import LIST_LIMIT_MAX, ControlAPI
from recursion_core.control.registry import InMemoryRunRegistry
from recursion_core.control_transport.framing import encode_frame
from recursion_core.daemon import control_adapter as adapter

START = {'tenant': 'team', 'engine': 'codex', 'prompt': 'caf\u00e9 \U0001f680'}
CONN = SimpleNamespace(peer=SimpleNamespace(pid=123))


class Starter:
    supports_workspace_dir = True

    def __init__(self):
        self.calls = []
        self.results = {}
        self.failures = {}
        self.lock = threading.Lock()
        self.count = 0

    def new_id(self):
        with self.lock:
            self.count += 1
            return f'run-{self.count}'

    def __call__(self, params):
        with self.lock:
            self.calls.append(dict(params))
        return {'cgroup': 'group-' + params['run_id']}


class MemoryControl(adapter.DaemonControl):
    """Keep the real validation, observation, pagination and response formatting."""

    def __init__(self, records=None, *, budget=adapter.LIST_REPLY_BYTES):
        registry = InMemoryRunRegistry(records)
        starter = Starter()
        api = ControlAPI(registry, None, starter, clock=lambda: 42, new_run_id=starter.new_id)
        super().__init__(api, registry, SimpleNamespace(registry={}), starter, '.', list_reply_bytes=budget)

    def _result(self, run_id):
        return self.starter.results.get(run_id)

    def _output(self, run_id, live):
        return None


def request(control, method, params=None, **extra):
    return control.handle({'op': 'control', 'method': method, 'params': params, **extra}, CONN)


class RequestContracts(unittest.TestCase):
    def setUp(self):
        self.control = MemoryControl()
        self.peer = self.enterContext(mock.patch.object(adapter, 'peer_is_engine', return_value=False))

    def test_unknown_op_precedes_envelope_validation(self):
        for message in ({}, {'op': 'ping'}, {'op': 'CONTROL', 'method': 'run.start', 'params': START}):
            with self.subTest(message=message):
                self.assertEqual(self.control.handle(message, CONN),
                                 {'ok': False, 'error': {'code': 'unknown_op', 'op': message.get('op')}})
        self.peer.assert_not_called()
        self.assertEqual(self.control.starter.calls, [])

    def test_bad_envelope_never_reaches_dispatch(self):
        bad = [{'op': 'control'}]
        bad.extend({'op': 'control', 'method': value} for value in (None, False, 1, [], {}))
        bad.extend({'op': 'control', 'method': 'run.list', 'params': value}
                   for value in ('', False, 0, [], [['limit', 1]]))
        for message in bad:
            with self.subTest(message=message):
                self.assertEqual(self.control.handle(message, CONN),
                                 {'ok': False, 'error': {'code': 'request_invalid'}})
        self.peer.assert_not_called()

    def test_omitted_and_null_params_and_unknown_methods(self):
        for extra in ({}, {'params': None}, {'params': {}}):
            message = {'op': 'control', 'method': 'run.list', **extra}
            self.assertEqual(self.control.handle(message, CONN), {'ok': True, 'result': {'code': 'ok', 'runs': []}})
        for method in ('', 'run', 'run.START', 'run.stop ', 'unknown.\u2603'):
            with self.subTest(method=method):
                expected = {'code': 'method_unknown', 'detail': method}
                self.assertEqual(self.control.call(method), expected)
                self.assertEqual(request(self.control, method), {'ok': True, 'result': expected})

    def test_invalid_relay_key_is_never_counted_as_local_or_dispatched(self):
        for value in (None, False, 1, [], {}, '', '.k', '_k', '-k', 'a/b', 'a\n', 'a b', '\u00e9', 'x' * 129):
            with self.subTest(value=value):
                self.assertEqual(adapter.relayed_for({'relayed_for': value}), adapter.RELAYED_FOR_UNREADABLE)
                reply = request(self.control, 'run.start', START, relayed_for=value)
                self.assertIs(reply['ok'], False)
                self.assertNotIn('result', reply)
                self.assertEqual(reply['error']['code'], 'request_invalid')
                self.assertIn('relayed_for', reply['error']['detail'])
                self.assertIn('128', reply['error']['detail'])
        self.peer.assert_not_called()
        self.assertEqual(self.control.starter.calls, [])

    def test_valid_relay_key_preserves_identity_but_cannot_call_local_service(self):
        handler = mock.Mock(return_value={'code': 'ok'})
        self.control.register_control_method('test.read', handler)
        self.assertIsNone(adapter.relayed_for({}))
        for value in ('0', 'A.b_1-2', 'z' * 128):
            self.assertEqual(adapter.relayed_for({'relayed_for': value}), value)
            self.assertEqual(request(self.control, 'test.read', relayed_for=value),
                             {'ok': True, 'result': {'code': 'scope_refused', 'detail': 'relayed'}})
        handler.assert_not_called()
        self.assertEqual(request(self.control, 'test.read'), {'ok': True, 'result': {'code': 'ok'}})
        handler.assert_called_once_with('test.read', {})

    def test_engine_peer_is_refused_before_start(self):
        self.peer.return_value = True
        self.assertEqual(request(self.control, 'run.start', START),
                         {'ok': False, 'error': {'code': 'scope_refused', 'detail': 'peer is inside a run unit'}})
        self.peer.assert_called_once_with(CONN.peer.pid)
        self.assertFalse(adapter.admit_peer(CONN.peer))
        self.assertEqual(self.control.starter.calls, [])

    def assert_invalid(self, method, params, detail):
        self.assertEqual(request(self.control, method, params),
                         {'ok': True, 'result': {'code': 'request_invalid', 'detail': detail}})

    def test_start_requires_strict_nonempty_text_and_known_fields(self):
        for name in START:
            self.assert_invalid('run.start', {k: v for k, v in START.items() if k != name}, name)
            for value in (None, '', 0, True, [], {}, '\ud800'):
                with self.subTest(name=name, value=value):
                    self.assert_invalid('run.start', {**START, name: value}, name)
        for value in (False, 1, [], {}, '\udfff'):
            self.assert_invalid('run.start', dict(START, client_key=value), 'client_key')
        self.assert_invalid('run.start', dict(START, run_id='chosen'), 'arguments_invalid')
        self.assertEqual(self.control.registry.list(), [])
        self.assertEqual(self.control.starter.calls, [])

    def test_workspace_hints_are_bounded_in_utf8_bytes(self):
        boundary = '\u00e9' * 2048
        for name in ('cwd', 'workspace_dir'):
            for value in (False, '', 'a\x00b', '\udfff', boundary + 'x'):
                with self.subTest(name=name, size=len(str(value))):
                    self.assert_invalid('run.start', {**START, name: value}, name)
        self.assert_invalid('run.start', dict(START, cwd='one', workspace_dir='two'),
                            'workspace_dir_and_cwd_conflict')
        self.assertEqual(self.control.starter.calls, [])
        answer = self.control.call('run.start', dict(START, cwd=boundary, workspace_dir=boundary))
        self.assertEqual(answer['code'], 'started')
        self.assertEqual(self.control.starter.calls, [dict(START, run_id='run-1')])

    def test_status_and_stop_distinguish_missing_invalid_and_unknown(self):
        for method in ('run.status', 'run.stop'):
            self.assert_invalid(method, {}, 'run_id')
            for value in (None, '', False, 1, [], {}, '\ud800'):
                with self.subTest(method=method, value=value):
                    self.assert_invalid(method, {'run_id': value}, 'run_id')
            self.assert_invalid(method, {'run_id': 'absent', 'extra': 0}, 'arguments_invalid')
            self.assertEqual(request(self.control, method, {'run_id': 'absent'}),
                             {'ok': True, 'result': {'code': 'run_unknown', 'run_id': 'absent'}})

    def test_registry_errors_name_operation_and_class_only(self):
        for method, params, op, label in (('run.status', {'run_id': 'x'}, 'get', 'get'),
                                          ('run.list', {}, 'list', 'list'),
                                          ('run.list', {'limit': 1}, 'list_page', 'list'),
                                          ('run.start', START, 'put', 'put')):
            with self.subTest(op=op), mock.patch.object(self.control.registry, op, side_effect=OSError('private')):
                self.assertEqual(request(self.control, method, params),
                                 {'ok': True, 'result': {'code': 'registry_unavailable', 'detail': label + ':OSError'}})
        self.assertEqual(self.control.starter.calls, [])

    def test_unconfigured_route_returns_nested_start_error(self):
        starter = adapter.RouteStarter(None, {}, None, '.')
        api = ControlAPI(self.control.registry, None, starter, lambda: 0, new_run_id=lambda: 'run-x')
        control = adapter.DaemonControl(api, self.control.registry, None, starter, '.')
        self.assertEqual(control.call('run.start', START), {
            'code': 'start_failed', 'run_id': 'run-x', 'detail': 'StartRefused', 'recorded': True,
            'start_error': {'code': 'route_not_configured', 'detail': 'codex'},
        })

    def test_gui_stop_json_errors_and_stable_sorted_bytes(self):
        gui = self.control.gui_transport
        for body in (b'', b'{', b'null', b'[]', b'false', b'"\xff"'):
            self.assertEqual(gui('POST', '/v1/runs/stop', body), (400, b'{"error": "request_invalid"}'))
        self.assertEqual(gui('POST', '/v1/runs/stop', b'{}'),
                         (200, b'{"code": "request_invalid", "detail": "run_id"}'))
        self.assertEqual(gui('POST', '/v1/runs/stop', b'{"run_id":"\xc3\xa9"}'),
                         (200, b'{"code": "run_unknown", "run_id": "\\u00e9"}'))
        self.assertEqual(gui('GET', '/v1/runs/stop', None), (404, b'{"error": "not_found"}'))


class PaginationContracts(unittest.TestCase):
    def setUp(self):
        self.records = [{'run_id': key, 'tenant': 'a"\u2603', 'state': 'running'} for key in 'dcba']
        self.control = MemoryControl(self.records)
        self.rows = [dict(row, observed=None) for row in self.control.registry.list()]

    def test_limit_and_cursor_rejections_are_typed(self):
        for name, values in (('limit', (True, False, -1, 0, 1001, 2**64, 1.0, '1', [], {})),
                             ('after', (False, 1, '', [], {}, '\ud800'))):
            for value in values:
                with self.subTest(name=name, value=value):
                    self.assertEqual(self.control.call('run.list', {name: value}),
                                     {'code': 'request_invalid', 'detail': name})
        for params, detail in (({'after': 'aa'}, 'after_unknown'), ({'offset': 1}, 'arguments_invalid')):
            self.assertEqual(self.control.call('run.list', params), {'code': 'request_invalid', 'detail': detail})

    def test_inclusive_limit_and_exclusive_cursor_in_run_id_order(self):
        self.assertEqual(LIST_LIMIT_MAX, 1000)
        for params in (None, {'limit': None, 'after': None}, {'limit': 1000}, {'limit': 4}):
            self.assertEqual(self.control.call('run.list', params), {'code': 'ok', 'runs': self.rows})
        self.assertEqual(self.control.call('run.list', {'limit': 1}),
                         {'code': 'ok', 'runs': self.rows[:1], 'next_after': 'a'})
        self.assertEqual(self.control.call('run.list', {'limit': 2, 'after': 'a'}),
                         {'code': 'ok', 'runs': self.rows[1:3], 'next_after': 'c'})
        self.assertEqual(self.control.call('run.list', {'after': 'c'}), {'code': 'ok', 'runs': self.rows[3:]})
        self.assertEqual(self.control.call('run.list', {'after': 'd'}), {'code': 'ok', 'runs': []})

    def test_maximum_limit_leaves_the_extra_run_for_the_next_page(self):
        ids = [f'run-{i:04d}' for i in range(1001)]
        control = MemoryControl([{'run_id': key} for key in reversed(ids)])
        first = control.call('run.list', {'limit': 1000})
        self.assertEqual([row['run_id'] for row in first['runs']], ids[:-1])
        self.assertEqual(first['next_after'], 'run-0999')
        last = control.call('run.list', {'limit': 1000, 'after': first['next_after']})
        self.assertEqual(last, {'code': 'ok', 'runs': [dict(control.registry.get('run-1000'), observed=None)]})

    def test_exact_frame_budget_replaces_api_cursor_and_resumes_without_loss(self):
        # Price observed rows with the actual frame encoder, excluding its four-byte header.
        two = len(encode_frame({'code': 'ok', 'runs': self.rows[:2]})) - 4
        for budget, count in ((two, 2), (two - 1, 1), (0, 1)):
            with self.subTest(budget=budget):
                control = MemoryControl(self.records, budget=budget)
                page = control.call('run.list', {'limit': 3})
                self.assertEqual(page, {'code': 'ok', 'runs': self.rows[:count],
                                        'next_after': self.rows[count - 1]['run_id']})
                seen = page['runs'][:]
                for _ in range(4):
                    if 'next_after' not in page:
                        break
                    page = control.call('run.list', {'after': page['next_after']})
                    seen.extend(page['runs'])
                self.assertNotIn('next_after', page)
                self.assertEqual(seen, self.rows)

    @mock.patch.object(adapter, 'peer_is_engine', lambda pid: False)
    def test_id_reservation_counts_escaped_utf8_bytes_including_member_name(self):
        params = {'limit': 2}
        expected = {'code': 'ok', 'runs': self.rows[:2]}
        size = len(encode_frame(expected)) - 4
        request_id = '\U0001f680"\n'
        reserved = len(b',"id":"\xf0\x9f\x9a\x80\\"\\n"')
        for slack in (0, -1):
            control = MemoryControl(self.records, budget=size + reserved + slack)
            self.assertEqual(request(control, 'run.list', params)['result']['next_after'], 'b')
            page = request(control, 'run.list', params, id=request_id)
            count = 2 + slack
            self.assertEqual(page, {'ok': True, 'result': {'code': 'ok', 'runs': self.rows[:count],
                                                         'next_after': self.rows[count - 1]['run_id']}})

    def test_single_oversized_row_is_never_replaced_by_an_empty_page(self):
        self.assertEqual(MemoryControl(self.records, budget=1).call('run.list', {'after': 'c'}),
                         {'code': 'ok', 'runs': self.rows[-1:]})


class StartAndWireContracts(unittest.TestCase):
    def test_key_binds_engine_prompt_and_workspace_per_tenant(self):
        control = MemoryControl()
        params = dict(START, client_key='retry')
        first = control.call('run.start', params)
        self.assertEqual(first['code'], 'started')
        self.assertIs(first['duplicate'], False)
        for change in ({'engine': 'other'}, {'prompt': START['prompt'] + '!'}, {'cwd': 'other'}):
            self.assertEqual(control.call('run.start', {**params, **change}),
                             {'code': 'request_invalid', 'detail': 'client_key_reused'})
        self.assertEqual(control.call('run.start', params), dict(first, duplicate=True))
        other = control.call('run.start', dict(params, tenant='another'))
        self.assertIs(other['duplicate'], False)
        self.assertEqual(other['run']['run_id'], 'run-2')
        self.assertEqual(control.starter.calls, [dict(params, run_id='run-1'),
                                                 dict(params, tenant='another', run_id='run-2')])
        self.assertNotIn('observed', control.registry.get('run-1'))

    def test_empty_key_dedupes_while_null_and_absent_keys_start_fresh(self):
        control = MemoryControl()
        for params, run_id, duplicate in (({'client_key': ''}, 'run-1', False), ({'client_key': ''}, 'run-1', True),
                                          ({'client_key': None}, 'run-2', False), ({}, 'run-3', False)):
            answer = control.call('run.start', {**START, **params})
            self.assertEqual(answer['run']['run_id'], run_id)
            self.assertIs(answer['duplicate'], duplicate)
        self.assertEqual(len(control.starter.calls), 3)

    def test_retry_cannot_upgrade_an_unconfirmed_launch(self):
        control = MemoryControl()
        params = dict(START, client_key='unconfirmed')
        with mock.patch.object(Starter, '__call__', return_value={}) as launch:
            first = control.call('run.start', params)
            self.assertEqual(first['code'], 'start_unconfirmed')
            self.assertEqual(first['detail'], 'starter_handle_invalid')
            self.assertEqual(control.call('run.start', params), {
                'code': 'start_unconfirmed', 'run': first['run'], 'duplicate': True, 'detail': 'launch_unconfirmed',
            })
            launch.assert_called_once_with(dict(params, run_id='run-1'))

    def test_simultaneous_same_key_dispatch_launches_once(self):
        control = MemoryControl()
        params = dict(START, client_key='shared')
        call = control.api.call
        ready = threading.Barrier(8, timeout=5)

        def overlap(method, args):
            # Every dispatch has reserved its key before any caller can finish.
            ready.wait()
            return call(method, args)

        with mock.patch.object(control.api, 'call', overlap), ThreadPoolExecutor(8) as pool:
            answers = list(pool.map(lambda _: control.call('run.start', params), range(8)))
        self.assertEqual(control.starter.calls, [dict(params, run_id='run-1')])
        self.assertEqual([row['run_id'] for row in control.registry.list()], ['run-1'])
        self.assertEqual(sum(a['duplicate'] is False for a in answers), 1)
        self.assertEqual(sum(a['duplicate'] is True for a in answers), 7)
        for answer in answers:
            self.assertEqual(answer['code'], 'started')
            self.assertEqual(answer['run'], answers[0]['run'])
        self.assertEqual(control._starts_in_flight, 0)
        self.assertEqual(control.call('run.start', params), dict(answers[0], duplicate=True))

    def test_concurrent_status_frames_are_byte_stable_and_detached(self):
        control = MemoryControl([{'run_id': 'x', 'state': 'running'}])
        source = {'status': 'done', 'text': 'caf\u00e9\ud800', 'events': [{'data': [float('inf'), '\u2603']}]}
        control.starter.results['x'] = source
        expected = {'status': 'done', 'text': 'caf\u00e9\ufffd', 'events': [{'data': [None, '\u2603']}]}
        run = dict(control.registry.get('x'), observed=None, result=expected)
        frame = encode_frame({'ok': True, 'result': {'code': 'ok', 'run': run}})
        self.assertIn(b'caf\xc3\xa9\xef\xbf\xbd', frame)

        def read(_):
            reply = request(control, 'run.status', {'run_id': 'x'})
            wire = encode_frame(reply)
            reply['result']['run']['result']['events'][0]['data'].clear()
            return wire

        with mock.patch.object(adapter, 'peer_is_engine', lambda pid: False), ThreadPoolExecutor(6) as pool:
            self.assertEqual(list(pool.map(read, range(48))), [frame] * 48)
        self.assertEqual(source['events'][0]['data'], [float('inf'), '\u2603'])
        self.assertEqual(source['text'], 'caf\u00e9\ud800')
        brief = control.call('run.list')['runs'][0]['result']
        self.assertEqual(brief, {'status': 'done', 'code': None, 'detail': None})

    def test_status_truncation_keeps_longest_complete_utf8_prefix(self):
        control = MemoryControl([{'run_id': 'x'}])
        prefix = {'status': 'failed', 'code': 'error', 'detail': '"\n\u2603'}
        source = dict(prefix, detail=prefix['detail'] + '\U0001f680!')
        control.starter.results['x'] = source
        budget = len(encode_frame(prefix)) - 4
        for slack in (0, 3, 4):
            with self.subTest(slack=slack), mock.patch.object(adapter, 'RESULT_STATUS_BYTES', budget + slack):
                result = control.call('run.status', {'run_id': 'x'})['run']['result']
                suffix = '\U0001f680' if slack == 4 else ''
                self.assertEqual(result, dict(prefix, detail=prefix['detail'] + suffix))
                self.assertLessEqual(len(encode_frame(result)) - 4, budget + slack)
        self.assertEqual(source['detail'], prefix['detail'] + '\U0001f680!')

    def test_durable_store_sorts_keys_and_escapes_unicode_independent_of_input_order(self):
        store = SimpleNamespace(control_all=list, control_put=mock.Mock())
        registry = adapter.DurableRunRegistry(store)
        record = {'tenant': '\u00e9', 'run_id': 'x', 'state': 'running'}
        stored = registry.put(record)
        store.control_put.assert_called_once_with('x', json.dumps(stored, sort_keys=True, ensure_ascii=True))
        self.assertIn(r'\u00e9', store.control_put.call_args.args[1])


class ReadingLimitContracts(unittest.TestCase):
    def setUp(self):
        self.server = self.enterContext(mock.patch.object(adapter, 'UnixControlServer'))
        self.soft = self.enterContext(mock.patch.object(adapter, '_soft_descriptor_limit', return_value=128))
        self.settings = dict(zip(adapter.STOP_RESERVE_ROWS, (8, 2, 3)))
        self.settings.update({adapter.STOP_SILENT_ROW: 1250, adapter.CONTROL_IDLE_ROW: 2750,
                              adapter.READING_FRAME_ROW: 8192, adapter.READING_MAX_ROW: 64,
                              adapter.LISTEN_BACKLOG_ROW: 200})

    def test_margin_equality_and_timeout_units_reach_constructor(self):
        handler = object()
        self.assertIs(adapter.control_server('door', handler, self.settings), self.server.return_value)
        self.server.assert_called_once_with(
            'door', handler, admit=adapter.admit_peer, priority=adapter.is_stop_request, peer_of=adapter.relayed_for,
            reserved_connections=8, reserved_local=2, reserved_per_peer=3, reserved_names=adapter.STOP_RESERVE_ROWS,
            reserved_timeout_s=1.25, first_request_timeout_s=1.25, idle_timeout_s=2.75,
            reading_frame_bytes=8192, reading_max=64, reading_max_name='daemon.control_reading_max', listen_backlog=200)
        self.assertTrue(adapter.is_stop_request({'op': 'control', 'method': 'run.stop'}))
        self.assertFalse(adapter.is_stop_request({'op': 'other', 'method': 'run.stop'}))
        self.assertFalse(adapter.is_stop_request({'op': 'control', 'method': 'run.start'}))

    def test_excess_is_rejected_before_construction_with_nonnegative_remedy(self):
        for soft, maximum in ((127, 63), (64, 0), (20, 0)):
            with self.subTest(soft=soft):
                self.soft.return_value = soft
                with self.assertRaises(ValueError) as caught:
                    adapter.control_server('door', None, self.settings)
                message = str(caught.exception)
                self.assertIn('daemon.control_reading_max = 64', message)
                self.assertIn(f'open descriptors is {soft}', message)
                self.assertIn('64 of them are kept', message)
                self.assertIn(f'set daemon.control_reading_max to {maximum} or less', message)
        self.server.assert_not_called()

    def test_default_reading_max_is_checked_against_the_same_margin(self):
        del self.settings[adapter.READING_MAX_ROW]
        self.soft.return_value = 575
        with self.assertRaisesRegex(ValueError, 'set daemon[.]control_reading_max to 511 or less'):
            adapter.control_server('door', None, self.settings)
        self.server.assert_not_called()
        self.soft.return_value = 577
        adapter.control_server('door', None, self.settings)
        self.assertEqual(self.server.call_args.kwargs['reading_max'], 512)

    def test_unavailable_limit_allows_shipped_defaults(self):
        self.soft.return_value = None
        for row in (adapter.READING_MAX_ROW, adapter.READING_FRAME_ROW, adapter.CONTROL_IDLE_ROW,
                    adapter.LISTEN_BACKLOG_ROW):
            del self.settings[row]
        adapter.control_server('door', None, self.settings)
        options = self.server.call_args.kwargs
        self.assertEqual(options['reading_max'], 512)
        self.assertEqual(options['reading_frame_bytes'], 65536)
        self.assertEqual(options['idle_timeout_s'], 30)
        self.assertEqual(options['listen_backlog'], 4096)


class DescriptorProbeContracts(unittest.TestCase):
    def test_only_a_finite_readable_soft_limit_is_used(self):
        resource = SimpleNamespace(RLIMIT_NOFILE=7, RLIM_INFINITY=9999, getrlimit=mock.Mock())
        with mock.patch.dict(sys.modules, resource=resource):
            for soft, expected in ((0, 0), (123, 123), (-1, None), (9999, None)):
                resource.getrlimit.return_value = (soft, 8888)
                self.assertEqual(adapter._soft_descriptor_limit(), expected)
                resource.getrlimit.assert_called_with(7)
            for error in (OSError, ValueError):
                resource.getrlimit.side_effect = error
                self.assertIsNone(adapter._soft_descriptor_limit())
        with mock.patch.dict(sys.modules, resource=None):
            self.assertIsNone(adapter._soft_descriptor_limit())


if __name__ == '__main__':
    unittest.main()
