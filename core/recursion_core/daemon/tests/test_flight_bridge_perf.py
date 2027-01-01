"""Run dispatch, publication and workspace binding contracts."""

import os
import threading
import unittest
from collections import OrderedDict, UserDict
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.daemon import _flight_bridge as bridge


class DispatchTests(unittest.TestCase):
    def test_start_observers_see_original_request_and_projected_answer_in_order(self):
        request = {'tenant': 't', 'engine': 'e', 'prompt': 'p', 'cwd': '/work'}
        failure = {'reason': 'busy'}
        answer = {'code': 'start_failed', 'run_id': 'r', 'run': {}, 'runs': [None, {}, 'skip']}
        events = []

        def call(method, params):
            self.assertEqual((method, list(params)), ('run.start', ['tenant', 'engine', 'prompt']))
            params.clear()
            events.append(('api', control._starts_in_flight, bridge.current_start_workspace()))
            return answer

        def observe(run, *, full):
            run['full'] = full
            events.append(('observe', full))

        def pre(stage, token, params):
            self.assertIs(params, request)
            events.append((stage, token, bridge.current_start_workspace()))

        def observer(kind):
            def notify(method, params, response):
                self.assertIs(params, request)
                self.assertIs(response, answer)
                self.assertIsNot(response['start_error'], failure)
                events.append((kind, method, response['run']['full'], response['runs'][1]['full']))
            return SimpleNamespace(notify=notify)

        control = SimpleNamespace(
            _starts_lock=threading.Lock(), _starts_in_flight=0, _observe=observe, api=SimpleNamespace(call=call),
            starter=SimpleNamespace(supports_workspace_dir=True, failures={'r': failure}),
            _flight_pre_start_observers=SimpleNamespace(notify=pre),
            _run_observers=observer('run'), _flight_observers=observer('flight'))
        with patch.object(bridge.uuid, 'uuid4', return_value=SimpleNamespace(hex='abc')):
            self.assertIs(bridge.dispatch_run_api(control, 'run.start', request), answer)
        self.assertEqual(events, [
            ('before', 'st-abc', '/work'), ('api', 1, '/work'), ('observe', True), ('observe', False),
            ('run', 'run.start', True, False), ('flight', 'run.start', True, False), ('after', 'st-abc', '/work')])
        self.assertEqual((request['prompt'], answer['start_error'], control._starts_in_flight), ('p', failure, 0))
        self.assertIsNone(bridge.current_start_workspace())

    def test_non_start_payload_is_isolated_and_only_status_and_stop_notify(self):
        events = []

        def call(method, params):
            self.assertIs(type(params), dict)
            return {'code': params.pop('run_id')}

        def notify(method, original, answer):
            self.assertIs(original, request)
            events.append((method, original['run_id'], answer['code']))

        sink = SimpleNamespace(notify=notify)
        control = SimpleNamespace(api=SimpleNamespace(call=call), _run_observers=sink, _flight_observers=sink)
        for mapping in (dict, UserDict):
            for method in ('run.status', 'run.stop', 'run.list', 'other'):
                request = mapping(run_id='r')
                events.clear()
                self.assertEqual(bridge.dispatch_run_api(control, method, request), {'code': 'r'})
                count = 2 if method in ('run.status', 'run.stop') else 0
                self.assertEqual(events, [(method, 'r', 'r')] * count)
                self.assertEqual(request, {'run_id': 'r'})

    def test_hint_validation_order_and_byte_limit(self):
        boundary = '\u00e9' * 2048
        for mapping in (dict, UserDict):
            for ws, cwd, detail in (('', '\0', 'workspace_dir'), ('a' * 4097, 'b', 'workspace_dir'),
                                    (boundary, boundary + 'x', 'cwd'), ('x', '\ud800', 'cwd'),
                                    ('x', 'y', 'workspace_dir_and_cwd_conflict')):
                self.assertEqual(bridge._extract_start_api_params(mapping(workspace_dir=ws, cwd=cwd)),
                                 (None, None, {'code': 'request_invalid', 'detail': detail}))
            for ws, cwd in ((boundary, None), (None, boundary), (boundary, boundary), (None, None)):
                params = mapping(engine='e', cwd=cwd, workspace_dir=ws)
                self.assertEqual(bridge._extract_start_api_params(params), ({'engine': 'e'}, ws or cwd, None))
                self.assertEqual(list(params), ['engine', 'cwd', 'workspace_dir'])

    def test_committed_result_skips_unit_parsing_but_sticky_failure_still_wins(self):
        events = []
        starter = SimpleNamespace(is_inproc_publishing=lambda rid: events.append('publishing') or False)
        control = SimpleNamespace(starter=starter, daemon=object())
        run = {'state': 'running', 'result': {'code': 'ok'}, 'cgroup': '/in-process/recursion-run-r.service'}
        with (patch.object(bridge, 'in_process_run_id') as parse,
              patch.object(bridge, '_is_publish_failed', side_effect=[False, True]) as sticky):
            bridge._hold_publishing_run(control, run, 'r')
            self.assertEqual(run['result'], {'code': 'ok'})
            bridge._hold_publishing_run(control, run, 'r')
            self.assertEqual(sticky.call_count, 2)
            parse.assert_not_called()
        self.assertEqual(events, ['publishing', 'publishing'])
        self.assertNotIn('result', run)
        self.assertEqual((run['state'], run['recorded_state'], run['observed']['detail']),
                         ('ended', 'running', 'result_publish_failed'))

    def test_service_refusals_precede_handler_and_only_an_entered_gate_is_left(self):
        registry = bridge.ServiceControlRegistry()
        registry.register('flight.save', lambda *_: self.fail('unexpected handler'), mutating=True)
        peer, events = object(), []
        refusal = {'code': 'scope_refused', 'detail': 'denied'}
        hooks = SimpleNamespace(
            gate=SimpleNamespace(enter=lambda: events.append('enter') or opened, leave=lambda: events.append('leave')),
            authorize=lambda *_: events.append('auth') or denied,
            methods=SimpleNamespace(command_open=lambda: events.append('nested') or True))
        for principal, opened, denied, code, detail, expected in (
            (peer, False, refusal, 'scope_refused', 'relayed', []),
            (None, False, refusal, 'unavailable', 'daemon_closing', ['enter']),
            (None, True, refusal, 'scope_refused', 'denied', ['enter', 'auth', 'leave']),
            (None, True, None, 'request_invalid', 'nested_effect', ['enter', 'auth', 'nested', 'leave']),
        ):
            events.clear()
            answer = registry.dispatch(hooks, 'flight.save', {}, principal, enter_gate=True,
                                       authorize=True, relayed_peer=peer)
            self.assertEqual(answer, {'code': code, 'detail': detail})
            self.assertEqual(events, expected)


class BindingTests(unittest.TestCase):
    def test_only_valid_keyed_starts_consult_retained_bindings(self):
        valid = {'tenant': 't', 'engine': 'e', 'prompt': 'p', 'client_key': ''}
        registry = SimpleNamespace(find_start=lambda *args: self.fail('unexpected lookup'))
        control = SimpleNamespace(registry=registry, _starts_lock=threading.Lock())
        for params in (dict(valid, extra=0), dict(valid, prompt=''), dict(valid, client_key=False),
                       {'tenant': 't', 'engine': 'e', 'client_key': '', 'other': 1}):
            self.assertEqual(bridge._reserve_start_key_workspace(control, params, None), (None, None, None))
        registry.find_start = lambda *_: {'run_id': 'r'}
        control._start_key_workspaces = OrderedDict(r=('elsewhere', True))
        self.assertEqual(bridge._reserve_start_key_workspace(control, valid, None),
                         (None, None, {'code': 'request_invalid', 'detail': 'client_key_reused'}))

    def test_one_pass_over_pinned_prefix_and_oldest_persisted_first(self):
        class Cache(OrderedDict):
            visits = 0

            def items(self):
                for entry in super().items():
                    self.visits += 1
                    yield entry

        cache = Cache((i, ('ws', i >= 40)) for i in range(80))
        with patch.object(bridge, '_MAX_START_KEY_WORKSPACES', 42):
            bridge._trim_workspace_cache_locked(None, cache)
        self.assertEqual(list(cache), [*range(40), 78, 79])
        self.assertLessEqual(cache.visits, 80)

    def test_unpersisted_bindings_survive_a_live_or_unreadable_registry(self):
        seen = []

        def get(rid):
            seen.append(rid)
            if rid == 'unreadable':
                raise OSError
            return {} if rid == 'active' else None

        control = SimpleNamespace(registry=SimpleNamespace(get=get))
        cache = OrderedDict((rid, ('ws', False)) for rid in ('active', 'unreadable', 'gone'))
        cache['persisted'] = ('ws', True)
        with patch.object(bridge, '_MAX_START_KEY_WORKSPACES', 1):
            bridge._trim_workspace_cache_locked(control, cache)
        self.assertEqual(list(cache), ['active', 'unreadable'])
        self.assertEqual(seen, ['active', 'unreadable', 'gone', 'active', 'unreadable'])

    def test_short_writes_publish_the_exact_binding_bytes_once(self):
        write = os.write
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(bridge.os, 'write', side_effect=lambda fd, buf: write(fd, buf[:3])):
                self.assertTrue(bridge._write_persisted_workspace_binding(root, 'r', '/w/\u00e9'))
            binding = root / 'runs' / 'r' / 'workspace_binding.json'
            self.assertEqual(binding.read_bytes(), b'{"run_id": "r", "workspace_dir": "/w/\\u00e9"}\n')
            self.assertEqual(list(binding.parent.iterdir()), [binding])
