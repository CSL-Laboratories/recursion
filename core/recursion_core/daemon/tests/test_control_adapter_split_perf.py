"""Wire budgets, socket authorization and the cost of polling a dense output tail."""

import json
from pathlib import Path
import random
import tempfile
import tracemalloc
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from recursion_core.daemon import control_adapter as adapter


def encoded_size(value):
    text = json.dumps(value, ensure_ascii=False, default=str, separators=(',', ':'))
    return len(text.encode('utf-8', 'surrogatepass'))


def peak_bytes(fn, *args):
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        result = fn(*args)
        return result, tracemalloc.get_traced_memory()[1] - before
    finally:
        if not tracing:
            tracemalloc.stop()


class WireTests(unittest.TestCase):
    def test_compact_json_bytes(self):
        rng = random.Random(716)
        atoms = [None, False, True, -0.0, float('inf'), float('nan'), 1 << 512,
                 '', '"\\\b\f\n\r\t\x00', '\ud800\udfff', '\ud800x', '\u4e2d\U0001f600', b'bytes']
        for value in atoms:
            self.assertEqual(adapter._wire_size(value), encoded_size(value))
        for _ in range(500):
            value = {'\udfff': rng.choices(atoms, k=7), 'events': [{1: tuple(rng.sample(atoms, 3))}]}
            self.assertEqual(adapter._wire_size(value), encoded_size(value))
        with self.assertRaises(TypeError):
            adapter._wire_size({(): 1})
        with patch.object(json, 'dumps', return_value='"\u00e9"'):
            self.assertEqual(adapter._wire_size('changed'), 4)

    def test_ascii_request_id_needs_only_one_encoded_copy(self):
        request_id = 'a\n' * (128 << 10)
        expected = encoded_size(request_id)
        size, peak = peak_bytes(adapter._wire_size, request_id)
        self.assertEqual(size, expected)
        self.assertLess(peak, expected + (64 << 10))

    def test_list_reserves_the_exact_echoed_id_bytes(self):
        rows = [{'run_id': 'r1'}, {'run_id': 'r2'}]
        api = SimpleNamespace(call=lambda *_: {'code': 'ok', 'runs': [row.copy() for row in rows]})
        control = adapter.DaemonControl(api, None, SimpleNamespace(registry={}), None, '.')
        control._result = lambda _: None
        message = {'op': 'control', 'method': 'run.list', 'id': ['\U0001f600', '"', 2]}
        full = {'code': 'ok', 'runs': [dict(row, observed=None) for row in rows]}
        control._list_reply_bytes = encoded_size(full) + len(',"id":') + encoded_size(message['id'])
        conn = SimpleNamespace(peer=SimpleNamespace(pid=1))
        with patch.object(adapter, 'peer_is_engine', return_value=False):
            self.assertEqual(control.handle(message, conn), {'ok': True, 'result': full})
            control._list_reply_bytes -= 1
            page = control.handle(message, conn)['result']
        self.assertEqual(page, {'code': 'ok', 'runs': full['runs'][:1], 'next_after': 'r1'})


class OutputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'runs' / 'r' / 'stdout.jsonl'
        self.path.parent.mkdir(parents=True)
        self.control = adapter.DaemonControl(None, None, None, None, tmp.name)

    def test_mixed_line_endings_and_partial_utf8_at_both_edges(self):
        rng = random.Random(817)
        for _ in range(100):
            data = b''.join(rng.choices([b'\r', b'\n', b'\r\n', b'\xff', b'a', b'\xe2\x82\xac'], k=80))
            self.path.write_bytes(data)
            window, limit = rng.randrange(1, 150), rng.randrange(1, 20)
            start = max(0, len(data) - window)
            if start and data[start - 1] != 10:
                newline = data.find(b'\n', start)
                start = len(data) if newline < 0 else newline + 1
            with patch.object(adapter, 'OUTPUT_TAIL_LINES', limit), patch.object(adapter, 'OUTPUT_TAIL_BYTES', window):
                for live in (True, False):
                    end = data.rfind(b'\n') + 1 if live else len(data)
                    lines = [line.decode('utf-8', 'replace') for line in data[start:end].splitlines()]
                    self.assertEqual(self.control._output('r', live),
                                     {'bytes': len(data), 'lines': lines[-limit:], 'complete': not live})

    def test_dense_window_does_not_allocate_a_list_of_every_line(self):
        self.path.write_bytes(b'x\n' * 32768)
        output, peak = peak_bytes(self.control._output, 'r', True)
        self.assertEqual(output, {'bytes': 65536, 'lines': ['x'] * 50, 'complete': False})
        # Include the file object's buffer (128 KiB on 3.14) and the 64 KiB read.
        self.assertLess(peak, 256 << 10)


class BoundaryTests(unittest.TestCase):
    def test_relay_identity_is_validated_once_and_never_upgraded_to_owner(self):
        control = adapter.DaemonControl(None, None, None, None, '.')
        handler = Mock(return_value={'code': 'ok'})
        control.register_control_method('test.write', handler, mutating=True)
        conn = SimpleNamespace(peer=SimpleNamespace(pid=7))
        message = {'op': 'control', 'method': 'test.write'}
        with patch.object(adapter, 'peer_is_engine', return_value=False) as probe:
            for key in (None, '', 0, '/', 'x' * 129, 'a\n'):
                reply = control.handle(dict(message, relayed_for=key), conn)
                self.assertFalse(reply['ok'])
                self.assertEqual(reply['error']['code'], 'request_invalid')
            probe.assert_not_called()
            with patch.object(adapter, 'relayed_for', wraps=adapter.relayed_for) as classify:
                request = dict(message, relayed_for='device-1')
                self.assertEqual(control.handle(request, conn)['result'], {'code': 'scope_refused', 'detail': 'relayed'})
                classify.assert_called_once_with(request)
            handler.assert_not_called()
            self.assertEqual(control.handle(message, conn), {'ok': True, 'result': {'code': 'ok'}})
            handler.assert_called_once_with('test.write', {})

    def test_engine_or_unreadable_peer_cannot_dispatch_stop(self):
        api = Mock()
        control = adapter.DaemonControl(api, None, None, None, '.')
        conn = SimpleNamespace(peer=SimpleNamespace(pid=7))
        stop = {'op': 'control', 'method': 'run.stop', 'params': {'run_id': 'r'}}
        for result in ('1::/user.slice\n0::/recursion-run-r.service/child\n', PermissionError()):
            with patch.object(Path, 'read_text', side_effect=[result, result]):
                self.assertFalse(adapter.admit_peer(conn.peer))
                self.assertEqual(control.handle(stop, conn)['error']['code'], 'scope_refused')
        api.call.assert_not_called()

    def test_starter_uses_current_route_policy_before_launch(self):
        route = {'route': {}, 'deadline_s': 1}
        starter = adapter.RouteStarter(None, {'codex': route}, None, '.')
        with patch.object(adapter, '_no_custody', return_value='blocked') as policy:
            with self.assertRaises(adapter.StartRefused) as caught:
                starter({'run_id': 'r', 'engine': 'codex', 'tenant': 't', 'prompt': 'p'})
        self.assertEqual((caught.exception.code, caught.exception.detail),
                         ('launch_refused', 'no credential custody: blocked'))
        policy.assert_called_once_with(route['route'])
        self.assertFalse(starter.active('r'))

    def test_composition_honors_store_refusal_before_loading_plugins(self):
        daemon = SimpleNamespace(manager=SimpleNamespace(), registry=SimpleNamespace(control_all=lambda: []))
        with (patch.object(adapter, 'require_launcher_platform', return_value=None),
              patch.object(adapter, 'EngineUnitManager', SimpleNamespace),
              patch.object(adapter, '_installed_profile_store_refusal', return_value='missing ledger'),
              patch.object(adapter, 'PluginHost') as host,
              patch.object(adapter, 'open_breaker_store') as open_store):
            with self.assertRaisesRegex(SystemExit, 'missing ledger'):
                adapter.compose_control(daemon, '.', environ={})
            open_store.assert_not_called()
            host.assert_not_called()


if __name__ == '__main__':
    unittest.main()
