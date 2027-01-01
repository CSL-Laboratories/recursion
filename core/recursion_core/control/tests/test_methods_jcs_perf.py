"""Control canonicalization, receipt boundaries and working memory on either backend."""

import gc
import hashlib
import os
import tracemalloc
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from recursion_core.control import methods


class CanonicalTests(unittest.TestCase):
    def test_number_spelling_and_utf16_order(self):
        value = {
            '\ue000': True, '\U00010000': ('\x00\b\t\n\f\r"\\', None),
            'n': [-0.0, 1.0, -1.25, -1.23e-5, 1e-6, 1.01e-6, 1e-7, -1e-9, 5e-324, 2**53 - 1],
        }
        expected = ('{"n":[0,1,-1.25,-0.0000123,0.000001,0.00000101,1e-7,-1e-9,5e-324,9007199254740991],'
                    '"\U00010000":["\\u0000\\b\\t\\n\\f\\r\\"\\\\",null],"\ue000":true}')
        self.assertEqual(methods.canonical_text(value), expected)
        digest = hashlib.sha256(expected.encode('utf-8')).hexdigest()
        self.assertEqual(methods.payload_digest(dict(value, command_id='cmd-0001')), digest)

    def test_wide_containers_match_literal_text_in_both_modes(self):
        row = {'\uffff': 1e-7, '\U0001f600': [1e-6, -0.0, False, '\u2028']}
        text = '{"\U0001f600":[0.000001,0,false,"\u2028"],"\uffff":1e-7}'
        expected = '[' + ','.join([text] * 64) + ']'
        for mode in ('0', 'auto'):
            with self.subTest(mode=mode), patch.dict(os.environ, RECURSION_NATIVE=mode):
                self.assertEqual(methods.canonical_text([row] * 64), expected)
                self.assertEqual(methods.canonical_text((row,) * 64), expected)

    def test_refusal_details_and_order_in_wide_objects(self):
        class Number(int):
            pass

        for value, reason in (
            (2**53, 'integer'), (-2**53, 'integer'), (float(2**53), 'integer'),
            (-1e20, 'integer'), (1e21, 'integer'), (-1.79e308, 'integer'),
            (float('inf'), 'number'), (-float('inf'), 'number'), (float('nan'), 'number'),
            ('x\ud800', 'surrogate'), ({'\udfff': 1}, 'surrogate'), (Number(1), 'type'),
            ({'z': 1e21, 'a': float('nan')}, 'number'), ({'x': float('nan'), 3: False}, 'key'),
        ):
            data = {str(i): i for i in range(32)}
            data['bad'] = value
            with self.subTest(value=value), self.assertRaisesRegex(methods.NoCanonicalText, '^' + reason + '$'):
                methods.canonical_text(data)

    def test_native_admission_is_lazy_and_honors_live_switch_and_depth(self):
        from recursion_core import _native

        data = [0] * 64
        expected = '[' + ','.join(['0'] * 64) + ']'
        encode = Mock(return_value=expected.encode())
        with patch.object(_native, 'probe', return_value=SimpleNamespace(jcs_canonicalize=encode)) as probe, \
                patch.dict(os.environ, RECURSION_NATIVE='auto', RECURSION_NATIVE_SHADOW='0'):
            self.assertEqual(methods.canonical_text({'n': 1}), '{"n":1}')
            with self.assertRaisesRegex(methods.NoCanonicalText, '^depth$'):
                methods.canonical_text(data, methods.MAX_DEPTH)
            probe.assert_not_called()
            self.assertEqual(methods.canonical_text(data), expected)
            encode.assert_called_once_with(data, profile='rfc8785/v1')
            os.environ['RECURSION_NATIVE'] = '0'
            self.assertEqual(methods.canonical_text(data), expected)
            encode.assert_called_once()

    def test_wheel_number_and_size_limits_cannot_change_control_profile(self):
        from recursion_core import _native

        encode = Mock()
        with patch.object(_native, 'probe', return_value=SimpleNamespace(jcs_canonicalize=encode)), \
                patch.dict(os.environ, RECURSION_NATIVE='auto', RECURSION_NATIVE_SHADOW='0'):
            for number, raw in ((2.0**53, b'9007199254740992'), (-1e20, b'-100000000000000000000'),
                                (1e21, b'1e+21')):
                encode.return_value = b'[' + b'0,' * 31 + raw + b']'
                with self.assertRaisesRegex(methods.NoCanonicalText, '^integer$'):
                    methods.canonical_text([0] * 31 + [number])
            encode.side_effect = ValueError('E_JCS_SIZE')
            self.assertEqual(methods.canonical_text([1] * 32), '[' + ','.join(['1'] * 32) + ']')
            self.assertEqual(encode.call_count, 4)

    def test_wide_input_preserves_python_hooks_and_subclasses(self):
        class Text(str):
            def __iter__(self):
                return iter('other')

        data = {str(i): Text('value') for i in range(32)}
        expected = '{' + ','.join('"' + k + '":"other"' for k in sorted(data)) + '}'
        self.assertEqual(methods.canonical_text(data), expected)
        plain = {key: 'other' for key in data}
        with patch.object(methods, 'sorted', create=True, wraps=sorted) as sort:
            self.assertEqual(methods.canonical_text(plain), expected)
            sort.assert_called_once_with(plain)

    def test_nested_iteration_failure_is_not_an_end_of_sequence(self):
        class Broken(str):
            def __iter__(self):
                raise StopIteration

        for value in ([Broken('x')], {'key': Broken('x')}):
            with self.assertRaisesRegex(RuntimeError, 'generator raised StopIteration'):
                methods.canonical_text(value)

    def test_auto_without_a_wheel_uses_the_control_encoder(self):
        from recursion_core import _native

        with patch.object(_native, 'probe', return_value=None), patch.dict(os.environ, RECURSION_NATIVE='auto'):
            row = ['x' * 262144] + [None] * 31
            self.assertEqual(methods.canonical_text(row), '["' + row[0] + '"' + ',null' * 31 + ']')


class ReceiptTests(unittest.TestCase):
    def test_invalid_id_precedes_snapshot_and_invalid_payload_precedes_tenant(self):
        table = methods.MethodTable()
        table.store = Mock()
        tenant, handler = Mock(return_value='tenant'), Mock()
        table.register('session.turn', handler, tenant=tenant)
        table.freeze()
        with patch.object(methods, '_snapshot') as snapshot:
            for key in ('short', 'cmd-0001\n', 'a' * 129):
                result = table.dispatch('session.turn', {'command_id': key}, None, None)
                self.assertEqual(result, {'code': 'request_invalid', 'detail': 'command_id'})
            snapshot.assert_not_called()
        for bad in (1e21, float(2**53), '\ud800', {1: 1}, float('nan')):
            params = dict.fromkeys(map(str, range(32)), None)
            params.update(command_id='cmd-0001', value=[bad])
            result = table.dispatch('session.turn', params, None, None)
            self.assertEqual(result, {'code': 'request_invalid', 'detail': 'params'})
        tenant.assert_not_called()
        table.store.transaction.assert_not_called()
        handler.assert_not_called()

    def test_replay_keeps_owned_answer_and_runs_callback_once(self):
        from contextlib import nullcontext

        tx = Mock()
        tx.receipt_get.return_value = None
        table = methods.MethodTable()
        table.store = SimpleNamespace(transaction=lambda: nullcontext(tx))
        original = {'code': 'ok', 'items': []}

        def handler(ctx, params):
            ctx.after_commit(lambda: original['items'].append('done'))
            return original

        table.register('session.turn', handler, tenant=methods.INSTALL_TENANT)
        table.freeze()

        def send(number):
            params = {'command_id': 'cmd-0001', 'n': number}
            return table.dispatch('session.turn', params, None, None)

        first = send(-0.0)
        self.assertEqual(first['items'], [])
        first['items'].append('caller')
        tx.receipt_get.return_value = tx.receipt_put.call_args.args[-2:]
        send(0)['items'].append('caller')
        self.assertEqual(send(0.0), {'code': 'ok', 'items': []})
        self.assertEqual(send(1), {'code': 'conflict', 'detail': 'command_id_reused'})
        self.assertEqual(original['items'], ['done'])
        tx.receipt_put.assert_called_once()


def peak_bytes(fn):
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        result = fn()
        return result, tracemalloc.get_traced_memory()[1] - before
    finally:
        if not tracing:
            tracemalloc.stop()


class AllocationTests(unittest.TestCase):
    def test_full_depth_does_not_hold_a_generator_per_object(self):
        value = 0
        for _ in range(64):
            value = {'x': value}
        text, peak = peak_bytes(lambda: methods.canonical_text(value))
        self.assertEqual(text, '{"x":' * 64 + '0' + '}' * 64)
        self.assertLess(peak, 32768)

    def test_reads_release_scopes_without_cyclic_collection(self):
        table = methods.MethodTable()
        table.register('session.list', lambda ctx, params: {'code': 'ok'})
        table.freeze()

        def batch():
            for _ in range(512):
                answer = table.dispatch('session.list', {}, None, None)
            return answer

        if gc.isenabled():
            gc.disable()
            self.addCleanup(gc.enable)
        answer, peak = peak_bytes(batch)
        self.assertEqual(answer, {'code': 'ok'})
        self.assertLess(peak, 32768)
