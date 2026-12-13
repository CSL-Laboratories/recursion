import io
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.daemon import control_adapter as adapter


class StatusSizes(unittest.TestCase):
    def test_wire_sizes(self):
        for text in ('', 'plain', '\0"\\\t', '\xe9', '\U0001f680', '\ud800'):
            row = {'detail': text, 'n': float('inf')}
            raw = json.dumps(row, ensure_ascii=False, separators=(',', ':'))
            self.assertEqual(adapter._wire_size(row), len(raw.encode('utf-8', 'surrogatepass')))

    def test_character_boundaries(self):
        class Text(str):
            def __getitem__(self, index):
                return Text(super().__getitem__(index))

        for text in ('abcde', 'a\n"\\b', 'a\ud800\xe9', Text('abcde')):
            for n in range(len(text) + 1):
                row = {'detail': text}
                limit = adapter._wire_size({'detail': text[:n]})
                with patch.object(adapter, 'RESULT_STATUS_BYTES', limit):
                    adapter._fit_chars(row, 'detail')
                self.assertEqual(row['detail'], text[:n])
                self.assertIs(type(row['detail']), type(text))

    def test_escaped_sibling(self):
        row = {'code': '\\n', 'detail': 'abcde'}
        limit = adapter._wire_size(dict(row, detail='abc'))
        with patch.object(adapter, 'RESULT_STATUS_BYTES', limit):
            adapter._fit_chars(row, 'detail')
        self.assertEqual(row, {'code': '\\n', 'detail': 'abc'})

    def test_output_tail(self):
        control = adapter.DaemonControl(None, None, None, None, '.')
        for data in (b'', b'\n', b'one\r\ntwo\rthree', b'a\n\n\xff\n' * 80, b'x\n' * 90 + b'end',
                     b'partial' + b'x' * adapter.OUTPUT_TAIL_BYTES + b'\nlast\n'):
            for live in (False, True):
                stream = io.BytesIO(data)
                stream.fileno = lambda: 1
                files = SimpleNamespace(fstat=lambda fd: SimpleNamespace(st_size=len(data)))
                with (patch.object(adapter, 'os', files),
                      patch.object(adapter, '_open_regular', return_value=stream)):
                    result = control._output('run', live)
                if len(data) > adapter.OUTPUT_TAIL_BYTES:
                    whole = b'last\n'
                else:
                    whole = data[:data.rfind(b'\n') + 1] if live else data
                tail = whole.splitlines()[-adapter.OUTPUT_TAIL_LINES:]
                self.assertEqual(result['lines'], [s.decode('utf-8', 'replace') for s in tail])
