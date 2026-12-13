import sys
import unittest

from recursion_core.plugin_host import _check_json


class JsonArrays(unittest.TestCase):
    def test_mixed_values(self):
        values = ['a', 1, False, None, 2.5, ['b'], {'k': 3}]
        self.assertIsNone(_check_json({'rows': values}))

    def test_depth_limit(self):
        def first_error(value):
            for depth in range(sys.getrecursionlimit() + 1):
                try:
                    _check_json(value)
                except RecursionError:
                    return depth
                value = [value]
            self.fail('expected a nesting limit')

        self.assertEqual(first_error('leaf'), first_error(None))

    def test_exact_types(self):
        class Text(str):
            pass

        class Number(int):
            pass

        for item in (Text('a'), Number(1), ('b',), {Text('k'): 3}):
            with self.assertRaisesRegex(TypeError, '^expected a JSON value$'):
                _check_json(['first', 1, [0, item]])
