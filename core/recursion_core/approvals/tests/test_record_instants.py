import unittest

from recursion_core.approvals.record import TimestampRefused, milliseconds


class RecordTimeTests(unittest.TestCase):
    def test_exact_milliseconds(self):
        self.assertEqual(milliseconds("0001-01-01T00:00:00.000Z"), -62135596800000)
        self.assertEqual(milliseconds("1969-12-31T23:59:59.999Z"), -1)
        self.assertEqual(milliseconds("2000-02-29T00:00:00.001Z"), 951782400001)
        self.assertEqual(milliseconds("9999-12-31T23:59:59.999Z"), 253402300799999)

    def test_invalid_instants(self):
        for text in ("1900-02-29T00:00:00.000Z", "2000-01-01T24:00:00.000Z",
                     "2000-01-01 00:00:00.000Z", "2000-01-01T00:00:00.00\uff10Z"):
            with self.assertRaises(TimestampRefused) as error:
                milliseconds(text)
            self.assertEqual(error.exception.args, (text,))
