import math
import unittest

from recursion_core.routes.engines import opencode


class ResetRounding(unittest.TestCase):
    def test_just_past_a_millisecond(self):
        epoch = math.nextafter(1700000000.074, math.inf)
        self.assertEqual(opencode._timestamp(epoch), "2023-11-14T22:13:20.075Z")
        self.assertEqual(opencode._timestamp(1700000000.125), "2023-11-14T22:13:20.125Z")
