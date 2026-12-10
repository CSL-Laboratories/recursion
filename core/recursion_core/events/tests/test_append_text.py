"""events.db append: the second serialisation skips only the redundant check walk (Rex-3).

``_envelope`` returns its own decoded copy, already checked as a stored value; ``append`` adds an int ``seq`` and
an ASCII ``time``. The stored text is ``_dumps``, the same serialiser ``_wire`` ends in, so it is equal byte for
byte, and that copy always passes the check it no longer repeats.
"""

from __future__ import annotations

import random
import unittest

from recursion_core.events import db


def payload(rnd, depth=0):
    kind = rnd.randrange(8 if depth < 5 else 5)
    if kind == 0:
        return rnd.choice((None, True, False))
    if kind == 1:
        return rnd.choice((0, -1, 2 ** 63, -(2 ** 70), 7))
    if kind == 2:
        return rnd.choice((0.0, -0.0, 1.0, 1e-7, 1e21, 3.141592653589793, -2.5e-300))
    if kind == 3:
        return rnd.choice(("", "a", "\u2028\u2029", "\x00\x1f\x7f", "\U0001f600", '"\\', "\ud800", "e" * 4096))
    if kind == 4:
        return "".join(chr(rnd.randrange(0x20, 0x3000)) for _ in range(rnd.randrange(40)))
    if kind in (5, 6):
        return {rnd.choice(("k", "K", "\u00e9", "z", "", "10", "2")): payload(rnd, depth + 1) for _ in range(rnd.randrange(5))}
    return [payload(rnd, depth + 1) for _ in range(rnd.randrange(5))]


def event(rnd):
    return {"session_id": "ses-abc", "run_id": "run-1", "turn_id": "turn-1", "type": "engine.output",
            "source": "engine", "trust": "untrusted", "payload": {"body": payload(rnd), "n": rnd.randrange(9)}}


class AppendTextTest(unittest.TestCase):
    def test_the_stored_text_equals_the_checked_serialisation(self):
        rnd = random.Random(1208)
        for _ in range(3000):
            record = db._envelope(event(rnd))
            record["seq"] = rnd.randrange(1, 10 ** 12)
            record["time"] = db._timestamp(rnd.random() * 2e9)
            self.assertIsNone(db._check_value(record))
            self.assertEqual(db._dumps(record), db._wire(record))

    def test_wire_still_checks_what_it_is_given(self):
        for bad in ({"a": (1,)}, {"a": {1, 2}}, {1: "x"}, [object()]):
            with self.assertRaises(TypeError):
                db._wire(bad)
        with self.assertRaises(ValueError):
            db._wire({"a": float("nan")})


if __name__ == "__main__":
    unittest.main()
