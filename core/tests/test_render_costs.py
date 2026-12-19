import hashlib
import random
import statistics
import sys
import time
import tracemalloc
import unittest
from unittest.mock import patch

from recursion_core.control import api
from recursion_core.tui import sanitize


class Text(str):
    def isascii(self):
        return True


class DisplayCosts(unittest.TestCase):
    def test_prompt(self):
        for value in ("", Text("ok"), "x\ud800", "\udfff", 1):
            with self.assertRaisesRegex(api.ArgumentError, "^prompt$"):
                api.control_params("run.start", dict(tenant="t", engine="e", prompt=value))
        for value in ("a\x00b", "\u4e2d", "x" * 65536):
            self.assertTrue(api._text(value))
        large = dict(tenant="t", engine="e", prompt="x" * 65536)
        self.assertLess(peak(lambda: api.control_params("run.start", large)), 16384)

    def test_chunks(self):
        def stream(items):
            s = sanitize.OutputSanitizer()
            return [s.feed(item) for item in items] + [s.flush()]

        line = b"abc\n123\n"
        for start in (b"", b"\r", b"\x1b[", b"\x1b]52;c;", b"\x1bP", b"\xe2\x82"):
            for middle in (line, b"x\n\x7f", b"x\n\t", b"x\n\xe2\x80\xae", b"x\n\r"):
                tail = b"\x07end"
                self.assertEqual(stream([start, middle, tail]), stream([start, bytearray(middle), tail]))
        self.assertEqual(stream([Text("a\n\u202e")]), stream(["a\n\u202e"]))
        with patch.object(sanitize, "_LINE_CONTROL") as controls:
            stream([b"single\n"])
            controls.search.assert_not_called()
        with patch.object(sanitize, "_next_marked", side_effect=AssertionError):
            self.assertEqual(stream([line]), ["abc\n123\n", ""])


def cases(api_mod, sanitize_mod):
    args = dict(tenant="t", engine="e", prompt="x" * 65536)
    reader = sanitize_mod.OutputSanitizer()
    block = b"value 123: ok\n" * 256
    return {
        "C": (lambda: api_mod.control_params("run.start", args), 2500),
        "S": (lambda: reader.feed(block), 40),
    }


def sample(fn, n):
    t = time.perf_counter_ns()
    for _ in range(n):
        fn()
    return (time.perf_counter_ns() - t) / (1000 * n)


def peak(fn):
    tracemalloc.start()
    try:
        fn()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def fingerprint(api_mod, sanitize_mod):
    rng = random.Random(238)
    digest = hashlib.sha256()
    parts = ["", "x", "\u4e2d", "a\u0301", "\u202e", "\ufe0f", "\u200d", "\ud800", "\n", "\x1b"]
    for i in range(10000):
        text = "".join(rng.choices(parts, k=i % 19)) if i % 2 else "x" * (i % 101)
        s = sanitize_mod.OutputSanitizer()
        head = rng.choice([b"", b"\r", b"\x1b[", b"\x1b]52;", b"\xf0\x9f"])
        raw = b"ok\n" + text.encode("utf8", "surrogatepass") + bytes([i % 256])
        chunks = (s.feed(head), s.feed(raw), s.feed(b"next\nrow\n"), s.flush())
        result = (api_mod._text(text), chunks)
        digest.update(ascii(result).encode("ascii") + b"\n")
    return digest.hexdigest()


if __name__ == "__main__":
    if sys.argv[1:] != ["--bench"]:
        unittest.main()
    for key, (run, count) in cases(api, sanitize).items():
        for _ in range(10):
            run()
        us = sorted(sample(run, count) for _ in range(21))
        print(key, us[10], us[19], statistics.median(peak(run) for _ in range(7)))
    print(fingerprint(api, sanitize))
