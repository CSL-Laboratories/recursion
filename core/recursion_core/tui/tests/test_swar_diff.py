"""The SWAR control-byte scan and ``SwarSanitizer`` against the live ``OutputSanitizer``.

The reference is ``recursion_core.tui.sanitize`` itself: every expected text here is what it gives for
the same bytes, split the same way. Each test that a check-C cut aims at turns any exception of the code
under test into a value it compares (``attempt``), so a cut shows as an assertion and never as an error.
"""

from __future__ import annotations

import ast
import random
import sys
import threading
import unittest
from pathlib import Path

from recursion_core.tui import sanitize, swar

MARK_OPEN = "\u27e6"
MARK_CLOSE = "\u27e7"
STREAMS = 20000
# Byte pieces a random stream is made of: printable ASCII, escapes and their parts, OSC and other control
# strings with BEL and ST ends in 7-bit and UTF-8 C1 forms, C0, DEL, raw C1 bytes, UTF-8 of two to four
# bytes (C1 controls, bidi controls, a BOM, wide characters), overlong and surrogate forms, bytes that
# never start a character, and starts of characters that are cut short.
PIECES = (
    b"plain ", b"abcdefgh", b"x", b" ", b"~", b"\x1b[31m", b"\x1b[", b"0;1", b"m", b"\x1b]0;title\x07",
    b"\x1b]52;c;aGk=\x1b\\", b"\x1b]8;;http://example.invalid\x1b\\", b"\x1bP1;2|x\x1b\\", b"\x1b\\", b"\x1b",
    b"\x1bX", b"\x1b^", b"\x1b_", b"\x1b(B", b"\xc2\x9d0;t\xc2\x9c", b"\xc2\x9b2J", b"\xc2\x90q\xc2\x9c",
    b"\xc2\x85", b"\xc2\x80", b"\xc2\x9f", b"\x85", b"\x9d", b"\x9b", b"\xc0\x80", b"\xc1\xbf", b"\xff", b"\xfe",
    b"\xf5\x80", b"\xed\xa0\x80", b"\xed\x9f\xbf", b"\xe0\x80\xaf", b"\xe0\xa0\x80", b"\xf0\x80\x80\x80",
    b"\xf4\x90\x80\x80", b"\xf4\x8f\xbf\xbf", b"\xe2\x82\xac", b"\xe2\x82", b"\xe2", b"\xf0\x9f\x98\x80",
    b"\xf0\x9f\x98", b"\xf0\x90\x80", b"\xe2\x80\xae", b"\xef\xbb\xbf", b"\xe2\x80\xa8", b"\xc3\xa9",
    b"\xe4\xb8\xad", b"\xee\x80\x80", b"\xef\xb8\x8f", b"\r\n", b"\r", b"\n", b"\t", b"\x00", b"\x07",
    b"\x08", b"\x7f", b"\x18", b"\x1a", b"\x80", b"\xbf",
)
NETWORK_EVENTS = ("socket.", "http.client.", "urllib.", "ftplib.", "smtplib.", "poplib.", "imaplib.",
                  "nntplib.", "telnetlib.", "webbrowser.", "ssl.")
NETWORK_MODULES = frozenset({"socket", "ssl", "http", "urllib", "ftplib", "smtplib", "poplib", "imaplib",
                             "asyncio", "selectors", "socketserver", "xmlrpc", "subprocess", "multiprocessing",
                             "webbrowser"})
NEW_MODULES = (
    Path(swar.__file__),
    Path(swar.__file__).parents[1] / "plugin_host" / "ring_lease.py",
    Path(swar.__file__).parents[1] / "_native.py",
)

_AUDIT_LOCK = threading.Lock()
_AUDIT = {"on": False, "events": []}


def _audit(event, args):
    if _AUDIT["on"] and event.startswith(NETWORK_EVENTS):
        with _AUDIT_LOCK:
            _AUDIT["events"].append(event)


def attempt(work, *args):
    """``("ok", value)`` or ``("error", type name)``: never raises."""
    try:
        return "ok", work(*args)
    except Exception as error:  # noqa: BLE001 - every failure becomes a value the test compares
        return "error", type(error).__name__


def mark(name):
    return MARK_OPEN + name + MARK_CLOSE


def run(factory, data, sizes):
    s = factory()
    out, at = [], 0
    for size in sizes:
        out.append(s.feed(data[at:at + size]))
        at += size
    out.append(s.flush())
    return "".join(out)


def both(data, sizes=None):
    """(reference, swar) for ``data`` fed whole, or in chunks of ``sizes``."""
    sizes = [len(data)] if sizes is None else sizes
    return run(sanitize.OutputSanitizer, data, sizes), attempt(run, swar.SwarSanitizer, data, sizes)


def split_everywhere(data):
    """Every split of ``data`` in two, plus one-byte chunks, as (reference, swar) pairs that differ."""
    found = []
    for sizes in [[1] * len(data)] + [[cut, len(data) - cut] for cut in range(len(data) + 1)]:
        want, got = both(data, sizes)
        if got != ("ok", want):
            found.append((sizes, want, got))
    return found


class SwarDiffTest(unittest.TestCase):
    def test_strided_views(self):
        from recursion_core.tui.swar import find_controls, SwarSanitizer

        for payload in (b"ax" * 8, b"abcdefg", b"a\x1bb\x7fc\xc2\x80" * 4):
            for stride in (2, -1):
                with memoryview(payload)[::stride] as view:
                    contiguous = view.tobytes()
                    self.assertEqual(find_controls(view), find_controls(contiguous))
                    actual, expected = SwarSanitizer(), SwarSanitizer()
                    self.assertEqual(actual.feed(view) + actual.flush(),
                                     expected.feed(contiguous) + expected.flush())

    def test_swar_invalid_byte_replaced(self):
        data = b"abcdefg\xff" + b"hijklmn\xfe" + b"0123456\x80" + b"tail"
        self.assertEqual(attempt(swar.find_controls, data),
                         ("ok", [(7, 8, "invalid"), (15, 16, "invalid"), (23, 24, "invalid")]))
        want = "abcdefg\ufffdhijklmn\ufffd0123456\ufffdtail"
        self.assertEqual(sanitize.sanitize(data), want)
        self.assertEqual(attempt(swar.swar_sanitize, data), ("ok", want))
        self.assertEqual(attempt(swar.swar_sanitize, bytearray(data)), ("ok", want))
        self.assertEqual(attempt(swar.swar_sanitize, memoryview(data)), ("ok", want))
        # Bytes 0..7: 0x80, "a", ESC, DEL, 0x1f, " ", "~", 0xff; bit 7 of each byte a mask finds.
        masks = attempt(swar.word_masks, int.from_bytes(b"\x80a\x1b\x7f\x1f ~\xff", "little"))
        self.assertEqual(masks, ("ok", (0x8000000000000080, 0x0000008000800000, 0x0000000000800000,
                                        0x0000000080000000)))
        self.assertEqual(split_everywhere(data), [])

    def test_swar_overlong_nul(self):
        data = b"abcdef\xc0\x80gh"
        self.assertEqual(attempt(swar.find_controls, data), ("ok", [(6, 7, "invalid"), (7, 8, "invalid")]))
        want = "abcdef\ufffd\ufffdgh"
        self.assertEqual(sanitize.sanitize(data), want)
        self.assertEqual(attempt(swar.swar_sanitize, data), ("ok", want))
        for overlong in (b"\xc0\x80", b"\xc1\xbf", b"\xe0\x80\x80", b"\xe0\x9f\xbf", b"\xf0\x80\x80\x80",
                         b"\xf0\x8f\xbf\xbf"):
            padded = b"01234567" + overlong + b"89"
            want, got = both(padded)
            self.assertEqual(got, ("ok", want))
            self.assertNotIn(mark("^@"), want)
            self.assertEqual(split_everywhere(padded), [])

    def test_swar_raw_c1_marked(self):
        data = b"abcdefg\xc2\x85hij"
        self.assertEqual(attempt(swar.find_controls, data), ("ok", [(7, 9, "c1")]))
        want = "abcdefg" + mark("C1 85") + "hij"
        self.assertEqual(sanitize.sanitize(data), want)
        self.assertEqual(attempt(swar.swar_sanitize, data), ("ok", want))
        # A raw 0x85 is not UTF-8: U+FFFD, as the reference decodes it, never the C1 marker.
        self.assertEqual(attempt(swar.swar_sanitize, b"abcdefg\x85hij"), ("ok", "abcdefg\ufffdhij"))
        for code in range(0x80, 0xA0):
            encoded = b"01234567" + chr(code).encode("utf-8") + b"after"
            want, got = both(encoded)
            self.assertEqual(got, ("ok", want), hex(code))
            if code not in (0x90, 0x98, 0x9B, 0x9D, 0x9E, 0x9F):
                self.assertIn(mark(f"C1 {code:02X}"), want)
        self.assertEqual(split_everywhere(data), [])

    def test_swar_osc_hidden(self):
        data = (b"before\x1b]0;secret title\x07after\x1b]52;c;c2VjcmV0\x1b\\mid"
                b"\xc2\x9d8;;http://hidden.invalid\xc2\x9cend")
        want = sanitize.sanitize(data)
        self.assertEqual(want, "before" + mark("OSC 0") + "after" + mark("OSC 52") + "mid" + mark("OSC 8") + "end")
        for secret in ("secret", "title", "c2VjcmV0", "hidden"):
            self.assertNotIn(secret, want)
        self.assertEqual(attempt(swar.swar_sanitize, data), ("ok", want))
        self.assertEqual(split_everywhere(data), [])

    def test_swar_diff_20000_seeded_streams(self):
        rng = random.Random(0x5A4B)
        mismatches = []
        one_byte = 0
        for index in range(STREAMS):
            parts = [rng.choice(PIECES) for _ in range(rng.randint(0, 7))]
            if index % 10 == 0:
                parts.append(rng.randbytes(rng.randint(1, 12)))
            data = b"".join(parts)
            if index % 4 == 0:
                sizes = [1] * len(data)
                one_byte += 1
            else:
                sizes, left = [], len(data)
                while left > 0:
                    size = rng.randint(1, 13)
                    sizes.append(size)
                    left -= size
            want, got = both(data, sizes)
            if got != ("ok", want):
                mismatches.append((index, data, sizes))
                if len(mismatches) >= 5:
                    break
        self.assertEqual(mismatches, [])
        self.assertEqual(one_byte, STREAMS // 4)

    def test_no_network_calls_or_listeners(self):
        for path in NEW_MODULES:
            tree = ast.parse(path.read_text(encoding="ascii"))
            names = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names |= {alias.name.split(".")[0] for alias in node.names}
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names.add(node.module.split(".")[0])
            self.assertEqual(names & NETWORK_MODULES, set(), path.name)
        if _audit not in _HOOKED:
            sys.addaudithook(_audit)
            _HOOKED.append(_audit)
        from recursion_core import _native
        from recursion_core.plugin_host import ring_lease as rl

        with _AUDIT_LOCK:
            _AUDIT["events"].clear()
        _AUDIT["on"] = True
        try:
            # The hook sees an event of this kind: raised by hand, nothing touches a network.
            sys.audit("socket.connect", None, ("192.0.2.1", 9))
            with _AUDIT_LOCK:
                control = list(_AUDIT["events"])
                _AUDIT["events"].clear()
            rng = random.Random(3)
            for _ in range(200):
                data = b"".join(rng.choice(PIECES) for _ in range(6))
                swar.swar_sanitize(data)
                swar.find_controls(data)
            ring = rl.LeasedRing(bytearray(rl.leased_bytes(32, 4)), epoch=1, cap=32, slots=4, create=True)
            for _ in range(20):
                ring.put(b"frame")
                lease = ring.lease()
                ring.release(lease)
            ring.close()
            _native.probe()
        finally:
            _AUDIT["on"] = False
        with _AUDIT_LOCK:
            events = list(_AUDIT["events"])
        self.assertEqual(control, ["socket.connect"])
        # No socket was made, bound (a listener), connected or resolved, and no URL was opened.
        self.assertEqual(events, [])


_HOOKED: list = []


if __name__ == "__main__":
    unittest.main()
