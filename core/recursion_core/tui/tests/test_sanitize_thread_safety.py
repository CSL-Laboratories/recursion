"""Regression tests for OutputSanitizer thread-safety (3.14t -X gil=0) and Unicode 15.0.0 floor parity."""

from __future__ import annotations

import hashlib
import threading
import unittest

from recursion_core.tui import sanitize as s

ESC = "\x1b"
VECTORS = (
    ("osc52_bel", f"a{ESC}]52;c;cm0gLXJm\x07b"),
    ("osc52_st", f"a{ESC}]52;c;cm0gLXJm{ESC}\\b"),
    ("osc52_c1", "a\x9d52;c;cm0gLXJm\x9cb"),
    ("osc8_link", f"a{ESC}]8;;https://example.invalid\x07click{ESC}]8;;\x07b"),
    ("osc0_title", f"a{ESC}]0;pwned\x07b"),
    ("csi_sgr_conceal", f"a{ESC}[8msecret{ESC}[0mb"),
    ("c1_csi", "a\x9b31mred\x9b0mb"),
    ("cursor_up", f"a{ESC}[2Aoverwrite"),
    ("dcs", f"a{ESC}P+q544e{ESC}\\b"),
    ("apc", f"a{ESC}_Ga=T;data{ESC}\\b"),
    ("ris", f"a{ESC}cb"),
    ("cr_overwrite", "safe\roverwrite"),
    ("rlo_bidi", "a\u202eb"),
    ("zwsp", "a\u200bb"),
    ("tag_char", "a\U000e0041b"),
    ("lone_surrogate", "a\ud800b"),
    ("invalid_utf8", b"a\xff\xfe\x80b"),
    ("overlong_osc", f"a{ESC}]52;c;" + "A" * (s.MAX_SEQ + 32) + "\nb"),
    ("unterminated_osc", f"a{ESC}]0;never"),
    ("nested_esc", f"a{ESC}[1{ESC}]0;x\x07b"),
    ("line_para_sep", "a\u2028b\u2029c"),
    ("hangul_var_sel", "a\u115f\u1160\u3164\uffa0\ufe0f\U000e0100b"),
)
PINNED_MARKED_COUNT = 965359
PINNED_MARKED_SHA256 = "c3c10354c04ff41d561f33f43334e1fabb3ec598e7688cbab8bf00e8169cf73d"


class OutputSanitizerConcurrencyAndParityTest(unittest.TestCase):
    def test_22_escape_vectors_are_inert(self) -> None:
        for name, raw in VECTORS:
            with self.subTest(vector=name):
                out = s.sanitize(raw)
                leaked = [ch for ch in out if ch != "\n" and s._marked(ch)]
                self.assertEqual(leaked, [])

    def test_eight_threads_sharing_one_instance_zero_garble(self) -> None:
        chunks = [
            f"ok-line-{i} {ESC}[31mred{ESC}[0m {ESC}]52;c;Zm9v\x07 "
            f"{ESC}]8;;https://example.invalid\x07lk{ESC}]8;;\x07 \u202eend"
            for i in range(16)
        ]
        expected = [s.sanitize(c) for c in chunks]
        san = s.OutputSanitizer()
        barrier = threading.Barrier(8)
        wrong = [0] * 8
        leaks = [0] * 8

        def worker(tid: int) -> None:
            barrier.wait()
            w = lk = 0
            for r in range(2000):
                idx = (tid * 2 + r) % len(chunks)
                got = san.feed(chunks[idx])
                if got != expected[idx]:
                    w += 1
                if any(ch != "\n" and s._marked(ch) for ch in got):
                    lk += 1
            wrong[tid] = w
            leaks[tid] = lk

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(wrong), 0)
        self.assertEqual(sum(leaks), 0)

    def test_truncated_utf8_flush_does_not_deadlock(self) -> None:
        san = s.OutputSanitizer()
        self.assertEqual(san.feed(b"ok\xe2\x82") + san.flush(), "ok\ufffd")

    def test_unicode_15_0_floor_parity_across_all_code_points(self) -> None:
        marked = [cp for cp in range(0x110000) if s._marked(chr(cp))]
        digest = hashlib.sha256(",".join(map(str, marked)).encode("ascii")).hexdigest()
        self.assertEqual(s.UNIDATA_FLOOR, "15.0.0")
        self.assertEqual(len(marked), PINNED_MARKED_COUNT)
        self.assertEqual(digest, PINNED_MARKED_SHA256)
        for cp in (0x0897, 0x1C89, 0x2EE5D):
            self.assertTrue(s._marked(chr(cp)), f"U+{cp:04X}")


if __name__ == "__main__":
    unittest.main()
