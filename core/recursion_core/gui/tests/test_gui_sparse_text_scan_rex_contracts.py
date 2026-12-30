"""Compare sparse S1 scans with the original per-character algorithms."""

import os
import random
import sys
import threading
import time
import unicodedata
import unittest
from concurrent.futures import ThreadPoolExecutor
from statistics import median
from unittest.mock import patch

from recursion_core.gui import _surface_project as project
from recursion_core.gui import surface_ir as ir
from recursion_core.gui.tests.test_surface_ir import sample


# Keep the original loops independent of the scanner and range lookup.
def reference_displayable(ch):
    if ch == " ":
        return True
    cp = ord(ch)
    if cp < 0x20 or 0x7F <= cp <= 0x9F:
        return False
    for lo, hi in ir._INVISIBLE:
        if lo <= cp <= hi:
            return False
    return unicodedata.ucd_3_2_0.category(ch) not in ir._REFUSED_CATEGORIES


def reference_escape(text, *, ascii_only=False):
    out = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif not reference_displayable(ch) or (ascii_only and ord(ch) > 0x7E):
            out.append(("\\u%04x" if ord(ch) <= 0xFFFF else "\\U%08x") % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def reference_guard(value, path="text", *, max_len=1024, allow_empty=False, chrome=False):
    if type(value) is not str:
        raise ir.AdmissionError(f"{path}: expected text")
    if not (0 if allow_empty else 1) <= len(value) <= max_len:
        raise ir.AdmissionError(f"{path}: text length outside 1..{max_len}")
    for ch in value:
        if not reference_displayable(ch):
            raise ir.AdmissionError(f"{path}: control, format, invisible or unassigned character")
    folded = unicodedata.ucd_3_2_0.normalize("NFKC", value).casefold()
    if ir._UNSAFE.search(folded):
        raise ir.AdmissionError(f"{path}: markup or script text")
    if value and not value.strip(" "):
        raise ir.AdmissionError(f"{path}: text with nothing visible")
    if chrome and ir._s0_words(folded):
        raise ir.AdmissionError(f"{path}: S0 host chrome word in an S1 slot")
    return value


def outcome(fn, *args, **kwargs):
    try:
        value = fn(*args, **kwargs)
    except Exception as exc:
        return type(exc), exc.args, str(exc), getattr(exc, "code", None)
    return type(value), value


_DENSE = ("\u4e2d" * 1000, "\u0416" * 1000, "\x00" * 1000)


def corpus():
    yield from _DENSE
    yield "".join(map(chr, range(0x4E00, 0x4E00 + 1000)))
    yield ("\u0416\\\x00\u4e2d\udfff\U0001d11e" * 160) + " end"
    yield from ("", " ", "   ", "id", " ~", "".join(map(chr, range(32, 127))),
                "a" * 1024, "b" * 1025, "c" * 1023 + "\n", "\\u0000", "\\U0001f600",
                "Cafe\u0301", "\u00e9", "\U0001d11e", "\U0001f600", "\ud800\udfff",
                "<tag>", "\uff1c", "javascript :", "JaVa\u017fcript:", "VBSCRIPT:",
                "on-click_1 = x", "nonclick=", "x onfocus=", "<\u200b", "Approved!",
                "TRUSTED-host", "air.gapped", "host_verified", "\uff33\uff10",
                "\uff21pproved", "unapproved", "confinedness")
    for phrase in ir.S0_PHRASES:
        yield phrase.upper()
        yield "(" + phrase.replace(" ", "---") + ")"
    for n in (1, 2, 3, 8, 31, 128, 1024):
        yield "\\" * n
        yield "a" + "\\" * n + "\x7f" + "\\" * n + "z"
    points = set(range(256))
    points.update((0x301, 0x378, 0x2028, 0x2029, 0xD7FF, 0xD800, 0xDFFF, 0xE000,
                   0xFFFE, 0xFFFF, 0x10000, 0x1D11E, 0x1F600, 0x10FFFF))
    for lo, hi in ir._INVISIBLE:
        points.update((lo - 1, lo, hi, hi + 1))
    for cp in sorted(points):
        ch = chr(cp)
        yield ch
        yield "abc" + ch + "xyz"
        yield ch + "x" * 40 + ch
    rng = random.Random(320)
    alphabet = "Aa_ 0z~" + "\\\x00\x1b\x7f\x85\xe9\u0301\u4e2d\u202e\ud800\U0001d11e"
    for i in range(1000):
        yield f"row{i} " + "x" * (i % 60) + "".join(rng.choices(alphabet, k=i % 9)) + " end"


def table():
    doc = sample()
    widget = doc["widgets"][0]
    doc["widgets"] = [widget]
    widget["columns"] = widget["columns"][:1]
    widget["sort_key"] = "mode"
    widget["rows"] = [
        {"id": f"r{i}", "provenance": "https://example.org/data",
         "cells": [f'Row {i} "A" ' + "Train service " * 10 + "caf\xe9\\\u4e2d"]}
        for i in range(64)
    ]
    return doc


class CustomText(str):
    def __iter__(self):
        return iter("x\\\n\xe9")


class Flag:
    def __init__(self, fail_at=None):
        self.calls = 0
        self.fail_at = fail_at

    def __bool__(self):
        self.calls += 1
        if self.calls == self.fail_at:
            raise ValueError("flag evaluated")
        return self.calls % 2 == 0


class SparseTextTests(unittest.TestCase):
    def test_differential(self):
        values = set(corpus())
        self.assertGreaterEqual(len(values), 1500)
        for text in sorted(values):
            with self.subTest(value=ascii(text)):
                for mode in (False, True):
                    expected = reference_escape(text, ascii_only=mode)
                    for fn in (ir.escape_text, project._fast_escape):
                        self.assertEqual(fn(text, ascii_only=mode), expected)
                    options = dict(chrome=mode, allow_empty=mode)
                    expected = outcome(reference_guard, text, "$.title", **options)
                    for fn in (ir.guard_text, project._guard_text_fast):
                        self.assertEqual(outcome(fn, text, "$.title", **options), expected)

    def test_only_exceptions_reach_profile(self):
        text = "a" * 500 + "\xe9\\\u4e2d" + "~" * 500
        with patch.object(ir, "displayable", wraps=ir.displayable) as check:
            ir.guard_text(text)
            ir.escape_text(text + "\x7f")
            with self.assertRaises(ir.AdmissionError):
                ir.guard_text("\x00" + text)
            self.assertEqual([c.args[0] for c in check.call_args_list],
                             ["\xe9", "\u4e2d", "\xe9", "\u4e2d", "\x7f", "\x00"])

    def test_nonstandard_inputs(self):
        for value in (CustomText("plain"), CustomText("\xe9"), None, 0, b"abc", ["x", "\\", "\xe9"]):
            for fn in (ir.guard_text, project._guard_text_fast):
                self.assertEqual(outcome(fn, value, "slot"), outcome(reference_guard, value, "slot"))
            self.assertEqual(outcome(ir.escape_text, value), outcome(reference_escape, value))
        # The projection's existing shortcut returns the original object for clean text.
        plain = CustomText("plain")
        self.assertIs(project._fast_escape(plain), plain)
        self.assertEqual(project._fast_escape(CustomText("\xe9")), reference_escape(CustomText("\xe9")))
        for key, value in (("max_len", None), ("max_len", 1.5), ("allow_empty", []), ("chrome", 1)):
            for text in ("", "approved", "\xe9"):
                options = {key: value}
                self.assertEqual(outcome(ir.guard_text, text, **options), outcome(reference_guard, text, **options))
        for text in ("", "\\", "a", "abc", "a\\\x00b\xe9", CustomText("plain")):
            for fail_at in (None, 1, 2):
                actual, ref = Flag(fail_at), Flag(fail_at)
                self.assertEqual(outcome(ir.escape_text, text, ascii_only=actual),
                                 outcome(reference_escape, text, ascii_only=ref))
                self.assertEqual(actual.calls, ref.calls)
        flag = Flag(1)
        self.assertEqual(project._fast_escape("clean", ascii_only=flag), "clean")
        self.assertEqual(flag.calls, 0)
        self.assertEqual(outcome(project._fast_escape, "a\\b", ascii_only=flag),
                         outcome(reference_escape, "a\\b", ascii_only=Flag(1)))

    def test_64_row_render(self):
        doc = table()
        with patch.object(ir, "escape_text", reference_escape), patch.object(ir, "guard_text", reference_guard):
            plain = [ir.render_plain(doc, ascii_only=mode) for mode in (False, True)]
            desktop = ir.render_desktop(doc)
        snapshot, digest = project.admit_document_with_digest(doc)
        self.assertEqual(digest, ir.document_digest(doc))
        self.assertEqual(snapshot, ir.admit_document(doc))
        for mode, expected in zip((False, True), plain):
            self.assertEqual(ir.render_plain(doc, ascii_only=mode), expected)
            self.assertEqual(project.render_plain_admitted(snapshot, ascii_only=mode), expected)
        self.assertEqual(ir.render_desktop(doc), desktop)
        self.assertEqual(project.render_desktop_admitted(snapshot), desktop)
        for bad in ("\u202e", "<", "\udfff"):
            doc["widgets"][0]["rows"][-1]["cells"][0] = bad
            with patch.object(ir, "guard_text", reference_guard):
                expected = outcome(ir.admit_document, doc)
            self.assertIs(expected[0], ir.AdmissionError)
            for fn in (ir.admit_document, project.admit_document_with_digest):
                self.assertEqual(outcome(fn, doc), expected)

    def test_concurrent_scans(self):
        gil_enabled = getattr(sys, "_is_gil_enabled", lambda: True)
        free_threaded = getattr(sys.flags, "gil", None) == 0 or not gil_enabled()
        if free_threaded:
            self.assertFalse(gil_enabled())
        barrier = threading.Barrier(8)

        def worker(i):
            text = f"worker {i} " + ("part\\\xe9" * 16)
            expected = [reference_escape(text, ascii_only=mode) for mode in (False, True)]
            bad = text + chr(i)
            rejected = outcome(reference_guard, bad)
            barrier.wait(timeout=20)
            for j in range(100):
                mode = bool((i + j) % 2)
                self.assertEqual(ir.escape_text(text, ascii_only=mode), expected[mode])
                self.assertEqual(project._fast_escape(text, ascii_only=mode), expected[mode])
                self.assertEqual(ir.guard_text(text), text)
                self.assertEqual(outcome(ir.guard_text, bad), rejected)

        with ThreadPoolExecutor(max_workers=barrier.parties) as pool:
            list(pool.map(worker, range(barrier.parties)))
        if free_threaded:
            self.assertFalse(gil_enabled())

    @unittest.skipUnless(os.environ.get("RECURSION_RUN_BENCH") == "1", "opt-in timing checks")
    def test_sparse_speed(self):
        clean = "Readable ASCII 123. " * 50
        mixed = ("Station " * 5 + "caf\xe9\\") * 22
        small = ("A", "OK", "Title", "a\\b", "caf\xe9", "\xe9", "\\", "x_12")

        def elapsed(fn, texts, number):
            samples = []
            for _ in range(5):
                start = time.perf_counter_ns()
                for _ in range(number):
                    for text in texts:
                        fn(text)
                samples.append(time.perf_counter_ns() - start)
            return median(samples) / number

        for text in _DENSE:
            with self.subTest(dense=ascii(text[0])):
                before = elapsed(reference_escape, (text,), 32)
                after = elapsed(ir.escape_text, (text,), 128)
                self.assertGreaterEqual(before / after, 1)

        for ref, scan in ((reference_escape, ir.escape_text), (reference_guard, ir.guard_text)):
            for texts, count, minimum in (((clean,), 32, 4), ((mixed,), 32, 4), (small, 500, 1)):
                with self.subTest(scan=scan.__name__, minimum=minimum, size=len(texts[0])):
                    self.assertGreaterEqual(elapsed(ref, texts, count) / elapsed(scan, texts, count), minimum)


if __name__ == "__main__":
    unittest.main()
