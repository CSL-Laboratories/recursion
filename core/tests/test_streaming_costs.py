"""Byte equivalence and work bounds for output, frames and plugin values."""

import io
import json
import sys
import timeit
import unittest
from pathlib import Path
from statistics import median
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core import plugin_host
from recursion_core.daemon import control_adapter as adapter
from recursion_core.tui import app, events
from recursion_core.tui.sanitize import wrap


def output(data, live):
    class Window(io.BytesIO):
        def read(self, n):
            return type(data)(super().read(n))

        def fileno(self):
            return 1

    state = SimpleNamespace(_state=Path("."))
    info = SimpleNamespace(fstat=lambda fd: SimpleNamespace(st_size=len(data)))
    with patch.object(adapter, "os", info), patch.object(adapter, "_open_regular", lambda path: Window(data)):
        return adapter.DaemonControl._output(state, "r", live)


def screen(text):
    ui = app.TuiApp(None, clock=lambda: 0, width=80, height=30)
    ui._answer_keyed = [("REFUSED", "answer", text)]
    return ui


def history():
    out = app._Output(2000, "r")
    out.extend(["x" * 50] * 2000)
    out.counts(78)
    return out


def record(text):
    return events.Event(1, 0, "output", "engine", "untrusted", "live", text, text, "output")


class StreamingTests(unittest.TestCase):
    def test_output_window(self):
        for data in (b"", b"\n", b"a\rb\r\n", b"ab\n" * 40 + b"\xff\n" * 40 + b"last",
                     b"x" * 65536 + b"\nhi\n", b"x\n" + b"y\n" * 32768):
            for live in (False, True):
                start = max(0, len(data) - adapter.OUTPUT_TAIL_BYTES)
                if start and data[start - 1] != 10:
                    start = data.find(b"\n", start)
                    start = len(data) if start < 0 else start + 1
                body = data[start:data.rfind(b"\n") + 1] if live else data[start:]
                lines = [line.decode("utf-8", "replace") for line in body.splitlines()]
                want = dict(bytes=len(data), lines=lines[-adapter.OUTPUT_TAIL_LINES:], complete=not live)
                self.assertEqual(json.dumps(output(data, live)).encode(), json.dumps(want).encode())

    def test_only_returned_lines_are_decoded(self):
        decoded = []

        class Data(bytes):
            def splitlines(self):
                return [Data(line) for line in super().splitlines()]

            def decode(self, *args):
                decoded.append(self)
                return super().decode(*args)

        output(Data(b"old\n" * 500 + b"new\n"), False)
        self.assertEqual(len(decoded), adapter.OUTPUT_TAIL_LINES)
        self.assertEqual(decoded[-1], b"new")

    def test_exact_plugin_types(self):
        class Number(int):
            pass

        value = [{"x": [None, False, 1, 2.5, "hi"]}]
        before = json.dumps(value).encode()
        with patch.object(plugin_host, "any", wraps=any, create=True) as scan:
            self.assertIsNone(plugin_host._check_json(value))
            scan.assert_not_called()
        self.assertEqual(json.dumps(value).encode(), before)
        for bad in (Number(1), {1: "x"}, (), b"x", [set()]):
            with self.assertRaisesRegex(TypeError, "^expected a JSON value$"):
                plugin_host._check_json({"value": bad})

    def test_follow_and_scroll(self):
        out = app._Output(4, "r")
        for chunk in ("one\n\nabc\n", "e\u0301\u754c" * 12, "\nlast\nmore\n"):
            out.feed(chunk)
            for width in (0, 1, 5, 78):
                rows = [row for line in out.source() for row in wrap(line, width)]
                out.counts(width)
                for count in (0, 1, 3, 100):
                    for offset in (0, 1, len(rows) + 1):
                        end = max(0, len(rows) - offset)
                        self.assertEqual(out.tail(count, width, offset), rows[max(0, end - count):end])
        ui = screen("short")
        ui.attached = "r"
        ui.outputs["r"] = out = history()
        with patch.object(out, "counts", wraps=out.counts) as counts:
            ui.frame()
            counts.assert_not_called()

    def test_json_lines(self):
        items = [record(s) for s in ("", "\u754c", "\u2028\n\u2029", r"\u2028", "\U0001f603")]
        table = {0x2028: r"\u2028", 0x2029: r"\u2029"}
        want = "".join(json.dumps(e.as_dict(), ensure_ascii=False).translate(table) + "\n" for e in items)
        self.assertEqual(events.to_jsonl(iter(items)).encode(), want.encode())
        self.assertEqual(events.from_jsonl(want), items)

        counts = {"translate": 0, "replace": 0}

        class TrackedText(str):
            def translate(self, mapping):
                counts["translate"] += 1
                return TrackedText(super().translate(mapping))

            def replace(self, *args):
                counts["replace"] += 1
                return TrackedText(super().replace(*args))

        real_dumps = events.json.dumps
        with patch.object(events.json, "dumps", side_effect=lambda *a, **k: TrackedText(real_dumps(*a, **k))):
            single = events.to_jsonl([items[2]])
        self.assertEqual(single, json.dumps(items[2].as_dict(), ensure_ascii=False).translate(table) + "\n")
        self.assertEqual((counts["translate"], counts["replace"]), (0, 2))


def benchmark():
    data = b'{"x":1}\n' * 8192
    value = [{"n": i, "a": "hey", "b": False, "v": [None, 1.5]} for i in range(256)]
    out = history()
    items = [record("\u754c" * 1000)] * 100
    for name, call in (("output", lambda: output(data, True)),
                       ("values", lambda: plugin_host._check_json(value)),
                       ("follow", lambda: out.tail(20, 78)),
                       ("jsonl", lambda: events.to_jsonl(items))):
        call()
        print(name, round(median(timeit.repeat(call, number=3, repeat=7)) * 1e6 / 3, 2), "us")


if __name__ == "__main__":
    if sys.argv[1:] == ["--bench"]:
        benchmark()
    else:
        unittest.main()
