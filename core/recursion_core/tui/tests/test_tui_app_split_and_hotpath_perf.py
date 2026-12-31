"""TUI app parity across input, output, transcript paging and both frame modes."""

from __future__ import annotations

import hashlib
import json
import random
import tracemalloc
import unittest

from recursion_core.tui import Loop, TuiApp, app, events, view
from recursion_core.tui.keymap import Keymap
from recursion_core.tui.keys import Paste
from recursion_core.tui.sanitize import field, wrap


class ReplayAPI:
    def __init__(self):
        self.calls = []
        self.runs = [{"run_id": f"r{i}", "engine": "local", "tenant": "a\u754c",
                      "state": "stop_pending" if i % 3 == 2 else "running"} for i in range(8)]

    def call(self, method, params):
        self.calls.append((method, params))
        if method == "run.list":
            return {"code": "ok", "runs": self.runs}
        if method == "run.status":
            return {"code": "ok", "run": next(r for r in self.runs if r["run_id"] == params["run_id"])}
        if method == "run.stop":
            return {"code": "pending", "run_id": params["run_id"], "reason": "busy"}
        if method == "session.list":
            return {"code": "ok", "sessions": [{"session_id": "one", "state": "live"}]}
        if method == "events.read":
            cursor = params["cursor"]
            end = cursor["seq"] + 12
            lines = [{"seq": i, "event_type": "output", "trust": "untrusted",
                      "text": f"step {i}\t" + "a\u0301\u754c " * (i % 9)} for i in range(cursor["seq"] + 1, end + 1)]
            return {"code": "ok", "cursor": {**cursor, "seq": end}, "projection": "transcript",
                    "lines": lines, "more": False, "epoch_advanced": False}
        return {"code": "refused", "detail": method}


def replay(module, seed, hz, steps=192):
    rng = random.Random(seed)
    api = ReplayAPI()
    now = 0
    client = module.TuiApp(api, clock=lambda: now, output_lines=19, frame_hz=hz)
    client.open()
    client.attach("r0")
    chunks = ("line\n", "\x1b[31", "mred\x1b[0m\n", b"\xe7\x95", b"\x8c\n", "\x1b]52;abc",
              "\x07\n", "\u202ex\u0301\n", "z" * 110, "\r", "\n\n", "a\nb\nc\n", 42)
    keys = ("j", "k", "s", "y", "ctrl+x", "?", "esc", "esc", "tab", "tab", "g", "G", "n", "N",
            "home", "end", "pageup", "pagedown", "enter", "/", ":", "left", "backspace", Paste("x\n\x1b[2J"))
    seq = 0
    for step in range(steps):
        now += rng.choice((0, 0.125, 0.5))
        action = rng.randrange(12)
        if action < 4:
            client.on_event({"run_id": rng.choice(("r0", "r0", "r1")), "text": rng.choice(chunks)})
        elif action < 8:
            client.press(rng.choice(keys), burst=rng.randrange(5) == 0)
        elif action < 10:
            client.resize(rng.choice((1, 2, 3, 13, 42, 80, 119)), rng.choice((1, 2, 5, 16, 30, 44)))
        elif action == 10:
            client.command(rng.choice(("sessions", "transcript one", "status r0", "conditions", "list")))
        else:
            client.on_answer("run.list", {}, {"code": "ok", "runs": api.runs[:rng.randrange(9)],
                                              "stale": rng.choice((False, True))})
        if step == steps - 1:
            client.close()
        frame = client.frame()
        inline = client.live_rows()
        ansi = view.to_ansi(frame, True, width=client.width, height=client.height)
        delta, skipped = client.log.since(seq)
        seq = client.log.last_seq
        record = (frame, inline, ansi, events.to_jsonl(delta), skipped, api.calls, client.mode, client.line,
                  client.cursor, client.scroll, client.selected, client.attached, client.keymap.pending)
        yield json.dumps(record, ensure_ascii=False, sort_keys=True).encode("utf-8") + b"\n"
        api.calls.clear()


class AppParityTests(unittest.TestCase):
    def test_randomized_frames_and_event_bytes(self):
        # Recorded with app.py at 3616722626934abcd8304f0326c6b804fc42f7dc.
        # Keep this runnable in a source archive without Git or a remote branch.
        expected = {
            17: "23f529ffc4a680a56dc4f336ca4563832fab1e7f100cede72886d0953ad01214",
            741: "b7322c0d28631a822e14208c2bbcced10dcd805934b1df500a8be6f0460b7dcf",
        }
        for seed, digest in expected.items():
            result = hashlib.sha256()
            for step, (normal, indexed) in enumerate(zip(replay(app, seed, 0), replay(app, seed, 120), strict=True)):
                self.assertEqual(normal, indexed, (seed, step))
                result.update(normal)
            self.assertEqual(result.hexdigest(), digest, seed)

    def test_type_exports(self):
        for cls in (Loop, TuiApp, app._Output):
            self.assertEqual(cls.__module__, app.__name__)
            self.assertIs(getattr(app, cls.__name__), cls)

    def test_warm_scroll_allocates_less_than_one_history_copy(self):
        out = app._Output(32768, "r0")
        out.extend([str(i) for i in range(32768)])
        out.total_rows(80)
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            before = tracemalloc.get_traced_memory()[0]
            count = out.total_rows(80)
            window = out.tail(10, 80, 1000)
            peak = tracemalloc.get_traced_memory()[1] - before
        finally:
            if not tracing:
                tracemalloc.stop()
        self.assertEqual(count, 32768)
        self.assertEqual(window, [str(i) for i in range(31758, 31768)])
        self.assertLess(peak, 65536)

    def test_scroll_window_against_full_rewrap(self):
        rng = random.Random(32)
        out = app._Output(17, "r0")
        for _ in range(120):
            out.feed(rng.choice(("\n", "a\nb\n", "\u754c\u0301", " " * 30, "end\npartial", b"\x1b[0m")))
            width = rng.choice((1, 2, 11, 17))
            rows = [row for line in out.source() for row in wrap(line, width)]
            counts = out.counts(width)
            counts.clear()
            self.assertEqual(out.total_rows(width), len(rows))
            for offset in (0, 1, len(rows) // 2, len(rows), len(rows) + 1):
                end = max(0, len(rows) - offset)
                self.assertEqual(out.tail(7, width, offset), rows[max(0, end - 7):end])

    def test_focus_tracks_pane_and_run_with_inert_text(self):
        client = TuiApp(None, clock=lambda: 0)
        for name in ("one", "two\n", "\x1b]0;title\x07", "one"):
            client.selected = name
            for key, focus in (("tab", "output run=None"), ("esc", "runs run=" + field(name))):
                client.press(key)
                client.on_event({"run_id": "r0", "text": "one\ntwo\n"})
                self.assertEqual(client.log.latest("output").focus, focus)

    def test_hints_and_help_follow_shared_rebindings(self):
        km = Keymap.default()
        client = TuiApp(None, clock=lambda: 0, keymap=km)
        self.assertIn("j/k select", client.prompt())
        self.assertIsNone(km.unbind("runs", "j"))
        self.assertIsNone(km.bind("runs", "z", "runs.next"))
        self.assertIn("z/k select", client.prompt())
        client.press("?")
        self.assertTrue(any(line.startswith("  Down, z:") for line in client.help_lines))
        client.press("esc")
        self.assertIsNone(km.unbind("runs", "z"))
        self.assertIn("Down/k select", client.prompt())


if __name__ == "__main__":
    unittest.main()
