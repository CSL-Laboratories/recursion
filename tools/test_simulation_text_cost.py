"""Regression and allocation checks for comment and memory status parsing."""
import sys
import tracemalloc
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
try:
    import agent_protocol_sim as sim
    import host_measure as host
finally:
    sys.path.pop(0)


def peak_bytes(fn, *args):
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        start = tracemalloc.get_traced_memory()[0]
        fn(*args)
        return tracemalloc.get_traced_memory()[1] - start
    finally:
        if not tracing:
            tracemalloc.stop()


class ParsingTests(unittest.TestCase):
    def test_header(self):
        class Body(str):
            def split(self, sep, count):
                return ["Agent (a, for b):", "more"]

        for body in ("", "note\nAgent (a):", "Agent (a\nb):"):
            self.assertIsNone(sim.agent_header(body))
        self.assertEqual(sim.agent_header("Agent ( a, for b ):\r\nmore"), ("a", "b"))
        self.assertEqual(sim.agent_header("Agent (a):"), ("a", ""))
        self.assertEqual(sim.agent_header(Body("note")), ("a", "b"))
        with self.assertRaises(AttributeError):
            sim.agent_header(None)

    def test_header_peak(self):
        body = "Agent (runner):\n" + "test output\n" * 5000
        self.assertLess(peak_bytes(sim.agent_header, body), len(body) // 2)

    def test_history(self):
        issue = "CSL-%d" % 0
        line = "  HOLD " + issue + "  "

        class Body(str):
            def split(self, sep, count=-1):
                return [line]

        first = "2026-01-01T00:00:00Z"
        later = "2026-01-01T00:01:00Z"
        comments = [dict(id=str(i), issue=issue, created_at=first, body=body)
                    for i, body in enumerate(("notes", line, Body("notes"), "HOLD\t" + issue, line))]
        comments[0]["edits"] = [dict(at=later, body=line + "\n" + line)]
        comments[1]["edits"] = [dict(at=later, body="notes")]
        comments[4].update(deleted=True, deleted_at=later)
        run = sim.Evaluation(dict(now=later, issues=[dict(id=issue, status="Todo")], comments=comments))
        self.assertEqual(run.held_at(issue, sim.parse_ts(first, "start")),
                         ["HOLD by comment 1", "HOLD by comment 2", "HOLD by comment 4"])
        self.assertEqual(run.held_at(issue, run.now), ["HOLD by comment 0", "HOLD by comment 2"])

    def test_holds_peak(self):
        run = sim.Evaluation(dict(now="2026-01-01T00:00:00Z", issues=[], comments=[]))
        run.issues["item"] = {"blocked_by": []}
        body = "report line\n" * 2000
        revision = sim.Revision(run.now, body)
        run.comments.append(sim.Comment("1", "item", run.now, [revision], False, approved_by="a"))
        self.assertLess(peak_bytes(run.held_at, "item", run.now), len(body) // 2)

    def test_status(self):
        class Status(str):
            def splitlines(self):
                return ["VmRSS: -2 kB", "VmHWM: +3 kB"]

        self.assertEqual(host.parse_status(Status("")), (-2, 3))
        for sep in list("\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029") + ["\r\n"]:
            raw = sep.join(["VmRSS: 2 kB", "VmHWM:\t8 kB", "VmRSS: 3 kB",
                            "VmRSS: x kB", "XVmRSS: 9 kB", "VmHWM: 7 MB"])
            self.assertEqual(host.parse_status(raw), (3, 8))
        with self.assertRaisesRegex(ValueError, "^status lacks valid kB lines: VmRSS, VmHWM$"):
            host.parse_status("Name: VmRSS: 2 kB\nVmHWM: 2 kB more")
        with self.assertRaisesRegex(ValueError, "lines: VmHWM$"):
            host.parse_status("VmRSS: 0 kB")

    def test_status_peak(self):
        raw = "Name:\tpython\n" * 1000 + "VmRSS: 7 kB\nVmHWM: 8 kB"
        self.assertLess(peak_bytes(host.parse_status, raw), len(raw) // 2)

    def test_concurrent_parsing(self):
        def parse(i):
            raw = f"VmHWM: {i + 1} kB\nVmRSS: {i} kB"
            return sim.agent_header(f"Agent ({i}):\n{raw}"), host.parse_status(raw)

        with ThreadPoolExecutor(4) as pool:
            self.assertEqual(list(pool.map(parse, range(64))), [((str(i), ""), (i, i + 1)) for i in range(64)])


if __name__ == "__main__":
    unittest.main()
