"""Contracts for bridged answer history and the two workspace fence parsers."""

import json
import random
import re
import shutil
import subprocess
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from recursion_core.gui.surface_ir import MAX_WIRE_BYTES
from recursion_core.gui.tests.test_workspace_live import FakeDaemon
from recursion_core.gui.workspace_bridge import MAX_ANSWER_KEPT, WorkspaceBridge
from recursion_core.gui.workspace_render import RENDER_JS
from recursion_core.gui.workspace_widgets import MAX_DOCS, extract_documents


PARTIAL = "PARTIAL first line"
COMPLETE = "COMPLETE ANSWER"


class AnswerHistoryTests(unittest.TestCase):
    def setUp(self):
        self.daemon = FakeDaemon()
        self.client = SimpleNamespace(control=self.daemon.call)
        self.bridge = WorkspaceBridge(self.client)
        started = self.bridge.session_start({"engine": "codex", "prompt": "First question"})
        self.session = {"session_id": started["session"]["session_id"]}
        self.run_id = started["run_id"]
        self.run = self.daemon.runs[self.run_id]
        self.run["output"] = {"lines": [json.dumps({"type": "text", "text": PARTIAL})]}

    def poll(self):
        return self.bridge.run_status({"run_id": self.run_id})

    def history(self):
        return self.bridge.session_status(self.session)["session"]

    def check_final_answer(self, state="ended"):
        self.daemon.finish(self.run_id, COMPLETE)
        self.run["state"] = state
        status = self.poll()
        self.assertEqual(status["state"], state)
        self.assertEqual((status["live"], status["text"]), (False, COMPLETE))
        session = self.history()
        self.assertEqual(session["state"], "idle")
        self.assertEqual(session["turns"][0]["answer"], COMPLETE)
        turn = self.bridge.session_turn({**self.session, "engine": "codex", "prompt": "Next question"})
        prompt = self.daemon.prompts[turn["run_id"]]
        self.assertIn("Assistant: " + COMPLETE + "\n\nUser (this turn): Next question", prompt)
        self.assertNotIn(PARTIAL, prompt)

    def test_unknown_with_result_immediately_keeps_full_context(self):
        self.assertTrue(self.poll()["live"])
        self.check_final_answer("unknown")

    def test_publish_failure_keeps_stream_without_waiting(self):
        self.run.update(state="ended", detail="result_publish_failed")
        self.assertFalse(self.poll()["live"])
        self.assertEqual(self.history()["state"], "idle")
        self.assertEqual(self.history()["turns"][0]["answer"], PARTIAL)

    def test_observed_publish_failure_ends_an_existing_wait(self):
        self.run.update(state="ended", observed={"state": "terminated"})
        self.assertTrue(self.poll()["live"])
        self.run.pop("output")
        self.run["observed"] = {"state": "terminated", "detail": "result_publish_failed"}
        self.bridge.runs()
        self.assertEqual(self.history()["state"], "idle")
        self.assertFalse(self.poll()["live"])
        self.assertEqual(self.history()["turns"][0]["answer"], PARTIAL)

    def test_unknown_with_lost_reboot_observation_is_terminal(self):
        self.run.update(state="unknown", observed={"state": "lost_reboot"})
        self.assertFalse(self.poll()["live"])
        self.assertEqual(self.history()["turns"][0]["answer"], PARTIAL)

    def check_missing_result(self, state):
        self.run["state"] = state
        for _ in range(3):
            self.bridge.runs()
            self.assertTrue(self.poll()["live"])
            self.assertEqual(self.history()["state"], "live")
            self.assertIsNone(self.history()["turns"][0]["answer"])
        for _ in range(2):
            self.assertFalse(self.poll()["live"])
            self.bridge.runs()
            self.assertEqual(self.history()["state"], "idle")
            self.assertEqual(self.history()["turns"][0]["answer"], PARTIAL)

    def test_ended_without_result_expires_and_late_result_replaces_stream(self):
        self.check_missing_result("ended")
        self.check_final_answer()

    def test_unconfirmed_start_without_run_gets_three_exit_retries(self):
        def control(method, params):
            reply = self.daemon.call(method, params)
            if method == "run.start":
                return {"code": "start_unconfirmed", "run_id": reply["run_id"]}
            return reply

        self.client.control = control
        started = self.bridge.run_start({"engine": "codex", "prompt": "Try"})
        run_id = started["run_id"]
        self.daemon.runs[run_id]["state"] = "ended"
        polls = [self.bridge.run_status({"run_id": run_id})["live"] for _ in range(4)]
        self.assertEqual(polls, [True, True, True, False])

    def test_unknown_without_result_expires(self):
        self.check_missing_result("unknown")

    def test_running_resets_wait_but_switching_between_exit_and_unknown_does_not(self):
        for state in ("unknown", "unknown", "running", "ended", "unknown", "ended"):
            self.run["state"] = state
            self.assertTrue(self.poll()["live"])
        self.assertFalse(self.poll()["live"])
        self.assertEqual(self.history()["turns"][0]["answer"], PARTIAL)

    def test_listing_exit_before_status_keeps_session_live_until_result(self):
        public_fields = set(self.bridge.lineage()[0])
        self.run["state"] = "ended"
        self.bridge.runs()
        self.assertEqual(set(self.bridge.lineage()[0]), public_fields)
        self.assertEqual(self.history()["turns"][0]["state"], "ended")
        self.assertEqual(self.history()["state"], "live")
        self.assertTrue(self.poll()["live"])
        self.daemon.finish(self.run_id, COMPLETE)
        self.assertFalse(self.poll()["live"])
        self.bridge.runs()
        self.assertEqual(self.history()["state"], "idle")
        self.assertEqual(self.history()["turns"][0]["answer"], COMPLETE)

    def test_unknown_blip_and_exit_before_result_keep_polling(self):
        for state in ("running", "unknown", "running", "ended"):
            with self.subTest(state=state):
                self.run["state"] = state
                self.run["output"]["complete"] = state == "ended"
                status = self.poll()
                self.assertEqual((status["state"], status["text"]), (state, PARTIAL))
                self.assertTrue(status["live"])
                session = self.history()
                self.assertEqual(session["state"], "live")
                self.assertIsNone(session["turns"][0]["answer"])
        self.check_final_answer()

    def test_later_result_replaces_even_a_longer_stored_answer(self):
        self.daemon.finish(self.run_id, PARTIAL)
        self.assertFalse(self.poll()["live"])
        self.assertEqual(self.history()["turns"][0]["answer"], PARTIAL)
        self.check_final_answer()

    def test_unreadable_result_preserves_complete_answer(self):
        public_fields = set(self.history()["turns"][0])
        self.daemon.finish(self.run_id, COMPLETE)
        self.poll()
        self.daemon.results.pop(self.run_id)
        self.assertEqual(self.poll()["text"], PARTIAL)
        turn = self.history()["turns"][0]
        self.assertEqual(set(turn), public_fields)
        self.assertEqual(turn["answer"], COMPLETE)

    def test_stale_poll_finishes_after_complete_answer(self):
        captured, release = threading.Event(), threading.Event()
        self.run["state"] = "ended"

        def control(method, params):
            reply = self.daemon.call(method, params)
            if method == "run.status" and "result" not in reply["run"]:
                captured.set()
                self.assertTrue(release.wait(5))
            return reply

        self.client.control = control
        with ThreadPoolExecutor(max_workers=1) as pool:
            stale = pool.submit(self.poll)
            try:
                self.assertTrue(captured.wait(5))
                self.daemon.finish(self.run_id, COMPLETE)
                self.poll()
                self.assertEqual(self.history()["turns"][0]["answer"], COMPLETE)
            finally:
                release.set()
            self.assertEqual(stale.result(timeout=5)["text"], PARTIAL)
        self.assertEqual(self.history()["turns"][0]["answer"], COMPLETE)

    def test_stream_fallback_for_empty_result_can_still_refresh(self):
        self.run.update(state="ended", result={"text": ""})
        self.poll()
        self.assertEqual(self.history()["turns"][0]["answer"], PARTIAL)
        self.run["output"]["lines"].append(json.dumps({"type": "text", "text": "more"}))
        self.poll()
        self.assertEqual(self.history()["turns"][0]["answer"], PARTIAL + "\n\nmore")

    def test_stopped_stream_and_bounded_result_refresh(self):
        self.run["state"] = "stopped"
        self.assertFalse(self.poll()["live"])
        self.assertEqual(self.history()["turns"][0]["answer"], PARTIAL)
        self.daemon.finish(self.run_id, "x" * (MAX_ANSWER_KEPT + 1))
        self.poll()
        self.assertEqual(self.history()["turns"][0]["answer"], "x" * MAX_ANSWER_KEPT)


# Keep the former substitution as an independent oracle for small inputs only.
_OLD_FENCE = re.compile(r"```[ \t]*(s1|s1\.widgets)[ \t]*\r?\n(.*?)\r?\n[ \t]*```", re.DOTALL)


def old_extract(text):
    if type(text) is not str or "```" not in text:
        return (text if type(text) is str else ""), []
    docs = []

    def take(match):
        body = match.group(2)
        if len(docs) < MAX_DOCS and len(body) <= MAX_WIRE_BYTES:
            docs.append(body)
            return ""
        return match.group(0)

    return _OLD_FENCE.sub(take, text).strip("\r\n"), docs


class WidgetFenceTests(unittest.TestCase):
    def test_exact_extraction_boundaries(self):
        block = "```s1\n{}\n```"
        for text in (
            None, b"```", "", "\nplain\r\n", "\n```\r\n", "```s1\n```", "```s1\n\n```",
            "left``` \ts1.widgets \r\n a \r\r\n \t```  right",
            "```s1\ninner" + block, "```s1\n" + block, block + "```s1\nunclosed",
            block * (MAX_DOCS + 2), "```s1\n" + "x" * MAX_WIRE_BYTES + "\n```",
            "```s1\n" + "x" * (MAX_WIRE_BYTES + 1) + "\n```" + block,
        ):
            self.assertEqual(extract_documents(text), old_extract(text))

    def test_seeded_parity(self):
        rng = random.Random(428)
        tokens = (
            "", "\r", "\n", "\r\n", "\n\n", " ", " \t", "\t", "`", "``", "```", "````",
            "s1", "s1.widgets", "```s1\n", "``` \ts1.widgets\t\r\n", "x```s1\n",
            "\n```", "\r\n \t```  ", "```s1\n\n```", "```s1\n{}\n```", "```s1.bad\n",
            "```python\n", "{}", '{"k":"v"}', "plain text", "\x00", "\u03bb", "\U0001f680",
        )
        for index in range(12000):
            text = "".join(rng.choices(tokens, k=rng.randrange(1, 45)))
            self.assertEqual(extract_documents(text), old_extract(text), (index, text))

    def test_repeated_unclosed_openers(self):
        text = ("x```s1\n" * 10000)[:65536]
        start = time.perf_counter()
        got = extract_documents(text)
        elapsed = time.perf_counter() - start
        self.assertEqual(got, (text.strip("\r\n"), []))
        self.assertLess(elapsed, 0.1)


class RenderFenceTests(unittest.TestCase):
    def test_split_blocks_trims_before_matching(self):
        split = RENDER_JS.split("function splitBlocks(text) {", 1)[1].split("\n}", 1)[0]
        self.assertIn(r"const fence = /^\s*```\s*([\w.+-]*)$/.exec(lines[i].trimEnd());", split)

    @unittest.skipUnless(shutil.which("node"), "Node is unavailable")
    def test_shipped_split_blocks(self):
        script = RENDER_JS + r"""
import assert from "node:assert/strict";
for (const lang of ["", "js", "c++", "s1.widgets", "a_b-1", "diff"]) {
  for (const space of ["", " ", "\t  ", "\u00a0"]) {
    for (const eol of ["\n", "\r\n"]) {
      const open = space + "```" + space + lang + space;
      const close = space + "```" + space;
      const cr = eol.slice(0, -1);
      assert.deepEqual(splitBlocks(["before", open, "a", "b", close, "after"].join(eol)), [
        {kind: "text", body: "before" + cr},
        {kind: "code", lang, body: "a" + eol + "b" + cr},
        {kind: "text", body: "after"}
      ]);
    }
  }
}
assert.deepEqual(splitBlocks("```js\n```\n```\nunclosed"), [
  {kind: "code", lang: "js", body: ""}, {kind: "code", lang: "", body: "unclosed"}
]);
const hostile = "```" + " ".repeat(32000) + "!";
const times = [];
for (let i = 0; i < 7; i++) {
  const start = performance.now();
  const blocks = splitBlocks(hostile);
  times.push(performance.now() - start);
  assert.deepEqual(blocks, [{kind: "text", body: hostile}]);
  if (times.at(-1) > 100) break;
}
console.log(JSON.stringify(times));
"""
        proc = subprocess.run([shutil.which("node"), "--input-type=module", "-"], input=script,
                              capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        times = sorted(json.loads(proc.stdout))
        self.assertLess(times[len(times) // 2], 2, times)


if __name__ == "__main__":
    unittest.main()
