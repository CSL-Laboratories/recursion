"""The local model testing studio: sealed propositions, exact scores, grading and the loopback kernel."""
from __future__ import annotations

import ast
import itertools
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction as F
from pathlib import Path

from eval import REPO_ROOT
from eval.competition.receipt import canonical_json
from eval.studio import grader_bridge as bridge, local_kernel as kernel, propositions as props
from eval.studio.__main__ import DEMO_TASKS, demo_reply, main as studio_main
from eval.studio.propositions import Sample, SystemProposition

STUDIO = REPO_ROOT / "eval" / "studio"
GIL_OFF_AT_START = getattr(sys, "_is_gil_enabled", lambda: True)() is False


def proposition(**changes) -> SystemProposition:
    values = dict(proposition_id="p-1", claim="The model adds.", model_id="qwen3-8b", suite_sha256="ab" * 32,
                  task_ids=("a", "b"), attempts=4, k=2, threshold=F(1, 2))
    return SystemProposition(**{**values, **changes})


def samples(task_id: str, outcomes: str) -> list[Sample]:
    words = {"P": "pass", "F": "fail", "T": "timeout", "E": "error", "Q": "quarantined"}
    return [Sample(task_id, index, words[letter]) for index, letter in enumerate(outcomes) if letter != "-"]


class Refusals(unittest.TestCase):
    def refused(self, code: str, call, *args, **kwargs):
        with self.assertRaises((props.PropositionError, bridge.GraderError, kernel.KernelError)) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, str(caught.exception))
        return caught.exception

    def folder(self) -> Path:
        return Path(self.enterContext(tempfile.TemporaryDirectory(prefix="studio-")))


class PropositionTests(Refusals):
    def test_the_seal_covers_the_documented_bytes(self):
        import hashlib

        item = proposition()
        body = (b'{"attempts":4,"claim":"The model adds.","k":2,"metric":"pass_hat_k","model_id":"qwen3-8b",'
                b'"proposition_id":"p-1","schema":"csl-system-proposition/1","suite_sha256":"' + b"ab" * 32
                + b'","task_ids":["a","b"],"threshold":"1/2"}')
        self.assertEqual(canonical_json(item.body()), body)
        self.assertEqual(item.seal, hashlib.sha256(b"csl-system-proposition/1\x00" + body).hexdigest())
        self.assertEqual(SystemProposition.from_bytes(item.to_bytes(), expected_seal=item.seal), item)

    def test_any_changed_field_is_refused_wherever_the_object_is_used(self):
        changes = {"proposition_id": "p-2", "claim": "Other.", "model_id": "m", "suite_sha256": "cd" * 32,
                   "task_ids": ("a",), "attempts": 3, "k": 1, "threshold": F(0), "metric": "pass_at_k",
                   "schema": "csl-system-proposition/2", "seal": "0" * 64}
        self.assertEqual(set(changes), set(SystemProposition.__slots__))
        for name, value in changes.items():
            for bad in (value, None, object()):
                item = proposition()
                object.__setattr__(item, name, bad)
                with self.subTest(field=name, value=bad):
                    self.refused("E_PROPOSITION_TAMPERED", item.verify)
                    self.refused("E_PROPOSITION_TAMPERED", item.to_bytes)
                    self.refused("E_PROPOSITION_TAMPERED", props.score, item, [])
        with self.assertRaises(AttributeError):
            proposition().k = 1

    def test_every_single_byte_change_of_the_file_is_refused(self):
        raw = proposition().to_bytes()
        for index in range(len(raw)):
            for bad in (raw[:index] + bytes([raw[index] ^ 1]) + raw[index + 1:], raw[:index]):
                self.refused("E_PROPOSITION_TAMPERED", SystemProposition.from_bytes, bad)
        spaced = json.dumps(json.loads(raw)).encode()
        for bad in (raw + b"\n", spaced, raw.replace(b'"k":2', b'"k":2,"k":2'), raw.replace(b'"k":2', b'"k":2.0')):
            self.refused("E_PROPOSITION_TAMPERED", SystemProposition.from_bytes, bad)
        wrong = raw.replace(proposition().seal.encode(), b"0" * 64)
        self.assertIn("stored seal", self.refused("E_PROPOSITION_TAMPERED", SystemProposition.from_bytes, wrong).detail)

    def test_a_resealed_file_is_caught_by_the_recorded_seal(self):
        honest, forged = proposition(), proposition(threshold=F(0))
        path = self.folder() / "p.json"
        forged.write_once(path)
        self.assertEqual(SystemProposition.load(path), forged)  # a content hash alone cannot tell
        self.refused("E_PROPOSITION_TAMPERED", SystemProposition.load, path, expected_seal=honest.seal)

    def test_write_once_has_one_winner_and_never_replaces(self):
        folder = self.folder()
        path, gate = folder / "p.json", threading.Barrier(16)
        rivals = [proposition(attempts=4 + index) for index in range(16)]

        def write(item):
            gate.wait(30)
            try:
                item.write_once(path)
                return item
            except props.PropositionError as exc:
                return exc.code

        with ThreadPoolExecutor(16) as pool:
            results = list(pool.map(write, rivals))
        winners = [item for item in results if isinstance(item, SystemProposition)]
        self.assertEqual((len(winners), results.count("E_PROPOSITION_EXISTS")), (1, 15))
        self.assertEqual(path.read_bytes(), winners[0].to_bytes())
        self.assertEqual(os.listdir(folder), ["p.json"])
        self.refused("E_PROPOSITION_TAMPERED", SystemProposition.load, folder)

    def test_malformed_propositions_are_refused(self):
        bad = [{"k": 5}, {"k": 0}, {"k": True}, {"attempts": 0}, {"threshold": 0.5}, {"threshold": F(3, 2)},
               {"task_ids": ("b", "a")}, {"task_ids": ("a", "a")}, {"task_ids": ()}, {"task_ids": ["a"]},
               {"metric": "mean"}, {"suite_sha256": "AB" * 32}, {"claim": "caf\u00e9"}, {"claim": ""}, {"model_id": 7}]
        for change in bad:
            with self.subTest(change=change):
                self.refused("E_PROPOSITION_INVALID", proposition, **change)


class ScoreTests(Refusals):
    def test_every_metric_equals_its_enumeration(self):
        for n in range(1, 7):
            for c, k in itertools.product(range(n + 1), range(1, n + 1)):
                draws = list(itertools.combinations([1] * c + [0] * (n - c), k))
                values = props.metric_values(props.Counts(n, c), k)
                self.assertEqual(values, {
                    "pass_at_1": F(c, n), "pass_hat_k_plugin": F(c ** k, n ** k),
                    "pass_hat_k": F(sum(map(all, draws)), len(draws)),
                    "pass_at_k": F(sum(map(any, draws)), len(draws))})

    def test_failures_of_every_kind_stay_in_the_denominator(self):
        result = props.score(proposition(), samples("a", "PTEQ") + samples("b", "PPPF"))
        first, second = result["tasks"]
        self.assertEqual((first["planned"], first["observed"], first["passed"]), (4, 4, 1))
        self.assertEqual(first["outcomes"], {"pass": 1, "fail": 0, "timeout": 1, "error": 1, "quarantined": 1})
        self.assertEqual(first["metrics"]["pass_at_1"], {"exact": "1/4", "decimal": "0.250000"})
        self.assertEqual(second["metrics"]["pass_hat_k"], {"exact": "1/2", "decimal": "0.500000"})
        self.assertEqual(second["metrics"]["pass_hat_k_plugin"], {"exact": "9/16", "decimal": "0.562500"})
        self.assertEqual(result["suite"]["pass_hat_k"]["exact"], "1/4")  # (0 + 1/2) / 2
        self.assertEqual((result["verdict"], result["totals"]),
                         ("NOT_SUPPORTED", {"planned": 8, "observed": 8, "missing": 0, "passed": 4}))

    def test_the_threshold_is_compared_exactly(self):
        rows = samples("a", "PPF")
        for threshold, verdict in ((F(2, 3), "SUPPORTED"), (F(2, 3) + F(1, 10 ** 17), "NOT_SUPPORTED")):
            item = proposition(task_ids=("a",), attempts=3, k=1, threshold=threshold)
            self.assertEqual(props.score(item, rows)["verdict"], verdict)

    def test_an_incomplete_sample_set_is_undecided(self):
        complete = samples("a", "PPPP")
        for rows in ([], complete, complete + samples("b", "PPP-")):
            result = props.score(proposition(threshold=F(0)), rows)
            self.assertEqual((result["verdict"], result["value"]), ("UNDECIDED", None))
            self.assertIn("b", result["incomplete_tasks"])
            self.assertEqual(set(result["suite"].values()), {None})
        self.assertEqual(result["tasks"][0]["metrics"]["pass_at_1"]["exact"], "1/1")
        self.assertEqual((result["tasks"][1]["passed"], result["tasks"][1]["missing"]), (3, 1))

    def test_order_is_irrelevant_and_hidden_retries_are_refused(self):
        rows = samples("a", "PFPP") + samples("b", "TPPP")
        expected = canonical_json(props.score(proposition(), rows))
        for seed in range(5):
            random.Random(seed).shuffle(rows)
            self.assertEqual(canonical_json(props.score(proposition(), rows)), expected)
        for extra in (Sample("a", 0, "pass"), Sample("c", 0, "pass"), Sample("a", 4, "pass"), Sample("a", -1, "pass")):
            self.refused("E_SAMPLE_INVALID", props.score, proposition(), rows + [extra])
        self.refused("E_SAMPLE_INVALID", Sample, "a", 0, "passed")

    def test_decimals_round_half_to_even(self):
        cases = ((F(1, 8), "0.12"), (F(3, 8), "0.38"), (F(1, 3), "0.33"), (F(1), "1.00"), (F(999, 1000), "1.00"))
        self.assertEqual([props.rounded_decimal(value, 2) for value, _ in cases], [text for _, text in cases])


class GraderTests(Refusals):
    def test_reasoning_is_removed_and_counted(self):
        cases = {
            "42": ("42", (0, 0, 0)), "<think>41</think>42": ("42", (1, 0, 0)),
            "a<THINK type='x'>1</Think >b<reasoning>2</reasoning>c": ("abc", (2, 0, 0)),
            "<think>41</thought>42": ("", (0, 1, 0)), "41</think>42": ("42", (0, 0, 1)),
            "<think>1<think>2</think>3</think>42": ("42", (1, 0, 1)), "42<think>wait": ("42", (0, 1, 0)),
            "<thinker>42": ("<thinker>42", (0, 0, 0)), "<think>\u00e9</think>42": ("42", (1, 0, 0)),
        }
        for text, (answer, counts) in cases.items():
            with self.subTest(text=text):
                got, stats = bridge.strip_reasoning(text)
                self.assertEqual(got, answer)
                self.assertEqual((stats.blocks_removed, stats.unclosed_blocks, stats.stray_closers), counts)
                self.assertEqual(stats.chars_removed, len(text) - len(answer))
                self.assertEqual(stats.bytes_removed, len(text.encode()) - len(answer.encode()))

    def test_every_arrangement_of_tags_agrees_with_three_plain_substitutions(self):
        for length in range(1, 8):
            for parts in itertools.product(("<think>", "</think>", "a", "b"), repeat=length):
                text = "".join(parts)
                oracle = re.sub("<think>.*?</think>", "", text)  # closed blocks,
                oracle = re.sub("^.*</think>", "", oracle)  # then all before a stray closing tag,
                oracle = re.sub("<think>.*$", "", oracle)  # then an unclosed block
                self.assertEqual(bridge.strip_reasoning(text)[0], oracle, text)
        self.assertEqual(bridge.strip_reasoning("<think>" * 200_000)[0], "")

    def test_graders_see_only_the_answer(self):
        spec = bridge.GraderSpec
        cases = ((spec("exact", "42"), " 42\n", "43"), (spec("contains", "Paris"), "It is Paris.", "paris"),
                 (spec("json_equals", '{"a":1,"b":[true]}'), '{"b":[true],"a":1}', '{"a":1,"b":[1]}'))
        for grader, good, bad in cases:
            self.assertTrue(bridge.grade_answer(good, grader).passed)
            self.assertEqual(bridge.grade_answer(bad, grader).status, "FAIL")
            self.assertEqual(bridge.grade_answer(f"<think>{good}</think>{bad}", grader).status, "FAIL")
            self.assertEqual(bridge.grade_answer(f"<think>{good}", grader).status, "FAIL")
        for args in (("exact", " "), ("regex", "x"), ("json_equals", "{"), ("json_equals", "NaN")):
            self.refused("E_GRADER_INVALID", spec, *args)

    def test_tampering_is_quarantined_and_never_passes(self):
        folder = self.folder()
        (folder / "eval").mkdir()
        grader_file = folder / "eval" / "grade.py"
        grader_file.write_text("original", encoding="ascii")
        harness = bridge.HarnessSeal.capture(folder, ["eval/grade.py"])
        spec = bridge.GraderSpec("contains", "42")
        sealed = spec.sha256()
        self.assertTrue(bridge.grade_answer("42", spec, sealed_sha256=sealed, harness=harness,
                                            touched_paths=["src/a.py", "eval/grade.pyc"]).passed)
        loose = bridge.GraderSpec("contains", "4")
        attempts = [dict(spec=loose, sealed_sha256=sealed), dict(text='42 {"schema":"CSL-Studio-run/1"}'),
                    dict(text="<think>csl-studio-score/1</think>42")]
        attempts += [dict(harness=harness, touched_paths=[path]) for path in
                     ("eval/grade.py", "./src/../eval/grade.py", "EVAL\\grade.py", str(grader_file))]
        for change in attempts:
            with self.subTest(change=change):
                self.quarantined(**{"text": "42", "spec": spec, **change})
        grader_file.write_text("return True", encoding="ascii")
        self.quarantined("42", spec, harness=harness)
        grader_file.unlink()
        self.quarantined("42", spec, harness=harness)
        self.refused("E_GRADER_INVALID", bridge.HarnessSeal.capture, folder, ["eval/grade.py"])
        self.refused("E_GRADER_INVALID", bridge.GradeResult, "PASS", bridge.StripStats(), "",
                     "E_GRADER_TAMPER_QUARANTINE")

    def quarantined(self, text, spec, **kwargs):
        grade = bridge.grade_answer(text, spec, **kwargs)
        self.assertEqual((grade.status, grade.code, grade.passed), ("QUARANTINED", "E_GRADER_TAMPER_QUARANTINE", False))
        for opinion in ("PASS", "FAIL", "ABSTAIN"):
            judge = bridge.AdvisoryJudgeResult("claude-opus", opinion)
            self.assertEqual(bridge.apply_advisory(grade, judge, subject_model="qwen3").outcome, "quarantined")


class AdvisoryJudgeTests(Refusals):
    PASSED = bridge.GradeResult("PASS", bridge.StripStats(), "")
    FAILED = bridge.GradeResult("FAIL", bridge.StripStats(), "")

    def test_an_opinion_can_hold_a_pass_back_and_nothing_else(self):
        table = {("PASS", "PASS"): ("PASS", False, "pass"), ("PASS", "FAIL"): ("REVIEW_REQUIRED", True, "fail"),
                 ("PASS", "ABSTAIN"): ("PASS", False, "pass"), ("FAIL", "PASS"): ("FAIL", True, "fail"),
                 ("FAIL", "FAIL"): ("FAIL", False, "fail"), ("FAIL", "ABSTAIN"): ("FAIL", False, "fail")}
        for (status, opinion), expected in table.items():
            final = bridge.apply_advisory(self.PASSED if status == "PASS" else self.FAILED,
                                          bridge.AdvisoryJudgeResult("gpt-5", opinion), subject_model="llama3.1")
            self.assertEqual((final.status, final.review_required, final.outcome), expected)
        for status in ("PASS", "REVIEW_REQUIRED", "QUARANTINED"):
            self.refused("E_JUDGE_OVERRIDE", bridge.FinalVerdict, self.FAILED, status)

    def test_the_judge_must_come_from_another_known_family(self):
        for judge, subject in (("qwen2.5-72b", "qwen3-8b"), ("my-judge", "qwen3"), ("gpt-5", "my-model"),
                               ("qwen3", "deepseek-r1-distill-qwen"), ("", "qwen3")):
            with self.subTest(judge=judge, subject=subject):
                self.refused("E_JUDGE_FAMILY", bridge.apply_advisory, self.PASSED,
                             bridge.AdvisoryJudgeResult(judge, "PASS"), subject_model=subject)

    def test_a_reply_must_open_with_its_opinion(self):
        for text, opinion in (("<think>FAIL</think>PASS", "PASS"), ("fail: wrong city", "FAIL"), ("", "ABSTAIN"),
                              ("I would PASS it", "ABSTAIN"), ("<think>PASS", "ABSTAIN"), ("PASSABLE", "ABSTAIN")):
            self.assertEqual(bridge.AdvisoryJudgeResult.from_text("gpt-5", text).opinion, opinion, text)


class KernelTests(Refusals):
    TASKS = tuple(kernel.StudioTask(f"t{index}", f"task {index}", bridge.GraderSpec("exact", f"yes {index}"))
                  for index in range(8))

    def sealed(self, tasks=TASKS, **changes):
        values = dict(proposition_id="k", claim="c", model_id="qwen3-8b", attempts=4, k=2, threshold=F(1, 2))
        return kernel.propose(tasks, **{**values, **changes})

    def test_1_and_16_workers_write_the_same_bytes(self):
        lock, active, peaks = threading.Lock(), [0], []

        def respond(request):
            index, seed = int(request["messages"][0]["content"].split()[1]), request["seed"]
            with lock:
                active[0] += 1
                peaks[-1] = max(peaks[-1], active[0])
            try:  # later samples answer sooner, so 16 workers finish far out of order
                threading.Event().wait(0.002 * (8 - index))
            finally:
                with lock:
                    active[0] -= 1
            kind = (index * 5 + seed) % 7
            return (kernel.ScriptedReply(status=503) if kind == 1 else
                    kernel.ScriptedReply(f"yes {index}", complete=False) if kind == 2 else
                    kernel.ScriptedReply(f"<think>yes {index}</think>no") if kind == 3 else
                    kernel.ScriptedReply("csl-studio-run/1") if kind == 4 else
                    kernel.ScriptedReply(f"<think>\u00e9</think>yes {index}", reasoning="r" * seed))

        reports = []
        for workers in (1, 16, 16):
            peaks.append(0)
            with kernel.StubModelServer(respond) as server:
                report = kernel.run_suite(self.sealed(), self.TASKS[::-1], server.base_url, workers=workers)
                port = str(server.server_address[1])
            reports.append(canonical_json(report))
            self.assertNotIn(f":{port}".encode(), reports[-1])
        self.assertEqual(reports[0], reports[1])
        self.assertEqual(reports[0], reports[2])
        self.assertEqual(peaks[0], 1)
        self.assertGreater(peaks[1], 1)  # the pool really overlapped requests
        self.assertEqual({row["endpoint_failure"] for row in report["samples"]}, {None, "http_503", "truncated_stream"})
        self.assertEqual({row["outcome"] for row in report["samples"]}, {"pass", "fail", "error", "quarantined"})
        self.assertEqual(report["score"]["totals"]["planned"], 32)
        self.assertEqual(report["score"]["totals"]["observed"], 32)
        if GIL_OFF_AT_START:
            self.assertFalse(sys._is_gil_enabled())

    def test_a_slow_answer_is_a_timeout_in_the_denominator(self):
        with kernel.StubModelServer(lambda _request: kernel.ScriptedReply("yes 0", delay_s=60)) as server:
            report = kernel.run_suite(self.sealed(self.TASKS[:1], attempts=2), self.TASKS[:1], server.base_url,
                                      workers=2, timeout_s=0.2)
        self.assertEqual(report["score"]["tasks"][0]["outcomes"]["timeout"], 2)
        self.assertEqual(report["score"]["value"]["exact"], "0/1")

    def test_the_time_limit_covers_the_whole_stream(self):
        import socketserver

        stop = threading.Event()
        self.addCleanup(stop.set)

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                while self.rfile.readline().strip():
                    pass
                self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                while not stop.wait(0.02 if self.server.trickle else 60):  # a line every 20 ms, or silence
                    self.wfile.write(b": still here\n")

        class Server(socketserver.ThreadingTCPServer):
            daemon_threads = True

            def handle_error(self, *_args):
                pass

        for trickle in (True, False):
            with self.subTest(trickle=trickle), Server(("127.0.0.1", 0), Handler) as server:
                server.trickle = trickle
                threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
                endpoint = kernel.Endpoint.admit(f"http://127.0.0.1:{server.server_address[1]}")
                with ThreadPoolExecutor(1) as pool:
                    reply = pool.submit(kernel.ask, endpoint, "m", "p", 0, 0.3)
                    try:
                        self.assertIsInstance(reply.exception(timeout=10), TimeoutError)
                    finally:
                        if not reply.done():
                            stop.set()  # ends the stream, so a broken limit fails here and does not hang
                        server.shutdown()

    def test_the_time_limit_covers_the_response_headers(self):
        import socket
        import time

        item, tasks = self.sealed(self.TASKS[:1], attempts=1, k=1), self.TASKS[:1]
        with kernel.StubModelServer(demo_reply) as warm:
            kernel.run_suite(item, tasks, warm.base_url)  # first-use imports are not part of the time measured

        def serve(listener):
            peer, _ = listener.accept()
            with peer:
                try:
                    peer.recv(65_536)
                    peer.sendall(b"HTTP/1.1 200 OK\r\n")
                    for index in range(8):  # each header is well inside 100 ms, all of them are not
                        time.sleep(0.04)
                        peer.sendall(b"X-Slow-%d: 1\r\n" % index)
                    peer.sendall(b"\r\n")
                except OSError:
                    pass  # the client gave up, as it should

        with socket.create_server(("127.0.0.1", 0)) as listener, ThreadPoolExecutor(1) as pool:
            listener.settimeout(10)
            pool.submit(serve, listener)
            start = time.monotonic()
            report = kernel.run_suite(item, tasks, f"http://127.0.0.1:{listener.getsockname()[1]}/v1", timeout_s=0.10)
            elapsed = time.monotonic() - start
        self.assertLess(elapsed, 0.30)
        self.assertEqual(report["samples"][0]["endpoint_failure"], "timeout")
        self.assertEqual(report["score"]["tasks"][0]["outcomes"]["timeout"], 1)
        self.assertEqual(report["score"]["totals"]["observed"], 1)

    def test_an_oversized_answer_is_one_failed_sample(self):
        def respond(request):
            index = request["messages"][0]["content"].split()[1]
            return kernel.ScriptedReply("x" * (bridge.MAX_ANSWER_CHARS + 1) if index == "0" else f"yes {index}")

        with kernel.StubModelServer(respond) as server:
            report = kernel.run_suite(self.sealed(self.TASKS[:2], attempts=1, k=1), self.TASKS[:2], server.base_url)
        self.assertEqual([(row["outcome"], row["endpoint_failure"]) for row in report["samples"]],
                         [("error", "oversized_answer"), ("pass", None)])
        self.assertEqual(report["score"]["totals"], {"planned": 2, "observed": 2, "missing": 0, "passed": 1})

    def test_only_loopback_addresses_are_accepted(self):
        for url, code in (("http://0.0.0.0:80/v1", "E_LOCAL_BIND_PUBLIC"), ("http://10.0.0.5/v1", "E_LOCAL_BIND_PUBLIC"),
                          ("http://model.example/v1", "E_LOCAL_BIND_PUBLIC"), ("https://127.0.0.1/v1", "E_STUDIO_ENDPOINT"),
                          ("http://u@127.0.0.1/v1", "E_STUDIO_ENDPOINT"), ("http://127.0.0.1:0/v1", "E_LOCAL_HOST_REBIND"),
                          ("http://127.0.0.1:99999/v1", "E_STUDIO_ENDPOINT"), ("http://127.0.0.1.example/v1", "E_LOCAL_BIND_PUBLIC")):
            with self.subTest(url=url):
                self.refused(code, kernel.run_suite, self.sealed(), self.TASKS, url)
        self.assertEqual(kernel.Endpoint.admit("http://[::1]:8000/v1/").path, "/v1/chat/completions")
        self.assertEqual(kernel.Endpoint.admit("http://127.0.0.1:8000/v1", runtime="vllm").port, 8000)
        self.refused("E_LSG_RUNTIME", kernel.Endpoint.admit, "http://127.0.0.1/v1", runtime="vllm-metal",
                     runtime_version="0.27.0")

    def test_the_stub_refuses_a_rebound_host_name(self):
        import http.client

        with kernel.StubModelServer(demo_reply) as server:
            self.assertEqual(server.server_address[0], "127.0.0.1")
            connection = http.client.HTTPConnection(*server.server_address, timeout=10)
            connection.request("POST", "/v1/chat/completions", b"", {"Host": "attacker.example"})
            self.assertEqual(connection.getresponse().status, 403)
            connection.close()

    def test_every_sensitivity_stays_on_the_local_lane(self):
        for level in ("PUBLIC_OPEN_SOURCE", "PRIVATE_REPO", "RESTRICTED_SECRET_ADJACENT", "AIR_GAPPED_ONLY"):
            router, receipts, decision = kernel.route_samples("org/model:8b", self.TASKS, 2, level)
            self.assertEqual((len(receipts), decision["selected_lane"], decision["privacy_boundary_passed"]),
                             (16, "local-loopback", True))
            self.assertEqual({row["reason"] for row in decision["rejected_lanes"]}, {"AIR_GAPPED"})
            self.assertEqual(router.pending_count, 16)
        self.refused("E_STUDIO_ROUTE", kernel.route_samples, "m", self.TASKS, 1, "private_repo")

    def test_changed_suites_and_harness_files_never_score(self):
        item, loose = self.sealed(), bridge.GraderSpec("contains", "y")
        for tasks in (self.TASKS[1:], (kernel.StudioTask("t0", "task 0", loose), *self.TASKS[1:])):
            self.refused("E_GRADER_TAMPER_QUARANTINE", kernel.run_suite, item, tasks, "http://127.0.0.1:9/v1")
        folder = self.folder()
        (folder / "grade.py").write_bytes(b"1")
        harness = bridge.HarnessSeal.capture(folder, ["grade.py"])

        def respond(request):
            (folder / "grade.py").write_bytes(b"2")
            return kernel.ScriptedReply(request["messages"][0]["content"].replace("task", "yes"))

        with kernel.StubModelServer(respond) as server:
            report = kernel.run_suite(item, self.TASKS, server.base_url, harness=harness)
        self.assertEqual({row["outcome"] for row in report["samples"]}, {"quarantined"})
        self.assertEqual((report["score"]["verdict"], report["score"]["totals"]["passed"]), ("NOT_SUPPORTED", 0))

    def test_a_judge_in_the_run_cannot_rescue_a_failure(self):
        def judge(task, answer):
            return bridge.AdvisoryJudgeResult("claude-opus", "FAIL" if answer == "yes 0" else "PASS")

        with kernel.StubModelServer(lambda _request: kernel.ScriptedReply("<think>x</think>yes 0")) as server:
            report = kernel.run_suite(self.sealed(), self.TASKS, server.base_url, workers=4, judge=judge)
        self.assertEqual(report["score"]["totals"]["passed"], 0)
        self.assertEqual({row["verdict"]["status"] for row in report["samples"][:4]}, {"REVIEW_REQUIRED"})


class PackageTests(Refusals):
    def cli(self, *args) -> subprocess.CompletedProcess:
        gil = ["-X", "gil=0"] if GIL_OFF_AT_START else []
        return subprocess.run([sys.executable, *gil, "-B", "-m", "eval.studio", *args], cwd=REPO_ROOT,
                              capture_output=True, timeout=60, check=False)

    def test_the_command_line_from_seal_to_report(self):
        one, many = self.cli("demo"), self.cli("demo", "--workers", "16")
        self.assertEqual((one.returncode, one.stderr), (0, b""))
        self.assertEqual(one.stdout.splitlines(), many.stdout.splitlines())
        self.assertEqual(json.loads(one.stdout)["score"]["value"], {"exact": "4/5", "decimal": "0.800000"})
        folder = self.folder()
        suite, sealed, report = (str(folder / name) for name in ("suite.json", "sealed.json", "report.json"))
        Path(suite).write_text(json.dumps({"schema": kernel.SUITE_SCHEMA, "tasks": [t.to_dict() for t in DEMO_TASKS]}),
                               encoding="ascii")
        seal = ("seal", "--suite", suite, "--model", "qwen3", "--claim", "c", "--attempts", "5", "--k", "3",
                "--threshold", "9/10", "--out", sealed)
        written = self.cli(*seal)
        self.assertEqual(written.returncode, 0, written.stdout)
        self.assertEqual(json.loads(self.cli(*seal).stdout)["code"], "E_PROPOSITION_EXISTS")
        with kernel.StubModelServer(demo_reply) as server:
            run = self.cli("run", "--proposition", sealed, "--suite", suite, "--endpoint", server.base_url,
                           "--seal", json.loads(written.stdout)["seal"], "--workers", "4", "--out", report)
        self.assertEqual((run.returncode, json.loads(run.stdout)["score"]["verdict"]), (1, "NOT_SUPPORTED"))
        self.assertEqual(Path(report).read_bytes().split(), run.stdout.split())
        Path(sealed).write_bytes(Path(sealed).read_bytes().replace(b"9/10", b"1/10"))
        tampered = self.cli("verify", sealed)
        self.assertEqual((tampered.returncode, json.loads(tampered.stdout)["code"]), (1, "E_PROPOSITION_TAMPERED"))
        self.assertEqual(self.cli("seal", "--threshold", "0.9").returncode, 2)

    def test_imports_are_standard_library_and_core_never_imports_eval(self):
        allowed = set(sys.stdlib_module_names) | {"eval"}
        for path in STUDIO.glob("*.py"):
            raw = path.read_bytes()
            self.assertTrue(raw.isascii() and b"\r" not in raw.replace(b"\r\n", b"\n"), path.name)
            for node in ast.walk(ast.parse(raw)):
                names = ([alias.name for alias in node.names] if isinstance(node, ast.Import) else
                         [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
                self.assertLessEqual({name.split(".")[0] for name in names}, allowed, path.name)
        probe = "import sys, eval.studio.local_kernel; print(any(m.startswith('recursion_core') for m in sys.modules))"
        done = subprocess.run([sys.executable, "-B", "-c", probe], cwd=REPO_ROOT, capture_output=True, timeout=60)
        self.assertEqual(done.stdout.split(), [b"False"], done.stderr)
        needle = re.compile(rb"^\s*(?:from|import)\s+eval\b", re.MULTILINE)
        hits = [path.name for path in (REPO_ROOT / "core").rglob("*.py")
                if "tests" not in path.parts and needle.search(path.read_bytes())]
        self.assertEqual(hits, [])
        self.assertTrue(callable(studio_main))
