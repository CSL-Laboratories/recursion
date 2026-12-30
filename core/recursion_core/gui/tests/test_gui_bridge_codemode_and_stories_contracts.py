"""Contracts for the workspace bridge, code-mode cells and agent stories at their edges.

Bridge: refusals before the daemon is called, bounded records, Stop fences, ordered audit delivery.
Code mode: exact types, sizes, depth and numbers, and nothing kept from a refused cell.
Stories: size and count limits, stable order and one winner per race. Everything runs in process.
"""

from __future__ import annotations

import json
import threading
import unittest

from recursion_core.gui.agent_stories import MAX_STORY_BYTES, AgentStoryFeed, QuietWindowScheduler, validate_story
from recursion_core.gui.client import ControlError
from recursion_core.gui.codemode import MAX_SOURCE_CHARS, CellBudget, SpanStore, canonical_json, read_span, run_cell
from recursion_core.gui.tests.test_workspace_live import s1_doc
from recursion_core.gui.workspace_bridge import MAX_CONTEXT, MAX_PROMPT, MAX_RUNS, MAX_SESSIONS, WorkspaceBridge
from recursion_core.plugin_host.polyglot_abi import HostGrant

BUSY = {"typing": True}
WAIT = 20.0
DIGEST = "sha256:" + "a" * 64


class Loud(type):
    """A metaclass whose classes claim to equal every type."""

    def __eq__(cls, other):
        return True

    __hash__ = type.__hash__


LoudStr, LoudInt, LoudDict = (Loud("Loud", (base,), {}) for base in (str, int, dict))


def outcome(call, *args, **kwargs):
    """What a call did: ("ok", value), or the exception's type name and its code when it has one."""
    try:
        return "ok", call(*args, **kwargs)
    except BaseException as exc:  # noqa: BLE001  the finding is which exception it was
        return type(exc).__name__, getattr(exc, "code", None)


def race(count, work):
    """Run ``work(i)`` on ``count`` threads released together; return the outcomes in thread order."""
    barrier, results = threading.Barrier(count), [None] * count

    def body(index):
        barrier.wait(WAIT)
        results[index] = outcome(work, index)

    threads = [threading.Thread(target=body, args=(i,), daemon=True) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT)
    if any(thread.is_alive() for thread in threads):
        raise AssertionError("a racing thread never finished")
    return results


class Client:
    """A scripted control client: runs start at once, sessions are unsupported."""

    def __init__(self):
        self.lock, self.calls, self.stops, self.runs, self.errors = threading.Lock(), [], [], {}, {}

    def control(self, method, params):
        with self.lock:
            self.calls.append((method, dict(params)))
            if method in self.errors:
                raise self.errors[method]
            if method == "run.start":
                run_id = f"run-{len(self.runs)}"
                self.runs[run_id] = {"state": "running"}
                return {"code": "started", "run_id": run_id, "run": dict(self.runs[run_id])}
            if method == "run.status":
                return {"code": "ok", "run": dict(self.runs[params["run_id"]])}
        return {"code": "method_unknown", "detail": method}

    def stop_run(self, run_id):
        self.stops.append(run_id)
        if "stop" in self.errors:
            raise self.errors["stop"]
        return {"code": "pending", "run_id": run_id, "state": "stop_pending"}


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.bridge = WorkspaceBridge(self.client, clock=lambda: 100.0)

    def start(self, prompt="hello"):
        return self.bridge.dispatch("session.start", {"engine": "codex", "prompt": prompt})

    def turn(self, session_id, prompt):
        return self.bridge.dispatch("session.turn", {"session_id": session_id, "engine": "codex", "prompt": prompt})

    def test_dispatch_limits_are_exact_and_enforced_before_the_daemon_is_called(self):
        run = {"engine": "codex", "prompt": "hi"}
        live = {"session_id": "ses-live", "prompt": "hi"}
        cases = [("run.start", {**run, "prompt": bad}, "prompt") for bad in (
            None, "", " \t\n", "x" * (MAX_PROMPT + 1), "\ud800", b"hi", LoudStr("hi"), True)]
        cases += [("run.start", {**run, "engine": bad}, "engine") for bad in (None, "Codex", "codex\n", LoudStr("codex"), [])]
        cases += [("session.start", {**run, "client_key": bad}, "client_key") for bad in (
            "k" * 7, "k" * 129, "keykey12\n", "keykey1\u0661", LoudStr("k" * 9), 12345678)]
        cases += [("run.start", {**run, "parent_run_id": bad}, "parent_run_id") for bad in (
            "", "run 1", "run-1\n", "r" * 129, "run-\u0661", True)]
        cases += [("session.turn", {**live, "session_id": bad}, "session_id") for bad in (
            None, "ses-", "ses-" + "a" * 61, "ses-a\x00", "live")]
        cases += [("session.turn", {**live, "expected_revision": bad}, "expected_revision") for bad in (
            None, True, 0, -1, 1.0, float("nan"), "1", LoudInt(2))]
        cases += [("run.stop", {"run_id": "run-1", "confirm": bad}, "confirm") for bad in (None, True, "Explicit")]
        cases += [("run.stop", {"run_id": "run-1\n", "confirm": "explicit"}, "run_id"),
                  ("subagent.spawn", run, "parent_run_id"), ("surface.compile", {"resume": 1}, "resume"),
                  ("run.start", [], "params"), ("run.start", LoudDict(run), "params"), (["run.start"], run, "op"),
                  ("run.start ", run, "op"), ("supervisory.nothing", {}, "op")]
        for op, params, code in cases:
            with self.subTest(op=op, code=code, value=repr(params)[-60:]):
                self.assertEqual(outcome(self.bridge.dispatch, op, params), ("BadInput", code))
        self.assertEqual((self.client.calls, self.client.stops), ([], []))
        # The largest admitted values reach it unchanged.
        prompt, session_id = "\x1b" + "x" * (MAX_PROMPT - 1), "ses-" + "a" * 60
        for key in ("k" * 8, "k" * 128):
            outcome(self.bridge.dispatch, "run.start", {"engine": "codex", "prompt": prompt, "client_key": key})
            self.assertEqual(self.client.calls[-1:], [("run.start", {
                "tenant": "workspace", "engine": "codex", "prompt": prompt, "client_key": key})])
        outcome(self.bridge.dispatch, "session.turn", {
            "session_id": session_id, "prompt": prompt, "expected_revision": 1, "client_key": "k" * 8})
        self.assertEqual(self.client.calls[-1:], [("session.turn", {
            "command_id": "k" * 8, "session_id": session_id, "text": prompt, "expected_revision": 1})])
        self.assertEqual(self.bridge.lineage()[0]["title"], prompt[:77] + "...")

    def test_only_an_unsupported_session_falls_back_to_a_run(self):
        # An unknown outcome may already have started the session: a second start would run it twice.
        for error, code, methods in (
                (ControlError("x", refused="not_found"), "started", ["session.start", "run.start"]),
                (ControlError("x", refused="busy"), "unavailable", ["session.start"]),
                (ControlError("params_invalid"), "request_invalid", ["session.start"]),
                (ControlError("timed_out"), "outcome_unknown", ["session.start"])):
            with self.subTest(code=code):
                self.client.calls.clear()
                self.client.errors = {"session.start": error}
                self.assertEqual((self.start()["code"], [method for method, _ in self.client.calls]), (code, methods))

    def test_a_failed_start_removes_its_turn_and_never_reuses_its_id(self):
        session_id = self.start("first")["session"]["session_id"]
        self.client.errors = {"run.start": RuntimeError("transport died")}
        self.assertEqual(outcome(self.turn, session_id, "lost words")[0], "RuntimeError")
        self.client.errors.clear()
        reply = self.turn(session_id, "third")
        self.assertEqual([t["turn_id"] for t in reply["session"]["turns"]], ["turn-ws1", "turn-ws3"])
        self.assertEqual(reply["turn"]["context_turns"], 1)
        self.assertNotIn("lost words", self.client.calls[-1][1]["prompt"])

    def test_context_keeps_the_newest_unbroken_turns_that_fit(self):
        self.assertLess(32000 * 3, MAX_CONTEXT)
        session_id = self.start("OLDEST")["session"]["session_id"]
        for letter in "ABCD":
            self.turn(session_id, letter * 32000)
        for prompt, kept in (("now", "BCD"), ("z" * 32700, "CD")):
            with self.subTest(kept=kept):
                reply = self.turn(session_id, prompt)
                self.assertEqual(reply["turn"]["context_turns"], len(kept))
                sent = self.client.calls[-1][1]["prompt"]
                places = [sent.find(c * 32000) for c in "ABCD"]
                self.assertEqual([c for c, at in zip("ABCD", places) if at >= 0], list(kept))
                self.assertEqual(places, sorted(places))
                # A gap is never bridged: the small first turn would fit, but turns after it did not.
                self.assertNotIn("OLDEST", sent)
                self.assertTrue(sent.endswith("User (this turn): " + prompt))
                self.bridge._sessions[session_id]["turns"].pop()

    def test_sessions_runs_and_streams_evict_the_least_recently_used(self):
        ids = [self.start(f"s{i}")["session"]["session_id"] for i in range(MAX_SESSIONS)]
        self.turn(ids[0], "still here")
        newest = self.start("one more")["session"]["session_id"]
        listed = [s["session_id"] for s in self.bridge.dispatch("session.list", {})["sessions"]]
        self.assertEqual(listed, [newest, ids[0], *reversed(ids[2:])])
        self.assertEqual(self.bridge.dispatch("session.status", {"session_id": ids[1]})["code"], "method_unknown")
        self.client.runs.clear()

        def poll(run_id):
            return self.bridge.dispatch("run.status", {"run_id": run_id})["code"]

        for i in range(MAX_RUNS):
            self.bridge.dispatch("run.start", {"engine": "codex", "prompt": "p"})
            poll(f"run-{i}")
        poll("run-0")
        self.client.runs["extra"] = {"state": "running"}
        self.assertEqual(poll("extra"), "ok")
        want = [*(f"run-{i}" for i in range(2, MAX_RUNS)), "run-0", "extra"]
        self.assertEqual([row["run_id"] for row in self.bridge.lineage()], want)
        self.assertEqual(list(self.bridge._streams), want)

    def test_stop_fences_only_its_own_run_and_only_once_delivered(self):
        text = "Before\r\n```s1\r\n" + json.dumps(s1_doc()) + "\r\n```\r\nAfter"
        for run_id in ("run-a", "run-b"):
            self.client.runs[run_id] = {"state": "running", "result": {"text": text}}

        def poll(run_id):
            reply = self.bridge.dispatch("run.status", {"run_id": run_id})
            self.assertIn("After", reply["text"])
            self.assertNotIn("```", reply["text"])
            return [(w["code"], w.get("stage")) for w in reply["widgets"]]

        open_widget, stop = poll("run-a"), {"run_id": "run-a", "confirm": "explicit"}
        self.assertEqual([code for code, _ in open_widget], ["ok"])
        busy = ControlError("x", refused="busy")
        for error, code, sent in ((ControlError("run_id_invalid"), "refused", False), (busy, "refused", True),
                                  (ControlError("timed_out"), "unknown", True)):
            self.client.errors = {"stop": error}
            reply = self.bridge.dispatch("run.stop", stop)
            self.assertEqual((reply["code"], reply["sent"], reply["state"]), (code, sent, None))
        self.assertEqual(poll("run-a"), open_widget)
        self.client.errors = {}
        self.assertEqual(self.bridge.dispatch("run.stop", stop)["state"], "stop_pending")
        self.assertEqual(poll("run-a"), [("refused", "stop_fence")])
        self.assertEqual(poll("run-b"), open_widget)

    def test_concurrent_polls_count_each_stream_line_once(self):
        lines = [json.dumps({"type": "text", "text": f"<{i}>"}) for i in range(20)]
        self.client.runs["run-a"] = {"state": "running", "output": {"lines": lines}}
        noted = []
        self.bridge._widgets.note_run_updates = lambda run_id, count: noted.append((run_id, count))
        replies = race(8, lambda i: self.bridge.dispatch("run.status", {"run_id": "run-a"}))
        self.assertEqual(noted, [("run-a", 20)])
        for kind, reply in replies:
            self.assertEqual(kind, "ok")
            self.assertEqual([reply["text"].count(f"<{i}>") for i in range(20)] + [reply["stream_lines"]], [1] * 20 + [20])

    def audited(self, sink):
        bridge = WorkspaceBridge(None, clock=lambda: 100.0, audit_decisions=True,
                                 default_human_principal="human:reader", on_plane_b=sink)
        deny = dict(principal_id="human:reader", card_digest=DIGEST, params_digest=DIGEST, decision="deny")
        return bridge, lambda: bridge.dispatch("supervisory.card.decide", deny)

    def test_racing_decisions_are_broadcast_once_in_order_by_one_thread_at_a_time(self):
        delivered, returned, late, inside = [], [], threading.Event(), threading.Lock()

        def sink(event):
            alone = inside.acquire(blocking=False)
            delivered.append((event["seq"], alone))
            late.wait(WAIT)  # hold the first delivery until every other decision has returned
            if alone:
                inside.release()

        def decide(_):
            returned.append(reply := deny())
            if len(returned) == 7:
                late.set()
            return reply.get("audit_delivery_pending", False)

        bridge, deny = self.audited(sink)
        self.assertEqual(sorted(race(8, decide)), [("ok", False)] + [("ok", True)] * 7)
        # Nobody was left waiting: the next decision is delivered before its own reply returns.
        self.assertNotIn("audit_delivery_pending", deny())
        bridge._finish_audit(11, {"seq": 11})  # finished out of turn: it waits for 10, which then aborts
        self.assertEqual(delivered, [(n, True) for n in range(1, 10)])
        bridge._finish_audit(10, None)
        self.assertEqual(delivered[9:], [(11, True)])

    def test_an_interrupted_sink_does_not_wedge_later_delivery(self):
        for interrupt in (KeyboardInterrupt, SystemExit):
            with self.subTest(interrupt=interrupt.__name__):
                delivered = []

                def sink(event):
                    delivered.append(event["seq"])
                    if len(delivered) == 1:
                        raise interrupt

                deny = self.audited(sink)[1]
                self.assertEqual(outcome(deny)[0], interrupt.__name__)
                self.assertNotIn("audit_delivery_pending", deny())
                self.assertEqual(delivered, [1, 2])

    def test_refusals_are_broadcast_after_the_change_and_outside_every_lock(self):
        seen = []

        def sink(event):
            reader = threading.Thread(target=lambda: seen.append(
                len(bridge.dispatch("supervisory.snapshot", {})["quiet_queue"])), daemon=True)
            reader.start()
            reader.join(3.0)
            seen.append((event["code"], reader.is_alive()))

        bridge = WorkspaceBridge(None, clock=lambda: 100.0, on_plane_b=sink)
        busy = {"banner": {"id": "b1", "project_id": "p"}, "ui_state": BUSY}
        self.assertEqual(outcome(bridge.dispatch, "supervisory.quiet.schedule", busy), ("BadInput", "E_BANNER_QUIET_WINDOW"))
        self.assertEqual(seen, [1, ("E_BANNER_QUIET_WINDOW", False)])


def cell(source, inputs=None, *, caps=None, tools=None, spans=None, **budget):
    names = ["kv." + key for key in inputs or {}] if caps is None else caps
    return run_cell(source, {} if inputs is None else inputs, grant=HostGrant(capabilities=frozenset(names)),
                    tools=tools or {}, budget=CellBudget(**budget), spans=SpanStore() if spans is None else spans,
                    day="2026-12-30")


def nested(depth):
    return json.loads("[" * depth + "1" + "]" * depth)


NOT_JSON = (float("nan"), float("inf"), -float("inf"), 10 ** 5000, b"x", {1}, {1: 2}, LoudStr("x"), LoudInt(1),
            LoudDict(), nested(33), object)


def brief(value):
    """A short label; the repr of a huge int is itself refused by Python."""
    return type(value).__name__ if type(value) is int and value.bit_length() > 9999 else repr(value)[:30]


class CodemodeTests(unittest.TestCase):
    def test_budget_fields_take_exact_numbers_in_range(self):
        for name, low, high in (("max_steps", 1, 100_000_000), ("max_tool_bytes", 0, 1 << 30),
                                ("max_result_bytes", 1, 1 << 30), ("max_payload_bytes", 192, 511),
                                ("max_parallel", 1, 32), ("max_alloc_bytes", 1, 4 << 30)):
            for good in (low, high):
                self.assertEqual(outcome(CellBudget, **{name: good})[0], "ok")
            for bad in (low - 1, high + 1, 10 ** 400, True, float(high), float("nan"), LoudInt(high), None):
                with self.subTest(name=name, bad=brief(bad)):
                    self.assertEqual(outcome(CellBudget, **{name: bad})[0], "ValueError")
        self.assertEqual([outcome(CellBudget, deadline_s=good)[0] for good in (1, 0.001, 3600)], ["ok"] * 3)
        for bad in (0, -1, 3600.5, float("nan"), float("inf"), True, "5"):
            with self.subTest(deadline=brief(bad)):
                self.assertEqual(outcome(CellBudget, deadline_s=bad)[0], "ValueError")

    def test_source_bounds_are_exact_and_refused_before_any_step(self):
        pad = "result = 1\n#"
        self.assertEqual([cell(good).refused for good in (pad.ljust(MAX_SOURCE_CHARS), "pass\n" * 4095)], [None] * 2)
        for bad, code in ((pad.ljust(MAX_SOURCE_CHARS + 1), "LINT_SOURCE"), (b"result = 1", "LINT_SOURCE"),
                          (LoudStr("result = 1"), "LINT_SOURCE"), ("result = '\u202e'", "LINT_SOURCE"),
                          ("result = 1\x00", "LINT_SYNTAX"), ("result = \x1b1", "LINT_SYNTAX"),
                          ("pass\n" * 4096, "LINT_SIZE"), ("result = " + "-" * 70 + "1", "LINT_DEPTH")):
            with self.subTest(code=code, tail=repr(bad[-12:])):
                self.assertEqual(((got := cell(bad)).refused, got.payload, got.receipt["steps"]), (code, b"", 0))

    def test_input_names_are_exact_and_ungranted_inputs_stay_invisible(self):
        for bad in ("", "A", "1a", "_a", "a" * 33, "a\n", "a\u0661", "a.b", 1, LoudStr("a")):
            with self.subTest(name=brief(bad)):
                self.assertEqual(cell("result = 1", {bad: 1}, caps=()).refused, "INPUT_INVALID")
        self.assertEqual(cell("result = 1", LoudDict(), caps=()).refused, "INPUT_INVALID")
        name = "a" * 32
        alone = cell("result = inputs", {name: 1})
        # A hidden value is not even encoded, so it can neither refuse the cell nor show in the receipt.
        beside = cell("result = inputs", {name: 1, "hidden": float("nan")}, caps=["kv." + name])
        self.assertEqual(alone.payload, canonical_json({name: 1}))
        self.assertEqual((beside.payload, beside.receipt), (alone.payload, alone.receipt))

    def test_only_exact_finite_shallow_json_crosses_in_either_direction(self):
        grant = ["tool.t", "kv.v"]
        for good in (True, None, 0, -1.5, 10 ** 400, nested(30), {"b": [1], "a": "\x00\ud800\u202e"}):
            with self.subTest(good=brief(good)):
                got = cell("result = call('t', inputs)", {"v": good}, caps=grant, tools={"t": lambda args: args["v"]})
                want = json.dumps(good, sort_keys=True, separators=(",", ":")).encode("ascii")
                self.assertEqual((got.refused, got.payload), (None, want))
        for bad in NOT_JSON:
            with self.subTest(bad=brief(bad)):
                self.assertEqual(cell("result = 1", {"v": bad}).refused, "INPUT_INVALID")
                got = cell("result = call('t', {})", caps=grant, tools={"t": lambda args: bad})
                self.assertEqual((got.refused, got.receipt["calls"]), ("TOOL_OUTPUT_NOT_JSON", []))

    def test_numeric_edges_inside_a_cell(self):
        rows = "[{'v': 1e999}, {'v': True}, {'v': 2}, {'v': '9'}, {'v': 3.5}, {}, 7]"
        for source, want in (("10 ** 400", 10 ** 400), ("sum([True, True, 1.5])", 3.5), ("sum([True], False)", 1),
                             (f"top_k_numeric({rows}, 'v', 9)", [{"v": 3.5}, {"v": 2}]),
                             (f"top_k_numeric({rows}, 'v', 0)", [])):
            with self.subTest(source=source):
                got = cell("result = " + source)
                self.assertEqual((got.refused, got.payload), (None, canonical_json(want)))
        for source, code in (("1e999", "RESULT_NOT_JSON"), ("1e999 - 1e999", "RESULT_NOT_JSON"),
                             ("10 ** 5000", "RESULT_NOT_JSON"), ("10 ** 400 * 1.0", "CELL_ERROR"),
                             ("1 << 65537", "ARITH_LIMIT"), ("list(range(10 ** 30))", "STEP_LIMIT"),
                             ("sum(['a'], '')", "CELL_ERROR"), ("top_k_numeric([], 'v', True)", "REDUCER_ARGS"),
                             ("top_k_numeric([], 'v', -1)", "REDUCER_ARGS")):
            with self.subTest(source=source):
                self.assertEqual(cell("result = " + source).refused, code)

    def test_tool_byte_budget_is_cumulative_and_a_refusal_keeps_nothing(self):
        source = "emit_widget({'kind': 'progress'})\nresult = [call('t', {}), call('t', {})]"
        fits, over = (cell(source, caps=["tool.t"], tools={"t": lambda args: "x" * 98}, max_tool_bytes=n) for n in (200, 199))
        self.assertEqual((fits.refused, fits.widget, fits.receipt["tool_bytes"]), (None, {"kind": "progress"}, 200))
        self.assertEqual((over.refused, over.payload, over.widget), ("TOOL_BYTES", b"", None))
        self.assertEqual((len(over.receipt["calls"]), over.receipt["context_bytes"]), (1, 0))

    def test_fanout_is_admitted_whole_runs_in_parallel_and_answers_in_order(self):
        meet, seen = threading.Barrier(8), []

        def together(args):
            meet.wait(5.0)  # breaks unless all eight handlers are running at once
            return {"n": args["n"] + 100}

        run = dict(caps=["tool.t"], tools={"t": together, "u": seen.append})
        fan = "result = call_many([%s])"
        before = set(threading.enumerate())
        got = cell(fan % ", ".join(f"('t', {{'n': {i}}})" for i in range(8)), max_parallel=8, **run)
        self.assertEqual((got.refused, got.payload), (None, canonical_json([{"n": 100 + i} for i in range(8)])))
        self.assertEqual(set(threading.enumerate()) - before, set())
        run["tools"]["t"] = seen.append  # from here on no handler may run at all
        for source, code in ((fan % "('t', {}), ('u', {})", "TOOL_NOT_GRANTED"), (fan % "('t', {}), ('t', [])", "ARGS_NOT_JSON"),
                             (fan % "('t', {}), ('nope', {})", "TOOL_UNKNOWN"), (fan % "('t', {}), ('t',)", "FANOUT_ARGS"),
                             (fan % ("('t', {}), " * 9), "FANOUT_LIMIT")):
            with self.subTest(code=code):
                self.assertEqual(cell(source, max_parallel=8, **run).refused, code)
        self.assertEqual(seen, [])

    def test_elided_results_fit_the_cap_and_read_back_whole(self):
        self.assertEqual(cell("result = 'x' * 509").receipt["elision_spans"], [])
        for text in ("x" * 510, "\"\\" * 300, "\x00\n\ud800" * 200):
            for cap in (192, 301, 511):
                with self.subTest(text=repr(text[:4]), cap=cap):
                    store = SpanStore()
                    got = cell("result = inputs['v']", {"v": text}, spans=store, max_payload_bytes=cap)
                    self.assertTrue(cap - 2 <= len(got.payload) <= cap, len(got.payload))
                    raw, head = canonical_json(text), json.loads(got.payload)["head"]
                    self.assertEqual(raw[:len(head)], head.encode("ascii"))
                    self.assertEqual(outcome(read_span, got.receipt, store=store), ("ok", raw))
        self.assertEqual(outcome(read_span, got.receipt, store=SpanStore())[0], "KeyError")
        got.receipt["elision_spans"][0]["end"] += 1
        self.assertEqual(outcome(read_span, got.receipt, store=store)[0], "ValueError")

    def test_span_store_bounds_hold_in_order_and_under_a_race(self):
        store = SpanStore(max_entries=3, max_bytes=10)
        self.assertEqual([store.put(k, b"xxx") for k in "abc"], [True] * 3)
        store.get("a")
        self.assertTrue(store.put("d", b"x"))  # the fourth entry drops b: a was just read
        self.assertFalse(store.put("e", b"x" * 11))
        self.assertTrue(store.put("d", b"xxxx"))  # replaced, not added: 3 + 3 + 4 is exactly the limit
        self.assertEqual([store.get(k) for k in "abcde"], [b"xxx", None, b"xxx", b"xxxx", None])
        shared = SpanStore(max_entries=16, max_bytes=100)
        race(8, lambda i: [shared.put(str((i * n) % 40), b"x" * (n % 20)) for n in range(200)])
        held = [len(raw) for raw in shared._items.values()]
        self.assertTrue(len(held) <= 16 and shared._size == sum(held) <= 100, (shared._size, held))


def story(number=1, **changes):
    return {"id": f"st_{number:016x}", "project_id": "alpha", "author_principal": "agent:builder", "created_at_ms": number,
            "ring_state": "unseen", "archetype": "digest_list", "body": {"items": []}, **changes}


def decision(number):
    options = [{"option_id": name, "params_digest": DIGEST, "gain": [{"kind": "tests_delta", "value": 1, "source_event_id": "e1"}],
                "cost": [{"kind": "files_touched", "value": 1, "source_event_id": "e2"}]} for name in ("apply", "keep")]
    return story(number, ring_state="needs_you", blocking_decision_ref=f"decision-{number}",
                 archetype="conflict_overlap_decision", body={"effect_card_ref": f"card-{number}", "options": options})


def rows(count, label="ok"):
    return {"items": [{"event_id": f"e{i}", "label": label} for i in range(count)]}


class StoryTests(unittest.TestCase):
    def test_story_fields_are_exact_and_a_refusal_publishes_nothing(self):
        feed = AgentStoryFeed()
        helper = {"helper_id": "h", "fate": "used"}
        link = {"to_project_id": "b", "basis_event_id": "e", "target_basis_event_id": "f"}
        unbound, bad_link = "E_STORY_STATE_UNBOUND", "E_STORY_SYNTHESIS_UNBACKED"
        cases = [("created_at_ms", bad, unbound) for bad in (True, -1, 2 ** 53, 10 ** 400, 1.0, "1", None)]
        cases += [("id", "st_" + bad, unbound) for bad in ("A" * 16, "0" * 15, "0" * 16 + "\n", "\u0661" * 16)]
        cases += [("project_id", bad, unbound) for bad in ("", "a" * 65, "a\n", "a\x00", "\u0430lpha")]
        cases += [("author_principal", bad, unbound) for bad in ("human:a", "agent:", "agent:a\n", "agent:" + "a" * 65)]
        cases += [("body", rows(8), unbound), ("body", rows(1, "\u2003\t"), unbound), ("ring_state", "SEEN", unbound),
                  ("helpers", [helper] * 9, unbound), ("synthesis_links", [link] * 5, bad_link), ("pinned", 1, unbound)]
        for field, bad, code in cases:
            with self.subTest(field=field, bad=brief(bad)):
                feed.plane_b_events.clear()
                self.assertEqual(outcome(feed.publish, story(**{field: bad})), ("AgentStoryError", code))
                self.assertEqual([event["code"] for event in feed.plane_b_events], [code])
        self.assertEqual(feed.stories, [])
        for number, changes in enumerate((dict(created_at_ms=0), dict(created_at_ms=2 ** 53 - 1), dict(body=rows(7)),
                                          dict(helpers=[helper] * 8), dict(synthesis_links=[link] * 4), dict(project_id="a" * 64))):
            with self.subTest(good=brief(changes)):
                self.assertEqual(outcome(feed.publish, story(number, **changes)), ("ok", story(number, **changes)))

    def test_story_size_counts_escaped_bytes(self):
        room = MAX_STORY_BYTES - len(json.dumps(story(body=rows(1, "")), separators=(",", ":")))
        for char in ("x", "\u202e", "\x1b"):
            width = len(json.dumps(char)) - 2
            label = char * (room // width) + "y" * (room % width)
            with self.subTest(char=repr(char)):
                largest = story(body=rows(1, label))
                self.assertEqual(outcome(validate_story, largest), ("ok", largest))
                self.assertEqual(outcome(validate_story, story(body=rows(1, label + "y"))),
                                 ("AgentStoryError", "E_STORY_STATE_UNBOUND"))

    def test_racing_publishers_share_one_quota_and_keep_their_own_order(self):
        feed = AgentStoryFeed(max_open_decisions_per_author=3)
        got = race(8, lambda i: feed.publish(decision(i + 1))["id"])
        self.assertEqual(sorted(kind for kind, _ in got), ["AgentStoryError"] * 5 + ["ok"] * 3)
        winner = next(value for kind, value in got if kind == "ok")
        won = race(8, lambda i: feed.resolve_decision_ids(winner))
        self.assertEqual(sorted(won), [("ok", ())] * 7 + [("ok", (winner,))])
        self.assertEqual(outcome(feed.publish, decision(99))[0], "ok")  # the resolved one gave its place back
        self.assertEqual(outcome(feed.publish, decision(100))[0], "AgentStoryError")
        race(8, lambda i: [feed.publish(story(1000 * (i + 1) + n)) for n in range(20)])
        race(8, lambda i: [feed.publish(story(1000 * (n + 1))) for n in range(8)])  # repeats add nothing
        order = [s["created_at_ms"] for s in feed.stories if s["created_at_ms"] >= 1000]
        self.assertEqual(sorted(order, key=lambda n: n // 1000), [1000 * i + n for i in range(1, 9) for n in range(20)])

    def test_banner_identity_counts_every_racing_repeat_once(self):
        scheduler, target = QuietWindowScheduler(), "st_\u202e\x1b"
        scheduler.enqueue({"id": "first", "blocking": True}, ui_state=BUSY, now_s=0)

        def repeat(i):
            for n in range(25):
                scheduler.enqueue({"id": f"try-{i}-{n}", "story_id": target, "blocking": True}, ui_state=BUSY, now_s=0)

        self.assertEqual(race(8, repeat), [("ok", None)] * 8)
        self.assertEqual([(b.get("story_id"), b["count"]) for b in scheduler.header_needs_you_snapshot()],
                         [(None, 1), (target, 200)])
        for bad in ({"story_id": " "}, {"id": "x", "banner_id": 7}, {"id": ""}, {"id": True},
                    {"id": "x", "project_id": "\t"}, {"id": "x", "value": float("nan")}):
            with self.subTest(bad=repr(bad)):
                self.assertEqual(outcome(scheduler.enqueue, {"blocking": True, **bad}, ui_state=BUSY, now_s=0),
                                 ("AgentStoryError", "E_BANNER_QUIET_WINDOW"))
        self.assertEqual(len(scheduler.header_needs_you), 2)

    def test_bad_time_samples_spend_nothing_and_the_digest_keeps_the_last_seven(self):
        scheduler = QuietWindowScheduler()

        send = lambda now_s, **banner: outcome(scheduler.enqueue, banner, ui_state={}, now_s=now_s)  # noqa: E731
        for bad in (float("nan"), float("inf"), 10 ** 400, -1, True, "5", None):
            with self.subTest(bad=brief(bad)):
                self.assertEqual(send(bad, id="b"), ("AgentStoryError", "E_BANNER_QUIET_WINDOW"))
        self.assertEqual([send(5, id=f"s{i}")[0] for i in range(2)], ["ok", "ok"])
        labels = [f"\x1b[3{i}m\u202e{i}" for i in range(9)]
        for i, label in enumerate(labels):
            self.assertEqual(send(5, id=f"d{i}", project_id="p", title=label), ("AgentStoryError", "E_UX_ALARM_BUDGET"))
        (digest,) = scheduler.digest_stories
        self.assertEqual((digest["count"], [r["label"] for r in digest["body"]["items"]]), (9, labels[2:]))
        # Six an hour: the next banner is due exactly 600 s after the budget ran out, and time never runs back.
        self.assertEqual([send(at, id=f"t{at}")[1 if at != 605 else 0] for at in (604, 605, 604)],
                         ["E_UX_ALARM_BUDGET", "ok", "E_BANNER_QUIET_WINDOW"])


if __name__ == "__main__":
    unittest.main()
