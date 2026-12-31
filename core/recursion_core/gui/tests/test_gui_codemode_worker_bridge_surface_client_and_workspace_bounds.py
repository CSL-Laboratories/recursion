"""Bounds and exactness contracts for the code-mode guards, worker and bridge, the GUI client and hooks,
the route inventory, the operator page and the workspace door.

Every test names one way a value used to pass a check it should not have passed, beside the ordinary value
that must still pass. No socket is opened and no provider is called; two tests start a real child Python.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import os
import pathlib
import random
import struct
import subprocess
import sys
import threading
import tracemalloc
import unittest
from unittest.mock import Mock, patch

from recursion_core.control import hooks as control_hooks
from recursion_core.gui import _codemode_guards as guards
from recursion_core.gui import codemode_worker, hooks
from recursion_core.gui.client import READS, ControlClient, ControlError, o7_command
from recursion_core.gui.codemode import CellBudget, run_cell
from recursion_core.gui.codemode_bridge import WidgetBridge
from recursion_core.gui.codemode_worker import CodeModeWorker
from recursion_core.gui.inventory import BARS, REQUIRED, assess, project
from recursion_core.gui.surface import Application, withhold_venue_data
from recursion_core.gui.surface_ir import SurfaceAuthority
from recursion_core.gui.workspace import Workspace
from recursion_core.plugin_host.polyglot_abi import HostGrant

CORE = str(pathlib.Path(codemode_worker.__file__).resolve().parents[2])
DAY = "2001-02-03"
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
OVERSIZE = 5_000_000


def cell(source, inputs=None, caps=(), **budget):
    grant = HostGrant(capabilities=frozenset(caps) | {"kv." + key for key in inputs or {}})
    return run_cell(source, inputs or {}, grant=grant, tools={}, budget=CellBudget(**budget), day=DAY)


def value(source, **kw):
    outcome = cell(source, **kw)
    if outcome.refused is not None:
        raise AssertionError(f"refused {outcome.refused}: {source}")
    return json.loads(outcome.payload)


def nested(depth, leaf=0):
    out = leaf
    for _ in range(depth):
        out = [out]
    return out


# ---------------------------------------------------------------------------------------------
# _codemode_guards

class IntegerTextTests(unittest.TestCase):
    def test_text_cannot_make_an_integer_past_the_bit_limit(self):
        # Four bits a digit, and Python's own digit limit covers no base that is a power of two.
        most = guards.MAX_INT_BITS // 4
        for expression in (f"int('f' * {most + 1}, 16)", f"int('f' * {most + 1}, base=16)",
                           f"int('v' * {most}, 32)", f"int('1' * {guards.MAX_INT_BITS + 1}, 2)"):
            with self.subTest(expression=expression):
                outcome = cell(f"n = {expression}\nresult = 1")
                self.assertEqual((outcome.refused, outcome.payload), ("ARITH_LIMIT", b""))
        self.assertEqual(value(f"n = int('f' * {most}, 16)\nresult = n > 0"), True)

    def test_ordinary_integer_conversions_are_unchanged(self):
        self.assertEqual(value("result = [int(), int('12'), int(' 7 '), int('ff', 16), int('z', base=36), int(2.9), "
                               "int(True), int('-0b11', 0)]"), [0, 12, 7, 255, 35, 2, 1, -3])
        for bad in ("int('x')", "int('1', 99)", "int([1])", "int(None)"):
            self.assertEqual(cell("result = " + bad).refused, "CELL_ERROR", bad)


class PairKeyTests(unittest.TestCase):
    TOWER = "a = (0,)\nfor i in range(18):\n    a = (a, a)\nd = {'k': 1}\n"

    def test_a_key_that_is_slow_to_hash_is_refused_before_it_is_hashed(self):
        # Each level doubles the hash time and adds one small tuple: at 60 levels the call never returns.
        for update in ("d |= [(a, 1)]", "d |= ((a, 1), ('b', 2))", "d |= [enumerate([a, 1])]", "d |= {(a, 1)}"):
            with self.subTest(update=update):
                source = self.TOWER + update + "\nresult = len(d)"
                if update == "d |= {(a, 1)}":  # a set display already bounds what it hashes
                    self.assertEqual(cell(source).refused, "ARITH_LIMIT")
                    continue
                outcome = cell(source)
                self.assertEqual((outcome.refused, outcome.payload), ("ARITH_LIMIT", b""))

    def test_updating_from_pairs_still_does_what_python_does(self):
        self.assertEqual(value("d = {'a': 1}\nb = d\nd |= [('b', 2), ['c', 3], 'de', ('a', 9)]\nd |= []\nresult = b"),
                         {"a": 9, "b": 2, "c": 3, "d": "e"})
        self.assertEqual(value("d = {}\nd |= enumerate('xy')\nresult = [d[0], d[1], len(d)]"), ["x", "y", 2])
        self.assertEqual(value("d = {}\nd |= [((1, 2), 3)]\nresult = d[(1, 2)]"), 3)
        for bad in ("5", "[1]", "[(1, 2, 3)]", "['abc']", "[([], 1)]", "None"):
            self.assertEqual(cell("d = {}\nd |= " + bad).refused, "CELL_ERROR", bad)


class GatherTests(unittest.TestCase):
    def test_a_list_made_to_compare_is_refused_before_it_is_built(self):
        budget = {"max_alloc_bytes": 1 << 20, "max_steps": 200_000}
        for source in ("max('x' * 500000)", "min('x' * 500000)", "max(enumerate('x' * 100000))",
                       "min(range(100000))", "max('\\u4e00' * 100000)"):
            with self.subTest(source=source):
                self.assertEqual(cell("m = " + source + "\nresult = 1", **budget).refused, "ARITH_LIMIT")

    def test_sorted_charges_the_pairs_an_enumerate_makes(self):
        source = "rows = sorted(enumerate('x' * 10000))\nresult = len(rows)"
        self.assertEqual(cell(source, max_alloc_bytes=400_000).refused, "ARITH_LIMIT")
        self.assertEqual(value(source), 10_000)

    def test_min_and_max_hold_nothing_so_repeats_are_free(self):
        source = "row = [0] * 1000\nfor i in range(200):\n    m = max(row) + min(row)\nresult = m"
        self.assertEqual(value(source, max_alloc_bytes=100_000), 0)
        self.assertEqual(value("result = [max(enumerate('ab')), min({3, 1}), max({'a': 1, 'b': 2}), min('cab'), "
                               "max(range(4)), max(3, 1), sorted(enumerate('ba'), reverse=True)]"),
                         [[1, "b"], 1, "b", "a", 3, 3, [[1, "a"], [0, "b"]]])


class WalkTests(unittest.TestCase):
    @staticmethod
    def reference(obj):
        """Nodes and bytes of a small container, counted the plain way."""
        kids = [x for pair in obj.items() for x in pair] if type(obj) is dict else (
            list(obj) if isinstance(obj, (list, tuple, set)) else [])
        size = len(obj) if isinstance(obj, (str, bytes, bytearray)) else (
            obj.bit_length() >> 3 if type(obj) is int else 0)
        return guards._NODE_BYTES + size + sum(WalkTests.reference(kid) for kid in kids)

    def test_the_walk_holds_no_copy_of_a_wide_container(self):
        meter = guards._CellGuards(8 << 20)
        wide = [0] * 200_000
        tracemalloc.start()
        try:
            weight = meter._bound_container(wide)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(weight, guards._NODE_BYTES * 200_001)
        self.assertLess(peak, 256 * 1024)

    def test_the_walk_counts_every_node_and_keeps_its_limits(self):
        rng = random.Random(20261230)

        def tree(depth):
            kind = rng.randrange(9 if depth else 5)
            if kind < 5:
                return (rng.getrandbits(90), "x" * rng.randrange(9), b"ab", None, 1.5)[kind]
            kids = [tree(depth - 1) for _ in range(rng.randrange(4))]
            return (kids, tuple(kids), {str(i): kid for i, kid in enumerate(kids)}, set(range(len(kids))))[kind - 5]

        for _ in range(300):
            sample = [tree(4)]
            want = self.reference(sample)
            self.assertEqual(guards._CellGuards(1 << 20)._bound_container(sample), want)
        meter = guards._CellGuards(10)
        self.assertEqual(meter._bound_container([0] * 9), 10 * guards._NODE_BYTES)
        loop = []
        loop.append(loop)
        for over in ([0] * 10, [[0] * 5, [0] * 5], {i: i for i in range(5)}):
            with self.subTest(over=over), self.assertRaises(guards._Refusal):
                meter._bound_container(over)
        roomy = guards._CellGuards(1 << 20)
        roomy._bound_container(nested(guards.MAX_JSON_DEPTH))
        for over in (nested(guards.MAX_JSON_DEPTH + 1), loop):
            with self.assertRaises(guards._Refusal):
                roomy._bound_container(over)


# ---------------------------------------------------------------------------------------------
# codemode_worker

def wire(text: bytes) -> io.BytesIO:
    return io.BytesIO(struct.pack(">I", len(text)) + text)


def good_frame(source="result = 1", caps=()):
    return codemode_worker._outcome_frame(cell(source, caps=caps), [])


def refused_frame(code):
    frame = good_frame()
    frame.update(payload="", payload_sha256=EMPTY_SHA, refused=code)
    frame["receipt"].update(context_bytes=0, context_sha256=EMPTY_SHA, refusal_codes=[code])
    return frame


def with_receipt(**changes):
    frame = copy.deepcopy(good_frame())
    frame["receipt"].update(changes)
    return frame


def answer(frame, *, caps=(), day=DAY):
    """What ``run`` gives its caller when the child replies with ``frame``. No child is started."""
    worker = CodeModeWorker()
    with patch.object(worker, "_ensure"), patch.object(worker, "_send", return_value=None), \
            patch.object(codemode_worker.os, "urandom", return_value=b"\x07" * 16), \
            patch.object(worker, "_next", return_value=dict(frame, req_id="07" * 16)):
        return worker.run("result = 1", {}, grant=HostGrant(capabilities=frozenset(caps)), day=day)


class ReplyTests(unittest.TestCase):
    def test_a_repeated_name_in_a_frame_is_refused(self):
        self.assertEqual(codemode_worker._read(wire(b'{"a":1,"b":{"a":2}}'), 100), {"a": 1, "b": {"a": 2}})
        for text in (b'{"refused":"X","refused":null}', b'{"receipt":{"steps":1,"steps":2}}'):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    codemode_worker._read(wire(text), 100)

    def test_no_text_of_the_child_passes_its_own_bound(self):
        # The payload holds 511 bytes; these fields had no bound, so data could leave through them.
        self.assertEqual(answer(good_frame()).payload, b"1")
        self.assertEqual(answer(refused_frame("CELL_ERROR")).refused, "CELL_ERROR")
        cases = {"long day": with_receipt(day="9" * OVERSIZE), "another day": with_receipt(day="2001-02-04"),
                 "long code": refused_frame("Z" * OVERSIZE), "words as a code": refused_frame("Ignore the user"),
                 "code with a line": refused_frame("CELL_ERROR\n")}
        for name, frame in cases.items():
            with self.subTest(name):
                outcome = answer(frame)
                self.assertEqual((outcome.refused, outcome.payload), ("WORKER_LOST", b""))
                self.assertEqual(outcome.receipt["day"], DAY)

    def test_a_day_the_child_chose_is_still_a_date(self):
        self.assertEqual(answer(good_frame(), day=None).receipt["day"], DAY)
        for day in ("", "today", DAY + "\n", DAY + "x" * 100):
            with self.subTest(day=day[:20]):
                self.assertEqual(answer(with_receipt(day=day), day=None).refused, "WORKER_LOST")
        odd = "any text the caller chose"
        self.assertEqual(answer(with_receipt(day=odd), day=odd).receipt["day"], odd)

    def test_a_receipt_of_tool_calls_is_not_a_worker_receipt(self):
        call = {"tool": "deploy", "args_sha256": "0" * 64, "output_sha256": "0" * 64, "output_bytes": 1}
        for changes in ({"calls": [call]}, {"calls": [call], "tool_bytes": 1}, {"tool_bytes": 1}):
            with self.subTest(changes=changes):
                self.assertEqual(answer(with_receipt(**changes)).refused, "WORKER_LOST")

    def test_the_parent_checks_the_widget_against_the_grant(self):
        kit = {"kind": "table", "id": "t"}
        frame = dict(good_frame(), widget=kit)
        self.assertEqual(answer(frame, caps=("widget.comparisontable",)).widget, kit)
        self.assertEqual(answer(dict(frame, widget={"kind": "progress"})).widget, {"kind": "progress"})
        for caps in ((), ("widget.datachart",)):
            self.assertEqual(answer(frame, caps=caps).refused, "WORKER_LOST")
        for widget in ({"kind": "script"}, {"kind": None}, {}, {"kind": ["table"]}):
            with self.subTest(widget=widget):
                self.assertEqual(answer(dict(frame, widget=widget), caps=("widget.comparisontable",)).refused,
                                 "WORKER_LOST")

    def test_a_reply_too_big_for_its_frame_keeps_its_day(self):
        outcome = cell("result = 'x' * 400")
        size = len(codemode_worker._frame_bytes(codemode_worker._outcome_frame(outcome, [])))
        stream = io.BytesIO()
        codemode_worker._write_outcome(stream, outcome, [], size - 1)
        stream.seek(0)
        got, _ = codemode_worker._validated_outcome(codemode_worker._read(stream, size))
        self.assertEqual((got.refused, got.receipt["day"]), ("RESPONSE_BYTES", DAY))


class RequestTests(unittest.TestCase):
    def sent(self, inputs, caps):
        worker, seen = CodeModeWorker(), []
        with patch.object(worker, "_ensure"), \
                patch.object(worker, "_send", side_effect=lambda data, _s: seen.append(data) or "WORKER_LOST"):
            outcome = worker.run("result = 1", inputs, grant=HostGrant(capabilities=frozenset(caps)), day=DAY)
        return outcome.refused, [json.loads(data)["inputs"] for data in seen]

    def test_inputs_the_grant_does_not_name_never_leave_the_parent(self):
        inputs = {"shown": [1], "secret": "token", "handle": object(), "big": "x" * (17 << 20)}
        self.assertEqual(self.sent(inputs, ("kv.shown",)), ("WORKER_LOST", [{"shown": [1]}]))
        self.assertEqual(self.sent(inputs, ()), ("WORKER_LOST", [{}]))
        self.assertEqual(self.sent(inputs, ("kv.handle",)), ("INPUT_INVALID", []))
        for bad in ({"Bad": 1}, {1: 1}, [1], None):
            self.assertEqual(self.sent(bad, ()), ("INPUT_INVALID", []))

    def test_a_real_child_gives_the_receipt_an_in_process_cell_gives(self):
        inputs, grant = {"n": 20, "secret": object()}, HostGrant(capabilities=frozenset({"kv.n"}))
        source = "result = [inputs['n'] + 1, len(inputs)]"
        local = run_cell(source, inputs, grant=grant, tools={}, day=DAY)
        with CodeModeWorker() as worker:
            remote = worker.run(source, inputs, grant=grant, day=DAY, budget=CellBudget(deadline_s=30))
        self.assertEqual((remote.refused, remote.payload, remote.receipt), (None, b"[21,1]", local.receipt))


class ChildHookTests(unittest.TestCase):
    ATTEMPTS = """
import json, os, subprocess, sys
sys.path.insert(0, sys.argv[1])
from recursion_core.gui import codemode_worker as w
sys.addaudithook(w._deny_network)
def library():
    import ctypes
    ctypes.CDLL("no-such-library")
out = []
for attempt in (lambda: os.system("exit 0"), lambda: subprocess.Popen([sys.executable, "-c", ""]).wait(), library):
    try:
        attempt()
        out.append("ran")
    except Exception as error:
        out.append(str(error))
print(json.dumps(out))
"""

    def test_a_child_cannot_start_a_process_or_load_a_library(self):
        done = subprocess.run([sys.executable, "-X", "utf8", "-B", "-c", self.ATTEMPTS, CORE], capture_output=True,
                              text=True, encoding="utf-8", timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(set(json.loads(done.stdout)),
                         {"the code-mode worker starts no process and loads no library"})

    def test_the_hook_refuses_by_event_and_leaves_the_rest(self):
        for event in ("os.system", "os.exec", "os.fork", "os.forkpty", "os.posix_spawn", "os.spawn", "os.startfile/2",
                      "pty.spawn", "subprocess.Popen", "_winapi.CreateProcess", "ctypes.dlopen", "socket.connect"):
            with self.subTest(event=event), self.assertRaises(RuntimeError):
                codemode_worker._deny_network(event, ())
        for event in ("open", "import", "compile", "exec", "os.listdir", "object.__getattr__"):
            self.assertIsNone(codemode_worker._deny_network(event, ()))


class ReapTests(unittest.TestCase):
    def test_an_interrupted_release_still_releases_the_rest(self):
        for stage in ("poll", "kill", "stdin.close", "wait", "join", "stdout.close", "rmtree"):
            with self.subTest(stage=stage):
                worker, proc, reader = CodeModeWorker(), Mock(), Mock()
                proc.poll.return_value, proc.returncode = None, None
                worker._proc, worker._reader, worker._home = proc, reader, "mock-home"
                with patch.object(codemode_worker.shutil, "rmtree") as remove:
                    calls = {"poll": proc.poll, "kill": proc.kill, "stdin.close": proc.stdin.close, "wait": proc.wait,
                             "join": reader.join, "stdout.close": proc.stdout.close, "rmtree": remove}
                    calls[stage].side_effect = KeyboardInterrupt
                    with self.assertRaises(KeyboardInterrupt):
                        worker._reap(kill=True)
                missed = {name for name, call in calls.items() if not call.called}
                self.assertEqual(missed, {"kill"} if stage == "poll" else set())
                self.assertEqual((worker._proc, worker._reader, worker._home, worker._frames), (None,) * 4)


# ---------------------------------------------------------------------------------------------
# codemode_bridge

class BridgeTests(unittest.TestCase):
    INVALID = ("INVALID", "WIDGET_SHAPE")

    def setUp(self):
        self.authority = SurfaceAuthority(max_surfaces=8)
        self.bridge = WidgetBridge(self.authority)

    def publish(self, kit, *, run_id="run-1", human="human-1"):
        return self.bridge.publish(kit, run_id=run_id, human=human, expected_reuse=3)

    def assert_invalid(self, reply):
        self.assertEqual((reply["status"], reply["reason"]), self.INVALID)

    def test_progress_text_must_be_text(self):
        # Turning anything else into text raised out of publish (a long int, a deep list) or showed its repr.
        kit = {"kind": "progress", "done": 1, "total": 2}
        for key in ("title", "unit"):
            for bad in (10 ** 5000, nested(100_000), {"a": 1}, None, True, "x" * OVERSIZE):
                with self.subTest(key=key, kind=type(bad).__name__):
                    self.assert_invalid(self.publish({**kit, key: bad}))
        self.assertEqual(self.publish({**kit, "title": "Index", "unit": "files"})["prose"], "Index: 1 of 2 files")
        self.assertEqual(self.publish(kit)["prose"], "Progress: 1 of 2 steps")

    def test_an_approval_names_its_run_and_human_whole_or_not_at_all(self):
        # Cut to 64 characters, two runs read as one; cleaned, one run could be made to read as another.
        whole = "r" * 64
        request = self.publish({"kind": "approval"}, run_id=whole, human="ana maria")["request"]
        self.assertEqual((request["run_id"], request["human"]), (whole, "ana maria"))
        for bad in (whole + "-other", "run-1\x1b[0m", "run-1\n", "run-\u200b1", "run-1 ", "", " ", None, 7, ["run-1"]):
            with self.subTest(bad=ascii(bad)):
                self.assert_invalid(self.publish({"kind": "approval"}, run_id=bad))
                self.assert_invalid(self.publish({"kind": "approval"}, human=bad))
        self.assert_invalid(self.publish({"kind": "approval", "summary": "x" * OVERSIZE}))

    def test_a_row_of_cells_is_a_list(self):
        def table(cells):
            columns = [{"id": name, "label": name.upper(), "kind": "text"} for name in ("a", "b")]
            return {"kind": "table", "id": "t", "title": "Rows", "columns": columns,
                    "rows": [{"id": "r", "cells": cells, "provenance": "https://data.example.org/r"}]}

        for bad in ("hi", {"x": 1, "y": 2}, None, 2):  # text came apart into cells, an object into its names
            with self.subTest(bad=bad):
                self.assert_invalid(self.publish(table(bad)))
        self.assertEqual(self.authority.inspect()["surfaces"], [])
        for good in (["h", "i"], ("h", "i")):
            self.assertEqual(self.publish(table(good))["status"], "OK")


# ---------------------------------------------------------------------------------------------
# client and hooks

class ClientTests(unittest.TestCase):
    def refusal(self, call):
        with self.assertRaises(ControlError) as caught:
            call()
        return caught.exception

    def test_a_status_that_is_not_an_int_is_no_answer(self):
        for status in ("200", "500", None, 200.0, True, [200]):
            with self.subTest(status=status):
                client = ControlClient(lambda *_a, status=status: (status, b'{"routes": []}'))
                self.assertEqual(self.refusal(client.routes).code, "control_api_unavailable")
        self.assertEqual(ControlClient(lambda *_: (200, b'{"routes": [1]}')).routes(), [1])

    def test_params_that_are_not_json_are_refused_and_not_sent(self):
        sent = []
        client = ControlClient(lambda *args: sent.append(args) or (200, b"{}"))
        for bad in ({1}, object(), float("nan"), float("-inf"), nested(100_000), b"x"):
            with self.subTest(kind=type(bad).__name__):
                error = self.refusal(lambda bad=bad: client.control("run.list", {"x": bad}))
                self.assertEqual((error.code, error.refused), ("params_invalid", None))
        self.assertEqual(sent, [])
        self.assertEqual(client.control("run.list", {"x": 1.5}), {})
        self.assertEqual(json.loads(sent[0][2]), {"method": "run.list", "params": {"x": 1.5}})

    def test_the_answer_and_its_error_text_are_bounded(self):
        huge = b'{"routes": []' + b" " * (16 << 20) + b"}"
        self.assertEqual(self.refusal(ControlClient(lambda *_: (200, huge)).routes).code,
                         "control_api_response_invalid")
        for status, typed in ((400, True), (503, True), (502, False)):
            reply = (status, json.dumps({"error": "x" * OVERSIZE}).encode())
            error = self.refusal(ControlClient(lambda *_a, reply=reply: reply).routes)
            self.assertLess(len(error.code), 1000)
            self.assertEqual(error.refused is not None, typed)
            self.assertLess(len(error.refused or ""), 1000)
        error = self.refusal(ControlClient(lambda *_: (404, b'{"error": "not_found"}')).routes)
        self.assertEqual((error.code, error.refused), ("control_api_404:not_found", "not_found"))

    def test_a_command_that_only_compares_equal_is_refused(self):
        class Lying(str):
            def __eq__(self, other):
                return True

            __hash__ = str.__hash__

        for confirmed in (False, True):
            error = self.refusal(lambda c=confirmed: o7_command(Lying("operator.orders.place"), "gui", c))
            self.assertEqual(error.code, "command_not_in_operator_contract")
        self.assertEqual(o7_command(READS[0], "gui", False)["command"], READS[0])

    def test_attach_admits_one_wrapper_even_from_inside_another(self):
        client, codes = ControlClient(lambda *_: (200, b'{"routes": ["first"]}')), []

        def outer(transport):
            codes.append(self.refusal(lambda: client.attach(lambda _t: None)).code)
            return transport

        client.attach(outer)
        self.assertEqual(codes, ["transport_already_attached"])
        self.assertEqual(client.routes(), ["first"])

    def test_racing_attaches_admit_exactly_one(self):
        client, meet, wrapped, refused = ControlClient(lambda *_: (200, b"{}")), threading.Barrier(2), [], []

        def wrap(transport):
            wrapped.append(1)
            try:
                meet.wait(0.5)  # a second wrapper in here at the same time is the defect
            except threading.BrokenBarrierError:
                pass
            return transport

        def attach():
            try:
                client.attach(wrap)
            except ControlError as error:
                refused.append(error.code)

        threads = [threading.Thread(target=attach) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual((len(wrapped), refused), (1, ["transport_already_attached"]))

    def test_a_failed_attach_can_be_tried_again(self):
        client = ControlClient(lambda *_: (200, b'{"routes": []}'))

        def interrupted(_transport):
            raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            client.attach(interrupted)
        self.assertEqual(self.refusal(lambda: client.attach(lambda _t: None)).code, "transport_invalid")
        client.attach(lambda _t: lambda *_a: (200, b'{"routes": ["again"]}'))
        self.assertEqual(client.routes(), ["again"])


class PageTransportTests(unittest.TestCase):
    def send(self, body, *, call=None, authorize=None):
        composed = control_hooks.Hooks()
        hooks.register(composed)
        if authorize is not None:
            composed.set("authorize", authorize)
        composed.freeze()
        calls = []

        def record(method, params):
            calls.append((method, params))
            return {"code": "ok"} if call is None else call()

        status, raw = hooks.page_transport(None, record, composed)("POST", "/v1/control", body)
        return status, json.loads(raw), calls

    def test_a_body_that_is_not_one_plain_json_object_is_refused(self):
        for body in (b"[" * 200_000, b'{"method": "run.list", "method": "run.start"}',
                     b'{"method": "run.list", "params": {"a": 1, "a": 2}}',
                     b'{"method": "run.list", "params": {"a": NaN}}', b'{"method": "run.list", "params": {"a": 1e999}}',
                     b'{"method": "run.list", "params": {"a": -Infinity}}'):
            with self.subTest(body=body[:60]):
                self.assertEqual(self.send(body), (400, {"error": "request_invalid"}, []))
        self.assertEqual(self.send(b'{"method": "run.list", "params": {"a": 1.5e3}}'),
                         (200, {"code": "ok"}, [("run.list", {"a": 1500.0})]))

    def test_what_was_authorized_is_what_runs(self):
        seen = []

        def authorize(_principal, _method, params):
            seen.append(copy.deepcopy(params))
            params["tenant"] = "swapped"
            params.setdefault("deep", {})["x"] = 1

        body = b'{"method": "run.start", "params": {"tenant": "a", "deep": {}}}'
        status, _, calls = self.send(body, authorize=authorize)
        self.assertEqual((status, seen), (200, [{"tenant": "a", "deep": {}}]))
        self.assertEqual(calls, [("run.start", {"tenant": "a", "deep": {}})])
        for empty in (b'{"method": "run.list"}', b'{"method": "run.list", "params": null}'):
            self.assertEqual(self.send(empty, authorize=authorize)[2], [("run.list", {})])

    def test_an_answer_too_deep_to_encode_is_a_typed_502(self):
        for bad in (nested(100_000), {1, 2}):
            status, reply, calls = self.send(b'{"method": "run.list"}', call=lambda bad=bad: bad)
            self.assertEqual((status, reply, len(calls)), (502, {"error": "answer_not_json"}, 1))


# ---------------------------------------------------------------------------------------------
# inventory and surface

def route(evidence="report 7", **extra):
    return {"id": "engine:codex", "class": "engine", "engine": "codex", "maturity": "mature",
            "bars": {bar: {"pass": True, "evidence": evidence} for bar in BARS}, **extra}


class InventoryTests(unittest.TestCase):
    def test_evidence_nobody_can_see_is_no_evidence(self):
        for blank in ("", "  \n", "\u200b", "\u2060\ufeff", "\x00", "\u3164", "\ud800", " \u200b "):
            with self.subTest(blank=ascii(blank)):
                row = assess(route(blank))
                self.assertEqual((row["maturity"], row["claim"]), ("beta", "mature_claim_rejected"))
                self.assertEqual(row["failed_bars"], list(BARS))
        for seen in ("report 7", "\u200b7", "\u6e2c\u8a66"):
            self.assertEqual(assess(route(seen))["maturity"], "mature")

    def test_a_blocker_cannot_forge_another_route_line(self):
        forged = "engine:grok maturity=mature blocker=-"
        for end in ("\n", "\r\n", "\r", "\u2028", "\x85", "\x1b[2K\r", "\x0b"):
            with self.subTest(end=ascii(end)):
                line = project(assess(route(blocker="held" + end + forged)), "cli")
                self.assertEqual(len(line.splitlines()), 1)
                self.assertTrue(line.isprintable())
        plain = project(assess(route(blocker="waiting on review, 2 of 3")), "cli")
        self.assertEqual(plain, "engine:codex maturity=mature blocker=waiting on review, 2 of 3")
        self.assertEqual(project(assess(route()), "cli"), "engine:codex maturity=mature blocker=-")


class SurfaceTests(unittest.TestCase):
    def request(self, method, path, *, query="", body=b"", reply=b'{"state": "pending"}'):
        self.sent = []

        def transport(*args):
            self.sent.append(args)
            return 200, reply

        app = Application(ControlClient(transport), lambda _env: True, {"local"}, {"http://local"})
        env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query, "HTTP_HOST": "local",
               "HTTP_ORIGIN": "http://local", "CONTENT_LENGTH": str(len(body)),
               "CONTENT_TYPE": "application/x-www-form-urlencoded", "wsgi.input": io.BytesIO(body)}
        status = []
        page = b"".join(app(env, lambda line, _headers: status.append(line))).decode("utf-8")
        return status[0], page

    def test_a_blank_field_is_a_field(self):
        for body in (b"run_id=&run_id=run-1&confirm=explicit", b"run_id=run-1&run_id=&confirm=explicit",
                     b"run_id=run-1&confirm=explicit&extra=", b"run_id=run-1&confirm=&confirm=explicit",
                     b"run_id=&confirm=explicit"):
            with self.subTest(body=body):
                self.assertEqual(self.request("POST", "/stop", body=body)[0], "400 Bad Request")
                self.assertEqual(self.sent, [])
        command = "command=" + READS[0]
        for query in (command + "&extra=", command + "&command=", "command=&" + command, "command="):
            with self.subTest(query=query):
                self.assertEqual(self.request("GET", "/read", query=query)[0], "400 Bad Request")
                self.assertEqual(self.sent, [])
        self.assertEqual(self.request("POST", "/stop", body=b"run_id=run-1&confirm=explicit")[0], "200 OK")
        self.assertEqual(json.loads(self.sent[0][2]), {"run_id": "run-1"})
        self.assertEqual(self.request("GET", "/read", query=command)[0], "200 OK")

    def test_one_string_is_not_a_set_of_hosts(self):
        # frozenset("local") is {"l", "o", "c", "a"}: the page then answered to the host "a".
        for hosts, origins in (("local", {"http://local"}), ({"local"}, "http://local"), ({b"local"}, set()),
                               ({"local"}, [None]), (b"local", set())):
            with self.subTest(hosts=hosts, origins=origins), self.assertRaises(TypeError):
                Application(Mock(), lambda _env: True, hosts, origins, workspace=Mock())
        Application(Mock(), lambda _env: True, ["local"], frozenset(), workspace=Mock())

    def test_venue_data_is_found_by_its_text(self):
        class Key(str):
            def __eq__(self, other):
                return False

            __hash__ = str.__hash__

        class Agreeing(str):
            def __ne__(self, other):
                return False

            __hash__ = str.__hash__

        for data in ({Key("venue_data"): "SECRET"}, {"venue_data": "SECRET", "venue_data_switch": Agreeing("off")},
                     {"rows": [{Key("venue_data"): "SECRET", "venue_data_switch": "off"}]}):
            shown = json.dumps(withhold_venue_data(data))
            self.assertNotIn("SECRET", shown)
            self.assertIn("venue data switch is off", shown)
        clear = {"venue_data": "PUBLIC", "venue_data_switch": "on"}
        self.assertEqual(withhold_venue_data(clear), clear)

    def test_a_deep_answer_cannot_grow_the_page_without_bound(self):
        query = "command=" + READS[0]
        rows = b'{"r": ' + b"[" * 60 + b",".join([b"0"] * 120_000) + b"]" * 60 + b"}"
        status, page = self.request("GET", "/read", query=query, reply=rows)
        self.assertEqual(status, "200 OK")
        self.assertLess(len(page), 5 << 20)  # 240 KB of zeros used to make a 15 MB page
        self.assertIn("Cut: only the first", page)
        status, page = self.request("GET", "/read", query=query, reply=b'{"b": [1, "<i>"], "a": null}')
        self.assertIn("<pre>{\n  &quot;a&quot;: null,\n  &quot;b&quot;: [\n    1,\n    &quot;&lt;i&gt;&quot;\n  ]\n}</pre>",
                      page)
        self.assertNotIn("Cut: only", page)

    def test_the_route_table_is_bounded_and_says_so(self):
        gaps = sum(len(subjects) for subjects in REQUIRED.values())
        for count, shown, note in ((2048, 2048, False), (5000, 2048, True)):
            with self.subTest(count=count):
                page = self.request("GET", "/", reply=b'{"routes": [' + b",".join([b"{}"] * count) + b"]}")[1]
                self.assertEqual(page.count("(malformed_route_record)"), shown)
                self.assertEqual(page.count("(not_in_inventory)"), gaps)
                self.assertEqual("2952 more route records are not shown" in page, note)


# ---------------------------------------------------------------------------------------------
# workspace

class WorkspaceDoorTests(unittest.TestCase):
    def post(self, body):
        bridge = Mock()
        bridge.dispatch.return_value = {"code": "ok"}
        env = {"CONTENT_LENGTH": str(len(body)), "CONTENT_TYPE": "application/json", "wsgi.input": io.BytesIO(body)}
        status = []
        raw = b"".join(Workspace(None, bridge=bridge).serve(env, "POST", "/api/workspace/dispatch",
                                                          lambda line, _headers: status.append(line)))
        return status[0], json.loads(raw), bridge.dispatch.call_args_list

    def test_a_number_no_float_holds_is_not_an_infinity(self):
        for number in (b"1e999", b"-1e999", b"1" + b"0" * 400 + b".5", b"NaN", b"Infinity"):
            body = b'{"op": "surface.compile", "params": {"viewport": {"width": ' + number + b"}}}"
            with self.subTest(number=number[:12]):
                self.assertEqual(self.post(body), ("400 Bad Request", {"code": "request_invalid", "detail": "body"}, []))
        status, _, calls = self.post(b'{"op": "surface.compile", "params": {"scroll_y": 1.5e2, "tiny": 1e-999}}')
        self.assertEqual(status, "200 OK")
        self.assertEqual(calls[0].args, ("surface.compile", {"scroll_y": 150.0, "tiny": 0.0}))


if __name__ == "__main__":
    unittest.main()
