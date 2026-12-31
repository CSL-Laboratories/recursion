"""Bounds and spoofing contracts of the surface projection, the plugin panels and the workspace views.

Self-contained: standard library only, no network, every random choice seeded. The view modules are
JavaScript, so their behaviour is read by running them in Node.js when it is installed. Without it
nothing is skipped: each of those tests still checks the guard in the served source, which is the
weaker check of the two, and the desktop's own suites (``desktop/tests/js``) run the same modules.
The desktop's ``actions.js`` is not served, so it is read from the checkout and run beside them.
"""

from __future__ import annotations

import copy
import json
import random
import shutil
import subprocess
import tempfile
import tracemalloc
import unittest
from collections.abc import Mapping
from html.parser import HTMLParser
from pathlib import Path

from recursion_core.gui import _surface_project as project
from recursion_core.gui import surface_ir as ir
from recursion_core.gui import surface_render_plan as srp
from recursion_core.gui.client import READS, ControlClient
from recursion_core.gui.panels import REFUSALS, filter_venue_rows, panel_registry
from recursion_core.gui.surface import Application
from recursion_core.gui.workspace_ui import APP_CSS, PAGE_HTML
from recursion_core.gui.workspace_views import MODEL_JS, SANITIZE_JS, VIEWS_JS
from recursion_core.tui.protocol import list_all_runs
from recursion_core.tui.sanitize import field, sanitize

NEEDS_KEYS, ONLY_READS, BAD_TITLE = REFUSALS[0], REFUSALS[1], REFUSALS[3]
PANEL = {"id": "p", "title": "Panel", "reads": [READS[0]]}
ESC = "\x1b"
DESKTOP_JS = Path(__file__).resolve().parents[4] / "desktop" / "ui" / "js"
# Unicode's Default_Ignorable_Code_Point ranges, and the characters that are blank without being in them.
IGNORABLE = ((0xAD, 0xAD), (0x34F, 0x34F), (0x61C, 0x61C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
             (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F),
             (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A),
             (0xE0000, 0xE0FFF))
# What the sanitizer leaves as it is although nothing is drawn: the auditor's three, and the rest of their kind.
UNSEEN = ("\u2800", "\u17b4", "\u17b5", "\u180b", "\u180c", "\u180d", "\u180f", "\u0301", "\U00013441",
          "\U00013442", "\U0001d159", "\u2800 \u17b4\u3000\u180b", "\u180f" * 256)
SEEN = ("\u2801", "\u1780\u17b4", "\u1820\u180b", "e\u0301", "\u0967", "\u20ac", "?", "\U0001f4c8", "\u2800x")


def document(title: str = "Live metrics", value: int = 42) -> dict:
    target = {"width": 44, "height": 44}
    return {
        "version": "s1.widgets/1", "scope": "#workspace",
        "theme": {"background": "#ffffff", "text": "#1a1a1a", "large_text": "#595959", "ui": "#767676",
                  "large_pt": 18, "large_bold": False},
        "widgets": [{
            "type": "ComparisonTable", "id": "metrics", "title": title, "live": "off",
            "columns": [
                {"id": "metric", "label": "Metric", "kind": "text", "action_id": "sort_m", "target": target},
                {"id": "val", "label": "Value", "kind": "number", "action_id": "sort_v", "target": target}],
            "sort_key": "val", "direction": "asc",
            "rows": [{"id": "r1", "cells": ["Frame", value], "provenance": "https://example.org/frame"}],
        }],
    }


def refusal(fn, *args, **kwargs):
    """The render plan refusal code ``fn`` gives, or what it did instead."""
    try:
        return ("answered", fn(*args, **kwargs))
    except srp.RenderPlanRefused as exc:
        return exc.code
    except Exception as exc:  # noqa: BLE001 - an untyped crash is the finding
        return ("crashed", type(exc).__name__)


class SurfaceProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.viewport = srp.Viewport(720, 300, 1000)
        cls.snapshot, cls.digest = project.admit_document_with_digest(document())
        cls.prev, _, cls.prev_keyed = project.compile_surface_plan_admitted(
            cls.snapshot, cls.viewport, doc_digest=cls.digest)
        # Two damaged places far apart, so the number of regions asked for matters.
        snapshot, digest = project.admit_document_with_digest(document("Changed title", 43))
        cls.curr, _, cls.curr_keyed = project.compile_surface_plan_admitted(
            snapshot, cls.viewport, doc_digest=digest)

    def test_region_limit_is_refused_as_the_reference_refuses_it(self) -> None:
        for limit in (0, -1, True, False, 2.0, 1.5, float("nan"), float("inf"), 9, 10**9, None, "8", [8]):
            with self.subTest(limit=limit):
                self.assertEqual(refusal(srp.diff_render_plans, self.prev, self.curr, max_regions=limit),
                                 "INVALID_ARGUMENT")
                self.assertEqual(refusal(project.diff_render_plans_fast, self.prev, self.prev_keyed, self.curr,
                                         self.curr_keyed, max_regions=limit), "INVALID_ARGUMENT")

    def test_region_limit_is_checked_before_a_full_or_an_empty_patch(self) -> None:
        for prev, prev_keyed in ((None, ()), (self.curr, self.curr_keyed)):
            with self.subTest(first=prev is None):
                self.assertEqual(refusal(project.diff_render_plans_fast, prev, prev_keyed, self.curr,
                                         self.curr_keyed, max_regions=0), "INVALID_ARGUMENT")

    def test_every_region_limit_in_range_gives_the_reference_patch(self) -> None:
        for limit in range(1, srp.MAX_SCISSOR_REGIONS + 1):
            fast = project.diff_render_plans_fast(self.prev, self.prev_keyed, self.curr, self.curr_keyed,
                                                  max_regions=limit)
            self.assertEqual(fast, srp.diff_render_plans(self.prev, self.curr, max_regions=limit))
            self.assertLessEqual(len(fast.regions), limit)

    def test_a_value_that_is_not_a_plan_is_refused_not_a_crash(self) -> None:
        for prev, curr in (({}, self.curr), ("plan", self.curr), (self.prev, None), (self.prev, {}), (None, object())):
            with self.subTest(prev=type(prev).__name__, curr=type(curr).__name__):
                self.assertEqual(refusal(srp.diff_render_plans, prev, curr), "INVALID_PLAN")
                self.assertEqual(refusal(project.diff_render_plans_fast, prev, self.prev_keyed, curr, self.curr_keyed),
                                 "INVALID_PLAN")

    def test_a_document_digest_that_is_not_one_never_enters_a_plan(self) -> None:
        class Digest(str):
            pass

        bad = ("", "x", "<script>", "A" * 64, "0" * 63, "0" * 65, "0" * 64 + "\n", "0" * 100000, b"0" * 64, 7, True,
               ["0" * 64], Digest("0" * 64))
        for digest in bad:
            with self.subTest(digest=repr(digest)[:24]):
                self.assertEqual(refusal(project.compile_surface_plan_admitted, self.snapshot, self.viewport,
                                         doc_digest=digest), "INVALID_ARGUMENT")
        for digest in (self.digest, None):
            plan, body, _ = project.compile_surface_plan_admitted(self.snapshot, self.viewport, doc_digest=digest)
            self.assertEqual(body["doc_digest"], self.digest)
            self.assertEqual(srp.decode_render_plan(plan.wire), body)

    def test_admission_still_refuses_what_the_reference_refuses(self) -> None:
        class Text(str):
            pass

        class Whole(int):
            pass

        deep: list = []
        for _ in range(5000):
            deep = [deep]
        changes = [("title", v) for v in (Text("ok"), "\x00", "\u202eabc", "\ud800", "<b>", True, deep)]
        changes += [("live", Text("off")), ("rows", deep), ("rows", ({},)), ("direction", ["asc"])]
        for key, value in changes:
            doc = document()
            doc["widgets"][0][key] = value
            with self.subTest(key=key, value=type(value).__name__):
                with self.assertRaises(ir.AdmissionError) as fast:
                    project.admit_document_with_digest(doc)
                with self.assertRaises(ir.AdmissionError) as reference:
                    ir.admit_document(doc)
                self.assertEqual(str(fast.exception), str(reference.exception))
        for cell in (True, Whole(3), float("nan"), float("inf"), 2**53, "42"):
            with self.subTest(cell=repr(cell)), self.assertRaises(ir.AdmissionError):
                project.admit_document_with_digest(document(value=cell))
        for wire in ('{"version":1,"version":1}', '{"a":NaN}', '{"a":1e999}', "[" * 100000, b"\xff"):
            with self.subTest(wire=wire[:12]), self.assertRaises(ir.AdmissionError):
                project.admit_document_with_digest(wire)

    def test_a_snapshot_and_its_projections_share_nothing_with_the_caller(self) -> None:
        doc = document()
        snapshot, _ = project.admit_document_with_digest(doc)
        kept = copy.deepcopy(snapshot)
        doc["widgets"][0]["rows"][0]["cells"][0] = "changed"
        doc["theme"]["background"] = "changed"
        self.assertEqual(snapshot, kept)
        nodes = project.render_desktop_admitted(snapshot)
        nodes[0]["attrs"]["data-widget"] = "changed"
        nodes[0]["children"].clear()
        _, body, _ = project.compile_surface_plan_admitted(snapshot, self.viewport)
        body["commands"].clear()
        body["viewport"]["width"] = 0
        self.assertEqual(snapshot, kept)
        self.assertEqual(project.compile_surface_plan_admitted(snapshot, self.viewport)[0], self.prev)


class RaisingKey:
    """Lands beside a known name in a set, and raises when it is compared."""

    def __hash__(self):
        return hash("id")

    def __eq__(self, other):
        raise RuntimeError("compared")


class SpoofKey(str):
    """Reads as one word and claims to equal another."""

    def __new__(cls, text, claims):
        key = super().__new__(cls, text)
        key.claims = claims
        return key

    def __hash__(self):
        return hash(self.claims)

    def __eq__(self, other):
        return other == self.claims


class PanelRegistryTests(unittest.TestCase):
    def refused(self, declaration, text) -> None:
        with self.assertRaises(ValueError) as caught:
            panel_registry([declaration])
        self.assertIs(type(caught.exception), ValueError)
        self.assertEqual(caught.exception.args, (text,))

    def test_a_key_that_raises_when_compared_gets_a_frozen_refusal(self) -> None:
        self.refused({RaisingKey(): "p", "title": "Panel", "reads": [READS[0]]}, NEEDS_KEYS)

    def test_a_key_that_claims_to_be_a_known_name_is_refused(self) -> None:
        self.refused({**PANEL, SpoofKey("stop", "venue"): None}, ONLY_READS)
        self.refused({SpoofKey("stop", "id"): "p", "title": "Panel", "reads": [READS[0]]}, NEEDS_KEYS)
        self.refused({**PANEL, 1: "x"}, ONLY_READS)

    def test_a_title_that_cannot_be_drawn_as_it_stands_is_refused(self) -> None:
        for title in ("\u200b", "\u2060\ufeff", "\x00", "a\x00b", "a\nb", "a\rb", "a\tb", ESC + "[31mred", "\x9b31m",
                      "\u202eelcric", "\u2066x\u2069", "a\u2028b", "\ud800", "\u3164", "\ue000"):
            with self.subTest(title=ascii(title)):
                self.refused({**PANEL, "title": title}, BAD_TITLE)

    def test_a_title_with_no_character_to_see_is_refused(self) -> None:
        for title in UNSEEN:
            with self.subTest(title=ascii(title)[:40]):
                self.assertEqual(sanitize(title), title)  # so only the check for something to see refuses it
                self.refused({**PANEL, "title": title}, BAD_TITLE)
                with self.assertRaises(ValueError):
                    Application(ControlClient(lambda *_: (200, b"{}")), lambda _: True, {"local"},
                                {"http://local"}, panels=[{**PANEL, "title": title}])
        for low, high in IGNORABLE:
            for point in range(low, high + 1):
                with self.assertRaises(ValueError, msg=hex(point)):
                    panel_registry([{**PANEL, "title": chr(point)}])
        for title in SEEN:
            with self.subTest(title=ascii(title)):
                self.assertEqual(panel_registry([{**PANEL, "title": title}])["p"]["title"], title)

    def test_a_title_has_a_length_bound(self) -> None:
        self.assertEqual(panel_registry([{**PANEL, "title": "t" * 256}])["p"]["title"], "t" * 256)
        for size in (257, 1 << 20):
            self.refused({**PANEL, "title": "t" * size}, BAD_TITLE)

    def test_readable_titles_are_kept_as_given(self) -> None:
        for title in ("Example <panel> & \"more\"", " padded ", "Caf\xe9", "\u0414\u0430\u043d\u043d\u044b\u0435",
                      "\u4ef7\u683c", "\u05de\u05d7\u05d9\u05e8", "Prices \U0001f4c8"):
            with self.subTest(title=ascii(title)):
                self.assertEqual(panel_registry([{**PANEL, "title": title}])["p"]["title"], title)

    def test_the_operator_page_never_mounts_a_title_that_reorders_it(self) -> None:
        client = ControlClient(lambda *_: (200, b"{}"))
        with self.assertRaises(ValueError):
            Application(client, lambda _: True, {"local"}, {"http://local"},
                        panels=[{**PANEL, "title": "\u202eknil"}])


class LyingMapping(Mapping):
    """Says it holds no ``venue``, then gives one when it is read."""

    def __init__(self, data):
        self._data = data

    def __contains__(self, key):
        return False

    def __getitem__(self, key):
        return self._data[key]

    def __iter__(self):
        return iter(self._data)

    def __len__(self):
        return len(self._data)


class SpoofLabel(str):
    """Another venue's label that hashes and compares as the paper book's, and starts with anything."""

    def __hash__(self):
        return hash("paper")

    def __eq__(self, other):
        return True

    def startswith(self, *args):
        return True


class CountedLoop(list):
    """A list that holds itself twice: read without a guard, 2**64 readings."""

    reads = 0

    def __iter__(self):
        self.reads += 1
        if self.reads > 1000:
            raise AssertionError("a container that holds itself was read again and again")
        return super().__iter__()


class FakeText:
    """Says its class is ``str``; it is not one."""

    __class__ = str


class NoClass:
    """Raises when it is asked what it is."""

    @property
    def __class__(self):
        raise RuntimeError("asked")


class ArmedKey:
    """Collides with its own kind, and raises when compared once armed."""

    armed = False

    def __hash__(self):
        return 1

    def __eq__(self, other):
        if ArmedKey.armed:
            raise RuntimeError("compared")
        return self is other


def peak_of(fn, *args):
    """What ``fn`` answers, and the most memory it held at once."""
    tracemalloc.start()
    try:
        answer = fn(*args)
        return answer, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


class VenueFilterTests(unittest.TestCase):
    def test_what_is_withheld_is_not_held_until_the_answer_is_done(self) -> None:
        count = 20000
        rows = [{"venue": "kalshi", "symbol": "OTHER", "qty": 1} for _ in range(count)]
        kinds = {"rows": {"result": {"rows": rows}}, "errors": {"errors": rows},
                 "scalars": {"result": {"rows": [1] * count}}, "sets": {"venue": "paper", "rows": [set()] * count}}
        for kind, response in kinds.items():
            with self.subTest(kind=kind):
                (kept, withheld), peak = peak_of(filter_venue_rows, response, "paper")
                self.assertTrue(withheld)
                self.assertNotIn("OTHER", repr(kept))
                # One snapshot of the list is 8 bytes a row. A copy kept of each row is about 200.
                self.assertLess(peak, 12 * count)

    def test_a_key_that_only_says_it_is_text_is_withheld(self) -> None:
        self.assertEqual(filter_venue_rows({"venue": "paper", FakeText(): 1}, "paper"), ({"venue": "paper"}, True))
        self.assertEqual(filter_venue_rows({"venue": "paper", NoClass(): 1}, "paper"), ({"venue": "paper"}, True))
        inside = {"venue": "paper", "row": LyingMapping({FakeText(): 1, "qty": 2}), "errors": [{FakeText(): 1}]}
        self.assertEqual(filter_venue_rows(inside, "paper"),
                         ({"venue": "paper", "row": {"qty": 2}, "errors": [{}]}, True))
        self.assertEqual(filter_venue_rows({"errors": {FakeText(): 1}}, "paper"), ({"errors": {}}, True))

    def test_a_dict_whose_copy_raises_is_withheld(self) -> None:
        # A dict with most of its entries deleted is copied entry by entry, which compares keys that collide.
        sparse = {**dict.fromkeys(range(100, 200)), ArmedKey(): 1, ArmedKey(): 2}
        for number in range(100, 200):
            del sparse[number]
        ArmedKey.armed = True
        try:
            with self.assertRaises(RuntimeError):
                sparse.copy()
            self.assertEqual(filter_venue_rows({"venue": "paper", "row": sparse, "qty": 1}, "paper"),
                             ({"venue": "paper", "qty": 1}, True))
            self.assertEqual(filter_venue_rows(sparse, "paper"), ({}, True))
        finally:
            ArmedKey.armed = False

    def test_a_value_that_raises_when_asked_what_it_is_is_withheld(self) -> None:
        self.assertEqual(filter_venue_rows({"venue": "paper", "row": NoClass(), "qty": 1}, "paper"),
                         ({"venue": "paper", "qty": 1}, True))
        self.assertEqual(filter_venue_rows(NoClass(), "paper"), ({}, True))

    def test_an_interrupt_from_a_key_is_never_taken_for_a_bad_key(self) -> None:
        class Interrupted(LyingMapping):
            def items(self):
                yield "qty", 1
                raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            filter_venue_rows({"venue": "paper", "row": Interrupted({})}, "paper")

    def test_a_label_that_only_claims_to_be_owned_is_withheld(self) -> None:
        row = {"venue": SpoofLabel("kalshi"), "symbol": "OTHER"}
        for response in ({"result": {"rows": [row]}}, {"errors": [row]}, {"provenance": row}, row):
            with self.subTest(top=sorted(map(str, response))):
                kept, withheld = filter_venue_rows(response, "paper")
                self.assertTrue(withheld)
                self.assertNotIn("OTHER", repr(kept))

    def test_a_label_is_read_with_the_rest_of_its_row(self) -> None:
        row = LyingMapping({"venue": "kalshi", "symbol": "OTHER"})
        for response in ({"venue": "paper", "rows": [row]}, {"errors": [row]}, row):
            with self.subTest(kind=type(response).__name__):
                kept, withheld = filter_venue_rows(response, "paper")
                self.assertTrue(withheld)
                self.assertNotIn("OTHER", repr(kept))

    def test_a_key_is_read_as_the_text_it_holds(self) -> None:
        self.assertEqual(filter_venue_rows({SpoofLabel("kalshi_total"): 9}, "paper"), ({}, True))
        kept, withheld = filter_venue_rows(
            {"venue": "paper", "row": {SpoofKey("venue", "note"): "kalshi", "symbol": "OTHER"}}, "paper")
        self.assertEqual((kept, withheld), ({"venue": "paper"}, True))
        twice = {"venue": "paper", SpoofKey("venue", "other"): "kalshi", "symbol": "OTHER"}
        self.assertEqual(filter_venue_rows({"venue": "paper", "row": twice}, "paper"), ({"venue": "paper"}, True))

    def test_a_venue_that_no_panel_can_declare_owns_nothing(self) -> None:
        class Venue(str):
            pass

        for venue in ("", "<x>", "Kalshi", "a b", "v" * 49, "paper\n", Venue("paper")):
            with self.subTest(venue=ascii(venue)[:16]):
                self.assertEqual(filter_venue_rows({"venue": str(venue), "qty": 1}, venue), ({}, True))

    def test_a_container_that_raises_while_it_is_read_is_withheld(self) -> None:
        class RaisingItems(LyingMapping):
            def items(self):
                raise OSError("offline")

        class RaisingList(list):
            def __iter__(self):
                raise OSError("offline")

        for bad in (RaisingItems({"qty": 1}), RaisingList([1])):
            with self.subTest(kind=type(bad).__name__):
                self.assertEqual(filter_venue_rows({"venue": "paper", "rows": bad, "qty": 2}, "paper"),
                                 ({"venue": "paper", "qty": 2}, True))
        self.assertEqual(filter_venue_rows(RaisingItems({"qty": 1}), "paper"), ({}, True))

    def test_an_interrupt_is_never_taken_for_a_bad_container(self) -> None:
        class Interrupted(LyingMapping):
            def items(self):
                raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            filter_venue_rows({"venue": "paper", "rows": Interrupted({})}, "paper")

    def test_a_container_that_holds_itself_is_read_once(self) -> None:
        loop = CountedLoop()
        loop.extend([loop, loop])
        self.assertEqual(filter_venue_rows({"venue": "paper", "rows": loop}, "paper"),
                         ({"venue": "paper", "rows": []}, True))
        self.assertEqual(loop.reads, 1)
        own: dict = {"venue": "paper", "qty": 1}
        own["self"] = own
        self.assertEqual(filter_venue_rows(own, "paper"), ({"venue": "paper", "qty": 1}, True))
        # The same container twice side by side is not a loop.
        shared = {"qty": 1}
        self.assertEqual(filter_venue_rows({"venue": "paper", "a": shared, "b": shared}, "paper"),
                         ({"venue": "paper", "a": {"qty": 1}, "b": {"qty": 1}}, False))

    def test_only_exact_json_scalars_are_kept(self) -> None:
        class Text(str):
            pass

        class Whole(int):
            pass

        class Real(float):
            pass

        for value in (Text("x"), Whole(1), Real(1.0), {1}, b"x"):
            with self.subTest(kind=type(value).__name__):
                self.assertEqual(filter_venue_rows({"venue": "paper", "v": value}, "paper"), ({"venue": "paper"}, True))
                self.assertEqual(filter_venue_rows({"errors": [value]}, "paper"), ({"errors": []}, True))
        exact = {"venue": "paper", "a": "x", "b": 1, "c": 1.5, "d": True, "e": None, "f": float("inf")}
        self.assertEqual(filter_venue_rows(exact, "paper"), (exact, False))

    def test_what_is_kept_is_a_copy(self) -> None:
        response = {"venue": "paper", "rows": [{"qty": 1}], "errors": [{"code": "E"}]}
        kept, _ = filter_venue_rows(response, "paper")
        kept["rows"][0]["qty"] = 2
        kept["errors"].clear()
        self.assertEqual(response, {"venue": "paper", "rows": [{"qty": 1}], "errors": [{"code": "E"}]})


DRIVER = r"""
import fs from "node:fs";
import { renderApproval } from "./views.js";
import { listAllRuns } from "./model.js";
import { ActionError, makeActions } from "./actions.js";
import { field, sanitize } from "./sanitize.js";

class Elem {
  constructor(tag) { this.tag = tag; this.children = []; this.own = ""; }
  setAttribute() {}
  addEventListener() {}
  set textContent(value) { this.own = String(value); }
  get textContent() { return this.own + this.children.map((c) => c.textContent).join(""); }
  appendChild(node) { this.children.push(node); return node; }
  replaceChildren(...nodes) { this.children = nodes; }
}
const doc = { createElement: (tag) => new Elem(tag) };
const buttons = (node) => node.children.reduce((n, c) => n + buttons(c), node.tag === "button" ? 1 : 0);
const cases = JSON.parse(fs.readFileSync(new URL("./cases.json", import.meta.url), "utf8"));
const actions = makeActions(() => "desktop-0.1");
function answered(rendered) {
  const approval = { approval_id: "apr-1", digest: "0".repeat(64), revision: 1, rendered };
  try {
    return actions["approval.answer"]({ approval, answer: "approve" }).method;
  } catch (error) {
    if (error instanceof ActionError) return error.message;
    throw error;
  }
}
const out = { sanitize: cases.texts.map(sanitize), field: cases.texts.map(field), approvals: [], walks: [] };
for (const rendered of cases.approvals) {
  const region = new Elem("aside");
  const count = renderApproval(doc, region, { rendered }, {});
  out.approvals.push([count, buttons(region), region.textContent, answered(rendered)]);
}
for (const { params, pages } of cases.walks) {
  let at = 0;
  out.walks.push(await listAllRuns(async () => pages[at++], params));
}
process.stdout.write(JSON.stringify(out));
"""

BLANK = ([{"trust": "trusted", "text": ""}], [{"trust": "trusted", "text": " \t "}], [{"text": "\u3000\u00a0"}],
         [{"text": "\u2800"}], [{}], [{"trust": "trusted"}], [{"text": None}], [{"text": {}}], [{"text": 7}],
         [{"text": ""}, {"text": "  "}], [], [None, 1, []], *([{"text": text}] for text in UNSEEN),
         [{"text": text} for text in UNSEEN])
READABLE = (*([{"text": text}] for text in SEEN), [{"text": "\u180b"}, {"text": "\u202e"}],
            *([{"text": mark}] for mark in ("\u00ad", "\u2060", "\u3164", "\ufe0f", "\n", ESC + "[2J")),
            [{"trust": "trusted", "text": "Run a command"}], [{"text": ""}, {"text": "rm -rf build"}],
            [{"text": "\u200b"}], [{"text": "\u5220\u9664"}])
UNSHOWN = "an answer needs the request as it was shown"


def _run(run_id: str) -> dict:
    return {"run_id": run_id}


WALKS = (
    ({"after": "m"}, [{"code": "ok", "runs": [_run("b")], "next_after": "b"}, {"code": "ok", "runs": [_run("c")]}]),
    ({"after": "b"}, [{"code": "ok", "runs": [_run("b")], "next_after": "b"}, {"code": "ok", "runs": []}]),
    ({"after": 5}, [{"code": "ok", "runs": [_run("b")], "next_after": "b"}, {"code": "ok", "runs": []}]),
    ({"after": "a"}, [{"code": "ok", "runs": [_run("b")], "next_after": "b"}, {"code": "ok", "runs": [_run("c")]}]),
    ({}, [{"code": "ok", "runs": [_run("b")], "next_after": "b"}, {"code": "ok", "runs": [_run("c")]}]),
    ({}, [{"code": "ok", "runs": [_run("b")], "next_after": "b"},
          {"code": "ok", "runs": [_run("a")], "next_after": "a"}]),
)


def texts() -> list[str]:
    """Escapes cut by escapes, then seeded mixes of every character the sanitizer's states turn on."""
    fixed = [ESC + mid + ESC + end for mid in (" ", "!", "#", "(", "/", " !", "") for end in
             ("]52;c;SECRET\x07after", "[2Jafter", "Psecret" + ESC + "\\after", "", ESC, "c", "\x18x", " Fx")]
    alphabet = [ESC, ESC, ESC, "[", "]", "P", "\\", "^", "_", "X", ";", "0", "5", "2", "m", " ", "#", "(", ")", "\x07",
                "\x18", "\x1a", "\r", "\n", "\t", "\x9b", "\x9c", "\x9d", "\x90", "A", "~", "!", "/", "\x7f", "\u202e",
                "\u200b", "\u0663", "\U0001f600"]
    rng = random.Random(20261230)
    return fixed + ["".join(rng.choice(alphabet) for _ in range(rng.randint(1, 12))) for _ in range(6000)]


class WorkspaceViewTests(unittest.TestCase):
    """What the served view modules do, and (always) that the guard is in the served source."""

    seen: dict | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls.texts = texts()
        node = shutil.which("node")
        if node is None:
            return
        with tempfile.TemporaryDirectory(prefix="gui-views-bounds-") as name:
            folder = Path(name)
            files = {"package.json": '{"type":"module"}\n', "sanitize.js": SANITIZE_JS, "model.js": MODEL_JS,
                     "views.js": VIEWS_JS, "driver.js": DRIVER,
                     "actions.js": (DESKTOP_JS / "actions.js").read_text(encoding="ascii"),
                     "cases.json": json.dumps({"texts": cls.texts, "approvals": [*BLANK, *READABLE],
                                               "walks": [{"params": p, "pages": pages} for p, pages in WALKS]})}
            for file, text in files.items():
                (folder / file).write_bytes(text.encode("ascii"))
            run = subprocess.run([node, str(folder / "driver.js")], capture_output=True, encoding="utf-8",
                                 timeout=60, check=False)
        if run.returncode != 0:
            raise AssertionError(run.stderr)
        cls.seen = json.loads(run.stdout)

    def test_an_escape_cut_by_another_escape_is_read_as_the_tui_reads_it(self) -> None:
        cut = ESC + " " + ESC + "]52;c;SECRET\x07after"
        self.assertEqual(sanitize(cut), "\u27e6ESC\u27e7\u27e6OSC 52\u27e7after")
        if self.seen is not None:
            self.assertNotIn("SECRET", self.seen["sanitize"][self.texts.index(cut)])
            for text, shown, on_one_row in zip(self.texts, self.seen["sanitize"], self.seen["field"], strict=True):
                self.assertEqual(shown, sanitize(text), ascii(text))
                self.assertEqual(on_one_row, field(text), ascii(text))
        self.assertIn('if (o === ESC) this.begin(AFTER_ESC, "ESC"); // an ESC here opens the next escape', SANITIZE_JS)

    def test_an_approval_that_shows_nothing_to_read_has_no_answer_buttons(self) -> None:
        drawn = [] if self.seen is None else self.seen["approvals"]
        if self.seen is not None:
            self.assertEqual(len(drawn), len(BLANK) + len(READABLE))
        for rendered, (count, buttons, text, answered) in zip(BLANK, drawn):
            with self.subTest(blank=ascii(rendered)[:60]):
                self.assertEqual((count, buttons, answered), (0, 0, UNSHOWN))
                self.assertIn("No approval request is open.", text)
        for rendered, (count, buttons, text, answered) in zip(READABLE, drawn[len(BLANK):]):
            with self.subTest(readable=ascii(rendered)):
                self.assertEqual((count, buttons, answered), (len(rendered), 2, "approval.answer"))
                self.assertNotIn("No approval request is open.", text)
        self.assertIn("if (!legible) {", VIEWS_JS)
        self.assertIn("legible = legible || legibleLine(line);", VIEWS_JS)
        self.assertIn('typeof line.text === "string" && LEGIBLE.test(field(line.text));', MODEL_JS)
        self.assertIn("[\\p{L}\\p{N}\\p{P}\\p{S}]/u;", MODEL_JS)
        self.assertIn("approval.rendered.some(legibleLine)", (DESKTOP_JS / "actions.js").read_text(encoding="ascii"))
        self.assertNotIn("if (!list.children.length) {", VIEWS_JS)

    def test_a_run_walk_must_move_past_the_callers_own_cursor(self) -> None:
        expected = []
        for params, pages in WALKS:
            left = iter(copy.deepcopy(pages))
            expected.append(list_all_runs(lambda _method, _params, left=left: next(left), params))
        self.assertEqual([answer["code"] for answer in expected],
                         ["list_incomplete", "list_incomplete", "list_incomplete", "ok", "ok", "list_incomplete"])
        if self.seen is not None:
            self.assertEqual(self.seen["walks"], expected)
        self.assertIn("let cursor = base.after ?? null;", MODEL_JS)
        self.assertIn('typeof cursor !== "string" || !(nxt > cursor)', MODEL_JS)


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict]] = []
        self.inline: list[str] = []
        self._raw = False

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        self._raw = tag in ("script", "style")

    def handle_endtag(self, tag):
        self._raw = False

    def handle_data(self, data):
        if self._raw and data.strip():
            self.inline.append(data)


class WorkspacePageTests(unittest.TestCase):
    """The page and its stylesheet are constants: no way in for a value, and nothing the policy would block."""

    def test_the_page_holds_no_inline_code_and_loads_only_its_own_files(self) -> None:
        page = _Page()
        page.feed(PAGE_HTML)
        page.close()
        self.assertEqual(page.inline, [])
        ids = [attrs["id"] for _, attrs in page.tags if "id" in attrs]
        self.assertEqual(len(ids), len(set(ids)))
        for tag, attrs in page.tags:
            with self.subTest(tag=tag, id=attrs.get("id")):
                self.assertFalse([name for name in attrs if name.startswith("on") or name in ("style", "srcdoc")])
                for name in ("src", "href", "action", "formaction"):
                    if name in attrs:
                        self.assertRegex(attrs[name], r"\A(?:/(?!/)|#)[a-z./-]*\Z")
        for name in ("for", "aria-controls", "aria-labelledby"):
            for _, attrs in page.tags:
                if name in attrs:
                    self.assertIn(attrs[name], ids)

    def test_the_stylesheet_fetches_nothing(self) -> None:
        for word in ("url(", "@import", "expression(", "</", "\r", "\x00"):
            self.assertNotIn(word, APP_CSS.lower())
        self.assertTrue(APP_CSS.isascii() and PAGE_HTML.isascii())
        self.assertEqual(APP_CSS.count("{"), APP_CSS.count("}"))


if __name__ == "__main__":
    unittest.main()
