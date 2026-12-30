"""Contracts for linear think-block counting and for lone surrogates in workspace flight capture.

``_REF_THINK_RE`` and ``_ref_prose`` keep the original algorithms. The shipped code must agree with them
on every text the original could handle. Linear work is proven by adding up the characters each search
walks over, which does not depend on the host; the wall-clock bound is a second, very loose check.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import random
import re
import tempfile
import time
import tracemalloc
import unittest
from unittest import mock

from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _flight_workspace_capture as ws_capture
from recursion_core.workspace import split_rubric
from recursion_core.workspace._types import (
    AmbientBoundary, BoundarySnapshot, EvidenceProvenance, FlightBundle, canonical_json,
)
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric
from recursion_core.workspace.tests import test_flight_workspace_capture as live

_REF_THINK_RE = re.compile(r"<(?:thinking|thought|reasoning)>.*?</(?:thinking|thought|reasoning)>",
                           re.IGNORECASE | re.DOTALL)
_NAMES = ("thinking", "thought", "reasoning")
# re.IGNORECASE also folds these: long s, dotted and dotless i, Kelvin sign.
_FOLDED = ("rea\u017foning", "th\u0130nking", "th\u0131nking", "thin\u212aing", "THOUGHT", "ThInKiNg")


def _ref_count(text):
    return len(_REF_THINK_RE.findall(text))


def _ref_prose(raw, limit):
    """The original prose bound. Only used with text that has a UTF-8 form."""
    if type(raw) is not str or not raw or "\x00" in raw:
        return ""
    enc = raw.encode("utf-8")
    return enc[:limit].decode("utf-8", "ignore") if len(enc) > limit else raw


def _escaped(text):
    return "".join(f"\\u{ord(c):04x}" if "\ud800" <= c <= "\udfff" else c for c in text)


def _bundle(cot="", claim="", files=None):
    mount = Mount(snapshot_from_files(files or {"/a.txt": b"x"}))
    head = mount.main.head
    boundary = BoundarySnapshot(
        pre_state_hash="0" * 64, post_state_hash="1" * 64, boundary_pre_hash="0" * 64,
        boundary_post_hash="1" * 64, pre_generation=0, post_generation=0, total_workspace_files=0,
        read_set=(), write_set=(), read_pre_values={}, write_pre_values={}, write_post_values={},
        content_blobs={}, dir_listings=(),
    )
    return FlightBundle(
        "test", "run", "pass", False, AmbientBoundary.create(), boundary, (), claim, cot,
        t0_mount=mount, t0_head=head, post_head=head,
    )


class _CountingPattern:
    """Wraps a compiled pattern and adds up the characters its searches walk over."""

    def __init__(self, pattern, log):
        self._pattern, self._log = pattern, log

    def search(self, text, pos=0):
        found = self._pattern.search(text, pos)
        self._log.append((len(text) if found is None else found.end()) - pos)
        return found


def _hostile(size):
    """Texts of at least ``size`` characters. All but the last two are quadratic for the original."""
    def fill(unit):
        return unit * (size // len(unit) + 1)

    cases = {f"open {name}": fill(f"<{name}>") for name in _NAMES}
    cases.update({
        "mixed openers": fill("<thinking><Thought><REASONING>"),
        "openers and newlines": fill("<thought>\n \t"),
        "one pair then openers": "<thinking>x</thought>" + fill("<thinking>"),
        "openers and cut closers": fill("<thinking></thinking"),
        "openers then one closer": fill("<thinking>") + "</reasoning>",
        "dense pairs": fill("<thinking></thinking>"),
    })
    return cases


class ThinkBlockCountTests(unittest.TestCase):
    def assert_same(self, text):
        self.assertEqual(split_rubric._count_think_blocks(text), _ref_count(text), ascii(text))

    def test_named_cases_match_the_original(self):
        for text in (
            "", "<", "</", "<thinking>", "</thinking>", "</thinking><thinking>", "<thinking></thinking>",
            "<thinking></thought>", "<thinking><thought></thought></thinking>", "<thinking></thinking></thinking>",
            "<<thinking>></thinking>", "<thinking></ thinking>", "< thinking></thinking>", "<thinkin></thinkin>",
            "<thinking>\r\n\x00\u2028</reasoning>", "<thinking></<thinking></thinking>", "<thinking>\ud800</thinking>",
            "<reasoning>a</reasoning>b<thought>c</thought>", "<thinking/></thinking>",
        ):
            self.assert_same(text)
        for name in _NAMES + _FOLDED:
            for other in _NAMES + _FOLDED:
                self.assert_same(f"<{name}>x</{other}>")
                self.assert_same(f"</{name}><{other}></{name}><{name}>")

    def test_random_tag_soup_matches_the_original(self):
        rng = random.Random(238)
        tags = [f"<{n}>" for n in _NAMES + _FOLDED] + [f"</{n}>" for n in _NAMES + _FOLDED]
        noise = ["<", ">", "/", "</", " ", "\n", "\r", "\x00", "think", "thinking", "x", "\u00e9", "\ud800",
                 "<thinking", "</thought", "<//thinking>", "\U0001f600"]
        total = 0
        for _ in range(6000):
            pool = tags if rng.random() < 0.3 else tags + noise * 2
            text = "".join(rng.choices(pool, k=rng.randrange(24)))
            if text and rng.random() < 0.3:
                cut = rng.randrange(len(text))
                text = text[:cut] + text[cut + 1:]
            self.assert_same(text)
            total += _ref_count(text)
        self.assertGreater(total, 2000)

    def test_stats_and_verdict_match_the_original(self):
        rng = random.Random(1164)
        words = ["<thinking>", "</thinking>", "<thought>", "</reasoning>", "updated ", "failed ", "\u00e9", "\n"]
        rubric = SplitRubric((RubricCheck("a", "file_exists", path="/a.txt"),
                              RubricCheck("b", "file_exists", path="/missing.txt")))
        for _ in range(150):
            cot, claim = ("".join(rng.choices(words, k=rng.randrange(12))) for _ in range(2))
            bundle = _bundle(cot, claim)
            _, stats = split_rubric.strip_cot_and_prose(bundle)
            self.assertEqual(stats, split_rubric.StrippedProseStats(
                len(cot.encode("utf-8")), len(claim.encode("utf-8")), _ref_count(cot) + _ref_count(claim)))
            shipped = rubric.grade(bundle).to_dict()
            with mock.patch.object(split_rubric, "_count_think_blocks", _ref_count):
                self.assertEqual(shipped, rubric.grade(bundle).to_dict())

    def test_searches_walk_each_text_at_most_twice(self):
        for size in (2_000, 20_000, 60_000):
            for label, text in _hostile(size).items():
                log = []
                with self.subTest(label, size=size), \
                        mock.patch.object(split_rubric, "_THINK_OPEN_RE",
                                          _CountingPattern(split_rubric._THINK_OPEN_RE, log)), \
                        mock.patch.object(split_rubric, "_THINK_CLOSE_RE",
                                          _CountingPattern(split_rubric._THINK_CLOSE_RE, log)):
                    split_rubric._count_think_blocks(text)
                    self.assertGreater(len(log), 0)
                    self.assertLessEqual(sum(log), 2 * len(text))

    def test_the_tag_patterns_cannot_backtrack(self):
        for pattern in (split_rubric._THINK_OPEN_RE, split_rubric._THINK_CLOSE_RE):
            self.assertIsNone(re.search(r"[*+{?](?!:)", pattern.pattern), pattern.pattern)

    def test_hostile_100kb_text_takes_under_fifty_milliseconds(self):
        # At this size the original needs over a second on each quadratic text; a slow shared runner needs
        # about 6 ms for the shipped code. At 20 KB the original needs only about 0.1 s, too near the bound.
        for label, text in _hostile(102_400).items():
            best, give_up = 1.0, time.perf_counter() + 0.5  # retry past scheduler noise, but fail quickly
            while best >= 0.05 and time.perf_counter() < give_up:
                start = time.perf_counter()
                split_rubric._count_think_blocks(text)
                best = min(best, time.perf_counter() - start)
            with self.subTest(label):
                self.assertLess(best, 0.05)

    def test_counting_does_not_copy_the_text(self):
        text = "<thinking>" + "x" * 1_000_000 + "</thinking>"
        split_rubric._count_think_blocks(text)
        tracemalloc.start()
        try:
            before = tracemalloc.get_traced_memory()[0]
            self.assertEqual(split_rubric._count_think_blocks(text), 1)
            peak = tracemalloc.get_traced_memory()[1] - before
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 16_384)


class ResultMetadataSurrogateTests(unittest.TestCase):
    def test_every_lone_surrogate_becomes_its_visible_escape(self):
        for code in range(0xD800, 0xE000):
            text = f"a{chr(code)}b"
            want = f"a\\u{code:04x}b"
            result = {"status": text, "code": text, "assistant_claim": text, "cot_trace": text}
            self.assertEqual(ws_capture.safe_extract_result_metadata(result, max_prose_bytes=64),
                             (True, {"status": want, "code": want}, want, want))

    def test_random_text_is_encodable_bounded_and_unchanged_when_valid(self):
        rng = random.Random(4)
        valid = ["a", "\\", "\n", "\u00e9", "\u20ac", "\U0001f600", "\\ud800", "\x7f"]
        for index in range(4000):
            pool = valid if index % 2 else valid + ["\ud800", "\udbff", "\udc00", "\udfff", "\udc80"]
            text = "".join(rng.choices(pool, k=rng.randrange(20)))
            limit = rng.randrange(1, 50)
            _, safe, claim, cot = ws_capture.safe_extract_result_metadata(
                {"status": text, "text": text, "cot_trace": text}, max_prose_bytes=limit)
            want = _ref_prose(_escaped(text), limit)
            self.assertEqual((safe["status"], claim, cot), (_escaped(text), want, want), ascii(text))
            self.assertLessEqual(len(claim.encode("utf-8")), limit)
            json.dumps(safe, ensure_ascii=False).encode("utf-8")

    def test_other_result_shapes_are_unchanged(self):
        extract = ws_capture.safe_extract_result_metadata
        self.assertEqual(extract(None, max_prose_bytes=9), (False, None, "", ""))
        self.assertEqual(extract({}, max_prose_bytes=9), (False, {"status": "", "code": None}, "", ""))
        self.assertEqual(extract({"status": 7, "exit_code": 2, "text": "\x00\ud800", "cot_trace": b"x"}, max_prose_bytes=9),
                         (True, {"status": "7", "code": None, "exit_code": 2}, "", ""))


class LiveRunSurrogateTests(unittest.TestCase):
    def test_a_failed_run_with_surrogates_is_recorded_and_replays(self):
        with tempfile.TemporaryDirectory(prefix="w4o-rubric-") as tmp:
            state_dir = pathlib.Path(tmp)
            ws = state_dir / "workspaces" / "ws"
            ws.mkdir(parents=True)
            (ws / "a.txt").write_bytes(b"one")
            hooks, control, starter, ctx, store = live._make_live_control(state_dir)
            try:
                started = control.call("run.start", {
                    "tenant": "t1", "engine": "codex", "prompt": "p", "workspace_dir": str(ws)})
                self.assertEqual(started["code"], "started", started)
                rid = started["run"]["run_id"]
                (ws / "a.txt").write_bytes(b"two")
                starter.emit_result(rid, {
                    "status": "error\ud800", "code": "bad\udfff", "exit_code": 1,
                    "assistant_claim": "Updated \ud83d it", "cot_trace": "<thinking>\udc00</thinking>"})
                for cold in (False, True):
                    rep = control.call("flight.replay", {"bundle_id": rid, "cold_reload": cold})
                    self.assertEqual((rep["code"], rep["drift"]), ("ok", 0.0), rep)
                row = control.call("flight.list", {})["bundles"][0]
                self.assertEqual((row["bundle_id"], row["outcome"]), (rid, "fail"))
                self.assertIn("/run/result.json", row["touched_paths"])
                self.assertIn("/workspace/a.txt", row["touched_paths"])
            finally:
                live._teardown(hooks, ctx, store)
            docs = [json.loads(p.read_bytes()) for p in (state_dir / "flight").rglob("*.json")
                    if b'"assistant_claim"' in p.read_bytes()]
            self.assertEqual([(d["assistant_claim"], d["cot_trace"]) for d in docs],
                             [("Updated \\ud83d it", "<thinking>\\udc00</thinking>")])
            blobs = [base64.b64decode(b) for b in docs[0]["bundle"]["boundary"]["blobs_b64"].values()]
            self.assertIn({"status": "error\\ud800", "code": "bad\\udfff", "exit_code": 1},
                          [json.loads(b) for b in blobs if b.startswith(b"{")])


class CapturedPathSurrogateTests(unittest.TestCase):
    def test_a_surrogate_file_name_is_skipped_and_listed(self):
        with tempfile.TemporaryDirectory(prefix="w4o-rubric-") as tmp:
            root = pathlib.Path(tmp)
            (root / "ok.txt").write_bytes(b"ok")
            names = ["bad\udcff.txt"]
            try:
                (root / names[0]).write_bytes(b"x")  # NTFS keeps the surrogate, Linux keeps byte 0xff
            except OSError:
                names = []  # APFS refuses the name; the scan-state case below still covers it
            snap = ws_capture.capture_workspace_snapshot(os.path.realpath(root))
        self.assertEqual(list(snap.files), ["/workspace/ok.txt"])
        self.assertEqual(list(snap.skipped_files),
                         [{"path": "bad\\udcff.txt", "reason": "name_excluded"} for _ in names])
        canonical_json(snap.to_manifest_dict()).encode("ascii")

    def test_the_scan_state_never_admits_a_surrogate_name(self):
        state = ws_capture._ScanState(8, 8, 8)
        for name in ("\ud800", "a\udfffb", "\ud83d\ude00"):
            self.assertIsNone(state.reserve_name("/workspace", name, name))
            self.assertIsNone(state.check_dir_entry("/workspace", name, name, 1))
        self.assertEqual((state.skipped_paths, state.seen_lower, state.skipped_count), (set(), {}, 6))
        self.assertTrue(all(row["path"].isascii() for row in state.skipped_files))

    def test_a_surrogate_root_is_refused_with_a_stable_code(self):
        root = os.path.join(os.path.realpath(tempfile.gettempdir()), "w4o-rubric-missing-\ud800")
        with self.assertRaises(ws_capture.WorkspaceCaptureRefused) as caught:
            ws_capture.capture_workspace_snapshot(root)
        self.assertEqual(caught.exception.code, "unreadable_root")
        str(caught.exception).encode("ascii")
        failure = UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")  # what POSIX raises
        with mock.patch.object(ws_capture, "_is_link_or_reparse", side_effect=failure), \
                self.assertRaises(ws_capture.WorkspaceCaptureRefused) as caught:
            ws_capture.capture_workspace_snapshot(root)
        self.assertEqual(caught.exception.code, "unreadable_root")


class ProvenanceEnvelopeSurrogateTests(unittest.TestCase):
    def setUp(self):
        self.data = b"data"
        self.sha = hashlib.sha256(self.data).hexdigest()
        self.prov = EvidenceProvenance(
            (("/d/f", self.sha),), ("/gone",), (("/d", (("f", "file"), ("sub", "dir"))),), ((self.sha, self.data),))

    def test_valid_envelopes_round_trip(self):
        raw = json.loads(canonical_json(ws_capture.serialize_provenance_envelope(self.prov, {})))
        self.assertEqual(ws_capture.deserialize_provenance_envelope(raw, {}), self.prov)

    def test_a_surrogate_in_any_field_is_refused_with_an_encodable_error(self):
        bad = "x\ud800"
        edits = {
            "known_contents": [["/" + bad, self.sha]], "known_absent": ["/" + bad],
            "known_dirs": {"/d": [[bad, "file"]]}, "blob_shas": [self.sha, bad],
            "extra_blobs_b64": {self.sha: bad},
        }
        edits_list = [*edits.items(), ("known_dirs", {"/" + bad: []}), ("known_contents", [["/d/f", bad]]),
                      ("known_dirs", {"/d": [["f", bad]]}), ("extra_blobs_b64", {bad: ""})]
        for field, value in edits_list:
            raw = ws_capture.serialize_provenance_envelope(self.prov, {})
            raw[field] = value
            with self.subTest(field, value=ascii(value)), self.assertRaises(ValueError) as caught:
                ws_capture.deserialize_provenance_envelope(raw, {})
            self.assertNotIsInstance(caught.exception, UnicodeError)
            str(caught.exception).encode("utf-8")


if __name__ == "__main__":
    unittest.main()
