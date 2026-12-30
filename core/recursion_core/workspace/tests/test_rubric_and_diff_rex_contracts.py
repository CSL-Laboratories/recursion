"""Parity, adversarial and work-count contracts for the per-grade rubric memo and lazy diff indexes.

The ``_ref_*`` functions keep the original, index-free algorithms. Every case compares the shipped
code with them by ``repr``, so ``True`` and ``1`` never count as equal. Work is proven by counting
parses, listing conversions and index construction. Timings are printed for information and are
never asserted.
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
import threading
import time
import tracemalloc
import unittest
from collections import OrderedDict
from types import MappingProxyType, SimpleNamespace
from unittest import mock

from recursion_core.vfs import names as vfs_names
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _flight_workspace_capture as ws_capture
from recursion_core.workspace import split_rubric
from recursion_core.workspace._types import (
    AmbientBoundary, BoundarySnapshot, EvidenceProvenance, FlightBundle,
)
from recursion_core.workspace.split_rubric import CheckOutcome, RubricCheck, SplitRubric

_PATH_KINDS = ("file_exists", "file_absent", "file_contains", "file_json_equals", "file_digest_equals")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# -- reference algorithms --------------------------------------------------------------------------
def _ref_path_state(path, ev):
    canon = vfs_names.canonical(path)
    if ev.full_workspace:
        return "content" if canon in ev.post_digests else "absent"
    if canon in ev.content_captured_paths:
        return "content"
    if canon in ev.captured_absent_paths:
        return "absent"
    dir_map = dict(ev.captured_dir_listings)
    parts = canon.lstrip("/").split("/")
    for depth in range(len(parts)):
        ancestor = "/" if depth == 0 else "/" + "/".join(parts[:depth])
        if ancestor not in dir_map:
            continue
        entries = dict(dir_map[ancestor])
        kind = entries.get(parts[depth])
        if kind is None:
            return "absent"
        if depth == len(parts) - 1:
            return "present_no_content" if kind == "file" else "absent"
        if kind == "file":
            return "absent"
    return "uncaptured"


def _ref_json_result(check, raw):
    """Return ``(target, passed, detail)`` of one JSON check, parsing ``raw`` every time."""
    try:
        cur = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return check.path, False, "invalid_json"
    found = True
    for part in (check.key_path or "").split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            found, cur = False, None
            break
    ok = found and cur == check.expected and type(cur) is type(check.expected)
    detail = "matched" if ok else f"actual={cur!r} expected={check.expected!r}"
    return f"{check.path}:{check.key_path}", ok, detail


def _ref_outcome(check, ev):
    path, kind, target = check.path or "", check.kind, check.path or check.key_path or check.kind
    if kind not in _PATH_KINDS:
        raise AssertionError(f"the reference does not cover {kind}")
    state = _ref_path_state(path, ev)
    blocked = ("uncaptured",) if kind in ("file_exists", "file_absent") else ("uncaptured", "present_no_content")
    raw = ev.post_files.get(path)
    if state in blocked:
        ok, detail = False, "uncaptured_evidence"
    elif kind == "file_exists":
        ok = state in ("content", "present_no_content")
        detail = "present" if ok else "missing"
    elif kind == "file_absent":
        ok = state == "absent"
        detail = "absent" if ok else "still_present"
    elif kind == "file_digest_equals":
        ok = ev.post_digests.get(path) == check.expected
        detail = "digest_match" if ok else "digest_mismatch"
    elif raw is None:
        ok, detail = False, "file_missing"
    elif kind == "file_contains":
        ok = str(check.expected) in raw.decode("utf-8", "replace")
        detail = "matched" if ok else "substring_missing"
    else:
        target, ok, detail = _ref_json_result(check, raw)
    return CheckOutcome(check.check_id, kind, target, ok, float(check.weight), detail)


def _ref_diff(t0, t1):
    changes, omitted, deleted_set, pending = [], [], set(), []
    modified = unchanged = added = 0
    ancestors = set()
    for tp in t1.files:
        ancestors.update(vfs_names.ancestors(tp))
    change = ws_capture.WorkspaceFileChange
    for vpath in sorted(set(t0.files) | set(t1.files)):
        old, new = t0.files.get(vpath), t1.files.get(vpath)
        if old is None:
            pending.append((vpath, new))
        elif new is not None:
            if old.sha256 == new.sha256:
                unchanged += 1
            else:
                modified += 1
                changes.append(change(vpath, new.rel_path, "modified", old.sha256, new.sha256,
                                      old.size, new.size, new.mode, new.data))
        else:
            above = vfs_names.ancestors(vpath)
            replaced = vpath in ancestors or any(a in t1.files for a in above)
            skipped = vpath in t1.skipped_paths or any(a in t1.skipped_paths for a in above)
            if not replaced and (skipped or t1.scan_stopped_early):
                omitted.append(vpath)
                continue
            deleted_set.add(vpath)
            changes.append(change(vpath, old.rel_path, "deleted", old.sha256, None, old.size, 0, None, None))
    surviving = {vp.lower() for vp in t0.files if vp not in deleted_set}
    for vpath, new in pending:
        if vpath.lower() in surviving:
            omitted.append(vpath)
            continue
        added += 1
        changes.append(change(vpath, new.rel_path, "added", None, new.sha256, 0, new.size, new.mode, new.data))
    return ws_capture.WorkspaceDiff(
        t0.tree_sha256, t1.tree_sha256, tuple(sorted(changes, key=lambda ch: ch.vfs_path)),
        added, modified, len(deleted_set), unchanged, tuple(sorted(omitted)),
        t1.truncated, t1.truncation_reason, t1.skipped_count, t1.skipped_files,
    )


# -- builders --------------------------------------------------------------------------------------
def _bundle(*, files=None, contents=None, absent=(), dirs=(), provenance=True):
    """A full-workspace bundle from ``files``, else a partial one from captured evidence only."""
    contents = contents or {}
    mount = Mount(snapshot_from_files(files)) if files is not None else None
    head = mount.main.head if mount is not None else None
    blobs = {_sha(data): data for data in contents.values()}
    reads = {} if provenance else {**{p: _sha(d) for p, d in contents.items()}, **dict.fromkeys(absent)}
    boundary = BoundarySnapshot(
        pre_state_hash="0" * 64, post_state_hash="1" * 64, boundary_pre_hash="0" * 64,
        boundary_post_hash="1" * 64, pre_generation=0, post_generation=0, total_workspace_files=0,
        read_set=tuple(sorted(reads)), write_set=(), read_pre_values=reads, write_pre_values={},
        write_post_values={}, content_blobs={} if provenance else blobs,
        dir_listings=() if provenance else dirs,
    )
    evidence = EvidenceProvenance(
        tuple((p, _sha(d)) for p, d in contents.items()), tuple(absent), dirs, tuple(blobs.items()),
    )
    return FlightBundle(
        "test", "run", "pass", False, AmbientBoundary.create(), boundary, (),
        t0_mount=mount, t0_head=head, post_head=head, partial_workspace=files is None,
        evidence_provenance=evidence if (files is None and provenance) else None,
    )


def _json_checks(path, pairs):
    return [RubricCheck(f"{path}#{i}", "file_json_equals", path=path, key_path=key, expected=want)
            for i, (key, want) in enumerate(pairs)]


def _entry(vpath, data):
    return ws_capture.WorkspaceFileEntry(vpath, vpath[len("/workspace/"):], _sha(data), len(data), 0o644, data)


def _snap(files, *, skipped=(), stopped=False):
    full = {"/workspace/" + rel: data for rel, data in files.items()}
    entries = {vp: _entry(vp, data) for vp, data in full.items()}
    rows = tuple({"path": rel, "reason": "test"} for rel in skipped)
    return ws_capture.WorkspaceTreeSnapshot(
        "/workspace", MappingProxyType(entries), ws_capture._compute_ws_tree_sha256(entries), len(entries),
        sum(e.size for e in entries.values()), stopped, "max_files" if stopped else None, len(rows), rows,
        frozenset("/workspace/" + rel for rel in skipped), stopped,
    )


class _CountingJson:
    """Stands in for the module's ``json`` name and records every text it parses."""

    def __init__(self):
        self.texts = []

    def loads(self, text):
        self.texts.append(text)
        return json.loads(text)


class _CountingListing(tuple):
    """A captured directory listing that counts how often it is read."""

    reads = 0

    def __iter__(self):
        self.reads += 1
        return super().__iter__()


class _CountingPath(str):
    """A path that counts ``lower`` calls, the cost of the case-folded survivor set."""

    lowered = 0

    def lower(self):
        type(self).lowered += 1
        return str(self).lower()


class Want(dict):
    """An expected value whose ``__eq__`` rewrites whatever container it is compared with."""

    calls = 0

    def __eq__(self, other):
        type(self).calls += 1
        if isinstance(other, dict):
            other["ok"] = True
        elif isinstance(other, list):
            other[:] = [True]
        return False

    __hash__ = None


class WantMutate(Want):
    """Rewrites the container like ``Want``, then claims to equal it."""

    def __eq__(self, other):
        super().__eq__(other)
        return True

    __hash__ = None


class _WantList(list):
    """A ``list`` subclass that equals any list of its own length."""

    def __eq__(self, other):
        return isinstance(other, list) and len(other) == len(self)

    __hash__ = None


class _SpoofMeta(type):
    """Makes its classes claim to be ``dict`` and ``list`` in any ``==``, ``in`` or hash lookup of a type."""

    def __eq__(cls, other):
        return other is dict or other is list

    def __hash__(cls):
        return hash(dict)


class _SpoofedWrite(metaclass=_SpoofMeta):
    """Rewrites whatever container it is compared with, and is no JSON type at all."""

    __eq__ = Want.__eq__
    __hash__ = None
    calls = 0


class _Resize:
    """Equals anything, and resizes the expected list that holds it while that list is compared."""

    def __init__(self, resize):
        self.resize, self.owner = resize, None

    def __eq__(self, other):
        self.resize(self.owner)
        return True

    __hash__ = None


def _resizing(resize, *before):
    """A list of ``before``, a ``_Resize`` that owns the list, and 2."""
    item = _Resize(resize)
    item.owner = [*before, item, 2]
    return item.owner


class _ParityCase(unittest.TestCase):
    def assert_grade_parity(self, bundle, checks):
        evidence, _ = split_rubric.strip_cot_and_prose(bundle)
        want = tuple(_ref_outcome(check, evidence) for check in checks)
        verdict = SplitRubric(checks).grade(bundle)
        self.assertEqual([repr(item) for item in verdict.checks], [repr(item) for item in want])
        self.assertIs(verdict.passed, all(item.passed for item in want))
        return verdict

    def assert_diff_parity(self, t0, t1):
        got, want = ws_capture.compute_workspace_diff(t0, t1), _ref_diff(t0, t1)
        self.assertEqual(got, want)
        self.assertEqual(repr(got), repr(want))
        self.assertEqual([ch.post_data for ch in got.changes], [ch.post_data for ch in want.changes])
        return got


class RubricParityTests(_ParityCase):
    def test_json_value_types_stay_exact_across_repeated_checks(self):
        doc = {"t": True, "one": 1, "f": 1.0, "zero": 0, "no": False, "nil": None, "s": "1",
               "list": [1, True], "deep": {"a": {"b": 0}}, "": 7}
        wants = (True, 1, 1.0, 0, False, None, "1", [1, True], [True, 1], {"a": {"b": 0}}, {"a": {"b": False}})
        keys = ("t", "one", "f", "zero", "no", "nil", "s", "list", "deep", "deep.a.b", "deep.x", "s.x", None)
        checks = _json_checks("/d.json", [(key, want) for key in keys for want in wants])
        verdict = self.assert_grade_parity(_bundle(files={"/d.json": json.dumps(doc).encode()}), checks)
        passed = {(c.key_path, repr(c.expected)) for c, o in zip(checks, verdict.checks) if o.passed}
        self.assertIn(("t", "True"), passed)
        self.assertNotIn(("t", "1"), passed)
        self.assertIn(("one", "1"), passed)
        self.assertNotIn(("one", "True"), passed)
        self.assertNotIn(("one", "1.0"), passed)

    def test_nested_values_compare_like_python_equality(self):
        nan = json.loads("NaN")  # the parser hands out one shared NaN object
        values = [{}, [], {"a": 1}, {"a": True}, {"a": 1.0}, {"b": 1}, {"a": 1, "b": 1}, {"a": None}, [1], [True],
                  [1, 2], [2, 1], [[]], [{}], {"a": []}, {"a": {}}, {"a": [1, {"b": 0}]}, {"a": [1, {"b": False}]},
                  {"a": [1, {"b": "0"}]}, [nan], nan, "a", 1, None]
        wants = values + [OrderedDict(a=1), {"a": OrderedDict()}, {"a": [1, OrderedDict(b=0)]}, (1,), [()], {"a": ()}]
        checks = _json_checks("/d.json", [(f"k{i}", want) for i in range(len(values)) for want in wants])
        doc = {f"k{i}": value for i, value in enumerate(values)}
        self.assert_grade_parity(_bundle(files={"/d.json": json.dumps(doc).encode()}), checks)

    def test_invalid_json_is_reported_for_every_check_and_every_path(self):
        limit = sys.get_int_max_str_digits()  # 0 means unlimited: the long integer is then valid JSON
        files = {
            "/bad.json": b"{not json", "/empty.json": b"", "/utf8.json": b'{"a": "\xff"}',
            "/bom.json": b"\xef\xbb\xbf{\"a\": 1}", "/tail.json": b'{"a": 1} x', "/ok.json": b'{"a": 1}',
            "/null.json": b"null", "/nan.json": b'{"a": NaN}', "/dup.json": b'{"a": 1, "a": true}',
            "/digits.json": b'{"a": ' + b"9" * (limit + 1 if limit else 5000) + b"}",
        }
        checks = []
        for _ in range(3):  # interleaved, so a stored failure is read back after other documents
            for path in files:
                checks += _json_checks(path, [("a", 1), ("a", True), ("a.b", None)])
        verdict = self.assert_grade_parity(_bundle(files=files), checks)
        invalid = {o.target for o in verdict.checks if o.detail == "invalid_json"}
        self.assertEqual(invalid, {"/bad.json", "/empty.json", "/utf8.json", "/bom.json", "/tail.json"}
                         | ({"/digits.json"} if limit else set()))

    def test_absent_uncaptured_and_nested_directory_evidence(self):
        dirs = (
            ("/", (("src", "dir"), ("top.txt", "file"), ("lone", "dir"))),
            ("/src", (("a.json", "file"), ("pkg", "dir"), ("empty", "dir"))),
            ("/src/empty", ()),
            ("/src/pkg", (("deep", "dir"), ("m.py", "file"))),
            ("/gap/inner", (("x", "file"),)),
            ("/src/pkg", (("deep", "dir"), ("late.py", "file"))),  # a repeated listing: the last one wins
        )
        paths = ("/", "/top.txt", "/top.txt/x", "/nope", "/nope/x", "/src", "/src/a.json", "/src/zzz",
                 "/src/empty", "/src/empty/x", "/src/pkg/m.py", "/src/pkg/late.py", "/src/pkg/deep/q",
                 "/lone/q", "/gap/inner/x", "/gap/inner/y", "/src/got.json", "/src/gone.json", "/SRC/a.json")
        checks = [RubricCheck(f"{kind}:{path}:{i}", kind, path=path, key_path="a", expected=1)
                  for i in range(2) for path in paths for kind in _PATH_KINDS]
        for listing in (dirs, dirs[1:], dirs[4:5], ()):
            for provenance in (True, False):
                with self.subTest(listing=len(listing), provenance=provenance):
                    bundle = _bundle(contents={"/src/got.json": b'{"a": 1}'}, absent=("/src/gone.json",),
                                     dirs=listing, provenance=provenance)
                    self.assert_grade_parity(bundle, checks)
        states = {o.detail for o in SplitRubric(checks).grade(_bundle(dirs=dirs)).checks}
        self.assertLessEqual({"present", "missing", "absent", "still_present", "uncaptured_evidence"}, states)

    def test_random_partial_evidence_matches_reference(self):
        rng = random.Random(238)
        names = ("a", "b", "c.json")
        pool = ["/" + "/".join(p) for p in
                [(x,) for x in names] + [(x, y) for x in names for y in names]
                + [(x, y, z) for x in names for y in names for z in names]]
        docs = (b'{"a": 1}', b'{"a": true}', b"{", b"[]")
        for _ in range(150):
            dirs = tuple((d, tuple((n, rng.choice(("file", "dir"))) for n in names if rng.random() < 0.6))
                         for d in rng.sample(["/"] + pool, 6))
            bundle = _bundle(contents={p: rng.choice(docs) for p in rng.sample(pool, 4)},
                             absent=tuple(rng.sample(pool, 3)), dirs=dirs, provenance=rng.random() < 0.5)
            checks = [RubricCheck(str(i), rng.choice(_PATH_KINDS), path=rng.choice(pool), key_path="a",
                                  expected=rng.choice((1, True, _sha(docs[0])))) for i in range(40)]
            self.assert_grade_parity(bundle, checks)

    def test_check_order_errors_and_missing_path_are_unchanged(self):
        bundle = _bundle(files={"/a.json": b'{"a": 1}'})
        checks = _json_checks("/a.json", [("a", 1), ("a", 2)]) + [RubricCheck("last", "file_exists", path="/a.json")]
        for ordered in (checks, checks[::-1]):
            self.assertEqual([o.check_id for o in SplitRubric(ordered).grade(bundle).checks],
                             [c.check_id for c in ordered])
        for kind in _PATH_KINDS:
            with self.subTest(kind=kind), self.assertRaises(vfs_names.NameRefused) as caught:
                SplitRubric([RubricCheck("no-path", kind)]).grade(bundle)
            self.assertEqual(caught.exception.code, "empty")


class RubricWorkAndIsolationTests(_ParityCase):
    def test_each_json_file_is_parsed_once_per_grade(self):
        files = {"/a.json": b'{"a": 1}', "/b.json": b'{"a": 2}', "/bad.json": b"{broken"}
        checks = [c for _ in range(10) for p in files for c in _json_checks(p, [("a", 1), ("a", 2)])]
        bundle, rubric, counter = _bundle(files=files), SplitRubric(checks), _CountingJson()
        with mock.patch.object(split_rubric, "json", counter):
            first = rubric.grade(bundle)
            self.assertEqual(sorted(counter.texts), sorted(d.decode() for d in files.values()))
            second = rubric.grade(bundle)
        self.assertEqual(len(counter.texts), 2 * len(files))  # nothing is kept between calls
        self.assertEqual(first, second)

    def test_expected_value_cannot_change_the_document_later_checks_read(self):
        bundle = _bundle(files={"/s.json": b'{"r": {"d": {"ok": false}, "l": [false]}}'})
        cases = {
            "top level": ("r.d", Want(ok=False)),
            "inside a dict": ("r", {"d": Want(ok=False), "l": [True]}),
            "against a list": ("r", {"d": {"ok": False}, "l": Want()}),
        }
        for name, first in cases.items():
            with self.subTest(name):
                Want.calls = 0
                pairs = [first, ("r.d.ok", True), ("r.l", [True]), ("r", {"d": {"ok": False}, "l": [False]})]
                verdict = SplitRubric(_json_checks("/s.json", pairs)).grade(bundle)
                self.assertEqual([o.passed for o in verdict.checks], [False, False, False, True])
                self.assertEqual(verdict.checks[1].detail, "actual=False expected=True")
                self.assertEqual(Want.calls, 0 if name == "top level" else 1)

    def test_nested_custom_equality_decides_the_result(self):
        raw = b'{"r": {"d": {"ok": false}, "l": [false]}}'
        bundle, plain = _bundle(files={"/s.json": raw}), {"d": {"ok": False}, "l": [False]}
        cases = {
            "refuses equal data": ({"d": Want(ok=False), "l": [False]}, False),
            "accepts and mutates a dict": ({"d": WantMutate(ok=True), "l": [False]}, True),
            "accepts and mutates a list": ({"d": {"ok": False}, "l": WantMutate()}, True),
            "accepts, sibling differs": ({"d": WantMutate(ok=True), "l": [True]}, False),
            "list subclass": ({"d": {"ok": False}, "l": _WantList("x")}, True),
            "list subclass, other length": ({"d": {"ok": False}, "l": _WantList("xy")}, False),
            "any container": ({"d": mock.ANY, "l": mock.ANY}, True),
            "any scalar": ({"d": {"ok": mock.ANY}, "l": [mock.ANY]}, True),
        }
        for name, (want, passed) in cases.items():
            with self.subTest(name):
                self.assertIs(_ref_json_result(_json_checks("/s.json", [("r", want)])[0], raw)[1], passed)
                pairs = [("r", want), ("r", plain), ("r.d.ok", False), ("r.l", [False]), ("r", want)]
                verdict = SplitRubric(_json_checks("/s.json", pairs)).grade(bundle)
                self.assertEqual([o.passed for o in verdict.checks], [passed, True, True, True, passed])

    def test_metaclass_equality_cannot_pass_a_custom_value_off_as_json(self):
        bundle = _bundle(files={"/s.json": b'{"r": {"d": {"ok": false}, "l": [false]}}'})
        self.assertIn(_SpoofedWrite, (dict, list))  # the lookup the scan must not use
        cases = {
            "dict": {"d": _SpoofedWrite(), "l": [False]},
            "list": {"d": {"ok": False}, "l": _SpoofedWrite()},
            "nested in a list": {"d": {"ok": False}, "l": [_SpoofedWrite()]},
        }
        for name, want in cases.items():
            with self.subTest(name):
                self.assertFalse(split_rubric._is_plain_json(want, limit=64))
                _SpoofedWrite.calls = 0
                pairs = [("r", want), ("r.d.ok", True), ("r.l", [True]), ("r", {"d": {"ok": False}, "l": [False]})]
                verdict = SplitRubric(_json_checks("/s.json", pairs)).grade(bundle)
                self.assertEqual([o.passed for o in verdict.checks], [False, False, False, True])
                self.assertEqual(_SpoofedWrite.calls, 1)

    def test_only_exact_json_types_count_as_plain(self):
        class Text(str):
            pass

        class Number(int):
            pass

        plain = (None, True, 0, 1.5, "s", [], {}, [None, True, 0, 1.5, "s", [], {}], {"a": [{"b": {"c": [1]}}]})
        custom = (Text("s"), Number(1), (), b"", object(), Want(), _WantList(), mock.ANY, {Text("k"): 1}, {1: 1})
        for value in plain:
            for nested in (value, [value], {"k": value}, [0, {"k": [value, 0]}]):
                self.assertTrue(split_rubric._is_plain_json(nested, limit=64), repr(nested))
        for value in custom:
            for nested in (value, [value], {"k": value}, [0, {"k": [value, 0]}]):
                self.assertFalse(split_rubric._is_plain_json(nested, limit=64), repr(nested))
        cyclic = []
        cyclic.append(cyclic)
        for value, limit, want in (([0] * 64, 64, True), ([0] * 65, 64, False), ([[0] * 8] * 8, 71, False),
                                   ([[0] * 8] * 8, 72, True), (cyclic, 64, False)):
            self.assertIs(split_rubric._is_plain_json(value, limit=limit), want)

    def test_expected_list_resized_during_comparison_never_matches(self):
        raw = b'{"r": [1, 2], "n": {"l": [0, 1, 2]}}'
        bundle = _bundle(files={"/s.json": raw})
        for name, resize in (("pop", lambda owner: owner.pop()), ("append", lambda owner: owner.append(3))):
            builders = {"r": lambda: _resizing(resize), "n": lambda: {"l": _resizing(resize, 0)}}
            for key, build in builders.items():
                for later in (0, 1):  # the last check of the document, then one that is not
                    with self.subTest(name, key=key, later=later):
                        self.assertFalse(json.loads(raw)[key] == build())
                        checks = _json_checks("/s.json", [(key, build())] + [("r", [1, 2])] * later)
                        outcomes = SplitRubric(checks).grade(bundle).checks
                        self.assertEqual([o.passed for o in outcomes], [False] + [True] * later)

    def test_a_document_is_parsed_again_only_after_caller_code_or_a_large_value(self):
        big = [{"id": i, "v": str(i)} for i in range(2000)]
        bundle = _bundle(files={"/s.json": json.dumps({"r": {"d": {"ok": False}, "n": 1}, "big": big}).encode()})
        plain, custom = ("r", {"d": {"ok": False}, "n": 1}), ("r", {"d": mock.ANY, "n": mock.ANY})
        large = ("big", big)
        for pairs, parses in (([custom], 1), ([plain, custom], 1), ([plain] * 4, 1), ([custom, plain, plain], 2),
                              ([large], 1), ([plain, plain, large], 1), ([large] * 4, 4), ([large, plain, plain], 2)):
            counter = _CountingJson()
            with self.subTest(parses=parses, checks=len(pairs)), mock.patch.object(split_rubric, "json", counter):
                self.assertTrue(SplitRubric(_json_checks("/s.json", pairs)).grade(bundle).passed)
                self.assertEqual(len(counter.texts), parses)

    def test_deep_document_compares_with_nested_custom_equality(self):
        raw = b'{"r": [' + b"[" * 800 + b"]" * 800 + b"]}"
        self.assert_grade_parity(_bundle(files={"/s.json": raw}), _json_checks("/s.json", [("r", [mock.ANY])] * 3))

    def test_json_comparison_memory_does_not_grow_with_width(self):
        width = 100_000
        for name, doc in (("array", [0] * width), ("object", {str(i): 0 for i in range(width)})):
            raw = json.dumps({"r": doc}).encode()
            for uses in (1, 2):
                checks = tuple(_json_checks("/w.json", [("r", doc)] * uses))
                ctx = split_rubric._GradeContext(None, checks)
                actual = ctx.json_document("/w.json", raw)["r"]
                steps = {"compare": lambda: ctx.json_equals("/w.json", raw, actual, doc),
                         "full scan": lambda: split_rubric._is_plain_json(doc, limit=width)}
                for step, call in steps.items():
                    tracemalloc.start()
                    try:
                        before = tracemalloc.get_traced_memory()[0]
                        self.assertTrue(call())
                        peak = tracemalloc.get_traced_memory()[1] - before
                    finally:
                        tracemalloc.stop()
                    print(f"[rex-memory] {step}, {name} of {width}, checks={uses}: peak={peak}B", file=sys.stderr)
                    with self.subTest(name, step=step, uses=uses):
                        self.assertLess(peak, 2048)

    def test_json_documents_are_released_after_their_last_check(self):
        raw = json.dumps({f"k{i}": [i, str(i)] for i in range(2000)}).encode()

        def grade_peak(count, uses):
            files = {f"/f{i}.json": raw + b" " * i for i in range(count)}
            bundle = _bundle(contents=files)
            rubric = SplitRubric([c for path in files for c in _json_checks(path, [("k1", [1, "1"])] * uses)])
            tracemalloc.start()
            try:
                self.assertTrue(rubric.grade(bundle).passed)
                return tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()

        for uses in (1, 3):
            with self.subTest(uses=uses):
                one, many = grade_peak(1, uses), grade_peak(64, uses)
                print(f"[rex-memory] checks per file={uses}: 1 file={one / 1024:.0f}KiB "
                      f"64 files={many / 1024:.0f}KiB", file=sys.stderr)
                self.assertLess(many, 2 * one)  # keeping every document would cost about 64 times as much

    def test_json_is_not_parsed_without_captured_content(self):
        bundle, counter = _bundle(absent=("/gone.json",), dirs=(("/", (("seen.json", "file"),)),)), _CountingJson()
        checks = [c for p in ("/gone.json", "/seen.json", "/other.json") for c in _json_checks(p, [("a", 1)])]
        with mock.patch.object(split_rubric, "json", counter):
            verdict = SplitRubric(checks).grade(bundle)
        self.assertEqual([o.detail for o in verdict.checks], ["file_missing", "uncaptured_evidence", "file_missing"])
        self.assertEqual(counter.texts, [])

    def test_directory_listings_are_indexed_once_and_only_when_needed(self):
        used = _CountingListing((f"f{i}", "file") for i in range(20))
        unused = _CountingListing((("x", "file"),))
        bundle = _bundle(contents={"/got": b"x"}, dirs=(("/d", used), ("/other", unused)))
        SplitRubric([RubricCheck("got", "file_exists", path="/got")]).grade(bundle)
        self.assertEqual(used.reads, 0)
        SplitRubric([RubricCheck(str(i), "file_exists", path=f"/d/f{i}") for i in range(30)]).grade(bundle)
        self.assertEqual((used.reads, unused.reads), (1, 0))

    def test_one_rubric_never_carries_evidence_between_bundles(self):
        checks = _json_checks("/s.json", [("v", 1), ("v", True)])
        checks += [RubricCheck("listed", "file_exists", path="/d/x")]
        rubric = SplitRubric(checks)
        listed, unlisted = (("/d", (("x", "file"),)),), (("/d", ()),)
        details = [
            [o.detail for o in rubric.grade(_bundle(contents={"/s.json": raw}, dirs=dirs)).checks]
            for raw, dirs in ((b'{"v": 1}', listed), (b"{", unlisted), (b'{"v": true}', ()), (b'{"v": 1}', listed))
        ]
        self.assertEqual(details[0], ["matched", "actual=1 expected=True", "present"])
        self.assertEqual(details[1], ["invalid_json", "invalid_json", "missing"])
        self.assertEqual(details[2], ["actual=True expected=1", "matched", "uncaptured_evidence"])
        self.assertEqual(details[3], details[0])

    def test_concurrent_grades_of_one_rubric_stay_isolated(self):
        workers, rounds = 8, 25
        docs = [b'{"v": %d}' % i if i % 3 else b"{bad %d" % i for i in range(workers)]
        bundles = [_bundle(contents={"/s.json": raw}, dirs=(("/d", ((f"f{i}", "file"),)),))
                   for i, raw in enumerate(docs)]
        checks = _json_checks("/s.json", [("v", i) for i in range(workers)] * 2)
        checks += [RubricCheck(f"d{i}", "file_exists", path=f"/d/f{i}") for i in range(workers)]
        rubric = SplitRubric(checks)
        want = [repr(self.assert_grade_parity(bundle, checks)) for bundle in bundles]
        self.assertEqual(len(set(want)), workers)
        barrier, wrong, finished = threading.Barrier(workers), [], []

        def work(slot):
            barrier.wait(30)
            for step in range(rounds):
                pick = (slot + step) % workers
                if repr(rubric.grade(bundles[pick])) != want[pick]:
                    wrong.append((slot, step))
            finished.append(slot)

        threads = [threading.Thread(target=work, args=(slot,), daemon=True) for slot in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        self.assertEqual((wrong, sorted(finished)), ([], list(range(workers))))


class WorkspaceDiffTests(_ParityCase):
    def _shape(self, diff):
        return ([(c.kind, c.rel_path) for c in diff.changes], [p[len("/workspace/"):] for p in diff.omitted_paths])

    def test_named_cases(self):
        base = {"a.txt": b"1", "d/b.txt": b"2", "d/e/c.txt": b"3"}
        without_b = {"a.txt": b"1", "d/e/c.txt": b"3"}
        cases = {
            "same": (base, base, {}, [], []),
            "both empty": ({}, {}, {}, [], []),
            "modify": (base, {**base, "d/b.txt": b"9"}, {}, [("modified", "d/b.txt")], []),
            "add": (base, {**base, "z": b"9", "d/n": b"8"}, {}, [("added", "d/n"), ("added", "z")], []),
            "remove": (base, without_b, {}, [("deleted", "d/b.txt")], []),
            "mixed": (base, {"a.txt": b"9", "d/e/c.txt": b"3", "0": b"0"}, {},
                      [("added", "0"), ("modified", "a.txt"), ("deleted", "d/b.txt")], []),
            "file to directory": ({"p": b"1"}, {"p/q": b"2"}, {}, [("deleted", "p"), ("added", "p/q")], []),
            "directory to file": ({"p/q": b"1", "p/r/s": b"2"}, {"p": b"3"}, {},
                                  [("added", "p"), ("deleted", "p/q"), ("deleted", "p/r/s")], []),
            "file to directory while stopped": ({"p": b"1", "x": b"1"}, {"p/q": b"2"}, {"stopped": True},
                                                [("deleted", "p"), ("added", "p/q")], ["x"]),
            "directory to file while skipped": ({"p/q": b"1"}, {"p": b"3"}, {"skipped": ("p/q",)},
                                                [("added", "p"), ("deleted", "p/q")], []),
            "case rename": ({"Read.me": b"1"}, {"read.me": b"1"}, {},
                            [("deleted", "Read.me"), ("added", "read.me")], []),
            "case collision with survivor": ({"Read.me": b"1"}, {"Read.me": b"1", "read.me": b"2"}, {},
                                             [], ["read.me"]),
            "case collision with omitted": ({"Read.me": b"1"}, {"read.me": b"2"}, {"skipped": ("Read.me",)},
                                            [], ["Read.me", "read.me"]),
            "skipped path": (base, without_b, {"skipped": ("d/b.txt",)}, [], ["d/b.txt"]),
            "skipped ancestor": (base, {"a.txt": b"1"}, {"skipped": ("d",)}, [], ["d/b.txt", "d/e/c.txt"]),
            "stopped early": (base, {"a.txt": b"2"}, {"stopped": True},
                              [("modified", "a.txt")], ["d/b.txt", "d/e/c.txt"]),
        }
        for name, (before, after, flags, changes, omitted) in cases.items():
            with self.subTest(name):
                diff = self.assert_diff_parity(_snap(before), _snap(after, **flags))
                self.assertEqual(self._shape(diff), (changes, omitted))

    def test_random_trees_match_reference(self):
        rng = random.Random(1093)
        parts = ("a", "A", "b", "B")
        pool = list(parts) + [f"{x}/{y}" for x in parts for y in parts] + [f"{x}/a/{y}" for x in parts for y in parts]
        for _ in range(400):
            before = {p: rng.choice((b"1", b"2")) for p in rng.sample(pool, rng.randrange(9))}
            after = {p: d for p, d in before.items() if rng.random() < 0.7}
            after.update({p: rng.choice((b"1", b"2")) for p in rng.sample(pool, rng.randrange(6))})
            skipped = rng.sample(pool, rng.choice((0, 0, 2)))
            self.assert_diff_parity(_snap(before), _snap(after, skipped=skipped, stopped=rng.random() < 0.2))

    def test_indexes_are_built_only_for_the_changes_that_need_them(self):
        base = {f"d{i}/f{i}": b"1" for i in range(12)}
        kept = dict(list(base.items())[1:])
        cases = {  # name: (after, ancestor lookups, lower calls)
            "same": (base, 0, 0),
            "modify": (dict.fromkeys(base, b"2"), 0, 0),
            "add": ({**base, "new": b"1"}, 0, 12 + 1),
            "remove": (kept, 11 + 2, 0),
            "remove two": (dict(list(base.items())[2:]), 10 + 4, 0),
            "add and remove": ({**kept, "new": b"1"}, 12 + 2, 11 + 1),
        }
        for name, (after, want_ancestors, want_lower) in cases.items():
            snaps = []
            for files in (base, after):
                snap = _snap(files)
                counted = MappingProxyType({_CountingPath(vp): e for vp, e in snap.files.items()})
                snaps.append(ws_capture.WorkspaceTreeSnapshot(
                    snap.vfs_prefix, counted, snap.tree_sha256, snap.file_count, snap.total_bytes,
                    False, None, 0, ()))
            calls = []

            def ancestors(path):
                calls.append(path)
                return vfs_names.ancestors(str(path))

            _CountingPath.lowered = 0
            with self.subTest(name), mock.patch.object(ws_capture, "vfs_names", SimpleNamespace(ancestors=ancestors)):
                ws_capture.compute_workspace_diff(*snaps)
                self.assertEqual((len(calls), _CountingPath.lowered), (want_ancestors, want_lower))


class TimingReportTests(_ParityCase):
    """Prints reference and shipped timings. Only equal results are asserted, never a ratio."""

    def _report(self, label, reference, shipped):
        best = []
        for call in (reference, shipped):
            samples = []
            for _ in range(5):
                start = time.perf_counter()
                call()
                samples.append(time.perf_counter() - start)
            best.append(min(samples) * 1000)
        print(f"[rex-timing] {label}: reference={best[0]:.3f}ms shipped={best[1]:.3f}ms "
              f"ratio={best[0] / best[1]:.1f}x", file=sys.stderr)

    def test_report_timings(self):
        doc = {f"k{i}": {"v": i, "pad": "x" * 40} for i in range(2000)}
        listing = (("/d", tuple((f"f{i}", "file") for i in range(2000))),)
        ints, rows = list(range(100_000)), [{"id": i, "name": f"n{i}"} for i in range(10_000)]
        whole = {label: (_bundle(contents={"/w.json": json.dumps({"r": value}).encode()}),
                         _json_checks("/w.json", [("r", json.loads(json.dumps(value)))] * uses))
                 for label, value, uses in (("100k integers, 1 check", ints, 1), ("10k objects, 1 check", rows, 1),
                                            ("10k objects, 4 checks", rows, 4))}
        rubrics = {
            **whole,
            "64 json checks, one file": (_bundle(contents={"/d.json": json.dumps(doc).encode()}),
                                         _json_checks("/d.json", [(f"k{i}.v", i) for i in range(64)])),
            "64 directory lookups": (_bundle(dirs=listing), [
                RubricCheck(str(i), "file_exists", path=f"/d/f{i}") for i in range(64)]),
        }
        for label, (bundle, checks) in rubrics.items():
            self.assertTrue(self.assert_grade_parity(bundle, checks).passed)

            def reference(bundle=bundle, checks=checks):
                evidence, _ = split_rubric.strip_cot_and_prose(bundle)
                return [_ref_outcome(check, evidence) for check in checks]

            self._report(label, reference, lambda b=bundle, r=SplitRubric(checks): r.grade(b))
        files = {f"p{i % 16}/q{i % 7}/r/f{i}.py": b"1" for i in range(512)}
        t0, t1 = _snap(files), _snap({**files, "p0/q0/r/f0.py": b"2"})
        self.assertEqual(self.assert_diff_parity(t0, t1).modified_count, 1)
        self._report("modify-only diff, 512 files", lambda: _ref_diff(t0, t1),
                     lambda: ws_capture.compute_workspace_diff(t0, t1))


if __name__ == "__main__":
    unittest.main()
