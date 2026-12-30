"""Contracts: a lone surrogate never turns a failed run into a pass, and provenance names stay contained.

A run is recorded once at start (outcome ``pass`` so far) and again when it ends. When the second write
raised on result text with no UTF-8 form, the first record stayed: the failed run read as ``pass`` with no
workspace diff. The run tests go through the live ``DaemonControl`` observers and read the stored bundle.
"""

from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.events import turnlog
from recursion_core.events.tests import sqlite_wal_stub
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.names import MAX_COMPONENT_CHARS, MAX_DEPTH, MAX_NAME_CHARS, NameRefused, join
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _flight_store as flight_store
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace import _types as wt
from recursion_core.workspace import flight_recorder, replay
from recursion_core.workspace._flight_schema import MAX_PROSE_BYTES
from recursion_core.workspace.tests.test_flight_workspace_capture import _make_live_control, _teardown

LONE = "\udc80"
ESCAPED = "\\udc80"
KEY = bytes(32)
BAD_NAMES = {
    "parent": "..",
    "parent_path": "../x",
    "nested_parent": "a/../../x",
    "absolute": "/abs",
    "nul": "a\x00b",
    "backslash": "a\\b",
    "backslash_parent": "..\\x",
    "drive": "C:x",
    "empty": "",
    "lone_surrogate": LONE,
}


def setUpModule() -> None:
    sqlite_wal_stub.setUpModule()


class SurrogateOutcomeTests(unittest.TestCase):
    def _record(self, result: dict, *, early: bool = False) -> tuple[dict, dict]:
        """Start a run, change its workspace, end it with ``result``; return (list row, stored envelope).

        ``early`` ends the run before ``run.start`` returns, so the result meets the start record there.
        """
        with tempfile.TemporaryDirectory(prefix="ws-surrogate-") as tmp:
            state_dir = Path(tmp)
            ws = state_dir / "workspaces" / "w"
            ws.mkdir(parents=True)
            (ws / "main.py").write_bytes(b"VALUE = 1\n")

            def end_run(run_id: str, _params: object = None) -> None:
                (ws / "main.py").write_bytes(b"VALUE = 2\n")
                starter.emit_result(run_id, result)

            hooks, control, starter, ctx, store = _make_live_control(state_dir, on_start=end_run if early else None)
            try:
                started = control.call("run.start", {
                    "tenant": "t1", "engine": "claude_code", "prompt": "edit", "workspace_dir": str(ws),
                })
                self.assertEqual(started["code"], "started")
                run_id = started["run"]["run_id"]
                if not early:
                    end_run(run_id)
                rows = control.call("flight.list", {})["bundles"]
                self.assertEqual([row["bundle_id"] for row in rows], [run_id])
                replayed = control.call("flight.replay", {"bundle_id": run_id, "cold_reload": True})
                self.assertEqual(replayed["code"], "ok", replayed)
                stored = list((state_dir / "flight").rglob(run_id + ".json"))
                self.assertEqual(len(stored), 1, stored)
                return rows[0], json.loads(stored[0].read_bytes().decode("ascii"))
            finally:
                _teardown(hooks, ctx, store)

    def _assert_failed_with_diff(self, row: dict, doc: dict) -> None:
        self.assertEqual(row["outcome"], "fail")
        self.assertEqual(doc["bundle"]["outcome"], "fail")
        self.assertIn("/run/workspace_diff.json", row["touched_paths"])
        post = doc["bundle"]["boundary"]["write_post_values"]
        self.assertEqual(post["/workspace/main.py"], hashlib.sha256(b"VALUE = 2\n").hexdigest())
        finish = [step for step in doc["bundle"]["steps"] if step["tool"] == "daemon.run.finish"]
        self.assertEqual([step["exit_code"] for step in finish], [1])

    def test_failed_run_with_short_surrogate_prose_is_recorded_as_fail_with_its_diff(self) -> None:
        for early in (False, True):
            for field, stored_field in (("text", "assistant_claim"), ("assistant_claim", "assistant_claim"),
                                        ("cot_trace", "cot_trace")):
                with self.subTest(field=field, early=early):
                    row, doc = self._record(
                        {"status": "ended", "exit_code": 1, field: "bad " + LONE + " end"}, early=early)
                    self._assert_failed_with_diff(row, doc)
                    self.assertEqual(doc[stored_field], "bad " + ESCAPED + " end")

    def test_surrogate_status_and_code_are_stored_as_visible_escapes(self) -> None:
        row, doc = self._record({"status": "s" + LONE, "code": "c" + LONE, "exit_code": 1})
        self._assert_failed_with_diff(row, doc)
        boundary = doc["bundle"]["boundary"]
        blob = boundary["blobs_b64"][boundary["write_post_values"]["/run/result.json"]]
        self.assertEqual(json.loads(base64.b64decode(blob)),
                         {"status": "s" + ESCAPED, "code": "c" + ESCAPED, "exit_code": 1})

    def test_escaping_does_not_push_prose_over_the_size_cap(self) -> None:
        row, doc = self._record({"status": "ended", "exit_code": 1, "text": LONE * (MAX_PROSE_BYTES // 2)})
        self._assert_failed_with_diff(row, doc)
        self.assertEqual(len(doc["assistant_claim"]), MAX_PROSE_BYTES)

    def test_valid_prose_and_a_clean_pass_are_unchanged(self) -> None:
        text = "ok \u00e9 \U0001f600"
        row, doc = self._record({"status": "ended", "exit_code": 0, "text": text})
        self.assertEqual(row["outcome"], "pass")
        self.assertEqual(doc["assistant_claim"], text)

    def test_session_finish_keeps_the_failure_when_called_directly(self) -> None:
        with flight_recorder.CausalFlightRecorder() as rec:
            mount = Mount(snapshot_from_files({"/k": b"v"}))
            session = rec.start_session("direct", mount, mount.fork(mount.main))
            session.write_file("/k", b"w")
            bundle, _receipt = session.finish(failed=True, assistant_claim="a" + LONE, cot_trace=LONE + "b")
            self.assertEqual((bundle.outcome, bundle.assistant_claim, bundle.cot_trace),
                             ("fail", "a" + ESCAPED, ESCAPED + "b"))
            self.assertEqual(bundle.boundary.write_set, ("/k",))


class ProvenanceKnownDirsTests(unittest.TestCase):
    """Both disk loaders refuse a stored name the VFS would refuse, even under a valid MAC and digest."""

    @staticmethod
    def _provenance(name: str, directory: str = "/d") -> wt.EvidenceProvenance:
        digest = hashlib.sha256(b"x").hexdigest()
        return wt.EvidenceProvenance(known_contents=(("/d/x", digest),), known_blobs=((digest, b"x"),),
                                     known_dirs=((directory, (("x", "file"), (name, "file"))),))

    def _reload(self, prov: wt.EvidenceProvenance) -> wt.FlightBundle:
        """Record a run that carries ``prov``, store it in a signed envelope and load it back."""
        with flight_recorder.CausalFlightRecorder() as rec:
            mount = Mount(snapshot_from_files({"/d/x": b"x"}))
            session = rec.start_session("env", mount, mount.main, partial_workspace=True, evidence_provenance=prov)
            bundle = session.finish()[0]
        raw = flight_store._serialize_bundle_envelope(
            "env", bundle, hmac_key=KEY, source="test", recorded_seq=1, recorded_at=1.0,
            promoted=False, promotion_reason="")
        return flight_store._deserialize_bundle_envelope("env", raw, hmac_key=KEY)[0]

    def test_signed_envelope_with_an_unsafe_child_name_is_refused(self) -> None:
        for label, name in BAD_NAMES.items():
            with self.subTest(label):
                with self.assertRaises(ValueError) as caught:
                    self._reload(self._provenance(name))
                self.assertNotIn("mismatch", str(caught.exception))  # refused for the name, not a digest

    def test_signed_envelope_with_an_unsafe_directory_is_refused(self) -> None:
        for directory in ("../x", "/../x", "rel", "/a\x00b", "/a\\b", "//srv/x"):
            with self.subTest(directory=ascii(directory)), self.assertRaises(NameRefused):
                self._reload(self._provenance("y", directory))

    def test_portable_names_round_trip_through_the_envelope(self) -> None:
        for name in ("..a", ".hidden", "a b.txt"):
            with self.subTest(name=name):
                prov = self._provenance(name)
                self.assertEqual(self._reload(prov).evidence_provenance, prov)

    def test_names_that_are_not_exactly_str_are_refused(self) -> None:
        class Sub(str):
            pass

        for name in (Sub("y"), b"y", 1, None):
            with self.subTest(kind=type(name).__name__), self.assertRaises(NameRefused):
                self._provenance(name).checked()

    def _reload_turn_log(self, prov: wt.EvidenceProvenance, *, read: bool = False, **stored: object) -> wt.FlightBundle:
        """Record a run that carries ``prov`` in a turn log and load it back.

        ``read`` makes the run read ``/d/x``, which puts its content in the boundary blobs. ``stored`` replaces provenance fields as they are written, so the log's digests cover those values.
        """
        replaced: list[bool] = []

        def encode(obj: object) -> str:
            if type(obj) is dict and "known_dirs" in obj:
                replaced.append(True)
                obj = {**obj, **stored}
            return wt.canonical_json(obj)

        if turnlog.fcntl is None and turnlog.msvcrt is None:  # no file lock here; this log has one user
            self.enterContext(mock.patch.object(turnlog, "fcntl", SimpleNamespace(
                LOCK_EX=2, LOCK_NB=4, LOCK_UN=8, flock=lambda _fd, _op: None)))
        with tempfile.TemporaryDirectory(prefix="ws-prov-") as tmp:
            with (mock.patch.object(persist, "canonical_json", encode),
                  flight_recorder.CausalFlightRecorder(turnlog_dir=tmp) as rec):
                mount = Mount(snapshot_from_files({"/d/x": b"x"}))
                session = rec.start_session(
                    "tl", mount, mount.main, partial_workspace=True, evidence_provenance=prov)
                if read:
                    session.read_file("/d/x")
                self.assertTrue(session.finish(failed=True)[1].promoted)
                path = rec.turnlog.path
            self.assertTrue(replaced)
            return flight_recorder.load_bundle_from_turnlog(path, "tl")

    def test_turn_log_known_contents_backed_only_by_the_boundary_round_trip(self) -> None:
        prov = replace(self._provenance("y"), known_blobs=())
        digest = prov.known_contents[0][1]
        loaded = self._reload_turn_log(prov, read=True)
        self.assertEqual(loaded.evidence_provenance, prov)
        self.assertEqual(dict(loaded.boundary.content_blobs), {digest: b"x"})
        _mount, branch, t0_hash = replay.reset_to_t0(loaded)
        self.assertEqual(t0_hash, loaded.boundary.boundary_pre_hash)
        self.assertEqual({name: blob.data for name, blob in branch.view().items()}, {"/d/x": b"x"})
        with self.assertRaisesRegex(ValueError, "^provenance_dirs_invalid$"):  # the other checks still apply
            self._reload_turn_log(prov, read=True, known_dirs={"/d": [["y", "link"]]})
        with self.assertRaises(NameRefused):
            self._reload_turn_log(replace(prov, known_dirs=(("/d", (("../x", "file"),)),)), read=True)

    def test_turn_log_known_contents_missing_from_provenance_and_boundary_is_refused(self) -> None:
        backed = self._provenance("y")
        absent = [["/d/x", hashlib.sha256(b"never stored").hexdigest()]]
        for label, prov, read, stored in (
            ("in no blob", backed, True, {"known_contents": absent}),
            ("in no blob, boundary only", replace(backed, known_blobs=()), True, {"known_contents": absent}),
            ("logged but listed by neither", backed, False, {"blob_shas": []}),
        ):
            with self.subTest(label), self.assertRaisesRegex(ValueError, "^provenance_content_blob_missing$"):
                self._reload_turn_log(prov, read=read, **stored)

    def test_turn_log_with_a_traversal_name_is_refused(self) -> None:
        prov = self._provenance("y")
        self.assertEqual(self._reload_turn_log(prov).evidence_provenance, prov)
        with self.assertRaises(NameRefused):
            self._reload_turn_log(self._provenance("../x"))

    def test_turn_log_never_turns_a_stored_value_into_a_name(self) -> None:
        for name in (1, None, True, 1.5, ["x"], {"x": 1}):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "^provenance_dirs_invalid$"):
                self._reload_turn_log(self._provenance("y"), known_dirs={"/d": [["x", "file"], [name, "file"]]})

    def test_turn_log_with_a_malformed_provenance_shape_is_refused(self) -> None:
        prov = self._provenance("y")
        good = {"/d": [["x", "file"], ["y", "file"]]}
        self.assertEqual(self._reload_turn_log(prov, known_dirs=good).evidence_provenance, prov)
        for entries in (None, "ab", 1, {"ab": 1}, ["ab"], [None], [["y"]], [["y", "file", "z"]], [{"y": 1, "z": 2}],
                        [["y", None]], [["y", 1]], [["y", ["file"]]], [["y", "link"]]):
            with self.subTest(entries=entries), self.assertRaisesRegex(ValueError, "^provenance_dirs_invalid$"):
                self._reload_turn_log(prov, known_dirs={"/d": entries})
        for field in ("known_contents", "known_absent", "known_dirs", "blob_shas"):
            for value in (None, "ab", 1):
                with (self.subTest(field=field, value=value),
                      self.assertRaisesRegex(ValueError, "^provenance_fields_invalid$")):
                    self._reload_turn_log(prov, **{field: value})
        with self.assertRaisesRegex(ValueError, "^provenance_contents_invalid$"):
            self._reload_turn_log(prov, known_contents=["ab"])
        with self.assertRaises(NameRefused):
            self._reload_turn_log(prov, known_absent=[None])

    def test_child_path_over_the_combined_limits_is_refused_by_both_loaders(self) -> None:
        part = "/" + "p" * MAX_COMPONENT_CHARS
        full = part * (MAX_NAME_CHARS // len(part))
        self.assertEqual(len(full), MAX_NAME_CHARS)
        cases = (("depth", "/d" * MAX_DEPTH, "/d" * (MAX_DEPTH - 1)), ("length", full, full[:-2]))
        for loader in (self._reload, self._reload_turn_log):
            for code, at_limit, one_child_left in cases:
                with self.subTest(code=code, loader=loader.__name__):
                    empty = replace(self._provenance("y"), known_dirs=((at_limit, ()),))
                    self.assertEqual(loader(empty).evidence_provenance, empty)  # the directory itself is valid
                    fits = self._provenance("y", one_child_left)
                    self.assertEqual(loader(fits).evidence_provenance, fits)
                    with self.assertRaises(NameRefused) as joined:
                        join(at_limit, "y")
                    with self.assertRaises(NameRefused) as caught:
                        loader(self._provenance("y", at_limit))
                    self.assertEqual((caught.exception.code, joined.exception.code), (code, code))


if __name__ == "__main__":
    unittest.main()
