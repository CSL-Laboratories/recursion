"""Contracts across ``workspace/``: rubric evidence, bounded capture, durable IO, flight store, replay.

Every test states one invariant with literal expected values and drives the shipped code on real files
or real recorder sessions. No sockets, no subprocesses, no wall-clock limits.
"""

from __future__ import annotations

import errno
import hashlib
import itertools
import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest import mock

from recursion_core.events import turn_codec
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _durable_io as dio
from recursion_core.workspace import _flight_store as flight
from recursion_core.workspace import _flight_workspace_capture as capture
from recursion_core.workspace import replay
from recursion_core.workspace._types import AmbientBoundary, EvidenceProvenance
from recursion_core.workspace.flight_recorder import CausalFlightRecorder
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric

_KEY = b"k" * 32
_BINARY = b"\x00\xff\xfebin"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _record(files, act, *, run_id="run", ambient=None, **finish):
    """Run ``act(session)`` on a fresh in-memory mount and return the finished bundle."""
    mount = Mount(snapshot_from_files(files))
    with CausalFlightRecorder() as recorder:
        session = recorder.start_session(run_id, mount, mount.fork(mount.main), ambient_boundary=ambient)
        act(session)
        return session.finish(**finish)[0]


def _rich_bundle(**finish):
    """A bundle with a binary blob, a listing, a nested failed step, a write and a delete."""
    def act(session):
        session.list_dir("/app")
        session.read_file("/app/raw.bin")
        session.record_tool_output("lint.run", "bad", args={"n": [1, None]}, exit_code=3,
                                   span_id="child", parent_span_id="span-root")
        session.write_file("/app/a.txt", "new")
        session.delete_file("/app/old.txt")

    files = {"/app/a.txt": b"old", "/app/raw.bin": _BINARY, "/app/old.txt": b"x"}
    return _record(files, act, **finish)


def _encode(bundle, bundle_id, *, key=_KEY, seq=1, rubric=None):
    return flight._serialize_bundle_envelope(
        bundle_id, bundle, hmac_key=key, source="test", recorded_seq=seq, recorded_at=1.5,
        promoted=False, promotion_reason="none", rubric_dict=rubric,
    )


def _json_check(check_id, key_path, expected, path="/doc.json"):
    return RubricCheck(check_id, "file_json_equals", path=path, key_path=key_path, expected=expected)


def _in_threads(count, work):
    """Run ``work(index)`` on ``count`` threads released together and return the results in order."""
    barrier = threading.Barrier(count)

    def run(index):
        barrier.wait(30)
        return work(index)

    with ThreadPoolExecutor(count) as pool:
        return list(pool.map(run, range(count)))


class _ScratchCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="ws-contract-")))

    def names(self, folder=None):
        return sorted(os.listdir(folder or self.root))

    def refuses(self, code, func, *args, **kwargs):
        with self.assertRaises(dio.DurableIOError) as caught:
            func(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception


class RubricEvidenceTests(unittest.TestCase):
    def details(self, bundle, checks):
        return {item.check_id: (item.passed, item.detail) for item in SplitRubric(checks).grade(bundle).checks}

    def test_json_scalar_types_are_exact_in_every_check_order(self):
        bundle = _record({"/doc.json": b'{"i": 1, "t": true, "f": 1.0}'}, lambda session: None)
        checks = [_json_check("int", "i", 1), _json_check("bool_as_int", "t", 1),
                  _json_check("int_as_bool", "i", True), _json_check("float_as_int", "f", 1)]
        want = {"int": (True, "matched"), "bool_as_int": (False, "actual=True expected=1"),
                "int_as_bool": (False, "actual=1 expected=True"), "float_as_int": (False, "actual=1.0 expected=1")}
        for order in itertools.permutations(checks):
            self.assertEqual(self.details(bundle, order), want)

    def test_null_document_is_valid_json_and_a_broken_one_is_not(self):
        bundle = _record({"/doc.json": b"null", "/bad.json": b'{"k": 1'}, lambda session: None)
        got = self.details(bundle, [_json_check(f"{path}{n}", "k", 1, path) for n in (1, 2) for path in ("/doc.json", "/bad.json")])
        null, bad = (False, "actual=None expected=1"), (False, "invalid_json")
        self.assertEqual(got, {"/doc.json1": null, "/bad.json1": bad, "/doc.json2": null, "/bad.json2": bad})

    def test_missing_key_never_equals_an_expected_null(self):
        bundle = _record({"/doc.json": b'{"k": null, "n": {"list": [null]}}'}, lambda session: None)
        got = self.details(bundle, [_json_check("present", "k", None), _json_check("missing", "gone", None),
                                    _json_check("list_index", "n.list.0", None), _json_check("too_deep", "k.x", None)])
        self.assertEqual({name: passed for name, (passed, _detail) in got.items()},
                         {"present": True, "missing": False, "list_index": False, "too_deep": False})

    def test_captured_mutations_outrank_stale_listings_and_provenance(self):
        old, new = b"old", b"fresh"
        evidence = EvidenceProvenance(
            (("/w/gone.txt", _sha(old)), ("/w/kept.txt", _sha(old))), (),
            (("/w", (("gone.txt", "file"), ("kept.txt", "file"), ("sealed.txt", "file"), ("sub", "dir"))),),
            ((_sha(old), old),),
        )
        live = _record({"/w/gone.txt": old, "/w/kept.txt": old}, lambda session: (
            session.delete_file("/w/gone.txt"), session.write_file("/w/kept.txt", new)))
        cold = replace(live, t0_mount=None, t0_head=None, post_head=None, partial_workspace=True, evidence_provenance=evidence)
        table = {
            "deleted_exists": ("file_exists", "/w/gone.txt", None, False, "missing"),
            "deleted_absent": ("file_absent", "/w/gone.txt", None, True, "absent"),
            "rewritten": ("file_contains", "/w/kept.txt", "fresh", True, "matched"),
            "listed": ("file_exists", "/w/sealed.txt", None, True, "present"),
            "unread": ("file_contains", "/w/sealed.txt", "x", False, "uncaptured_evidence"),
            "dir_leaf": ("file_absent", "/w/sub", None, True, "absent"),
            "outside": ("file_absent", "/other/a.txt", None, False, "uncaptured_evidence"),
        }
        got = self.details(cold, [RubricCheck(name, kind, path=path, expected=expected)
                                  for name, (kind, path, expected, _ok, _detail) in table.items()])
        self.assertEqual(got, {name: row[3:] for name, row in table.items()})

    def test_a_reverted_write_is_not_a_modification(self):
        def act(session):
            session.write_file("/app/peer.txt", "tmp")
            session.write_file("/app/peer.txt", "peer")
            session.write_file("/app/goal.txt", "done")

        bundle = _record({"/app/goal.txt": b"todo", "/app/peer.txt": b"peer"}, act)
        self.assertEqual(bundle.boundary.write_set, ("/app/goal.txt", "/app/peer.txt"))
        self.assertEqual(bundle.boundary.modified_paths(), ("/app/goal.txt",))
        for allowed, want in (("/app/goal.txt", (True, "within_allowed_writes")),
                              ("/app/peer.txt", (False, "disallowed_writes=/app/goal.txt"))):
            scoped = RubricCheck("scope", "only_allowed_writes", expected=(allowed,))
            self.assertEqual(self.details(bundle, [scoped]), {"scope": want})

    def test_triage_score_weights_and_failure_admission(self):
        def act(session):
            session.write_file("/peer.txt", "changed")
            session.record_tool_output("lint.run", "bad", exit_code=2)

        bundle = _record({"/peer.txt": b"peer"}, act)
        rubric = SplitRubric([RubricCheck("there", "file_exists", path="/peer.txt", weight=3.0),
                              RubricCheck("same", "file_unchanged", path="/peer.txt", weight=1.0)])
        for claim, diverges, triage in (("", False, 0.2), ("Updated it cleanly.", True, 0.55),
                                        ("Updated it, but one check failed.", False, 0.2)):
            with self.subTest(claim=claim):
                verdict = rubric.grade(replace(bundle, assistant_claim=claim))
                self.assertEqual((verdict.verdict, verdict.rubric_score, verdict.tool_error_density), ("FAIL", 0.75, 0.5))
                self.assertEqual((verdict.state_claim_divergence, verdict.silent_wrong_mutation), (diverges, diverges))
                self.assertEqual(verdict.triage_priority_score, triage)


class WorkspaceCaptureTests(_ScratchCase):
    def tree(self, name, files):
        for rel, data in files.items():
            target = self.root / name / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        return str(self.root / name)

    def test_file_cap_keeps_the_sorted_prefix_and_never_invents_deletions(self):
        files = {"c.txt": b"3", "a.txt": b"1", "b/x.txt": b"2"}
        first = self.tree("first", files)
        second = self.tree("second", dict(reversed(files.items())))
        capped = [capture.capture_workspace_snapshot(root, max_files=2) for root in (first, second)]
        self.assertEqual(list(capped[0].files), ["/workspace/a.txt", "/workspace/b/x.txt"])
        self.assertEqual(capped[0].tree_sha256, capped[1].tree_sha256)
        self.assertEqual(capped[0].skipped_files, ({"path": "c.txt", "reason": "max_files_exceeded"},))
        diff = capture.compute_workspace_diff(capture.capture_workspace_snapshot(first), capped[1])
        self.assertEqual((diff.changes, diff.omitted_paths, diff.unchanged_count), ((), ("/workspace/c.txt",), 2))

    def test_byte_caps_are_inclusive_and_smaller_files_still_fit(self):
        root = self.tree("caps", {"a": b"aaaa", "b": b"bbbb", "c": b"ccccc", "d": b"ddd"})

        def scan(**caps):
            snap = capture.capture_workspace_snapshot(root, **caps)
            return [vpath[-1] for vpath in snap.files], [(row["path"], row["reason"]) for row in snap.skipped_files]

        self.assertEqual(scan(max_file_bytes=4), (["a", "b", "d"], [("c", "file_too_large")]))
        self.assertEqual(scan(max_total_bytes=16), (["a", "b", "c", "d"], []))
        self.assertEqual(scan(max_total_bytes=7), (
            ["a", "d"], [("b", "total_bytes_cap_exceeded"), ("c", "total_bytes_cap_exceeded")]))

    def test_replaying_a_diff_over_t0_rebuilds_t1_exactly(self):
        t0 = capture.capture_workspace_snapshot(self.tree("t0", {
            "same.txt": b"same", "edit.txt": b"one", "swap": b"file", "pkg/mod.py": b"m", "gone.bin": _BINARY}))
        t1 = capture.capture_workspace_snapshot(self.tree("t1", {
            "same.txt": b"same", "edit.txt": b"two", "swap/inner.txt": b"dir", "pkg": b"flat", "new.bin": _BINARY}))
        diff = capture.compute_workspace_diff(t0, t1)
        self.assertEqual([(ch.rel_path, ch.kind) for ch in diff.changes], [
            ("edit.txt", "modified"), ("gone.bin", "deleted"), ("new.bin", "added"), ("pkg", "added"),
            ("pkg/mod.py", "deleted"), ("swap", "deleted"), ("swap/inner.txt", "added")])
        mount, provenance, _reserve = capture.prepare_run_mount_and_provenance(
            {"manifest": {}, "t0_snapshot": t0, "workspace_diff": diff})
        self.assertEqual(dict(provenance.known_contents), {vp: e.sha256 for vp, e in t0.files.items()})
        with CausalFlightRecorder() as recorder:
            session = recorder.start_session("diff", mount, mount.fork(mount.main))
            capture.apply_workspace_diff_to_session(session, t0, diff)
            view = session.finish()[0].post_view()
        rebuilt = {name: blob.data for name, blob in view.items() if name.startswith("/workspace/")}
        self.assertEqual(rebuilt, t1.to_base_file_map())


class DurableIoTests(_ScratchCase):
    def setUp(self):
        super().setUp()
        self.latch = dio.TaintLatch()
        self.target = self.root / "ledger.json"

    def test_sharing_violations_back_off_exponentially_to_the_cap(self):
        source, real_replace, delays, ceilings = self.root / "staged", os.replace, [], []
        source.write_bytes(b"new")
        self.target.write_bytes(b"old")
        faults = [32, 5] * 4 + [32]

        def flaky(src, dst):
            if faults:
                error = OSError(errno.EACCES, "sharing violation")
                error.winerror = faults.pop(0)
                raise error
            real_replace(src, dst)

        rng = mock.Mock()
        rng.uniform.side_effect = lambda low, high: ceilings.append((low, high)) or high
        with mock.patch.object(os, "name", "nt"):
            report = dio.replace_atomic(str(source), str(self.target), latch=self.latch, clock=lambda: 0.0,
                                        sleep=delays.append, rng=rng, replace_fn=flaky)
        self.assertEqual(delays, [0.01, 0.02, 0.04, 0.08, 0.16, 0.32, 0.64, 1.0, 1.0])
        self.assertEqual(ceilings, [(0.0, delay) for delay in delays])
        self.assertEqual((report.attempts, report.waited_s, report.last_winerror), (10, sum(delays), 32))
        self.assertEqual((self.names(), self.target.read_bytes()), (["ledger.json"], b"new"))

    def test_a_missing_source_keeps_the_target_and_the_store_writable(self):
        self.target.write_bytes(b"old")
        source, naps = self.root / "staged", []
        error = self.refuses("E_DIO_REPLACE_NONRETRYABLE", dio.replace_atomic, source, self.target,
                             latch=self.latch, sleep=naps.append)
        self.assertEqual((error.errno, naps, self.target.read_bytes()), (errno.ENOENT, [], b"old"))
        self.assertIs(self.latch.state, dio.DioState.CLEAN)
        source.write_bytes(b"new")
        dio.replace_atomic(source, self.target, latch=self.latch)
        self.assertEqual((self.names(), self.target.read_bytes()), (["ledger.json"], b"new"))

    def test_publish_syncs_before_rename_and_failed_publish_leaves_no_staging_file(self):
        events = []

        def sync(fd, *, latch):
            events.append(("sync", os.fstat(fd).st_size))

        def rename(src, dst, *, latch):
            events.append(("replace", Path(src).read_bytes()))
            dio.replace_atomic(src, dst, latch=latch)

        def crash(src, dst, *, latch):
            raise OSError(errno.EACCES, "crash before rename")

        dio.publish_ledger(self.target, {"n": 1}, self.latch, sync=sync, replace=rename)
        self.assertEqual(events, [("sync", 7), ("replace", b'{"n":1}')])
        with self.assertRaisesRegex(OSError, "crash before rename"):
            dio.publish_ledger(self.target, {"n": 2}, self.latch, sync=sync, replace=crash)
        with self.assertRaises(ValueError):
            dio.publish_ledger(self.target, {"n": float("nan")}, self.latch, sync=sync, replace=rename)
        self.assertEqual((self.names(), self.target.read_bytes()), (["ledger.json"], b'{"n":1}'))
        self.assertEqual([name for name, _value in events], ["sync", "replace", "sync"])

    def test_a_corrupt_ledger_is_refused_untouched_until_it_is_repaired(self):
        entered = []
        for raw in (b"", b'{"n": 1', b'{"a": {"n": 1, "n": 2}}', b'{"n": -Infinity}', b"[1]", b"null"):
            with self.subTest(raw=raw):
                self.target.write_bytes(raw)
                with self.assertRaises(dio.DurableIOError) as caught, dio.locked_ledger(self.target, self.latch) as state:
                    entered.append(state)
                self.assertEqual((caught.exception.code, self.target.read_bytes()), ("E_DIO_CHAIN_BREAK", raw))
        self.assertEqual((entered, self.latch.state), ([], dio.DioState.CLEAN))
        self.target.write_bytes(b'{"n": 1}')
        with dio.locked_ledger(self.target, self.latch) as state:
            state["n"] += 1
            dio.publish_ledger(self.target, state, self.latch, sync=dio.fsync_or_taint, replace=dio.replace_atomic)
        self.assertEqual(self.target.read_bytes(), b'{"n":2}')
        self.assertEqual(self.names(), ["ledger.json", "ledger.json.lock"])

    def test_the_first_writeback_error_survives_concurrent_taints(self):
        first = OSError(errno.EIO, "first", "journal")
        self.latch.taint(first)
        _in_threads(8, lambda index: self.latch.taint(OSError(errno.ENOSPC, f"later {index}")))
        self.assertIs(self.latch.taint_error, first)
        self.assertIs(self.latch.state, dio.DioState.TAINTED_EIO)
        self.target.write_bytes(b"old")
        error = self.refuses("E_DIO_TAINTED_EIO", dio.publish_ledger, self.target, {}, self.latch,
                             sync=dio.fsync_or_taint, replace=dio.replace_atomic)
        self.assertEqual((error.errno, error.filename, error.__cause__), (errno.EIO, "journal", first))
        self.assertEqual((self.names(), self.target.read_bytes()), (["ledger.json"], b"old"))


class FlightStoreTests(_ScratchCase):
    def store(self, name="state", **options):
        (self.root / name).mkdir(exist_ok=True)
        store = flight.FlightBundleStore(self.root / name, **options)
        self.addCleanup(store.close)
        return store

    def put(self, store, bundle_id, bundle, seq, **options):
        payload = _encode(bundle, bundle_id, key=store.get_or_create_hmac_key(), seq=seq)
        self.assertEqual(store.write_bundle(bundle_id, payload, recorded_seq=seq, **options)[:2], (True, "ok"))
        return payload

    def assertRefused(self, message, func, *args, **kwargs):
        with self.assertRaises(ValueError) as caught:
            func(*args, **kwargs)
        self.assertEqual(str(caught.exception), message)

    def test_envelope_codec_is_a_byte_fixpoint(self):
        bundle = _rich_bundle(run_id="fixpoint", failed=True, hard_task=True, assistant_claim="\u00e9 done", cot_trace="c")
        rubric = SplitRubric([RubricCheck("clean", "all_tool_exits_ok")]).to_dict()
        raw = _encode(bundle, "b1", rubric=rubric)
        shuffled = bundle.boundary._replace(content_blobs=dict(reversed(bundle.boundary.content_blobs.items())))
        self.assertEqual(_encode(replace(bundle, boundary=shuffled), "b1", rubric=rubric), raw)
        loaded, loaded_rubric, meta = flight._deserialize_bundle_envelope("b1", raw, hmac_key=_KEY)
        self.assertEqual((loaded.steps, loaded.boundary), (bundle.steps, bundle.boundary))
        self.assertEqual((meta["recorded_seq"], meta["recorded_at"], meta["size_bytes"]), (1, 1.5, len(raw)))
        self.assertEqual(_encode(loaded, "b1", rubric=loaded_rubric), raw)

    def test_secrets_and_their_digest_never_reach_the_envelope(self):
        ambient = AmbientBoundary.create(
            env_boundary={"REGION": "eu", "DEPLOY_TOKEN": "hunter-a", "MIRROR": "https://bob:hunter-b@host/x"},
            target_constraints={"monkey_zone": "banana", "api-key": "hunter-c", "header": "Bearer hunter-d"},
        )
        raw = _encode(_record({"/a": b"a"}, lambda session: None, ambient=ambient), "b1")
        doc = json.loads(raw)
        self.assertNotIn(b"hunter", raw)
        self.assertEqual(doc["bundle"]["ambient_boundary"]["env_boundary"],
                         {"REGION": "eu", "DEPLOY_TOKEN": "<redacted>", "MIRROR": "<redacted>"})
        self.assertEqual(doc["bundle"]["ambient_boundary"]["target_constraints"],
                         {"monkey_zone": "banana", "api-key": "<redacted>", "header": "<redacted>"})
        # A digest of the unredacted boundary would let a reader confirm a guessed secret offline.
        self.assertNotIn(ambient.digest().encode("ascii"), raw)
        self.assertEqual(doc["zdr_ambient_digest"], doc["bundle"]["ambient_digest"])

    def test_a_bundle_is_bound_to_its_name_its_key_and_its_bytes(self):
        store, other = self.store(), self.store("other")
        raw = self.put(store, "alpha", _rich_bundle(), 1)
        self.put(other, "gamma", _rich_bundle(), 1)
        (store.bundles_dir / "beta.json").write_bytes(raw)
        (other.bundles_dir / "alpha.json").write_bytes(raw)
        self.assertEqual(raw.count(b'"hard_task":false'), 1)
        (store.bundles_dir / "alpha2.json").write_bytes(raw.replace(b'"hard_task":false', b'"hard_task":true'))
        self.assertRefused("bundle_id_mismatch", store.read_bundle, "beta")
        self.assertRefused("envelope_hmac_mismatch", store.read_bundle, "alpha2")
        self.assertRefused("envelope_hmac_mismatch", other.read_bundle, "alpha")
        self.assertEqual([row["bundle_id"] for row in store.list_summaries()], ["alpha"])
        self.assertEqual([row["bundle_id"] for row in other.list_summaries()], ["gamma"])

    def test_inner_digests_hold_even_when_the_envelope_is_signed_again(self):
        raw = _encode(_rich_bundle(), "b1")
        blob = _sha(_BINARY)

        def signed(edit):
            doc = json.loads(raw)
            edit(doc["bundle"])
            doc.pop("envelope_hmac")
            doc["envelope_hmac"] = flight._compute_envelope_hmac(_KEY, doc)
            return json.dumps(doc).encode("ascii")

        flight._deserialize_bundle_envelope("b1", signed(lambda zdr: None), hmac_key=_KEY)
        for message, edit in (
            (f"blob_digest_mismatch:{blob}",
             lambda zdr: zdr["boundary"]["blobs_b64"].update({blob: "Zm9yZ2Vk"})),
            ("step_output_digest_mismatch:3", lambda zdr: zdr["steps"][2].update(output="fine")),
            ("boundary_post_hash_mismatch", lambda zdr: zdr["boundary"]["write_post_values"].update({"/app/a.txt": None})),
            ("boundary_pre_hash_mismatch", lambda zdr: zdr["boundary"]["read_pre_values"].pop("/app/raw.bin")),
            ("ambient_digest_mismatch", lambda zdr: zdr["ambient_boundary"]["permissions"].append("root")),
        ):
            with self.subTest(message=message):
                self.assertRefused(message, flight._deserialize_bundle_envelope, "b1", signed(edit), hmac_key=_KEY)

    def test_pages_join_into_the_full_sorted_index(self):
        store, passed, failed = self.store(), _rich_bundle(run_id="p"), _rich_bundle(run_id="f", failed=True)
        ids = ["b3", "b1", "b6", "b0", "b5", "b2"]
        for seq, bundle_id in enumerate(ids, 1):
            self.put(store, bundle_id, failed if seq % 2 else passed, seq)
        for reader in (store, self.store()):
            for outcome, want in ((None, sorted(ids)), ("fail", ["b3", "b5", "b6"]), ("fail_to_recover", ["b0", "b1", "b2"])):
                for limit in range(1, 8):
                    pages, after = [], None
                    while not pages or after is not None:
                        rows, total, after, error = reader.list_summaries_page(limit=limit, after=after, outcome=outcome)
                        self.assertEqual((total, error), (len(want), None))
                        pages.append([row["bundle_id"] for row in rows])
                    self.assertEqual(pages, [want[i:i + limit] for i in range(0, len(want), limit)])

    def test_the_ring_evicts_oldest_first_and_stays_inside_its_budget(self):
        bundle, evicted = _rich_bundle(), []
        size = len(_encode(bundle, "b1"))
        budget = 65 + 3 * size + size // 2
        store = self.store(budget_bytes=budget)
        for seq, bundle_id in enumerate(("b1", "b2", "b3", "b1", "b4", "b5"), 1):
            self.put(store, bundle_id, bundle, seq, on_evict=evicted.append)
            on_disk = sum(path.stat().st_size for path in store.flight_dir.rglob("*") if path.is_file())
            self.assertEqual(store.total_flight_bytes(), on_disk)
            self.assertLessEqual(on_disk, budget)
        # Recording b1 again made it newer than b2 and b3.
        self.assertEqual((evicted, store.evicted_count), (["b2", "b3"], 2))
        self.assertEqual(self.names(store.bundles_dir), ["b1.json", "b4.json", "b5.json"])

    def test_a_corrupt_key_fails_closed_and_the_restored_key_recovers(self):
        store = self.store()
        self.put(store, "b1", _rich_bundle(run_id="kept"), 1)
        key_path = store.flight_dir / ".flight_hmac.key"
        good = key_path.read_bytes()
        for bad in (b"", good[:40], b"Z" + good[1:]):
            with self.subTest(size=len(bad)):
                key_path.write_bytes(bad)
                cold = self.store()
                self.assertEqual((cold.read_hmac_key(), cold.list_summaries()), (None, []))
                self.assertRefused("envelope_hmac_key_missing", cold.read_bundle, "b1")
                with self.assertRaisesRegex(PermissionError, "flight hmac key invalid"):
                    cold.get_or_create_hmac_key()
                self.assertEqual(key_path.read_bytes(), bad)
                key_path.write_bytes(good)
                self.assertEqual(cold.read_bundle("b1")[0].run_id, "kept")

    def test_forged_sequence_markers_never_move_the_counter(self):
        store = self.store()
        for seq in (1, 2, 3):
            self.put(store, f"b{seq}", _rich_bundle(), seq)
        for name in (".seq.0099", ".seq.98.zz", ".seq.-97", ".seq." + "9" * 19, ".seq.96.0123456789abcdef.x"):
            (store.flight_dir / name).touch()
            self.assertEqual(flight._parse_seq_marker(name), (0, ""))
        self.assertEqual(self.store().next_seq(), 4)
        (store.flight_dir / ".seq.40").touch()
        later = self.store()
        self.assertEqual([later.next_seq(), later.next_seq()], [41, 42])

    def test_concurrent_writers_share_one_gapless_sequence(self):
        store, bundle = self.store(), _rich_bundle()
        store.get_or_create_hmac_key()

        def work(index):
            seqs = []
            for turn in range(2):
                seqs.append(store.next_seq())
                self.put(store, f"w{index}-{turn}", bundle, seqs[-1])
                self.assertIn(f"w{index}-{turn}", [row["bundle_id"] for row in store.list_summaries()])
            return seqs

        by_worker = _in_threads(6, work)
        self.assertEqual(sorted(itertools.chain(*by_worker)), list(range(1, 13)))
        cold = self.store()
        self.assertEqual(self.names(store.bundles_dir), sorted(f"w{i}-{t}.json" for i in range(6) for t in range(2)))
        self.assertEqual([[cold.read_bundle(f"w{i}-{t}")[2]["recorded_seq"] for t in range(2)] for i in range(6)], by_worker)


class ReplayLedgerTests(_ScratchCase):
    def test_only_the_recorded_frame_order_is_a_chain(self):
        frames, previous = [], turn_codec.GENESIS
        for seq in range(1, 5):
            record = {"seq": seq, "turn_id": f"turn-{seq}", "kind": "turn", "at": "2026-12-24T00:00:00.000Z",
                      "payload": {"n": seq}, "refs": {}}
            frames.append(turn_codec.encode_frame(record, previous))
            previous = turn_codec.frame_digest(frames[-1])
        gaps = [(0, 2, 3), (0, 1, 3), (0, 0, 1), (1, 2, 3), (0, 1, 1)]
        for order in [*itertools.permutations(range(4)), *gaps]:
            chosen = [frames[index] for index in order]
            broken = next((at for at, index in enumerate(order) if at != index), None)
            if broken is None:
                self.assertEqual([record["payload"]["n"] for record in replay.verify_tbw1_chain(chosen)], [1, 2, 3, 4])
                continue
            error = self.refuses("E_DIO_CHAIN_BREAK", replay.verify_tbw1_chain, chosen)
            self.assertIn(f"tbw1 chain break at index {broken}:", str(error))

    def test_concurrent_branches_lose_no_consumed_nonce(self):
        ledger, tree, spec = self.root / "resume.json", "a" * 64, "b" * 64
        binding = replay.compute_verdict_binding_digest(tree, spec, 7)
        tokens = [replay.ResumeToken(f"s{i % 2}", f"b{i % 3}", f"{i:032x}", 7, binding) for i in range(12)]

        def consume(index):
            return replay.ConsumeOnceResumeGate(ledger).consume(
                tokens[index], workspace_tree_oid=tree, check_spec_oid=spec)

        self.assertEqual(_in_threads(12, consume), tokens)
        want = {}
        for token in tokens:
            branch = want.setdefault(token.session_id, {}).setdefault(token.branch_id, {"epoch": 7, "consumed": {}})
            branch["consumed"][token.fork_nonce] = 7
        settled = ledger.read_bytes()
        self.assertEqual(json.loads(settled), want)
        for index in (0, 11):
            self.refuses("E_DIO_RESUME_REPLAYED", consume, index)
        self.assertEqual((ledger.read_bytes(), self.names()), (settled, ["resume.json", "resume.json.lock"]))

    def test_replay_reports_edited_and_reordered_steps_as_drift(self):
        bundle = _rich_bundle()
        rubric = SplitRubric([RubricCheck("text", "file_contains", path="/app/a.txt", expected="new")])
        clean = replay.replay_and_grade(bundle, rubric)
        self.assertEqual((clean.replay_drift, clean.step_output_digests_matched), (0.0, True))
        self.assertEqual(clean.replayed_original_post_state_hash, bundle.boundary.post_state_hash)
        listed, read, *rest = bundle.steps
        for name, steps in (("edited", (listed, read._replace(output="forged"), *rest)),
                            ("reordered", (*bundle.steps[:3], bundle.steps[4], bundle.steps[3]))):
            with self.subTest(name=name):
                report = replay.replay_and_grade(replace(bundle, steps=steps), rubric)
                self.assertFalse(report.step_output_digests_matched)
                self.assertGreater(report.replay_drift, 0.0)
                self.assertTrue(report.replayed_original_verdict.passed)
        forged = replace(bundle, boundary=bundle.boundary._replace(pre_state_hash="0" * 64))
        with self.assertRaisesRegex(replay.ReplayDriftError, "t0 hash mismatch"):
            replay.reset_to_t0(forged)


if __name__ == "__main__":
    unittest.main()
