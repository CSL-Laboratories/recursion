"""Properties of stored audit records, offline evidence and paged event reads."""

import base64
import hashlib
import itertools
import json
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from recursion_core.events import compliance_export as export
from recursion_core.events import hooks, plane_a_telemetry as telemetry
from recursion_core.events import plane_b_ledger as ledger
from recursion_core.events import split_plane, turnlog
from recursion_core.events.tests import turnlog_support as turns
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.events.tests.test_db import FakeOnly
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.canonical import canonical
from recursion_core.tui import sessions
from recursion_core.workspace._types import AmbientBoundary

_NEED_LOCK = unittest.skipIf(
    turnlog.fcntl is None and turnlog.msvcrt is None, "needs fcntl or msvcrt file locking"
)
_LINES = "attestations.intoto.jsonl"
_MANIFEST = "MANIFEST.json"
_SEAL = "scai_seal.json"
_MEMBERS = {_LINES, _SEAL, "trusted_root.json", "provenance.sigstore.json",
            "ite5_envelope.dsse.json", "eu_art50_manifest.json"}


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _archive(folder):
    return {p.name: p.read_bytes() for p in folder.iterdir()}


def _body(envelope):
    return json.loads(base64.b64decode(envelope["payload"], validate=True))


def _signers():
    # Reproducible test identities, independent of local key stores.
    if not export._signing_available():
        return None
    key_type, _ = signing.signing_backend()
    return [(name, key_type.from_private_bytes(hashlib.sha256(name.encode("ascii")).digest()))
            for name in ("agent:test", "host:test")]


class _EvidenceCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.signers = _signers()

    def verify(self, folder):
        return export.verify_bundle(folder, allow_unsigned=self.signers is None)

    def check_archive(self, folder, events):
        files = _archive(folder)
        self.assertEqual(files.keys(), _MEMBERS | {_MANIFEST})
        manifest = json.loads(files[_MANIFEST])
        self.assertEqual(manifest["files"].keys(), _MEMBERS)
        for name in _MEMBERS:
            item = manifest["files"][name]
            self.assertEqual((item["size_bytes"], item["sha256"]), (len(files[name]), _sha(files[name])))
        lines = files[_LINES].splitlines(keepends=True)
        self.assertEqual(len(lines), len(events))
        digests = [_sha(line) for line in lines]
        summary = dict(line_count=len(lines), first_digest=digests[0] if lines else None,
                       last_digest=digests[-1] if lines else None)
        seal = _sha(_json(dict(summary, ordered_line_digests=digests)))
        self.assertEqual(json.loads(files[_SEAL]),
                         dict(summary, seal=seal, predicateType=ledger.SCAI_PREDICATE_TYPE))
        result = self.verify(folder)
        self.assertIs(result["ok"], True)
        self.assertIs(result["ed25519_verified"], self.signers is not None)
        self.assertEqual((result["run_id"], result["line_count"], result["seal"]), ("audit", len(events), seal))
        for line, event in zip(lines, events, strict=True):
            envelope = json.loads(line)
            self.assertEqual(line, _json(envelope) + b"\n")
            self.assertEqual(envelope["payloadType"], ledger.IN_TOTO_PAYLOAD_TYPE)
            statement = _body(envelope)
            self.assertEqual(statement["predicate"], event)
            self.assertEqual(statement["subject"], [{"name": "audit", "digest": {"sha256": _sha(_json(event))}}])
        return files

    def publish(self, name, events):
        return hooks.export_compliance_bundle("audit", self.root / name, events=events, signers=self.signers)

    def mismatch(self, operation, *args, **kwargs):
        with self.assertRaises(export.ComplianceExportError) as caught:
            operation(*args, **kwargs)
        self.assertEqual(caught.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)
        return caught.exception.detail


class ComplianceProperties(_EvidenceCase):
    def test_empty_snapshot_has_no_endpoints_but_hook_requires_evidence(self):
        folder = export.export_bundle("audit", self.root, events=iter(()), signers=self.signers)
        self.assertEqual(self.check_archive(folder, [])[_LINES], b"")
        self.assertEqual(self.mismatch(self.publish, "empty", iter(())), "at least one event required")
        self.assertEqual(list(self.root.iterdir()), [folder])

    def test_redacted_predicates_survive_decode_and_republication(self):
        def records(marker):
            for seq, key in enumerate(("Auth_Token", "password", "CLIENT_SECRET", "Api_Key"), 1):
                public = f"region-{seq}\n\u03bb\u2028"
                source = AmbientBoundary.create(env_boundary={key: marker, "REGION": public})
                payload = source.to_dict(redact_env_secrets=True)
                self.assertEqual(source.env_dict()[key], marker)
                self.assertEqual(payload["env_boundary"], {key: "<redacted>", "REGION": public})
                yield {"seq": seq, "payload": payload}

        events = list(records("private-value-A"))
        first = self.check_archive(self.publish("first", iter(events)), events)
        other = self.check_archive(self.publish("other", records("private-value-B")), events)
        decoded = [_body(json.loads(line))["predicate"] for line in first[_LINES].splitlines()]
        again = self.check_archive(self.publish("again", decoded), events)
        self.assertEqual(first, other)
        self.assertEqual(first, again)
        for data in [*first.values(), _json(decoded), _json(_body(json.loads(first["ite5_envelope.dsse.json"])))]:
            self.assertNotIn(b"private-value", data)

    def test_one_byte_change_in_each_predicate_breaks_manifest_and_ordered_seal(self):
        events = [{"seq": n, "data": "row-%02d" % n} for n in range(1, 10)]
        folder = self.publish("original", events)
        files = self.check_archive(folder, events)
        lines = files[_LINES].splitlines(keepends=True)
        for i, line in enumerate(lines):
            with self.subTest(record=i + 1):
                # Keep both layers of JSON valid. One bit changes one base64 digit.
                envelope = json.loads(line)
                body = bytearray(base64.b64decode(envelope["payload"], validate=True))
                body[body.index(b"row-") + 5] ^= 1
                envelope["payload"] = base64.b64encode(body).decode("ascii")
                self.assertNotEqual(_body(envelope)["predicate"], events[i])
                changed = _json(envelope) + b"\n"
                raw = b"".join(lines[:i] + [changed] + lines[i + 1:])
                self.assertEqual(sum(a != b for a, b in zip(raw, files[_LINES], strict=True)), 1)
                (folder / _LINES).write_bytes(raw)
                self.assertEqual(self.mismatch(self.verify, folder), "manifest size or SHA-256")
                manifest = json.loads(files[_MANIFEST])
                manifest["files"].update(export._metadata({_LINES: raw}))
                (folder / _MANIFEST).write_bytes(canonical(manifest))
                self.assertEqual(self.mismatch(self.verify, folder), "ordered line seal")
                for name in (_LINES, _MANIFEST):
                    (folder / name).write_bytes(files[name])
                self.assertEqual(self.verify(folder)["line_count"], len(events))

    def test_interior_permutations_bind_order_even_with_new_manifest_and_seal(self):
        events = [{"seq": n} for n in range(1, 6)]
        original = self.check_archive(self.publish("base", events), events)
        seals = set()
        for i, middle in enumerate(itertools.permutations(events[1:-1])):
            rows = [events[0], *middle, events[-1]]
            folder = self.publish(str(i), rows)
            files = self.check_archive(folder, rows)
            seals.add(json.loads(files[_SEAL])["seal"])
            if rows != events:
                # Keep the original aggregate statement, with intact file hashes.
                manifest = json.loads(files[_MANIFEST])
                for name in ("ite5_envelope.dsse.json", "provenance.sigstore.json"):
                    (folder / name).write_bytes(original[name])
                    manifest["files"][name] = json.loads(original[_MANIFEST])["files"][name]
                (folder / _MANIFEST).write_bytes(canonical(manifest))
                self.mismatch(self.verify, folder)
        self.assertEqual(len(seals), 6)

    def test_same_run_race_publishes_exactly_one_whole_snapshot(self):
        batches = [[{"seq": n, "producer": i} for n in range(1, 5)] for i in range(4)]
        staged = threading.Barrier(len(batches), timeout=4)

        def compete(batch):
            try:
                return export.export_bundle("audit", self.root, events=batch, signers=self.signers,
                                            export_hook=staged.wait)
            except export.ComplianceExportError as exc:
                self.assertEqual((exc.code, exc.detail), (export.E_COMPLIANCE_SEAL_MISMATCH, "bundle already exists"))
                return None

        with ThreadPoolExecutor(max_workers=len(batches)) as pool:
            outcomes = list(pool.map(compete, batches))
        target = self.root / "compliance-audit"
        self.assertCountEqual(outcomes, [target, None, None, None])
        self.assertEqual(list(self.root.iterdir()), [target])
        self.check_archive(target, batches[outcomes.index(target)])


@_NEED_LOCK
class TurnAuditProperties(unittest.TestCase):
    def sample(self):
        log, _ = turns.open_log(self, k=3, clock=lambda: 1234.5)
        self.assertEqual(log.verify(), 0)
        batch = [turns.turn(f"turn-{n}", value=n) for n in range(1, 8)]
        self.assertEqual(log.append_turns(batch), list(range(1, 8)))
        self.assertEqual(log.verify(), 7)
        self.assertEqual(turns.count(log.path, "SELECT count(*) FROM snapshot"), 2)
        return log

    def check_fault(self, log, reason):
        with self.assertRaises(turnlog.TurnLogRefusal) as caught:
            log.verify()
        self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(log.fault, "reader:" + reason)
        with self.assertRaises(turnlog.TurnLogRefusal) as blocked:
            log.append_turn(turns.turn("turn-new"))
        self.assertEqual(blocked.exception.reason, "fault_latched:reader:" + reason)

    def test_each_missing_sequence_distinguishes_gap_from_tail_loss(self):
        for seq in range(1, 8):
            with self.subTest(seq=seq):
                log = self.sample()
                turns.write_raw(log.path, "DROP TRIGGER turns_append_only_d")
                turns.write_raw(log.path, "DELETE FROM turns WHERE seq=?", (seq,))
                self.check_fault(log, "chain_gap" if seq < 7 else "chain_truncated")

    def test_full_audit_detects_one_byte_in_every_frame_even_before_snapshots(self):
        for seq in range(1, 8):
            with self.subTest(seq=seq):
                log = self.sample()
                frame = bytearray(turns.count(log.path, "SELECT frame FROM turns WHERE seq=?", (seq,)))
                frame[-1] ^= 1
                turns.write_raw(log.path, "DROP TRIGGER turns_append_only_u")
                turns.write_raw(log.path, "UPDATE turns SET frame=? WHERE seq=?", (frame, seq))
                self.check_fault(log, "frame_refused:frame_corrupt")


# EventStore.read takes SQL and bindings. Use the per-log sequence as the
# cursor, even when timestamps repeat or go backwards across a page.
_PAGE = """
    SELECT seq, event FROM event_log
    WHERE log_id = :log AND seq > :after
      AND (:kind IS NULL OR json_extract(event, '$.type') = :kind)
      AND (:all_runs OR json_extract(event, '$.run_id') IS :run)
      AND (:low IS NULL OR json_extract(event, '$.time') >= :low)
      AND (:high IS NULL OR json_extract(event, '$.time') < :high)
    ORDER BY seq LIMIT :size
"""
_ALL = object()


def _stamp(tick):
    return datetime.fromtimestamp(tick, UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _event(n, session="ses-main"):
    return dict(session_id=session, run_id=("r1", "r10", None)[n % 3], turn_id=None,
                type=("result", "usage")[n % 2], source="core", trust="trusted",
                payload={"number": n, "run_id": "r1", "type": "result", "time": "irrelevant"})


class QueryProperties(_EvidenceCase):
    def setUp(self):
        super().setUp()
        # Reuse the store factory with its registered handle cleanup. Remove
        # its temporary database immediately afterwards, independent of GC.
        self.addCleanup(self.remove_database)
        self.store = FakeOnly.other_store(self)
        self.store._clock = lambda: 0.0

    def remove_database(self):
        self.store._finalizer()
        self.assertFalse(Path(self.store.path).parent.exists())

    def populate(self, count):
        ticks = [86400 + ((n // 3 * 7) % 17) / 8 for n in range(count)]
        self.store._clock = iter(t for t in ticks for _ in range(2)).__next__
        batch = [_event(n, log) for n in range(count) for log in ("ses-other", "ses-main")]
        expected = [dict(_event(i), seq=i + 1, time=_stamp(t)) for i, t in enumerate(ticks)]
        self.assertEqual(self.store.commit_ready(batch), tuple(n for n in range(1, count + 1) for _ in range(2)))
        return expected

    def page(self, after, size, *, kind=None, run=_ALL, low=None, high=None):
        params = dict(log="ses-main", after=after, size=size, kind=kind, all_runs=run is _ALL,
                      run=None if run is _ALL else run, low=low, high=high)
        rows = self.store.read(_PAGE, params)
        self.assertLessEqual(len(rows), size)
        events = []
        for seq, raw in rows:
            self.assertGreater(seq, after)
            event = json.loads(raw)
            self.assertEqual((event["session_id"], event["seq"]), ("ses-main", seq))
            events.append(event)
            after = seq
        return events

    def scan(self, expected, size, **filters):
        cursor = 0
        result = []
        for start in range(0, len(expected), size):
            page = self.page(cursor, size, **filters)
            self.assertEqual(page, expected[start:start + size])
            cursor = page[-1]["seq"]
            result.extend(page)
        self.assertEqual(self.page(cursor, size, **filters), [])
        return result

    def test_composed_filters_match_independent_subsequences(self):
        rows = self.populate(119)
        a, b = _stamp(86400.5), _stamp(86401.5)
        windows = [(None, None), (None, a), (a, b), (b, None), (a, a), (b, a)]
        for kind, run, (lo, hi) in itertools.product((None, "usage", "result"), (_ALL, "r1", "r10", None), windows):
            with self.subTest(kind=kind, run="any" if run is _ALL else run, bounds=(lo, hi)):
                wanted = [e for e in rows if (kind is None or e["type"] == kind)
                          and (run is _ALL or e["run_id"] == run)
                          and (lo is None or lo <= e["time"]) and (hi is None or e["time"] < hi)]
                if (lo, hi) == (a, b):
                    self.assertGreater(len(wanted), 4)
                self.scan(wanted, 4, kind=kind, run=run, low=lo, high=hi)

    def test_large_and_empty_ranges_give_the_same_archive_across_page_sizes(self):
        self.assertEqual(self.page(0, 1), [])
        rows = self.populate(2049)
        self.assertEqual(self.page(0, 0), [])
        self.assertEqual(self.page(2049, 1024), [])
        self.assertEqual(self.page(2048, 1024), rows[-1:])
        self.assertEqual(self.page(2**63 - 1, 1), [])
        self.assertEqual(self.page(0, 1), rows[:1])
        self.scan(rows, 2049)
        paged = self.scan(rows, 128)
        one = self.scan(rows, 4096)
        reordered_keys = (dict(reversed(e.items())) for e in one)
        self.assertEqual(self.check_archive(self.publish("pages", iter(paged)), rows),
                         self.check_archive(self.publish("one", reordered_keys), rows))

    def test_transcript_cursor_advances_once_per_position_across_overlapping_reads(self):
        rows = self.populate(2 * sessions.READ_LIMIT + 1)
        view = sessions.Transcript("ses-main")
        shown = []
        for index in range(3):
            asked = view.read_params(continuing=index > 0)
            after = asked["cursor"]["seq"]
            self.assertEqual(after, max(0, len(shown) - 1))
            page = self.page(after, asked["limit"])
            lines = [dict(seq=e["seq"], event_type=e["type"], text=str(e["payload"]["number"])) for e in page]
            last = page[-1]["seq"]
            answer = dict(projection="transcript", cursor=dict(asked["cursor"], seq=last),
                          epoch_advanced=False, lines=lines, more=last < len(rows))
            self.assertIsNone(sessions.page_problem(asked, answer))
            for pos in (0, len(lines) // 2, len(lines) - 1):
                damaged = dict(answer, lines=lines[:pos] + lines[pos + 1:])
                reason = "cursor" if pos == len(lines) - 1 else "order"
                self.assertEqual(sessions.page_problem(asked, damaged), reason)
            self.assertGreater(last, view.cursor["seq"])
            shown.extend(view.apply(answer, asked=after))
            self.assertEqual(view.cursor, answer["cursor"])
        self.assertEqual([line["seq"] for line in shown], list(range(1, len(rows) + 1)))
        empty = dict(answer, lines=[], more=False)
        self.assertIsNone(sessions.page_problem(sessions.read_params(view.cursor), empty))
        self.assertEqual(view.apply(empty, asked=last), [])
        self.assertEqual(view.cursor["seq"], len(rows))

    def test_malformed_predicates_and_bindings_refuse_without_losing_cursor(self):
        rows = self.populate(12)
        cursor = self.page(0, 2)[-1]["seq"]
        select = "SELECT seq FROM event_log WHERE seq > ? AND "
        for predicate, args, error in (
            ("json_extract(event, ?) = 'usage'", ("type",), sqlite3.OperationalError),
            ("json_extract(event, '$.type') = ?", (), sqlite3.ProgrammingError),
            ("json_extract(event, '$.time') < ?", ([],), sqlite3.ProgrammingError),
            ("log_id IN (SELECT key FROM store_meta)", (), sqlite3.DatabaseError),
            ("log_id = ? AND (seq < )", ("ses-main",), sqlite3.OperationalError),
            ("seq > 0; SELECT 1", (), sqlite3.ProgrammingError),
        ):
            with self.subTest(predicate=predicate):
                with self.assertRaises(error):
                    self.store.read(select + predicate, (cursor, *args))
                self.assertEqual(self.page(cursor, 3), rows[2:5])
        for value in ("%", "r_", "r1' OR 1=1 --", "r1\0"):
            self.assertEqual(self.page(0, 10, run=value), [])
        self.scan(rows, 3)

    def test_independent_readers_resume_across_commit_and_rollback(self):
        workers = 4
        barrier = threading.Barrier(workers + 1, timeout=4)
        batches = [[_event(10 * batch + n) for n in range(10)] for batch in range(6)]

        def reader(size):
            cursor, observed = 0, []
            for i in range(len(batches)):
                barrier.wait()
                self.assertEqual(self.page(cursor, size), [])
                barrier.wait()
                barrier.wait()
                if i % 2 == 0:
                    for start in range(0, 10, size):
                        page = self.page(cursor, size)
                        self.assertEqual(len(page), min(size, 10 - start))
                        observed.extend(page)
                        cursor = page[-1]["seq"]
                self.assertEqual(self.page(cursor, size), [])
                barrier.wait()
            return observed

        class Rollback(Exception):
            pass

        with ThreadPoolExecutor(max_workers=workers) as pool:
            jobs = [pool.submit(reader, size) for size in (1, 3, 5, 11)]
            for i, batch in enumerate(batches):
                try:
                    with self.store.transaction() as tx:
                        for event in batch:
                            tx.append(event)
                        barrier.wait()
                        barrier.wait()
                        if i % 2:
                            raise Rollback
                except Rollback:
                    pass
                barrier.wait()
                barrier.wait()
            kept = itertools.chain.from_iterable(batches[::2])
            expected = [dict(e, seq=n, time=_stamp(0)) for n, e in enumerate(kept, 1)]
            for job in jobs:
                self.assertEqual(job.result(), expected)
        self.assertEqual((self.store.commits, self.store.rollbacks), (3, 3))


class SplitPlaneProperties(_EvidenceCase):
    def test_parallel_telemetry_budget_and_refusals_leave_ledger_empty(self):
        audit = self.enterContext(ledger.PlaneBLedger(self.root / "log", {}))
        local = self.enterContext(telemetry.NullTelemetry(
            drive_capacity_bytes=1600, estimated_page_bytes=1, clock=lambda: 10))
        split = split_plane.SplitPlane(local, audit)
        workers = 6
        barrier = threading.Barrier(workers, timeout=4)

        def submit(worker):
            handle = split.plane_a_handle()
            barrier.wait()
            accepted = 0
            for n in range(12):
                accepted += split.record_telemetry(kind=1, ts_ms=n, agent_slot=worker)
                with self.assertRaises(split_plane.SplitPlaneError) as refused:
                    split.append_ledger({}, caller=handle)
                self.assertEqual(refused.exception.code, split_plane.E_PLANE_CROSSING)
                with self.assertRaises(telemetry.PlaneAError) as invalid:
                    handle.record(ts_ms=n, kind=1, message=n)
                self.assertEqual(invalid.exception.code, telemetry.E_PLANE_A_PROHIBITED_FIELD)
            return accepted

        with ThreadPoolExecutor(max_workers=workers) as pool:
            self.assertEqual(sum(pool.map(submit, range(workers))), 15)
        self.assertEqual((local.shed_count, split.plane_a_shed_count), (57, 57))
        self.assertEqual(split.last_plane_a_diagnostic, telemetry.E_DWPD_CEILING)
        self.assertEqual(audit.verify_ledger(), ledger.LedgerVerificationReport(0, 0, "UNVERIFIED"))
        self.assertFalse(audit.log_path.exists())

    def test_ledger_export_checks_every_link_and_rejects_gaps_before_publication(self):
        if not self.signers:
            self.skipTest("requires Ed25519 signing")
        _, fmt = signing.signing_backend()
        pins = {name: key.public_key().public_bytes(fmt.Encoding.Raw, fmt.PublicFormat.Raw).hex()
                for name, key in self.signers}
        audit = self.enterContext(ledger.PlaneBLedger(self.root / "log", pins))
        split = split_plane.SplitPlane(self.enterContext(telemetry.NullTelemetry()), audit)
        envelopes = []
        for seq in range(1, 8):
            envelope = ledger.sign_dsse_envelope(ledger.IN_TOTO_PAYLOAD_TYPE, _json({"n": seq}), self.signers)
            envelopes.append(envelope)
            row = split.append_ledger(envelope, created_ms=1000 + seq)
            self.assertEqual((row.seq, row.created_ms), (seq, 1000 + seq))
        lines = audit.log_path.read_bytes().splitlines(keepends=True)
        self.assertEqual(len(lines), 7)
        previous = bytes(32).hex()
        for n, line in enumerate(lines, 1):
            self.assertEqual(json.loads(line), dict(kind="entry", seq=n, created_ms=1000 + n,
                                                    prev_sha256=previous, dsse=envelopes[n - 1]))
            previous = _sha(line)

        def publish():
            return hooks.export_compliance_bundle("audit", self.root, ledger=audit,
                                                  signers=self.signers, key_registry=pins)

        target = self.root / "compliance-audit"
        self.assertEqual(audit.verify_ledger().entry_count, 7)
        for i in range(len(lines)):
            for mode in ("omit", "change"):
                with self.subTest(record=i + 1, mode=mode):
                    line = bytearray(lines[i])
                    line[line.index(b'"created_ms":100') + len(b'"created_ms":100')] ^= 1
                    damaged = lines[:i] + ([line] if mode == "change" else []) + lines[i + 1:]
                    audit.log_path.write_bytes(b"".join(damaged))
                    with self.assertRaises(ledger.PlaneBError) as caught:
                        audit.verify_ledger()
                    if mode == "omit" and i < len(lines) - 1:
                        self.assertEqual(caught.exception.code, ledger.E_PLANE_B_SEQ)
                        self.assertEqual(caught.exception.detail, ledger.E_LEDGER_SEQ)
                    else:
                        self.assertEqual(caught.exception.code, ledger.E_PLANE_B_TRUNCATED)
                        self.assertIn(ledger.E_LEDGER_SEAL_BROKEN, caught.exception.detail)
                    self.assertEqual(self.mismatch(publish), "ledger verification failed")
                    self.assertFalse(target.exists())
                    audit.log_path.write_bytes(b"".join(lines))
                    self.assertEqual(audit.verify_ledger().entry_count, 7)
        folder = publish()
        self.assertEqual((folder / _LINES).read_bytes(), b"".join(_json(e) + b"\n" for e in envelopes))
        verdict = export.verify_bundle(folder, key_registry=pins)
        self.assertEqual(verdict["line_count"], 7)
        self.assertIs(verdict["externally_pinned"], True)
        self.assertIs(verdict["ed25519_verified"], True)


if __name__ == "__main__":
    unittest.main()
