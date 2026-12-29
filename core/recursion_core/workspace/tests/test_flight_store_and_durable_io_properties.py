"""Seeded publication, recovery and integrity properties for workspace storage."""

from __future__ import annotations

import errno
import hmac
import json
import os
import random
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import NamedTuple
from unittest import mock

from recursion_core.events import turnlog
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _durable_io as dio
from recursion_core.workspace import _flight_store as flight
from recursion_core.workspace import replay

_NEED_LOCK = unittest.skipIf(
    turnlog.fcntl is None and turnlog.msvcrt is None, "needs POSIX fcntl or Windows msvcrt file locking",
)
_TEXT = "e\u0301/\u6c34/\U0001f680\n\x00\t\\"


def _json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode("ascii")


def _publish(path, state, latch):
    dio.publish_ledger(path, state, latch, sync=dio.fsync_or_taint, replace=dio.replace_atomic)


class DiskCase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.rng = random.Random(0xD10F17)

    def assert_no_temps(self):
        self.assertEqual(list(self.root.rglob("*.tmp")), [])

    def assert_private(self, path):
        mode = stat.S_IMODE(path.stat().st_mode)
        # Windows exposes only the read-only attribute through chmod.
        self.assertEqual(mode if os.name != "nt" else mode & 0o600, 0o600)

    def child(self, script, *args, data=b"", status=0):
        env = dict(os.environ, PYTHONPATH=str(Path(dio.__file__).absolute().parents[2]),
                   LC_ALL="C", LANG="C", PYTHONCOERCECLOCALE="0")
        proc = subprocess.run(
            [sys.executable, "-B", "-X", "utf8=0", "-c", script, str(self.root), *args],
            input=data, capture_output=True, timeout=6, env=env,
        )
        self.assertEqual(proc.returncode, status, proc.stderr)
        return proc.stdout


class LedgerProperties(DiskCase):
    def setUp(self):
        super().setUp()
        self.path = self.root / "ledger"
        self.latch = dio.TaintLatch()

    def test_replace_transfers_exact_bytes_and_staged_mode(self):
        staged = self.root / "ready"
        self.path.write_bytes(b"initial")
        for size in (0, 1, 4095, 4096, 65537, *self.rng.sample(range(10000), 5)):
            with self.subTest(size=size):
                data = self.rng.randbytes(size)
                staged.write_bytes(data)
                staged.chmod(self.rng.choice((0o600, 0o640, 0o700)))
                mode = stat.S_IMODE(staged.stat().st_mode)
                result = dio.replace_atomic(staged, self.path, latch=self.latch)
                self.assertGreaterEqual(result.attempts, 1)
                self.assertEqual(self.path.read_bytes(), data)
                self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), mode)
                self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_publication_order_and_visibility(self):
        old = b'{"previous":true}'
        self.path.write_bytes(old)
        state = {"batch": [_TEXT * 1200, self.rng.randbytes(40).hex()]}
        expected = _json(state)
        events = []

        def sync(fd, *, latch):
            events.append("sync")
            self.assertEqual(os.fstat(fd).st_size, len(expected))
            self.assertEqual(self.path.read_bytes(), old)
            dio.fsync_or_taint(fd, latch=latch)

        def publish(src, dst, *, latch):
            events.append("replace")
            self.assertEqual(dst, self.path)
            self.assertEqual(src.parent, dst.parent)
            self.assertEqual(src.read_bytes(), expected)
            self.assert_private(src)
            self.assertEqual(dst.read_bytes(), old)
            dio.replace_atomic(src, dst, latch=latch)
            self.assertEqual(dst.read_bytes(), expected)

        dio.publish_ledger(self.path, state, self.latch, sync=sync, replace=publish)
        self.assertEqual(events, ["sync", "replace"])
        self.assert_private(self.path)
        self.assert_no_temps()

    def test_concurrent_publishers_use_independent_staging_files(self):
        old = b'{"generation":0}'
        self.path.write_bytes(old)
        states = [{"generation": i, "text": _TEXT * self.rng.randint(200, 600)} for i in range(1, 6)]
        ready = threading.Barrier(len(states), timeout=4)

        def writer(state):
            paths = []

            def publish(src, dst, *, latch):
                paths.append(src)
                self.assertEqual(src.read_bytes(), _json(state))
                self.assertEqual(dst.read_bytes(), old)
                # All readers release their handles before the Windows rename.
                ready.wait()
                dio.replace_atomic(src, dst, latch=latch)

            dio.publish_ledger(self.path, state, self.latch, sync=dio.fsync_or_taint, replace=publish)
            self.assertEqual(len(paths), 1)
            return paths[0]

        with ThreadPoolExecutor(max_workers=len(states)) as pool:
            paths = list(pool.map(writer, states, timeout=6))
        self.assertEqual(len(set(paths)), len(states))
        self.assertIn(self.path.read_bytes(), [_json(state) for state in states])
        self.assertEqual(list(self.root.iterdir()), [self.path])
        self.assert_private(self.path)

    def test_fault_before_publication_preserves_prior_state_or_absence(self):
        state = {"data": _TEXT * 100}

        def partial_write(obj, stream, **kwargs):
            stream.write('{"data":')
            stream.flush()
            raise OSError(errno.ENOSPC, "short write")

        for prior in (None, b'{"prior":1}'):
            if prior is not None:
                self.path.write_bytes(prior)
                self.path.chmod(0o640)
                before = self.path.stat().st_mode
            for stage in ("write", "fsync", "replace"):
                with self.subTest(stage=stage, prior=prior):
                    latch = dio.TaintLatch()
                    if stage == "write":
                        fault = mock.patch.object(json, "dump", side_effect=partial_write)
                    elif stage == "fsync":
                        fault = mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "sync"))
                    else:
                        fault = mock.patch.object(dio, "_replace_once", side_effect=OSError(errno.EINVAL, "rename"))
                    with fault as injected, self.assertRaises(OSError) as caught:
                        _publish(self.path, state, latch)
                    injected.assert_called_once()
                    if stage == "write":
                        self.assertEqual(caught.exception.errno, errno.ENOSPC)
                    elif stage == "fsync":
                        self.assertEqual(caught.exception.code, "E_DIO_TAINTED_EIO")
                        with self.assertRaises(dio.DurableIOError):
                            _publish(self.path, state, latch)
                    else:
                        self.assertEqual(caught.exception.code, "E_DIO_REPLACE_NONRETRYABLE")
                    self.assertEqual(latch.state, dio.DioState.TAINTED_EIO if stage == "fsync" else dio.DioState.CLEAN)
                    if prior is None:
                        self.assertFalse(self.path.exists())
                    else:
                        self.assertEqual(self.path.read_bytes(), prior)
                        self.assertEqual(self.path.stat().st_mode, before)
                    self.assert_no_temps()

    @_NEED_LOCK
    def test_lock_rejects_damaged_ledgers_and_recovers_after_repair(self):
        with dio.locked_ledger(self.path, self.latch) as initial:
            self.assertEqual(initial, {})
        state = {"list": [{"value": _TEXT}, 42], "flag": False}
        raw = _json(state)
        damaged = [raw[:i] for i in (0, 1, *self.rng.sample(range(2, len(raw) - 1), 12), len(raw) - 1)]
        damaged += [b'{"a":{"x":0,"\\u0078":1}}', b'{"a":1,"a":2}', b'{"k":"\xff"}',
                    b"[]", b"null", b"42", raw + b"{}", b'{"a":[NaN]}', b'{"a":-Infinity}', b'{"a":Infinity}']
        for data in damaged:
            with self.subTest(data=data):
                self.path.write_bytes(data)
                with self.assertRaises(dio.DurableIOError) as caught:
                    with dio.locked_ledger(self.path, self.latch):
                        self.fail("corrupt ledger yielded state")
                self.assertEqual(caught.exception.code, "E_DIO_CHAIN_BREAK")
                self.assertEqual(self.path.read_bytes(), data)
        _publish(self.path, state, self.latch)
        with dio.locked_ledger(self.path, self.latch) as loaded:
            self.assertEqual(loaded, state)
        self.assert_no_temps()

    def test_unicode_overwrites_in_narrow_locale(self):
        states = [{_TEXT: [self.rng.randrange(10000), _TEXT * n]} for n in (1, 30, 0, 5)]
        script = """
import codecs, json, locale, sys
from pathlib import Path
from recursion_core.workspace import _durable_io as dio
path = Path(sys.argv[1]) / "ledger"
latch = dio.TaintLatch()
print(sys.flags.utf8_mode, codecs.lookup(locale.getencoding()).name)
for state in json.loads(sys.stdin.buffer.read()):
    for _ in range(3):
        dio.publish_ledger(path, state, latch, sync=dio.fsync_or_taint, replace=dio.replace_atomic)
        print(path.read_bytes().hex())
"""
        header, *rows = self.child(script, data=_json(states)).decode("ascii").splitlines()
        self.assertTrue(header.startswith("0 "), header)
        if sys.platform.startswith("linux"):
            self.assertEqual(header, "0 ascii")
        self.assertEqual(rows, [_json(s).hex() for s in states for _ in range(3)])
        self.assertEqual(json.loads(self.path.read_bytes()), states[-1])
        self.assert_private(self.path)
        self.assert_no_temps()


class Record(NamedTuple):
    raw: bytes
    bundle: flight.FlightBundle
    rubric: dict | None
    meta: dict

    @property
    def summary(self):
        b = self.bundle
        boundary = b.boundary
        return {
            "bundle_id": self.meta["bundle_id"], "source": self.meta["source"],
            "promoted": self.meta["promoted"], "size_bytes": len(self.raw),
            "run_id": b.run_id, "hard_task": b.hard_task, "outcome": b.outcome,
            "step_count": len(b.steps), "touched_paths": sorted(set(boundary.read_set + boundary.write_set)),
            "pre_state_hash": boundary.pre_state_hash, "post_state_hash": boundary.post_state_hash,
            "boundary_pre_hash": boundary.boundary_pre_hash, "boundary_post_hash": boundary.boundary_post_hash,
        }


def _record(key, bid, seq):
    rng = random.Random(0xB017 + seq)
    paths = [f"/part-{i}" for i in rng.sample(range(20), rng.randint(1, 4))]
    mount = Mount(snapshot_from_files({p: rng.randbytes(rng.randrange(1, 200)) for p in paths}))
    actions = [replay.TrajectoryAction("vfs.cat", p) for p in paths]
    actions.append(replay.TrajectoryAction("vfs.write", paths[0], {"content_utf8": _TEXT * (seq % 5 + 1)}))
    bundle = replay.execute_trajectory(
        mount, mount.fork(mount.main), actions, run_id=f"run-{seq}",
        ambient_boundary=replay.AmbientBoundary.create(permissions=["read"], feature_flags={"test": bool(seq % 2)}),
        hard_task=bool(seq % 3), failed=bool(seq % 2), assistant_claim=f"{seq} {_TEXT}", cot_trace=_TEXT,
    )
    rubric = {"checks": [{"check_id": "exits", "kind": "all_tool_exits_ok"}]} if seq % 2 else None
    meta = dict(source=rng.choice(("manual", "live")), recorded_seq=seq, recorded_at=seq + 0.125,
                promoted=bool(seq % 3), promotion_reason="sample" if seq % 3 else "")
    raw = flight._serialize_bundle_envelope(bid, bundle, hmac_key=key, rubric_dict=rubric, **meta)
    return Record(raw, replace(bundle, partial_workspace=True), rubric, dict(meta, bundle_id=bid, size_bytes=len(raw)))


class FlightProperties(DiskCase):
    def setUp(self):
        super().setUp()
        self.store = self.open_store()
        self.key = self.store.get_or_create_hmac_key()
        self.key_size = len(self.key.hex()) + 1

    def open_store(self, **kwargs):
        store = flight.FlightBundleStore(self.root, **kwargs)
        self.addCleanup(store.close)
        return store

    def write(self, store, record):
        meta = record.meta
        result = store.write_bundle(meta["bundle_id"], record.raw, recorded_seq=meta["recorded_seq"])
        self.assertEqual(result, (True, "ok", 0))

    def assert_catalog(self, store, model):
        self.assertEqual(store.read_hmac_key(), self.key)
        self.assertEqual(store.bundle_count(), len(model))
        self.assertEqual(store.total_flight_bytes(), self.key_size + sum(len(r.raw) for r in model.values()))
        self.assertEqual(store.list_summaries(), [model[k].summary for k in sorted(model)])
        for bid, record in model.items():
            path = store.bundles_dir / f"{bid}.json"
            self.assertEqual(path.read_bytes(), record.raw)
            self.assert_private(path)
            self.assertEqual(store.read_bundle(bid), (record.bundle, record.rubric, record.meta))
        self.assert_no_temps()

    def test_seeded_overwrites_and_filtered_pages_across_restarts(self):
        model = {}
        ids = self.rng.sample([f"b{i:02}" for i in range(100)], 12)
        store = self.store
        for seq, bid in enumerate(ids + self.rng.choices(ids, k=8), 1):
            with self.subTest(seq=seq, bid=bid):
                self.assertEqual(store.next_seq(), seq)
                record = _record(self.key, bid, seq)
                doc = json.loads(record.raw)
                mac = doc.pop("envelope_hmac")
                self.assertEqual(mac, hmac.digest(self.key, _json(doc), "sha256").hex())
                self.write(store, record)
                model[bid] = record
                if seq in (6, 12, 16, 20):
                    self.assert_catalog(store, model)
                    store.close()
                    store = self.open_store(max_summary_cache_bytes=self.rng.choice((0, 8192)))
                    self.assert_catalog(store, model)
        self.assertEqual(store.next_seq(), 21)
        for outcome in (None, "pass", "fail"):
            rows = [model[k].summary for k in sorted(model) if outcome is None or model[k].bundle.outcome == outcome]
            self.assertGreater(len(rows), 1)
            after = None
            for pos in range(0, len(rows), 2):
                page = rows[pos:pos + 2]
                cursor = page[-1]["bundle_id"] if pos + 2 < len(rows) else None
                result = store.list_summaries_page(limit=2, after=after, outcome=outcome)
                self.assertEqual(result, (page, len(rows), cursor, None))
                result[0][0]["touched_paths"].clear()
                after = cursor
        self.assert_catalog(store, model)

    def test_ring_retains_exact_newest_records_within_budget(self):
        budget = 24000
        model = {}
        store = self.open_store(budget_bytes=budget)
        evicted = []
        for seq in range(1, 17):
            bid = f"ring-{self.rng.getrandbits(64):016x}"
            record = _record(self.key, bid, seq)
            model[bid] = record
            victims = []
            while self.key_size + sum(len(r.raw) for r in model.values()) > budget:
                victims.append(next(iter(model)))
                del model[victims[-1]]
            self.assertIn(bid, model)
            actual = []
            result = store.write_bundle(bid, record.raw, recorded_seq=seq, on_evict=actual.append)
            self.assertEqual(result, (True, "ok", len(victims)))
            self.assertEqual(actual, victims)
            for old in victims:
                self.assertIsNone(store.read_bundle(old))
            evicted.extend(actual)
            self.assert_catalog(store, model)
            if seq % 4 == 0:
                store.close()
                store = self.open_store(budget_bytes=budget)
                self.assert_catalog(store, model)
                self.assertEqual(store.next_seq(), seq + 1)
        self.assertGreater(len(evicted), 5)

    def test_sequence_survives_out_of_order_overwrites_and_empty_ring(self):
        sequences = self.rng.sample(range(10, 10000), 8)
        high = max(sequences)
        sequences.remove(high)
        for seq in [high, *sequences]:
            record = _record(self.key, "slot", seq)
            self.write(self.store, record)
            cold = self.open_store()
            self.assert_catalog(cold, {"slot": record})
            self.assertEqual(cold.next_seq(), high + 1)
        self.assertEqual(self.store.evict_to_fit(self.store.budget_bytes - self.key_size), 1)
        self.store.close()
        empty = self.open_store()
        self.assert_catalog(empty, {})
        self.assertEqual(empty.next_seq(), high + 1)
        self.write(empty, _record(self.key, "again", high + 1))
        self.assertEqual(self.open_store().next_seq(), high + 2)

    def test_corruption_omits_only_damaged_row_and_repair_restores_it(self):
        good = _record(self.key, "other", 1)
        target = _record(self.key, "target", 2)
        for record in (good, target):
            self.write(self.store, record)
        path = self.store.bundles_dir / "target.json"
        raw = target.raw
        doc = json.loads(raw)
        doc["recorded_seq"] += 1
        changed = _json(doc)
        doc = json.loads(raw)
        mac = doc["envelope_hmac"]
        doc["envelope_hmac"] = ("0" if mac[0] != "0" else "1") + mac[1:]
        cases = [(changed, "envelope_hmac_mismatch"), (_json(doc), "envelope_hmac_mismatch"),
                 (good.raw, "bundle_id_mismatch"), (b"\xff", "bundle_json_invalid")]
        cuts = [0, len(raw) - 2, *self.rng.sample(range(1, len(raw) - 2), 6)]
        cases.extend((raw[:i], "bundle_json_invalid") for i in cuts)
        for data, reason in cases:
            with self.subTest(reason=reason, size=len(data)):
                self.assertEqual(len(self.store.list_summaries()), 2)
                # A size change invalidates cached rows even on coarse timestamp filesystems.
                path.write_bytes(data if len(data) != len(raw) else data + b" ")
                for reader in (self.store, self.open_store()):
                    with self.assertRaisesRegex(ValueError, "^" + reason):
                        reader.read_bundle("target")
                    self.assertEqual(reader.list_summaries_page(), ([good.summary], 1, None, None))
                    self.assertEqual(reader.list_summaries_page(after="target"), ([], 0, None, "after_unknown"))
                path.write_bytes(raw)
                self.assert_catalog(self.store, {"other": good, "target": target})

    def test_authenticated_envelope_still_requires_matching_inner_digests(self):
        record = _record(self.key, "check", 5)
        self.write(self.store, record)
        path = self.store.bundles_dir / "check.json"
        for reason in ("ambient_digest", "blob_digest", "boundary_pre_hash", "boundary_post_hash", "step_output_digest"):
            with self.subTest(reason=reason):
                doc = json.loads(record.raw)
                del doc["envelope_hmac"]
                boundary = doc["bundle"]["boundary"]
                if reason == "ambient_digest":
                    doc["bundle"]["ambient_boundary"]["permissions"].append("write")
                elif reason == "blob_digest":
                    blobs = boundary["blobs_b64"]
                    blobs[next(iter(blobs))] = ""
                elif reason == "step_output_digest":
                    doc["bundle"]["steps"][0]["output"] += "!"
                else:
                    boundary[reason] = "0" * 64
                doc["envelope_hmac"] = hmac.digest(self.key, _json(doc), "sha256").hex()
                path.write_bytes(_json(doc))
                with self.assertRaisesRegex(ValueError, "^" + reason + "_mismatch"):
                    self.open_store().read_bundle("check")
        path.write_bytes(record.raw)
        self.assert_catalog(self.open_store(), {"check": record})

    def test_process_exit_on_either_side_of_rename(self):
        old = _record(self.key, "slot", 1)
        new = _record(self.key, "slot", 2)
        self.assertNotEqual(len(old.raw), len(new.raw))
        self.write(self.store, old)
        self.store.close()
        script = """
import os, sys
from pathlib import Path
from recursion_core.workspace import _flight_store as flight
store = flight.FlightBundleStore(Path(sys.argv[1]))
rename = flight._replace_atomic_retry
def stop(src, dst, *, latch):
    if sys.argv[2] == "after":
        rename(src, dst, latch=latch)
    os._exit(73)
flight._replace_atomic_retry = stop
store.write_bundle("slot", sys.stdin.buffer.read(), recorded_seq=2)
"""
        for when, expected in (("before", old), ("after", new)):
            with self.subTest(when=when):
                self.child(script, when, data=new.raw, status=73)
                cold = self.open_store()
                staged = list(cold.bundles_dir.glob("*.tmp"))
                self.assertEqual([p.read_bytes() for p in staged], [new.raw] if when == "before" else [])
                self.assertEqual(cold.list_summaries(), [expected.summary])
                self.assertEqual(cold.next_seq(), expected.meta["recorded_seq"] + 1)
                cold.ensure_dirs()
                self.assert_catalog(cold, {"slot": expected})
                cold.close()

    def test_short_writes_and_writeback_faults_do_not_mix_generations(self):
        old = _record(self.key, "slot", 1)
        new = _record(self.key, "slot", 2)
        self.write(self.store, old)
        write = os.write
        for phase in ("partial", "flush", "success"):
            with self.subTest(phase=phase):
                store = self.open_store()
                calls = []

                def short_write(fd, data):
                    if phase == "partial" and calls:
                        raise OSError(errno.ENOSPC, "interrupted write")
                    n = write(fd, data[:self.rng.randint(50, 150)])
                    calls.append(n)
                    return n

                with mock.patch.object(os, "write", short_write):
                    if phase == "partial":
                        with self.assertRaises(OSError) as caught:
                            self.write(store, new)
                        self.assertEqual(caught.exception.errno, errno.ENOSPC)
                        self.assertEqual(len(calls), 1)
                    elif phase == "flush":
                        with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "sync")):
                            with self.assertRaises(dio.DurableIOError) as caught:
                                self.write(store, new)
                        self.assertEqual(caught.exception.code, "E_DIO_TAINTED_EIO")
                        self.assertEqual(store.taint_latch.state, dio.DioState.TAINTED_EIO)
                    else:
                        self.write(store, new)
                if phase != "partial":
                    self.assertGreater(len(calls), 1)
                    self.assertEqual(sum(calls), len(new.raw))
                expected = new if phase == "success" else old
                cold = self.open_store()
                self.assert_catalog(cold, {"slot": expected})
                self.assertEqual(cold.next_seq(), expected.meta["recorded_seq"] + 1)

    def test_concurrent_writers_and_reader_observe_whole_records(self):
        workers, rounds = 4, 5
        ids = [f"worker-{i}" for i in range(workers)]
        records = {n: _record(self.key, ids[(n - 1) % workers], n) for n in range(1, workers * rounds + 1)}
        barrier = threading.Barrier(workers + 1, timeout=4)
        store = self.store

        def writer():
            issued = []
            for _ in range(rounds):
                barrier.wait()
                seq = store.next_seq()
                issued.append(seq)
                self.write(store, records[seq])
                barrier.wait()
            return issued

        def reader():
            for offset in range(0, len(records), workers):
                current = records[offset + 1]
                bid = current.meta["bundle_id"]
                candidates = [current]
                if offset:
                    candidates.append(records[offset + 1 - workers])
                barrier.wait()
                loaded = store.read_bundle(bid)
                rows = store.list_summaries()
                barrier.wait()
                allowed = [(r.bundle, r.rubric, r.meta) for r in candidates]
                self.assertIn(loaded, allowed if offset else [None, *allowed])
                names = [r["bundle_id"] for r in rows]
                self.assertEqual(names, ids if offset else sorted(set(names)))
                for row in rows:
                    n = offset + ids.index(row["bundle_id"]) + 1
                    options = [records[n].summary]
                    if offset:
                        options.append(records[n - workers].summary)
                    self.assertIn(row, options)

        with ThreadPoolExecutor(max_workers=workers + 1) as pool:
            jobs = [pool.submit(writer) for _ in ids]
            observer = pool.submit(reader)
            issued = [seq for job in jobs for seq in job.result(timeout=6)]
            observer.result(timeout=6)
        self.assertEqual(sorted(issued), list(records))
        model = {r.meta["bundle_id"]: r for r in records.values()}
        self.assert_catalog(store, model)
        store.close()
        cold = self.open_store()
        self.assert_catalog(cold, model)
        self.assertEqual(cold.next_seq(), len(records) + 1)


if __name__ == "__main__":
    unittest.main()
