"""Bounds of the workspace flight core: DWPD ledger and WAL files, bundle reload, request schema, caches and rubric.

Each test holds one refusal or one isolation that the modules did not have. Nothing here needs a platform feature:
where a host cannot make a FIFO or a link (Windows, simulated Windows), the file's reported mode is patched instead.
"""

from __future__ import annotations

import base64
import contextlib
import gc
import hashlib
import json
import os
import sqlite3
import stat
import struct
import tempfile
import threading
import types
import unittest
from collections.abc import Mapping
from pathlib import Path
from unittest import mock

from recursion_core.events import turn_codec
from recursion_core.vfs import names as vfs_names
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _dwpd as dwpd
from recursion_core.workspace import _dwpd_retry as dwpd_retry
from recursion_core.workspace import _flight_handlers as handlers
from recursion_core.workspace import _flight_schema as schema
from recursion_core.workspace import _flight_summary_cache as summary_cache
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace import _types as wt
from recursion_core.workspace.flight_recorder import CausalFlightRecorder
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric

NAN, INF = float("nan"), float("inf")
DAY = 20000
PAGE = 512
DEEP = "[" * 200_000


class SpoofMeta(type):
    """Makes its classes equal to any type in ``==`` and ``in``."""

    def __eq__(cls, other):
        return True

    __hash__ = type.__hash__


class Spoof(metaclass=SpoofMeta):
    pass


class LyingList(list):
    """Holds what it was given and shows a checker nothing."""

    def __iter__(self):
        return iter(())


class FlipMapping(Mapping):
    """Answers the first read of its one key with ``first`` and every later read with ``then``."""

    def __init__(self, key, first, then):
        self.key, self.values_left, self.then = key, [first], then

    def __getitem__(self, key):
        if key != self.key:
            raise KeyError(key)
        return self.values_left.pop() if self.values_left else self.then

    def __iter__(self):
        return iter((self.key,))

    def __len__(self):
        return 1


def wal_bytes(pages, *, salt=7):
    """A little-endian WAL that commits each ``(page number, page bytes)`` in its own transaction."""
    head = struct.pack(">6I", 0x377F0682, 3007000, PAGE, 0, salt, salt + 1)
    sums = dwpd.wal_checksum(head, 0, 0, big_endian=False)
    raw = head + struct.pack(">2I", *sums)
    for pgno, page in pages:
        frame = struct.pack(">2I", pgno, 4)
        sums = dwpd.wal_checksum(page, *dwpd.wal_checksum(frame, *sums, big_endian=False), big_endian=False)
        raw += frame + struct.pack(">4I", salt, salt + 1, *sums) + page
    return raw


def with_mode(real, kind):
    """``os.lstat`` or ``os.fstat`` that reports every file as ``kind``.

    Not an ``os.stat_result``: building one crashes the interpreter where simulated Windows hides ``posix``.
    """
    def patched(*args, **kwargs):
        return types.SimpleNamespace(st_mode=kind | 0o600, st_size=real(*args, **kwargs).st_size)
    return patched


class TempCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.db = self.dir / "turns.db"
        self.sidecar = dwpd.dwpd_sidecar_path(self.db)

    def ledger(self, **fields) -> str:
        doc = {"schema": dwpd.DWPD_LEDGER_SCHEMA, "day_ordinal": DAY, "bytes_written": 900, **fields}
        return json.dumps(doc)

    def write_ledger(self, text: str) -> None:
        self.sidecar.write_text(text, encoding="ascii")

    def temp_files(self) -> list:
        return sorted(p.name for p in self.dir.iterdir() if p.name.endswith(".tmp"))


# -- _dwpd ---------------------------------------------------------------------------------------------


class LedgerReadTests(TempCase):
    def refused(self, text: str) -> None:
        self.write_ledger(text)
        with self.assertRaisesRegex(ValueError, "dwpd ledger"):
            dwpd.load_dwpd_ledger(self.db, DAY)

    def test_only_a_missing_ledger_means_nothing_was_spent(self):
        self.assertEqual(dwpd.load_dwpd_ledger(self.db, DAY), 0)
        self.sidecar.mkdir()
        with self.assertRaisesRegex(ValueError, "dwpd ledger"):
            dwpd.load_dwpd_ledger(self.db, DAY)
        self.sidecar.rmdir()
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.sidecar)
            with self.assertRaisesRegex(ValueError, "dwpd ledger"):
                dwpd.load_dwpd_ledger(self.db, DAY)
            self.sidecar.unlink()

    def test_a_linked_ledger_is_refused(self):
        other = self.dir / "other.json"
        other.write_text(self.ledger(bytes_written=0), encoding="ascii")
        try:
            os.symlink(other, self.sidecar)
            patched = contextlib.nullcontext()
        except (OSError, NotImplementedError):  # a Windows account that may not make links
            self.write_ledger(self.ledger(bytes_written=0))
            patched = mock.patch.object(dwpd.os, "lstat", with_mode(os.lstat, stat.S_IFLNK))
        with patched, self.assertRaisesRegex(ValueError, "dwpd ledger"):
            dwpd.load_dwpd_ledger(self.db, DAY)

    def test_a_ledger_that_is_not_one_plain_document_is_a_value_error(self):
        self.write_ledger(self.ledger())
        self.assertEqual(dwpd.load_dwpd_ledger(self.db, DAY), 900)
        plain = self.ledger()
        for name, text in (("spend given twice", plain[:-1] + ', "bytes_written": 0}'), ("deep", DEEP),
                           ("nan", plain[:-1] + ', "x": NaN}'), ("1e999", plain[:-1] + ', "x": 1e999}')):
            with self.subTest(name):
                self.refused(text)

    def test_amounts_past_any_file_size_and_untyped_fields_are_refused(self):
        big = 2 ** 63
        for fields in ({"bytes_written": big}, {"pending_bytes": big}, {"last_observed_physical_bytes": big},
                       {"pending_db_mtime_ns": big}, {"last_observed_files": {"db": big}},
                       {"last_observed_wal": {"salt1": big}}, {"pending_kind": ["checkpoint"]},
                       {"pending_kind": None}):
            with self.subTest(fields=str(fields)[:60]):
                self.refused(self.ledger(**fields))

    def test_a_page_has_one_spelling_and_a_real_number(self):
        for key in ("0", "-1", "01", "+1", " 1", "1_0", "\u0663", "", "4294967295", "9" * 30, "one"):
            with self.subTest(key=key):
                self.refused(self.ledger(pending_page_hashes={key: "missing"}))
        self.write_ledger(self.ledger(pending_page_hashes={"1": "missing", "4294967294": "missing"}))
        self.assertEqual(dwpd.load_dwpd_ledger(self.db, DAY), 900)

    def test_the_size_of_a_ledger_is_bounded(self):
        with mock.patch.object(dwpd, "_MAX_SIDECAR_BYTES", 400):
            self.refused(self.ledger(x="y" * 400))
            with self.assertRaisesRegex(ValueError, "too large"):
                dwpd.save_dwpd_ledger(self.db, DAY, 1, pending_page_hashes={str(i): "0" * 64 for i in range(1, 9)},
                                      pending_same_content_pgnos=[])
            self.assertEqual(self.temp_files(), [])


class LedgerSaveTests(TempCase):
    def test_a_save_takes_exact_amounts_only(self):
        dwpd.save_dwpd_ledger(self.db, DAY, 900)
        kept = self.sidecar.read_bytes()
        for value in (True, 1.9, NAN, "5", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    dwpd.save_dwpd_ledger(self.db, DAY, value)
                if value is not None:
                    for name in ("pending_bytes", "last_observed_physical_bytes", "pending_db_mtime_ns"):
                        with self.assertRaises(ValueError, msg=name):
                            dwpd.save_dwpd_ledger(self.db, DAY, 1, **{name: value})
                    with self.assertRaises(ValueError):
                        dwpd.save_dwpd_ledger(self.db, DAY, 1, last_observed_files={"db": value})
        for day in (True, 1.0, "5", -1, 10 ** 12):
            with self.subTest(day=day), self.assertRaises(ValueError):
                dwpd.save_dwpd_ledger(self.db, day, 1)
        with self.assertRaises(ValueError):
            dwpd.save_dwpd_ledger(self.db, DAY, 1, pending_kind=b"append")
        self.assertEqual((self.sidecar.read_bytes(), self.temp_files()), (kept, []))

    def test_a_ledger_the_loader_would_refuse_is_never_published(self):
        dwpd.save_dwpd_ledger(self.db, DAY, 900)
        for wal in ({"salt1": -1}, {"page_size": True}, {"mid_ckpt_charged": [[0, 1]]}, {"last_valid_cksum": [1]}):
            with self.subTest(wal=wal), self.assertRaises(ValueError):
                dwpd.save_dwpd_ledger(self.db, DAY, 0, last_observed_wal=wal)
        for pages in ([True], [1.5], [0]):
            with self.subTest(pages=pages), self.assertRaises(ValueError):
                dwpd.save_dwpd_ledger(self.db, DAY, 0, pending_page_hashes={"1": "missing"},
                                      pending_same_content_pgnos=pages)
        self.assertEqual(dwpd.load_dwpd_ledger(self.db, DAY), 900)
        with mock.patch.object(dwpd, "db_file_mtime_ns", return_value=-5):  # a file dated before 1970
            dwpd.save_dwpd_ledger(self.db, DAY, 901, pending_page_hashes={"1": "missing"})
            self.assertEqual(dwpd.load_dwpd_ledger(self.db, DAY), 901)

    def test_a_failed_publish_leaves_no_temp_file(self):
        self.sidecar.mkdir()
        with self.assertRaises(OSError):
            dwpd.save_dwpd_ledger(self.db, DAY, 1)
        self.assertEqual(self.temp_files(), [])
        self.sidecar.rmdir()
        for name in ("replace", "fsync"):
            with self.subTest(name), mock.patch.object(dwpd.os, name, side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    dwpd.save_dwpd_ledger(self.db, DAY, 1)
                self.assertEqual(self.temp_files(), [])


class WalFileTests(TempCase):
    def setUp(self):
        super().setUp()
        self.wal = Path(f"{self.db}-wal")
        self.addCleanup(dwpd._remember_wal, os.path.abspath(self.wal), None)

    def test_a_file_that_is_not_regular_is_never_read(self):
        page = b"\x01" * PAGE
        self.wal.write_bytes(wal_bytes([(1, page)]))
        self.db.write_bytes(page)
        self.assertEqual(dwpd.read_wal_state(self.db).committed_pgnos, (1,))
        self.assertEqual(dwpd._read_db_page_hash(str(self.db), 1, PAGE), hashlib.sha256(page).hexdigest())
        with mock.patch.object(dwpd.os, "fstat", with_mode(os.fstat, stat.S_IFIFO)):
            self.assertEqual(dwpd.read_wal_state(self.db), dwpd.WalState())
            self.assertEqual(dwpd._read_db_page_hash(str(self.db), 1, PAGE), "missing")
            self.assertEqual(dwpd._read_wal_frame_page_hash(str(self.wal), 1, PAGE), "")

    def test_a_fifo_beside_the_database_does_not_block(self):
        fifo = hasattr(os, "mkfifo")
        if fifo:
            os.mkfifo(self.wal)
            os.mkfifo(self.db)
        else:  # no FIFO on this host: the open itself must ask not to wait, wherever the flag exists
            self.wal.write_bytes(wal_bytes([(1, b"\x02" * PAGE)]))
        asked, found, real_open = [], [], os.open

        def watched(path, flags, *args, **kwargs):
            asked.append(flags)
            return real_open(path, flags, *args, **kwargs)

        def read():
            found.append((dwpd.read_wal_state(self.db), dwpd._read_db_page_hash(str(self.db), 1, PAGE)))

        with mock.patch.object(dwpd.os, "open", watched):
            worker = threading.Thread(target=read, daemon=True)
            worker.start()
            worker.join(5)
            stuck = worker.is_alive()
            while worker.is_alive():  # give each blocked open a writer, so that a failing run ends
                for path in (self.wal, self.db):
                    with contextlib.suppress(OSError):
                        os.close(real_open(path, os.O_WRONLY | os.O_NONBLOCK))
                worker.join(0.05)
        self.assertFalse(stuck, "a reader waited for a FIFO writer")
        self.assertEqual(found[0][1], "missing")
        self.assertTrue(asked)
        nonblock = getattr(os, "O_NONBLOCK", 0)
        self.assertTrue(all(flags & nonblock == nonblock for flags in asked))

    def test_budget_numbers_are_compared_and_never_converted(self):
        huge = 10 ** 400
        for args in ((4096, 10 ** 12, huge, None), (4096, huge, 0.005, None), (4096, huge, 0.005, 1),
                     (4096, 10 ** 12, NAN, None), (4096, 10 ** 12, True, None)):
            with self.subTest(args=str(args)[:40]), self.assertRaises(ValueError):
                dwpd.validate_dwpd_budget(*args)
        self.assertEqual(dwpd.validate_dwpd_budget(4096, 10 ** 9, 0.005, None), 5_000_000)


# -- _dwpd_retry ---------------------------------------------------------------------------------------


class RetryTests(TempCase):
    def flush(self, spent=950):
        files = {"db": 0, "wal": 0, "shm": 0}
        return dwpd_retry.flush_pending_clean_ledger(
            (self.db, DAY, spent, files, dwpd.WalState()), cur_day_ordinal=DAY, retrying=True)

    def test_a_retry_never_replaces_a_ledger_it_cannot_read(self):
        plain = self.ledger()
        for name, text in (("deep", DEEP), ("spend given twice", '{"bytes_written": 99999, ' + plain[1:]),
                           ("nan", plain[:-1] + ', "x": NaN}')):
            with self.subTest(name):
                self.write_ledger(text)
                with self.assertRaises(ValueError):
                    self.flush()
                self.assertEqual(self.sidecar.read_text(encoding="ascii"), text)
        self.write_ledger(plain)
        self.assertEqual(self.flush(), (True, None))
        self.assertEqual(dwpd.load_dwpd_ledger(self.db, DAY), 950)

    def test_a_ledger_path_that_is_a_folder_is_not_a_missing_ledger(self):
        self.sidecar.mkdir()
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            self.flush()
        self.assertEqual(self.temp_files(), [])

    def test_a_lock_is_shared_while_used_and_kept_no_longer(self):
        gc.collect()
        before = len(dwpd_retry._SIDECAR_LOCKS)
        held = dwpd_retry.sidecar_lock(self.db)
        for i in range(200):
            with dwpd_retry.sidecar_lock(self.dir / f"other-{i}.db"):
                pass
        with dwpd_retry.sidecar_lock(self.db):
            self.assertTrue(held.locked())
        self.assertIs(dwpd_retry.sidecar_lock(self.db), held)
        gc.collect()
        self.assertLessEqual(len(dwpd_retry._SIDECAR_LOCKS), before + 1)


# -- _persistence --------------------------------------------------------------------------------------


class ReloadTests(TempCase):
    """A stored run whose records are chained correctly but hold the wrong kinds of value."""

    @classmethod
    def setUpClass(cls):
        mount = Mount(snapshot_from_files({"/a": b"one", "/d/x": b"x"}))
        with CausalFlightRecorder() as rec:
            session = rec.start_session("run-1", mount, mount.fork(mount.main),
                                        ambient_boundary=wt.AmbientBoundary.create(permissions=("vfs.read",)))
            session.list_dir("/d")
            session.write_file("/a", "two")
            session.record_tool_output("bash", "out", args={"cmd": "true"})
            cls.bundle, _receipt = session.finish(failed=True)

    def reload(self, change=None):
        turns = persist.build_tbw1_turns(self.bundle)
        if change is not None:
            change({(t["payload"].get("record_kind") or t["payload"].get("tool")): t["payload"] for t in turns})
        self.db.unlink(missing_ok=True)
        with contextlib.closing(sqlite3.connect(self.db)) as conn:
            conn.execute("CREATE TABLE config (key TEXT, value TEXT)")
            conn.execute("CREATE TABLE turns (seq INTEGER PRIMARY KEY, turn_id TEXT, frame BLOB, digest BLOB)")
            conn.execute("CREATE TABLE blobs (digest BLOB, bytes BLOB)")
            conn.execute("INSERT INTO config VALUES ('format', 'TBW1')")
            prev = turn_codec.GENESIS
            for seq, turn in enumerate(turns, 1):
                frame = turn_codec.encode_frame(
                    {**turn, "seq": seq, "at": "2026-01-01T00:00:00.000Z", "refs": {}}, prev)
                prev = turn_codec.frame_digest(frame)
                conn.execute("INSERT INTO turns VALUES (?, ?, ?, ?)", (seq, turn["turn_id"], frame, prev))
            conn.commit()
        return persist.reconstruct_bundle_from_turns(self.db, "run-1")

    def test_an_unchanged_run_reloads(self):
        loaded = self.reload()
        self.assertEqual((loaded.steps, loaded.boundary), (self.bundle.steps, self.bundle.boundary))

    def refused(self, record, **fields):
        with self.assertRaises(ValueError):
            self.reload(lambda records: records[record].update(fields))

    def test_a_field_of_another_type_is_refused_and_not_converted(self):
        boundary = "causal_boundary"
        for record, fields in (
                (boundary, {"read_set": "/a"}), (boundary, {"write_set": [1]}), (boundary, {"hard_task": "false"}),
                (boundary, {"step_count": "3"}), (boundary, {"pre_generation": 1.9}), (boundary, {"post_generation": True}),
                ("bash", {"step_index": "2"}), ("bash", {"exit_code": False}), ("bash", {"exit_code": "0"}),
                ("bash", {"args_json": "[]"}), ("bash", {"span_id": ["span-root"]}),
        ):
            with self.subTest(record=record, fields=fields):
                self.refused(record, **fields)

    def test_stored_json_is_parsed_strictly(self):
        for name, text in (("deep", DEEP), ("repeated key", '{"cmd": "true", "cmd": "rm"}'),
                           ("nan", '{"cmd": NaN}'), ("1e999", '{"cmd": 1e999}')):
            with self.subTest(name):
                self.refused("bash", args_json=text)

    def test_a_listing_entry_is_a_pair_and_a_permission_list_is_a_list(self):
        listing = '{"/d":["xf"]}'
        self.refused("causal_boundary", dir_listings_json=listing,
                     dir_listings_digest=hashlib.sha256(listing.encode()).hexdigest())
        ambient = {"permissions": "read", "feature_flags": {}, "env_boundary": {}, "target_constraints": {}}
        split = wt.AmbientBoundary.create(permissions=tuple("read"))
        self.refused("causal_boundary", ambient_json=json.dumps(ambient), ambient_digest=split.digest())


# -- _types --------------------------------------------------------------------------------------------


class AmbientBoundaryTests(unittest.TestCase):
    def test_one_string_is_not_a_set_of_permissions(self):
        for bad in ("read", b"read"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                wt.AmbientBoundary.create(permissions=bad)
        with self.assertRaises(ValueError):
            wt.AmbientBoundary.create().with_updates(permissions="read")
        self.assertEqual(wt.AmbientBoundary.create(permissions=["read"]).permissions, ("read",))

    def test_a_flag_is_a_bool(self):
        for bad in ("false", 0, 1, None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                wt.AmbientBoundary.create(feature_flags={"f": bad})
            with self.subTest(update=bad), self.assertRaises(ValueError):
                wt.AmbientBoundary.create().with_updates(feature_flags={"f": bad})
        self.assertEqual(wt.AmbientBoundary.create(feature_flags={"f": False}).flags_dict(), {"f": False})


# -- _flight_summary_cache -----------------------------------------------------------------------------


class SummaryCacheTests(unittest.TestCase):
    SIG, KEY = (1, 2, 3, 4, 5), b"k"

    def test_no_caller_can_change_a_cached_row(self):
        cache = summary_cache.BoundedSummaryCache(100_000)
        row = {"outcome": "pass", "touched_paths": ["/a"]}
        cache.put_entry("b", self.SIG, self.KEY, row)
        row["touched_paths"].append("/late")
        row["outcome"] = "fail"
        want = {"outcome": "pass", "touched_paths": ["/a"]}
        hit, first = cache.get_entry("b", self.SIG, self.KEY)
        self.assertEqual((hit, first), (True, want))
        first["touched_paths"].append("/later")
        self.assertEqual(cache.get_entry("b", self.SIG, self.KEY), (True, want))

    def test_nested_values_count_against_the_ceiling(self):
        cache = summary_cache.BoundedSummaryCache(10_000)
        for name, value in (("dict", {"k": "z" * 50_000}), ("list", [["z" * 50_000]]), ("key", {"z" * 50_000: 1})):
            with self.subTest(name):
                self.assertFalse(cache.put_entry(name, self.SIG, self.KEY, {"x": value}))
        self.assertEqual((len(cache), cache.bytes_used), (0, 0))
        self.assertTrue(cache.put_entry("flat", self.SIG, self.KEY, {"touched_paths": ["/a"], "n": 1}))
        self.assertGreater(cache.bytes_used, 0)
        del cache["flat"]
        self.assertEqual(cache.bytes_used, 0)

    def test_an_envelope_with_a_repeated_key_is_not_the_signed_one(self):
        def mac(key, body):
            return hashlib.sha256(key + wt.canonical_json(body).encode("ascii")).hexdigest()

        body = {"envelope_schema": schema.FLIGHT_ENVELOPE_SCHEMA, "bundle_id": "b1", "promoted": True,
                "bundle": {"schema": wt.BUNDLE_SCHEMA, "outcome": "pass", "boundary": {}, "steps": [], "run_id": "r"}}
        signed = wt.canonical_json({**body, "envelope_hmac": mac(b"k", body)})
        self.assertEqual(summary_cache.parse_summary_bytes("b1", signed.encode(), b"k", compute_hmac=mac)["run_id"], "r")
        added = '{"bundle_id":"evil","promoted":false,' + signed[1:]
        self.assertIsNone(summary_cache.parse_summary_bytes("b1", added.encode(), b"k", compute_hmac=mac))


# -- _flight_handlers ----------------------------------------------------------------------------------


class _Service:
    def __init__(self):
        self.ops, self.lock = 0, threading.Lock()

    def enter_flight_op(self):
        with self.lock:
            self.ops += 1
        return True

    def leave_flight_op(self):
        with self.lock:
            self.ops -= 1


class PrelimQueueTests(unittest.TestCase):
    def queue(self, build=lambda *a, **k: None, **options):
        ctrl = types.SimpleNamespace(_service=_Service(), _lock=threading.RLock(), _finalized_runs={},
                                     _finalizing_runs=set(), _build_run_bundle=build)
        queue = handlers.PrelimBundleQueue(ctrl, **options)
        self.addCleanup(queue.close)
        return ctrl._service, queue

    def test_waits_and_the_queue_bound_are_plain_usable_numbers(self):
        for name in ("coalesce_s", "max_defer_s"):
            for bad in (INF, NAN, -1.0, True, "1", 1e10, 10 ** 400):
                with self.subTest(name, bad=str(bad)[:8]), self.assertRaisesRegex(ValueError, name):
                    self.queue(**{name: bad})
        for bad in (0, -1, True, 1.5, INF, "8"):
            with self.subTest(max_pending=bad), self.assertRaisesRegex(ValueError, "max_pending"):
                self.queue(max_pending=bad)
        _service, queue = self.queue(max_pending=1, coalesce_s=0, max_defer_s=0)
        for bad in (INF, NAN, True, None):
            with self.subTest(timeout_s=bad), self.assertRaisesRegex(ValueError, "timeout_s"):
                queue.drain(bad)
        self.assertTrue(queue.drain(0))

    def test_an_interrupted_thread_start_gives_the_flight_op_back(self):
        built = []
        service, queue = self.queue(lambda rid, *a, **k: built.append(rid), coalesce_s=0, max_defer_s=0)
        real_start = threading.Thread.start

        def after_start(thread):
            real_start(thread)
            raise KeyboardInterrupt

        with mock.patch.object(threading.Thread, "start", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                queue.submit("never-ran", {}, False)
        self.assertEqual((service.ops, queue.has_pending()), (0, False))
        with mock.patch.object(threading.Thread, "start", side_effect=MemoryError):
            self.assertFalse(queue.submit("no-memory", {}, False))
        self.assertEqual((service.ops, queue.has_pending()), (0, False))
        with mock.patch.object(threading.Thread, "start", after_start):
            with self.assertRaises(KeyboardInterrupt):
                queue.submit("ran", {}, False)
        self.assertTrue(queue.drain(5.0))
        self.assertEqual((built, service.ops), (["ran"], 0))

    def test_one_build_that_exits_does_not_strand_the_runs_behind_it(self):
        built = []

        def build(run_id, *_args, **_kwargs):
            built.append(run_id)
            if run_id == "first":
                raise SystemExit("from a build")

        service, queue = self.queue(build, coalesce_s=0.2, max_defer_s=0.2)
        with mock.patch.object(threading, "excepthook"):
            self.assertTrue(queue.submit("first", {}, False))
            self.assertTrue(queue.submit("second", {}, False))
            self.assertTrue(queue.drain(5.0))
        self.assertEqual((built, service.ops), (["first", "second"], 0))


class RecordRequestTests(unittest.TestCase):
    """Requests that ``flight.record`` refuses before it touches the controller."""

    def record(self, **params):
        answer = handlers.handle_record(types.SimpleNamespace(), params)
        self.assertEqual(answer["code"], "request_invalid", answer)
        return answer["detail"]

    def test_a_weight_no_float_can_hold_is_refused(self):
        check = {"check_id": "c", "kind": "all_tool_exits_ok"}
        for text in ("1" + "0" * 400, "1e999", "-1", "0", "true", "NaN"):
            weight = json.loads(text)
            with self.subTest(text[:8]):
                self.assertEqual(self.record(rubric={"checks": [{**check, "weight": weight}]}), "rubric_check_weight:0")

    def test_an_integer_python_will_not_print_is_refused(self):
        self.assertEqual(self.record(steps=[{"tool": "bash", "args": {"n": [10 ** 5000]}}]), "steps_args:0")


# -- _flight_schema ------------------------------------------------------------------------------------


class SchemaTests(unittest.TestCase):
    def test_a_device_name_is_not_a_bundle_id(self):
        for name in ("NUL", "con", "aux.run", "COM1.x", "Lpt9"):
            with self.subTest(name):
                self.assertEqual(schema.validate_bundle_id(name)[1],
                                 {"code": "request_invalid", "detail": "invalid_bundle_id"})
        for name in ("run-nul", "console", "nul-1", "com10", "flight-0a.b"):
            with self.subTest(name):
                self.assertEqual(schema.validate_bundle_id(name), (name, None))

    def test_only_exact_json_values_pass(self):
        nested = [{"k": [1, 1.5, "s", None, True, 2 ** 2000]}]
        self.assertTrue(schema._check_json_finite(nested))
        for name, value in (("metaclass", Spoof()), ("list subclass", LyingList([NAN])), ("dict subclass", wt_dict(a=1)),
                            ("huge int", 10 ** 5000), ("nested", {"k": [Spoof()]})):
            with self.subTest(name):
                self.assertFalse(schema._check_json_finite(value))

    def test_a_refused_key_is_named_in_bounded_utf8(self):
        class Loud:
            def __format__(self, spec):
                raise AssertionError("a refused key ran its own code")

            __str__ = __repr__ = lambda self: self.__format__("")

        def details(key):
            yield schema._validate_params_mapping({key: 1}, frozenset()) if type(key) is str else (None, {"detail": ""})
            yield schema._parse_rubric({key: 1})
            yield schema._parse_rubric({"checks": [{key: 1}]})
            yield schema._parse_actions([{key: 1}])
            yield schema._parse_ambient({key: 1})

        for name, key in (("long", "x" * 100_000), ("surrogate", "\ud800"), ("object", Loud())):
            for where, (_value, err) in enumerate(details(key)):
                with self.subTest(name, where=where):
                    self.assertLess(len(err["detail"].encode("utf-8")), 200)
        self.assertEqual(schema._parse_rubric({"extra": 1})[1]["detail"], "rubric_unknown_field:extra")

    def test_the_value_that_was_checked_is_the_value_that_is_used(self):
        actions, err = schema._parse_actions([{"tool": "bash", "args": FlipMapping("n", 1, NAN)}])
        self.assertIsNone(err)
        self.assertEqual(actions[0].args, {"n": 1})
        for field, first, then in (("feature_flags", True, False), ("env_boundary", "v", 7),
                                   ("target_constraints", "v", 7)):
            with self.subTest(field):
                ambient, err = schema._parse_ambient({field: FlipMapping("k", first, then)})
                self.assertIsNone(err)
                self.assertEqual(ambient.to_dict()[field], {"k": first})
        good, evil = (base64.b64encode(text).decode("ascii") for text in (b"good", b"evil"))
        files, err = schema._parse_base_files({"/a": FlipMapping("b64", good, evil)}, 1000)
        self.assertEqual((files, err), ({"/a": b"good"}, None))

    def test_a_list_that_hides_its_items_is_refused(self):
        self.assertEqual(schema._parse_actions(LyingList([{"tool": 1}]))[1]["detail"], "steps")
        self.assertEqual(schema._parse_ambient({"permissions": LyingList(["p"])})[1]["detail"], "ambient_permissions")

    def test_a_state_that_is_not_a_word_is_no_terminal_state(self):
        for bad in (["ended"], {"x": 1}, 7, "x" * 1000):
            with self.subTest(bad=str(bad)[:12]):
                self.assertEqual(schema._run_terminal_state("run.get", {"run": {"state": bad}}), (None, False))
                failed = {"run": {"state": bad, "observed": {"state": bad}, "result": {"status": "error"}}}
                self.assertEqual(schema._run_terminal_state("run.get", failed), ("failed", True))
        self.assertEqual(schema._run_terminal_state("run.get", {"run": {"state": "ended"}}), ("ended", False))


class wt_dict(dict):
    """A plain-looking ``dict`` subclass."""


# -- split_rubric --------------------------------------------------------------------------------------


def grade(checks, files=None, **ambient):
    mount = Mount(snapshot_from_files(files or {}))
    boundary = wt.BoundarySnapshot("0" * 64, "1" * 64, "0" * 64, "1" * 64, 0, 0, 0, (), (), {}, {}, {}, {})
    bundle = wt.FlightBundle("test", "run", "pass", False, wt.AmbientBoundary.create(**ambient), boundary, (),
                             t0_mount=mount, t0_head=mount.main.head, post_head=mount.main.head)
    return SplitRubric(checks).grade(bundle)


class RubricTests(unittest.TestCase):
    def test_a_weight_is_a_positive_finite_number(self):
        for bad in (NAN, INF, -INF, 0, -1, True, "1", 10 ** 400, None):
            with self.subTest(bad=str(bad)[:8]), self.assertRaises(ValueError):
                RubricCheck("c", "all_tool_exits_ok", weight=bad)

    def test_the_score_stays_a_number_when_the_weights_add_up_past_a_float(self):
        ok, bad = RubricCheck("a", "file_exists", path="/a", weight=1e308), \
            RubricCheck("b", "file_exists", path="/b", weight=1e308)
        for checks, score in (((ok, ok), 1.0), ((ok, bad), 0.5), ((bad, bad), 0.0)):
            with self.subTest(score=score):
                verdict = grade(checks, {"/a": b""})
                self.assertEqual((verdict.rubric_score, verdict.passed), (score, score == 1.0))
                wt.canonical_json(verdict.to_dict())

    def test_a_file_the_run_nested_too_deep_fails_its_check(self):
        check = RubricCheck("c", "file_json_equals", path="/r.json", key_path="ok", expected=True)
        for uses in (1, 2):
            verdict = grade([check] * uses, {"/r.json": DEEP.encode()})
            self.assertEqual([(o.passed, o.detail) for o in verdict.checks], [(False, "invalid_json")] * uses)

    def test_a_detail_is_bounded(self):
        class Deep:
            def __repr__(self):
                raise RecursionError

        files = {"/r.json": json.dumps({"v": "y" * 1_000_000}).encode()}
        for expected in (1, "z" * 1_000_000, Deep()):
            detail = grade([RubricCheck("c", "file_json_equals", path="/r.json", key_path="v", expected=expected)],
                           files).checks[0].detail
            self.assertLess(len(detail), 5000)
            self.assertTrue(detail.startswith("actual='yyy"))

    def test_a_check_that_names_nothing_to_compare_does_not_pass(self):
        for check in (RubricCheck("c", "file_digest_equals", path="/missing"),
                      RubricCheck("c", "constraint_equals", key_path="typo"),
                      RubricCheck("c", "file_contains", path="/a"),
                      RubricCheck("c", "permission_present"),
                      RubricCheck("c", "feature_flag_equals", key_path="off"),
                      RubricCheck("c", "feature_flag_equals", key_path="on", expected="false"),
                      RubricCheck("c", "feature_flag_equals", key_path="on", expected=1)):
            with self.subTest(kind=check.kind, expected=check.expected):
                self.assertFalse(grade([check], {"/a": b"x = None"}, permissions=("None",),
                                       feature_flags={"on": True, "off": False}).passed)
        with self.assertRaises(vfs_names.NameRefused):
            grade([RubricCheck("c", "file_unchanged")])
        for name in ("on", "off"):
            check = RubricCheck("c", "feature_flag_equals", key_path=name, expected=name == "on")
            self.assertTrue(grade([check], feature_flags={"on": True, "off": False}).passed)

    def test_a_check_keeps_its_own_copy_of_what_it_expects(self):
        allowed, wanted = ["/a"], {"rows": [1]}
        writes = RubricCheck("w", "only_allowed_writes", expected=allowed)
        equal = RubricCheck("e", "file_json_equals", path="/r.json", key_path="v", expected=wanted)
        allowed.append("/evil")
        wanted["rows"].append(2)
        writes.to_dict()["expected"].append("/evil")
        equal.to_dict()["expected"]["rows"].append(3)
        self.assertEqual(writes.to_dict()["expected"], ["/a"])
        self.assertTrue(grade([equal], {"/r.json": b'{"v": {"rows": [1]}}'}).passed)
        parsed, err = schema._parse_rubric({"checks": [
            {"check_id": "e", "kind": "file_json_equals", "path": "/r.json", "key_path": "v", "expected": wanted}]})
        self.assertIsNone(err)
        wanted["rows"].clear()
        self.assertEqual(parsed.checks[0].expected, {"rows": [1, 2]})

    def test_text_is_not_split_into_paths_or_checks(self):
        for bad in ("/", "/a", b"/a"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                RubricCheck("c", "only_allowed_writes", expected=bad)
        for bad in ("ab", [{"check_id": "c"}]):
            with self.subTest(bad=str(bad)), self.assertRaises(ValueError):
                SplitRubric(bad)
        for fields in ({"check_id": 1}, {"check_id": "c", "key_path": 5}, {"check_id": "c", "kind": Spoof()}):
            with self.subTest(fields=str(fields)[:40]), self.assertRaises(ValueError):
                RubricCheck(**{"kind": "constraint_equals", **fields})


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402,F401

if __name__ == "__main__":
    unittest.main()
