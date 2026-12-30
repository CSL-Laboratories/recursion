"""Contracts: URL credential redaction, resumed WAL parsing, sliced LZ4 matching, bounded NullTelemetry.

The WAL and LZ4 tests compare the shipped code with plain reference copies of the original loops kept here.
Set RECURSION_RUN_BENCH=1 to also print measured speedups over those references.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import sqlite3
import statistics
import struct
import tempfile
import threading
import time
import unittest
from collections import deque
from pathlib import Path
from unittest import mock

from recursion_core.events import plane_a_telemetry as telemetry
from recursion_core.events import turn_codec as codec
from recursion_core.workspace import _dwpd as dwpd
from recursion_core.workspace import _flight_schema as schema
from recursion_core.workspace._types import AmbientBoundary

PAGE = 512
STRIDE = 24 + PAGE


# ------------------------------------------------------------------------------ reference implementations


def ref_checksum(data, s0: int, s1: int, big_endian: bool) -> tuple[int, int]:
    fmt = ">2I" if big_endian else "<2I"
    for offset in range(0, len(data), 8):
        x0, x1 = struct.unpack_from(fmt, data, offset)
        s0 = (s0 + x0 + s1) & 0xFFFFFFFF
        s1 = (s1 + x1 + s0) & 0xFFFFFFFF
    return s0, s1


def ref_wal_state(raw: bytes, backfilled: int = 0) -> dwpd.WalState:
    """The original from-scratch parse of one WAL image."""
    if len(raw) < 32:
        return dwpd.WalState()
    magic, version, page_size, _seq, salt1, salt2, c0, c1 = struct.unpack_from(">8I", raw, 0)
    if (magic not in (0x377F0682, 0x377F0683) or version != 3007000
            or not 512 <= page_size <= 65536 or page_size & (page_size - 1)):
        return dwpd.WalState()
    big = magic == 0x377F0683
    if ref_checksum(raw[:24], 0, 0, big) != (c0, c1):
        return dwpd.WalState()
    stride, offset, s0, s1, mx_page = 24 + page_size, 32, c0, c1, 0
    committed, pending, cksums = [], [], []
    while offset + stride <= len(raw):
        pgno, db_size, f1, f2, fc0, fc1 = struct.unpack_from(">6I", raw, offset)
        if pgno < 1 or (f1, f2) != (salt1, salt2):
            break
        s0, s1 = ref_checksum(raw[offset:offset + 8], s0, s1, big)
        s0, s1 = ref_checksum(raw[offset + 24:offset + stride], s0, s1, big)
        if (s0, s1) != (fc0, fc1):
            break
        cksums.append((s0, s1))
        pending.append(pgno)
        if db_size > 0:
            committed.extend(pending)
            pending.clear()
            mx_page = db_size
        offset += stride
    hashes = []
    for idx in range(1, (len(raw) - 32) // stride + 1):
        off = 32 + (idx - 1) * stride
        if struct.unpack_from(">2I", raw, off + 8) == (salt1, salt2):
            hashes.append((idx, hashlib.sha256(raw[off:off + stride]).hexdigest()[:16]))
    return dwpd.WalState(
        salt1, salt2, page_size, tuple(committed), min(backfilled, len(committed)), (), len(cksums),
        cksums[-1] if cksums else (c0, c1), mx_page, tuple(cksums),
        tuple(item for item in hashes if item[0] > len(committed)), tuple(hashes),
    )


def ref_lz4_compress(src: bytes) -> bytes:
    """The original encoder, extending matches and writing length bytes one at a time."""
    def put_length(value):
        while value >= 255:
            out.append(255)
            value -= 255
        out.append(value)

    def put(literals, offset=0, match=4):
        out.append(min(len(literals), 15) << 4 | min(match - 4, 15))
        if len(literals) >= 15:
            put_length(len(literals) - 15)
        out.extend(literals)
        if offset:
            out.extend(offset.to_bytes(2, "little"))
            if match - 4 >= 15:
                put_length(match - 4 - 15)

    out, size = bytearray(), len(src)
    if size < 13:
        put(src)
        return bytes(out)
    limit, shift = size - 5, 20 if size <= 4096 else 18
    table = [-1] * (1 << (32 - shift))
    anchor = ip = 0
    while ip <= size - 12:
        val = struct.unpack_from("<I", src, ip)[0]
        slot = ((val * 2654435761) & 0xFFFFFFFF) >> shift
        ref, table[slot] = table[slot], ip
        if ref < 0 or ip - ref > 65535 or struct.unpack_from("<I", src, ref)[0] != val:
            ip += 1
            continue
        while ip > anchor and ref > 0 and src[ip - 1] == src[ref - 1]:
            ip -= 1
            ref -= 1
        length = 4
        while ip + length < limit and src[ref + length] == src[ip + length]:
            length += 1
        put(src[anchor:ip], ip - ref, length)
        ip += length
        anchor = ip
    put(src[anchor:])
    return bytes(out)


# ------------------------------------------------------------------------------------------ WAL fixtures


class WalImage:
    """Builds checksummed WAL bytes. ``commit`` is the database size in pages, 0 for a spill frame."""

    def __init__(self, salt: int = 1, *, page_size: int = PAGE, big_endian: bool = False) -> None:
        self.big, self.page_size, self.salts = big_endian, page_size, (salt, salt ^ 0x5A5A5A5A)
        head = struct.pack(">6I", 0x377F0682 + big_endian, 3007000, page_size, 0, *self.salts)
        self.sums = [ref_checksum(head, 0, 0, big_endian)]
        self.raw = head + struct.pack(">2I", *self.sums[0])

    def add(self, pgno: int, page: bytes, commit: int = 0) -> WalImage:
        head = struct.pack(">2I", pgno, commit)
        cksum = ref_checksum(page, *ref_checksum(head, *self.sums[-1], self.big), self.big)
        self.sums.append(cksum)
        self.raw += head + struct.pack(">4I", *self.salts, *cksum) + page
        return self

    def rollback(self, frames: int) -> WalImage:
        """Forget everything after ``frames`` frames, as SQLite does before it overwrites a spill."""
        del self.sums[frames + 1:]
        self.raw = self.raw[:32 + frames * (24 + self.page_size)]
        return self

    @property
    def frames(self) -> int:
        return len(self.sums) - 1


class WalCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "turns.db"
        self.wal = Path(tmp.name) / "turns.db-wal"
        self.addCleanup(self.forget)
        self.rng = random.Random(20261229)

    def forget(self) -> None:
        with dwpd._wal_resume_lock:
            dwpd._wal_resume.clear()

    def page(self) -> bytes:
        return self.rng.randbytes(PAGE)

    def image(self, frames: int = 6, **options) -> WalImage:
        image = WalImage(**options)
        for idx in range(frames):
            image.add(idx % 4 + 1, self.page(), commit=4 if idx % 2 else 0)
        return image

    def check(self, raw: bytes, label: str = "") -> dwpd.WalState:
        self.wal.write_bytes(raw)
        state = dwpd.read_wal_state(self.db)
        self.assertEqual(state, ref_wal_state(raw), label)
        return state

    def frames_checksummed(self, raw: bytes) -> int:
        """Frames whose page checksum ``read_wal_state`` really computed for ``raw``."""
        with mock.patch.object(dwpd, "wal_checksum", wraps=dwpd.wal_checksum) as spy:
            self.check(raw)
        return sum(len(call.args[0]) == PAGE for call in spy.call_args_list)


class RedactionTests(unittest.TestCase):
    SECRET_URLS = (
        "postgres://admin:hunter2pw@db.local:5432/app",
        "redis://:hunter2pw@cache:6379/0",
        "https://hunter2pw@github.com/o/r",
        "amqp://u:hunter2pw@mq:5672/v",
        "https://hunter2pw:@host/p",
        "https://u:hunter2pw@part@host/p",
        "https://u:hunter2pw@host/pkg@1.2",
        "mirror=https://ok.local/a then https://hunter2pw@host/p",
    )
    PLAIN = (
        "https://github.com/o/r", "http://h:80/a?b=c", "redis://cache:6379/0", "user@example.test",
        "git@host:o/r.git", "https://a.local/x mail user@example.test", "", "://",
        "https://host/pkg@1.2", "https://host/pkg@1.3", "https://host:8080/@scope/pkg@1.2",
        "https://host?to=a@b", "https://host/p?to=a@b", "https://host#a@b", "https://host\ta@b",
    )

    def ambient(self, value: str) -> AmbientBoundary:
        return schema._redact_ambient(AmbientBoundary.create(
            permissions=("read",), feature_flags={}, env_boundary={"UPSTREAM": value},
            target_constraints={"upstream": value},
        ))

    def redact(self, value: str) -> dict:
        return self.ambient(value).to_dict()

    def test_package_versions_keep_distinct_digests(self):
        old, new = self.ambient("https://host/pkg@1.2"), self.ambient("https://host/pkg@1.3")
        self.assertNotEqual(old.digest(), new.digest())
        self.assertEqual(old.to_dict()["env_boundary"], {"UPSTREAM": "https://host/pkg@1.2"})
        self.assertEqual(new.to_dict()["env_boundary"], {"UPSTREAM": "https://host/pkg@1.3"})

    def test_hostile_values_scan_in_linear_time(self):
        for size in (4096, 65536):
            for unit in ("://", "://a", "://a:", ":", "/", "://a:b/@", "a:"):
                for value in ((unit * size)[:size], "://" + (unit * size)[:size], "://" + "a:" * (size // 2) + "/@"):
                    spent = []
                    for _ in range(5):
                        start = time.perf_counter_ns()
                        found = schema._URL_CRED_RE.search(value)
                        spent.append(time.perf_counter_ns() - start)
                    self.assertIsNone(found)
                    # The fastest of five leaves out scheduler pauses.
                    self.assertLess(min(spent) / 1e6, 2.0 * size / 4096, (unit, size))

    def test_every_userinfo_form_is_redacted(self):
        for value in self.SECRET_URLS:
            with self.subTest(value=value):
                out = self.redact(value)
                self.assertEqual(out["env_boundary"], {"UPSTREAM": "<redacted>"})
                self.assertEqual(out["target_constraints"], {"upstream": "<redacted>"})
                self.assertNotIn("hunter2pw", json.dumps(out))

    def test_urls_without_credentials_are_untouched(self):
        for value in self.PLAIN:
            with self.subTest(value=value):
                out = self.redact(value)
                self.assertEqual(out["env_boundary"], {"UPSTREAM": value})
                self.assertEqual(out["target_constraints"], {"upstream": value})


class WalResumeTests(WalCase):
    def test_append_parses_only_new_frames(self):
        image = self.image(40)
        self.assertEqual(self.frames_checksummed(image.raw), 40)
        self.assertEqual(self.frames_checksummed(image.raw), 0)
        image.add(9, self.page()).add(2, self.page(), commit=9)
        self.assertEqual(self.frames_checksummed(image.raw), 2)
        # A spill is not a resume point: it is parsed again until its transaction commits.
        image.add(3, self.page())
        self.assertEqual(self.frames_checksummed(image.raw), 1)
        self.assertEqual(self.frames_checksummed(image.raw), 1)

    def test_rewritten_spill_keeps_the_committed_resume_point(self):
        image = self.image(6)
        for idx in range(5):
            image.add(idx + 1, self.page())
        spilled = image.raw
        self.assertEqual(self.check(spilled).valid_frames, 11)
        # The new transaction overwrites two spill frames in place; frames 9 to 11 keep their old bytes, so
        # the last frame still holds the checksum seen before although the chain to it is broken.
        image.rollback(6).add(1, self.page()).add(2, self.page(), commit=5)
        raw = image.raw + spilled[len(image.raw):]
        self.assertEqual(len(raw), len(spilled))
        self.assertEqual(self.frames_checksummed(raw), 3)
        state = dwpd.read_wal_state(self.db)
        self.assertEqual((state.committed_frames, state.valid_frames), (8, 8))
        self.assertEqual([idx for idx, _ in state.tail_frame_hashes], [9, 10, 11])

    def test_in_place_damage_is_seen_at_every_offset(self):
        raw = self.image(4).raw
        for offset in (*range(0, 56), *range(56, len(raw), 97), len(raw) - 1):
            self.check(raw)
            stat = self.wal.stat()
            bad = bytearray(raw)
            bad[offset] ^= 0x40
            with self.wal.open("r+b") as stream:
                stream.write(bad)
            # Same file, same size, same mtime: only the bytes tell.
            os.utime(self.wal, ns=(stat.st_atime_ns, stat.st_mtime_ns))
            self.assertEqual(dwpd.read_wal_state(self.db), ref_wal_state(bytes(bad)), offset)

    def test_truncation_rotation_and_replacement(self):
        image = self.image(8)
        for size in (len(image.raw), len(image.raw) - 1, 32 + 5 * STRIDE + 7, 32 + 4 * STRIDE, 33, 32, 31, 0):
            self.check(image.raw)
            self.check(image.raw[:size], f"truncated to {size}")
        self.check(image.raw)
        fresh = self.image(2, salt=77)
        retained = fresh.raw + image.raw[len(fresh.raw):]
        self.assertEqual(self.check(retained, "new generation over a retained file").committed_frames, 2)
        self.check(retained + b"\x01" * 100, "partial frame")
        self.check(self.image(8, salt=78).raw, "replaced, same size")
        self.check(self.image(6, big_endian=True).raw, "big-endian checksums")
        self.check(b"\xff" * len(image.raw), "not a WAL")
        self.check(image.raw)
        self.wal.unlink()
        self.assertEqual(dwpd.read_wal_state(self.db), dwpd.WalState())
        self.assertEqual(dwpd._wal_resume, {})

    def test_random_histories_match_a_full_parse(self):
        image, old = self.image(4), b""
        for step in range(500):
            action = self.rng.randrange(12)
            if action < 6:
                image.add(self.rng.randrange(1, 9), self.page(), commit=self.rng.choice((0, 8, 5)))
            elif action < 8:
                image.rollback(self.rng.randrange(image.frames + 1))
            elif action == 8 or image.frames > 30:
                old, image = image.raw, self.image(self.rng.randrange(4), salt=step + 100)
            raw = image.raw
            if action == 9:
                raw += old[len(raw):]
            elif action == 10:
                raw = raw[:self.rng.randrange(len(raw) + 1)]
            elif action == 11:
                raw = bytearray(raw)
                raw[self.rng.randrange(len(raw))] ^= 1 << self.rng.randrange(8)
                raw = bytes(raw)
            self.check(raw, f"step {step}, action {action}")

    def test_real_sqlite_history_with_checkpoints(self):
        conn = sqlite3.connect(self.db, isolation_level=None)
        self.addCleanup(conn.close)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA wal_autocheckpoint=0")
        conn.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, body BLOB)")
        backfills = set()
        for step in range(60):
            conn.execute("BEGIN")
            conn.execute("INSERT OR REPLACE INTO t VALUES (?, ?)", (step % 17, self.rng.randbytes(3000)))
            conn.execute("ROLLBACK" if step % 7 == 3 else "COMMIT")
            if step % 20 == 12:
                mode = ("PASSIVE", "RESTART", "TRUNCATE")[step // 20]
                conn.execute(f"PRAGMA wal_checkpoint({mode})").fetchall()
            state = dwpd.read_wal_state(self.db)
            self.assertEqual(state, ref_wal_state(self.wal.read_bytes(), state.backfilled_frames), step)
            self.forget()
            self.assertEqual(dwpd.read_wal_state(self.db), state, step)
            backfills.add(state.backfilled_frames > 0)
        self.assertEqual(backfills, {False, True})

    def test_charged_pages_are_not_carried_between_calls(self):
        raw = self.image(4).raw
        self.check(raw)
        charged = dwpd.read_wal_state(self.db, mid_ckpt_charged=((3, 1), (1, 2)))
        self.assertEqual(charged, ref_wal_state(raw)._replace(mid_ckpt_charged=((1, 2), (3, 1))))
        self.check(raw)

    def test_retained_bytes_are_capped(self):
        raw = self.image(4).raw
        with mock.patch.object(dwpd, "_WAL_RESUME_MAX_BYTES", 2 * len(raw)):
            for idx in range(5):
                db = self.db.with_name(f"db{idx}")
                Path(f"{db}-wal").write_bytes(raw)
                self.assertEqual(dwpd.read_wal_state(db), ref_wal_state(raw))
            self.assertEqual([Path(key).name for key in dwpd._wal_resume], ["db3-wal", "db4-wal"])
        with mock.patch.object(dwpd, "_WAL_RESUME_MAX_BYTES", len(raw) - 1):
            self.check(raw)
            self.assertNotIn(os.path.abspath(self.wal), dwpd._wal_resume)

    def test_concurrent_readers_of_growing_files(self):
        images = [self.image(60, salt=salt) for salt in (5, 6, 7)]
        paths = [self.db.with_name(f"live{idx}") for idx in range(3)]
        # A reader may see any number of whole frames, committed or not, but nothing else.
        allowed = [{ref_wal_state(image.raw[:32 + n * STRIDE]) for n in range(61)} for image in images]
        for path, image in zip(paths, images):
            Path(f"{path}-wal").write_bytes(image.raw[:32])
        done, errors, reads = threading.Event(), [], []
        start = threading.Barrier(7)

        def read(seed):
            rng, count = random.Random(seed), 0
            try:
                start.wait(timeout=30)
                while not done.is_set() or count < 30:
                    which = rng.randrange(3)
                    if dwpd.read_wal_state(paths[which]) not in allowed[which]:
                        raise AssertionError("state is not a parse of any prefix")
                    count += 1
            except BaseException as exc:
                errors.append(exc)
            reads.append(count)

        threads = [threading.Thread(target=read, args=(seed,)) for seed in range(6)]
        # Room for two of the three files keeps eviction running against the readers.
        with mock.patch.object(dwpd, "_WAL_RESUME_MAX_BYTES", 2 * len(images[0].raw)):
            for thread in threads:
                thread.start()
            try:
                start.wait(timeout=30)
                for frame in range(60):
                    for path, image in zip(paths, images):
                        with open(f"{path}-wal", "ab") as stream:
                            stream.write(image.raw[32 + frame * STRIDE:32 + (frame + 1) * STRIDE])
            finally:
                done.set()
                for thread in threads:
                    thread.join(timeout=60)
            self.assertEqual(errors, [])
            self.assertEqual(len(reads), 6)
            for path, image in zip(paths, images):
                self.assertEqual(dwpd.read_wal_state(path), ref_wal_state(image.raw))


class Lz4MatchTests(unittest.TestCase):
    def check(self, data: bytes) -> bytes:
        packed = codec.lz4_block_compress(data)
        if packed != ref_lz4_compress(data):
            self.fail(f"output differs for {len(data)} bytes starting {data[:32]!r}")
        if codec.lz4_block_decompress(packed, len(data)) != data:
            self.fail(f"round trip differs for {len(data)} bytes starting {data[:32]!r}")
        return packed

    def test_fuzzed_inputs_are_byte_identical(self):
        rng = random.Random(248)
        line = b"2026-12-29T00:00:00Z INFO worker=7 request handled ok\n"
        makers = (
            lambda n: bytes(n),
            lambda n: (line * (n // len(line) + 1))[:n],
            rng.randbytes,
            lambda n: (rng.randbytes(rng.randrange(1, 70)) * (n + 1))[:n],
            lambda n: bytes(rng.choices(b"ab", k=n)),
            lambda n: b"".join(rng.choices((b"abcd", b"the turn log ", b"\0\0\0", line), k=n // 12)),
        )
        for idx in range(3600):
            data = bytearray(makers[idx % len(makers)](rng.choice((13, 20, 40, 90, 300, 700)) + rng.randrange(-8, 9)))
            if data and idx % 4 == 3:
                data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
            self.check(bytes(data))

    def test_overlapping_matches_around_every_stride(self):
        # The match is far longer than its offset, so both compared slices overlap in the input.
        for offset in (1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 33, 64, 100):
            unit = bytes(range(1, offset + 1))
            for length in (4, 15, 16, 17, 47, 48, 49, 111, 112, 113, 240, 495):
                run = (unit * (length // offset + 2))[:offset + length]
                self.check(run)
                self.check(run + b"\xfe\xfd\xfc\xfb\xfa" * 3)

    def test_mismatch_position_is_exact(self):
        base = random.Random(5).randbytes(400)
        for cut in range(4, 300):
            other = bytearray(base[:320])
            other[cut] ^= 0x80
            self.check(base + bytes(other) + b"tail-of-literals")

    def test_matches_that_run_into_the_end_of_the_input(self):
        # The later slice is cut short by the end of the input while the earlier one is not; with zeros after
        # the earlier match, the two compare equal as integers although their lengths differ.
        head = random.Random(7).randbytes(24)
        for fill in (b"\0", b"\x01", b"\xff"):
            for run in range(4, 60):
                for gap in (0, 1, 30, 60):
                    match = head[:5] + fill * run
                    self.check(match + fill * gap + head[5:] + match)
        for size in range(13, 200):
            self.check(bytes(size))
            self.check(b"x" + bytes(size))

    def test_json_shapes_are_byte_identical(self):
        events = [{"event_number": i} for i in range(1000)]
        compact = json.dumps(events, separators=(",", ":")).encode()
        self.assertEqual(len(compact), 20891)
        self.check(compact)
        self.check(json.dumps(events).encode())
        for cut in range(1, 120):
            self.check(compact[:-cut])

    def test_large_blocks_past_the_stride_cap(self):
        size = 4 * codec._LZ4_MAX_STEP
        for cut in (size - 6, 2 * codec._LZ4_MAX_STEP + 1, codec._LZ4_MAX_STEP - 1):
            data = bytearray(size)
            data[cut] = 1
            self.check(bytes(data))
        noise = random.Random(6).randbytes(40000)
        self.check(noise + noise)
        self.assertLess(len(self.check(bytes(size))), 300)

    def test_length_bytes(self):
        for value in (0, 1, 254, 255, 256, 509, 510, 511, 70000):
            out = bytearray(b"x")
            codec._lz4_length(out, value)
            self.assertEqual(bytes(out), b"x" + b"\xff" * (value // 255) + bytes([value % 255]))


class RefBudget:
    """The original accounting: one queue entry per run of equal timestamps, expired from the front only."""

    def __init__(self, limit: int) -> None:
        self.limit, self.writes, self.charged = limit, deque(), 0

    def record(self, now: float) -> bool:
        while self.writes and self.writes[0][0] <= now - 86400:
            self.charged -= self.writes.popleft()[1]
        if self.charged + 1 >= self.limit:
            return False
        self.charged += 1
        if self.writes and self.writes[-1][0] == now:
            self.writes[-1][1] += 1
        else:
            self.writes.append([now, 1])
        return True


class NullTelemetryBoundTests(unittest.TestCase):
    def open(self, limit: int | None = None):
        """A store that sheds write number LIMIT of one window, and a function that offers it a write."""
        options = {} if limit is None else {"drive_capacity_bytes": limit * 100, "estimated_page_bytes": 1}
        clock = [0.0]
        store = self.enterContext(telemetry.NullTelemetry(max_ring=1, clock=lambda: clock[0], **options))

        def admit(now):
            clock[0] = now
            try:
                store.record(ts_ms=0, kind=1)
            except telemetry.PlaneAError as exc:
                self.assertEqual(exc.code, telemetry.E_DWPD_CEILING)
                return False
            return True

        return store, admit

    def test_a_charge_inside_the_window_still_counts(self):
        _, admit = self.open(3)
        ref = RefBudget(3)
        times = (0, 20, 86400, 86401, 86419.5, 86420)
        got = [admit(now) for now in times]
        self.assertEqual(got, [True, True, True, False, False, True])
        self.assertEqual(got, [ref.record(now) for now in times])

    def test_a_descending_clock_keeps_one_entry(self):
        store, admit = self.open()
        for now in range(10000, 0, -1):
            self.assertTrue(admit(now))
            self.assertLessEqual(len(store._writes), 1)
        self.assertEqual((store._writes, store._charged), ([(10000, 10000)], 10000))
        self.assertTrue(admit(86400 + 9999))
        self.assertEqual(store._charged, 10001)
        self.assertTrue(admit(86400 + 10000))
        self.assertEqual(store._charged, 2)

    def test_random_clocks_admit_exactly_what_the_original_did(self):
        rng = random.Random(20261229)
        for case in range(120):
            limit = rng.choice((2, 3, 5, 20, 100))
            store, admit = self.open(limit)
            ref, now, seen = RefBudget(limit), 0.0, [0.0]
            for step in range(400):
                action = rng.randrange(10)
                if action < 6:
                    now += rng.choice((0, 1, 20, 21.09375, 86400 / limit, rng.random() * 3000))
                elif action < 8:
                    now -= rng.choice((1, 20, 5000, rng.random() * 100000))
                else:
                    now = rng.choice(seen) + rng.choice((0, 86400, 86399.5, 86400.5))
                seen.append(now)
                self.assertEqual((admit(now), store._charged), (ref.record(now), ref.charged), (case, step))
                self.assertLessEqual(len(store._writes) - store._head, len(ref.writes))

    def test_4096_live_timestamps_are_exact(self):
        store, admit = self.open(4097)
        ref = RefBudget(4097)
        for idx in range(13000):
            now = idx * 86400 / 4200
            self.assertEqual((admit(now), store._charged), (ref.record(now), ref.charged), idx)
            self.assertLessEqual(len(store._writes), 4096)

    def test_more_timestamps_are_bounded_and_never_expire_early(self):
        store, admit = self.open()
        ref, late = RefBudget(10 ** 9), 0
        for idx in range(60000):
            now = idx * 86400 / 40000
            self.assertTrue(admit(now) and ref.record(now))
            self.assertLessEqual(len(store._writes), 4096)
            self.assertGreaterEqual(store._charged, ref.charged)
            late = max(late, store._charged - ref.charged)
        # One of 2048 cells holds 19 or 20 of these writes, however often the queue shrinks.
        self.assertLessEqual(late, 20)
        self.assertEqual(sum(count for _, count in store._writes[store._head:]), store._charged)
        self.assertTrue(admit(4 * 86400))
        self.assertEqual(store._charged, 1)


@unittest.skipUnless(os.environ.get("RECURSION_RUN_BENCH") == "1", "set RECURSION_RUN_BENCH=1 to measure")
class Benchmarks(WalCase):
    @staticmethod
    def median_ns(call, repeat: int, before=lambda: None) -> float:
        spent = []
        for _ in range(repeat):
            before()
            start = time.perf_counter_ns()
            call()
            spent.append(time.perf_counter_ns() - start)
        return statistics.median(spent)

    def report(self, name: str, old: float, new: float) -> None:
        print(f"BENCH {name}: {old / 1e6:.3f} ms -> {new / 1e6:.4f} ms = {old / new:.1f}x", flush=True)
        self.assertLess(new, old)

    def test_wal_1000_known_and_8_new_frames(self):
        image = WalImage(page_size=4096)
        for idx in range(1008):
            image.add(idx % 200 + 1, self.rng.randbytes(4096), commit=200 if idx % 8 == 7 else 0)
            if idx == 999:
                known = image.raw
        self.wal.write_bytes(known)
        dwpd.read_wal_state(self.db)
        (key, resume), = dwpd._wal_resume.items()
        self.assertEqual(len(resume.committed), 1000)
        self.wal.write_bytes(image.raw)
        old = self.median_ns(lambda: ref_wal_state(self.wal.read_bytes()), 7)
        full = self.median_ns(lambda: dwpd.read_wal_state(self.db), 7, before=self.forget)
        new = self.median_ns(lambda: dwpd.read_wal_state(self.db), 41,
                             before=lambda: dwpd._remember_wal(key, resume))
        self.assertEqual(dwpd.read_wal_state(self.db), ref_wal_state(image.raw))
        self.report("WAL 1000 known + 8 new frames", old, new)
        print(f"BENCH WAL full parse, no resume point: {full / 1e6:.3f} ms", flush=True)

    def test_lz4_one_mebibyte(self):
        line = b"2026-12-29T00:00:00Z INFO worker=7 request handled ok\n"
        for name, data in (("zeros", bytes(1 << 20)), ("repeated logs", (line * 20000)[:1 << 20])):
            self.assertEqual(codec.lz4_block_compress(data), ref_lz4_compress(data))
            old = self.median_ns(lambda: ref_lz4_compress(data), 5)
            new = self.median_ns(lambda: codec.lz4_block_compress(data), 41)
            self.report(f"LZ4 1 MiB {name}", old, new)


if __name__ == "__main__":
    unittest.main()
