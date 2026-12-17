"""SQLite WAL/SHM physical-page inspection and crash-safe DWPD daily ledger.

Provides exact physical write accounting over SQLite WAL databases without
opening extra SQLite connections:
* Full SQLite WAL header (32B) and cumulative per-frame checksum validation
  for both little-endian (``0x377F0682``) and big-endian (``0x377F0683``) WALs;
* Exact SQLite ``walCheckpoint`` page filtering (``prev < last_frame[pgno] <= new``)
  and unique dirty-page deduplication by ``page_no``;
* Retained-WAL frame-reuse accounting (charging rewritten WAL header/frames even
  when the retained ``-wal`` file size does not grow) summed independently with
  SHM growth and DB/checkpoint writes;
* WAL-index (``-shm``) ``nBackfill`` inspection plus pre-checkpoint candidate DB
  page hashing (``pending_page_hashes``) to detect mid-checkpoint crashes before
  ``nBackfill`` publication without double-charging unspent reservations.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import secrets
import struct
import time
from pathlib import Path
from typing import NamedTuple

from recursion_core.workspace._types import (
    DEFAULT_MAX_SSD_BYTES_PER_DAY,
    MAX_ALLOWED_DWPD,
    canonical_json,
)

__all__ = [
    "DWPD_LEDGER_SCHEMA",
    "DWPD_SIDECAR_SUFFIX",
    "WalState",
    "combined_physical_writes",
    "db_file_mtime_ns",
    "dwpd_sidecar_path",
    "load_dwpd_ledger",
    "load_dwpd_state",
    "newly_backfilled_page_bytes",
    "physical_turnlog_bytes",
    "physical_turnlog_sizes",
    "physical_write_delta",
    "read_wal_state",
    "save_dwpd_ledger",
    "snapshot_db_page_hashes",
    "utc_date_for_day",
    "validate_dwpd_budget",
    "wal_checksum",
    "wal_committed_page_bytes",
    "wal_write_bytes",
]

DWPD_LEDGER_SCHEMA = "dwpd_ledger.v1"
DWPD_SIDECAR_SUFFIX = ".dwpd.json"
_WAL_MAGIC_LE = 0x377F0682
_WAL_MAGIC_BE = 0x377F0683
_WAL_FORMAT_VERSION = 3007000


class WalState(NamedTuple):
    """Verified SQLite WAL generation, committed/valid frames, ``mx_page``, and ``nBackfill``."""

    salt1: int = 0
    salt2: int = 0
    page_size: int = 0
    committed_pgnos: tuple[int, ...] = ()
    backfilled_frames: int = 0
    mid_ckpt_charged: tuple[tuple[int, int], ...] = ()
    valid_frames: int = 0
    last_valid_cksum: tuple[int, int] = (0, 0)
    mx_page: int = 0
    valid_cksums: tuple[tuple[int, int], ...] = ()

    @property
    def committed_frames(self) -> int:
        return len(self.committed_pgnos)

    @property
    def effective_valid_frames(self) -> int:
        return max(self.valid_frames, len(self.committed_pgnos))

    def cksum_at(self, frame_idx: int) -> tuple[int, int]:
        if 1 <= frame_idx <= len(self.valid_cksums):
            return self.valid_cksums[frame_idx - 1]
        return (0, 0)

    def last_frame_by_pgno(self, *, apply_mx_page: bool = True) -> dict[int, int]:
        out: dict[int, int] = {}
        limit = self.mx_page if (apply_mx_page and self.mx_page > 0) else 0
        for idx, pgno in enumerate(self.committed_pgnos, 1):
            if limit and pgno > limit:
                continue
            out[pgno] = idx
        return out

    @property
    def unique_committed_bytes(self) -> int:
        return len(self.last_frame_by_pgno()) * self.page_size if self.page_size > 0 else 0

    @property
    def unbackfilled_pgnos(self) -> tuple[int, ...]:
        if self.page_size <= 0:
            return ()
        charged = dict(self.mid_ckpt_charged)
        return tuple(sorted(
            pgno for pgno, lf in self.last_frame_by_pgno().items()
            if lf > self.backfilled_frames and lf > charged.get(pgno, 0)
        ))

    @property
    def unbackfilled_unique_bytes(self) -> int:
        return len(self.unbackfilled_pgnos) * self.page_size if self.page_size > 0 else 0

    def to_dict(self) -> dict:
        return {
            "salt1": self.salt1,
            "salt2": self.salt2,
            "page_size": self.page_size,
            "committed_frames": self.committed_frames,
            "valid_frames": self.effective_valid_frames,
            "last_valid_cksum": [self.last_valid_cksum[0], self.last_valid_cksum[1]],
            "mx_page": self.mx_page,
            "backfilled_frames": self.backfilled_frames,
            "unbackfilled_unique_bytes": self.unbackfilled_unique_bytes,
            "mid_ckpt_charged": [[p, f] for p, f in self.mid_ckpt_charged],
        }


def validate_dwpd_budget(
    max_ram_bytes: int,
    ssd_capacity_bytes: int,
    max_dwpd: float,
    max_ssd_bytes_per_day: int | None,
) -> int:
    """Validate recorder RAM/SSD parameters and enforce a strict ``< 0.01`` DWPD daily ceiling."""
    if not (type(max_ram_bytes) is int and max_ram_bytes >= 512
            and type(ssd_capacity_bytes) is int and ssd_capacity_bytes > 0):
        raise ValueError("max_ram_bytes >= 512 and ssd_capacity_bytes > 0 required")
    if (isinstance(max_dwpd, bool) or not isinstance(max_dwpd, (int, float))
            or not math.isfinite(float(max_dwpd)) or not 0.0 < float(max_dwpd) < MAX_ALLOWED_DWPD):
        raise ValueError("max_dwpd must satisfy 0 < max_dwpd < 0.01")
    if max_ssd_bytes_per_day is None:
        derived = min(DEFAULT_MAX_SSD_BYTES_PER_DAY, int(ssd_capacity_bytes * float(max_dwpd)))
        if derived <= 0 or derived * 100 >= ssd_capacity_bytes:
            raise ValueError(f"derived max_ssd_bytes_per_day ({derived}) violates < 0.01 DWPD cap")
        return derived
    if (type(max_ssd_bytes_per_day) is not int or max_ssd_bytes_per_day <= 0
            or max_ssd_bytes_per_day * 100 >= ssd_capacity_bytes):
        raise ValueError(f"max_ssd_bytes_per_day ({max_ssd_bytes_per_day}) violates < 0.01 DWPD cap")
    return max_ssd_bytes_per_day


def utc_date_for_day(day_ordinal: int) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(int(day_ordinal) * 86400))


def dwpd_sidecar_path(turnlog_path: str | Path) -> Path:
    return Path(f"{os.path.abspath(os.fspath(turnlog_path))}{DWPD_SIDECAR_SUFFIX}")


def physical_turnlog_sizes(turnlog_path: str | Path) -> dict[str, int]:
    """Return on-disk sizes for a TurnLog SQLite DB plus its ``-wal`` and ``-shm`` files."""
    base = os.path.abspath(os.fspath(turnlog_path))
    out: dict[str, int] = {}
    for label, candidate in (("db", base), ("wal", f"{base}-wal"), ("shm", f"{base}-shm")):
        try:
            out[label] = os.path.getsize(candidate)
        except OSError:
            out[label] = 0
    return out


def physical_turnlog_bytes(turnlog_path: str | Path) -> int:
    """Total physical on-disk bytes across SQLite DB, ``-wal``, and ``-shm``."""
    return sum(physical_turnlog_sizes(turnlog_path).values())


def db_file_mtime_ns(turnlog_path: str | Path) -> int:
    """Return nanosecond ``st_mtime_ns`` of the main SQLite DB file (0 if absent)."""
    try:
        return int(os.stat(os.path.abspath(os.fspath(turnlog_path))).st_mtime_ns)
    except OSError:
        return 0


def physical_write_delta(before: dict[str, int], after: dict[str, int]) -> int:
    """Sum positive per-file growth across ``db``, ``-wal``, and ``-shm``."""
    return sum(max(0, after.get(key, 0) - before.get(key, 0)) for key in ("db", "wal", "shm"))


def wal_checksum(data: bytes | memoryview, s0: int, s1: int, *, big_endian: bool) -> tuple[int, int]:
    """Official SQLite WAL running checksum over 8-byte aligned data."""
    fmt = ">2I" if big_endian else "<2I"
    for offset in range(0, len(data), 8):
        x0, x1 = struct.unpack_from(fmt, data, offset)
        s0 = (s0 + x0 + s1) & 0xFFFFFFFF
        s1 = (s1 + x1 + s0) & 0xFFFFFFFF
    return s0, s1


def _read_shm_backfill(turnlog_path: str | Path, wal_salt_bytes: bytes, max_frames: int) -> int:
    shm_path = f"{os.path.abspath(os.fspath(turnlog_path))}-shm"
    try:
        shm = Path(shm_path).read_bytes()
    except OSError:
        return 0
    if len(shm) < 100 or shm[0:48] != shm[48:96]:
        return 0
    i_version = struct.unpack_from("=I", shm, 0)[0]
    if i_version != _WAL_FORMAT_VERSION or shm[12] != 1 or shm[32:40] != wal_salt_bytes:
        return 0
    return min(max(0, int(struct.unpack_from("=I", shm, 96)[0])), max_frames)


def read_wal_state(turnlog_path: str | Path, *, mid_ckpt_charged: tuple[tuple[int, int], ...] = ()) -> WalState:
    """Parse ``-wal`` (with full header + cumulative frame checksums) and ``-shm`` ``nBackfill``."""
    wal_path = f"{os.path.abspath(os.fspath(turnlog_path))}-wal"
    try:
        raw = Path(wal_path).read_bytes()
    except OSError:
        return WalState()
    if len(raw) < 32:
        return WalState()
    magic, fmt_ver, page_size, _ckpt, salt1, salt2, hdr_c0, hdr_c1 = struct.unpack_from(">8I", raw, 0)
    if (magic not in (_WAL_MAGIC_LE, _WAL_MAGIC_BE) or fmt_ver != _WAL_FORMAT_VERSION
            or not (512 <= page_size <= 65536) or (page_size & (page_size - 1))):
        return WalState()
    big_endian = magic == _WAL_MAGIC_BE
    mv = memoryview(raw)
    if wal_checksum(mv[0:24], 0, 0, big_endian=big_endian) != (hdr_c0, hdr_c1):
        return WalState()
    s0, s1 = hdr_c0, hdr_c1
    stride = 24 + page_size
    offset = 32
    committed: list[int] = []
    pending: list[int] = []
    valid_cksums: list[tuple[int, int]] = []
    mx_page = 0
    while offset + stride <= len(raw):
        pgno, db_size, f_salt1, f_salt2, fc0, fc1 = struct.unpack_from(">6I", raw, offset)
        if pgno < 1 or f_salt1 != salt1 or f_salt2 != salt2:
            break
        s0, s1 = wal_checksum(mv[offset:offset + 8], s0, s1, big_endian=big_endian)
        s0, s1 = wal_checksum(mv[offset + 24:offset + stride], s0, s1, big_endian=big_endian)
        if (s0, s1) != (fc0, fc1):
            break
        valid_cksums.append((s0, s1))
        pending.append(pgno)
        if db_size > 0:
            committed.extend(pending)
            pending.clear()
            mx_page = db_size
        offset += stride
    backfilled = _read_shm_backfill(turnlog_path, raw[16:24], len(committed))
    last_ck = valid_cksums[-1] if valid_cksums else (hdr_c0, hdr_c1)
    return WalState(
        salt1, salt2, page_size, tuple(committed), backfilled, tuple(sorted(mid_ckpt_charged)),
        len(valid_cksums), last_ck, mx_page, tuple(valid_cksums),
    )


def wal_committed_page_bytes(turnlog_path: str | Path) -> int:
    """Unique committed dirty-page bytes in ``-wal`` (deduplicated by ``page_no <= mx_page``)."""
    return read_wal_state(turnlog_path).unique_committed_bytes


def _wal_fields(state: WalState | dict):
    if isinstance(state, WalState):
        return (state.salt1, state.salt2, state.page_size, state.committed_frames, state.backfilled_frames,
                state.unbackfilled_unique_bytes, dict(state.mid_ckpt_charged),
                state.effective_valid_frames, state.last_valid_cksum, state.mx_page)
    raw_charged = state.get("mid_ckpt_charged", ())
    charged_map = {int(pair[0]): int(pair[1]) for pair in raw_charged}
    cf = int(state.get("committed_frames", 0))
    vf = max(int(state.get("valid_frames", cf)), cf)
    raw_ck = state.get("last_valid_cksum")
    last_ck = (int(raw_ck[0]), int(raw_ck[1])) if isinstance(raw_ck, list) and len(raw_ck) == 2 else (0, 0)
    return (int(state.get("salt1", 0)), int(state.get("salt2", 0)), int(state.get("page_size", 0)),
            cf, int(state.get("backfilled_frames", 0)), int(state.get("unbackfilled_unique_bytes", 0)),
            charged_map, vf, last_ck, int(state.get("mx_page", 0)))


def newly_backfilled_page_bytes(prev_wal: WalState | dict | None, cur_wal: WalState) -> int:
    """Exact unique DB page bytes copied by SQLite ``walCheckpoint`` (``pgno <= mx_page``, ``prev < last <= new``)."""
    if prev_wal is None:
        if cur_wal.backfilled_frames > 0 and cur_wal.page_size > 0:
            last_f = cur_wal.last_frame_by_pgno()
            copied = [p for p, lf in last_f.items() if lf <= cur_wal.backfilled_frames]
            return len(copied) * cur_wal.page_size
        return 0
    p_s1, p_s2, p_pgsz, _p_cf, p_back, p_unback_bytes, p_charged, _p_vf, _p_ck, _p_mx = _wal_fields(prev_wal)
    same_gen = p_pgsz > 0 and cur_wal.page_size == p_pgsz and cur_wal.salt1 == p_s1 and cur_wal.salt2 == p_s2
    if same_gen:
        if cur_wal.backfilled_frames > p_back:
            last_f = cur_wal.last_frame_by_pgno()
            copied = [
                pgno for pgno, lf in last_f.items()
                if p_back < lf <= cur_wal.backfilled_frames and lf > p_charged.get(pgno, 0)
            ]
            return len(copied) * cur_wal.page_size
        return 0
    # New WAL generation or WAL truncated/removed: previous generation's unbackfilled pages were checkpointed.
    total = p_unback_bytes
    if cur_wal.page_size > 0 and cur_wal.backfilled_frames > 0:
        last_f = cur_wal.last_frame_by_pgno()
        total += sum(1 for lf in last_f.values() if lf <= cur_wal.backfilled_frames) * cur_wal.page_size
    return total


def wal_write_bytes(
    prev_wal: WalState | dict | None,
    cur_wal: WalState,
    prev_files: dict[str, int] | None,
    cur_files: dict[str, int],
) -> int:
    """Physical bytes written to ``-wal``, including retained-WAL reuse and uncommitted cache-spill frames."""
    wal_growth = max(0, cur_files.get("wal", 0) - (prev_files.get("wal", 0) if prev_files is not None else 0))
    if cur_wal.page_size <= 0:
        return wal_growth
    stride = 24 + cur_wal.page_size
    cur_vf = cur_wal.effective_valid_frames
    if prev_wal is None:
        logical_wal = (32 + cur_vf * stride) if cur_vf > 0 else 0
        return max(wal_growth, logical_wal)
    p_s1, p_s2, p_pgsz, p_cf, _p_back, _p_unback, _p_ch, p_vf, p_ck, _p_mx = _wal_fields(prev_wal)
    same_gen = p_pgsz > 0 and cur_wal.page_size == p_pgsz and cur_wal.salt1 == p_s1 and cur_wal.salt2 == p_s2
    if not same_gen:
        logical_wal = 32 + cur_vf * stride
    elif cur_vf == p_vf and (p_ck == (0, 0) or cur_wal.last_valid_cksum == p_ck):
        logical_wal = 0
    elif cur_vf > p_vf:
        prefix_ok = p_vf == 0 or p_ck == (0, 0) or cur_wal.cksum_at(p_vf) == p_ck
        new_frames = (cur_vf - p_vf) if prefix_ok else max(0, cur_vf - p_cf)
        logical_wal = new_frames * stride
    else:
        logical_wal = max(0, cur_vf - p_cf) * stride
    return max(wal_growth, logical_wal)


def combined_physical_writes(
    prev_files: dict[str, int] | None,
    cur_files: dict[str, int],
    prev_wal: WalState | dict | None,
    cur_wal: WalState,
) -> int:
    """Sum independent WAL writes, SHM growth, and DB/checkpoint writes without dropping either."""
    wal_written = wal_write_bytes(prev_wal, cur_wal, prev_files, cur_files)
    shm_growth = max(0, cur_files.get("shm", 0) - (prev_files.get("shm", 0) if prev_files is not None else 0))
    db_growth = max(0, cur_files.get("db", 0) - (prev_files.get("db", 0) if prev_files is not None else 0))
    backfilled = newly_backfilled_page_bytes(prev_wal, cur_wal)
    return wal_written + shm_growth + max(db_growth, backfilled)


def _read_db_page_hash(db_path: str, pgno: int, page_size: int) -> str:
    try:
        with open(db_path, "rb") as fh:
            fh.seek((pgno - 1) * page_size)
            chunk = fh.read(page_size)
    except OSError:
        return "missing"
    return "missing" if len(chunk) < page_size else hashlib.sha256(chunk).hexdigest()


def snapshot_db_page_hashes(turnlog_path: str | Path, wal_state: WalState) -> dict[str, str]:
    """Hash only the candidate DB page offsets about to be overwritten by a WAL checkpoint."""
    if wal_state.page_size <= 0:
        return {}
    db_path = os.path.abspath(os.fspath(turnlog_path))
    return {str(pgno): _read_db_page_hash(db_path, pgno, wal_state.page_size) for pgno in wal_state.unbackfilled_pgnos}


def save_dwpd_ledger(
    turnlog_path: str | Path,
    day_ordinal: int,
    bytes_written: int,
    *,
    pending_bytes: int = 0,
    pending_kind: str = "",
    last_observed_physical_bytes: int | None = None,
    last_observed_files: dict[str, int] | None = None,
    last_observed_wal: WalState | dict | None = None,
    pending_page_hashes: dict[str, str] | None = None,
    pending_db_mtime_ns: int | None = None,
) -> int:
    """Atomically persist daily SSD spend, reservation metadata, and WAL/file/page baselines."""
    sidecar = dwpd_sidecar_path(turnlog_path)
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    doc: dict = {
        "schema": DWPD_LEDGER_SCHEMA,
        "date_utc": utc_date_for_day(day_ordinal),
        "day_ordinal": int(day_ordinal),
        "bytes_written": max(0, int(bytes_written)),
        "pending_bytes": max(0, int(pending_bytes)),
        "pending_kind": str(pending_kind),
    }
    if last_observed_files is not None:
        files_map = {k: max(0, int(last_observed_files.get(k, 0))) for k in ("db", "wal", "shm")}
        doc["last_observed_files"] = files_map
        obs_total = sum(files_map.values()) if last_observed_physical_bytes is None else max(0, int(last_observed_physical_bytes))
    else:
        obs_total = max(0, int(last_observed_physical_bytes or 0))
    doc["last_observed_physical_bytes"] = obs_total
    if last_observed_wal is not None:
        doc["last_observed_wal"] = last_observed_wal.to_dict() if isinstance(last_observed_wal, WalState) else dict(last_observed_wal)
    if pending_page_hashes:
        doc["pending_page_hashes"] = {str(k): str(v) for k, v in sorted(pending_page_hashes.items())}
        mtime_ns = db_file_mtime_ns(turnlog_path) if pending_db_mtime_ns is None else max(0, int(pending_db_mtime_ns))
        doc["pending_db_mtime_ns"] = mtime_ns
    elif pending_db_mtime_ns is not None:
        doc["pending_db_mtime_ns"] = max(0, int(pending_db_mtime_ns))
    payload = canonical_json(doc).encode("ascii") + b"\n"
    tmp_name = sidecar.parent / f".{sidecar.name}.{secrets.token_hex(6)}.tmp"
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL
             | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0) | getattr(os, "O_CLOEXEC", 0))
    fd = os.open(str(tmp_name), flags, 0o600)
    try:
        view = memoryview(payload)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(str(tmp_name), str(sidecar))
    return len(payload)


def _validate_wal_dict(wal_dict) -> None:
    if not isinstance(wal_dict, dict):
        raise ValueError("dwpd ledger wal state invalid")
    for key in ("salt1", "salt2", "page_size", "committed_frames", "valid_frames",
                "mx_page", "backfilled_frames", "unbackfilled_unique_bytes"):
        val = wal_dict.get(key, 0)
        if type(val) is not int or val < 0:
            raise ValueError(f"dwpd ledger wal field invalid: {key}")
    raw_ck = wal_dict.get("last_valid_cksum")
    if raw_ck is not None and (
        not isinstance(raw_ck, list) or len(raw_ck) != 2 or any(type(x) is not int or x < 0 for x in raw_ck)
    ):
        raise ValueError("dwpd ledger last_valid_cksum invalid")
    charged = wal_dict.get("mid_ckpt_charged", [])
    if not isinstance(charged, list) or any(
        not isinstance(item, list) or len(item) != 2
        or type(item[0]) is not int or item[0] < 1 or type(item[1]) is not int or item[1] < 1
        for item in charged
    ):
        raise ValueError("dwpd ledger mid_ckpt_charged invalid")


def load_dwpd_ledger(turnlog_path: str | Path, day_ordinal: int) -> int:
    """Load daily SSD bytes, reconciling actual WAL/SHM/DB/mid-checkpoint progress without double-charging."""
    sidecar = dwpd_sidecar_path(turnlog_path)
    if not sidecar.is_file():
        return 0
    try:
        data = json.loads(sidecar.read_bytes().decode("ascii"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"dwpd ledger unreadable: {type(exc).__name__}") from exc
    if (not isinstance(data, dict) or data.get("schema") != DWPD_LEDGER_SCHEMA
            or type(data.get("day_ordinal")) is not int
            or type(data.get("bytes_written")) is not int or data["bytes_written"] < 0):
        raise ValueError("dwpd ledger schema invalid")
    pending = data.get("pending_bytes", 0)
    pending_kind = str(data.get("pending_kind", ""))
    last_phys = data.get("last_observed_physical_bytes", 0)
    last_files = data.get("last_observed_files")
    last_wal = data.get("last_observed_wal")
    pending_hashes = data.get("pending_page_hashes")
    pending_mtime = data.get("pending_db_mtime_ns")
    if type(pending) is not int or pending < 0 or type(last_phys) is not int or last_phys < 0:
        raise ValueError("dwpd ledger recovery fields invalid")
    if pending_mtime is not None and (type(pending_mtime) is not int or pending_mtime < 0):
        raise ValueError("dwpd ledger pending_db_mtime_ns invalid")
    if last_files is not None and (
        not isinstance(last_files, dict)
        or any(type(last_files.get(k, 0)) is not int or last_files.get(k, 0) < 0 for k in ("db", "wal", "shm"))
    ):
        raise ValueError("dwpd ledger file map invalid")
    if last_wal is not None:
        _validate_wal_dict(last_wal)
    if pending_hashes is not None and (
        not isinstance(pending_hashes, dict)
        or any(not isinstance(k, str) or not isinstance(v, str) for k, v in pending_hashes.items())
    ):
        raise ValueError("dwpd ledger pending_page_hashes invalid")
    if data["day_ordinal"] != int(day_ordinal):
        return 0

    cur_files = physical_turnlog_sizes(turnlog_path)
    cur_phys = sum(cur_files.values())
    prev_charged_map: dict[int, int] = {}
    if last_wal is not None:
        prev_charged_map = {int(pair[0]): int(pair[1]) for pair in last_wal.get("mid_ckpt_charged", ())}
    cur_wal_raw = read_wal_state(turnlog_path)
    same_wal_gen = (
        last_wal is not None
        and cur_wal_raw.page_size > 0
        and cur_wal_raw.page_size == int(last_wal.get("page_size", 0))
        and cur_wal_raw.salt1 == int(last_wal.get("salt1", 0))
        and cur_wal_raw.salt2 == int(last_wal.get("salt2", 0))
    )
    carry_charged_map = dict(prev_charged_map) if same_wal_gen else {}
    cur_wal = cur_wal_raw._replace(mid_ckpt_charged=tuple(sorted(carry_charged_map.items())))

    # Detect mid-checkpoint DB page overwrites (both changed bytes and same-content mtime advances) before nBackfill.
    mid_changed: dict[int, int] = {}
    if pending_kind == "checkpoint" and pending_hashes and same_wal_gen and cur_wal.page_size > 0:
        db_abs = os.path.abspath(os.fspath(turnlog_path))
        prev_cf = int(last_wal.get("committed_frames", 0))
        prev_last_f = {pg: idx for idx, pg in enumerate(cur_wal.committed_pgnos[:prev_cf], 1)}
        for pg_str, old_hash in sorted(pending_hashes.items()):
            pgno = int(pg_str)
            lf_at_ckpt = prev_last_f.get(pgno, prev_cf)
            if lf_at_ckpt > carry_charged_map.get(pgno, 0) and _read_db_page_hash(db_abs, pgno, cur_wal.page_size) != old_hash:
                mid_changed[pgno] = lf_at_ckpt
        if not mid_changed and pending_mtime is not None and pending_mtime > 0 and db_file_mtime_ns(turnlog_path) > pending_mtime:
            cand = [
                (int(pg_str), prev_last_f.get(int(pg_str), prev_cf))
                for pg_str in sorted(pending_hashes)
            ]
            cand = [(pg, lf) for pg, lf in cand if lf > carry_charged_map.get(pg, 0)]
            max_pages = min(len(cand), pending // cur_wal.page_size) if pending > 0 else len(cand)
            for pg, lf in cand[:max_pages]:
                mid_changed[pg] = lf
    if mid_changed:
        merged_charged = dict(carry_charged_map)
        merged_charged.update(mid_changed)
        cur_wal = cur_wal._replace(mid_ckpt_charged=tuple(sorted(merged_charged.items())))

    if last_files is None and last_wal is None:
        reconciled = max(max(0, cur_phys - last_phys), pending) if (last_phys > 0 or pending > 0) else 0
    else:
        wal_written = wal_write_bytes(last_wal, cur_wal, last_files, cur_files)
        shm_growth = max(0, cur_files["shm"] - int(last_files.get("shm", 0))) if last_files is not None else 0
        db_growth = max(0, cur_files["db"] - int(last_files.get("db", 0))) if last_files is not None else 0
        if same_wal_gen and cur_wal.page_size > 0:
            p_back = int(last_wal.get("backfilled_frames", 0))
            cur_last_f = cur_wal.last_frame_by_pgno()
            bf_pgnos = (
                {
                    pgno for pgno, lf in cur_last_f.items()
                    if p_back < lf <= cur_wal.backfilled_frames and lf > carry_charged_map.get(pgno, 0)
                }
                if cur_wal.backfilled_frames > p_back else set()
            )
            ckpt_bytes = len(bf_pgnos | set(mid_changed)) * cur_wal.page_size
        else:
            ckpt_bytes = newly_backfilled_page_bytes(last_wal, cur_wal) if last_wal is not None else 0
        db_part = max(db_growth, ckpt_bytes)
        if pending_kind == "checkpoint" and last_wal is None and cur_files["wal"] == 0:
            db_part = max(db_part, pending)
        reconciled = wal_written + shm_growth + db_part

    total = int(data["bytes_written"]) + reconciled
    if pending > 0 or reconciled > 0 or pending_hashes:
        save_dwpd_ledger(
            turnlog_path, day_ordinal, total,
            pending_bytes=0, pending_kind="",
            last_observed_physical_bytes=cur_phys,
            last_observed_files=cur_files,
            last_observed_wal=cur_wal,
        )
    return total


def load_dwpd_state(turnlog_path: str | Path, day_ordinal: int) -> tuple[int, WalState]:
    """Load daily SSD bytes AND reconciled ``WalState`` (preserving ``mid_ckpt_charged``)."""
    spent = load_dwpd_ledger(turnlog_path, day_ordinal)
    cur_wal = read_wal_state(turnlog_path)
    sidecar = dwpd_sidecar_path(turnlog_path)
    if sidecar.is_file():
        try:
            data = json.loads(sidecar.read_bytes().decode("ascii"))
            lw = data.get("last_observed_wal")
            if (isinstance(lw, dict) and data.get("day_ordinal") == int(day_ordinal)
                    and cur_wal.page_size > 0 and cur_wal.page_size == int(lw.get("page_size", 0))
                    and cur_wal.salt1 == int(lw.get("salt1", 0)) and cur_wal.salt2 == int(lw.get("salt2", 0))):
                charged = tuple(sorted((int(p[0]), int(p[1])) for p in lw.get("mid_ckpt_charged", ())))
                cur_wal = cur_wal._replace(mid_ckpt_charged=charged)
        except (OSError, UnicodeDecodeError, ValueError):
            pass
    return spent, cur_wal
