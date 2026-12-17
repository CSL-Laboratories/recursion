"""SQLite WAL/SHM physical-page inspection and crash-safe DWPD daily ledger.

Provides exact physical write accounting over SQLite WAL databases without
opening extra SQLite connections:
* Full SQLite WAL header (32B) and cumulative per-frame checksum validation
  for both little-endian (``0x377F0682``) and big-endian (``0x377F0683``) WALs;
* Unique dirty-page deduplication by ``page_no`` (matching SQLite's checkpoint
  behavior where multiple frames for the same page write that page once);
* WAL-index (``-shm``) ``nBackfill`` inspection to detect and charge partial or
  automatic checkpoints that retain the WAL file on disk;
* Crash-atomic write-ahead DWPD ledger (``<turnlog_path>.dwpd.json``) that
  reconciles actual on-disk progress without double-charging unspent
  reservations when a crash occurs before SQLite writes or checkpoints.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import json
import os
import secrets
import struct
import time
from pathlib import Path
from typing import NamedTuple

from recursion_core.workspace._types import canonical_json

__all__ = [
    "DWPD_LEDGER_SCHEMA",
    "DWPD_SIDECAR_SUFFIX",
    "WalState",
    "dwpd_sidecar_path",
    "load_dwpd_ledger",
    "newly_backfilled_page_bytes",
    "physical_turnlog_bytes",
    "physical_turnlog_sizes",
    "physical_write_delta",
    "read_wal_state",
    "save_dwpd_ledger",
    "utc_date_for_day",
    "wal_checksum",
    "wal_committed_page_bytes",
]

DWPD_LEDGER_SCHEMA = "dwpd_ledger.v1"
DWPD_SIDECAR_SUFFIX = ".dwpd.json"
_WAL_MAGIC_LE = 0x377F0682
_WAL_MAGIC_BE = 0x377F0683
_WAL_FORMAT_VERSION = 3007000


class WalState(NamedTuple):
    """Verified SQLite WAL generation, committed frame page numbers, and ``nBackfill`` count."""

    salt1: int = 0
    salt2: int = 0
    page_size: int = 0
    committed_pgnos: tuple[int, ...] = ()
    backfilled_frames: int = 0

    @property
    def committed_frames(self) -> int:
        return len(self.committed_pgnos)

    @property
    def unique_committed_bytes(self) -> int:
        return len(set(self.committed_pgnos)) * self.page_size if self.page_size > 0 else 0

    @property
    def unbackfilled_unique_bytes(self) -> int:
        if self.page_size <= 0 or self.backfilled_frames >= len(self.committed_pgnos):
            return 0
        return len(set(self.committed_pgnos[self.backfilled_frames:])) * self.page_size

    def to_dict(self) -> dict:
        return {
            "salt1": self.salt1,
            "salt2": self.salt2,
            "page_size": self.page_size,
            "committed_frames": self.committed_frames,
            "backfilled_frames": self.backfilled_frames,
            "unbackfilled_unique_bytes": self.unbackfilled_unique_bytes,
        }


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
    is_init = shm[12]
    if i_version != _WAL_FORMAT_VERSION or is_init != 1 or shm[32:40] != wal_salt_bytes:
        return 0
    n_backfill = struct.unpack_from("=I", shm, 96)[0]
    return min(max(0, int(n_backfill)), max_frames)


def read_wal_state(turnlog_path: str | Path) -> WalState:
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
    while offset + stride <= len(raw):
        pgno, db_size, f_salt1, f_salt2, fc0, fc1 = struct.unpack_from(">6I", raw, offset)
        if pgno < 1 or f_salt1 != salt1 or f_salt2 != salt2:
            break
        s0, s1 = wal_checksum(mv[offset:offset + 8], s0, s1, big_endian=big_endian)
        s0, s1 = wal_checksum(mv[offset + 24:offset + stride], s0, s1, big_endian=big_endian)
        if (s0, s1) != (fc0, fc1):
            break
        pending.append(pgno)
        if db_size > 0:
            committed.extend(pending)
            pending.clear()
        offset += stride
    backfilled = _read_shm_backfill(turnlog_path, raw[16:24], len(committed))
    return WalState(salt1, salt2, page_size, tuple(committed), backfilled)


def wal_committed_page_bytes(turnlog_path: str | Path) -> int:
    """Unique committed dirty-page bytes in ``-wal`` (deduplicated by ``page_no``)."""
    return read_wal_state(turnlog_path).unique_committed_bytes


def newly_backfilled_page_bytes(prev_wal: WalState | dict | None, cur_wal: WalState) -> int:
    """Unique dirty-page bytes newly backfilled into the main DB between ``prev_wal`` and ``cur_wal``."""
    if prev_wal is None:
        if cur_wal.backfilled_frames > 0 and cur_wal.page_size > 0:
            return len(set(cur_wal.committed_pgnos[:cur_wal.backfilled_frames])) * cur_wal.page_size
        return 0
    if isinstance(prev_wal, WalState):
        p_s1, p_s2 = prev_wal.salt1, prev_wal.salt2
        p_pgsz = prev_wal.page_size
        p_back = prev_wal.backfilled_frames
        p_unback_bytes = prev_wal.unbackfilled_unique_bytes
    else:
        p_s1 = int(prev_wal.get("salt1", 0))
        p_s2 = int(prev_wal.get("salt2", 0))
        p_pgsz = int(prev_wal.get("page_size", 0))
        p_back = int(prev_wal.get("backfilled_frames", 0))
        p_unback_bytes = int(prev_wal.get("unbackfilled_unique_bytes", 0))
    same_gen = (p_pgsz > 0 and cur_wal.page_size == p_pgsz
                and cur_wal.salt1 == p_s1 and cur_wal.salt2 == p_s2)
    if same_gen:
        if cur_wal.backfilled_frames > p_back:
            sliced = cur_wal.committed_pgnos[p_back:cur_wal.backfilled_frames]
            return len(set(sliced)) * cur_wal.page_size
        return 0
    # Different generation or WAL truncated/removed: previous unbackfilled pages were checkpointed.
    total = p_unback_bytes
    if cur_wal.page_size > 0 and cur_wal.backfilled_frames > 0:
        total += len(set(cur_wal.committed_pgnos[:cur_wal.backfilled_frames])) * cur_wal.page_size
    return total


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
) -> int:
    """Atomically persist daily SSD spend, reservation metadata, and WAL/file baselines."""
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
    for key in ("salt1", "salt2", "page_size", "committed_frames", "backfilled_frames", "unbackfilled_unique_bytes"):
        val = wal_dict.get(key, 0)
        if type(val) is not int or val < 0:
            raise ValueError(f"dwpd ledger wal field invalid: {key}")


def load_dwpd_ledger(turnlog_path: str | Path, day_ordinal: int) -> int:
    """Load daily SSD bytes, reconciling actual on-disk progress without double-charging unspent reserves."""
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
    if type(pending) is not int or pending < 0 or type(last_phys) is not int or last_phys < 0:
        raise ValueError("dwpd ledger recovery fields invalid")
    if last_files is not None:
        if (not isinstance(last_files, dict)
                or any(type(last_files.get(k, 0)) is not int or last_files.get(k, 0) < 0 for k in ("db", "wal", "shm"))):
            raise ValueError("dwpd ledger file map invalid")
    if last_wal is not None:
        _validate_wal_dict(last_wal)
    if data["day_ordinal"] != int(day_ordinal):
        return 0
    cur_files = physical_turnlog_sizes(turnlog_path)
    cur_phys = sum(cur_files.values())
    cur_wal = read_wal_state(turnlog_path)
    file_delta = (physical_write_delta(last_files, cur_files) if last_files is not None
                  else (max(0, cur_phys - last_phys) if (last_phys > 0 or pending > 0) else 0))
    db_growth = max(0, cur_files["db"] - int(last_files.get("db", 0))) if last_files is not None else file_delta
    backfilled = newly_backfilled_page_bytes(last_wal, cur_wal) if last_wal is not None else 0

    same_wal_gen = (
        last_wal is not None
        and cur_wal.page_size == int(last_wal.get("page_size", 0))
        and cur_wal.salt1 == int(last_wal.get("salt1", 0))
        and cur_wal.salt2 == int(last_wal.get("salt2", 0))
    )
    wal_unchanged = (
        same_wal_gen
        and cur_wal.committed_frames == int(last_wal.get("committed_frames", 0))
        and cur_wal.backfilled_frames == int(last_wal.get("backfilled_frames", 0))
        and (last_files is None or cur_files["wal"] == int(last_files.get("wal", 0)))
    )
    no_disk_progress = (file_delta == 0 and wal_unchanged)
    if no_disk_progress:
        reconciled = 0
    elif pending_kind == "checkpoint":
        if last_wal is not None:
            reconciled = max(db_growth, backfilled)
        else:
            reconciled = max(db_growth, pending)
    else:
        if last_wal is not None and not same_wal_gen and cur_files["wal"] == 0 and pending > 0:
            reconciled = max(file_delta, backfilled, pending)
        elif last_wal is None and last_files is None and pending > 0:
            reconciled = max(file_delta, pending)
        else:
            reconciled = max(file_delta, backfilled)

    total = int(data["bytes_written"]) + reconciled
    if pending > 0 or reconciled > 0:
        save_dwpd_ledger(
            turnlog_path, day_ordinal, total,
            pending_bytes=0, pending_kind="",
            last_observed_physical_bytes=cur_phys,
            last_observed_files=cur_files,
            last_observed_wal=cur_wal,
        )
    return total
