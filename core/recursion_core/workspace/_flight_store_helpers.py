"""Bounded file reads and single-pass scans for the flight store."""

from __future__ import annotations

import os
from pathlib import Path


def _stat_identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, 0 if os.name == "nt" else getattr(info, "st_ctime_ns", 0))


def _summary_stat_sig(info: os.stat_result) -> tuple[int, int, int, int, int]:
    is_nt = os.name == "nt"
    return (0 if is_nt else info.st_dev, 0 if is_nt else info.st_ino, info.st_size, info.st_mtime_ns, getattr(info, "st_ctime_ns", 0))


def read_bounded(fd: int, size: int, limit: int, read) -> bytes:
    # Probe EOF even after a full read. The inode may grow between fstat and read.
    first = read(fd, max(1, size))
    if len(first) > limit:
        raise ValueError("bundle_file_too_large")
    if not first or not (extra := read(fd, 1)):
        return first
    chunks = [first, extra]
    total = len(first) + len(extra)
    while total <= limit:
        chunk = read(fd, min(65536, limit - total + 1))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        total += len(chunk)
    raise ValueError("bundle_file_too_large")


def _parse_seq_marker(name: str) -> tuple[int, str]:
    if not name.startswith(".seq."): return 0, ""
    parts = name[5:].split(".")
    raw = parts[0]
    if len(parts) > 2 or not (1 <= len(raw) <= 18 and raw.isascii() and raw.isdigit() and raw[0] != "0"):
        return 0, ""
    if len(parts) == 2:
        fp = parts[1]
        return (int(raw), fp) if (len(fp) == 16 and all(c in "0123456789abcdef" for c in fp)) else (0, "")
    return int(raw), ""


def regular_bytes(entries) -> int:
    total = 0
    for _, info in entries:
        if info.st_size > 0:
            total += info.st_size
    return total


def flight_meta(entries, folder, parse_marker) -> tuple[int, int, set[str], set[str]]:
    total, best_seq, best_fps, marker_names = 0, 0, set(), set()
    try:
        for entry, info in entries(folder):
            if info.st_size > 0:
                total += info.st_size
            seq, fp = parse_marker(entry.name)
            if seq > 0:
                marker_names.add(entry.name)
                if seq > best_seq:
                    best_seq, best_fps = seq, ({fp} if fp else set())
                elif seq == best_seq and fp:
                    best_fps.add(fp)
    except OSError:
        return 0, 0, set(), set()
    return total, best_seq, best_fps, marker_names


def seed_index(entries, index, valid_name, *, sweep: bool, is_nt: bool) -> tuple[int, bool]:
    total, saw_tmp = 0, False
    for entry, info in entries:
        name = entry.name
        if name.startswith(".") and name.endswith(".tmp"):
            if sweep:
                try:
                    os.unlink(entry.path)
                    continue
                except OSError:
                    pass
            saw_tmp = True
        size = info.st_size if info.st_size > 0 else 0
        total += size
        if (valid := valid_name(name)) is not None:
            index[valid] = (0, None, info.st_mtime_ns, size, 0 if is_nt else info.st_ino)
    return total, saw_tmp


def max_recorded_seq(entries, folder, index, valid_name, read_seq) -> int:
    highest = 0
    try:
        for entry, info in entries(folder):
            if (valid := valid_name(entry.name)) is None:
                continue
            seq = read_seq(Path(entry.path))
            highest = max(highest, seq)
            cur = index.get(valid)
            if cur is not None and cur[0] == 0 and cur[1] is None:
                index[valid] = (0, seq, cur[2], max(0, int(info.st_size)), cur[4])
    except OSError:
        pass
    return highest
