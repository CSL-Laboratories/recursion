"""TBW1 lossless causal-bundle persistence, bounded cold-start loading, and crash-atomic DWPD ledger.

Handles:
* Physical on-disk byte accounting across SQLite DB, ``-wal``, and ``-shm`` files;
* Crash-atomic UTC-day SSD spend ledger (``<turnlog_path>.dwpd.json``) with write-ahead
  ``pending_bytes`` and ``last_observed_physical_bytes`` recovery across restarts;
* Complete lossless serialization of ``ReadSet``/``WriteSet`` blobs (base64 binary-safe),
  directory-listing boundaries, pre/post touched maps, ambient constraints, and step turns;
* Bounded cold-start reconstruction (``reconstruct_bundle_from_turns``) that filters by
  ``run_id`` before hydrating any blob so unrelated missing/GC'd blobs never affect target loads.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import sqlite3
import struct
import time
from pathlib import Path

from recursion_core.events import turn_codec
from recursion_core.events.turnlog import TurnLog, TurnLogRefusal
from recursion_core.vfs.capture import make_blob, tree_digest
from recursion_core.workspace._types import (
    AmbientBoundary,
    BoundarySnapshot,
    FlightBundle,
    ToolStep,
    canonical_json,
)

__all__ = [
    "DWPD_LEDGER_SCHEMA",
    "DWPD_SIDECAR_SUFFIX",
    "build_tbw1_turns",
    "canonical_json",
    "compute_touched_tree_digest",
    "dwpd_sidecar_path",
    "encode_file_payload",
    "estimate_tbw1_bytes",
    "export_zdr_bundle",
    "load_dwpd_ledger",
    "materialize_boundary_files",
    "physical_turnlog_bytes",
    "physical_turnlog_sizes",
    "physical_write_delta",
    "reconstruct_bundle_from_turns",
    "sanitize_turn_id",
    "save_dwpd_ledger",
    "utc_date_for_day",
    "wal_committed_page_bytes",
]

DWPD_LEDGER_SCHEMA = "dwpd_ledger.v1"
DWPD_SIDECAR_SUFFIX = ".dwpd.json"
_SAFE_TURN_CHAR = re.compile(r"[^A-Za-z0-9_-]+")
_URI_SAFE = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/")


def sanitize_turn_id(run_id: str, suffix: str) -> str:
    """Build a valid TBW1 turn_id matching ``turn-[A-Za-z0-9_-]{1,59}``."""
    raw = _SAFE_TURN_CHAR.sub("-", f"{run_id}-{suffix}").strip("-") or "step"
    if len(raw) > 59:
        digest = hashlib.sha256(f"{run_id}:{suffix}".encode("utf-8")).hexdigest()[:12]
        raw = f"{raw[:46]}-{digest}"
    return f"turn-{raw}"


def encode_file_payload(raw: bytes) -> tuple[bool, str]:
    """Return ``(False, utf8_str)`` for clean UTF-8 without NUL, else ``(True, base64_ascii)``."""
    if b"\x00" not in raw:
        try:
            return False, raw.decode("utf-8")
        except UnicodeDecodeError:
            pass
    return True, base64.b64encode(raw).decode("ascii")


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
    """Sum positive per-file growth across ``db``, ``-wal``, and ``-shm`` (survives WAL checkpoints)."""
    return sum(max(0, after.get(key, 0) - before.get(key, 0)) for key in ("db", "wal", "shm"))


def wal_committed_page_bytes(turnlog_path: str | Path) -> int:
    """Exact committed WAL frame page bytes (``checkpointed_frames * page_size``) pending in ``-wal``."""
    wal_path = f"{os.path.abspath(os.fspath(turnlog_path))}-wal"
    try:
        raw = Path(wal_path).read_bytes()
    except OSError:
        return 0
    if len(raw) < 32:
        return 0
    magic, _fmt, page_size, _ckpt, salt1, salt2, _c1, _c2 = struct.unpack_from(">8I", raw, 0)
    if magic not in (0x377F0682, 0x377F0683) or not (512 <= page_size <= 65536) or (page_size & (page_size - 1)):
        return len(raw)
    stride = 24 + page_size
    offset = 32
    committed_frames = 0
    pending_frames = 0
    while offset + stride <= len(raw):
        _pgno, db_size, f_salt1, f_salt2, _fc1, _fc2 = struct.unpack_from(">6I", raw, offset)
        if f_salt1 != salt1 or f_salt2 != salt2:
            break
        pending_frames += 1
        if db_size > 0:
            committed_frames += pending_frames
            pending_frames = 0
        offset += stride
    return committed_frames * page_size


def save_dwpd_ledger(
    turnlog_path: str | Path,
    day_ordinal: int,
    bytes_written: int,
    *,
    pending_bytes: int = 0,
    last_observed_physical_bytes: int | None = None,
    last_observed_files: dict[str, int] | None = None,
    last_observed_wal_bytes: int | None = None,
) -> int:
    """Atomically persist daily SSD spend, write-ahead reserve, and per-file sizes to ``<turnlog_path>.dwpd.json``."""
    sidecar = dwpd_sidecar_path(turnlog_path)
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    doc: dict = {
        "schema": DWPD_LEDGER_SCHEMA,
        "date_utc": utc_date_for_day(day_ordinal),
        "day_ordinal": int(day_ordinal),
        "bytes_written": max(0, int(bytes_written)),
        "pending_bytes": max(0, int(pending_bytes)),
    }
    if last_observed_files is not None:
        files_map = {k: max(0, int(last_observed_files.get(k, 0))) for k in ("db", "wal", "shm")}
        doc["last_observed_files"] = files_map
        obs_total = sum(files_map.values()) if last_observed_physical_bytes is None else max(0, int(last_observed_physical_bytes))
    else:
        obs_total = max(0, int(last_observed_physical_bytes or 0))
    doc["last_observed_physical_bytes"] = obs_total
    if last_observed_wal_bytes is not None:
        doc["last_observed_wal_bytes"] = max(0, int(last_observed_wal_bytes))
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


def load_dwpd_ledger(turnlog_path: str | Path, day_ordinal: int) -> int:
    """Load daily SSD bytes for ``day_ordinal``, folding crash-left ``pending_bytes`` or per-file/WAL-checkpoint writes."""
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
    last_phys = data.get("last_observed_physical_bytes", 0)
    last_files = data.get("last_observed_files")
    last_wal_bytes = data.get("last_observed_wal_bytes", 0)
    if (type(pending) is not int or pending < 0 or type(last_phys) is not int or last_phys < 0
            or type(last_wal_bytes) is not int or last_wal_bytes < 0):
        raise ValueError("dwpd ledger recovery fields invalid")
    if last_files is not None:
        if (not isinstance(last_files, dict)
                or any(type(last_files.get(k, 0)) is not int or last_files.get(k, 0) < 0 for k in ("db", "wal", "shm"))):
            raise ValueError("dwpd ledger file map invalid")
    if data["day_ordinal"] != int(day_ordinal):
        return 0
    cur_files = physical_turnlog_sizes(turnlog_path)
    cur_phys = sum(cur_files.values())
    cur_wal_bytes = wal_committed_page_bytes(turnlog_path)
    if last_files is not None:
        file_excess = physical_write_delta(last_files, cur_files)
    else:
        file_excess = max(0, cur_phys - last_phys) if (last_phys > 0 or pending > 0) else 0
    wal_drained = max(0, last_wal_bytes - cur_wal_bytes)
    phys_excess = max(file_excess, wal_drained)
    unrecorded = max(pending, phys_excess)
    total = int(data["bytes_written"]) + unrecorded
    if unrecorded > 0:
        save_dwpd_ledger(
            turnlog_path, day_ordinal, total,
            pending_bytes=0, last_observed_physical_bytes=cur_phys,
            last_observed_files=cur_files, last_observed_wal_bytes=cur_wal_bytes,
        )
    return total


def _normalize_dir_listings(dir_listings) -> list[tuple[str, tuple[tuple[str, str], ...]]]:
    if not dir_listings:
        return []
    items = list(dir_listings.items()) if isinstance(dir_listings, dict) else list(dir_listings)
    return sorted(items, key=lambda pair: (-pair[0].count("/"), -len(pair[0]), pair[0]))


def materialize_boundary_files(
    path_sha_map: dict[str, str | None],
    content_blobs: dict[str, bytes],
    dir_listings=(),
) -> dict[str, bytes]:
    """Build exact deterministic VFS file map for captured ReadSet/WriteSet plus observed ``vfs.ls`` entries."""
    files: dict[str, bytes] = {}
    for name in sorted(path_sha_map):
        sha = path_sha_map[name]
        if sha is None:
            continue
        data = content_blobs.get(sha)
        if data is None:
            raise ValueError(f"missing content blob for {name}: {sha}")
        files[name] = data
    for dir_path, entries in _normalize_dir_listings(dir_listings):
        prefix = "" if dir_path == "/" else dir_path
        for entry_name, kind in entries:
            child = f"{prefix}/{entry_name}"
            if kind == "file":
                if child not in files and child not in path_sha_map:
                    files[child] = b""
            elif kind == "dir":
                child_prefix = f"{child}/"
                if (not any(existing.startswith(child_prefix) for existing in files)
                        and not any(k.startswith(child_prefix) for k in path_sha_map)):
                    files[f"{child}/.dir_entry"] = b""
    return files


def compute_touched_tree_digest(
    path_sha_map: dict[str, str | None],
    content_blobs: dict[str, bytes],
    dir_listings=(),
) -> str:
    """Canonical ``vfs.capture.tree_digest`` over captured ReadSet/WriteSet and directory-listing boundary."""
    files = materialize_boundary_files(path_sha_map, content_blobs, dir_listings)
    return tree_digest([(name, make_blob(data)) for name, data in sorted(files.items())])


def estimate_tbw1_bytes(
    turns: list[dict],
    inline_threshold: int,
    persisted_blobs: set[str],
) -> tuple[int, set[str]]:
    """Estimate logical TBW1 turn and side-blob bytes accounting for SHA-256 deduplication."""
    total, new_blobs = 0, set()
    for turn in turns:
        payload = turn["payload"]
        inline_bytes = 96 + len(turn["turn_id"]) + len(turn["kind"])
        for key, value in payload.items():
            if isinstance(value, str):
                encoded = value.encode("utf-8")
                if len(encoded) >= inline_threshold:
                    digest = hashlib.sha256(encoded).hexdigest()
                    if digest not in persisted_blobs and digest not in new_blobs:
                        new_blobs.add(digest)
                        total += len(encoded) + 64
                    inline_bytes += len(key) + 96
                    continue
            inline_bytes += len(key) + len(canonical_json(value))
        total += inline_bytes
    return total, new_blobs


def build_tbw1_turns(bundle: FlightBundle) -> list[dict]:
    """Serialize steps, ReadSet/WriteSet binary-safe blobs, dir listings, and boundary metadata into TBW1."""
    turns = [{"turn_id": step.turn_id, "kind": "turn", "payload": step.to_turn_payload(bundle.run_id)}
             for step in bundle.steps]
    for sha, raw in sorted(bundle.boundary.content_blobs.items()):
        turns.append({
            "turn_id": sanitize_turn_id(bundle.run_id, f"blob-{sha[:16]}"),
            "kind": "turn",
            "payload": {
                "record_kind": "causal_blob",
                "run_id": bundle.run_id,
                "blob_sha256": sha,
                "byte_size": len(raw),
                "data_b64": base64.b64encode(raw).decode("ascii"),
            },
        })
    b = bundle.boundary
    dl_obj = {d: [[n, k] for n, k in ents] for d, ents in b.dir_listings}
    turns.append({
        "turn_id": sanitize_turn_id(bundle.run_id, "boundary"),
        "kind": "effect",
        "payload": {
            "record_kind": "causal_boundary",
            "schema": bundle.schema,
            "run_id": bundle.run_id,
            "outcome": bundle.outcome,
            "hard_task": bundle.hard_task,
            "pre_state_hash": b.pre_state_hash,
            "post_state_hash": b.post_state_hash,
            "boundary_pre_hash": b.boundary_pre_hash,
            "boundary_post_hash": b.boundary_post_hash,
            "pre_generation": b.pre_generation,
            "post_generation": b.post_generation,
            "total_workspace_files": b.total_workspace_files,
            "read_set": list(b.read_set),
            "write_set": list(b.write_set),
            "read_pre_json": canonical_json(b.read_pre_values),
            "write_pre_json": canonical_json(b.write_pre_values),
            "write_post_json": canonical_json(b.write_post_values),
            "dir_listings_json": canonical_json(dl_obj),
            "ambient_json": canonical_json(bundle.ambient_boundary.to_dict(redact_env_secrets=False)),
            "ambient_digest": bundle.ambient_boundary.digest(),
            "assistant_claim": bundle.assistant_claim,
            "cot_trace": bundle.cot_trace,
            "blob_shas": sorted(b.content_blobs),
            "step_count": len(bundle.steps),
        },
    })
    return turns


def _ro_sqlite_uri(path: str) -> str:
    text = os.path.abspath(path).replace(os.sep, "/")
    if re.match(r"[A-Za-z]:", text):
        text = "/" + text
    quoted = "".join(ch if ch in _URI_SAFE else "".join(f"%{b:02X}" for b in ch.encode("utf-8")) for ch in text)
    return "file://" + quoted + "?mode=ro"


def _hydrate_target_payload(conn: sqlite3.Connection, record: dict) -> dict:
    payload = dict(record["payload"])
    for field_name, ref in record["refs"].items():
        rows = conn.execute("SELECT bytes FROM blobs WHERE digest = ?", (bytes.fromhex(ref["sha256"]),)).fetchall()
        if not rows:
            raise TurnLogRefusal("blob_missing")
        raw = bytes(rows[0][0])
        if hashlib.sha256(raw).hexdigest() != ref["sha256"] or len(raw) != int(ref["size"]):
            raise TurnLogRefusal("blob_digest_mismatch")
        payload[field_name] = raw.decode("utf-8")
    return payload


def reconstruct_bundle_from_turns(
    source: str | Path | TurnLog,
    run_id: str,
    *,
    inline_threshold: int = 4096,
    k: int = 9,
) -> FlightBundle:
    """Bounded cold-start load: filters turns by ``run_id`` before hydrating any target-run blobs."""
    del inline_threshold, k
    db_path = source.path if isinstance(source, TurnLog) else os.path.abspath(os.fspath(source))
    if not os.path.isfile(db_path):
        raise TurnLogRefusal("not_a_turn_log")
    matched_seqs: list[int] = []
    raw_steps: list[tuple[str, dict]] = []
    blobs: dict[str, bytes] = {}
    boundary_payload: dict | None = None
    try:
        conn_ctx = contextlib.closing(sqlite3.connect(_ro_sqlite_uri(db_path), uri=True, isolation_level=None))
    except sqlite3.Error as exc:
        raise TurnLogRefusal("not_a_turn_log") from exc
    with conn_ctx as conn:
        try:
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA query_only=ON")
            conn.execute("BEGIN")
            cfg = dict(conn.execute("SELECT key, value FROM config").fetchall())
            if cfg.get("format") != "TBW1":
                raise TurnLogRefusal("not_a_turn_log")
            prev = turn_codec.GENESIS
            expected_seq = 1
            for row_seq, turn_id, frame, digest in conn.execute(
                "SELECT seq, turn_id, frame, digest FROM turns ORDER BY seq"
            ):
                if row_seq != expected_seq:
                    raise TurnLogRefusal("chain_gap")
                frame_bytes = bytes(frame)
                digest_bytes = bytes(digest)
                try:
                    record = turn_codec.decode_frame(frame_bytes, prev)
                except turn_codec.TurnFrameError as exc:
                    raise TurnLogRefusal("frame_refused:" + exc.reason) from None
                if turn_codec.frame_digest(frame_bytes) != digest_bytes:
                    raise TurnLogRefusal("frame_digest_mismatch")
                if record["seq"] != row_seq or record["turn_id"] != turn_id:
                    raise TurnLogRefusal("frame_row_mismatch")
                prev = digest_bytes
                expected_seq += 1
                # Filter strictly by inline run_id BEFORE hydrating any blob row.
                if record["payload"].get("run_id") != run_id:
                    continue
                payload = _hydrate_target_payload(conn, record)
                matched_seqs.append(row_seq)
                rkind = payload.get("record_kind")
                if rkind == "causal_blob":
                    raw = base64.b64decode(payload["data_b64"].encode("ascii"))
                    sha = payload["blob_sha256"]
                    if hashlib.sha256(raw).hexdigest() != sha or len(raw) != int(payload["byte_size"]):
                        raise ValueError(f"causal_blob_digest_mismatch:{sha}")
                    blobs[sha] = raw
                elif rkind == "causal_boundary":
                    boundary_payload = payload
                elif "step_index" in payload and "tool" in payload:
                    raw_steps.append((turn_id, payload))
        except sqlite3.Error as exc:
            raise TurnLogRefusal("not_a_turn_log") from exc
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")

    if boundary_payload is None:
        raise KeyError(f"no promoted causal boundary found in turnlog for run_id={run_id!r}")
    for required_sha in boundary_payload["blob_shas"]:
        if required_sha not in blobs:
            raise ValueError(f"missing_persisted_blob:{required_sha}")
    amb_data = json.loads(boundary_payload["ambient_json"])
    ambient = AmbientBoundary.create(
        permissions=amb_data.get("permissions", ()),
        feature_flags=amb_data.get("feature_flags", {}),
        env_boundary=amb_data.get("env_boundary", {}),
        target_constraints=amb_data.get("target_constraints", {}),
    )
    if ambient.digest() != boundary_payload["ambient_digest"]:
        raise ValueError("ambient_boundary_digest_mismatch")
    read_pre = json.loads(boundary_payload["read_pre_json"])
    write_pre = json.loads(boundary_payload["write_pre_json"])
    write_post = json.loads(boundary_payload["write_post_json"])
    raw_dl = json.loads(boundary_payload.get("dir_listings_json", "{}"))
    dir_listings = tuple(
        (str(d), tuple((str(n), str(k)) for n, k in ents))
        for d, ents in sorted(raw_dl.items())
    )
    if compute_touched_tree_digest({**read_pre, **write_pre}, blobs, dir_listings) != boundary_payload["boundary_pre_hash"]:
        raise ValueError("boundary_pre_hash_mismatch")
    if compute_touched_tree_digest({**read_pre, **write_post}, blobs, dir_listings) != boundary_payload["boundary_post_hash"]:
        raise ValueError("boundary_post_hash_mismatch")
    steps: list[ToolStep] = []
    for turn_id, p in sorted(raw_steps, key=lambda pair: int(pair[1]["step_index"])):
        step = ToolStep(
            step_index=int(p["step_index"]),
            turn_id=turn_id,
            tool=p["tool"],
            path=p["path"] or None,
            args=json.loads(p["args_json"]),
            output=p["output"],
            exit_code=int(p["exit_code"]),
            span_id=p["span_id"],
            parent_span_id=p["parent_span_id"] or None,
            pre_blob_sha256=p["pre_sha256"] or None,
            post_blob_sha256=p["post_sha256"] or None,
        )
        if p.get("output_sha256") and step.output_digest != p["output_sha256"]:
            raise ValueError(f"step_output_digest_mismatch:{step.step_index}")
        steps.append(step)
    if len(steps) != int(boundary_payload["step_count"]):
        raise ValueError(f"step_count_mismatch:{len(steps)}!={boundary_payload['step_count']}")
    boundary = BoundarySnapshot(
        pre_state_hash=boundary_payload["pre_state_hash"],
        post_state_hash=boundary_payload["post_state_hash"],
        boundary_pre_hash=boundary_payload["boundary_pre_hash"],
        boundary_post_hash=boundary_payload["boundary_post_hash"],
        pre_generation=int(boundary_payload["pre_generation"]),
        post_generation=int(boundary_payload["post_generation"]),
        total_workspace_files=int(boundary_payload["total_workspace_files"]),
        read_set=tuple(boundary_payload["read_set"]),
        write_set=tuple(boundary_payload["write_set"]),
        read_pre_values=read_pre,
        write_pre_values=write_pre,
        write_post_values=write_post,
        content_blobs=blobs,
        dir_listings=dir_listings,
    )
    return FlightBundle(
        schema=boundary_payload["schema"],
        run_id=boundary_payload["run_id"],
        outcome=boundary_payload["outcome"],
        hard_task=bool(boundary_payload["hard_task"]),
        ambient_boundary=ambient,
        boundary=boundary,
        steps=tuple(steps),
        assistant_claim=boundary_payload["assistant_claim"],
        cot_trace=boundary_payload["cot_trace"],
        t0_mount=None,
        t0_head=None,
        post_head=None,
        persisted_turn_seqs=tuple(matched_seqs),
        partial_workspace=True,
    )


def export_zdr_bundle(bundle: FlightBundle, *, redact_env_secrets: bool = True) -> dict:
    """Build a self-contained local-only ZDR JSON bundle (zero network calls)."""
    b = bundle.boundary
    return {
        "schema": bundle.schema,
        "zdr_local_only": True,
        "network_calls": 0,
        "run_id": bundle.run_id,
        "outcome": bundle.outcome,
        "hard_task": bundle.hard_task,
        "ambient_boundary": bundle.ambient_boundary.to_dict(redact_env_secrets=redact_env_secrets),
        "ambient_digest": bundle.ambient_boundary.digest(),
        "boundary": {
            "pre_state_hash": b.pre_state_hash,
            "post_state_hash": b.post_state_hash,
            "boundary_pre_hash": b.boundary_pre_hash,
            "boundary_post_hash": b.boundary_post_hash,
            "pre_generation": b.pre_generation,
            "post_generation": b.post_generation,
            "total_workspace_files": b.total_workspace_files,
            "read_set": list(b.read_set),
            "write_set": list(b.write_set),
            "read_pre_values": dict(b.read_pre_values),
            "write_pre_values": dict(b.write_pre_values),
            "write_post_values": dict(b.write_post_values),
            "dir_listings": {d: [[n, k] for n, k in ents] for d, ents in b.dir_listings},
            "blobs_b64": {sha: base64.b64encode(d).decode("ascii") for sha, d in sorted(b.content_blobs.items())},
        },
        "steps": [step.to_dict() for step in bundle.steps],
        "persisted_turn_seqs": list(bundle.persisted_turn_seqs),
    }
