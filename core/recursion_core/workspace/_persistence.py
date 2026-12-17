"""TBW1 lossless causal-bundle persistence, cold-start loading, and persistent DWPD ledger.

Handles:
* Physical on-disk byte accounting across SQLite DB, ``-wal``, and ``-shm`` files;
* Atomic UTC-day SSD spend ledger (``<turnlog_path>.dwpd.json``) surviving recorder restarts;
* Complete lossless serialization of ``ReadSet``/``WriteSet`` blobs (base64 binary-safe),
  pre/post touched maps, ambient boundary constraints, and step turns into TBW1 frames;
* Cold-start reconstruction (``reconstruct_bundle_from_turns``) strictly from disk with zero
  in-memory state and cryptographic digest verification of every blob, step count, and boundary.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path

from recursion_core.events.turnlog import TurnLog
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
    "physical_turnlog_bytes",
    "physical_turnlog_sizes",
    "physical_write_delta",
    "reconstruct_bundle_from_turns",
    "sanitize_turn_id",
    "save_dwpd_ledger",
    "utc_date_for_day",
]

DWPD_LEDGER_SCHEMA = "dwpd_ledger.v1"
DWPD_SIDECAR_SUFFIX = ".dwpd.json"
_SAFE_TURN_CHAR = re.compile(r"[^A-Za-z0-9_-]+")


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


def load_dwpd_ledger(turnlog_path: str | Path, day_ordinal: int) -> int:
    """Load persisted daily SSD bytes written for ``day_ordinal`` (0 if absent or older UTC day)."""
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
    if data["day_ordinal"] != int(day_ordinal):
        return 0
    return int(data["bytes_written"])


def save_dwpd_ledger(turnlog_path: str | Path, day_ordinal: int, bytes_written: int) -> int:
    """Atomically persist daily SSD spend to ``<turnlog_path>.dwpd.json`` and return bytes written."""
    sidecar = dwpd_sidecar_path(turnlog_path)
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    payload = canonical_json({
        "schema": DWPD_LEDGER_SCHEMA,
        "date_utc": utc_date_for_day(day_ordinal),
        "day_ordinal": int(day_ordinal),
        "bytes_written": max(0, int(bytes_written)),
    }).encode("ascii") + b"\n"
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


def compute_touched_tree_digest(path_sha_map: dict[str, str | None], content_blobs: dict[str, bytes]) -> str:
    """Canonical ``vfs.capture.tree_digest`` over only the captured ReadSet/WriteSet entries."""
    items = []
    for name in sorted(path_sha_map):
        sha = path_sha_map[name]
        if sha is None:
            continue
        data = content_blobs.get(sha)
        if data is None:
            raise ValueError(f"missing content blob for {name}: {sha}")
        items.append((name, make_blob(data)))
    return tree_digest(items)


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


def build_tbw1_turns(bundle) -> list[dict]:
    """Serialize steps, ReadSet/WriteSet binary-safe blobs, and boundary metadata into TBW1 turns."""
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
            "ambient_json": canonical_json(bundle.ambient_boundary.to_dict(redact_env_secrets=False)),
            "ambient_digest": bundle.ambient_boundary.digest(),
            "assistant_claim": bundle.assistant_claim,
            "cot_trace": bundle.cot_trace,
            "blob_shas": sorted(b.content_blobs),
            "step_count": len(bundle.steps),
        },
    })
    return turns


def reconstruct_bundle_from_turns(
    source: str | Path | TurnLog,
    run_id: str,
    *,
    inline_threshold: int = 4096,
    k: int = 9,
) -> FlightBundle:
    """Cold-start reconstruct a verified detached ``FlightBundle`` strictly from TBW1 on disk."""
    owns_handle = not isinstance(source, TurnLog)
    log_handle = TurnLog(source, k=k, inline_threshold=inline_threshold) if owns_handle else source
    try:
        head_seq = log_handle.head[0]
        matched_seqs: list[int] = []
        raw_steps: list[tuple[str, dict]] = []
        blobs: dict[str, bytes] = {}
        boundary_payload: dict | None = None
        for seq in range(1, head_seq + 1):
            rec = log_handle.read_turn(seq)
            payload = rec["payload"]
            if payload.get("run_id") != run_id:
                continue
            matched_seqs.append(seq)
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
                raw_steps.append((rec["turn_id"], payload))
    finally:
        if owns_handle:
            log_handle.close()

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
    if compute_touched_tree_digest({**read_pre, **write_pre}, blobs) != boundary_payload["boundary_pre_hash"]:
        raise ValueError("boundary_pre_hash_mismatch")
    if compute_touched_tree_digest({**read_pre, **write_post}, blobs) != boundary_payload["boundary_post_hash"]:
        raise ValueError("boundary_post_hash_mismatch")
    steps = [
        ToolStep(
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
        for turn_id, p in sorted(raw_steps, key=lambda pair: int(pair[1]["step_index"]))
    ]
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
    )


def export_zdr_bundle(bundle, *, redact_env_secrets: bool = True) -> dict:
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
            "blobs_b64": {sha: base64.b64encode(d).decode("ascii") for sha, d in sorted(b.content_blobs.items())},
        },
        "steps": [step.to_dict() for step in bundle.steps],
        "persisted_turn_seqs": list(bundle.persisted_turn_seqs),
    }
