"""TBW1 lossless causal-bundle persistence and bounded cold-start loading.

Delegates SQLite WAL/SHM physical-page inspection and crash-safe DWPD ledger
persistence to ``workspace._dwpd`` (re-exported here for callers), and handles:
* Lossless serialization of ``ReadSet``/``WriteSet`` blobs (base64 binary-safe),
  directory-listing boundaries, pre/post touched maps, ambient constraints, and steps;
* Boundary materialization containing ONLY paths with real captured content bytes
  (never fabricating empty ``b""`` placeholders for uncaptured directory entries);
* Bounded cold-start reconstruction (``reconstruct_bundle_from_turns``) filtering by
  inline ``run_id`` before hydrating any target-run blob.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import sqlite3
from pathlib import Path

from recursion_core.events import turn_codec
from recursion_core.events.turnlog import TurnLog, TurnLogRefusal
from recursion_core.vfs.capture import make_blob, tree_digest
from recursion_core.workspace._dwpd import (
    DWPD_LEDGER_SCHEMA,
    DWPD_SIDECAR_SUFFIX,
    WalState,
    combined_physical_writes,
    db_file_mtime_ns,
    dwpd_sidecar_path,
    load_dwpd_ledger,
    load_dwpd_state,
    newly_backfilled_page_bytes,
    physical_turnlog_bytes,
    physical_turnlog_sizes,
    physical_write_delta,
    read_wal_state,
    save_dwpd_ledger,
    snapshot_db_page_hashes,
    utc_date_for_day,
    validate_dwpd_budget,
    wal_checksum,
    wal_committed_page_bytes,
    wal_write_bytes,
)
from recursion_core.workspace._types import (
    AmbientBoundary,
    BoundarySnapshot,
    EvidenceProvenance,
    FlightBundle,
    ToolStep,
    canonical_json,
)

__all__ = [
    "DWPD_LEDGER_SCHEMA",
    "DWPD_SIDECAR_SUFFIX",
    "WalState",
    "build_tbw1_turns",
    "canonical_json",
    "combined_physical_writes",
    "compute_touched_tree_digest",
    "db_file_mtime_ns",
    "dwpd_sidecar_path",
    "encode_file_payload",
    "estimate_tbw1_bytes",
    "export_zdr_bundle",
    "load_dwpd_ledger",
    "load_dwpd_state",
    "materialize_boundary_files",
    "newly_backfilled_page_bytes",
    "physical_turnlog_bytes",
    "physical_turnlog_sizes",
    "physical_write_delta",
    "read_wal_state",
    "reconstruct_bundle_from_turns",
    "sanitize_turn_id",
    "save_dwpd_ledger",
    "snapshot_db_page_hashes",
    "utc_date_for_day",
    "validate_dwpd_budget",
    "wal_checksum",
    "wal_committed_page_bytes",
    "wal_write_bytes",
]

_SAFE_TURN_CHAR = re.compile(r"[^A-Za-z0-9_-]+")
_URI_SAFE = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/")


def sanitize_turn_id(run_id: str, suffix: str) -> str:
    """Build a valid TBW1 turn_id matching ``turn-[A-Za-z0-9_-]{1,59}`` without lossy collisions."""
    combined = f"{run_id}-{suffix}"
    cleaned = _SAFE_TURN_CHAR.sub("-", combined).strip("-") or "step"
    if cleaned != combined or len(cleaned) > 59:
        digest = hashlib.sha256(f"{len(run_id)}:{run_id}:{suffix}".encode("utf-8")).hexdigest()[:12]
        cleaned = f"{cleaned[:46].rstrip('-') or 'step'}-{digest}"
    return f"turn-{cleaned}"


def encode_file_payload(raw: bytes) -> tuple[bool, str]:
    """Return ``(False, utf8_str)`` for clean UTF-8 without NUL, else ``(True, base64_ascii)``."""
    if b"\x00" not in raw:
        try:
            return False, raw.decode("utf-8")
        except UnicodeDecodeError:
            pass
    return True, base64.b64encode(raw).decode("ascii")


def materialize_boundary_files(
    path_sha_map: dict[str, str | None],
    content_blobs: dict[str, bytes],
    dir_listings=(),
    *,
    provenance: EvidenceProvenance | None = None,
) -> dict[str, bytes]:
    """Build VFS file map strictly for paths with real captured content bytes (zero fake placeholders)."""
    del dir_listings
    files: dict[str, bytes] = {}
    prov_blobs = dict(provenance.known_blobs) if provenance is not None else {}
    if provenance is not None:
        absent_set = set(provenance.known_absent)
        for name, sha in provenance.known_contents:
            if name in absent_set:
                continue
            data = prov_blobs.get(sha)
            if data is None:
                data = content_blobs.get(sha)
            if data is None:
                raise ValueError(f"missing content blob for {name}: {sha}")
            files[name] = data
    for name in sorted(path_sha_map):
        sha = path_sha_map[name]
        if sha is None:
            files.pop(name, None)
            continue
        data = content_blobs.get(sha)
        if data is None:
            data = prov_blobs.get(sha)
        if data is None:
            raise ValueError(f"missing content blob for {name}: {sha}")
        files[name] = data
    return files


def compute_touched_tree_digest(
    path_sha_map: dict[str, str | None],
    content_blobs: dict[str, bytes],
    dir_listings=(),
    *,
    provenance: EvidenceProvenance | None = None,
) -> str:
    """Canonical ``vfs.capture.tree_digest`` over captured ReadSet/WriteSet + provenance content files."""
    files = materialize_boundary_files(path_sha_map, content_blobs, dir_listings, provenance=provenance)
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
    """Serialize steps, ReadSet/WriteSet + provenance blobs, dir listings, and boundary metadata into TBW1."""
    turns = [{"turn_id": step.turn_id, "kind": "turn", "payload": step.to_turn_payload(bundle.run_id)}
             for step in bundle.steps]
    all_blobs = dict(bundle.boundary.content_blobs)
    prov = bundle.evidence_provenance
    if prov is not None:
        for sha, raw in prov.known_blobs:
            all_blobs.setdefault(sha, raw)
    for sha, raw in sorted(all_blobs.items()):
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
    dl_json = canonical_json({d: [[n, k] for n, k in ents] for d, ents in b.dir_listings})
    prov_json = ""
    if prov is not None:
        prov_json = canonical_json({
            "known_contents": [[p, s] for p, s in prov.known_contents],
            "known_absent": list(prov.known_absent),
            "known_dirs": {d: [[n, k] for n, k in ents] for d, ents in prov.known_dirs},
            "blob_shas": sorted({s for s, _ in prov.known_blobs}),
        })
    boundary_record = {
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
        "dir_listings_json": dl_json,
        "dir_listings_digest": hashlib.sha256(dl_json.encode("ascii")).hexdigest(),
        "ambient_json": canonical_json(bundle.ambient_boundary.to_dict(redact_env_secrets=False)),
        "ambient_digest": bundle.ambient_boundary.digest(),
        "assistant_claim": bundle.assistant_claim,
        "cot_trace": bundle.cot_trace,
        "blob_shas": sorted(b.content_blobs),
        "step_count": len(bundle.steps),
    }
    if bundle.partial_workspace or prov is not None:
        boundary_record["partial_workspace"] = bool(bundle.partial_workspace)
        boundary_record["provenance_json"] = prov_json
        boundary_record["all_blob_shas"] = sorted(all_blobs)
    turns.append({
        "turn_id": sanitize_turn_id(bundle.run_id, "boundary"),
        "kind": "effect",
        "payload": boundary_record,
    })
    return turns


def _ro_sqlite_uri(path: str) -> str:
    text = os.path.abspath(path).replace(os.sep, "/")
    if re.match(r"[A-Za-z]:", text):
        text = "/" + text
    quoted = "".join(ch if ch in _URI_SAFE else "".join(f"%{b:02X}" for b in ch.encode("utf-8")) for ch in text)
    return "file://" + quoted + "?mode=ro"


def _read_blob_text(conn: sqlite3.Connection, ref: dict) -> str:
    rows = conn.execute("SELECT bytes FROM blobs WHERE digest = ?", (bytes.fromhex(ref["sha256"]),)).fetchall()
    if not rows:
        raise TurnLogRefusal("blob_missing")
    raw = bytes(rows[0][0])
    if hashlib.sha256(raw).hexdigest() != ref["sha256"] or len(raw) != int(ref["size"]):
        raise TurnLogRefusal("blob_digest_mismatch")
    return raw.decode("utf-8")


def _hydrate_target_payload(conn: sqlite3.Connection, record: dict, run_id_cache: dict[str, str] | None = None) -> dict:
    payload = dict(record["payload"])
    for field_name, ref in record["refs"].items():
        if field_name == "run_id" and run_id_cache is not None and ref["sha256"] in run_id_cache:
            payload[field_name] = run_id_cache[ref["sha256"]]
        else:
            payload[field_name] = _read_blob_text(conn, ref)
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
    run_id_bytes = run_id.encode("utf-8")
    target_run_id_sha = hashlib.sha256(run_id_bytes).hexdigest()
    target_run_id_size = len(run_id_bytes)
    run_id_cache: dict[str, str] = {}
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
                frame_bytes, digest_bytes = bytes(frame), bytes(digest)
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
                rec_run_id = record["payload"].get("run_id")
                if rec_run_id is None:
                    rid_ref = record.get("refs", {}).get("run_id")
                    if (rid_ref is None or rid_ref.get("sha256") != target_run_id_sha
                            or int(rid_ref.get("size", -1)) != target_run_id_size):
                        continue
                    rec_run_id = run_id_cache.get(target_run_id_sha)
                    if rec_run_id is None:
                        rec_run_id = _read_blob_text(conn, rid_ref)
                        run_id_cache[target_run_id_sha] = rec_run_id
                if rec_run_id != run_id:
                    continue
                payload = _hydrate_target_payload(conn, record, run_id_cache)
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
    required_blob_shas = boundary_payload.get("all_blob_shas", boundary_payload["blob_shas"])
    for required_sha in required_blob_shas:
        if required_sha not in blobs:
            raise ValueError(f"missing_persisted_blob:{required_sha}")
    boundary_blobs = {sha: blobs[sha] for sha in boundary_payload["blob_shas"]}
    prov_obj: EvidenceProvenance | None = None
    prov_json_raw = boundary_payload.get("provenance_json", "")
    if prov_json_raw:
        pd = json.loads(prov_json_raw)
        prov_blob_shas = pd.get("blob_shas", [])
        for sha in prov_blob_shas:
            if sha not in blobs:
                raise ValueError(f"missing_persisted_blob:{sha}")
        prov_obj = EvidenceProvenance(
            known_contents=tuple((str(p), str(s)) for p, s in pd.get("known_contents", ())),
            known_absent=tuple(str(p) for p in pd.get("known_absent", ())),
            known_dirs=tuple(
                (str(d), tuple((str(n), str(k)) for n, k in ents))
                for d, ents in sorted(pd.get("known_dirs", {}).items())
            ),
            known_blobs=tuple((str(sha), blobs[str(sha)]) for sha in sorted(prov_blob_shas)),
        )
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
    dl_json_raw = boundary_payload.get("dir_listings_json", "{}")
    if boundary_payload.get("dir_listings_digest"):
        if hashlib.sha256(dl_json_raw.encode("ascii")).hexdigest() != boundary_payload["dir_listings_digest"]:
            raise ValueError("dir_listings_digest_mismatch")
    raw_dl = json.loads(dl_json_raw)
    dir_listings = tuple(
        (str(d), tuple((str(n), str(k)) for n, k in ents))
        for d, ents in sorted(raw_dl.items())
    )
    pre_map, post_map = {**read_pre, **write_pre}, {**read_pre, **write_post}
    if compute_touched_tree_digest(pre_map, blobs, provenance=prov_obj) != boundary_payload["boundary_pre_hash"]:
        if prov_obj is None or compute_touched_tree_digest(pre_map, blobs) != boundary_payload["boundary_pre_hash"]:
            raise ValueError("boundary_pre_hash_mismatch")
    if compute_touched_tree_digest(post_map, blobs, provenance=prov_obj) != boundary_payload["boundary_post_hash"]:
        if prov_obj is None or compute_touched_tree_digest(post_map, blobs) != boundary_payload["boundary_post_hash"]:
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
        content_blobs=boundary_blobs,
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
        evidence_provenance=prov_obj,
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
