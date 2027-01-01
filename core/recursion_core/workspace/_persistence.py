"""TBW1 lossless causal-bundle persistence and bounded cold-start loading.

Delegates SQLite WAL/SHM physical-page inspection and crash-safe DWPD ledger
persistence to ``workspace._dwpd`` (re-exported here for callers), and handles:
* Lossless serialization of ``ReadSet``/``WriteSet`` blobs (base64 binary-safe),
  directory-listing boundaries, pre/post touched maps, ambient constraints, and steps;
* Boundary materialization containing ONLY paths with real captured content bytes
  (never fabricating empty ``b""`` placeholders for uncaptured directory entries);
* Bounded cold-start reconstruction (``reconstruct_bundle_from_turns``) filtering by
  inline ``run_id`` before hydrating any target-run blob.

The optional native JSON path is loaded only for large state maps.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import os
import re
import sqlite3
from pathlib import Path

from recursion_core.events import turn_codec
from recursion_core.events.turnlog import TurnLog, TurnLogRefusal
from recursion_core.vfs.capture import make_blob, tree_digest
from recursion_core.workspace._dwpd import (
    DWPD_LEDGER_SCHEMA, DWPD_SIDECAR_SUFFIX, WalState, combined_physical_writes,
    db_file_mtime_ns, dwpd_sidecar_path, load_dwpd_ledger, load_dwpd_state,
    newly_backfilled_page_bytes, physical_turnlog_bytes, physical_turnlog_sizes,
    physical_write_delta, read_wal_state, save_dwpd_ledger, snapshot_db_page_hashes,
    utc_date_for_day, validate_dwpd_budget, wal_checksum, wal_committed_page_bytes, wal_write_bytes,
)
from recursion_core.workspace._flight_workspace_capture import deserialize_provenance_envelope
from recursion_core.workspace._types import (
    AmbientBoundary,
    BoundarySnapshot,
    EvidenceProvenance,
    FlightBundle,
    ToolStep,
    canonical_json,
    strict_json,
)

__all__ = [
    "DWPD_LEDGER_SCHEMA", "DWPD_SIDECAR_SUFFIX", "WalState", "build_tbw1_turns",
    "canonical_json", "combined_physical_writes", "compute_touched_tree_digest",
    "db_file_mtime_ns", "dwpd_sidecar_path", "encode_file_payload", "estimate_tbw1_bytes",
    "export_zdr_bundle", "load_dwpd_ledger", "load_dwpd_state", "materialize_boundary_files",
    "newly_backfilled_page_bytes", "physical_turnlog_bytes", "physical_turnlog_sizes",
    "physical_write_delta", "read_wal_state", "reconstruct_bundle_from_turns",
    "sanitize_turn_id", "save_dwpd_ledger", "snapshot_db_page_hashes", "utc_date_for_day",
    "validate_dwpd_budget", "wal_checksum", "wal_committed_page_bytes", "wal_write_bytes",
]

_SAFE_TURN_CHAR = re.compile(r"[^A-Za-z0-9_-]+")
_URI_SAFE = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/")
_RAW_BLOB_CHUNK_BYTES = 8 * 1024 * 1024
_MAX_STR_FIELD_BYTES = 15 * 1024 * 1024
_CANONICAL_JSON, _STRICT_JSON, _B64DECODE = canonical_json, strict_json, base64.b64decode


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
    # A claimed SHA is untrusted. Only identical immutable buffers can share a verified blob.
    verified = {}
    items = []
    for name in sorted(files) if provenance is not None else files:
        data = files[name]
        blob = verified.get(id(data))
        if blob is None:
            blob = make_blob(data)
            if type(data) is bytes:
                verified[id(data)] = blob
        items.append((name, blob))
    return tree_digest(items)


def _ascii_sha256(text: str) -> str:
    block = 64 * 1024
    if len(text) <= block:
        return hashlib.sha256(text.encode("ascii")).hexdigest()
    digest = hashlib.sha256()
    for start in range(0, len(text), block):
        digest.update(text[start:start + block].encode("ascii"))
    return digest.hexdigest()


def estimate_tbw1_bytes(
    turns: list[dict],
    inline_threshold: int,
    persisted_blobs: set[str],
) -> tuple[int, set[str]]:
    """Estimate logical TBW1 turn and side-blob bytes accounting for SHA-256 deduplication."""
    total, new_blobs, seen = 0, set(), {}
    for turn in turns:
        payload = turn["payload"]
        inline_bytes = 96 + len(turn["turn_id"]) + len(turn["kind"])
        for key, value in payload.items():
            if isinstance(value, str):
                ascii_text = type(value) is str and value.isascii()
                encoded = value if ascii_text else value.encode("utf-8")
                if len(encoded) >= inline_threshold:
                    if id(value) not in seen:
                        digest = _ascii_sha256(value) if ascii_text else hashlib.sha256(encoded).hexdigest()
                        if digest not in persisted_blobs and digest not in new_blobs:
                            new_blobs.add(digest)
                            total += len(encoded) + 64
                        if type(value) is str:
                            seen[id(value)] = value
                    inline_bytes += len(key) + 96
                    continue
            inline_bytes += len(key) + len(canonical_json(value))
        total += inline_bytes
    return total, new_blobs


def _append_chunked_turn(turns: list[dict], run_id: str, turn_id: str, kind: str, payload: dict) -> None:
    """Append ``payload`` as one TBW1 turn, splitting any >15 MiB string field into 8 MiB chunk turns."""
    oversized = []
    for k, v in payload.items():
        if isinstance(v, str) and k not in ("record_kind", "run_id") and len(v) * 4 > _MAX_STR_FIELD_BYTES:
            enc = v if type(v) is str and v.isascii() else v.encode("utf-8")
            if len(enc) > _MAX_STR_FIELD_BYTES:
                oversized.append((k, enc if type(enc) is str else memoryview(enc)))
    if not oversized:
        turns.append({"turn_id": turn_id, "kind": kind, "payload": payload})
        return
    out = dict(payload)
    chunked_keys: list[str] = []
    for key, raw_utf8 in sorted(oversized):
        full_sha = _ascii_sha256(raw_utf8) if type(raw_utf8) is str else hashlib.sha256(raw_utf8).hexdigest()
        total_chunks = (len(raw_utf8) + _RAW_BLOB_CHUNK_BYTES - 1) // _RAW_BLOB_CHUNK_BYTES
        for idx in range(total_chunks):
            piece = raw_utf8[idx * _RAW_BLOB_CHUNK_BYTES : (idx + 1) * _RAW_BLOB_CHUNK_BYTES]
            if type(piece) is str:
                piece = piece.encode("ascii")
            turns.append({
                "turn_id": sanitize_turn_id(run_id, f"fld-{turn_id}-{key}-c{idx}"),
                "kind": "turn",
                "payload": {
                    "record_kind": "causal_field_chunk", "run_id": run_id,
                    "parent_turn_id": turn_id, "field_name": key,
                    "byte_size": len(raw_utf8), "full_sha256": full_sha,
                    "chunk_index": idx, "chunk_count": total_chunks,
                    "chunk_sha256": hashlib.sha256(piece).hexdigest(),
                    "data_b64": base64.b64encode(piece).decode("ascii"),
                },
            })
        out[key] = ""
        chunked_keys.append(key)
    out["chunked_fields"] = chunked_keys
    turns.append({"turn_id": turn_id, "kind": kind, "payload": out})


def _record_chunk(store: dict, key, idx: int, count: int, byte_size: int, full_sha: str,
                  piece: bytes, chunk_sha: str, label: str) -> None:
    if count < 1 or idx < 0 or idx >= count:
        raise ValueError(f"{label}_chunk_index_invalid:{key}")
    if hashlib.sha256(piece).hexdigest() != chunk_sha:
        raise ValueError(f"{label}_chunk_digest_mismatch:{key}:{idx}")
    entry = store.get(key)
    if entry is None:
        store[key] = (byte_size, count, full_sha, {idx: piece})
        return
    exp_size, exp_count, exp_sha, parts = entry
    if exp_size != byte_size or exp_count != count or exp_sha != full_sha or idx in parts:
        raise ValueError(f"{label}_chunk_conflict:{key}:{idx}")
    parts[idx] = piece


def _reassemble_chunks(store: dict, label: str) -> dict:
    assembled: dict = {}
    for key, (exp_size, exp_count, exp_sha, parts) in store.items():
        if len(parts) != exp_count:
            raise ValueError(f"{label}_incomplete:{key}")
        raw = b"".join(parts[i] for i in range(exp_count))
        if len(raw) != exp_size or hashlib.sha256(raw).hexdigest() != exp_sha:
            raise ValueError(f"{label}_digest_mismatch:{key}")
        assembled[key] = raw
    return assembled


def _restore_chunked_fields(turn_id: str, payload: dict, assembled_fields: dict) -> dict:
    chunked = payload.get("chunked_fields")
    if not chunked:
        return payload
    out = dict(payload)
    for field_name in chunked:
        raw = assembled_fields.get((turn_id, str(field_name)))
        if raw is None:
            raise ValueError(f"causal_field_incomplete:{turn_id}:{field_name}")
        out[str(field_name)] = raw.decode("utf-8")
    return out


def _native_state_map(value, *, decode: bool):
    """V0 admits canonical ASCII without floats. DEL has a different spelling in TBW1."""
    if os.environ.get("RECURSION_NATIVE", "").strip() == "0":
        return None
    try:
        from recursion_core.plugin_security import _native_dispatch as nd
    except ImportError:
        return None
    name = "jcs_parse_strict" if decode else "jcs_canonicalize"
    try:
        fn = nd.impl(name)
        if fn is nd._PURE[name]:
            return None
        if decode:
            return fn(value.encode("ascii"), profile=nd.V0)
        raw = fn(value, profile=nd.V0)
        return raw.decode("ascii") if b"\x7f" not in raw else None
    except ValueError:
        return None
    except nd.NativeDispatchError as exc:
        if not exc.code.startswith("E_JCS_"):
            raise
        return None


def _state_json(values: dict) -> str:
    if canonical_json is _CANONICAL_JSON and type(values) is dict and 128 <= len(values) <= 2048:
        text = _native_state_map(values, decode=False)
        if text is not None:
            return text
    return canonical_json(values)


def build_tbw1_turns(bundle: FlightBundle) -> list[dict]:
    """Serialize steps, ReadSet/WriteSet + provenance blobs, dir listings, and boundary metadata into TBW1."""
    turns: list[dict] = []
    for step in bundle.steps:
        _append_chunked_turn(turns, bundle.run_id, step.turn_id, "turn", step.to_turn_payload(bundle.run_id))
    all_blobs = dict(bundle.boundary.content_blobs)
    prov = bundle.evidence_provenance
    if prov is not None:
        for sha, raw in prov.known_blobs:
            all_blobs.setdefault(sha, raw)
    ordered = sorted(all_blobs)
    for sha in ordered:
        raw = all_blobs[sha]
        if len(raw) <= _RAW_BLOB_CHUNK_BYTES:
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
        else:
            total_chunks = (len(raw) + _RAW_BLOB_CHUNK_BYTES - 1) // _RAW_BLOB_CHUNK_BYTES
            source = memoryview(raw) if type(raw) is bytes else raw
            for idx in range(total_chunks):
                piece = source[idx * _RAW_BLOB_CHUNK_BYTES : (idx + 1) * _RAW_BLOB_CHUNK_BYTES]
                turns.append({
                    "turn_id": sanitize_turn_id(bundle.run_id, f"blob-{sha}-c{idx}"),
                    "kind": "turn",
                    "payload": {
                        "record_kind": "causal_blob_chunk",
                        "run_id": bundle.run_id,
                        "blob_sha256": sha,
                        "byte_size": len(raw),
                        "chunk_index": idx,
                        "chunk_count": total_chunks,
                        "chunk_sha256": hashlib.sha256(piece).hexdigest(),
                        "data_b64": base64.b64encode(piece).decode("ascii"),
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
        "hard_task": bool(bundle.hard_task),
        "pre_state_hash": b.pre_state_hash,
        "post_state_hash": b.post_state_hash,
        "boundary_pre_hash": b.boundary_pre_hash,
        "boundary_post_hash": b.boundary_post_hash,
        "pre_generation": b.pre_generation,
        "post_generation": b.post_generation,
        "total_workspace_files": b.total_workspace_files,
        "read_set": list(b.read_set),
        "write_set": list(b.write_set),
        "read_pre_json": _state_json(b.read_pre_values),
        "write_pre_json": _state_json(b.write_pre_values),
        "write_post_json": _state_json(b.write_post_values),
        "dir_listings_json": dl_json,
        "dir_listings_digest": hashlib.sha256(dl_json.encode("ascii")).hexdigest(),
        "ambient_json": canonical_json(bundle.ambient_boundary.to_dict(redact_env_secrets=False)),
        "ambient_digest": bundle.ambient_boundary.digest(),
        "assistant_claim": bundle.assistant_claim,
        "cot_trace": bundle.cot_trace,
        "blob_shas": ordered.copy() if prov is None else sorted(b.content_blobs),
        "step_count": len(bundle.steps),
    }
    if bundle.partial_workspace or prov is not None:
        boundary_record["partial_workspace"] = bool(bundle.partial_workspace)
        boundary_record["provenance_json"] = prov_json
        boundary_record["all_blob_shas"] = ordered
    _append_chunked_turn(turns, bundle.run_id, sanitize_turn_id(bundle.run_id, "boundary"), "effect", boundary_record)
    return turns


def _typed(payload: dict, key: str, kind: type):
    """Return ``payload[key]`` if it is exactly a ``kind``: ``int("7")`` and ``tuple("/a")`` would repair a bad record."""
    value = payload[key]
    if type(value) is not kind:
        raise ValueError(f"causal_field_invalid:{key}")
    return value


def _typed_names(payload: dict, key: str) -> list[str]:
    names = _typed(payload, key, list)
    if any(type(name) is not str for name in names):
        raise ValueError(f"causal_field_invalid:{key}")
    return names


def _typed_json(payload: dict, key: str) -> dict:
    text = _typed(payload, key, str)
    doc = None
    if (strict_json is _STRICT_JSON and 16384 <= len(text) <= 262144 and text.isascii()
            and key in ("read_pre_json", "write_pre_json", "write_post_json")):
        doc = _native_state_map(text, decode=True)
    if doc is None:
        doc = strict_json(text)
    if type(doc) is not dict:
        raise ValueError(f"causal_field_invalid:{key}")
    return doc


def _typed_state_map(payload: dict, key: str) -> dict[str, str | None]:
    doc = _typed_json(payload, key)
    if any(sha is not None and type(sha) is not str for sha in doc.values()):
        raise ValueError(f"causal_field_invalid:{key}")
    return doc


def _listing_entries(entries) -> tuple[tuple[str, str], ...]:
    if type(entries) is not list or any(
            type(e) is not list or len(e) != 2 or type(e[0]) is not str or type(e[1]) is not str for e in entries):
        raise ValueError("causal_field_invalid:dir_listings_json")
    return tuple((name, kind) for name, kind in entries)


def _decode_data(payload: dict) -> bytes:
    text = _typed(payload, "data_b64", str)
    if text.isascii() and base64.b64decode is _B64DECODE:
        return binascii.a2b_base64(text)
    return base64.b64decode(text.encode("ascii"))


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
    blob_chunks: dict = {}
    field_chunks: dict = {}
    boundary_turn_id: str | None = None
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
                    raw = _decode_data(payload)
                    sha = payload["blob_sha256"]
                    if hashlib.sha256(raw).hexdigest() != sha or len(raw) != _typed(payload, "byte_size", int):
                        raise ValueError(f"causal_blob_digest_mismatch:{sha}")
                    blobs[sha] = raw
                elif rkind == "causal_blob_chunk":
                    piece = _decode_data(payload)
                    _record_chunk(
                        blob_chunks, _typed(payload, "blob_sha256", str), _typed(payload, "chunk_index", int),
                        _typed(payload, "chunk_count", int), _typed(payload, "byte_size", int), payload["blob_sha256"],
                        piece, str(payload["chunk_sha256"]), "causal_blob",
                    )
                    del piece
                elif rkind == "causal_field_chunk":
                    piece = _decode_data(payload)
                    _record_chunk(
                        field_chunks, (_typed(payload, "parent_turn_id", str), _typed(payload, "field_name", str)),
                        _typed(payload, "chunk_index", int), _typed(payload, "chunk_count", int),
                        _typed(payload, "byte_size", int), str(payload["full_sha256"]),
                        piece, str(payload["chunk_sha256"]), "causal_field",
                    )
                    del piece
                elif rkind == "causal_boundary":
                    boundary_turn_id = turn_id
                    boundary_payload = payload
                elif "step_index" in payload and "tool" in payload:
                    raw_steps.append((turn_id, payload))
                del payload
        except sqlite3.Error as exc:
            raise TurnLogRefusal("not_a_turn_log") from exc
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")

    if boundary_payload is None:
        raise KeyError(f"no promoted causal boundary found in turnlog for run_id={run_id!r}")
    for sha, raw in _reassemble_chunks(blob_chunks, "causal_blob").items():
        if sha in blobs:
            raise ValueError(f"causal_blob_conflict:{sha}")
        blobs[sha] = raw
    del blob_chunks
    assembled_fields = _reassemble_chunks(field_chunks, "causal_field")
    del field_chunks
    boundary_payload = _restore_chunked_fields(boundary_turn_id or "", boundary_payload, assembled_fields)
    raw_steps = [(tid, _restore_chunked_fields(tid, p, assembled_fields)) for tid, p in raw_steps]
    del assembled_fields
    blob_shas = _typed_names(boundary_payload, "blob_shas")
    all_shas = _typed_names(boundary_payload, "all_blob_shas") if "all_blob_shas" in boundary_payload else blob_shas
    for required_sha in all_shas:
        if required_sha not in blobs:
            raise ValueError(f"missing_persisted_blob:{required_sha}")
    boundary_blobs = {sha: blobs[sha] for sha in blob_shas}
    prov_obj: EvidenceProvenance | None = None
    prov_json_raw = _typed({"provenance_json": "", **boundary_payload}, "provenance_json", str)
    if prov_json_raw:
        # The envelope loader's validator: shapes, names and kinds are checked as stored, never through str().
        # A run that read a known file may hold its content only in the boundary blobs.
        prov_obj = deserialize_provenance_envelope(strict_json(prov_json_raw), blobs, boundary_blobs).checked()
    amb_data = _typed_json(boundary_payload, "ambient_json")
    ambient = AmbientBoundary.create(
        permissions=amb_data.get("permissions", ()),
        feature_flags=amb_data.get("feature_flags", {}),
        env_boundary=amb_data.get("env_boundary", {}),
        target_constraints=amb_data.get("target_constraints", {}),
    )
    if ambient.digest() != boundary_payload["ambient_digest"]:
        raise ValueError("ambient_boundary_digest_mismatch")
    read_pre = _typed_state_map(boundary_payload, "read_pre_json")
    write_pre = _typed_state_map(boundary_payload, "write_pre_json")
    write_post = _typed_state_map(boundary_payload, "write_post_json")
    listed = {"dir_listings_json": "{}", **boundary_payload}
    dl_json_raw = _typed(listed, "dir_listings_json", str)
    if boundary_payload.get("dir_listings_digest"):
        if hashlib.sha256(dl_json_raw.encode("ascii")).hexdigest() != boundary_payload["dir_listings_digest"]:
            raise ValueError("dir_listings_digest_mismatch")
    raw_dl = _typed_json(listed, "dir_listings_json")
    dir_listings = tuple((d, _listing_entries(ents)) for d, ents in sorted(raw_dl.items()))
    pre_map, post_map = {**read_pre, **write_pre}, {**read_pre, **write_post}
    pre_calc = compute_touched_tree_digest(pre_map, blobs, provenance=prov_obj)
    if pre_calc != boundary_payload["boundary_pre_hash"]:
        if prov_obj is None or compute_touched_tree_digest(pre_map, blobs) != boundary_payload["boundary_pre_hash"]:
            raise ValueError("boundary_pre_hash_mismatch")
    post_calc = pre_calc if post_map == pre_map else compute_touched_tree_digest(post_map, blobs, provenance=prov_obj)
    if post_calc != boundary_payload["boundary_post_hash"]:
        if prov_obj is None or compute_touched_tree_digest(post_map, blobs) != boundary_payload["boundary_post_hash"]:
            raise ValueError("boundary_post_hash_mismatch")
    steps: list[ToolStep] = []
    for turn_id, p in sorted(raw_steps, key=lambda pair: _typed(pair[1], "step_index", int)):
        for key in ("tool", "path", "output", "span_id", "parent_span_id", "pre_sha256", "post_sha256"):
            _typed(p, key, str)
        step = ToolStep(
            step_index=p["step_index"],
            turn_id=turn_id,
            tool=p["tool"],
            path=p["path"] or None,
            args=_typed_json(p, "args_json"),
            output=p["output"],
            exit_code=_typed(p, "exit_code", int),
            span_id=p["span_id"],
            parent_span_id=p["parent_span_id"] or None,
            pre_blob_sha256=p["pre_sha256"] or None,
            post_blob_sha256=p["post_sha256"] or None,
        )
        if p.get("output_sha256") and step.output_digest != p["output_sha256"]:
            raise ValueError(f"step_output_digest_mismatch:{step.step_index}")
        steps.append(step)
    if len(steps) != _typed(boundary_payload, "step_count", int):
        raise ValueError(f"step_count_mismatch:{len(steps)}!={boundary_payload['step_count']}")
    boundary = BoundarySnapshot(
        pre_state_hash=boundary_payload["pre_state_hash"],
        post_state_hash=boundary_payload["post_state_hash"],
        boundary_pre_hash=boundary_payload["boundary_pre_hash"],
        boundary_post_hash=boundary_payload["boundary_post_hash"],
        pre_generation=_typed(boundary_payload, "pre_generation", int),
        post_generation=_typed(boundary_payload, "post_generation", int),
        total_workspace_files=_typed(boundary_payload, "total_workspace_files", int),
        read_set=tuple(_typed_names(boundary_payload, "read_set")),
        write_set=tuple(_typed_names(boundary_payload, "write_set")),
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
        hard_task=_typed(boundary_payload, "hard_task", bool),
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
