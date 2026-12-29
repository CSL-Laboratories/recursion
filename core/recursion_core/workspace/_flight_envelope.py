"""HMAC-authenticated envelope codec for flight bundles.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import stat
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from recursion_core.workspace import _persistence as persist
from recursion_core.workspace._flight_schema import (
    FLIGHT_ENVELOPE_SCHEMA,
    _FILE_ATTRIBUTE_REPARSE_POINT,
    _HEX64_RE,
    _VALID_OUTCOMES,
    _is_link_or_reparse,
    _parse_rubric,
    _redact_ambient,
    _valid_utf8_str,
    validate_bundle_id,
)
from recursion_core.workspace._flight_workspace_capture import (
    deserialize_provenance_envelope,
    serialize_provenance_envelope,
)
from recursion_core.workspace._types import (
    BUNDLE_SCHEMA,
    AmbientBoundary,
    BoundarySnapshot,
    FlightBundle,
    ToolStep,
    canonical_json,
)

__all__ = [
    "_compute_envelope_hmac",
    "_deserialize_bundle_envelope",
    "_dir_stat_sig",
    "_notify_evicted",
    "_parse_hmac_hex",
    "_parse_seq_marker",
    "_read_regular_file_bounded_stat",
    "_same_bundle_path",
    "_serialize_bundle_envelope",
    "_stat_identity",
    "_stat_is_link_or_reparse",
    "_summary_stat_sig",
    "_valid_bundle_name",
]

_READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NOINHERIT", 0)
)


def _open_readonly_retry(path: Path, flags: int) -> int:
    if os.name == "nt":
        for attempt in range(4):
            try:
                return os.open(os.fspath(path), flags)
            except PermissionError:
                time.sleep(0.002 * (attempt + 1))
    return os.open(os.fspath(path), flags)


def _read_regular_file_bounded_stat(
    path: Path,
    max_bytes: int,
    *,
    _lstat_checked: bool = False,
) -> tuple[bytes, tuple[int, int, int, int, int]]:
    if not _lstat_checked and _is_link_or_reparse(path):
        raise ValueError("symlink_refused")
    fd = _open_readonly_retry(path, _READ_FLAGS)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not_regular_file")
        if info.st_size > max_bytes:
            raise ValueError("bundle_file_too_large")
        chunks, total = [], 0
        while chunk := os.read(fd, 65536):
            if (total := total + len(chunk)) > max_bytes:
                raise ValueError("bundle_file_too_large")
            chunks.append(chunk)
        return b"".join(chunks), _stat_identity(info)
    finally:
        os.close(fd)


def _parse_hmac_hex(raw: bytes) -> bytes | None:
    try:
        return bytes.fromhex(h) if _HEX64_RE.fullmatch(h := raw.strip().decode("ascii")) else None
    except (ValueError, UnicodeDecodeError):
        return None


def _parse_seq_marker(name: str) -> tuple[int, str]:
    if not name.startswith(".seq."):
        return 0, ""
    parts = name[5:].split(".")
    raw = parts[0]
    if len(parts) > 2 or not (1 <= len(raw) <= 18 and raw.isascii() and raw.isdigit() and raw[0] != "0"):
        return 0, ""
    if len(parts) == 2:
        fp = parts[1]
        return (int(raw), fp) if (len(fp) == 16 and all(c in "0123456789abcdef" for c in fp)) else (0, "")
    return int(raw), ""


def _valid_bundle_name(name: str) -> str | None:
    if not name.endswith(".json") or name.startswith("."):
        return None
    valid, err = validate_bundle_id(name[:-5])
    return valid if err is None else None


def _stat_is_link_or_reparse(info: os.stat_result) -> bool:
    return (
        stat.S_ISLNK(info.st_mode)
        or bool(getattr(info, "st_reparse_tag", 0))
        or bool(getattr(info, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
    )


def _stat_identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        0 if os.name == "nt" else getattr(info, "st_ctime_ns", 0),
    )


def _summary_stat_sig(info: os.stat_result) -> tuple[int, int, int, int, int]:
    is_nt = os.name == "nt"
    return (
        0 if is_nt else info.st_dev,
        0 if is_nt else info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        getattr(info, "st_ctime_ns", 0),
    )


def _dir_stat_sig(folder: Path | None) -> tuple[int, int, int, int] | None:
    if folder is None:
        return None
    try:
        info = os.lstat(folder)
    except OSError:
        return None
    return (info.st_dev, info.st_ino, info.st_mtime_ns, getattr(info, "st_ctime_ns", 0))


def _same_bundle_path(
    path_a: Path,
    info_a: os.stat_result | None,
    path_b: Path | None,
    info_b: os.stat_result | None,
) -> bool:
    if path_b is None:
        return False
    if os.path.normcase(os.fspath(path_a)) == os.path.normcase(os.fspath(path_b)):
        return True
    return bool(
        info_a is not None
        and info_b is not None
        and info_a.st_ino != 0
        and info_b.st_ino != 0
        and os.path.samestat(info_a, info_b)
    )


def _notify_evicted(on_evict, evicted_ids: list[str]) -> None:
    if not callable(on_evict) or not evicted_ids:
        return
    first_exc: BaseException | None = None
    for old_id in evicted_ids:
        try:
            on_evict(old_id)
        except BaseException as exc:
            if first_exc is None:
                first_exc = exc
    if first_exc is not None:
        raise first_exc


def _compute_envelope_hmac(hmac_key: bytes, body: Mapping[str, Any]) -> str:
    return hmac.new(hmac_key, canonical_json(body).encode("ascii"), hashlib.sha256).hexdigest()


def _serialize_bundle_envelope(
    bundle_id: str,
    bundle: FlightBundle,
    *,
    hmac_key: bytes,
    source: str,
    recorded_seq: int,
    recorded_at: float,
    promoted: bool,
    promotion_reason: str,
    rubric_dict: dict[str, Any] | None = None,
) -> bytes:
    zdr = persist.export_zdr_bundle(bundle, redact_env_secrets=True)
    redacted_amb = _redact_ambient(bundle.ambient_boundary)
    redacted_digest = redacted_amb.digest()
    zdr["ambient_boundary"], zdr["ambient_digest"] = (
        redacted_amb.to_dict(redact_env_secrets=True),
        redacted_digest,
    )
    # Split body around "envelope_hmac" in ASCII sort order so JSON encodes once instead of twice.
    head_json = canonical_json({
        "assistant_claim": bundle.assistant_claim,
        "bundle": zdr,
        "bundle_id": bundle_id,
        "cot_trace": bundle.cot_trace,
    })
    tail: dict[str, Any] = {
        "envelope_schema": FLIGHT_ENVELOPE_SCHEMA,
        "promoted": bool(promoted),
        "promotion_reason": str(promotion_reason),
        "recorded_at": round(float(recorded_at), 6),
        "recorded_seq": int(recorded_seq),
        "rubric": rubric_dict,
        "source": source,
        "zdr_ambient_digest": redacted_digest,
    }
    if (prov_doc := serialize_provenance_envelope(bundle.evidence_provenance, bundle.boundary.content_blobs)) is not None:
        tail["evidence_provenance"] = prov_doc
    tail_json = canonical_json(tail)
    mac = hmac.new(hmac_key, (head_json[:-1] + "," + tail_json[1:]).encode("ascii"), hashlib.sha256).hexdigest()
    return (head_json[:-1] + f',"envelope_hmac":"{mac}",' + tail_json[1:] + "\n").encode("ascii")


def _deserialize_bundle_envelope(
    expected_bundle_id: str,
    raw_bytes: bytes,
    *,
    hmac_key: bytes | None,
) -> tuple[FlightBundle, dict[str, Any] | None, dict[str, Any]]:
    def _need(cond: bool, msg: str) -> None:
        if not cond:
            raise ValueError(msg)

    try:
        doc = json.loads(raw_bytes.decode("ascii"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"bundle_json_invalid:{type(exc).__name__}") from None
    try:
        _need(isinstance(doc, dict) and doc.get("envelope_schema") == FLIGHT_ENVELOPE_SCHEMA, "envelope_schema_mismatch")
        _need(hmac_key is not None, "envelope_hmac_key_missing")
        _need(type(stored_mac := doc.get("envelope_hmac")) is str and bool(_HEX64_RE.fullmatch(stored_mac)), "envelope_hmac_missing")
        body = {k: v for k, v in doc.items() if k != "envelope_hmac"}
        _need(hmac.compare_digest(_compute_envelope_hmac(hmac_key, body), stored_mac), "envelope_hmac_mismatch")
        _need(doc.get("bundle_id") == expected_bundle_id, "bundle_id_mismatch")
        _need(isinstance(zdr := doc.get("bundle"), dict) and zdr.get("schema") == BUNDLE_SCHEMA, "bundle_schema_mismatch")
        _need((outcome := zdr.get("outcome")) in _VALID_OUTCOMES, "bundle_outcome_invalid")
        _need(_valid_utf8_str(run_id := zdr.get("run_id"), allow_empty=False, max_bytes=128), "bundle_run_id_invalid")
        _need(isinstance(amb_raw := zdr.get("ambient_boundary"), dict), "ambient_boundary_invalid")
        ambient = AmbientBoundary.create(
            permissions=amb_raw.get("permissions", ()),
            feature_flags=amb_raw.get("feature_flags", {}),
            env_boundary=amb_raw.get("env_boundary", {}),
            target_constraints=amb_raw.get("target_constraints", {}),
        )
        _need(doc.get("zdr_ambient_digest") == ambient.digest(), "ambient_digest_mismatch")
        _need(isinstance(braw := zdr.get("boundary"), dict), "boundary_invalid")
        _need(isinstance(raw_blobs := braw.get("blobs_b64"), dict), "blobs_invalid")
        content_blobs: dict[str, bytes] = {}
        for sha, b64_text in raw_blobs.items():
            _need(type(sha) is str and type(b64_text) is str, "blob_entry_invalid")
            try:
                blob_data = base64.b64decode(b64_text.encode("ascii"), validate=True)
            except (ValueError, UnicodeEncodeError):
                raise ValueError(f"blob_b64_invalid:{sha}") from None
            _need(hashlib.sha256(blob_data).hexdigest() == sha, f"blob_digest_mismatch:{sha}")
            content_blobs[sha] = blob_data
        read_pre, write_pre, write_post = braw.get("read_pre_values"), braw.get("write_pre_values"), braw.get("write_post_values")
        _need(isinstance(read_pre, dict) and isinstance(write_pre, dict) and isinstance(write_post, dict), "boundary_maps_invalid")
        _need(isinstance(raw_dl := braw.get("dir_listings", {}), dict), "dir_listings_invalid")
        dl_items = []
        for d, ents in sorted(raw_dl.items()):
            _need(type(d) is str and isinstance(ents, list) and not any(not isinstance(p, list) or len(p) != 2 for p in ents), "dir_listings_invalid")
            dl_items.append((d, tuple((str(p[0]), str(p[1])) for p in ents)))
        dir_listings = tuple(dl_items)
        prov_obj = deserialize_provenance_envelope(raw_prov, content_blobs) if (raw_prov := doc.get("evidence_provenance")) is not None else None
        all_blobs = {**dict(prov_obj.known_blobs), **content_blobs} if prov_obj is not None else content_blobs
        pre_map, post_map = {**read_pre, **write_pre}, {**read_pre, **write_post}
        pre_prov = persist.compute_touched_tree_digest(pre_map, all_blobs, dir_listings, provenance=prov_obj) if prov_obj is not None else None
        pre_plain = persist.compute_touched_tree_digest(pre_map, all_blobs, dir_listings)
        pre_hash, post_hash = braw.get("boundary_pre_hash"), braw.get("boundary_post_hash")
        cand = ((prov_obj, pre_prov), (None, pre_plain)) if prov_obj is not None else ((None, pre_plain),)
        _need(type(pre_hash) is str and any(h == pre_hash for _, h in cand), "boundary_pre_hash_mismatch")
        _need(type(post_hash) is str and any(
            (pre_hash if post_map == pre_map else
             persist.compute_touched_tree_digest(post_map, all_blobs, dir_listings, provenance=m)) == post_hash
            for m, h in cand if h == pre_hash), "boundary_post_hash_mismatch")
        boundary_blobs = dict(content_blobs)
        if prov_obj is not None:
            boundary_blobs.update({
                s: all_blobs[s] for s in (*read_pre.values(), *write_pre.values(), *write_post.values())
                if s is not None and s not in boundary_blobs and s in all_blobs
            })
        _need(isinstance(raw_steps := zdr.get("steps"), list), "steps_invalid")
        steps: list[ToolStep] = []
        for s in raw_steps:
            _need(isinstance(s, dict), "step_invalid")
            _need(type(expected_out_digest := s.get("output_digest")) is str and bool(_HEX64_RE.fullmatch(expected_out_digest)), "step_output_digest_missing")
            _need(isinstance(step_args := ({} if s.get("args") is None else s.get("args")), dict), "step_args_invalid")
            step = ToolStep(
                step_index=int(s["step_index"]), turn_id=str(s["turn_id"]), tool=str(s["tool"]),
                path=s.get("path"), args=dict(step_args), output=str(s.get("output", "")),
                exit_code=int(s.get("exit_code", 0)), span_id=str(s.get("span_id", "span-root")),
                parent_span_id=s.get("parent_span_id"), pre_blob_sha256=s.get("pre_blob_sha256"),
                post_blob_sha256=s.get("post_blob_sha256"),
            )
            _need(step.output_digest == expected_out_digest, f"step_output_digest_mismatch:{step.step_index}")
            steps.append(step)
        read_set_raw, write_set_raw = braw.get("read_set", ()), braw.get("write_set", ())
        _need(isinstance(read_set_raw, list) and isinstance(write_set_raw, list), "touched_sets_invalid")
        boundary = BoundarySnapshot(
            pre_state_hash=str(braw["pre_state_hash"]), post_state_hash=str(braw["post_state_hash"]),
            boundary_pre_hash=str(braw["boundary_pre_hash"]), boundary_post_hash=str(braw["boundary_post_hash"]),
            pre_generation=int(braw["pre_generation"]), post_generation=int(braw["post_generation"]),
            total_workspace_files=int(braw["total_workspace_files"]),
            read_set=tuple(str(p) for p in read_set_raw), write_set=tuple(str(p) for p in write_set_raw),
            read_pre_values=dict(read_pre), write_pre_values=dict(write_pre),
            write_post_values=dict(write_post), content_blobs=boundary_blobs, dir_listings=dir_listings,
        )
        _need(isinstance(persisted_raw := zdr.get("persisted_turn_seqs", ()), list), "persisted_turn_seqs_invalid")
        bundle = FlightBundle(
            schema=BUNDLE_SCHEMA, run_id=run_id, outcome=outcome, hard_task=bool(zdr.get("hard_task", False)),
            ambient_boundary=ambient, boundary=boundary, steps=tuple(steps),
            assistant_claim=str(doc.get("assistant_claim", "")), cot_trace=str(doc.get("cot_trace", "")),
            t0_mount=None, t0_head=None, post_head=None,
            persisted_turn_seqs=tuple(int(x) for x in persisted_raw),
            partial_workspace=True, evidence_provenance=prov_obj,
        )
        _need((rubric_raw := doc.get("rubric")) is None or _parse_rubric(rubric_raw)[1] is None, "stored_rubric_invalid")
        return bundle, rubric_raw, {
            "bundle_id": expected_bundle_id, "source": str(doc.get("source", "unknown")),
            "recorded_seq": int(doc.get("recorded_seq", 0)), "recorded_at": float(doc.get("recorded_at", 0.0)),
            "promoted": bool(doc.get("promoted", False)), "promotion_reason": str(doc.get("promotion_reason", "")),
            "size_bytes": len(raw_bytes),
        }
    except ValueError:
        raise
    except (KeyError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
        raise ValueError(f"bundle_malformed:{type(exc).__name__}") from None
