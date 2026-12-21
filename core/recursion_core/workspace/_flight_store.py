"""HMAC-authenticated envelope codec and bounded SSD ring store for ``<state_dir>/flight/``.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import hmac
import json
import os
import secrets
import stat
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from recursion_core.workspace import _persistence as persist
from recursion_core.workspace._flight_workspace_capture import (
    deserialize_provenance_envelope, serialize_provenance_envelope,
)
from recursion_core.workspace._flight_schema import (
    BUNDLES_SUBDIR, DEFAULT_FLIGHT_BUDGET_BYTES, FLIGHT_ENVELOPE_SCHEMA, FLIGHT_SUBDIR,
    HMAC_KEY_FILENAME, MAX_BUNDLE_FILE_BYTES, MAX_FLIGHT_BUDGET_BYTES, MIN_FLIGHT_BUDGET_BYTES,
    _FILE_ATTRIBUTE_REPARSE_POINT, _HEX64_RE, _VALID_OUTCOMES, _is_link_or_reparse,
    _parse_rubric, _redact_ambient, _valid_utf8_str, validate_bundle_id,
)
from recursion_core.workspace._types import (
    BUNDLE_SCHEMA, AmbientBoundary, BoundarySnapshot, FlightBundle, ToolStep, canonical_json,
)

__all__ = [
    "FlightBundleStore", "_compute_envelope_hmac", "_deserialize_bundle_envelope",
    "_read_regular_file_bounded", "_serialize_bundle_envelope",
]

def _compute_envelope_hmac(hmac_key: bytes, body: Mapping[str, Any]) -> str:
    return hmac.new(hmac_key, canonical_json(body).encode("ascii"), hashlib.sha256).hexdigest()


def _serialize_bundle_envelope(
    bundle_id: str, bundle: FlightBundle, *, hmac_key: bytes, source: str, recorded_seq: int,
    recorded_at: float, promoted: bool, promotion_reason: str, rubric_dict: dict[str, Any] | None = None,
) -> bytes:
    zdr = persist.export_zdr_bundle(bundle, redact_env_secrets=True)
    redacted_amb = _redact_ambient(bundle.ambient_boundary)
    redacted_digest = redacted_amb.digest()
    zdr["ambient_boundary"] = redacted_amb.to_dict(redact_env_secrets=True)
    zdr["ambient_digest"] = redacted_digest
    # Split body around "envelope_hmac" in ASCII sort order so JSON encodes once instead of twice.
    prefix_json = canonical_json({
        "assistant_claim": bundle.assistant_claim, "bundle": zdr,
        "bundle_id": bundle_id, "cot_trace": bundle.cot_trace,
    })
    suffix: dict[str, Any] = {
        "envelope_schema": FLIGHT_ENVELOPE_SCHEMA, "promoted": bool(promoted),
        "promotion_reason": str(promotion_reason), "recorded_at": round(float(recorded_at), 6),
        "recorded_seq": int(recorded_seq), "rubric": rubric_dict, "source": source,
        "zdr_ambient_digest": redacted_digest,
    }
    prov_doc = serialize_provenance_envelope(bundle.evidence_provenance, bundle.boundary.content_blobs)
    if prov_doc is not None:
        suffix["evidence_provenance"] = prov_doc
    suffix_json = canonical_json(suffix)
    body_bytes = (prefix_json[:-1] + "," + suffix_json[1:]).encode("ascii")
    mac = hmac.new(hmac_key, body_bytes, hashlib.sha256).hexdigest()
    return (prefix_json[:-1] + f',"envelope_hmac":"{mac}",' + suffix_json[1:] + "\n").encode("ascii")


def _deserialize_bundle_envelope(
    expected_bundle_id: str, raw_bytes: bytes, *, hmac_key: bytes | None,
) -> tuple[FlightBundle, dict[str, Any] | None, dict[str, Any]]:
    try:
        doc = json.loads(raw_bytes.decode("ascii"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"bundle_json_invalid:{type(exc).__name__}") from None
    try:
        if not isinstance(doc, dict) or doc.get("envelope_schema") != FLIGHT_ENVELOPE_SCHEMA:
            raise ValueError("envelope_schema_mismatch")
        if hmac_key is None:
            raise ValueError("envelope_hmac_key_missing")
        stored_mac = doc.get("envelope_hmac")
        if type(stored_mac) is not str or not _HEX64_RE.fullmatch(stored_mac):
            raise ValueError("envelope_hmac_missing")
        body = {k: v for k, v in doc.items() if k != "envelope_hmac"}
        if not hmac.compare_digest(_compute_envelope_hmac(hmac_key, body), stored_mac):
            raise ValueError("envelope_hmac_mismatch")
        if doc.get("bundle_id") != expected_bundle_id:
            raise ValueError("bundle_id_mismatch")
        zdr = doc.get("bundle")
        if not isinstance(zdr, dict) or zdr.get("schema") != BUNDLE_SCHEMA:
            raise ValueError("bundle_schema_mismatch")
        outcome = zdr.get("outcome")
        if outcome not in _VALID_OUTCOMES:
            raise ValueError("bundle_outcome_invalid")
        run_id = zdr.get("run_id")
        if not _valid_utf8_str(run_id, allow_empty=False, max_bytes=128):
            raise ValueError("bundle_run_id_invalid")
        amb_raw = zdr.get("ambient_boundary")
        if not isinstance(amb_raw, dict):
            raise ValueError("ambient_boundary_invalid")
        ambient = AmbientBoundary.create(
            permissions=amb_raw.get("permissions", ()), feature_flags=amb_raw.get("feature_flags", {}),
            env_boundary=amb_raw.get("env_boundary", {}), target_constraints=amb_raw.get("target_constraints", {}),
        )
        if doc.get("zdr_ambient_digest") != ambient.digest():
            raise ValueError("ambient_digest_mismatch")
        braw = zdr.get("boundary")
        if not isinstance(braw, dict):
            raise ValueError("boundary_invalid")
        raw_blobs = braw.get("blobs_b64")
        if not isinstance(raw_blobs, dict):
            raise ValueError("blobs_invalid")
        content_blobs: dict[str, bytes] = {}
        for sha, b64_text in raw_blobs.items():
            if type(sha) is not str or type(b64_text) is not str:
                raise ValueError("blob_entry_invalid")
            try:
                blob_data = base64.b64decode(b64_text.encode("ascii"), validate=True)
            except (ValueError, UnicodeEncodeError):
                raise ValueError(f"blob_b64_invalid:{sha}") from None
            if hashlib.sha256(blob_data).hexdigest() != sha:
                raise ValueError(f"blob_digest_mismatch:{sha}")
            content_blobs[sha] = blob_data
        read_pre, write_pre, write_post = braw.get("read_pre_values"), braw.get("write_pre_values"), braw.get("write_post_values")
        if not (isinstance(read_pre, dict) and isinstance(write_pre, dict) and isinstance(write_post, dict)):
            raise ValueError("boundary_maps_invalid")
        raw_dl = braw.get("dir_listings", {})
        if not isinstance(raw_dl, dict):
            raise ValueError("dir_listings_invalid")
        dl_items: list[tuple[str, tuple[tuple[str, str], ...]]] = []
        for d, ents in sorted(raw_dl.items()):
            if type(d) is not str or not isinstance(ents, list):
                raise ValueError("dir_listings_invalid")
            pairs: list[tuple[str, str]] = []
            for pair in ents:
                if not isinstance(pair, list) or len(pair) != 2:
                    raise ValueError("dir_listings_invalid")
                pairs.append((str(pair[0]), str(pair[1])))
            dl_items.append((d, tuple(pairs)))
        dir_listings = tuple(dl_items)
        pre_map, post_map = {**read_pre, **write_pre}, {**read_pre, **write_post}
        pre_calc = persist.compute_touched_tree_digest(pre_map, content_blobs, dir_listings)
        if pre_calc != braw.get("boundary_pre_hash"):
            raise ValueError("boundary_pre_hash_mismatch")
        post_calc = pre_calc if post_map == pre_map else persist.compute_touched_tree_digest(post_map, content_blobs, dir_listings)
        if post_calc != braw.get("boundary_post_hash"):
            raise ValueError("boundary_post_hash_mismatch")
        raw_steps = zdr.get("steps")
        if not isinstance(raw_steps, list):
            raise ValueError("steps_invalid")
        steps: list[ToolStep] = []
        for s in raw_steps:
            if not isinstance(s, dict):
                raise ValueError("step_invalid")
            expected_out_digest = s.get("output_digest")
            if type(expected_out_digest) is not str or not _HEX64_RE.fullmatch(expected_out_digest):
                raise ValueError("step_output_digest_missing")
            step_args = s.get("args")
            if step_args is None:
                step_args = {}
            elif not isinstance(step_args, dict):
                raise ValueError("step_args_invalid")
            step = ToolStep(
                step_index=int(s["step_index"]), turn_id=str(s["turn_id"]), tool=str(s["tool"]),
                path=s.get("path"), args=dict(step_args), output=str(s.get("output", "")),
                exit_code=int(s.get("exit_code", 0)), span_id=str(s.get("span_id", "span-root")),
                parent_span_id=s.get("parent_span_id"), pre_blob_sha256=s.get("pre_blob_sha256"),
                post_blob_sha256=s.get("post_blob_sha256"),
            )
            if step.output_digest != expected_out_digest:
                raise ValueError(f"step_output_digest_mismatch:{step.step_index}")
            steps.append(step)
        read_set_raw, write_set_raw = braw.get("read_set", ()), braw.get("write_set", ())
        if not isinstance(read_set_raw, list) or not isinstance(write_set_raw, list):
            raise ValueError("touched_sets_invalid")
        boundary = BoundarySnapshot(
            pre_state_hash=str(braw["pre_state_hash"]), post_state_hash=str(braw["post_state_hash"]),
            boundary_pre_hash=str(braw["boundary_pre_hash"]), boundary_post_hash=str(braw["boundary_post_hash"]),
            pre_generation=int(braw["pre_generation"]), post_generation=int(braw["post_generation"]),
            total_workspace_files=int(braw["total_workspace_files"]),
            read_set=tuple(str(p) for p in read_set_raw), write_set=tuple(str(p) for p in write_set_raw),
            read_pre_values=dict(read_pre), write_pre_values=dict(write_pre),
            write_post_values=dict(write_post), content_blobs=content_blobs, dir_listings=dir_listings,
        )
        persisted_raw = zdr.get("persisted_turn_seqs", ())
        if not isinstance(persisted_raw, list):
            raise ValueError("persisted_turn_seqs_invalid")
        raw_prov = doc.get("evidence_provenance")
        prov_obj = deserialize_provenance_envelope(raw_prov, content_blobs) if raw_prov is not None else None
        bundle = FlightBundle(
            schema=BUNDLE_SCHEMA, run_id=run_id, outcome=outcome, hard_task=bool(zdr.get("hard_task", False)),
            ambient_boundary=ambient, boundary=boundary, steps=tuple(steps),
            assistant_claim=str(doc.get("assistant_claim", "")), cot_trace=str(doc.get("cot_trace", "")),
            t0_mount=None, t0_head=None, post_head=None,
            persisted_turn_seqs=tuple(int(x) for x in persisted_raw),
            partial_workspace=True, evidence_provenance=prov_obj,
        )
        rubric_raw = doc.get("rubric")
        if rubric_raw is not None:
            _parsed_r, err = _parse_rubric(rubric_raw)
            if err is not None:
                raise ValueError("stored_rubric_invalid")
        meta = {
            "bundle_id": expected_bundle_id, "source": str(doc.get("source", "unknown")),
            "recorded_seq": int(doc.get("recorded_seq", 0)), "recorded_at": float(doc.get("recorded_at", 0.0)),
            "promoted": bool(doc.get("promoted", False)), "promotion_reason": str(doc.get("promotion_reason", "")),
            "size_bytes": len(raw_bytes),
        }
        return bundle, rubric_raw, meta
    except ValueError:
        raise
    except (KeyError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
        raise ValueError(f"bundle_malformed:{type(exc).__name__}") from None


def _read_regular_file_bounded(path: Path, max_bytes: int) -> bytes:
    """Open ``path`` without following symlinks and read up to ``max_bytes``."""
    flags = (
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    )
    if _is_link_or_reparse(path):
        raise ValueError("symlink_refused")
    fd = os.open(os.fspath(path), flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("not_regular_file")
        if info.st_size > max_bytes:
            raise ValueError("bundle_file_too_large")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("bundle_file_too_large")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


class FlightBundleStore:
    """Bounded, symlink-safe, HMAC-authenticated ring store for ``<state_dir>/flight/``.

    Trust boundary note: ``.flight_hmac.key`` is stored ``0600`` under ``<state_dir>/flight/``
    (never exposed via workspace capture) to detect accidental corruption or tampering by
    processes that cannot read ``flight/``. Processes with full local read+write access inside
    ``<state_dir>/flight/`` share the daemon's local host trust boundary.
    """

    def __init__(self, state_dir: Path | None, *, budget_bytes: int = DEFAULT_FLIGHT_BUDGET_BYTES) -> None:
        if type(budget_bytes) is not int or not (MIN_FLIGHT_BUDGET_BYTES <= budget_bytes <= MAX_FLIGHT_BUDGET_BYTES):
            raise ValueError(f"budget_bytes must be an int in [{MIN_FLIGHT_BUDGET_BYTES}, {MAX_FLIGHT_BUDGET_BYTES}]")
        self._state_dir = state_dir
        self._budget_bytes = budget_bytes
        self._flight_dir = (state_dir / FLIGHT_SUBDIR) if state_dir is not None else None
        self._bundles_dir = (self._flight_dir / BUNDLES_SUBDIR) if self._flight_dir is not None else None
        self._key_path = (self._flight_dir / HMAC_KEY_FILENAME) if self._flight_dir is not None else None
        self._hmac_key: bytes | None = None if self._flight_dir is not None else secrets.token_bytes(32)
        self._evicted_count = 0
        self._seq_counter = 0
        # bundle_id -> (recorded_seq, mtime_ns, size_bytes)
        self._index: dict[str, tuple[int, int, int]] = {}
        self._tracked_bytes: int | None = None
        self._flight_meta_bytes: int | None = None
        self._verified_dirs: dict[Path, tuple[int, int, int]] = {}
        self._dir_sigs: dict[Path, tuple[int, int, int, int, int, int]] = {}
        self._external_activity: bool = False
        self._indexed = False
        self._swept_temps = False

    @property
    def budget_bytes(self) -> int: return self._budget_bytes
    @property
    def flight_dir(self) -> Path | None: return self._flight_dir
    @property
    def bundles_dir(self) -> Path | None: return self._bundles_dir
    @property
    def evicted_count(self) -> int: return self._evicted_count

    def next_seq(self) -> int:
        if not self._indexed:
            self.seed_from_disk()
        self._seq_counter += 1
        return self._seq_counter

    def invalidate_tracked_bytes(self) -> None:
        self._tracked_bytes = None
        self._flight_meta_bytes = None

    @staticmethod
    def _dir_content_sig(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
        return (info.st_dev, info.st_ino, info.st_mode, info.st_mtime_ns, info.st_ctime_ns, info.st_size)

    def _refresh_dir_sig(self, folder: Path | None) -> None:
        if folder is None:
            return
        try:
            info = os.lstat(folder)
        except OSError:
            self._dir_sigs.pop(folder, None)
            self._tracked_bytes = None
            return
        self._dir_sigs[folder] = self._dir_content_sig(info)

    def _record_dir_stat(self, folder: Path, info: os.stat_result) -> None:
        sig = (info.st_dev, info.st_ino, info.st_mode)
        prev = self._verified_dirs.get(folder)
        if prev != sig:
            self._verified_dirs[folder] = sig
            if prev is not None:
                self._tracked_bytes = None
        if folder == self._flight_dir or folder == self._bundles_dir:
            csig = self._dir_content_sig(info)
            prev_c = self._dir_sigs.get(folder)
            if prev_c is not None and prev_c != csig:
                self._tracked_bytes = None
                self._external_activity = True
            self._dir_sigs[folder] = csig

    def _drop_dir_stat(self, folder: Path) -> None:
        self._verified_dirs.pop(folder, None)
        self._dir_sigs.pop(folder, None)
        self._tracked_bytes = None

    def _check_dir_not_link(self, folder: Path) -> bool:
        try:
            info = os.lstat(folder)
        except FileNotFoundError:
            self._drop_dir_stat(folder)
            return False
        if self._stat_is_link_or_reparse(info):
            self._drop_dir_stat(folder)
            raise PermissionError(f"refused symlink at {folder}")
        if not stat.S_ISDIR(info.st_mode):
            self._drop_dir_stat(folder)
            raise NotADirectoryError(f"expected directory at {folder}")
        self._record_dir_stat(folder, info)
        return True

    def _sweep_stale_temps(self, folder: Path) -> None:
        try:
            with os.scandir(folder) as it:
                for entry in it:
                    name = entry.name
                    if not (name.startswith(".") and name.endswith(".tmp")):
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if not self._stat_is_link_or_reparse(info) and stat.S_ISREG(info.st_mode):
                            os.unlink(entry.path)
                    except OSError:
                        continue
        except OSError:
            return

    def _is_valid_dir(self, folder: Path | None) -> bool:
        if folder is None:
            return False
        try:
            info = os.lstat(folder)
        except OSError:
            self._drop_dir_stat(folder)
            return False
        if self._stat_is_link_or_reparse(info) or not stat.S_ISDIR(info.st_mode):
            self._drop_dir_stat(folder)
            return False
        self._record_dir_stat(folder, info)
        return True

    def ensure_dirs(self) -> Path:
        if self._state_dir is None or self._flight_dir is None or self._bundles_dir is None:
            raise RuntimeError("flight store has no state_dir")
        if not self._is_valid_dir(self._state_dir):
            raise OSError(errno.ENOENT, "state_dir unavailable")
        if not self._check_dir_not_link(self._flight_dir):
            os.mkdir(self._flight_dir, 0o700)
            self._check_dir_not_link(self._flight_dir)
        if not self._check_dir_not_link(self._bundles_dir):
            os.mkdir(self._bundles_dir, 0o700)
            self._check_dir_not_link(self._bundles_dir)
            self._refresh_dir_sig(self._flight_dir)
        elif not self._swept_temps:
            self._sweep_stale_temps(self._bundles_dir)
            self._refresh_dir_sig(self._bundles_dir)
        self._swept_temps = True
        return self._bundles_dir

    def read_hmac_key(self) -> bytes | None:
        if self._hmac_key is not None:
            return self._hmac_key
        if self._key_path is None or not os.path.lexists(self._key_path):
            return None
        try:
            raw = _read_regular_file_bounded(self._key_path, 128).strip()
            hex_text = raw.decode("ascii")
            if not _HEX64_RE.fullmatch(hex_text):
                return None
            key = bytes.fromhex(hex_text)
        except (OSError, ValueError, UnicodeDecodeError):
            return None
        self._hmac_key = key
        return key

    def get_or_create_hmac_key(self) -> bytes:
        existing = self.read_hmac_key()
        if existing is not None:
            return existing
        if self._key_path is None:
            self._hmac_key = secrets.token_bytes(32)
            return self._hmac_key
        self.ensure_dirs()
        fresh = secrets.token_bytes(32)
        payload = (fresh.hex() + "\n").encode("ascii")
        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
        )
        try:
            fd = os.open(os.fspath(self._key_path), flags, 0o600)
        except FileExistsError:
            loaded = self.read_hmac_key()
            if loaded is None:
                raise PermissionError("flight hmac key invalid") from None
            return loaded
        try:
            view = memoryview(payload)
            while view:
                view = view[os.write(fd, view):]
        except BaseException:
            os.close(fd)
            try:
                os.unlink(self._key_path)
            except OSError:
                pass
            raise
        os.close(fd)
        self._hmac_key = fresh
        self._refresh_dir_sig(self._flight_dir)
        if self._tracked_bytes is not None:
            self._tracked_bytes += len(payload)
        if self._flight_meta_bytes is not None:
            self._flight_meta_bytes += len(payload)
        return fresh

    def _bundle_path(self, bundle_id: str) -> Path:
        valid, err = validate_bundle_id(bundle_id)
        if err is not None or valid is None or self._bundles_dir is None:
            raise ValueError("invalid_bundle_id")
        return self._bundles_dir / f"{valid}.json"

    @staticmethod
    def _stat_is_link_or_reparse(info: os.stat_result) -> bool:
        return (
            stat.S_ISLNK(info.st_mode)
            or bool(getattr(info, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
            or bool(getattr(info, "st_reparse_tag", 0))
        )

    def _scan_dir_bytes(self, folder: Path | None) -> int:
        if folder is None:
            return 0
        total = 0
        is_reg = stat.S_ISREG
        reparse_bit = _FILE_ATTRIBUTE_REPARSE_POINT
        is_nt = os.name == "nt"
        try:
            with os.scandir(folder) as it:
                for entry in it:
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if not is_reg(info.st_mode):
                            continue
                        if is_nt and (getattr(info, "st_file_attributes", 0) & reparse_bit):
                            continue
                        if getattr(info, "st_reparse_tag", 0):
                            continue
                        if info.st_size > 0:
                            total += info.st_size
                    except OSError:
                        continue
        except OSError:
            return 0
        return total

    def total_flight_bytes(self, *, _dirs_verified: bool = False) -> int:
        """Sum regular file sizes across ``<state_dir>/flight/`` and ``bundles/``."""
        if not _dirs_verified and not self._is_valid_dir(self._flight_dir):
            return 0
        flight_bytes = self._scan_dir_bytes(self._flight_dir)
        total = flight_bytes
        if self._bundles_dir is not None and (_dirs_verified or self._is_valid_dir(self._bundles_dir)):
            total += self._scan_dir_bytes(self._bundles_dir)
        if self._tracked_bytes is not None and total != self._tracked_bytes:
            self._external_activity = True
        self._flight_meta_bytes = flight_bytes
        self._tracked_bytes = total
        return total

    def seed_from_disk(self) -> None:
        """Read-only scan of existing bundle files to seed ``_seq_counter`` and eviction index."""
        self._index.clear()
        self._tracked_bytes = None
        self._indexed = True
        if not self._is_valid_dir(self._flight_dir) or not self._is_valid_dir(self._bundles_dir) or self._bundles_dir is None:
            self._tracked_bytes = self.total_flight_bytes()
            if self._flight_meta_bytes is None:
                self._flight_meta_bytes = self._tracked_bytes
            return
        max_seq = self._seq_counter
        try:
            with os.scandir(self._bundles_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if self._stat_is_link_or_reparse(info) or not stat.S_ISREG(info.st_mode):
                continue
            fname = entry.name
            valid, err = validate_bundle_id(fname[:-5]) if (fname.endswith(".json") and not fname.startswith(".")) else (None, "skip")
            if err is not None or valid is None:
                continue
            seq = 0
            try:
                raw = _read_regular_file_bounded(Path(entry.path), MAX_BUNDLE_FILE_BYTES)
                doc = json.loads(raw.decode("ascii"))
                if isinstance(doc, dict) and type(doc.get("recorded_seq")) is int:
                    seq = doc["recorded_seq"]
            except (OSError, ValueError, UnicodeDecodeError, RecursionError):
                seq = 0
            if seq > max_seq:
                max_seq = seq
            self._index[valid] = (seq, int(info.st_mtime_ns), max(0, int(info.st_size)))
        self._seq_counter = max_seq
        self._tracked_bytes = self.total_flight_bytes(_dirs_verified=True)

    def bundle_count(self) -> int:
        if self._bundles_dir is None or not os.path.isdir(self._bundles_dir) or _is_link_or_reparse(self._bundles_dir):
            return 0
        count = 0
        try:
            with os.scandir(self._bundles_dir) as it:
                for entry in it:
                    name = entry.name
                    if not name.endswith(".json") or name.startswith("."):
                        continue
                    valid, err = validate_bundle_id(name[:-5])
                    if err is not None or valid is None:
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if not self._stat_is_link_or_reparse(info) and stat.S_ISREG(info.st_mode):
                            count += 1
                    except OSError:
                        continue
        except OSError:
            return 0
        return count

    def _collect_evictable(self, *, exclude_id: str | None = None) -> tuple[list[tuple[int, int, str, Path, int]], int]:
        evictable: list[tuple[int, int, str, Path, int]] = []
        evictable_bytes = 0
        for old_id, (old_seq, old_mtime, _cached_sz) in list(self._index.items()):
            if old_id == exclude_id:
                continue
            old_path = self._bundles_dir / f"{old_id}.json" if self._bundles_dir is not None else None
            if old_path is None:
                self._index.pop(old_id, None)
                continue
            try:
                old_info = os.lstat(old_path)
            except OSError:
                self._index.pop(old_id, None)
                continue
            if self._stat_is_link_or_reparse(old_info) or not stat.S_ISREG(old_info.st_mode):
                self._index.pop(old_id, None)
                continue
            old_sz = max(0, int(old_info.st_size))
            evictable.append((old_seq, old_mtime, old_id, old_path, old_sz))
            evictable_bytes += old_sz
        evictable.sort(key=lambda row: (row[0], row[1], row[2]))
        return evictable, evictable_bytes

    def _evict_candidates(self, evictable: list[tuple[int, int, str, Path, int]], used: int, need: int, on_evict) -> tuple[int, int]:
        evicted_now = 0
        for _seq, _mtime, old_id, old_path, old_size in evictable:
            if used + need <= self._budget_bytes:
                break
            try:
                os.unlink(old_path)
            except OSError:
                continue
            self._index.pop(old_id, None)
            used = max(0, used - old_size)
            evicted_now += 1
            self._evicted_count += 1
            if callable(on_evict):
                on_evict(old_id)
        return used, evicted_now

    def evict_to_fit(self, reserve_bytes: int, *, on_evict=None) -> int:
        """Evict oldest bundles so ``total_flight_bytes() + reserve_bytes <= budget_bytes``."""
        need = max(0, int(reserve_bytes))
        if self._bundles_dir is None or not os.path.isdir(self._bundles_dir) or _is_link_or_reparse(self._bundles_dir):
            return 0
        if not self._indexed:
            self.seed_from_disk()
        used = self.total_flight_bytes()
        if used + need <= self._budget_bytes:
            return 0
        evictable, _ = self._collect_evictable()
        used, evicted_now = self._evict_candidates(evictable, used, need, on_evict)
        self._tracked_bytes = used
        self._refresh_dir_sig(self._bundles_dir)
        return evicted_now

    def write_bundle(
        self, bundle_id: str, payload: bytes, *, recorded_seq: int, on_evict=None,
    ) -> tuple[bool, str, int]:
        """Atomically persist ``payload`` while keeping total flight bytes <= ``budget_bytes``."""
        new_size = len(payload)
        if new_size > MAX_BUNDLE_FILE_BYTES:
            return False, "bundle_exceeds_max_file_bytes", 0
        if new_size > self._budget_bytes:
            return False, "bundle_exceeds_budget", 0
        bundles_dir = self.ensure_dirs()
        if not self._indexed:
            self.seed_from_disk()
        target = self._bundle_path(bundle_id)
        existing_size = 0
        try:
            target_info = os.lstat(target)
        except FileNotFoundError:
            target_info = None
        except OSError:
            return False, "bundle_target_refused", 0
        if target_info is not None:
            if self._stat_is_link_or_reparse(target_info) or not stat.S_ISREG(target_info.st_mode):
                return False, "bundle_target_refused", 0
            existing_size = max(0, target_info.st_size)
        prior = self._index.get(bundle_id)
        if prior is not None and existing_size != prior[2]:
            self._tracked_bytes = None
            self._external_activity = True
        scanned = False
        if self._tracked_bytes is not None and not self._external_activity:
            # Always O(1) scan of top-level flight/ (1-4 metadata files) to catch external writes
            # even inside coarse filesystem mtime ticks without scanning bundles/.
            cur_f = self._scan_dir_bytes(self._flight_dir)
            if self._flight_meta_bytes is None:
                self._external_activity = True
            elif cur_f != self._flight_meta_bytes:
                self._tracked_bytes = max(0, self._tracked_bytes - self._flight_meta_bytes) + cur_f
                self._flight_meta_bytes = cur_f
                self._external_activity = True
            used_total = self._tracked_bytes
            used = max(0, used_total - existing_size)
            if self._external_activity or used + new_size > self._budget_bytes:
                used_total = self.total_flight_bytes(_dirs_verified=True)
                used = max(0, used_total - existing_size)
                scanned = True
        else:
            used_total = self.total_flight_bytes(_dirs_verified=True)
            used = max(0, used_total - existing_size)
            scanned = True

        evicted_now = 0
        if used + new_size > self._budget_bytes:
            evictable, evictable_bytes = self._collect_evictable(exclude_id=bundle_id)
            if max(0, used - evictable_bytes) + new_size > self._budget_bytes:
                self._tracked_bytes = used_total
                self._external_activity = True
                return False, "flight_ring_budget_exhausted", 0
            used, evicted_now = self._evict_candidates(evictable, used, new_size, on_evict)
            if used + new_size > self._budget_bytes:
                self._tracked_bytes = used + existing_size
                self._external_activity = True
                self._refresh_dir_sig(bundles_dir)
                return False, "flight_ring_budget_exhausted", evicted_now

        flags = (
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
        )
        tmp_path = bundles_dir / f".{bundle_id}.{secrets.token_hex(6)}.tmp"
        fd = os.open(os.fspath(tmp_path), flags, 0o600)
        try:
            view = memoryview(payload)
            while view:
                view = view[os.write(fd, view):]
        except BaseException:
            self._tracked_bytes = None
            os.close(fd)
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
            raise
        os.close(fd)
        try:
            os.replace(os.fspath(tmp_path), os.fspath(target))
        except BaseException:
            self._tracked_bytes = None
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
            raise
        self._index[bundle_id] = (int(recorded_seq), time.time_ns(), new_size)
        self._tracked_bytes = used + new_size
        self._refresh_dir_sig(bundles_dir)
        if scanned:
            self._external_activity = False
        return True, "ok", evicted_now

    def read_bundle(self, bundle_id: str) -> tuple[FlightBundle, dict[str, Any] | None, dict[str, Any]] | None:
        if self._bundles_dir is None:
            return None
        target = self._bundle_path(bundle_id)
        if not os.path.lexists(target):
            return None
        return _deserialize_bundle_envelope(
            bundle_id, _read_regular_file_bounded(target, MAX_BUNDLE_FILE_BYTES), hmac_key=self.read_hmac_key(),
        )

    def list_summaries(self) -> list[dict[str, Any]]:
        if self._bundles_dir is None or not os.path.isdir(self._bundles_dir) or _is_link_or_reparse(self._bundles_dir):
            return []
        hmac_key = self.read_hmac_key()
        if hmac_key is None:
            return []
        summaries: list[dict[str, Any]] = []
        try:
            names = sorted(os.listdir(self._bundles_dir))
        except OSError:
            return []
        for fname in names:
            if not fname.endswith(".json") or fname.startswith("."):
                continue
            valid, err = validate_bundle_id(fname[:-5])
            if err is not None or valid is None:
                continue
            try:
                raw = _read_regular_file_bounded(self._bundles_dir / fname, MAX_BUNDLE_FILE_BYTES)
                doc = json.loads(raw.decode("ascii"))
                if not isinstance(doc, dict) or doc.get("envelope_schema") != FLIGHT_ENVELOPE_SCHEMA:
                    continue
                stored_mac = doc.get("envelope_hmac")
                if type(stored_mac) is not str or not _HEX64_RE.fullmatch(stored_mac):
                    continue
                body = {k: v for k, v in doc.items() if k != "envelope_hmac"}
                if not hmac.compare_digest(_compute_envelope_hmac(hmac_key, body), stored_mac) or doc.get("bundle_id") != valid:
                    continue
                zdr = doc.get("bundle")
                if not isinstance(zdr, dict) or zdr.get("schema") != BUNDLE_SCHEMA:
                    continue
                outcome, braw, steps = zdr.get("outcome"), zdr.get("boundary"), zdr.get("steps")
                if outcome not in _VALID_OUTCOMES or not isinstance(braw, dict) or not isinstance(steps, list):
                    continue
                read_set, write_set = braw.get("read_set", []), braw.get("write_set", [])
                if not isinstance(read_set, list) or not isinstance(write_set, list):
                    continue
                touched = sorted({str(p) for p in read_set} | {str(p) for p in write_set})
                summaries.append({
                    "bundle_id": valid, "run_id": str(zdr.get("run_id", valid)), "outcome": outcome,
                    "hard_task": bool(zdr.get("hard_task", False)), "source": str(doc.get("source", "unknown")),
                    "step_count": len(steps), "touched_paths": touched,
                    "pre_state_hash": str(braw.get("pre_state_hash", "")), "post_state_hash": str(braw.get("post_state_hash", "")),
                    "boundary_pre_hash": str(braw.get("boundary_pre_hash", "")), "boundary_post_hash": str(braw.get("boundary_post_hash", "")),
                    "size_bytes": len(raw), "promoted": bool(doc.get("promoted", False)),
                })
            except (OSError, ValueError, UnicodeDecodeError, TypeError, KeyError, RecursionError):
                continue
        summaries.sort(key=lambda row: row["bundle_id"])
        return summaries
