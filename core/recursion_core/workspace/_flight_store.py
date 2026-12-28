"""HMAC-authenticated envelope codec and bounded SSD ring store for ``<state_dir>/flight/``.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import base64, contextlib, errno, hashlib, json, os, stat, threading, time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from recursion_core.workspace import _persistence as persist
from recursion_core.workspace._durable_io import TaintLatch, fsync_or_taint, replace_atomic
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
    import hmac

    return hmac.new(hmac_key, canonical_json(body).encode("ascii"), hashlib.sha256).hexdigest()


def _serialize_bundle_envelope(
    bundle_id: str, bundle: FlightBundle, *, hmac_key: bytes, source: str, recorded_seq: int,
    recorded_at: float, promoted: bool, promotion_reason: str, rubric_dict: dict[str, Any] | None = None,
) -> bytes:
    import hmac

    zdr = persist.export_zdr_bundle(bundle, redact_env_secrets=True)
    redacted_amb = _redact_ambient(bundle.ambient_boundary)
    redacted_digest = redacted_amb.digest()
    zdr["ambient_boundary"], zdr["ambient_digest"] = redacted_amb.to_dict(redact_env_secrets=True), redacted_digest
    # Split body around "envelope_hmac" in ASCII sort order so JSON encodes once instead of twice.
    prefix_json = canonical_json({
        "assistant_claim": bundle.assistant_claim, "bundle": zdr, "bundle_id": bundle_id, "cot_trace": bundle.cot_trace,
    })
    suffix: dict[str, Any] = {
        "envelope_schema": FLIGHT_ENVELOPE_SCHEMA, "promoted": bool(promoted), "promotion_reason": str(promotion_reason),
        "recorded_at": round(float(recorded_at), 6), "recorded_seq": int(recorded_seq),
        "rubric": rubric_dict, "source": source, "zdr_ambient_digest": redacted_digest,
    }
    if (prov_doc := serialize_provenance_envelope(bundle.evidence_provenance, bundle.boundary.content_blobs)) is not None:
        suffix["evidence_provenance"] = prov_doc
    suffix_json = canonical_json(suffix)
    mac = hmac.new(hmac_key, (prefix_json[:-1] + "," + suffix_json[1:]).encode("ascii"), hashlib.sha256).hexdigest()
    return (prefix_json[:-1] + f',"envelope_hmac":"{mac}",' + suffix_json[1:] + "\n").encode("ascii")


def _deserialize_bundle_envelope(
    expected_bundle_id: str, raw_bytes: bytes, *, hmac_key: bytes | None,
) -> tuple[FlightBundle, dict[str, Any] | None, dict[str, Any]]:
    import hmac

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
            permissions=amb_raw.get("permissions", ()), feature_flags=amb_raw.get("feature_flags", {}),
            env_boundary=amb_raw.get("env_boundary", {}), target_constraints=amb_raw.get("target_constraints", {}),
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
            boundary_blobs.update({s: all_blobs[s] for s in (*read_pre.values(), *write_pre.values(), *write_post.values())
                                   if s is not None and s not in boundary_blobs and s in all_blobs})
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


def _open_readonly_retry(path: Path, flags: int) -> int:
    if os.name == "nt":
        for attempt in range(4):
            try: return os.open(os.fspath(path), flags)
            except PermissionError: time.sleep(0.002 * (attempt + 1))
    return os.open(os.fspath(path), flags)


_DEFAULT_TAINT_LATCH = TaintLatch()
_CREATE_FLAGS = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0))
_READ_FLAGS = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
               | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0))


def _replace_atomic_retry(src: Path, dst: Path, *, latch: TaintLatch | None = None) -> None:
    replace_atomic(src, dst, latch=latch or _DEFAULT_TAINT_LATCH)


def _parse_hmac_hex(raw: bytes) -> bytes | None:
    try: return bytes.fromhex(h) if _HEX64_RE.fullmatch(h := raw.strip().decode("ascii")) else None
    except (ValueError, UnicodeDecodeError): return None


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


def _valid_bundle_name(name: str) -> str | None:
    if not name.endswith(".json") or name.startswith("."): return None
    valid, err = validate_bundle_id(name[:-5])
    return valid if err is None else None


def _stat_identity(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, 0 if os.name == "nt" else getattr(info, "st_ctime_ns", 0))


def _summary_stat_sig(info: os.stat_result) -> tuple[int, int, int, int, int]:
    is_nt = os.name == "nt"
    return (0 if is_nt else info.st_dev, 0 if is_nt else info.st_ino, info.st_size, info.st_mtime_ns, getattr(info, "st_ctime_ns", 0))


def _read_regular_file_bounded_stat(
    path: Path, max_bytes: int, *, _lstat_checked: bool = False,
) -> tuple[bytes, tuple[int, int, int, int, int]]:
    if not _lstat_checked and _is_link_or_reparse(path): raise ValueError("symlink_refused")
    fd = _open_readonly_retry(path, _READ_FLAGS)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode): raise ValueError("not_regular_file")
        if info.st_size > max_bytes: raise ValueError("bundle_file_too_large")
        chunks, total = [], 0
        while (chunk := os.read(fd, 65536)):
            if (total := total + len(chunk)) > max_bytes: raise ValueError("bundle_file_too_large")
            chunks.append(chunk)
        return b"".join(chunks), _stat_identity(info)
    finally:
        os.close(fd)


def _fsync_dir_or_taint(folder: Path, *, latch: TaintLatch) -> None:
    if os.name == "nt": return
    dirfd = os.open(os.fspath(folder), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    try: fsync_or_taint(dirfd, latch=latch)
    finally: os.close(dirfd)


def _write_exclusive_synced(path: Path, payload: bytes, latch: TaintLatch) -> os.stat_result:
    fd = os.open(os.fspath(path), _CREATE_FLAGS, 0o600)
    try:
        try:
            view = memoryview(payload)
            while view: view = view[os.write(fd, view):]
            fsync_or_taint(fd, latch=latch)
            return os.fstat(fd)
        finally:
            os.close(fd)
    except BaseException:
        with contextlib.suppress(OSError): os.unlink(path)
        raise


def _read_regular_file_bounded(path: Path, max_bytes: int) -> bytes:
    return _read_regular_file_bounded_stat(path, max_bytes)[0]


def _read_bundle_recorded_seq(path: Path) -> int:
    try:
        doc = json.loads(_read_regular_file_bounded(path, MAX_BUNDLE_FILE_BYTES).decode("ascii"))
        return doc["recorded_seq"] if (isinstance(doc, dict) and type(doc.get("recorded_seq")) is int) else 0
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        return 0


class FlightBundleStore:
    """Bounded, symlink-safe, HMAC-authenticated ring store for ``<state_dir>/flight/``.

    ``.flight_hmac.key`` (``0600``, excluded from workspace capture) detects tampering outside
    the daemon's local ``<state_dir>/flight/`` trust boundary.
    """

    def __init__(self, state_dir: Path | None, *, budget_bytes: int = DEFAULT_FLIGHT_BUDGET_BYTES) -> None:
        if type(budget_bytes) is not int or not (MIN_FLIGHT_BUDGET_BYTES <= budget_bytes <= MAX_FLIGHT_BUDGET_BYTES):
            raise ValueError(f"budget_bytes must be an int in [{MIN_FLIGHT_BUDGET_BYTES}, {MAX_FLIGHT_BUDGET_BYTES}]")
        self._state_dir, self._budget_bytes = state_dir, budget_bytes
        self._flight_dir = (state_dir / FLIGHT_SUBDIR) if state_dir is not None else None
        self._bundles_dir, self._key_path = (
            (self._flight_dir / BUNDLES_SUBDIR, self._flight_dir / HMAC_KEY_FILENAME)
            if self._flight_dir is not None else (None, None)
        )
        self._hmac_key: bytes | None = None if self._flight_dir is not None else os.urandom(32)
        self._evicted_count = self._seq_counter = self._seq_marker_val = 0
        self._seq_marker_names: set[str] = set()
        # bundle_id -> (gen, recorded_seq | None, mtime_ns, size_bytes, ino)
        self._index: dict[str, tuple[int, int | None, int, int, int]] = {}
        self._summary_cache: dict[str, tuple[tuple[int, int, int, int, int], bytes, dict[str, Any] | None]] = {}
        self._tracked_bytes: int | None = None
        self._verified_dirs: dict[Path, tuple[int, int, int]] = {}
        self._indexed = self._seq_seeded = self._swept_temps = self._prefetch_started = self._closed = False
        self._io_lock, self._prefetch_lock = threading.RLock(), threading.Lock()
        self._prefetch_cancel = self._prefetch_done = self._prefetch_thread = self._prefetch_result = None
        self._taint_latch = TaintLatch()

    @property
    def taint_latch(self) -> TaintLatch: return self._taint_latch
    @property
    def budget_bytes(self) -> int: return self._budget_bytes
    @property
    def flight_dir(self) -> Path | None: return self._flight_dir
    @property
    def bundles_dir(self) -> Path | None: return self._bundles_dir
    @property
    def evicted_count(self) -> int: return self._evicted_count

    def next_seq(self) -> int:
        with self._io_lock:
            if not self._seq_seeded:
                if not self._indexed:
                    self.seed_from_disk()
                if not self._seq_seeded:
                    self._seq_counter = max(self._seq_counter, self._max_recorded_seq_from_bundles_locked())
                    self._seq_seeded = True
            self._seq_counter += 1
            return self._seq_counter

    def invalidate_tracked_bytes(self) -> None:
        with self._io_lock:
            self._tracked_bytes = None
            self._verified_dirs.clear()

    def _check_dir_not_link(self, folder: Path) -> bool:
        try:
            info = os.lstat(folder)
        except FileNotFoundError:
            self._verified_dirs.pop(folder, None)
            return False
        if self._stat_is_link_or_reparse(info) or not stat.S_ISDIR(info.st_mode):
            self._verified_dirs.pop(folder, None)
            raise (PermissionError(f"refused symlink at {folder}") if self._stat_is_link_or_reparse(info)
                   else NotADirectoryError(f"expected directory at {folder}"))
        self._verified_dirs[folder] = (info.st_dev, info.st_ino, info.st_mode)
        return True

    def _iter_regular_entries(self, folder: Path):
        is_link, is_reg = self._stat_is_link_or_reparse, stat.S_ISREG
        with os.scandir(folder) as it:
            for entry in it:
                try:
                    info = entry.stat(follow_symlinks=False)
                    if not is_link(info) and is_reg(info.st_mode):
                        yield entry, info
                except OSError:
                    continue

    def _sweep_stale_temps(self, folder: Path) -> None:
        with contextlib.suppress(OSError):
            for entry, _info in self._iter_regular_entries(folder):
                if entry.name.startswith(".") and entry.name.endswith(".tmp"):
                    with contextlib.suppress(OSError):
                        os.unlink(entry.path)

    def _is_valid_dir(self, folder: Path | None) -> bool:
        if folder is None:
            return False
        if (info := self._lstat_kind(folder, stat.S_ISDIR)) is None:
            self._verified_dirs.pop(folder, None)
            return False
        self._verified_dirs[folder] = (info.st_dev, info.st_ino, info.st_mode)
        return True

    def ensure_dirs(self, *, _sweep_temps: bool = True) -> Path:
        if self._state_dir is None or self._flight_dir is None or self._bundles_dir is None:
            raise RuntimeError("flight store has no state_dir")
        if not self._is_valid_dir(self._state_dir):
            raise OSError(errno.ENOENT, "state_dir unavailable")
        for folder in (self._flight_dir, self._bundles_dir):
            if not self._check_dir_not_link(folder):
                os.mkdir(folder, 0o700)
                self._check_dir_not_link(folder)
                _fsync_dir_or_taint(folder.parent, latch=self._taint_latch)
                if folder is self._bundles_dir:
                    self._swept_temps = True
        if _sweep_temps and not self._swept_temps:
            self._sweep_stale_temps(self._bundles_dir)
            self._swept_temps = True
        return self._bundles_dir

    def start_hmac_prefetch(self) -> bool:
        """Prefetch an already-existing ``.flight_hmac.key`` on a daemon thread (zero eager creation)."""
        key_path = self._key_path
        if (key_path is None or self._hmac_key is not None
                or self._lstat_kind(self._flight_dir, stat.S_ISDIR) is None
                or (info := self._lstat_reg(key_path)) is None or info.st_size > 128):
            return False
        with self._prefetch_lock:
            if self._closed or self._hmac_key is not None or self._prefetch_started:
                return False
            cancel_ev, done_ev = threading.Event(), threading.Event()
            thread = threading.Thread(
                target=self._run_hmac_prefetch, args=(key_path, cancel_ev, done_ev),
                name="workspace-flight-key-prefetch", daemon=True)
            self._prefetch_started = True
            self._prefetch_cancel, self._prefetch_done, self._prefetch_thread = cancel_ev, done_ev, thread
            try:
                thread.start()
            except RuntimeError:
                self._prefetch_thread = None
                done_ev.set()
                return False
            return True

    def _run_hmac_prefetch(self, key_path: Path, cancel_ev: threading.Event, done_ev: threading.Event) -> None:
        result: tuple[bytes, tuple[int, int, int, int, int]] | None = None
        try:
            if not cancel_ev.is_set():
                raw, ident = _read_regular_file_bounded_stat(key_path, 128)
                if (key := _parse_hmac_hex(raw)) is not None:
                    result = (key, ident)
        except (OSError, ValueError):
            result = None
        finally:
            with self._prefetch_lock:
                if not cancel_ev.is_set() and not self._closed:
                    self._prefetch_result = result
                done_ev.set()

    def close(self, *, timeout_s: float = 2.0) -> None:
        """Cancel and join any active HMAC key prefetch thread (idempotent)."""
        with self._prefetch_lock:
            self._closed = True
            if self._prefetch_cancel is not None:
                self._prefetch_cancel.set()
            self._prefetch_result, thread = None, self._prefetch_thread
        if thread is not None and thread.ident is not None and thread is not threading.current_thread():
            thread.join(timeout=max(0.0, float(timeout_s)))
            if not thread.is_alive():
                with self._prefetch_lock:
                    if self._prefetch_thread is thread:
                        self._prefetch_thread = None

    def read_hmac_key(self) -> bytes | None:
        if (cached := self._hmac_key) is not None: return cached
        with self._prefetch_lock: done_ev = self._prefetch_done
        if done_ev is not None and not done_ev.is_set(): done_ev.wait(timeout=2.0)
        with self._io_lock:
            if self._hmac_key is not None or self._key_path is None: return self._hmac_key
            with self._prefetch_lock:
                ready = self._prefetch_done is not None and self._prefetch_done.is_set()
                prefetched, self._prefetch_result = (self._prefetch_result if ready else None), None
                if self._prefetch_cancel is not None and self._prefetch_done is not None and not ready:
                    self._prefetch_cancel.set()
            if (info := self._lstat_reg(self._key_path)) is None: return None
            if prefetched is not None and _stat_identity(info) == prefetched[1]:
                self._hmac_key = prefetched[0]
                return prefetched[0]
            try: key = _parse_hmac_hex(_read_regular_file_bounded_stat(self._key_path, 128, _lstat_checked=True)[0])
            except (OSError, ValueError): return None
            self._hmac_key = key
            return key

    def get_or_create_hmac_key(self) -> bytes:
        self._taint_latch.check_writable()
        if (existing := self.read_hmac_key()) is not None: return existing
        with self._io_lock:
            self._taint_latch.check_writable()
            if (existing := self.read_hmac_key()) is not None: return existing
            if self._key_path is None:
                self._hmac_key = os.urandom(32)
                return self._hmac_key
            self.ensure_dirs()
            fresh = os.urandom(32)
            try:
                _write_exclusive_synced(self._key_path, (fresh.hex() + "\n").encode("ascii"), self._taint_latch)
            except FileExistsError:
                if (loaded := self.read_hmac_key()) is None: raise PermissionError("flight hmac key invalid") from None
                return loaded
            try:
                _fsync_dir_or_taint(self._key_path.parent, latch=self._taint_latch)
            except BaseException:
                with contextlib.suppress(OSError): os.unlink(self._key_path)
                raise
            self._hmac_key = fresh
            return fresh

    def _bundle_path(self, bundle_id: str) -> Path:
        valid, err = validate_bundle_id(bundle_id)
        if err is not None or valid is None or self._bundles_dir is None: raise ValueError("invalid_bundle_id")
        return self._bundles_dir / f"{valid}.json"

    @staticmethod
    def _stat_is_link_or_reparse(info: os.stat_result) -> bool:
        return (stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0))
                or bool(getattr(info, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT))

    def _lstat_kind(self, path: Path | None, check) -> os.stat_result | None:
        if path is None: return None
        try: info = os.lstat(path)
        except OSError: return None
        return None if (self._stat_is_link_or_reparse(info) or not check(info.st_mode)) else info

    def _lstat_reg(self, path: Path) -> os.stat_result | None: return self._lstat_kind(path, stat.S_ISREG)

    def _bundles_fingerprint_locked(self) -> str:
        raw = "\n".join(f"{b}:{e[3]}:{e[2]}:{e[4]}" for b, e in sorted(self._index.items()))
        return hashlib.sha256(raw.encode("ascii")).hexdigest()[:16]

    def _scan_flight_meta(self, folder: Path | None) -> tuple[int, int, set[str], set[str]]:
        if folder is None: return 0, 0, set(), set()
        total, best_seq, best_fps, marker_names = 0, 0, set(), set()
        try:
            for entry, info in self._iter_regular_entries(folder):
                if info.st_size > 0: total += info.st_size
                seq, fp = _parse_seq_marker(entry.name)
                if seq > 0:
                    marker_names.add(entry.name)
                    if seq > best_seq: best_seq, best_fps = seq, ({fp} if fp else set())
                    elif seq == best_seq and fp: best_fps.add(fp)
        except OSError:
            return 0, 0, set(), set()
        return total, best_seq, best_fps, marker_names

    def _apply_flight_meta_locked(self, *, empty_bundles: bool = False) -> int:
        flight_bytes, marker_seq, marker_fps, marker_names = self._scan_flight_meta(self._flight_dir)
        self._seq_marker_val = max(self._seq_marker_val, marker_seq)
        self._seq_marker_names.update(marker_names)
        self._seq_counter = max(self._seq_counter, marker_seq)
        if empty_bundles or (marker_seq > 0 and self._bundles_fingerprint_locked() in marker_fps):
            self._seq_seeded = True
        return flight_bytes

    def _max_recorded_seq_from_bundles_locked(self) -> int:
        if self._bundles_dir is None: return 0
        max_seq = 0
        with contextlib.suppress(OSError):
            for entry, info in self._iter_regular_entries(self._bundles_dir):
                if (valid := _valid_bundle_name(entry.name)) is None: continue
                seq = _read_bundle_recorded_seq(Path(entry.path))
                max_seq = max(max_seq, seq)
                cur = self._index.get(valid)
                if cur is not None and cur[0] == 0 and cur[1] is None:
                    self._index[valid] = (0, seq, cur[2], max(0, int(info.st_size)), cur[4])
        return max_seq

    def _persist_seq_marker(self, seq: int) -> None:
        if self._flight_dir is None: return
        if not self._seq_seeded:
            self._seq_counter = max(self._seq_counter, self._max_recorded_seq_from_bundles_locked())
            self._seq_seeded = True
        if (high := max(seq, self._seq_counter, self._seq_marker_val)) <= 0: return
        new_name = f".seq.{high}.{self._bundles_fingerprint_locked()}"
        target = self._flight_dir / new_name
        try: os.close(os.open(os.fspath(target), _CREATE_FLAGS, 0o600))
        except FileExistsError:
            if self._lstat_reg(target) is None: return
        except OSError: return
        for old_name in list(self._seq_marker_names):
            if old_name != new_name and self._lstat_reg(old_path := self._flight_dir / old_name) is not None:
                with contextlib.suppress(OSError): os.unlink(old_path)
        self._seq_marker_val, self._seq_marker_names = high, {new_name}

    def total_flight_bytes(self, *, _dirs_verified: bool = False) -> int:
        """Sum regular file sizes across ``<state_dir>/flight/`` and ``bundles/``."""
        with self._io_lock:
            if not _dirs_verified and not self._is_valid_dir(self._flight_dir):
                self._tracked_bytes = 0
                return 0
            total = self._scan_flight_meta(self._flight_dir)[0]
            if self._bundles_dir is not None and (_dirs_verified or self._is_valid_dir(self._bundles_dir)):
                total += self._scan_flight_meta(self._bundles_dir)[0]
            self._tracked_bytes = total
            return total

    def seed_from_disk(self, *, _dirs_verified: bool = False, _sweep_temps: bool = False) -> None:
        """Zero-open stat scan of existing bundles to seed eviction index and tracked bytes."""
        with self._io_lock:
            self._index.clear()
            self._seq_marker_names.clear()
            self._tracked_bytes, self._indexed, self._seq_seeded = None, True, False
            flight_ok = self._flight_dir is not None and (_dirs_verified or self._is_valid_dir(self._flight_dir))
            if self._bundles_dir is None or not flight_ok or (not _dirs_verified and not self._is_valid_dir(self._bundles_dir)):
                self._tracked_bytes = self._apply_flight_meta_locked(empty_bundles=True) if flight_ok else 0
                self._seq_seeded = True
                return
            bundles_bytes, saw_tmp, is_nt = 0, False, os.name == "nt"
            try:
                for entry, info in self._iter_regular_entries(self._bundles_dir):
                    fname = entry.name
                    if fname.startswith(".") and fname.endswith(".tmp"):
                        if _sweep_temps:
                            try:
                                os.unlink(entry.path)
                                continue
                            except OSError:
                                pass
                        saw_tmp = True
                    sz = max(0, int(info.st_size))
                    bundles_bytes += sz
                    if (valid := _valid_bundle_name(fname)) is not None:
                        self._index[valid] = (0, None, int(info.st_mtime_ns), sz, 0 if is_nt else int(info.st_ino))
            except OSError:
                self._index.clear()
                return
            if _sweep_temps or not saw_tmp:
                self._swept_temps = True
            self._tracked_bytes = self._apply_flight_meta_locked(empty_bundles=not self._index) + bundles_bytes

    def bundle_count(self) -> int:
        with self._io_lock:
            if self._bundles_dir is None or not os.path.isdir(self._bundles_dir) or _is_link_or_reparse(self._bundles_dir):
                return 0
            try:
                return sum(1 for entry, _ in self._iter_regular_entries(self._bundles_dir) if _valid_bundle_name(entry.name) is not None)
            except OSError:
                return 0

    def _collect_evictable(self, *, exclude_id: str | None = None) -> tuple[list[tuple[int, int, int, str, Path, int]], int]:
        if self._bundles_dir is None:
            self._index.clear()
            return [], 0
        evictable: list[tuple[int, int, int, str, Path, int]] = []
        evictable_bytes = 0
        for old_id, (gen, old_seq, old_mtime, _cached_sz, old_ino) in list(self._index.items()):
            if old_id == exclude_id: continue
            old_path = self._bundles_dir / f"{old_id}.json"
            if (old_info := self._lstat_reg(old_path)) is None:
                self._index.pop(old_id, None)
                self._summary_cache.pop(old_id, None)
                continue
            old_sz, old_mtime = max(0, int(old_info.st_size)), int(old_info.st_mtime_ns)
            if old_seq is None:
                old_seq = _read_bundle_recorded_seq(old_path)
                self._seq_counter = max(self._seq_counter, old_seq)
                self._index[old_id] = (gen, old_seq, old_mtime, old_sz, old_ino)
            evictable.append((gen, old_seq, old_mtime, old_id, old_path, old_sz))
            evictable_bytes += old_sz
        evictable.sort(key=lambda row: (row[0], row[1], row[2], row[3]))
        return evictable, evictable_bytes

    def _evict_candidates(self, evictable: list[tuple[int, int, int, str, Path, int]], used: int, need: int, on_evict) -> tuple[int, int]:
        evicted_now = 0
        for _gen, _seq, _mtime, old_id, old_path, old_size in evictable:
            if used + need <= self._budget_bytes: break
            try: os.unlink(old_path)
            except OSError: continue
            self._index.pop(old_id, None)
            self._summary_cache.pop(old_id, None)
            used, evicted_now, self._evicted_count = max(0, used - old_size), evicted_now + 1, self._evicted_count + 1
            if callable(on_evict): on_evict(old_id)
        return used, evicted_now

    def evict_to_fit(self, reserve_bytes: int, *, on_evict=None) -> int:
        """Evict oldest bundles so ``total_flight_bytes() + reserve_bytes <= budget_bytes``."""
        with self._io_lock:
            need = max(0, int(reserve_bytes))
            if self._bundles_dir is None or not os.path.isdir(self._bundles_dir) or _is_link_or_reparse(self._bundles_dir): return 0
            was_indexed = self._indexed
            if not was_indexed: self.seed_from_disk()
            used = self._tracked_bytes if (not was_indexed and self._tracked_bytes is not None) else self.total_flight_bytes()
            if used + need <= self._budget_bytes: return 0
            self._tracked_bytes, evicted_now = self._evict_candidates(self._collect_evictable()[0], used, need, on_evict)
            if evicted_now > 0: self._persist_seq_marker(self._seq_counter)
            return evicted_now

    def write_bundle(self, bundle_id: str, payload: bytes, *, recorded_seq: int, on_evict=None) -> tuple[bool, str, int]:
        """Atomically persist ``payload`` while keeping total flight bytes <= ``budget_bytes``."""
        with self._io_lock:
            self._taint_latch.check_writable()
            new_size = len(payload)
            if new_size > MAX_BUNDLE_FILE_BYTES or new_size > self._budget_bytes:
                return False, ("bundle_exceeds_max_file_bytes" if new_size > MAX_BUNDLE_FILE_BYTES else "bundle_exceeds_budget"), 0
            was_indexed = self._indexed
            bundles_dir = self.ensure_dirs(_sweep_temps=was_indexed)
            if not was_indexed: self.seed_from_disk(_dirs_verified=True, _sweep_temps=not self._swept_temps)
            target, existing_size = self._bundle_path(bundle_id), 0
            try: target_info = os.lstat(target)
            except FileNotFoundError: target_info = None
            except OSError: return False, "bundle_target_refused", 0
            if target_info is not None:
                if self._stat_is_link_or_reparse(target_info) or not stat.S_ISREG(target_info.st_mode):
                    return False, "bundle_target_refused", 0
                existing_size = max(0, target_info.st_size)
                if not self._seq_seeded: self._seq_counter = max(self._seq_counter, _read_bundle_recorded_seq(target))
            total_used = self._tracked_bytes if (not was_indexed and self._tracked_bytes is not None) else self.total_flight_bytes(_dirs_verified=True)
            used, evicted_now = max(0, total_used - existing_size), 0
            if used + new_size > self._budget_bytes:
                evictable, evictable_bytes = self._collect_evictable(exclude_id=bundle_id)
                if max(0, used - evictable_bytes) + new_size > self._budget_bytes:
                    return False, "flight_ring_budget_exhausted", 0
                used, evicted_now = self._evict_candidates(evictable, used, new_size, on_evict)
                if used + new_size > self._budget_bytes:
                    return False, "flight_ring_budget_exhausted", evicted_now
            tmp_path = bundles_dir / f".{bundle_id}.{os.urandom(6).hex()}.tmp"
            try:
                written_info = _write_exclusive_synced(tmp_path, payload, self._taint_latch)
                _replace_atomic_retry(tmp_path, target, latch=self._taint_latch)
            except BaseException:
                with contextlib.suppress(OSError): os.unlink(tmp_path)
                raise
            seq_val = int(recorded_seq)
            self._index[bundle_id] = (1, seq_val, int(written_info.st_mtime_ns), new_size, 0 if os.name == "nt" else int(written_info.st_ino))
            if self._hmac_key is not None and (t_info := self._lstat_reg(target)) is not None:
                self._summary_cache[bundle_id] = (_summary_stat_sig(t_info), self._hmac_key, self._parse_summary_bytes(bundle_id, payload, self._hmac_key))
            else:
                self._summary_cache.pop(bundle_id, None)
            self._tracked_bytes = used + new_size
            self._seq_counter = max(self._seq_counter, seq_val)
            self._persist_seq_marker(seq_val)
            return True, "ok", evicted_now

    def read_bundle(self, bundle_id: str) -> tuple[FlightBundle, dict[str, Any] | None, dict[str, Any]] | None:
        with self._io_lock:
            if self._bundles_dir is None or not os.path.lexists(target := self._bundle_path(bundle_id)):
                return None
            return _deserialize_bundle_envelope(
                bundle_id, _read_regular_file_bounded(target, MAX_BUNDLE_FILE_BYTES), hmac_key=self.read_hmac_key(),
            )

    @staticmethod
    def _parse_summary_bytes(valid: str, raw: bytes, hmac_key: bytes) -> dict[str, Any] | None:
        import hmac

        try:
            doc = json.loads(raw.decode("ascii"))
            if (not isinstance(doc, dict) or doc.get("envelope_schema") != FLIGHT_ENVELOPE_SCHEMA
                    or doc.get("bundle_id") != valid or type(stored_mac := doc.get("envelope_hmac")) is not str
                    or not _HEX64_RE.fullmatch(stored_mac)):
                return None
            zdr = doc.get("bundle")
            if (not hmac.compare_digest(_compute_envelope_hmac(hmac_key, {k: v for k, v in doc.items() if k != "envelope_hmac"}), stored_mac)
                    or not isinstance(zdr, dict) or zdr.get("schema") != BUNDLE_SCHEMA):
                return None
            outcome, braw, steps = zdr.get("outcome"), zdr.get("boundary"), zdr.get("steps")
            if (outcome not in _VALID_OUTCOMES or not isinstance(braw, dict) or not isinstance(steps, list)
                    or not isinstance(read_set := braw.get("read_set", []), list)
                    or not isinstance(write_set := braw.get("write_set", []), list)):
                return None
            return {
                "bundle_id": valid, "run_id": str(zdr.get("run_id", valid)), "outcome": outcome,
                "hard_task": bool(zdr.get("hard_task", False)), "source": str(doc.get("source", "unknown")),
                "step_count": len(steps), "touched_paths": sorted({str(p) for p in (*read_set, *write_set)}),
                "pre_state_hash": str(braw.get("pre_state_hash", "")), "post_state_hash": str(braw.get("post_state_hash", "")),
                "boundary_pre_hash": str(braw.get("boundary_pre_hash", "")), "boundary_post_hash": str(braw.get("boundary_post_hash", "")),
                "size_bytes": len(raw), "promoted": bool(doc.get("promoted", False)),
            }
        except (ValueError, UnicodeDecodeError, TypeError, KeyError, RecursionError):
            return None

    def _summary_for_entry_locked(
        self, valid: str, fname: str, sig: tuple[int, int, int, int, int], hmac_key: bytes,
    ) -> dict[str, Any] | None:
        cached = self._summary_cache.get(valid)
        if cached is not None and cached[0] == sig and cached[1] == hmac_key: return cached[2]
        assert self._bundles_dir is not None
        try: row = self._parse_summary_bytes(valid, _read_regular_file_bounded(self._bundles_dir / fname, MAX_BUNDLE_FILE_BYTES), hmac_key)
        except (OSError, ValueError):
            self._summary_cache.pop(valid, None)
            return None
        self._summary_cache[valid] = (sig, hmac_key, row)
        return row

    def list_summaries_page(
        self, *, limit: int | None = None, after: str | None = None, outcome: str | None = None,
    ) -> tuple[list[dict[str, Any]], int, str | None, str | None]:
        with self._io_lock:
            empty = ([], 0, None, "after_unknown" if after is not None else None)
            if (self._bundles_dir is None or not os.path.isdir(self._bundles_dir)
                    or _is_link_or_reparse(self._bundles_dir) or (hmac_key := self.read_hmac_key()) is None):
                return empty
            try:
                candidates = sorted(
                    (valid, entry.name, _summary_stat_sig(info))
                    for entry, info in self._iter_regular_entries(self._bundles_dir)
                    if (valid := _valid_bundle_name(entry.name)) is not None)
            except OSError: return empty
            present = {bid for bid, _fn, _sig in candidates}
            for stale in [k for k in self._summary_cache if k not in present]: del self._summary_cache[stale]
            if after is not None and after not in present: return [], 0, None, "after_unknown"
            total, after_pos, collected = 0, None, []
            for valid, fname, sig in candidates:
                row = self._summary_for_entry_locked(valid, fname, sig, hmac_key)
                if row is None or (outcome is not None and row["outcome"] != outcome): continue
                if after is not None:
                    if after_pos is None:
                        if valid == after: after_pos = total
                    elif limit is None or len(collected) <= limit: collected.append(row)
                elif limit is None or len(collected) <= limit: collected.append(row)
                total += 1
            if after is not None and after_pos is None: return [], 0, None, "after_unknown"
            has_more = limit is not None and len(collected) > limit
            raw_page = collected[:limit] if has_more else collected
            page = [{**r, "touched_paths": list(r["touched_paths"])} for r in raw_page]
            return page, total, (page[-1]["bundle_id"] if has_more and page else None), None

    def list_summaries(self) -> list[dict[str, Any]]: return self.list_summaries_page()[0]
