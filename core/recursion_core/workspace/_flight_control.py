"""Live control-plane controller and daemon run-lifecycle flight recording.

Backs ``flight.{status,list,record,replay,grade}`` and attaches fail-safe run
observers to ``DaemonControl`` / ``RouteStarter`` for HMAC-authenticated,
secret-redacted causal flight bundles under ``<state_dir>/flight/`` (<= 500 MB).
"""

from __future__ import annotations

import collections
import hashlib
import os
import sqlite3
import stat
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.events import db as events_db
from recursion_core.events import hooks as events_hooks
from recursion_core.events import turnlog
from recursion_core.vfs.names import NameRefused
from recursion_core.workspace import _flight_handlers as flight_handlers
from recursion_core.workspace import _flight_workspace_capture as ws_capture
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace import flight_recorder
from recursion_core.workspace._flight_schema import (
    BUNDLES_SUBDIR, DEFAULT_FLIGHT_BUDGET_BYTES, DEFAULT_LIST_LIMIT, DEFAULT_MAX_CACHE_RAM_BYTES,
    FLIGHT_ENVELOPE_SCHEMA, FLIGHT_METHODS, FLIGHT_SUBDIR, HMAC_KEY_FILENAME, MAX_BUNDLE_FILE_BYTES,
    MAX_FLIGHT_BUDGET_BYTES, MAX_IN_MEMORY_BUNDLES, MAX_LIST_LIMIT, MAX_PROSE_BYTES, MAX_TRACKED_RUNS,
    MIN_FLIGHT_BUDGET_BYTES, MIN_TBW1_DISK_BUDGET_BYTES, MUTATING_FLIGHT_METHODS, WORKSPACES_SUBDIR,
    _bundle_cache_ram_bytes, _extract_run_id, _is_link_or_reparse, _redact_ambient, _run_terminal_state,
    validate_bundle_id, validate_contained_workspace_dir,
)
from recursion_core.workspace._flight_store import FlightBundleStore, _serialize_bundle_envelope
from recursion_core.workspace._types import (
    DEFAULT_MAX_RAM_BYTES, DEFAULT_MAX_SSD_BYTES_PER_DAY, AmbientBoundary, FlightBundle, canonical_json, utf8_safe,
)

log = lazy_logger(__name__)
_EARLY_PUBLISH_FAILED = object()
__all__ = [
    "BUNDLES_SUBDIR", "DEFAULT_FLIGHT_BUDGET_BYTES", "DEFAULT_LIST_LIMIT", "DEFAULT_MAX_CACHE_RAM_BYTES",
    "FLIGHT_ENVELOPE_SCHEMA", "FLIGHT_METHODS", "FLIGHT_SUBDIR", "HMAC_KEY_FILENAME", "MAX_BUNDLE_FILE_BYTES",
    "MAX_FLIGHT_BUDGET_BYTES", "MAX_LIST_LIMIT", "MAX_TRACKED_RUNS", "MUTATING_FLIGHT_METHODS",
    "WORKSPACES_SUBDIR", "DaemonFlightController", "FlightBundleStore", "validate_bundle_id",
    "validate_contained_workspace_dir",
]


def _can_use_sqlite_turnlog() -> bool:
    return (turnlog.fcntl is not None or turnlog.msvcrt is not None) and not events_db.sqlite_wal_affected(sqlite3.sqlite_version)


class DaemonFlightController:
    """Wires ``WorkspaceFlightService`` into live ``DaemonControl`` methods and run lifecycle."""

    def __init__(
        self, service: Any, *, budget_bytes: int = DEFAULT_FLIGHT_BUDGET_BYTES,
        workspace_roots: tuple[str | Path, ...] = (), max_cache_ram_bytes: int | None = None,
    ) -> None:
        if type(budget_bytes) is not int or not (MIN_FLIGHT_BUDGET_BYTES <= budget_bytes <= MAX_FLIGHT_BUDGET_BYTES):
            raise ValueError(f"flight_budget_bytes must be an int in [{MIN_FLIGHT_BUDGET_BYTES}, {MAX_FLIGHT_BUDGET_BYTES}]")
        if max_cache_ram_bytes is None:
            resolved_cache_ram = min(DEFAULT_MAX_CACHE_RAM_BYTES, budget_bytes)
        else:
            if type(max_cache_ram_bytes) is not int or not (MIN_FLIGHT_BUDGET_BYTES <= max_cache_ram_bytes <= DEFAULT_MAX_RAM_BYTES):
                raise ValueError(f"max_cache_ram_bytes must be an int in [{MIN_FLIGHT_BUDGET_BYTES}, {DEFAULT_MAX_RAM_BYTES}]")
            resolved_cache_ram = min(max_cache_ram_bytes, budget_bytes)
        self._service, self._budget_bytes, self._max_cache_ram_bytes = service, budget_bytes, resolved_cache_ram
        raw_tbw1 = min(DEFAULT_MAX_SSD_BYTES_PER_DAY, budget_bytes // 4)
        self._tbw1_budget_bytes = raw_tbw1 if raw_tbw1 >= MIN_TBW1_DISK_BUDGET_BYTES else 0
        self._extra_roots = tuple(Path(os.path.abspath(os.fspath(r))) for r in workspace_roots)
        self._lock, self._store_lock, self._tbw1_lock = threading.RLock(), threading.RLock(), threading.Lock()
        self._store: FlightBundleStore = FlightBundleStore(
            None, budget_bytes=budget_bytes, max_summary_cache_bytes=resolved_cache_ram,
        )
        self._control: Any = None
        self._starter: Any = None
        # bundle_id -> (bundle, rubric_dict, meta, cache_ram_bytes)
        self._bundles: collections.OrderedDict[str, tuple[FlightBundle, dict[str, Any] | None, dict[str, Any], int]] = collections.OrderedDict()
        self._cache_ram_bytes = self._live_snapshot_ram_bytes = self._in_memory_evicted = self._tbw1_rotations = 0
        self._max_live_snapshot_ram_bytes = resolved_cache_ram
        self._live_runs: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()
        self._finalizing_runs: set[str] = set()
        self._early_results: collections.OrderedDict[str, Any] = collections.OrderedDict()
        self._finalized_runs: collections.OrderedDict[str, None] = collections.OrderedDict()
        self._pre_start_snapshots: collections.OrderedDict[str, tuple[Path | None, ws_capture.WorkspaceTreeSnapshot | None, str | None, int]] = collections.OrderedDict()
        self._pre_start_local = threading.local()
        self._recorder: flight_recorder.CausalFlightRecorder | None = None
        self._prelim = flight_handlers.PrelimBundleQueue(self)

    @property
    def budget_bytes(self) -> int: return self._budget_bytes
    @property
    def max_cache_ram_bytes(self) -> int: return self._max_cache_ram_bytes
    @property
    def tbw1_budget_bytes(self) -> int: return self._tbw1_budget_bytes
    @property
    def flight_dir(self) -> Path | None:
        with self._lock:
            return self._store.flight_dir

    def allowed_workspace_roots(self) -> tuple[Path, ...]:
        with self._lock:
            roots: list[Path] = []
            state_dir = getattr(self._service, "_state_dir", None)
            if state_dir is not None:
                roots.append(Path(os.path.abspath(os.fspath(state_dir))) / WORKSPACES_SUBDIR)
            roots.extend(self._extra_roots)
            return tuple(roots)

    def prepare(self, context: Any) -> None:
        self.stop(context)
        state_dir = getattr(self._service, "_state_dir", None)
        with self._store_lock, self._lock:
            old_store = self._store
            store = self._store = FlightBundleStore(
                state_dir, budget_bytes=self._budget_bytes, max_summary_cache_bytes=self._max_cache_ram_bytes,
            )
            self._cache_ram_bytes = self._live_snapshot_ram_bytes = 0
            for coll in (self._bundles, self._live_runs, self._finalizing_runs,
                         self._early_results, self._finalized_runs, self._pre_start_snapshots):
                coll.clear()
            self._recorder = None
        old_store.close()
        self._prelim.reset()
        store.start_hmac_prefetch()

    def attach(self, context: Any) -> None:
        control = getattr(context, "control", None) if context is not None else None
        starter = getattr(control, "starter", None) if control is not None else None
        with self._lock:
            self._control = control
            self._starter = starter
        if control is not None:
            reg = getattr(control, "register_control_method", None)
            if callable(reg):
                for method in sorted(FLIGHT_METHODS):
                    reg(method, self.dispatch, mutating=(method in MUTATING_FLIGHT_METHODS))
            for attr, cb in (("add_flight_observer", self.on_run_event), ("add_flight_pre_start_observer", self.on_run_pre_start)):
                fn = getattr(control, attr, None)
                if callable(fn):
                    fn(cb)
        if starter is not None:
            add_res = getattr(starter, "add_result_observer", None)
            if callable(add_res):
                add_res(self.on_run_result)

    def start(self, context: Any) -> None:
        self.prepare(context)
        self.attach(context)

    def stop(self, context: Any = None) -> None:
        del context
        self._prelim.close()
        with self._lock:
            store = self._store
            control, self._control = self._control, None
            starter, self._starter = self._starter, None
            self._cache_ram_bytes = self._live_snapshot_ram_bytes = 0
            for coll in (self._bundles, self._live_runs, self._finalizing_runs,
                         self._early_results, self._pre_start_snapshots):
                coll.clear()
            self._recorder = None
        store.close()
        for target, attr, arg, msg in (
            (starter, "remove_result_observer", self.on_run_result, "detach flight result observer"),
            (control, "remove_flight_pre_start_observer", self.on_run_pre_start, "detach remove_flight_pre_start_observer"),
            (control, "remove_flight_observer", self.on_run_event, "detach remove_flight_observer"),
        ):
            fn = getattr(target, attr, None) if target is not None else None
            if callable(fn):
                try:
                    fn(arg)
                except Exception:  # noqa: BLE001
                    log.debug("failed to %s", msg, exc_info=True)
        unreg = getattr(control, "unregister_control_method", None) if control is not None else None
        if callable(unreg):
            for method in sorted(FLIGHT_METHODS):
                try:
                    unreg(method, self.dispatch)
                except Exception:  # noqa: BLE001
                    log.debug("failed to unregister flight method %s", method, exc_info=True)

    def _tbw1_base_path_locked(self) -> Path | None:
        flight_dir = self._store.flight_dir
        return None if flight_dir is None else (flight_dir / f"daemon-{events_hooks.TURNLOG_FILE}")

    def _tbw1_disk_bytes_locked(self) -> int:
        if (base := self._tbw1_base_path_locked()) is None: return 0
        total = persist.physical_turnlog_bytes(base)
        sidecar = persist.dwpd_sidecar_path(base)
        try:
            if not _is_link_or_reparse(sidecar) and stat.S_ISREG(os.lstat(sidecar).st_mode):
                total += max(0, int(os.lstat(sidecar).st_size))
        except OSError:
            pass
        return total

    def _do_rotate_tbw1_locked(self, base: Path, used: int) -> None:
        day_ord = int(time.time() // 86400)
        self._service.reset_recorder("daemon")
        self._recorder = None
        try:
            spent_today = persist.load_dwpd_ledger(base, day_ord)
        except ValueError:
            spent_today = used
        for candidate in (base, Path(f"{os.fspath(base)}-wal"), Path(f"{os.fspath(base)}-shm"), Path(f"{os.fspath(base)}.lock")):
            try:
                if os.path.lexists(candidate) and not _is_link_or_reparse(candidate):
                    os.unlink(candidate)
            except OSError:
                continue
        try:
            persist.save_dwpd_ledger(
                base, day_ord, spent_today, pending_bytes=0, pending_kind="",
                last_observed_files={"db": 0, "wal": 0, "shm": 0}, last_observed_wal=persist.WalState(),
            )
        except OSError:
            pass
        self._store.invalidate_tracked_bytes()
        self._tbw1_rotations += 1

    def _rotate_tbw1_if_needed(self, *, reserve_bytes: int = 0) -> None:
        """Enforce cumulative on-disk TBW1 and combined flight ceilings while preserving daily DWPD spend."""
        if self._tbw1_budget_bytes < MIN_TBW1_DISK_BUDGET_BYTES:
            return
        need = max(0, int(reserve_bytes))
        with self._store_lock, self._lock:
            base = self._tbw1_base_path_locked()
            if base is None:
                return
            used = self._tbw1_disk_bytes_locked()
            if used > 0 and (used + need) >= self._tbw1_budget_bytes:
                self._do_rotate_tbw1_locked(base, used)
            if self._store.total_flight_bytes() + need > self._budget_bytes:
                self._store.evict_to_fit(need, on_evict=self._evict_from_cache_locked)
                used_after = self._tbw1_disk_bytes_locked()
                if used_after > 0 and self._store.total_flight_bytes() + need > self._budget_bytes:
                    self._do_rotate_tbw1_locked(base, used_after)

    def _disk_tbw1_eligible_locked(self) -> bool:
        flight_dir, state_dir = self._store.flight_dir, self._store._state_dir
        if (self._tbw1_budget_bytes < MIN_TBW1_DISK_BUDGET_BYTES or flight_dir is None
                or not self._store._is_valid_dir(state_dir) or not _can_use_sqlite_turnlog()):
            return False
        try:
            finfo = os.lstat(flight_dir)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return not FlightBundleStore._stat_is_link_or_reparse(finfo) and stat.S_ISDIR(finfo.st_mode)

    def _daemon_recorder(
        self, *, ensure_disk: bool = False, reserve_bytes: int = 65536,
    ) -> flight_recorder.CausalFlightRecorder:
        if not ensure_disk:
            with self._lock:
                rec = self._recorder
                if rec is not None and self._service.ready:
                    want_disk = (
                        self._tbw1_budget_bytes >= MIN_TBW1_DISK_BUDGET_BYTES
                        and self._store.flight_dir is not None
                        and _can_use_sqlite_turnlog()
                    )
                    if ((rec.turnlog_path is not None) == want_disk
                            and (not want_disk or (self._store._state_dir in self._store._verified_dirs
                                                   and self._store.flight_dir in self._store._verified_dirs))):
                        return rec
        with self._store_lock, self._lock:
            use_disk = self._disk_tbw1_eligible_locked()
            if (not ensure_disk and self._recorder is not None and self._service.ready
                    and (self._recorder.turnlog_path is not None) == use_disk):
                return self._recorder
            if use_disk and ensure_disk:
                try:
                    self._store.ensure_dirs()
                except OSError:
                    use_disk = False
            if use_disk:
                if ensure_disk:
                    self._rotate_tbw1_if_needed(reserve_bytes=reserve_bytes)
                daily_cap = min(DEFAULT_MAX_SSD_BYTES_PER_DAY, max(self._tbw1_budget_bytes, self._budget_bytes))
                rec = self._service.recorder(
                    "daemon", turnlog_dir=self._store.flight_dir,
                    max_ssd_bytes_per_day=daily_cap, require_ready=True,
                )
            else:
                rec = self._service.recorder("daemon-mem", turnlog_dir=None, require_ready=True)
            self._recorder = rec
            return rec

    def _cache_bundle_locked(
        self, bundle_id: str, bundle: FlightBundle, rubric_dict: dict[str, Any] | None,
        meta: dict[str, Any], *, disk_backed: bool, entry_bytes: int | None = None,
        max_ram_bytes: int | None = None,
    ) -> bool:
        prior = self._bundles.pop(bundle_id, None)
        if prior is not None: self._cache_ram_bytes = max(0, self._cache_ram_bytes - prior[3])
        if entry_bytes is None: entry_bytes = _bundle_cache_ram_bytes(bundle)
        cap = self._max_cache_ram_bytes if max_ram_bytes is None else max_ram_bytes
        if entry_bytes > cap: return disk_backed
        while self._bundles and (
            len(self._bundles) >= MAX_IN_MEMORY_BUNDLES
            or (self._cache_ram_bytes + entry_bytes) > cap
        ):
            _old_id, (_ob, _or, _om, old_ram) = self._bundles.popitem(last=False)
            self._cache_ram_bytes = max(0, self._cache_ram_bytes - old_ram)
            if not disk_backed: self._in_memory_evicted += 1
        self._bundles[bundle_id] = (bundle, rubric_dict, meta, entry_bytes)
        self._cache_ram_bytes += entry_bytes
        return True

    def _evict_from_cache_locked(self, bundle_id: str) -> None:
        old = self._bundles.pop(bundle_id, None)
        if old is not None:
            self._cache_ram_bytes = max(0, self._cache_ram_bytes - old[3])

    def _mark_finalized_locked(self, run_id: str) -> None:
        self._finalized_runs.pop(run_id, None)
        self._finalized_runs[run_id] = None
        while len(self._finalized_runs) > MAX_TRACKED_RUNS * 4:
            self._finalized_runs.popitem(last=False)

    def _commit_bundle(
        self, bundle_id: str, bundle: FlightBundle, receipt: flight_recorder.PromotionReceipt,
        *, source: str, rubric_dict: dict[str, Any] | None = None, skip_if_finalized: bool = False,
    ) -> tuple[bool, str, dict[str, Any]]:
        with self._lock:
            if skip_if_finalized and bundle_id in self._finalized_runs:
                return True, "superseded", {"bundle_id": bundle_id, "size_bytes": 0}
            store = self._store
        entry_bytes = _bundle_cache_ram_bytes(bundle)
        with self._store_lock:
            use_disk = store.flight_dir is not None and store._is_valid_dir(store._state_dir)
            seq = store.next_seq()
            hmac_key = store.get_or_create_hmac_key() if use_disk else (
                store.read_hmac_key() or store.get_or_create_hmac_key()
            )
        now = time.time()
        payload = _serialize_bundle_envelope(
            bundle_id, bundle, hmac_key=hmac_key, source=source, recorded_seq=seq, recorded_at=now,
            promoted=receipt.promoted, promotion_reason=receipt.reason, rubric_dict=rubric_dict,
        )
        meta = {
            "bundle_id": bundle_id, "source": source, "recorded_seq": seq, "recorded_at": now,
            "promoted": receipt.promoted, "promotion_reason": receipt.reason, "size_bytes": len(payload),
        }
        evicted_ids: list[str] = []
        with self._store_lock:
            with self._lock:
                if skip_if_finalized and bundle_id in self._finalized_runs:
                    return True, "superseded", {"bundle_id": bundle_id, "size_bytes": 0}
            if use_disk:
                ok, reason, _evicted = store.write_bundle(
                    bundle_id, payload, recorded_seq=seq, on_evict=evicted_ids.append,
                )
                if not ok:
                    if evicted_ids:
                        with self._lock:
                            for eid in evicted_ids:
                                self._evict_from_cache_locked(eid)
                    return False, reason, meta
            else:
                if len(payload) > MAX_BUNDLE_FILE_BYTES:
                    return False, "bundle_exceeds_max_file_bytes", meta
                if len(payload) > self._budget_bytes:
                    return False, "bundle_exceeds_budget", meta
            if use_disk and entry_bytes <= self._max_cache_ram_bytes:
                store.trim_summary_cache(self._max_cache_ram_bytes - entry_bytes)
            summary_bytes = store.summary_cache_bytes if use_disk else 0
            with self._lock:
                for eid in evicted_ids: self._evict_from_cache_locked(eid)
                superseded = skip_if_finalized and bundle_id in self._finalized_runs
                cached = True if superseded else self._cache_bundle_locked(
                    bundle_id, bundle, rubric_dict, meta, disk_backed=use_disk,
                    entry_bytes=entry_bytes, max_ram_bytes=max(0, self._max_cache_ram_bytes - summary_bytes),
                )
                cache_ram_now = self._cache_ram_bytes
            if use_disk: store.trim_summary_cache(max(0, self._max_cache_ram_bytes - cache_ram_now))
            if superseded: return True, "superseded", {"bundle_id": bundle_id, "size_bytes": 0}
            if not cached: return False, "bundle_exceeds_ram_cache_budget", meta
            return True, "ok", meta

    def _load_bundle(self, bundle_id: str, *, cold_reload: bool = False) -> tuple[
        FlightBundle | None, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
        drained = self._prelim.drain(timeout_s=2.0)
        with self._lock:
            if not drained and (bundle_id in self._finalizing_runs
                                or (bundle_id in self._live_runs and bundle_id not in self._bundles)):
                return None, None, None, {"code": "unavailable", "detail": "flight_drain_timeout", "bundle_id": bundle_id}
            if not cold_reload and bundle_id in self._bundles:
                self._bundles.move_to_end(bundle_id)
                b, r, m, _ram = self._bundles[bundle_id]
                return b, r, m, None
            store = self._store
        try:
            with self._store_lock:
                loaded = store.read_bundle(bundle_id)
        except ValueError as exc:
            return None, None, None, {"code": "bundle_corrupt", "detail": str(exc), "bundle_id": bundle_id}
        except OSError as exc:
            return None, None, None, {"code": "unavailable", "detail": f"bundle_read:{type(exc).__name__}"}
        if loaded is not None: return (*loaded, None)
        if not drained:
            return None, None, None, {"code": "unavailable", "detail": "flight_drain_timeout", "bundle_id": bundle_id}
        return None, None, None, {"code": "bundle_unknown", "bundle_id": bundle_id}

    # -- Automatic live DaemonControl run-lifecycle observation ----------------------------------

    def _workspace_capture_cap_bytes(self) -> int:
        return ws_capture.effective_capture_max_bytes(
            budget_bytes=self._budget_bytes, max_cache_ram_bytes=self._max_cache_ram_bytes,
            max_bundle_file_bytes=MAX_BUNDLE_FILE_BYTES,
        )

    def _capture_t0_for_hint(self, raw_ws: str) -> tuple[Path | None, ws_capture.WorkspaceTreeSnapshot | None, str | None]:
        return ws_capture.capture_contained_t0(
            raw_ws, self.allowed_workspace_roots(), state_dir=getattr(self._service, "_state_dir", None),
            flight_dir=self.flight_dir, max_total_bytes=self._workspace_capture_cap_bytes(),
        )

    def _attach_t1_diff(self, record: dict[str, Any]) -> None:
        ws_dir, t0_snap = record.get("workspace_dir"), record.get("t0_snapshot")
        if ws_dir is None or t0_snap is None:
            return
        ws_diff, err = ws_capture.capture_contained_t1_diff(
            ws_dir, t0_snap, self.allowed_workspace_roots(), state_dir=getattr(self._service, "_state_dir", None),
            flight_dir=self.flight_dir, max_total_bytes=self._workspace_capture_cap_bytes(),
        )
        if ws_diff is not None:
            record["workspace_diff"] = ws_diff
        elif err is not None:
            record["workspace_t1_error"] = err

    def on_run_pre_start(self, stage: str, token: str, params: Any) -> None:
        """Fail-safe pre-start observer capturing ``t0`` workspace state strictly before engine launch."""
        tokens = getattr(self._pre_start_local, "tokens", None)
        if stage == "after":
            if isinstance(tokens, list) and token in tokens:
                tokens.remove(token)
            with self._lock:
                leftover = self._pre_start_snapshots.pop(token, None)
                if leftover is not None:
                    self._live_snapshot_ram_bytes = max(0, self._live_snapshot_ram_bytes - leftover[3])
            return
        if stage != "before" or not isinstance(params, Mapping):
            return
        if not set(params).issubset({"tenant", "engine", "prompt", "client_key", "workspace_dir", "cwd"}):
            return
        if "client_key" in params and type(params["client_key"]) is not str:
            return
        if not all(type(params.get(k)) is str and params.get(k) for k in ("tenant", "engine", "prompt")):
            return
        raw_ws = ws_capture.extract_workspace_dir_from_run(params)
        if raw_ws is None or not self._service.enter_flight_op():
            return
        try:
            try:
                ws_dir, t0_snap, ws_err = self._capture_t0_for_hint(raw_ws)
            except Exception:  # noqa: BLE001 - fail-safe; record explicit refusal, never late post-launch t0
                log.debug("daemon flight pre-start workspace capture failed", exc_info=True)
                ws_dir, t0_snap, ws_err = None, None, "pre_start_capture_failed"
            snap_ram = ws_capture.snapshot_ram_bytes(t0_snap)
            if not isinstance(tokens, list):
                tokens = []
                self._pre_start_local.tokens = tokens
            with self._lock:
                if (prev := self._pre_start_snapshots.pop(token, None)) is not None:
                    self._live_snapshot_ram_bytes = max(0, self._live_snapshot_ram_bytes - prev[3])
                if t0_snap is not None and (self._live_snapshot_ram_bytes + snap_ram) > self._max_live_snapshot_ram_bytes:
                    ws_dir, t0_snap, ws_err, snap_ram = None, None, "live_snapshot_ram_budget_exceeded", 0
                self._pre_start_snapshots[token] = (ws_dir, t0_snap, ws_err, snap_ram)
                self._live_snapshot_ram_bytes += snap_ram
                while len(self._pre_start_snapshots) > MAX_TRACKED_RUNS:
                    _tok, evicted = self._pre_start_snapshots.popitem(last=False)
                    self._live_snapshot_ram_bytes = max(0, self._live_snapshot_ram_bytes - evicted[3])
            try:
                tokens.append(token)
            except BaseException:
                with self._lock:
                    if (rolled := self._pre_start_snapshots.pop(token, None)) is not None:
                        self._live_snapshot_ram_bytes = max(0, self._live_snapshot_ram_bytes - rolled[3])
                raise
        finally:
            self._service.leave_flight_op()

    def _consume_pre_start(self) -> tuple[bool, Path | None, ws_capture.WorkspaceTreeSnapshot | None, str | None, int]:
        tokens = getattr(self._pre_start_local, "tokens", None)
        if not isinstance(tokens, list) or not tokens:
            return False, None, None, None, 0
        token = tokens.pop()
        with self._lock:
            entry = self._pre_start_snapshots.pop(token, None)
            if entry is not None:
                self._live_snapshot_ram_bytes = max(0, self._live_snapshot_ram_bytes - entry[3])
        if entry is None:
            return False, None, None, None, 0
        return True, entry[0], entry[1], entry[2], entry[3]

    def _record_run_session(
        self, run_id: str, state_record: dict[str, Any], mount: Any, t0_prov: Any,
        ambient: AmbientBoundary, *, failed: bool, ensure_disk: bool, est_reserve: int,
    ) -> tuple[FlightBundle, flight_recorder.PromotionReceipt]:
        rec = self._daemon_recorder(ensure_disk=ensure_disk, reserve_bytes=est_reserve)
        session = rec.start_session(
            run_id, mount, mount.fork(mount.main), ambient_boundary=ambient, evidence_provenance=t0_prov,
        )
        try:
            session.read_file("/run/manifest.json")
            ws_capture.apply_workspace_diff_to_session(
                session, state_record.get("t0_snapshot"), state_record.get("workspace_diff"),
            )
            lifecycle_doc: dict[str, Any] = {
                "run_id": run_id, "tenant": state_record["tenant"], "engine": state_record["engine"],
                "state": state_record["state"], "events": list(state_record["events"]),
            }
            if state_record.get("workspace_t1_error"):
                lifecycle_doc["workspace_t1_error"] = state_record["workspace_t1_error"]
            session.write_file("/run/lifecycle.json", canonical_json(lifecycle_doc) + "\n")
            if state_record.get("result") is not None:
                session.write_file("/run/result.json", canonical_json(state_record["result"]) + "\n")
            for ev in state_record["events"]:
                session.record_tool_output(
                    ev["tool"], ev["output"], path=ev["path"], args=ev["args"], exit_code=ev["exit_code"],
                )
            bundle, receipt = session.finish(
                failed=failed, hard_task=failed, assistant_claim=state_record.get("claim", ""),
                cot_trace=state_record.get("cot_trace", ""), retain_mount_in_ring=False,
            )
            if ensure_disk and receipt.promoted and receipt.ssd_bytes_written > 0:
                self._rotate_tbw1_if_needed(reserve_bytes=0)
            return bundle, receipt
        except BaseException:
            session.abort()
            raise

    def _build_run_bundle(
        self, run_id: str, state_record: dict[str, Any], *, failed: bool = False, skip_if_finalized: bool = False,
    ) -> None:
        mount, t0_prov, est_reserve = ws_capture.prepare_run_mount_and_provenance(state_record)
        ambient = _redact_ambient(AmbientBoundary.create(
            permissions=("daemon.run", "vfs.read", "vfs.write"),
            feature_flags={"auto_flight_record": True, "workspace_capture": state_record.get("t0_snapshot") is not None},
            env_boundary={"DAEMON_ENGINE": state_record["engine"], "DAEMON_TENANT": state_record["tenant"]},
            target_constraints={"run_id": run_id},
        ))
        may_promote = failed or any(ev.get("exit_code", 0) != 0 for ev in state_record["events"])
        if may_promote:
            with self._tbw1_lock:
                bundle, receipt = self._record_run_session(
                    run_id, state_record, mount, t0_prov, ambient,
                    failed=failed, ensure_disk=True, est_reserve=est_reserve,
                )
        else:
            try:
                bundle, receipt = self._record_run_session(
                    run_id, state_record, mount, t0_prov, ambient,
                    failed=False, ensure_disk=False, est_reserve=est_reserve,
                )
            except flight_recorder.RecorderStoppedError:
                if not self._service.ready:
                    raise
                with self._tbw1_lock:
                    bundle, receipt = self._record_run_session(
                        run_id, state_record, mount, t0_prov, ambient,
                        failed=False, ensure_disk=False, est_reserve=est_reserve,
                    )
        ok, reason, _meta = self._commit_bundle(
            run_id, bundle, receipt, source="daemon_run", skip_if_finalized=skip_if_finalized,
        )
        if not ok and reason.startswith("bundle_exceeds_") and state_record.get("t0_snapshot") is not None:
            log.warning("workspace flight bundle %s exceeded %s; committing metadata digest summary", run_id, reason)
            fb_manifest = dict(state_record["manifest"])
            ws_meta = dict(fb_manifest["workspace"]) if isinstance(fb_manifest.get("workspace"), Mapping) else {}
            ws_meta["payload_omitted"] = reason
            if state_record.get("workspace_diff") is not None:
                ws_meta["t1_tree_sha256"] = state_record["workspace_diff"].t1_tree_sha256
            fb_manifest["workspace"] = ws_meta
            slim = {**state_record, "manifest": fb_manifest, "t0_snapshot": None, "workspace_diff": None}
            self._build_run_bundle(run_id, slim, failed=failed, skip_if_finalized=skip_if_finalized)

    def _take_live_run(self, valid_id: str, early_result: Any) -> dict[str, Any] | None:
        with self._lock:
            if valid_id in self._finalized_runs:
                return None
            record = self._live_runs.pop(valid_id, None)
            if record is None:
                if early_result is not None and self._early_results.get(valid_id) is not _EARLY_PUBLISH_FAILED:
                    self._early_results[valid_id] = early_result
                    while len(self._early_results) > MAX_TRACKED_RUNS:
                        self._early_results.popitem(last=False)
                return None
            self._live_snapshot_ram_bytes = max(0, self._live_snapshot_ram_bytes - record.get("snapshot_ram_bytes", 0))
            self._mark_finalized_locked(valid_id)
            self._finalizing_runs.add(valid_id)
            return record

    def _apply_result_to_record(
        self, valid_id: str, record: dict[str, Any], result: Any, *,
        method: str | None = None, term_state: str | None = None, failed: bool = False, is_stop: bool = False,
    ) -> bool:
        if result is _EARLY_PUBLISH_FAILED:
            term_state, failed = "result_publish_failed", True
            safe_result, claim, cot = None, "", ""
        else:
            res_failed, safe_result, claim, cot = ws_capture.safe_extract_result_metadata(result, max_prose_bytes=MAX_PROSE_BYTES)
            claim, cot = utf8_safe(claim, MAX_PROSE_BYTES), utf8_safe(cot, MAX_PROSE_BYTES)
            safe_result = safe_result and {k: utf8_safe(v) if type(v) is str else v for k, v in safe_result.items()}
            failed = failed or res_failed
        record["state"] = term_state or ("failed" if failed else "ended")
        record.update(result=safe_result, claim=claim, cot_trace=cot)
        args = {"terminal_state": record["state"]}
        if method:
            args["method"] = method
        record["events"].append({
            "tool": "daemon.run.stop" if is_stop else "daemon.run.finish",
            "path": "/run/lifecycle.json" if method or result is _EARLY_PUBLISH_FAILED else "/run/result.json",
            "args": args, "exit_code": 1 if failed else 0,
            "output": canonical_json({"run_id": valid_id, "state": record["state"], "failed": failed}),
        })
        return failed

    def on_run_event(self, method: str, params: Any, answer: Any) -> None:
        """Fail-safe observer registered on ``DaemonControl`` for ``run.start/status/stop``."""
        if not isinstance(answer, Mapping):
            return
        if not self._service.enter_flight_op():
            return
        try:
            run_id = _extract_run_id(params, answer)
            if run_id is None:
                return
            valid_id, err = validate_bundle_id(run_id, "run_id")
            if err is not None or valid_id is None:
                return
            if method == "run.start":
                code = answer.get("code")
                if code not in ("started", "start_unconfirmed", "start_failed") or answer.get("duplicate") is True:
                    return
                run = answer.get("run") if isinstance(answer.get("run"), Mapping) else {}
                tenant = str(run.get("tenant") or (params.get("tenant") if isinstance(params, Mapping) else "") or "default")
                engine = str(run.get("engine") or (params.get("engine") if isinstance(params, Mapping) else "") or "unknown")
                prompt_raw = params.get("prompt") if isinstance(params, Mapping) and type(params.get("prompt")) is str else ""
                prompt_sha = hashlib.sha256(prompt_raw.encode("utf-8", "replace")).hexdigest()
                run_state = "start_failed" if code == "start_failed" else str(run.get("state") or "running")
                failed = code == "start_failed"
                had_pre, ws_dir, t0_snap, ws_refused, snap_ram = self._consume_pre_start()
                if not had_pre and ws_capture.extract_workspace_dir_from_run(params) is not None:
                    ws_refused = "pre_start_capture_missing"
                manifest_doc: dict[str, Any] = {
                    "run_id": valid_id, "tenant": tenant, "engine": engine, "prompt_sha256": prompt_sha,
                }
                if t0_snap is not None:
                    manifest_doc["workspace"] = t0_snap.summary_dict()
                elif ws_refused is not None:
                    manifest_doc["workspace"] = {"status": "refused", "reason": ws_refused}
                record: dict[str, Any] = {
                    "run_id": valid_id, "tenant": tenant, "engine": engine, "state": run_state,
                    "manifest": manifest_doc, "workspace_dir": ws_dir, "t0_snapshot": t0_snap,
                    "workspace_diff": None, "snapshot_ram_bytes": 0,
                    "events": [{
                        "tool": "daemon.run.start", "path": "/run/lifecycle.json",
                        "args": {"engine": engine, "tenant": tenant, "code": str(code)},
                        "output": canonical_json({"code": str(code), "run_id": valid_id, "state": run_state}),
                        "exit_code": 1 if failed else 0,
                    }],
                    "result": None, "claim": "", "cot_trace": "",
                }
                with self._lock:
                    early_result = self._early_results.pop(valid_id, None)
                    observed = run.get("observed")
                    if isinstance(observed, Mapping) and observed.get("detail") == "result_publish_failed":
                        early_result = _EARLY_PUBLISH_FAILED
                    if (prior_live := self._live_runs.pop(valid_id, None)) is not None:
                        self._live_snapshot_ram_bytes = max(0, self._live_snapshot_ram_bytes - prior_live.get("snapshot_ram_bytes", 0))
                    finalized_now = failed or early_result is not None
                    if finalized_now:
                        if not failed:
                            failed = self._apply_result_to_record(valid_id, record, early_result)
                        self._mark_finalized_locked(valid_id)
                        self._finalizing_runs.add(valid_id)
                    else:
                        if snap_ram > 0:
                            if (self._live_snapshot_ram_bytes + snap_ram) <= self._max_live_snapshot_ram_bytes:
                                record["snapshot_ram_bytes"] = snap_ram
                                self._live_snapshot_ram_bytes += snap_ram
                            else:
                                record["workspace_dir"], record["t0_snapshot"] = None, None
                                record["manifest"]["workspace"] = {"status": "refused", "reason": "live_snapshot_ram_budget_exceeded"}
                        self._live_runs[valid_id] = record
                        while len(self._live_runs) > MAX_TRACKED_RUNS:
                            _rid, evicted_rec = self._live_runs.popitem(last=False)
                            self._live_snapshot_ram_bytes = max(0, self._live_snapshot_ram_bytes - evicted_rec.get("snapshot_ram_bytes", 0))
                    snapshot = {**record, "manifest": dict(record["manifest"]), "events": list(record["events"])}
                try:
                    if engine == "recursion_loop" and t0_snap is None and not failed:
                        if self._prelim.submit(valid_id, snapshot, False, finalized=finalized_now):
                            finalized_now = False
                            return
                    if finalized_now and code != "start_failed":
                        self._attach_t1_diff(snapshot)
                    self._build_run_bundle(valid_id, snapshot, failed=failed, skip_if_finalized=(not finalized_now))
                finally:
                    if finalized_now:
                        with self._lock:
                            self._finalizing_runs.discard(valid_id)
                return

            if method in ("run.status", "run.stop"):
                term_state, failed = _run_terminal_state(method, answer)
                if term_state is None:
                    return
                failure = _EARLY_PUBLISH_FAILED if term_state == "result_publish_failed" else None
                record = self._take_live_run(valid_id, failure)
                if record is None:
                    return
                try:
                    run = answer.get("run") if isinstance(answer.get("run"), Mapping) else {}
                    observed = run.get("observed")
                    is_stop = (method == "run.stop" or term_state in ("stopped", "stop_pending")
                               or (isinstance(observed, Mapping) and bool(observed.get("stop_requested"))))
                    failed = self._apply_result_to_record(
                        valid_id, record, failure if failure is not None else run.get("result"),
                        method=method, term_state=term_state, failed=failed, is_stop=is_stop,
                    )
                    self._attach_t1_diff(record)
                    self._build_run_bundle(valid_id, record, failed=failed)
                finally:
                    with self._lock:
                        self._finalizing_runs.discard(valid_id)
        except Exception:  # noqa: BLE001 - fail-safe: recorder errors never disrupt daemon control
            log.debug("daemon flight auto-record skipped after error on %s", method, exc_info=True)
        finally:
            self._service.leave_flight_op()

    def on_run_result(self, run_id: str, result: Any) -> None:
        """Fail-safe callback invoked when ``RouteStarter`` records a background run result."""
        if type(run_id) is not str:
            return
        if not self._service.enter_flight_op():
            return
        try:
            valid_id, err = validate_bundle_id(run_id, "run_id")
            if err is not None or valid_id is None:
                return
            record = self._take_live_run(valid_id, result)
            if record is None:
                return
            finalized_local = True
            try:
                failed = self._apply_result_to_record(valid_id, record, result)
                if not failed and record.get("engine") == "recursion_loop" and record.get("t0_snapshot") is None:
                    if self._prelim.submit(valid_id, record, False, finalized=True):
                        finalized_local = False
                        return
                self._attach_t1_diff(record)
                self._build_run_bundle(valid_id, record, failed=failed)
            finally:
                if finalized_local:
                    with self._lock:
                        self._finalizing_runs.discard(valid_id)
        except Exception:  # noqa: BLE001 - fail-safe
            log.debug("daemon flight result observer skipped for %s", run_id, exc_info=True)
        finally:
            self._service.leave_flight_op()

    # -- Control method dispatcher ---------------------------------------------------------------

    def dispatch(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if not self._service.enter_flight_op():
            detail = "daemon_closing" if getattr(self._service, "_stopping", False) else "service_starting"
            return {"code": "unavailable", "detail": detail}
        try:
            if self._prelim.has_pending(): self._prelim.drain(timeout_s=2.0)
            if method == "flight.status": return self.handle_status(params)
            if method == "flight.list": return self.handle_list(params)
            if method == "flight.record": return self.handle_record(params)
            if method == "flight.replay": return self.handle_replay(params)
            if method == "flight.grade": return self.handle_grade(params)
            return {"code": "method_unknown", "detail": str(method)}
        except (NameRefused, RecursionError) as exc:
            return {"code": "request_invalid", "detail": f"request_refused:{type(exc).__name__}"}
        except RuntimeError as exc:
            if "not ready" in str(exc) or "shut down" in str(exc):
                return {"code": "unavailable", "detail": "daemon_closing"}
            raise
        finally:
            self._service.leave_flight_op()

    def handle_status(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]: return flight_handlers.handle_status(self, params)
    def handle_list(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]: return flight_handlers.handle_list(self, params)
    def handle_record(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]: return flight_handlers.handle_record(self, params)
    def handle_replay(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]: return flight_handlers.handle_replay(self, params)
    def handle_grade(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]: return flight_handlers.handle_grade(self, params)
