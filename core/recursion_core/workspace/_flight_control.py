"""Live control-plane controller and daemon run-lifecycle flight recording.

Backs ``flight.status``, ``flight.list``, ``flight.record``, ``flight.replay``,
and ``flight.grade`` on ``WorkspaceFlightService`` and attaches fail-safe run
observers to ``DaemonControl`` / ``RouteStarter`` so real daemon runs record
bounded, HMAC-authenticated, secret-redacted causal flight bundles under
``<state_dir>/flight/`` (hard ceiling <= 500 MB across TBW1 and bundles).

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import collections
import hashlib
import logging
import os
import sqlite3
import stat
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from recursion_core.events import db as events_db
from recursion_core.events import hooks as events_hooks
from recursion_core.events import turnlog
from recursion_core.vfs import capture as vfs_capture
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _flight_handlers as flight_handlers
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace import flight_recorder
from recursion_core.workspace._flight_schema import (
    BUNDLES_SUBDIR,
    DEFAULT_FLIGHT_BUDGET_BYTES,
    DEFAULT_LIST_LIMIT,
    DEFAULT_MAX_CACHE_RAM_BYTES,
    FLIGHT_ENVELOPE_SCHEMA,
    FLIGHT_METHODS,
    FLIGHT_SUBDIR,
    HMAC_KEY_FILENAME,
    MAX_BUNDLE_FILE_BYTES,
    MAX_FLIGHT_BUDGET_BYTES,
    MAX_IN_MEMORY_BUNDLES,
    MAX_LIST_LIMIT,
    MAX_TRACKED_RUNS,
    MIN_FLIGHT_BUDGET_BYTES,
    MIN_TBW1_DISK_BUDGET_BYTES,
    MUTATING_FLIGHT_METHODS,
    WORKSPACES_SUBDIR,
    _bundle_cache_ram_bytes,
    _extract_run_id,
    _is_link_or_reparse,
    _redact_ambient,
    _run_terminal_state,
    validate_bundle_id,
    validate_contained_workspace_dir,
)
from recursion_core.workspace._flight_store import (
    FlightBundleStore,
    _serialize_bundle_envelope,
)
from recursion_core.workspace._types import (
    DEFAULT_MAX_RAM_BYTES,
    DEFAULT_MAX_SSD_BYTES_PER_DAY,
    AmbientBoundary,
    FlightBundle,
    canonical_json,
)

log = logging.getLogger(__name__)

__all__ = [
    "BUNDLES_SUBDIR",
    "DEFAULT_FLIGHT_BUDGET_BYTES",
    "DEFAULT_LIST_LIMIT",
    "DEFAULT_MAX_CACHE_RAM_BYTES",
    "FLIGHT_ENVELOPE_SCHEMA",
    "FLIGHT_METHODS",
    "FLIGHT_SUBDIR",
    "HMAC_KEY_FILENAME",
    "MAX_BUNDLE_FILE_BYTES",
    "MAX_FLIGHT_BUDGET_BYTES",
    "MAX_LIST_LIMIT",
    "MAX_TRACKED_RUNS",
    "MUTATING_FLIGHT_METHODS",
    "WORKSPACES_SUBDIR",
    "DaemonFlightController",
    "FlightBundleStore",
    "validate_bundle_id",
    "validate_contained_workspace_dir",
]


def _can_use_sqlite_turnlog() -> bool:
    if turnlog.fcntl is None and turnlog.msvcrt is None:
        return False
    return not events_db.sqlite_wal_affected(sqlite3.sqlite_version)


class DaemonFlightController:
    """Wires ``WorkspaceFlightService`` into live ``DaemonControl`` methods and run lifecycle."""

    def __init__(
        self,
        service: Any,
        *,
        budget_bytes: int = DEFAULT_FLIGHT_BUDGET_BYTES,
        workspace_roots: tuple[str | Path, ...] = (),
        max_cache_ram_bytes: int | None = None,
    ) -> None:
        if type(budget_bytes) is not int or not (MIN_FLIGHT_BUDGET_BYTES <= budget_bytes <= MAX_FLIGHT_BUDGET_BYTES):
            raise ValueError(f"flight_budget_bytes must be an int in [{MIN_FLIGHT_BUDGET_BYTES}, {MAX_FLIGHT_BUDGET_BYTES}]")
        if max_cache_ram_bytes is None:
            resolved_cache_ram = min(DEFAULT_MAX_CACHE_RAM_BYTES, budget_bytes)
        else:
            if type(max_cache_ram_bytes) is not int or not (MIN_FLIGHT_BUDGET_BYTES <= max_cache_ram_bytes <= DEFAULT_MAX_RAM_BYTES):
                raise ValueError(
                    f"max_cache_ram_bytes must be an int in [{MIN_FLIGHT_BUDGET_BYTES}, {DEFAULT_MAX_RAM_BYTES}]"
                )
            resolved_cache_ram = min(max_cache_ram_bytes, budget_bytes)
        self._service = service
        self._budget_bytes = budget_bytes
        self._max_cache_ram_bytes = resolved_cache_ram
        raw_tbw1 = min(DEFAULT_MAX_SSD_BYTES_PER_DAY, budget_bytes // 4)
        self._tbw1_budget_bytes = raw_tbw1 if raw_tbw1 >= MIN_TBW1_DISK_BUDGET_BYTES else 0
        self._extra_roots = tuple(Path(os.path.abspath(os.fspath(r))) for r in workspace_roots)
        self._lock = threading.RLock()
        self._tbw1_lock = threading.Lock()
        self._store: FlightBundleStore = FlightBundleStore(None, budget_bytes=budget_bytes)
        self._control: Any = None
        self._starter: Any = None
        # bundle_id -> (bundle, rubric_dict, meta, cache_ram_bytes)
        self._bundles: collections.OrderedDict[str, tuple[FlightBundle, dict[str, Any] | None, dict[str, Any], int]] = collections.OrderedDict()
        self._cache_ram_bytes = 0
        self._live_runs: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()
        self._early_results: collections.OrderedDict[str, Any] = collections.OrderedDict()
        self._finalized_runs: collections.OrderedDict[str, None] = collections.OrderedDict()
        self._in_memory_evicted = 0
        self._tbw1_rotations = 0

    @property
    def budget_bytes(self) -> int:
        return self._budget_bytes

    @property
    def max_cache_ram_bytes(self) -> int:
        return self._max_cache_ram_bytes

    @property
    def tbw1_budget_bytes(self) -> int:
        return self._tbw1_budget_bytes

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
        with self._lock:
            self._store = FlightBundleStore(state_dir, budget_bytes=self._budget_bytes)
            self._bundles.clear()
            self._cache_ram_bytes = 0
            self._live_runs.clear()
            self._early_results.clear()
            self._finalized_runs.clear()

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
            adder = getattr(control, "add_flight_observer", None)
            if callable(adder):
                adder(self.on_run_event)
        if starter is not None:
            add_res = getattr(starter, "add_result_observer", None)
            if callable(add_res):
                add_res(self.on_run_result)

    def start(self, context: Any) -> None:
        self.prepare(context)
        self.attach(context)

    def stop(self, context: Any = None) -> None:
        del context
        with self._lock:
            control, self._control = self._control, None
            starter, self._starter = self._starter, None
            self._bundles.clear()
            self._cache_ram_bytes = 0
            self._live_runs.clear()
            self._early_results.clear()
        if starter is not None:
            rem_res = getattr(starter, "remove_result_observer", None)
            if callable(rem_res):
                try:
                    rem_res(self.on_run_result)
                except Exception:  # noqa: BLE001
                    log.debug("failed to detach flight result observer", exc_info=True)
        if control is not None:
            remover = getattr(control, "remove_flight_observer", None)
            if callable(remover):
                try:
                    remover(self.on_run_event)
                except Exception:  # noqa: BLE001
                    log.debug("failed to detach flight run observer", exc_info=True)
            unreg = getattr(control, "unregister_control_method", None)
            if callable(unreg):
                for method in sorted(FLIGHT_METHODS):
                    try:
                        unreg(method, self.dispatch)
                    except Exception:  # noqa: BLE001
                        log.debug("failed to unregister flight method %s", method, exc_info=True)

    def _tbw1_base_path_locked(self) -> Path | None:
        flight_dir = self._store.flight_dir
        if flight_dir is None:
            return None
        return flight_dir / f"daemon-{events_hooks.TURNLOG_FILE}"

    def _tbw1_disk_bytes_locked(self) -> int:
        base = self._tbw1_base_path_locked()
        if base is None:
            return 0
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
        try:
            spent_today = persist.load_dwpd_ledger(base, day_ord)
        except ValueError:
            spent_today = used
        for candidate in (
            base,
            Path(f"{os.fspath(base)}-wal"),
            Path(f"{os.fspath(base)}-shm"),
            Path(f"{os.fspath(base)}.lock"),
        ):
            try:
                if os.path.lexists(candidate) and not _is_link_or_reparse(candidate):
                    os.unlink(candidate)
            except OSError:
                continue
        try:
            persist.save_dwpd_ledger(
                base,
                day_ord,
                spent_today,
                pending_bytes=0,
                pending_kind="",
                last_observed_files={"db": 0, "wal": 0, "shm": 0},
                last_observed_wal=persist.WalState(),
            )
        except OSError:
            pass
        self._tbw1_rotations += 1

    def _rotate_tbw1_if_needed(self, *, reserve_bytes: int = 0) -> None:
        """Enforce cumulative on-disk TBW1 and combined flight ceilings while preserving daily DWPD spend."""
        if self._tbw1_budget_bytes < MIN_TBW1_DISK_BUDGET_BYTES:
            return
        need = max(0, int(reserve_bytes))
        with self._lock:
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
        flight_dir = self._store.flight_dir
        state_dir = self._store._state_dir
        if (
            self._tbw1_budget_bytes < MIN_TBW1_DISK_BUDGET_BYTES
            or flight_dir is None
            or state_dir is None
            or not state_dir.is_dir()
            or _is_link_or_reparse(state_dir)
            or not _can_use_sqlite_turnlog()
        ):
            return False
        if os.path.lexists(flight_dir):
            if _is_link_or_reparse(flight_dir) or not stat.S_ISDIR(os.lstat(flight_dir).st_mode):
                return False
        return True

    def _daemon_recorder(
        self,
        *,
        ensure_disk: bool = False,
        reserve_bytes: int = 65536,
    ) -> flight_recorder.CausalFlightRecorder:
        with self._lock:
            use_disk = self._disk_tbw1_eligible_locked()
            if use_disk and ensure_disk:
                try:
                    self._store.ensure_dirs()
                except OSError:
                    use_disk = False
            if use_disk:
                if ensure_disk:
                    self._rotate_tbw1_if_needed(reserve_bytes=reserve_bytes)
                daily_cap = min(DEFAULT_MAX_SSD_BYTES_PER_DAY, max(self._tbw1_budget_bytes, self._budget_bytes))
                return self._service.recorder(
                    "daemon",
                    turnlog_dir=self._store.flight_dir,
                    max_ssd_bytes_per_day=daily_cap,
                    require_ready=True,
                )
            return self._service.recorder(
                "daemon-mem",
                turnlog_dir=None,
                require_ready=True,
            )

    def _cache_bundle_locked(
        self,
        bundle_id: str,
        bundle: FlightBundle,
        rubric_dict: dict[str, Any] | None,
        meta: dict[str, Any],
        *,
        disk_backed: bool,
    ) -> bool:
        prior = self._bundles.pop(bundle_id, None)
        if prior is not None:
            self._cache_ram_bytes = max(0, self._cache_ram_bytes - prior[3])
        entry_bytes = _bundle_cache_ram_bytes(bundle)
        if entry_bytes > self._max_cache_ram_bytes:
            # In disk mode, rely on cold disk reload instead of pinning oversized mounts in RAM.
            return disk_backed
        while self._bundles and (
            len(self._bundles) >= MAX_IN_MEMORY_BUNDLES
            or (self._cache_ram_bytes + entry_bytes) > self._max_cache_ram_bytes
        ):
            _old_id, (_ob, _or, _om, old_ram) = self._bundles.popitem(last=False)
            self._cache_ram_bytes = max(0, self._cache_ram_bytes - old_ram)
            if not disk_backed:
                self._in_memory_evicted += 1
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
        self,
        bundle_id: str,
        bundle: FlightBundle,
        receipt: flight_recorder.PromotionReceipt,
        *,
        source: str,
        rubric_dict: dict[str, Any] | None = None,
        skip_if_finalized: bool = False,
    ) -> tuple[bool, str, dict[str, Any]]:
        with self._lock:
            if skip_if_finalized and bundle_id in self._finalized_runs:
                return True, "superseded", {"bundle_id": bundle_id, "size_bytes": 0}
            seq = self._store.next_seq()
            now = time.time()
            use_disk = (
                self._store.flight_dir is not None
                and self._store._state_dir is not None
                and self._store._state_dir.is_dir()
            )
            hmac_key = self._store.get_or_create_hmac_key() if use_disk else (
                self._store.read_hmac_key() or self._store.get_or_create_hmac_key()
            )
            payload = _serialize_bundle_envelope(
                bundle_id,
                bundle,
                hmac_key=hmac_key,
                source=source,
                recorded_seq=seq,
                recorded_at=now,
                promoted=receipt.promoted,
                promotion_reason=receipt.reason,
                rubric_dict=rubric_dict,
            )
            meta = {
                "bundle_id": bundle_id,
                "source": source,
                "recorded_seq": seq,
                "recorded_at": now,
                "promoted": receipt.promoted,
                "promotion_reason": receipt.reason,
                "size_bytes": len(payload),
            }
            if use_disk:
                ok, reason, _evicted = self._store.write_bundle(
                    bundle_id,
                    payload,
                    recorded_seq=seq,
                    on_evict=self._evict_from_cache_locked,
                )
                if not ok:
                    return False, reason, meta
            else:
                if len(payload) > MAX_BUNDLE_FILE_BYTES:
                    return False, "bundle_exceeds_max_file_bytes", meta
                if len(payload) > self._budget_bytes:
                    return False, "bundle_exceeds_budget", meta
            cached = self._cache_bundle_locked(bundle_id, bundle, rubric_dict, meta, disk_backed=use_disk)
            if not cached:
                return False, "bundle_exceeds_ram_cache_budget", meta
            return True, "ok", meta

    def _load_bundle(
        self,
        bundle_id: str,
        *,
        cold_reload: bool = False,
    ) -> tuple[FlightBundle | None, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
        with self._lock:
            if not cold_reload and bundle_id in self._bundles:
                self._bundles.move_to_end(bundle_id)
                b, r, m, _ram = self._bundles[bundle_id]
                return b, r, m, None
            store = self._store
        try:
            loaded = store.read_bundle(bundle_id)
        except ValueError as exc:
            return None, None, None, {"code": "bundle_corrupt", "detail": str(exc), "bundle_id": bundle_id}
        except OSError as exc:
            return None, None, None, {"code": "unavailable", "detail": f"bundle_read:{type(exc).__name__}"}
        if loaded is not None:
            b, r, m = loaded
            return b, r, m, None
        return None, None, None, {"code": "bundle_unknown", "bundle_id": bundle_id}

    # -- Automatic live DaemonControl run-lifecycle observation ----------------------------------

    def _build_run_bundle(
        self,
        run_id: str,
        state_record: dict[str, Any],
        *,
        failed: bool = False,
        skip_if_finalized: bool = False,
    ) -> None:
        manifest_bytes = (canonical_json(state_record["manifest"]) + "\n").encode("ascii")
        mount = Mount(vfs_capture.snapshot_from_files({"/run/manifest.json": manifest_bytes}))
        ambient = _redact_ambient(AmbientBoundary.create(
            permissions=("daemon.run", "vfs.read", "vfs.write"),
            feature_flags={"auto_flight_record": True},
            env_boundary={"DAEMON_ENGINE": state_record["engine"], "DAEMON_TENANT": state_record["tenant"]},
            target_constraints={"run_id": run_id},
        ))
        may_promote = failed or any(ev.get("exit_code", 0) != 0 for ev in state_record["events"])
        with self._tbw1_lock:
            rec = self._daemon_recorder(ensure_disk=may_promote, reserve_bytes=65536)
            session = rec.start_session(run_id, mount, mount.fork(mount.main), ambient_boundary=ambient)
            try:
                session.read_file("/run/manifest.json")
                lifecycle_doc = {
                    "run_id": run_id,
                    "tenant": state_record["tenant"],
                    "engine": state_record["engine"],
                    "state": state_record["state"],
                    "events": list(state_record["events"]),
                }
                session.write_file("/run/lifecycle.json", canonical_json(lifecycle_doc) + "\n")
                if state_record.get("result") is not None:
                    session.write_file("/run/result.json", canonical_json(state_record["result"]) + "\n")
                for ev in state_record["events"]:
                    session.record_tool_output(
                        ev["tool"],
                        ev["output"],
                        path=ev["path"],
                        args=ev["args"],
                        exit_code=ev["exit_code"],
                    )
                bundle, receipt = session.finish(
                    failed=failed,
                    hard_task=failed,
                    assistant_claim=state_record.get("claim", ""),
                    retain_mount_in_ring=False,
                )
                if receipt.promoted and receipt.ssd_bytes_written > 0:
                    self._rotate_tbw1_if_needed(reserve_bytes=0)
            except BaseException:
                session.abort()
                raise
        self._commit_bundle(
            run_id,
            bundle,
            receipt,
            source="daemon_run",
            skip_if_finalized=skip_if_finalized,
        )

    def _apply_result_to_record(self, valid_id: str, record: dict[str, Any], result: Any) -> bool:
        failed = isinstance(result, Mapping) and (result.get("status") == "error" or result.get("code") is not None)
        safe_result = None
        if isinstance(result, Mapping):
            safe_result = {
                "status": str(result.get("status", "")),
                "code": str(result.get("code", "")) if result.get("code") is not None else None,
            }
        record["state"] = "failed" if failed else "ended"
        record["result"] = safe_result
        record["events"].append({
            "tool": "daemon.run.finish",
            "path": "/run/result.json",
            "args": {"terminal_state": record["state"]},
            "output": canonical_json({"run_id": valid_id, "state": record["state"], "failed": failed}),
            "exit_code": 1 if failed else 0,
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
                record: dict[str, Any] = {
                    "run_id": valid_id,
                    "tenant": tenant,
                    "engine": engine,
                    "state": run_state,
                    "manifest": {
                        "run_id": valid_id,
                        "tenant": tenant,
                        "engine": engine,
                        "prompt_sha256": prompt_sha,
                    },
                    "events": [{
                        "tool": "daemon.run.start",
                        "path": "/run/lifecycle.json",
                        "args": {"engine": engine, "tenant": tenant, "code": str(code)},
                        "output": canonical_json({"code": str(code), "run_id": valid_id, "state": run_state}),
                        "exit_code": 1 if failed else 0,
                    }],
                    "result": None,
                    "claim": "",
                }
                with self._lock:
                    early_result = self._early_results.pop(valid_id, None)
                    if early_result is not None and not failed:
                        failed = self._apply_result_to_record(valid_id, record, early_result)
                        self._mark_finalized_locked(valid_id)
                        finalized_now = True
                    elif failed:
                        self._mark_finalized_locked(valid_id)
                        finalized_now = True
                    else:
                        self._live_runs[valid_id] = record
                        while len(self._live_runs) > MAX_TRACKED_RUNS:
                            self._live_runs.popitem(last=False)
                        finalized_now = False
                    snapshot = {**record, "manifest": dict(record["manifest"]), "events": list(record["events"])}
                self._build_run_bundle(
                    valid_id,
                    snapshot,
                    failed=failed,
                    skip_if_finalized=(not finalized_now),
                )
                return

            if method in ("run.status", "run.stop"):
                term_state, failed = _run_terminal_state(method, answer)
                if term_state is None:
                    return
                with self._lock:
                    if valid_id in self._finalized_runs:
                        return
                    record = self._live_runs.pop(valid_id, None)
                    if record is None:
                        return
                    self._mark_finalized_locked(valid_id)
                run = answer.get("run") if isinstance(answer.get("run"), Mapping) else {}
                res = run.get("result")
                safe_result = None
                if isinstance(res, Mapping):
                    safe_result = {
                        "status": str(res.get("status", "")),
                        "code": str(res.get("code", "")) if res.get("code") is not None else None,
                    }
                record["state"] = term_state
                record["result"] = safe_result
                record["events"].append({
                    "tool": "daemon.run.stop" if method == "run.stop" else "daemon.run.finish",
                    "path": "/run/lifecycle.json",
                    "args": {"method": method, "terminal_state": term_state},
                    "output": canonical_json({"run_id": valid_id, "state": term_state, "failed": failed}),
                    "exit_code": 1 if failed else 0,
                })
                self._build_run_bundle(valid_id, record, failed=failed)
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
            with self._lock:
                if valid_id in self._finalized_runs:
                    return
                record = self._live_runs.pop(valid_id, None)
                if record is None:
                    self._early_results[valid_id] = result
                    while len(self._early_results) > MAX_TRACKED_RUNS:
                        self._early_results.popitem(last=False)
                    return
                self._mark_finalized_locked(valid_id)
            failed = self._apply_result_to_record(valid_id, record, result)
            self._build_run_bundle(valid_id, record, failed=failed)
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
            if method == "flight.status":
                return self.handle_status(params)
            if method == "flight.list":
                return self.handle_list(params)
            if method == "flight.record":
                return self.handle_record(params)
            if method == "flight.replay":
                return self.handle_replay(params)
            if method == "flight.grade":
                return self.handle_grade(params)
            return {"code": "method_unknown", "detail": str(method)}
        except RuntimeError as exc:
            if "not ready" in str(exc) or "shut down" in str(exc):
                return {"code": "unavailable", "detail": "daemon_closing"}
            raise
        finally:
            self._service.leave_flight_op()

    def handle_status(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return flight_handlers.handle_status(self, params)

    def handle_list(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return flight_handlers.handle_list(self, params)

    def handle_record(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return flight_handlers.handle_record(self, params)

    def handle_replay(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return flight_handlers.handle_replay(self, params)

    def handle_grade(self, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return flight_handlers.handle_grade(self, params)
