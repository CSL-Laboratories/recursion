"""Ordered, per-daemon composition of the Wave 3B services."""

from __future__ import annotations

import os, re, sys, threading
from collections.abc import Mapping
from contextlib import ExitStack
from . import _wave3b_rings

STAGE_ORDER = ("S0_dispatch", "S1_split_plane", "S2_preexec", "S3_lpac",
               "S4_cow", "S5_escrow", "S6_rings", "S7_fleet")
MODE_PY = "MODE_PY"
_DEFERRED = ("standby", "E_STAGE_DEFERRED")
REQUIRED_GRANTED_MASK = 0x2


class StageResult:
    __slots__ = ("name", "state", "reason")

    def __init__(self, name, state, reason=""):
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "state", state)
        object.__setattr__(self, "reason", reason)

    def __setattr__(self, name, value): raise AttributeError(f"cannot assign to field {name!r}")
    def __delattr__(self, name): raise AttributeError(f"cannot delete field {name!r}")
    def __repr__(self): return f"StageResult(name={self.name!r}, state={self.state!r}, reason={self.reason!r})"
    def __hash__(self): return hash((self.name, self.state, self.reason))

    def __eq__(self, other):
        if type(self) is not type(other): return NotImplemented
        return (self.name, self.state, self.reason) == (other.name, other.state, other.reason)


class Wave3BConfig:
    """Optional resources. Mappings accept the same keys and flat fleet options."""
    __slots__ = ("plane_b_writer", "plane_b_signers", "plane_a_path", "plane_a_key_provider", "plane_a_driver",
                 "lpac_profile", "lpac_backend", "lpac_granted_mask", "lpac_class46_calls", "lpac_slot",
                 "cow_workspace_src", "cow_options", "cow_strict", "escrow_ledger", "escrow_token",
                 "ring_options", "fleet", "fleet_required")

    def __init__(self, plane_b_writer=None, plane_b_signers=None, plane_a_path=None, plane_a_key_provider=None,
                 plane_a_driver=None, lpac_profile=None, lpac_backend=None, lpac_granted_mask=None,
                 lpac_class46_calls=0, lpac_slot=None, cow_workspace_src=None, cow_options=None, cow_strict=False,
                 escrow_ledger=None, escrow_token=None, ring_options=None, fleet=None, fleet_required=False):
        values = locals()
        for key in Wave3BConfig.__slots__:
            setattr(self, key, values[key])


class Wave3BRuntimeError(RuntimeError):
    def __init__(self, code, detail=""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _lazy_import_table():
    # One import per lookup. An unavailable tier cannot disable the other stages.
    def load(name):
        try:
            if name == "cow_linux": from recursion_core.vfs import cow_linux; return cow_linux
            if name == "cow_darwin": from recursion_core.vfs import cow_darwin; return cow_darwin
            if name == "cow_win32": from recursion_core.vfs import cow_win32; return cow_win32
            if name == "cow_substrate": from recursion_core.vfs import cow_substrate; return cow_substrate
            if name == "lpac_pool": from recursion_core.win32 import lpac_pool; return lpac_pool
            if name == "preexec_seam": from recursion_core.hostos import preexec_seam; return preexec_seam
            if name == "cua_escrow": from recursion_core.hostos import cua_escrow; return cua_escrow
            if name == "split_plane": from recursion_core.events import split_plane; return split_plane
            if name == "plane_b_ledger": from recursion_core.events import plane_b_ledger; return plane_b_ledger
            if name == "plane_a_telemetry": from recursion_core.events import plane_a_telemetry; return plane_a_telemetry
            if name == "_durable_io": from recursion_core.workspace import _durable_io; return _durable_io
            if name == "_ring_host_bridge": from recursion_core.plugin_host import _ring_host_bridge; return _ring_host_bridge
            if name == "_fleet_compose": from recursion_core.daemon import _fleet_compose; return _fleet_compose
            if name == "_native_dispatch": from recursion_core.plugin_security import _native_dispatch; return _native_dispatch
        except ImportError: return None

    return load


def _stage_event(result: StageResult) -> dict:
    return {
        "session_id": "run:wave3b_runtime",
        "run_id": None,
        "turn_id": None,
        "type": "state.changed",
        "source": "core",
        "trust": "trusted",
        "payload": {"stage": result.name, "state": result.state, "reason": result.reason},
    }


def _resolve_plane_b_writer(db, writer, signers, load):
    if writer is not None:
        return writer
    if db is None:
        return None
    for attr in ("write_plane_b", "plane_b_writer"):
        fn = getattr(db, attr, None)
        if callable(fn):
            return fn
    if callable(db):
        return db
    if callable(getattr(db, "append_entry", None)):
        ledger_mod = load("plane_b_ledger")
        if ledger_mod is None or not signers:
            raise Wave3BRuntimeError("E_PLANE_B_WRITER_ABSENT", "PlaneBLedger requires plane_b_signers")
        def write_ledger(result):
            body = ledger_mod._encode({"stage": result.name, "state": result.state, "reason": result.reason})
            env = ledger_mod.sign_dsse_envelope(ledger_mod.IN_TOTO_PAYLOAD_TYPE, body, signers)
            db.append_entry(env)
        return write_ledger
    if callable(getattr(db, "commit_ready", None)):
        return lambda result: db.commit_ready([_stage_event(result)], priority="log")
    raise Wave3BRuntimeError("E_PLANE_B_WRITER_ABSENT", "store exposes no append interface")


class _PlaneB:
    """The borrowed store exposes reads only. Stage publication uses its own authority."""

    def __init__(self, db, writer, signers=None, load=None, *, lock=None):
        self.read = getattr(db, "read", None)
        self.writer = _resolve_plane_b_writer(db, writer, signers, load or _lazy_import_table())
        self.stages = []
        self._lock = lock or threading.RLock()

    def record(self, result):
        with self._lock:
            if self.writer is not None:
                self.writer(result)
            self.stages.append(result)

    def append_entry(self, *args, **kwargs):
        raise Wave3BRuntimeError("E_PLANE_B_IMMUTABLE")

    close_batch_seal = append_entry


class _KeyProvider:
    def __init__(self, inner):
        self._inner = inner

    def get_key(self):
        try:
            return self._inner.get_key()
        except (OSError, RuntimeError, LookupError) as exc:
            if getattr(exc, "code", None) in ("E_PLANE_A_KEY", "E_PLANE_A_KEY_UNAVAILABLE"):
                raise
            raise Wave3BRuntimeError("E_PLANE_A_KEY_UNAVAILABLE", str(exc)) from exc


def _durable(operation, *args, latch, **options):
    dio = _lazy_import_table()("_durable_io")
    try:
        return getattr(dio, operation)(*args, latch=latch, **options)
    except dio.DurableIOError as exc:
        if exc.code == "E_DIO_TAINTED_EIO":
            raise Wave3BRuntimeError("E_DURABLE_FSYNC_TAINT", str(exc)) from exc
        if exc.code == "E_DIO_REPLACE_BUDGET_EXHAUSTED" and getattr(exc, "winerror", None) in (5, 32):
            raise Wave3BRuntimeError("E_DURABLE_NTFS_RETRY", str(exc)) from exc
        raise


def durable_replace(src, dst, *, latch, **options):
    if "budget_s" in options and options["budget_s"] < 15:
        raise ValueError("NTFS retry budget must be at least 15 seconds")
    return _durable("replace_atomic", src, dst, latch=latch, **options)


def durable_fsync(fd, *, latch):
    return _durable("fsync_or_taint", fd, latch=latch)


def _class46(value):
    if isinstance(value, Mapping):
        return any((_class46(k) and bool(v)) or _class46(v) for k, v in value.items())
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(map(_class46, value))
    text = re.sub(r"[^a-z0-9]", "", str(value).lower())
    return (text in ("46", "0x2e", "capability46") or "class46" in text or "tokenislessprivilegedappcontainer" in text
            or "ntquerysysteminformation46" in text or "gettokeninformation46" in text)


def _check_lpac(profile, backend):
    count = getattr(backend, "class46_calls", 0)
    if (_class46(profile) or (isinstance(count, (int, list, tuple)) and count)
            or _class46(getattr(backend, "calls", ()))):
        raise Wave3BRuntimeError("E_LPAC_CLASS46_BANNED", "prohibited token information class")


class _LpacGuard:
    """Recheck observations at both boundaries, including recycled workers."""

    def __init__(self, backend):
        self.backend = backend

    def __getattr__(self, name):
        return getattr(self.backend, name)

    def launch(self, slot, attributes, flags):
        _check_lpac(slot.capabilities, self.backend)
        self.backend.launch(slot, attributes, flags)
        _check_lpac(slot.capabilities, self.backend)

    def access_check(self, slot):
        _check_lpac(slot.capabilities, self.backend)
        result = self.backend.access_check(slot)
        _check_lpac(slot.capabilities, self.backend)
        return result

    def resume_thread(self, slot):
        _check_lpac(slot.capabilities, self.backend)
        self.backend.resume_thread(slot)
        _check_lpac(slot.capabilities, self.backend)


def _copy_tier(value):
    raw = value.value if hasattr(value, "value") else value
    name = str(raw).lower().replace("_", "-")
    return name in ("fuse", "fuse-overlayfs", "copy", "byte-copy", "full-copy")


class _CowGuard:
    """Reject a substituted copy backend at probe time, before provisioning."""

    def __init__(self, backend, cow):
        self.backend, self.cow = backend, cow
        self.tier = backend.tier

    def probe(self, src):
        if _copy_tier(self.tier):
            raise self.cow.CowRefused("E_COW_NO_FALLBACK")
        result = self.backend.probe(src)
        if _copy_tier(result.fs_type) or _copy_tier(result.tier):
            raise self.cow.CowRefused("E_COW_NO_FALLBACK")
        return result

    def __getattr__(self, name):
        return getattr(self.backend, name)


def _dispatch_mode(dispatch):
    if hasattr(dispatch, "resolve"):
        mode = dispatch.resolve()
        if mode == MODE_PY and dispatch.dispatch_mode() == "auto" and (loaded := sys.modules.get("csl_recursion_native")) is not None:
            from recursion_core import _native
            skew = (dispatch._version_skew(loaded) if dispatch._is_lockstep_module(loaded)
                    else dispatch._has_static(loaded, "BUILD_TAG") and (
                        type(getattr(loaded, "BUILD_TAG", None)) is not str or loaded.BUILD_TAG != _native.build_tag()))
            if skew:
                raise Wave3BRuntimeError("E_NATIVE_VERSION_SKEW")
        return mode
    # The per-operation dispatcher exposes the checked probe on older builds.
    from recursion_core import _native
    if dispatch.dispatch_mode() == "0":
        return MODE_PY
    native = dispatch._probe_checked()
    loaded = sys.modules.get(_native.MODULE)
    if loaded is not None and getattr(loaded, "BUILD_TAG", None) != _native.build_tag():
        raise Wave3BRuntimeError("E_NATIVE_VERSION_SKEW")
    if native is None and dispatch.dispatch_mode() == "1":
        raise Wave3BRuntimeError("E_NATIVE_UNAVAILABLE")
    return MODE_PY if native is None else "MODE_NATIVE_ACCEL"


def _stage_property(stage, attr, clear_attrs=None, reset_none=()):
    # A deferred resource belongs to its original stack, regardless of first-use order.
    missing = object()
    cleanup_attrs = (attr,) if clear_attrs is None else clear_attrs

    def rollback(self, attempt, exc):
        for name in cleanup_attrs:
            if hasattr(self, name):
                delattr(self, name)
        for name in reset_none:
            setattr(self, name, None)
        try:
            attempt.close()
        except BaseException as cleanup:
            exc.add_note(f"stage cleanup failed: {type(cleanup).__name__}: {cleanup}")

    @property
    def get(self):
        with self._lock:
            value = getattr(self, attr, missing)
            if value is not missing:
                return value
            if self._lazy and not self._closed and stage in self._stage_res:
                if stage in self._initializing:
                    raise Wave3BRuntimeError("E_STAGE_REENTRANT", stage)
                self._initializing.add(stage)
                attempt = ExitStack()
                try:
                    state, reason = getattr(self, "_" + stage)(attempt)
                except BaseException as exc:
                    rollback(self, attempt, exc)
                    try:
                        self.plane_b.record(StageResult(stage, "failed", getattr(exc, "code", type(exc).__name__)))
                    except BaseException as pub:
                        exc.add_note(f"failure publication failed: {type(pub).__name__}: {pub}")
                    raise
                finally:
                    self._initializing.discard(stage)
                try:
                    self.plane_b.record(StageResult(stage, state, reason))
                    if self._closed:
                        raise Wave3BRuntimeError("E_RUNTIME_CLOSED", stage)
                except BaseException as exc:
                    rollback(self, attempt, exc)
                    raise
                self._stage_res[stage].push(attempt.pop_all())
            return getattr(self, attr, None)
    return get


class Wave3BRuntime:
    native_mode = _stage_property("S0_dispatch", "_native_mode")
    plane_a = _stage_property("S1_split_plane", "_plane_a", ("_plane_a", "_split_plane"))
    split_plane = _stage_property("S1_split_plane", "_split_plane", ("_plane_a", "_split_plane"))
    cow_backend = _stage_property("S4_cow", "_cow_backend", ("_cow_backend",), ("_cow",))
    escrow_ledger = _stage_property("S5_escrow", "_escrow_ledger", ("_escrow_ledger",), ("_escrow",))
    fleet = _stage_property("S7_fleet", "_fleet")

    def __init__(self, cfg=None, db_handle=None, *, lazy=False):
        # A shallow copy keeps injected handles and callbacks in their original ownership.
        if isinstance(cfg, Wave3BConfig):
            self.cfg = {key: getattr(cfg, key) for key in Wave3BConfig.__slots__}
        elif hasattr(cfg, "__dataclass_fields__"):
            self.cfg = {key: getattr(cfg, key) for key in cfg.__dataclass_fields__ if hasattr(cfg, key)}
        else:
            self.cfg = {} if cfg is None else dict(cfg)
        self._lazy = bool(lazy) and not self.cfg
        self._stage_res = {}
        self._load = _lazy_import_table()
        self._stack, self._lock = ExitStack(), threading.RLock()
        self.plane_b = _PlaneB(db_handle, self.cfg.get("plane_b_writer"),
                               self.cfg.get("plane_b_signers"), self._load, lock=self._lock)
        self.stage_results = self.plane_b.stages
        self.started_stages: list[str] = []
        self.shutdown_order: list[str] = []
        self._closed = self._draining = False
        self._teardown_cbs = []
        self._ring_teardowns, self._next_ring_compact, self._ring_ops = {}, 64, 0
        self._preexec, self._preexec_ready, self.lpac_pool = None, False, None
        self._cow = self._cow_resources = self._escrow = self._ring_resources = None
        self._pending_rings, self._initializing = set(), set()
        self._owner_pid = os.getpid()
        self.escrow_token = self.cfg.get("escrow_token")
        self.rings = {}

    def _check_pid(self):
        if os.getpid() != self._owner_pid:
            raise Wave3BRuntimeError("E_NATIVE_FORK_POISONED", "inherited runtime")

    def _stop(self, name, resources):
        self.shutdown_order.append(name)
        resources.close()

    def _start(self):
        for name in STAGE_ORDER:
            resources = ExitStack()
            try:
                state, reason = getattr(self, "_" + name)(resources, self._lazy)
            except BaseException as exc:
                code = getattr(exc, "code", type(exc).__name__)
                try:
                    resources.close()
                except BaseException as cleanup:
                    exc.add_note(f"stage rollback failed: {type(cleanup).__name__}: {cleanup}")
                try:
                    self.plane_b.record(StageResult(name, "failed", code))
                except BaseException as pub:
                    exc.add_note(f"failure publication failed: {type(pub).__name__}: {pub}")
                if name == "S7_fleet" and code == "E_FLEET_QUOTA_LOCK" and not self.cfg.get("fleet_required"):
                    continue
                if isinstance(exc, Wave3BRuntimeError) or not hasattr(exc, "code"):
                    raise
                raise Wave3BRuntimeError(code, getattr(exc, "detail", "")) from exc
            if state != "skipped":
                self._stage_res[name] = resources
                self.started_stages.append(name)
                self._stack.callback(self._stop, name, resources)
            self.plane_b.record(StageResult(name, state, reason))
        return self

    def _drain_teardown(self):
        pending = []
        first_err = None
        batch = list(self._teardown_cbs)
        self._teardown_cbs.clear()
        while batch:
            cb = batch.pop()
            try:
                cb()
            except BaseException as exc:
                pending.append(cb)
                if first_err is None:
                    first_err = exc
        if pending:
            pending.reverse()
            self._teardown_cbs[:0] = pending
        return first_err

    def shutdown(self):
        self._check_pid()
        with self._lock:
            was_closed, self._closed = self._closed, True
            if self._draining:
                return
            self._draining = True
            try:
                first_err = self._drain_teardown()
                if not was_closed:
                    try:
                        self._stack.close()
                    except BaseException as exc:
                        if first_err is None:
                            first_err = exc
                        else:
                            first_err.add_note(f"stack shutdown failed: {type(exc).__name__}: {exc}")
                if first_err is not None:
                    raise first_err
            finally:
                self._draining = False

    def _S0_dispatch(self, resources, lazy=False):
        if lazy and (mode := os.environ.get("RECURSION_NATIVE", "").strip()) != "1":
            if mode != "0" and (loaded := sys.modules.get("csl_recursion_native")) is not None:
                from recursion_core import _native
                if (dispatch := sys.modules.get("recursion_core.plugin_security._native_dispatch")) is not None:
                    skew = (dispatch._version_skew(loaded) if dispatch._is_lockstep_module(loaded)
                            else dispatch._has_static(loaded, "BUILD_TAG") and loaded.BUILD_TAG != _native.build_tag())
                else:
                    # Inspect only the static tag. Dispatch checks installed metadata on first use.
                    try: fields = object.__getattribute__(loaded, "__dict__")
                    except AttributeError: fields = {}
                    if "BUILD_TAG" not in fields:
                        fields = next((cls.__dict__ for cls in type(loaded).__mro__ if "BUILD_TAG" in cls.__dict__), {})
                    tag = fields.get("BUILD_TAG")
                    skew = (isinstance(loaded, type(sys)) or "BUILD_TAG" in fields) and (
                        type(tag) is not str or tag != _native.build_tag())
                if skew:
                    self._native_mode = MODE_PY
                    return "degraded", "E_NATIVE_VERSION_SKEW"
            return _DEFERRED
        dispatch = self._load("_native_dispatch")
        if dispatch is None:
            raise Wave3BRuntimeError("E_NATIVE_UNAVAILABLE", "dispatcher unavailable")
        try:
            self._native_mode = _dispatch_mode(dispatch)
        except RuntimeError as exc:
            if (dispatch.dispatch_mode() != "auto"
                    or getattr(exc, "code", None) not in ("E_NATIVE_VERSION_SKEW", "E_FT_GIL_REENABLED")):
                raise
            import logging
            logging.getLogger(__name__).warning("%s", exc.code)
            self._native_mode = MODE_PY
            return "degraded", exc.code
        return "ready", ""

    def _S1_split_plane(self, resources, lazy=False):
        if lazy: return _DEFERRED
        split = self._load("split_plane")
        telemetry = self._load("plane_a_telemetry")
        path = self.cfg.get("plane_a_path")
        provider = self.cfg.get("plane_a_key_provider")
        wrapped = _KeyProvider(provider) if (path and provider is not None and callable(getattr(provider, "get_key", None))) else provider
        try:
            plane_a = telemetry.open_plane_a(path, key_provider=wrapped if path else None,
                                             driver=self.cfg.get("plane_a_driver"))
        except (OSError, RuntimeError, LookupError) as exc:
            if getattr(exc, "code", None) not in ("E_PLANE_A_KEY", "E_PLANE_A_KEY_UNAVAILABLE"):
                raise
            plane_a = split.NullTelemetry()
        resources.callback(plane_a.close)
        self._plane_a, self._split_plane = plane_a, split.SplitPlane(plane_a, self.plane_b)
        if isinstance(plane_a, split.NullTelemetry):
            return "degraded", "E_PLANE_A_KEY_UNAVAILABLE"
        return "ready", ""

    def _S2_preexec(self, resources, lazy=False):
        if lazy:
            if not os.path.isfile(os.path.join(os.path.dirname(os.path.dirname(__file__)), "hostos", "preexec_seam.py")):
                raise Wave3BRuntimeError("E_PREEXEC_SEAM_MISSING")
            self._preexec_ready = True
        else:
            self._load_preexec()
        resources.callback(setattr, self, "_preexec_ready", False)
        resources.callback(setattr, self, "_preexec", None)
        self.assert_preexec_ready()
        return _DEFERRED if lazy else ("ready", "")

    def _load_preexec(self):
        try:
            seam = self._load("preexec_seam")
            if not self._valid_preexec(seam):
                raise Wave3BRuntimeError("E_PREEXEC_SEAM_MISSING")
            seam.scrub_env({})
        except BaseException:
            self._preexec_ready = False
            raise
        self._preexec = seam

    @staticmethod
    def _valid_preexec(seam):
        return callable(getattr(seam, "spawn_via_trampoline", None)) and callable(getattr(seam, "scrub_env", None))

    @property
    def preexec(self):
        with self._lock:
            if not self._closed and self._preexec_ready and self._preexec is None:
                try: self._load_preexec()
                except BaseException as exc:
                    if self._lazy:
                        self.plane_b.record(StageResult("S2_preexec", "failed", getattr(exc, "code", type(exc).__name__)))
                    raise
                if self._lazy:
                    try:
                        self.plane_b.record(StageResult("S2_preexec", "ready", ""))
                    except BaseException:
                        self._preexec = None
                        raise
                    if self._closed:
                        self._preexec = None
            return self._preexec

    def assert_preexec_ready(self):
        with self._lock:
            if self._closed or not (self._preexec_ready if self._preexec is None else self._valid_preexec(self._preexec)):
                raise Wave3BRuntimeError("E_PREEXEC_SEAM_MISSING")

    def spawn(self, spec, **options):
        self._check_pid()
        with self._lock:
            self.assert_preexec_ready()
            seam = self.preexec
            self.assert_preexec_ready()
            if not self._valid_preexec(seam):
                raise Wave3BRuntimeError("E_PREEXEC_SEAM_MISSING")
        # Release _lock before spawning so child process creation cannot block shutdown.
        return seam.spawn_via_trampoline(spec, **options)

    def _S3_lpac(self, resources, lazy=False):
        cfg = self.cfg
        profile = dict(cfg.get("lpac_profile") or {})
        backend = cfg.get("lpac_backend")
        profile_check = {k: v for k, v in profile.items() if k != "worker_argv"}
        requests = {k: (profile_check if k == "lpac_profile" else v) for k, v in cfg.items()
                    if k.startswith("lpac_") and v is not None
                    and k not in ("lpac_backend", "lpac_slot", "lpac_granted_mask")}
        if not requests.get("lpac_class46_calls"):
            requests.pop("lpac_class46_calls", None)
        mask = cfg.get("lpac_granted_mask")
        if not requests and backend is None and mask is None:
            if sys.platform != "win32": return "skipped", "non_win32"
            if lazy: return _DEFERRED
        _check_lpac(requests, backend)
        lpac = self._load("lpac_pool")
        if lpac is None:
            raise Wave3BRuntimeError("E_LPAC_PLATFORM")
        if mask is None:
            mask = profile.get("granted_mask", REQUIRED_GRANTED_MASK)
        if type(mask) is not int or mask != REQUIRED_GRANTED_MASK or lpac.REQUIRED_GRANTED_MASK != REQUIRED_GRANTED_MASK:
            slot = cfg.get("lpac_slot")
            if slot is not None:
                slot.state = lpac.SlotState.QUARANTINED
            raise Wave3BRuntimeError("E_LPAC_ACCESSCHECK_UNEXPECTED")
        options = {k: profile[k] for k in ("pool_size", "capabilities", "allowed_capabilities", "worker_argv")
                   if k in profile}
        # Constructing the native backend requires a real Windows host. A policy-only
        # boot validates capabilities without provisioning a worker or opening jobs.
        provision = backend is not None or bool(options.get("worker_argv"))
        try:
            pool = lpac.LpacPool(backend=backend if provision else object(), **options)
            if provision:
                self.assert_preexec_ready()
                pool.backend = _LpacGuard(pool.backend)
                resources.callback(pool.close)
                self.lpac_pool = pool
                pool.provision_slot()
        except lpac.LpacRefused as exc:
            if exc.code in ("E_LPAC_ACCESSCHECK", "E_LPAC_ACCESS_MASK"):
                raise Wave3BRuntimeError("E_LPAC_ACCESSCHECK_UNEXPECTED", exc.detail) from exc
            raise
        return "ready", ""

    def _S4_cow(self, resources, lazy=False):
        if self._cow_resources is None:
            self._cow_resources = resources
        if lazy: return _DEFERRED
        self._cow = self._load("cow_substrate")
        cfg = self.cfg
        src = cfg.get("cow_workspace_src")
        options = dict(cfg.get("cow_options") or {})
        system = str(options.get("platform_override") or sys.platform).lower()
        mod_suffix = "linux" if system.startswith("linux") else ("win32" if system.startswith("win") else system)
        self._cow_backend = self._load("cow_" + mod_suffix)
        if cfg.get("cow_fallback"):
            options["fallback"] = cfg["cow_fallback"]
        if src is not None or cfg.get("cow_strict") or options.get("fallback"):
            self.cow_handle = self.provision_cow(src, **options)
            return "ready", ""
        if self._cow is None or self._cow_backend is None:
            return "standby", "E_COW_TIER_UNAVAILABLE"
        return "standby", ""

    def provision_cow(self, src, n_files=0, isolation="adversarial", *, fallback=None, **options):
        self._check_pid()
        if fallback or _copy_tier(options.get("fs_type_override")):
            raise Wave3BRuntimeError("E_COW_NO_FALLBACK", "copy and FUSE fallback prohibited")
        with self._lock:
            backend = self.cow_backend
            if self._closed or src is None or self._cow is None or self._cow_resources is None:
                raise Wave3BRuntimeError("E_COW_TIER_UNAVAILABLE")
            try:
                if options.get("backends") is not None:
                    options["backends"] = [_CowGuard(b, self._cow) for b in options["backends"]]
                elif backend is None:
                    raise Wave3BRuntimeError("E_COW_TIER_UNAVAILABLE")
                handle = self._cow.select(src, n_files, isolation, **options)
            except self._cow.CowRefused as exc:
                raise Wave3BRuntimeError(exc.code, exc.detail) from exc

            def release_handle(h=handle):
                try:
                    h.release()
                except BaseException:
                    self._teardown_cbs.append(h.release)
                    raise

            if self._closed:
                err = Wave3BRuntimeError("E_COW_TIER_UNAVAILABLE", "runtime closed during provision")
                try:
                    release_handle()
                except BaseException as cleanup:
                    err.add_note(f"cow release failed: {type(cleanup).__name__}: {cleanup}")
                raise err
            self._cow_resources.callback(release_handle)
            return handle

    def _S5_escrow(self, resources, lazy=False):
        if lazy: return _DEFERRED
        self._escrow = self._load("cua_escrow")
        self._escrow_ledger = self.cfg.get("escrow_ledger") or self._escrow.EscrowLedger()
        return "ready", ""

    def verify_escrow_target(self, l1, l2, l3, l4, l5, *, token=None):
        """Check a previously authorized, reserved capability against one live snapshot."""
        self._check_pid()
        import copy
        with self._lock:
            tok = self.escrow_token if token is None else token
            cap_id = tok.get("cap_id") if isinstance(tok, Mapping) else getattr(tok, "cap_id", None)
            ledger = self.escrow_ledger
            escrow = self._escrow
            if self._closed or not cap_id or ledger is None or escrow is None:
                raise Wave3BRuntimeError("E_CUA_ESCROW_LAYER", "missing active capability")
            try:
                if ledger.state_of(cap_id) != escrow.EscrowState.TRANSIT:
                    ledger.dispatch(cap_id)
                try:
                    snapshot = {}
                    for layer in (l1, l2, l3, l4, l5):
                        if not isinstance(layer, Mapping) or not layer or snapshot.keys() & layer.keys():
                            raise ValueError("missing or overlapping evidence")
                        snapshot.update(copy.deepcopy(dict(layer)))
                    nonce = snapshot.get("chromium_frame_token")
                    if type(nonce) is bytes:
                        snapshot["chromium_frame_token"] = nonce.hex()
                    proof = snapshot.get("crop_digest")
                    if not isinstance(proof, Mapping) or not any(
                            isinstance(proof.get(k), str) and re.fullmatch("[0-9a-fA-F]{64}", proof[k])
                            for k in ("hex", "digest", "value")):
                        raise ValueError("invalid crop digest")
                    escrow.verify_five_layers(tok, snapshot)
                except BaseException:
                    ledger.quarantine(cap_id, "E_CUA_ESCROW_LAYER")
                    raise
                return ledger.commit(cap_id)
            except (escrow.EscrowError, TypeError, ValueError, AttributeError, KeyError) as exc:
                raise Wave3BRuntimeError("E_CUA_ESCROW_LAYER", getattr(exc, "code", str(exc))) from exc

    def _S6_rings(self, resources, lazy=False):
        self._ring_resources = resources
        resources.callback(self.rings.clear)
        return "ready", ""

    def plugin_phase(self, plugin_host=None, **kwargs):
        self._check_pid()
        options = self.cfg.get("ring_options")
        if options is None and not kwargs:
            return None
        with self._lock:
            self.assert_preexec_ready()
            bridge = self._load("_ring_host_bridge")
            if bridge is None:
                raise Wave3BRuntimeError("E_RING_LEASE_REFUSED", "ring host bridge unavailable")
            merged = {**(options or {}), **kwargs, "fallback_to_pipe": True}
            pid = merged.get("plugin_id")
            if pid is None:
                pid = getattr(plugin_host, "_plugin_id", None) or getattr(plugin_host, "plugin_id", None)
            merged["plugin_id"] = pid
            existing = self.rings.get(pid)
            if pid in self._pending_rings or (existing is not None and existing.state != bridge.DETACHED):
                raise Wave3BRuntimeError("E_RING_LEASE_REFUSED", "duplicate active plugin_id")
            existing = None
            self._pending_rings.add(pid)
            try:
                attachment = None
                att_id = None

                def release():
                    if attachment is None:
                        return
                    if plugin_host is not None:
                        bridge.detach(plugin_host, expected=attachment)
                    else:
                        attachment.detach()
                    with self._lock:
                        if att_id is not None:
                            self._ring_teardowns.pop(att_id, None)
                        if self.rings.get(attachment.plugin_id) is attachment:
                            self.rings.pop(attachment.plugin_id, None)

                try:
                    attachment = bridge.attach(plugin_host, **merged)
                    att_id = id(attachment)
                    self.assert_preexec_ready()
                    cur = self.rings.get(attachment.plugin_id)
                    if cur is not None and cur is not attachment and cur.state != bridge.DETACHED:
                        raise Wave3BRuntimeError("E_RING_LEASE_REFUSED", "duplicate active plugin_id")
                    _wave3b_rings.retire_before_publish(self, cur, attachment, att_id, plugin_host)
                    cur = None
                    self.assert_preexec_ready()
                    if self._closed or self._draining:
                        raise Wave3BRuntimeError("E_PREEXEC_SEAM_MISSING")
                    cur = self.rings.get(attachment.plugin_id)
                    if cur is not None and cur is not attachment and cur.state != bridge.DETACHED:
                        raise Wave3BRuntimeError("E_RING_LEASE_REFUSED", "duplicate active plugin_id")
                    self.rings[attachment.plugin_id] = attachment
                    self._ring_teardowns[att_id] = (release, attachment, plugin_host, bridge)
                    self._teardown_cbs.append(release)
                    return attachment
                except BaseException as exc:
                    if attachment is not None:
                        _wave3b_rings.drop_teardown_cbs(self._teardown_cbs, (release,))
                        if att_id is not None:
                            self._ring_teardowns.pop(att_id, None)
                        if self.rings.get(attachment.plugin_id) is attachment:
                            self.rings.pop(attachment.plugin_id, None)
                        try:
                            release()
                        except BaseException as cleanup:
                            self._teardown_cbs.append(release)
                            exc.add_note(f"ring rollback failed: {type(cleanup).__name__}: {cleanup}")
                    raise
            finally:
                self._pending_rings.discard(pid)

    def _S7_fleet(self, resources, lazy=False):
        if lazy: return _DEFERRED
        fleet = self._load("_fleet_compose")
        cfg = self.cfg.get("fleet")
        self._fleet = fleet.compose_fleet(self.cfg if cfg is None else cfg)
        resources.callback(self._fleet.close)
        return "ready", ""


def compose(cfg=None, db_handle=None, *, lazy=False) -> Wave3BRuntime:
    runtime = Wave3BRuntime(cfg, db_handle, lazy=lazy)
    try:
        return runtime._start()
    except BaseException as exc:
        try:
            runtime.shutdown()
        except BaseException as cleanup:
            exc.add_note(f"runtime rollback failed: {type(cleanup).__name__}: {cleanup}")
        raise


def plugin_phase(runtime_or_host=None, **kwargs):
    if isinstance(runtime_or_host, Wave3BRuntime):
        return runtime_or_host.plugin_phase(**kwargs)
    host = kwargs.pop("plugin_host", runtime_or_host)
    if not kwargs:
        return None
    bridge = _lazy_import_table()("_ring_host_bridge")
    kwargs["fallback_to_pipe"] = True
    return bridge.attach(host, **kwargs)
