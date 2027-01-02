"""Capability probing, wire boundaries and process-local turn reservations."""
from __future__ import annotations

import base64, hashlib, hmac, json, math, os, stat, sys, threading, time, weakref
from collections import deque
from collections.abc import Iterator, Mapping
from contextlib import nullcontext
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from recursion_core.approvals.effect_card import EffectApproval

E_WIRE_FINGERPRINT = "E_WIRE_FINGERPRINT"
E_WIRE_VERSION = "E_WIRE_VERSION"
E_WIRE_HANDSHAKE = "E_WIRE_HANDSHAKE"
E_WIRE_SCHEMA_EPOCH = "E_WIRE_SCHEMA_EPOCH"
E_WIRE_ADMISSION = "E_WIRE_ADMISSION"
E_WIRE_NOT_ADMITTED = "E_WIRE_NOT_ADMITTED"
E_WIRE_CROSSOVER = "E_WIRE_CROSSOVER"
E_WIRE_BACKPRESSURE = "E_WIRE_BACKPRESSURE"
E_WIRE_NO_TERMINAL_FRAME = "E_WIRE_NO_TERMINAL_FRAME"
E_WIRE_EXIT_AFTER_TERMINAL = "E_WIRE_EXIT_AFTER_TERMINAL"
E_WIRE_REMOVED_SURFACE = "E_WIRE_REMOVED_SURFACE"
E_WIRE_FENCE_PATH = "E_WIRE_FENCE_PATH"
MAX_FRAME_BYTES, Q_MAX, T_MAX = 1_048_576, 64, 8
EFFECT_CARD_SCHEMA = "csl.effect-card/v1"
CAUSAL_RING_SCHEMA = "csl.causal-ring/v2"
SAVI_DECISION_SCHEMA = "csl.savi-decision/v1"
ADMITTED_WIRE_SCHEMAS = frozenset({EFFECT_CARD_SCHEMA, CAUSAL_RING_SCHEMA})
CODEX_TERMINAL = "turn/completed"
CODEX_APPROVALS = {
    "execCommandApproval": ("command.exec", "approved", "denied"),
    "applyPatchApproval": ("file.patch", "approved", "denied"),
    "item/commandExecution/requestApproval": ("command.exec", "accept", "decline"),
    "item/fileChange/requestApproval": ("file.patch", "accept", "decline"),
}


class WireAdmissionError(RuntimeError):
    def __init__(self, error_code: str, detail: str = ""):
        self.code, self.detail = error_code, detail
        super().__init__(error_code, detail)


@dataclass(frozen=True)
class ProbeReport:
    adapter_name: str
    binary_path: str
    binary_sha256: str
    version: str
    handshake_ok: bool
    schema_epoch: str
    tokens_spent: int = 0


@dataclass(frozen=True)
class AdmissionDecision:
    admitted: bool
    adapter_name: str
    agent_count: int
    schema_epoch: str
    token_hex: str
    reason_code: str | None = None
    issued_at_ms: int = 0


@dataclass(frozen=True)
class TurnInput:
    turn_id: str
    prompt: str
    tools: tuple = ()
    response_format: dict | None = None
    metadata: dict | None = None


@dataclass(frozen=True)
class WireEvent:
    kind: str
    payload: dict
    schema_epoch: str = ""
    is_terminal: bool = False


@dataclass(frozen=True)
class TerminalResult:
    ok: bool
    exit_code: int
    terminal_frame: dict | None
    stop_reason: str = ""
    error_code: str | None = None
    limit: dict | None = None
    text: str = ""


@dataclass(frozen=True)
class SpawnSlot:
    slot_id: str
    workdir: str = ""
    env: dict | None = None
    isolation: str = "non_adversarial"


class WireAdapter(Protocol):
    name: str
    def probe(self) -> ProbeReport: ...
    def start(self, slot: SpawnSlot): ...
    def send(self, s, turn: TurnInput) -> None: ...
    def events(self, s) -> Iterator[WireEvent]: ...
    def finish(self, s) -> TerminalResult: ...


def _canonicalize_bytes(obj) -> bytes:
    try:
        from recursion_core.plugin_security import _native_dispatch
    except ImportError:
        _native_dispatch = None
    if _native_dispatch is not None:
        return _native_dispatch.impl("jcs_canonicalize")(obj)
    from recursion_core.plugin_security.canonical import canonical
    return canonical(obj)


def build_permission_effect_card(params, *, adapter_name="acp", action="tool.request", target_ref="",
                                 gate_kind="process", signer=None, binding=None, issued_at_ms=None):
    """Sign the complete request. Only a separate human decision authorizes it."""
    from recursion_core.approvals import effect_card
    from recursion_core.plugin_security import signing
    key = signer if signer is not None else signing.signing_backend()[0].generate()
    public = base64.urlsafe_b64encode(key.public_key().public_bytes_raw()).decode().rstrip("=")
    proposer = dict(principal_id="agent:wire", principal_kind="agent", key_alg="ed25519", pubkey_b64u=public)
    cid = str(int.from_bytes(os.urandom(8), "big"))
    call = dict(kind="engine_tool", engine=adapter_name, run_id=cid, session_id=None, tool=action, cwd=None, input=params)
    digest = effect_card.bound_call_digest("engine_tool", call)
    card = dict(schema=EFFECT_CARD_SCHEMA, canon=effect_card.CANON_PROFILE, proposer=proposer, card_id=cid,
                issued_at_ms=time.time_ns() // 1_000_000 if issued_at_ms is None else issued_at_ms,
                effect=dict(action=action, target=dict(kind="file" if gate_kind == "filesystem" else "process",
                                                       ref=target_ref or adapter_name),
                            params=params, call_digest=digest, reversible=False),
                gate=dict(kind=gate_kind, risk="high"), plan_assumptions=[],
                prose=dict(policy="collapsed", line_count=0, lines=[],
                           digest="sha256:" + hashlib.sha256(b"[]").hexdigest()),
                binding=binding or dict(session_id=cid, branch_id="0", epoch_id="0",
                                        fork_nonce=os.urandom(16).hex(), verdict_binding_digest=digest))
    raw = effect_card.sign_card(card, key)
    verified = effect_card.verify(raw, expected_call_digest=digest, trusted_proposers={"agent:wire": ("ed25519", public)})
    return json.loads(verified.canonical)


def record_wire_telemetry(plane, table="pa_event", **fields):
    from recursion_core.events import split_plane
    record = plane.record if isinstance(plane, split_plane.PlaneAWriteHandle) else plane.record_telemetry
    return record(table, **fields)


def prepare_wire_spawn(argv, *, slot: SpawnSlot, lpac_slot=None, pass_fds=()):
    from recursion_core.hostos import preexec_seam
    from recursion_core.win32 import lpac_pool
    # A str is a sequence of its characters, so "cmd" would run "c".
    if (not slot.slot_id or type(argv) is not list and type(argv) is not tuple or not argv
            or any(type(arg) is not str or "\0" in arg for arg in argv)
            or lpac_slot is not None and lpac_slot.state != lpac_pool.SlotState.IDLE):
        raise WireAdmissionError(E_WIRE_ADMISSION, "invalid spawn slot or argv")
    return preexec_seam.TrampolineSpec(argv[0], tuple(argv), preexec_seam.scrub_env(slot.env or {}),
                                        keep_fds=(0, 1, 2, *pass_fds))


def validate_ring_frame_crc(data: bytes) -> int:
    from recursion_core.plugin_host import shm_ring
    return shm_ring.crc32c_masked(data)


def select_wire_workspace(src, n_files, isolation="non_adversarial", **kwargs):
    from recursion_core.vfs import cow_substrate
    return cow_substrate.select(Path(src), n_files, cow_substrate.Isolation(isolation), **kwargs)


def _windows_fd(path, ctypes):
    import msvcrt
    from ctypes import wintypes as w
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    api.CreateFileW.restype = w.HANDLE
    # GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT
    handle = w.HANDLE(api.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x00200000, None))
    if handle.value == w.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        info = (w.DWORD * 13)()  # BY_HANDLE_FILE_INFORMATION begins with dwFileAttributes
        if not api.GetFileInformationByHandle(handle, info) or info[0] & 0x410 or api.GetFileType(handle) != 1:
            raise WireAdmissionError(E_WIRE_FINGERPRINT, "expected a regular file")
        # Transfer ownership, preserving the sharing restrictions until the stream closes.
        return msvcrt.open_osfhandle(handle.value, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except BaseException:
        api.CloseHandle(handle)
        raise


class AnchoredBinary:
    """Keep one verified file open until the last use of its executable path."""

    def __init__(self, binary_path):
        self.path = binary_path

    def __enter__(self):
        import ctypes
        try:
            path = Path(self.path)
            if not path.is_absolute():
                raise WireAdmissionError(E_WIRE_FINGERPRINT, "absolute path required")
            before = os.lstat(path)
            if not stat.S_ISREG(before.st_mode) or getattr(before, "st_file_attributes", 0) & 0x400:
                raise WireAdmissionError(E_WIRE_FINGERPRINT, "expected a regular file")
            windows = os.name == "nt" and hasattr(ctypes, "WinDLL")
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            fd = _windows_fd(path, ctypes) if windows else os.open(path, flags | getattr(os, "O_NONBLOCK", 0))
            try:
                self._file = os.fdopen(fd, "rb")
            except BaseException:
                os.close(fd)
                raise
            self.fd = None if windows else fd
            self.exec_path, self.pass_fds = str(path), ()
            if os.name == "posix" and os.path.exists(f"/proc/self/fd/{fd}"):
                self.exec_path, self.pass_fds = f"/proc/self/fd/{fd}", (fd,)
            self._identity = os.fstat(fd)
            if not stat.S_ISREG(self._identity.st_mode) or not os.path.samestat(before, self._identity):
                raise WireAdmissionError(E_WIRE_FINGERPRINT, "binary changed")
            self.digest = self._hash()
            return self
        except (OSError, ValueError, TypeError, WireAdmissionError) as exc:
            if hasattr(self, "_file"):
                self._file.close()
            raise WireAdmissionError(E_WIRE_FINGERPRINT) from exc

    def _hash(self):
        self._file.seek(0)
        return hashlib.file_digest(self._file, "sha256").hexdigest()

    def verify_unchanged(self):
        try:
            current = os.fstat(self._file.fileno())
            # A read-only sharing mode excludes other writers for the lifetime
            # of the Windows handle. Unlocked descriptors also need a content check.
            if (os.path.samestat(self._identity, current) and os.path.samestat(os.lstat(self.path), current)
                    and (self.fd is None or self.digest == self._hash())):
                return
        except (OSError, ValueError) as exc:
            raise WireAdmissionError(E_WIRE_FINGERPRINT) from exc
        raise WireAdmissionError(E_WIRE_FINGERPRINT, "binary changed")

    def __exit__(self, *args):
        try:
            self.verify_unchanged()
        finally:
            self._file.close()


def open_binary_anchored(binary_path) -> AnchoredBinary:
    return AnchoredBinary(binary_path)


def hash_binary_anchored(binary_path: str | Path) -> str:
    with open_binary_anchored(binary_path) as anchored:
        return anchored.digest


def build_override_card(action, params, *, signer, gate_kind="security", target_ref="", issued_at_ms=None):
    return build_permission_effect_card(params, action=action, signer=signer, gate_kind=gate_kind,
                                        target_ref=target_ref, issued_at_ms=issued_at_ms)


def _card_bytes(value):
    from recursion_core.approvals import effect_card as cards
    if isinstance(value, (cards.EffectCard, cards.EffectApproval)):
        return value.canonical
    return cards.jcs_bytes(value) if isinstance(value, dict) else value


def verify_override_approval(override_card, approval, *, expected_action: str, expected_params: Mapping,
                             trusted_proposers: Mapping, trusted_approvers: Mapping, replay_ledger,
                             gate_kind: str = "security", now_ms: int | None = None,
                             card_ttl_ms: int = 300_000) -> EffectApproval:
    from recursion_core.approvals import effect_card as cards
    if not trusted_proposers or not trusted_approvers or not isinstance(replay_ledger, (Path, cards.ApprovalReplayGate)):
        raise ValueError("pinned authorities and replay ledger required")
    now = time.time_ns() // 1_000_000 if now_ms is None else now_ms
    card = cards.verify(_card_bytes(override_card), trusted_proposers=trusted_proposers)
    proposed = cards.parse_strict_jcs(card.canonical)
    effect, issued = proposed["effect"], proposed["issued_at_ms"]
    if (proposed["gate"]["kind"] != gate_kind or effect["action"] != expected_action
            or cards.jcs_bytes(effect["params"]) != cards.jcs_bytes(dict(expected_params))
            or type(card_ttl_ms) is not int or not issued <= now <= issued + card_ttl_ms):
        raise ValueError("override scope or lifetime mismatch")
    decision = cards.verify_approval(_card_bytes(approval), card, trusted_approvers=trusted_approvers,
                                     replay_ledger=replay_ledger, now_ms=now)
    if decision.decision != "approve" or decision.issued_at_ms < issued:
        raise ValueError("override not approved")
    return decision


def _require_override(code, action, params, override_card=None, override_approval=None, *,
                      trusted_proposers=None, trusted_approvers=None, replay_ledger=None):
    try:
        verify_override_approval(override_card, override_approval, expected_action=action, expected_params=params,
                                 trusted_proposers=trusted_proposers, trusted_approvers=trusted_approvers,
                                 replay_ledger=replay_ledger)
    except (RuntimeError, ValueError, TypeError, KeyError, OSError, AttributeError) as exc:
        raise WireAdmissionError(code) from exc


def probe_cli_binary(binary_path, *, adapter_name="acp", pinned_fingerprints, pinned_schema_epoch,
                     runner=None, handshake_fn=None, timeout_s=10, override_card=None, override_approval=None,
                     trusted_proposers=None, trusted_approvers=None, replay_ledger=None) -> ProbeReport:
    # Every option is named above, so a misspelled one is a TypeError before the binary is opened.
    options = dict(locals())
    with open_binary_anchored(options.pop("binary_path")) as anchored:
        return _probe_anchored(anchored, **options)


def _probe_anchored(anchored, *, adapter_name="acp", pinned_fingerprints, pinned_schema_epoch,
                    runner=None, handshake_fn=None, timeout_s=10, **override) -> ProbeReport:
    from recursion_core.routes.acp_adapter import probe_capabilities
    if anchored.digest not in pinned_fingerprints:
        params = dict(adapter_name=adapter_name, fingerprint=anchored.digest)
        _require_override(E_WIRE_FINGERPRINT, "wire.fingerprint_override", params, **override)
    return probe_capabilities(anchored, adapter_name, pinned_schema_epoch, runner, handshake_fn, timeout_s)


def evaluate_terminal_invariant(terminal_frame, frame_valid, exit_code) -> TerminalResult:
    if terminal_frame is not None and frame_valid:
        if type(exit_code) is not int or exit_code != 0:
            err = WireAdmissionError(E_WIRE_EXIT_AFTER_TERMINAL)
            err.terminal_frame = terminal_frame
            raise err
        return TerminalResult(True, 0, terminal_frame, terminal_frame.get("stopReason", ""))
    if exit_code == 0:
        raise WireAdmissionError(E_WIRE_NO_TERMINAL_FRAME)
    return TerminalResult(False, exit_code, None, "", E_WIRE_NO_TERMINAL_FRAME)


def _has_integral_float(value):
    # JCS already converts safe integral floats to ints. Any left exceed MAX_INT.
    pending = [value]
    while pending:
        item = pending.pop()
        if type(item) is dict:
            pending.extend(item.values())
        elif type(item) is list:
            pending.extend(item)
        elif type(item) is float and item.is_integer():
            return True
    return False


def _native_frame_parser(size, max_bytes):
    mode = os.environ.get("RECURSION_NATIVE", "").strip()
    if mode == "0" or type(max_bytes) is not int or max_bytes > MAX_FRAME_BYTES:
        return None
    if mode != "1" and size < 4096 and (size < 512 or sys.modules.get("csl_recursion_native") is None):
        return None
    from recursion_core.plugin_security import _native_dispatch as nd
    fn = nd._native_or_none("jcs_parse_strict", *nd._raw_and_mode()[::-1])
    if fn is not None and fn is not nd._parse_strict:
        return fn, nd.RFC
    return None


def _decode_frame(raw, max_bytes=MAX_FRAME_BYTES):
    from recursion_core.approvals.effects import EffectRefused, read_json_strict
    try:
        # Text is never shorter in UTF-8. Do not encode what is already over the limit.
        if type(raw) is str and len(raw) <= max_bytes:
            raw = raw.encode()
        # A subclass can report any length.
        if type(raw) is not bytes and type(raw) is not bytearray or not 0 < len(raw) <= max_bytes:
            raise WireAdmissionError(E_WIRE_ADMISSION, "invalid frame size")
        parser = _native_frame_parser(len(raw), max_bytes)
        if parser is None:
            return read_json_strict(raw.decode("utf-8"))
        fn, profile = parser
        # The parser can release the GIL. Inspect the same bytes it parsed.
        if type(raw) is bytearray:
            raw = bytes(raw)
        try:
            value = fn(raw, profile=profile, max_bytes=max_bytes)
        except Exception as exc:
            code = getattr(exc, "code", None)
            if code is None and isinstance(exc, ValueError):
                code = str(exc)
            if not isinstance(code, str) or not code.startswith("E_JCS_"):
                raise
            # Preserve the Python refusal cause, but never admit a disputed frame.
            read_json_strict(raw.decode("utf-8"))
            raise WireAdmissionError(E_WIRE_ADMISSION) from exc
        if (b"." in raw or b"e" in raw or b"E" in raw) and _has_integral_float(value):
            raise WireAdmissionError(E_WIRE_ADMISSION)
        return value
    except (EffectRefused, UnicodeError) as exc:
        raise WireAdmissionError(E_WIRE_ADMISSION) from exc


def cli_frames(frames):
    for msg in frames:
        msg = msg if isinstance(msg, dict) else _decode_frame(msg)
        if not isinstance(msg, dict):
            raise WireAdmissionError(E_WIRE_ADMISSION)
        yield msg


def admit_wire_frame(raw_frame: bytes, *, max_bytes: int = MAX_FRAME_BYTES) -> dict:
    frame = None if type(raw_frame) is str else _decode_frame(raw_frame, max_bytes)
    if type(frame) is dict and type(frame.get("schema")) is str and frame["schema"] in ADMITTED_WIRE_SCHEMAS:
        return frame
    raise WireAdmissionError(E_WIRE_ADMISSION, "unknown schema")


def _is_number(value: object) -> bool:
    # Identity, not membership: a metaclass __eq__ can equal any type.
    return type(value) is int or type(value) is float


def _savi_pass(record, alpha):
    if not isinstance(record, Mapping) or not len(record) <= 7:
        return False
    # Judge one snapshot of exact types: a live mapping can answer each lookup differently.
    record, required = dict(record), {"schema", "gate", "verdict", "e_value_str"}
    if (not required <= set(record) <= required | {"candidate_id", "e_value", "e_plus"}
            or any(type(record.get(k, "-")) is not str or not record.get(k, "-").strip() for k in (*required, "candidate_id"))
            or record["schema"] != SAVI_DECISION_SCHEMA or record["verdict"] != "PASS"):
        return False
    try:
        value = float(record["e_value_str"])
    except (ValueError, OverflowError):
        return False
    return (math.isfinite(value) and repr(value) == record["e_value_str"] and value >= 1.0 / alpha
            and all(_is_number(record[k]) and record[k] == value for k in ("e_value", "e_plus") if k in record))


def _validate_crossover_inputs(agent_count, alpha):
    if type(agent_count) is not int or agent_count <= 0:
        raise WireAdmissionError(E_WIRE_ADMISSION)
    # A count with no JSON number cannot be signed into a decision.
    if not _is_number(alpha) or not 0 < alpha < 1 or agent_count >= 2**53:
        raise WireAdmissionError(E_WIRE_CROSSOVER, "invalid alpha or agent count")


def check_crossover(agent_count: int, *, savi_record: Mapping | None = None, alpha=0.05, override_card=None,
                    override_approval=None, trusted_proposers=None, trusted_approvers=None, replay_ledger=None) -> bool:
    _validate_crossover_inputs(agent_count, alpha)
    if agent_count > 1 and not _savi_pass(savi_record, alpha):
        _require_override(E_WIRE_CROSSOVER, "wire.crossover_override", {"agent_count": agent_count},
                          override_card, override_approval, trusted_proposers=trusted_proposers,
                          trusted_approvers=trusted_approvers, replay_ledger=replay_ledger)
    return True


def blocking_idle_wait(wake_event: threading.Event, timeout: float | None = None) -> tuple[bool, int]:
    # A finite negative timeout polls once. The float bounds refuse NaN, -inf and an int no float can hold.
    if timeout is not None and not (_is_number(timeout) and -sys.float_info.max <= timeout <= threading.TIMEOUT_MAX):
        raise WireAdmissionError(E_WIRE_BACKPRESSURE, "invalid timeout")
    return wake_event.wait(timeout), 0


_lock = threading.RLock()
_issuers = weakref.WeakKeyDictionary()


def _authenticate(decision, adapter_name):
    with _lock:
        if (type(decision) is AdmissionDecision and type(adapter_name) is str and decision.admitted
                and decision.adapter_name == adapter_name):
            try:
                issuer, agent_id = _issuers.get(decision, (None, None))
                if issuer and hmac.compare_digest(decision.token_hex, issuer._tag(decision)):
                    return issuer, agent_id
            except (TypeError, ValueError):
                pass
    raise WireAdmissionError(E_WIRE_NOT_ADMITTED)


def verify_admission(decision: AdmissionDecision | None, adapter_name: str) -> AdmissionDecision:
    issuer, agent_id = _authenticate(decision, adapter_name)
    if issuer._airlock is not None:
        issuer._airlock.check_turn(agent_id)
    return decision


class FleetAdmissionController:
    check_crossover = staticmethod(check_crossover)
    blocking_idle_wait = staticmethod(blocking_idle_wait)

    def __init__(self, *, t_max: int = T_MAX, q_max: int = Q_MAX, quota_broker=None, airlock=None):
        if type(t_max) is not int or not 1 <= t_max <= T_MAX or type(q_max) is not int or not 1 <= q_max <= Q_MAX:
            raise WireAdmissionError(E_WIRE_BACKPRESSURE, "invalid capacity")
        self._t_max, self._q_max, self._quota_broker, self._airlock = t_max, q_max, quota_broker, airlock
        self._admit_lock, self._state_lock = threading.RLock(), threading.RLock()
        self._secret, self._queue, self._active = os.urandom(32), deque(), weakref.WeakSet()

    def _rlock(self, obj):
        lk = getattr(obj, "_lock", None) if obj is not None else None
        return lk if type(lk) is type(self._admit_lock) else nullcontext()

    def _cwnd(self, val):
        val = self._quota_broker.cwnd_sum() if self._quota_broker is not None else val
        if not _is_number(val) or not 0 <= val <= sys.float_info.max:
            raise WireAdmissionError(E_WIRE_BACKPRESSURE, "nonfinite cwnd_sum")
        return int(val)

    @property
    def queued(self):
        with self._state_lock:
            return len(self._queue)

    def enqueue_turn(self, request_id):
        # dequeue_turn answers None for an empty queue, so None is not a request.
        if type(request_id) is not str or not 0 < len(request_id) <= 4096:
            raise WireAdmissionError(E_WIRE_ADMISSION, "invalid request id")
        with self._state_lock:
            if len(self._queue) >= self._q_max:
                raise WireAdmissionError(E_WIRE_BACKPRESSURE)
            self._queue.append(request_id)

    def dequeue_turn(self):
        with self._state_lock:
            return self._queue.popleft() if self._queue else None

    @property
    def inflight(self):
        with self._state_lock:
            return len(self._active)

    def _tag(self, d):
        nonce = d.token_hex[:32]
        raw = json.dumps([nonce, d.admitted, d.adapter_name, d.agent_count, d.schema_epoch,
                          d.reason_code, d.issued_at_ms]).encode()
        return nonce + hmac.digest(self._secret, raw, "sha256").hex()

    def admit_turn(self, adapter_name, *, agent_count=1, probe_report=None, savi_record=None,
                   cwnd_sum=1, t_max=None, alpha=0.05, agent_id=None, override_card=None, override_approval=None,
                   trusted_proposers=None, trusted_approvers=None, replay_ledger=None) -> AdmissionDecision:
        _validate_crossover_inputs(agent_count, alpha)
        if (type(adapter_name) is not str or not adapter_name
                or self._airlock is not None and (type(agent_id) is not str or not agent_id)):
            raise WireAdmissionError(E_WIRE_ADMISSION)
        if self._airlock is not None:
            self._airlock.check_turn(agent_id)
        if probe_report is not None and (
                type(probe_report) is not ProbeReport or probe_report.handshake_ok is not True
                or type(probe_report.schema_epoch) is not str or type(probe_report.adapter_name) is not str
                or probe_report.adapter_name != adapter_name or probe_report.tokens_spent):
            raise WireAdmissionError(E_WIRE_ADMISSION)
        with self._admit_lock, self._rlock(self._quota_broker):
            cap = self._t_max if t_max is None else t_max
            inflight = self.inflight
            if type(cap) is not int or not 1 <= cap <= self._t_max or self.queued >= self._q_max or inflight >= cap:
                raise WireAdmissionError(E_WIRE_BACKPRESSURE)
            limit = min(cap, self._cwnd(cwnd_sum))
            if self.queued >= self._q_max or inflight >= limit:
                raise WireAdmissionError(E_WIRE_BACKPRESSURE)
            # Crossover consumes the nonce. Later enqueues cannot revoke this admission.
            check_crossover(agent_count, savi_record=savi_record, alpha=alpha, override_card=override_card,
                            override_approval=override_approval, trusted_proposers=trusted_proposers,
                            trusted_approvers=trusted_approvers, replay_ledger=replay_ledger)
            limit_now = min(cap, self._cwnd(0)) if self._quota_broker is not None else None
            with self._rlock(self._airlock):
                if self._airlock is not None:
                    self._airlock.check_turn(agent_id)
                d = AdmissionDecision(True, adapter_name, agent_count, probe_report.schema_epoch if probe_report else "",
                                      os.urandom(16).hex(), None, time.time_ns() // 1_000_000)
                decision = replace(d, token_hex=self._tag(d))
                with self._state_lock, _lock:
                    if limit_now is not None and len(self._active) >= limit_now:
                        raise WireAdmissionError(E_WIRE_BACKPRESSURE)
                    _issuers[decision] = self, agent_id
                    self._active.add(decision)
            return decision

    def verify_admission(self, decision, adapter_name):
        if _authenticate(decision, adapter_name)[0] is not self:
            raise WireAdmissionError(E_WIRE_NOT_ADMITTED)
        return verify_admission(decision, adapter_name)

    def release_turn(self, decision):
        with self._state_lock, _lock:
            if _authenticate(decision, getattr(decision, "adapter_name", None))[0] is not self:
                raise WireAdmissionError(E_WIRE_NOT_ADMITTED)
            del _issuers[decision]
            self._active.remove(decision)
