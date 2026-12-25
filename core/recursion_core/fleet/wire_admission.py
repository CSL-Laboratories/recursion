"""Capability probing, wire boundaries and process-local turn reservations."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import stat
import threading
import time
import weakref
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol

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
MAX_FRAME_BYTES = 1_048_576
Q_MAX = 64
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
    call = dict(kind="engine_tool", engine=adapter_name, run_id=cid, session_id=None,
                tool=action, cwd=None, input=params)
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
    if isinstance(plane, split_plane.PlaneAWriteHandle):
        return plane.record(table, **fields)
    return plane.record_telemetry(table, **fields)


def prepare_wire_spawn(argv, *, slot: SpawnSlot, lpac_slot=None):
    from recursion_core.hostos import preexec_seam
    from recursion_core.win32 import lpac_pool
    if not slot.slot_id or not argv or (lpac_slot is not None and lpac_slot.state != lpac_pool.SlotState.IDLE):
        raise WireAdmissionError(E_WIRE_ADMISSION, "invalid spawn slot")
    return preexec_seam.TrampolineSpec(argv[0], tuple(argv), preexec_seam.scrub_env(slot.env or {}))


def validate_ring_frame_crc(data: bytes) -> int:
    from recursion_core.plugin_host import shm_ring
    return shm_ring.crc32c_masked(data)


def select_wire_workspace(src, n_files, isolation="non_adversarial", **kwargs):
    from recursion_core.vfs import cow_substrate
    return cow_substrate.select(Path(src), n_files, cow_substrate.Isolation(isolation), **kwargs)


def _hash_windows(path, ctypes, digest):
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
        buf, count = ctypes.create_string_buffer(65536), w.DWORD()
        while api.ReadFile(handle, buf, len(buf), ctypes.byref(count), None):
            if not count.value:
                return digest.hexdigest()
            digest.update(buf.raw[:count.value])
        raise ctypes.WinError(ctypes.get_last_error())
    finally:
        api.CloseHandle(handle)


def hash_binary_anchored(binary_path: str | Path) -> str:
    try:
        path, digest = Path(binary_path), hashlib.sha256()
        if not path.is_absolute():
            raise WireAdmissionError(E_WIRE_FINGERPRINT, "absolute path required")
        if os.name == "nt":
            import ctypes
            if hasattr(ctypes, "WinDLL"):
                return _hash_windows(path, ctypes, digest)
        before = os.lstat(path)
        if not stat.S_ISREG(before.st_mode) or getattr(before, "st_file_attributes", 0) & 0x400:
            raise WireAdmissionError(E_WIRE_FINGERPRINT, "expected a regular file")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
                     | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
        try:
            after = os.fstat(fd)
            if not stat.S_ISREG(after.st_mode) or not os.path.samestat(before, after):
                raise WireAdmissionError(E_WIRE_FINGERPRINT, "binary changed")
            while chunk := os.read(fd, 65536):
                digest.update(chunk)
            return digest.hexdigest()
        finally:
            os.close(fd)
    except (OSError, ValueError, TypeError) as exc:
        raise WireAdmissionError(E_WIRE_FINGERPRINT) from exc


def _field(record, name, default=None):
    return record.get(name, default) if isinstance(record, Mapping) else getattr(record, name, default)


def approved_override(card, *, require_verified=False):
    """Read a host-supplied approval result, never fields from the probed CLI."""
    decision = _field(card, "decision")
    verified = _field(card, "verified")
    if verified is True:
        return decision in (None, "approve")
    return not require_verified and verified is None and decision == "approve"


def probe_cli_binary(binary_path, *, adapter_name="acp", pinned_fingerprints, pinned_schema_epoch,
                     runner=None, handshake_fn=None, override_card=None, timeout_s=10) -> ProbeReport:
    fingerprint = hash_binary_anchored(binary_path)
    if fingerprint not in pinned_fingerprints:
        effect = _field(override_card, "effect", override_card)
        pin = _field(_field(effect, "params", effect), "fingerprint", _field(effect, "params_digest"))
        if not approved_override(override_card, require_verified=True) or pin not in (fingerprint, "sha256:" + fingerprint):
            raise WireAdmissionError(E_WIRE_FINGERPRINT)
    path = str(binary_path)
    stage = E_WIRE_VERSION
    try:
        from recursion_core.routes.acp_adapter import probe_stdio
        version = runner([path, "--version"]) if runner else probe_stdio(path, adapter_name, timeout_s, version=True)
        if getattr(version, "returncode", 0):
            raise WireAdmissionError(stage)
        version = getattr(version, "stdout", version)
        if isinstance(version, bytes):
            version = version.decode()
        if not isinstance(version, str) or not version.strip():
            raise WireAdmissionError(stage)
        stage = E_WIRE_HANDSHAKE
        response = handshake_fn(path) if handshake_fn else probe_stdio(path, adapter_name, timeout_s)
        if (not isinstance(response, dict) or not response or "error" in response
                or response.get("ok", True) is not True or response.get("handshake_ok", True) is not True):
            raise WireAdmissionError(stage)
        result = response.get("result", response)
        schema = result.get("schema", result.get("agentCapabilities", result.get("capabilities", result)))
        if not isinstance(schema, dict):
            raise WireAdmissionError(stage)
        stage = E_WIRE_SCHEMA_EPOCH
        epoch = hashlib.sha256(_canonicalize_bytes(schema)).hexdigest()
        if epoch != pinned_schema_epoch:
            raise WireAdmissionError(stage)
    except WireAdmissionError:
        raise
    except Exception as exc:
        raise WireAdmissionError(stage) from exc
    return ProbeReport(adapter_name, path, fingerprint, version.strip(), True, epoch)


def evaluate_terminal_invariant(terminal_frame, frame_valid, exit_code) -> TerminalResult:
    if terminal_frame is not None and frame_valid:
        if exit_code != 0:
            err = WireAdmissionError(E_WIRE_EXIT_AFTER_TERMINAL)
            err.terminal_frame = terminal_frame
            raise err
        return TerminalResult(True, 0, terminal_frame, terminal_frame.get("stopReason", ""))
    if exit_code == 0:
        raise WireAdmissionError(E_WIRE_NO_TERMINAL_FRAME)
    return TerminalResult(False, exit_code, None, "", E_WIRE_NO_TERMINAL_FRAME)


def cli_frames(frames):
    from recursion_core.approvals.effects import EffectRefused, read_json_strict
    for msg in frames:
        if isinstance(msg, (bytes, str)):
            try:
                raw = msg.encode() if isinstance(msg, str) else msg
                if len(raw) > MAX_FRAME_BYTES:
                    raise WireAdmissionError(E_WIRE_ADMISSION)
                msg = read_json_strict(raw.decode())
            except (EffectRefused, UnicodeError) as exc:
                raise WireAdmissionError(E_WIRE_ADMISSION) from exc
        if not isinstance(msg, dict):
            raise WireAdmissionError(E_WIRE_ADMISSION)
        yield msg


def admit_wire_frame(raw_frame: bytes, *, max_bytes: int = MAX_FRAME_BYTES) -> dict:
    from recursion_core.approvals.effects import EffectRefused, read_json_strict
    if not isinstance(raw_frame, (bytes, bytearray)) or not 0 < len(raw_frame) <= max_bytes:
        raise WireAdmissionError(E_WIRE_ADMISSION, "invalid frame size")
    try:
        frame = read_json_strict(raw_frame.decode("utf-8"))
        if isinstance(frame, dict) and frame.get("schema") in ADMITTED_WIRE_SCHEMAS:
            return frame
    except (TypeError, UnicodeError, EffectRefused) as exc:
        raise WireAdmissionError(E_WIRE_ADMISSION) from exc
    raise WireAdmissionError(E_WIRE_ADMISSION, "unknown schema")


def check_crossover(agent_count: int, *, savi_record: Mapping | None = None, alpha=0.05, override_card=None) -> bool:
    if type(agent_count) is not int or agent_count <= 0:
        raise WireAdmissionError(E_WIRE_ADMISSION)
    if agent_count == 1 or approved_override(override_card):
        return True
    if isinstance(savi_record, Mapping) and savi_record.get("schema") == SAVI_DECISION_SCHEMA:
        try:
            value = float(savi_record.get("e_value_str", savi_record.get("e_value", savi_record.get("e_plus"))))
            alpha = float(savi_record.get("alpha", alpha))
            if 0 < alpha < 1 and math.isfinite(value) and value >= 1.0 / alpha:
                return True
        except (ValueError, TypeError, OverflowError):
            pass
    raise WireAdmissionError(E_WIRE_CROSSOVER)


def blocking_idle_wait(wake_event: threading.Event, timeout: float | None = None) -> tuple[bool, int]:
    return wake_event.wait(timeout), 0


_lock = threading.RLock()
_issuers = weakref.WeakKeyDictionary()


def _authenticate(decision, adapter_name):
    with _lock:
        if isinstance(decision, AdmissionDecision) and decision.admitted and decision.adapter_name == adapter_name:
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

    def __init__(self, *, airlock=None):
        self._airlock = airlock
        self._secret = os.urandom(32)
        self.queued = 0
        self._active = weakref.WeakSet()

    @property
    def inflight(self):
        with _lock:
            return len(self._active)

    def _tag(self, d):
        nonce = d.token_hex[:32]
        raw = json.dumps([nonce, d.admitted, d.adapter_name, d.agent_count, d.schema_epoch,
                          d.reason_code, d.issued_at_ms]).encode()
        return nonce + hmac.digest(self._secret, raw, "sha256").hex()

    def admit_turn(self, adapter_name, *, agent_count=1, probe_report=None, savi_record=None,
                   override_card=None, cwnd_sum=1, t_max=8, alpha=0.05, agent_id=None) -> AdmissionDecision:
        check_crossover(agent_count, savi_record=savi_record, alpha=alpha, override_card=override_card)
        if not isinstance(adapter_name, str) or not adapter_name or self._airlock is not None and not agent_id:
            raise WireAdmissionError(E_WIRE_ADMISSION)
        if self._airlock is not None:
            self._airlock.check_turn(agent_id)
        if probe_report is not None and (not isinstance(probe_report, ProbeReport) or not probe_report.handshake_ok
                                         or probe_report.adapter_name != adapter_name or probe_report.tokens_spent):
            raise WireAdmissionError(E_WIRE_ADMISSION)
        with _lock:
            if self.queued >= Q_MAX or self.inflight >= min(t_max, max(0, int(cwnd_sum))):
                raise WireAdmissionError(E_WIRE_BACKPRESSURE)
            d = AdmissionDecision(True, adapter_name, agent_count, probe_report.schema_epoch if probe_report else "",
                                  os.urandom(16).hex(), None, time.time_ns() // 1_000_000)
            decision = replace(d, token_hex=self._tag(d))
            _issuers[decision] = self, agent_id
            self._active.add(decision)
            return decision

    def verify_admission(self, decision, adapter_name):
        if _authenticate(decision, adapter_name)[0] is not self:
            raise WireAdmissionError(E_WIRE_NOT_ADMITTED)
        return verify_admission(decision, adapter_name)

    def release_turn(self, decision):
        with _lock:
            if _authenticate(decision, getattr(decision, "adapter_name", None))[0] is not self:
                raise WireAdmissionError(E_WIRE_NOT_ADMITTED)
            del _issuers[decision]
            self._active.remove(decision)
