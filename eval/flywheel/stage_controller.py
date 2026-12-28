"""Local stage selection, harness identity and all-or-nothing trace admission."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from copy import deepcopy
from dataclasses import dataclass, fields
import hashlib
import json
import math
from pathlib import Path
import struct
import sys
import threading

try:
    from recursion_core.plugin_security import _native_dispatch
    from recursion_core.plugin_security.canonical import canonical
except ModuleNotFoundError as _exc:
    _core = Path(__file__).resolve().parents[2] / "core"
    if _exc.name != "recursion_core" or not _core.is_dir():
        raise
    if str(_core) not in sys.path:
        sys.path.insert(0, str(_core))
    from recursion_core.plugin_security import _native_dispatch
    from recursion_core.plugin_security.canonical import canonical
from .zdr_safety_merge import ZdrSafetyError, _guard, validate_anchor_replay

E_FLYWHEEL_HARNESS_MISMATCH = "E_FLYWHEEL_HARNESS_MISMATCH"
E_FLYWHEEL_TOKENIZER_MISMATCH = "E_FLYWHEEL_TOKENIZER_MISMATCH"
E_ZDR_TRACE_REFUSED = "E_ZDR_TRACE_REFUSED"
E_FLYWHEEL_ANCHOR_FLOOR = "E_FLYWHEEL_ANCHOR_FLOOR"
E_SAVI_BANNED_ESTIMATOR = "E_SAVI_BANNED_ESTIMATOR"


class FlywheelError(RuntimeError):
    def __init__(self, code: str, detail: str):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class HarnessSpec:
    tool_schemas: object
    system_template_id: str
    sandbox_profile: str
    route_adapter_version: str
    tokenizer_id: str


# Unkeyed BLAKE3, first 32 bytes of output. Each compression returns only
# the eight low output words needed for a chaining value or the digest.
_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
       0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START, _CHUNK_END, _PARENT, _ROOT = 1, 2, 4, 8
_MASK = 0xFFFFFFFF


def _rotr(x, bits):
    return (x >> bits) | ((x << (32 - bits)) & _MASK)


def _compress(cv, words, counter, length, flags):
    v = [*cv, *_IV[:4], counter & _MASK, counter >> 32, length, flags]

    def mix(a, b, c, d, x, y):
        v[a] = (v[a] + v[b] + x) & _MASK
        v[d] = _rotr(v[d] ^ v[a], 16)
        v[c] = (v[c] + v[d]) & _MASK
        v[b] = _rotr(v[b] ^ v[c], 12)
        v[a] = (v[a] + v[b] + y) & _MASK
        v[d] = _rotr(v[d] ^ v[a], 8)
        v[c] = (v[c] + v[d]) & _MASK
        v[b] = _rotr(v[b] ^ v[c], 7)

    for _ in range(7):
        for i in range(4):
            mix(i, i + 4, i + 8, i + 12, words[2 * i], words[2 * i + 1])
        for i in range(4):
            mix(i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4,
                words[8 + 2 * i], words[9 + 2 * i])
        words = tuple(words[i] for i in _PERMUTATION)
    return tuple(v[i] ^ v[i + 8] for i in range(8))


def _blake3_python(data: bytes) -> bytes:
    def subtree(first, count, root=0):
        if count > 1:
            # Split at the largest complete left subtree strictly below count.
            left = 1 << ((count - 1).bit_length() - 1)
            children = subtree(first, left) + subtree(first + left, count - left)
            return _compress(_IV, children, 0, 64, _PARENT | root)
        chunk = data[first * 1024:(first + 1) * 1024]
        cv = _IV
        for offset in range(0, max(1, len(chunk)), 64):
            block = chunk[offset:offset + 64]
            flags = _CHUNK_START if offset == 0 else 0
            if offset + 64 >= len(chunk):
                flags |= _CHUNK_END | root
            words = struct.unpack("<16I", block.ljust(64, b"\0"))
            cv = _compress(cv, words, first, len(block), flags)
        return cv

    return struct.pack("<8I", *subtree(0, max(1, (len(data) + 1023) // 1024), _ROOT))


def compute_harness_digest(spec: HarnessSpec | Mapping[str, object]) -> str:
    """Identify exactly the five locked fields, independent of key ordering."""
    source = vars(spec) if isinstance(spec, HarnessSpec) else spec
    data = canonical({field.name: source[field.name] for field in fields(HarnessSpec)})
    try:
        digest = _native_dispatch.impl("blake3_hash")(data)
    except _native_dispatch.NativeDispatchError as exc:
        if exc.code != "E_NATIVE_REQUIRED" or _native_dispatch.dispatch_mode() == "1":
            raise
        digest = _blake3_python(data)
    return digest.hex()


@dataclass(frozen=True)
class StageDecision:
    stage: str
    algorithm: str
    guidance: tuple[str, ...] = ()
    max_policy_lag_steps: int | None = None
    rollout_efficiency_factor: float | None = None


def select_stage(trace_volume: int, *, prefer_cispo: bool = False,
                 is_moe_student: bool = False) -> StageDecision | None:
    if type(trace_volume) is not int:
        raise TypeError("trace_volume must be an integer")
    if type(prefer_cispo) is not bool or type(is_moe_student) is not bool:
        raise TypeError("prefer_cispo and is_moe_student must be booleans")
    if trace_volume < 100:
        return None
    if trace_volume < 1_000:
        return StageDecision("S1", "RFT", ("error-turn masking",))
    if trace_volume < 10_000:
        return StageDecision("S2", "counterfactual forks", ("FPA", "LUFFY"))
    if is_moe_student:
        return StageDecision("S3", "GSPO")
    if prefer_cispo:
        return StageDecision("S3", "CISPO", ("CIS", "Proximal KL"))
    return StageDecision("S3", "OAPL", ("async",), max_policy_lag_steps=512,
                         rollout_efficiency_factor=3.0)


def mask_error_turns(turns):
    """Return copies with a binary loss mask, preserving existing exclusions."""
    if isinstance(turns, (str, bytes, bytearray)):
        raise ValueError("expected a sequence of turns")
    try:
        items = iter(turns)
    except TypeError:
        raise ValueError("expected an iterable of turns") from None
    result = []
    for turn in items:
        if not isinstance(turn, Mapping):
            raise ValueError("expected a turn mapping")
        row = deepcopy(dict(turn))
        if any(type(row.get(flag, False)) is not bool for flag in ("errored", "reverted")):
            raise ValueError("turn flags must be booleans")
        mask = row.get("loss_mask", 1)
        if type(mask) is not int or mask not in (0, 1):
            raise ValueError("loss_mask must be a binary integer")
        row["loss_mask"] = 0 if row.get("errored") or row.get("reverted") else mask
        result.append(row)
    return tuple(result)


def validate_opd_distillation(teacher_vocab_digest: str = "", student_vocab_digest: str = "", *,
                              top_k: int = 16, token_alignment: str = "1:1",
                              cross_tokenizer_span_mse: bool = False, registry=None) -> None:
    _guard(registry)
    if (type(teacher_vocab_digest) is not str or type(student_vocab_digest) is not str
            or type(token_alignment) is not str or type(cross_tokenizer_span_mse) is not bool
            or type(top_k) is not int
            or not teacher_vocab_digest.strip() or teacher_vocab_digest != student_vocab_digest
            or cross_tokenizer_span_mse is not False or top_k != 16 or token_alignment != "1:1"):
        raise FlywheelError(E_FLYWHEEL_TOKENIZER_MISMATCH, "requires shared vocabulary and 1:1 top-16 logits")


_Trace = Mapping[str, object]
_Sink = Callable[[dict], None] | list[dict]


def _fingerprint_parts(value):
    """Preserve structure for malformed JSON without calling arbitrary repr methods."""
    if type(value) is dict:
        return ["object", sorted((_fingerprint_parts(k), _fingerprint_parts(v)) for k, v in value.items())]
    if type(value) in (tuple, list):
        return ["array", [_fingerprint_parts(v) for v in value]]
    if type(value) in (str, int, float, bool) or value is None:
        return [type(value).__name__, str(value)]
    return ["unsupported"]


def _sha256(value) -> str:
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    except Exception:
        try:
            raw = b"invalid:" + json.dumps(_fingerprint_parts(value), allow_nan=False).encode("ascii")
        except Exception:
            # Cyclic or unreadable input must still produce an opaque refusal.
            raw = b"invalid:unreadable-trace"
    return hashlib.sha256(raw).hexdigest()


_POLICY_KEYS = {"tenant", "tenant_id", "training_opt_in", "zdr_enabled"}


def _snapshot(value, *, public=False):
    """Copy JSON containers and reject conflicting policy even inside replay rows."""
    if type(value) is dict:
        row = value.copy()
        if (not all(type(key) is str for key in row)
                or (public and not _POLICY_KEYS.isdisjoint(row))
                or row.get("training_opt_in", True) is not True
                or row.get("zdr_enabled", False) is not False):
            raise ValueError
        return {k: _snapshot(v, public=public) for k, v in row.items()}
    if type(value) in (list, tuple):
        return type(value)(_snapshot(v, public=public) for v in tuple(value))
    if (value is None or type(value) in (str, int, bool)
            or (type(value) is float and math.isfinite(value))):
        return value
    raise ValueError


def _admit(trace, refusal_sink, *, replay=False):
    row = None
    try:
        if isinstance(trace, Mapping):
            row = dict(trace)
            public = replay and _POLICY_KEYS.isdisjoint(row)
            if public or (row.get("training_opt_in") is True and row.get("zdr_enabled") is False):
                return _snapshot(row, public=public)
    except Exception:
        # Never forward a user-provided mapping or serialization error.
        pass
    if refusal_sink is not None:
        record = {"code": E_ZDR_TRACE_REFUSED, "trace_digest": _sha256(row)}
        try:
            (refusal_sink if callable(refusal_sink) else refusal_sink.append)(record)
        except Exception:
            raise FlywheelError(E_ZDR_TRACE_REFUSED, "refusal reporting failed") from None
    raise FlywheelError(E_ZDR_TRACE_REFUSED, "trace is ineligible for training")


def ingest_trace(trace: _Trace, *, refusal_sink: _Sink | None = None) -> dict:
    """Read explicit tenant policy flags from a JSON trace envelope."""
    return _admit(trace, refusal_sink)


def filter_zdr_intake(traces: Iterable[_Trace], *, refusal_sink: _Sink | None = None) -> tuple[dict, ...]:
    """Reject a mixed batch atomically, reporting each refusal to Plane B."""
    admitted = []
    refused = False
    for trace in traces:
        try:
            admitted.append(ingest_trace(trace, refusal_sink=refusal_sink))
        except FlywheelError as exc:
            if exc.code != E_ZDR_TRACE_REFUSED:
                raise
            refused = True
    if refused:
        raise FlywheelError(E_ZDR_TRACE_REFUSED, "batch contains ineligible traces")
    return tuple(admitted)


@dataclass(frozen=True)
class BatchQuarantine:
    batch_digest: str
    count: int
    code: str = E_FLYWHEEL_HARNESS_MISMATCH


def _lock_harness(train_harness, production_harness, batch, on_mismatch):
    digest = compute_harness_digest(train_harness)
    if digest != compute_harness_digest(production_harness):
        record = BatchQuarantine(_sha256(batch), len(batch))
        if on_mismatch is not None:
            on_mismatch(record)
        raise FlywheelError(record.code, f"batch={record.batch_digest} count={record.count}")
    return digest


def validate_harness_lock(train_harness, production_harness, *, traces=(), quarantine=None,
                          refusal_sink=None, registry=None) -> str:
    _guard(registry)
    batch = filter_zdr_intake(traces, refusal_sink=refusal_sink)
    return _lock_harness(train_harness, production_harness, batch,
                         quarantine.append if quarantine is not None else None)


def build_epoch_batch(traces: Iterable[_Trace], anchors: Iterable[_Trace], *,
                      anchor_fraction: float | None = None, refusal_sink=None, registry=None):
    """Combine eligible traces with public replay rows, checking the actual mix."""
    _guard(registry)
    batch = filter_zdr_intake(traces, refusal_sink=refusal_sink)
    return _combine_replay(batch, anchors, anchor_fraction, refusal_sink, registry)


def _combine_replay(batch, anchors, anchor_fraction, refusal_sink, registry):
    # Public anchors need only a domain. Any tenant envelope must pass the
    # same intake lock, even when supplied on the replay side of the batch.
    replay = tuple(_admit(row, refusal_sink, replay=True) for row in anchors)
    total = len(batch) + len(replay)
    fraction = len(replay) / total if total else 0.0
    if anchor_fraction is not None and (type(anchor_fraction) not in (int, float) or anchor_fraction != fraction):
        raise FlywheelError(E_FLYWHEEL_ANCHOR_FLOOR, "declared fraction differs from replay count")
    try:
        validate_anchor_replay(fraction, (row.get("domain") for row in replay), registry=registry)
    except ZdrSafetyError as exc:
        raise FlywheelError(exc.code, exc.detail) from exc
    return batch + replay


@dataclass(frozen=True)
class StageJob:
    decision: StageDecision
    harness_digest: str
    traces: tuple[dict, ...]


class StageController:
    """Prepare jobs without retaining any training rows in controller state."""

    def __init__(self, *, refusal_sink: _Sink | None = None):
        self._lock = threading.Lock()
        self._refusal_sink = refusal_sink
        self._quarantine: list[BatchQuarantine] = []

    @property
    def quarantine(self) -> tuple[BatchQuarantine, ...]:
        with self._lock:
            return tuple(self._quarantine)

    def _record_mismatch(self, record):
        with self._lock:
            self._quarantine.append(record)

    def prepare_stage_job(self, traces: Iterable[_Trace], *, train_harness, production_harness,
                          anchors: Iterable[_Trace] | None = None, anchor_fraction: float | None = None,
                          trace_volume: int | None = None, prefer_cispo: bool = False,
                          is_moe_student: bool = False, opd: Mapping | None = None,
                          registry=None) -> StageJob | None:
        _guard(registry)
        batch = filter_zdr_intake(traces, refusal_sink=self._refusal_sink)
        digest = _lock_harness(train_harness, production_harness, batch, self._record_mismatch)
        if opd is not None:
            validate_opd_distillation(**opd, registry=registry)
        epoch_batch = batch
        if anchors is not None:
            epoch_batch = _combine_replay(batch, anchors, anchor_fraction, self._refusal_sink, registry)
        if trace_volume is not None:
            if type(trace_volume) is not int:
                raise TypeError("trace_volume must be an integer")
            if not 0 <= trace_volume <= len(epoch_batch):
                raise ValueError("trace_volume cannot exceed batch size")
        decision = select_stage(len(epoch_batch) if trace_volume is None else trace_volume,
                                prefer_cispo=prefer_cispo, is_moe_student=is_moe_student)
        if decision is None:
            return None
        if anchors is None:
            raise FlywheelError(E_FLYWHEEL_ANCHOR_FLOOR, "active stage job requires validated 15%-20% anchor replay")
        if decision.stage == "S1":
            epoch_batch = tuple(dict(row, turns=mask_error_turns(row["turns"])) if "turns" in row
                                else row for row in epoch_batch)
        return StageJob(decision, digest, epoch_batch)
