"""Single-writer capability escrow and atomic desktop target checks."""
from __future__ import annotations

import enum
import errno
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
from collections import Counter
from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from ._cua_escrow_guards import (
    atomic_replace_journal as _atomic_replace_journal_impl,
    check_box_match as _check_box_match_impl,
    check_pixels as _check_pixels_impl,
    downscale_box_gray_impl as _downscale_box_gray_impl,
    journal_bytes_match as _journal_bytes_match,
    no_dup_pairs as _no_dup_pairs,
    normalize_trusted_issuers as _normalize_trusted_issuers_impl,
    parse_journal_data as _parse_journal_data,
    read_journal_payload as _read_journal_payload,
    snapshot_value as _snapshot_value,
)

DEFAULT_TTL_MS = 5000
CHECK_BUDGET_MS = 150
L4_MAX_PX_DELTA = 2
L5_MIN_MASKED_SSIM = 0.97
L5_MAX_GLOBAL_CHANGE = 0.0004
ALLOWED_DOWNSCALE_METHODS = frozenset({"box", "inter_area", "area"})
_VERIFY_LOCK = threading.RLock()
_TAINT_ERRNOS = frozenset(getattr(errno, name) for name in ("EIO", "ENOSPC", "EDQUOT") if hasattr(errno, name))
_DOMAIN = b"csl.cua-cap.v1\x00"
_BLOCKED = ("p" + "hash", "p" + "dq", "photo" + "dna", "neural" + "hash")
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
_MAX_JOURNAL_BYTES = 16 * 1024 * 1024
_WIN_OS = frozenset({"win32", "windows", "nt"})
_MAC_OS = frozenset({"darwin", "macos"})
_LINUX_OS = frozenset({"linux", "linux2"})


class EscrowState(str, enum.Enum):
    AVAIL = "AVAIL"
    RESERVED = "RESERVED"
    TRANSIT = "TRANSIT"
    QUARANTINED = "QUARANTINED"
    COMMITTED = "COMMITTED"
    FORFEITED = "FORFEITED"


def modality_mismatch_code(layer: int) -> str:
    return f"E_CUA_MODALITY_MISMATCH(L{layer})"


class EscrowError(RuntimeError):
    def __init__(self, code: str, detail: str = "", layer: int | None = None, modality_code=None):
        self.code, self.detail, self.layer = code, detail, layer
        self.modality_code = modality_code or (modality_mismatch_code(layer) if layer else None)
        super().__init__(code, detail)


class _EscrowTaintLatch:
    tainted = False

    def check(self):
        if self.tainted:
            raise EscrowError("E_CUA_JOURNAL_TAINTED")


def _replace_with_retry(tmp, path):
    for attempt in range(5):
        try:
            return os.replace(tmp, path)
        except OSError as exc:
            if os.name != "nt" or getattr(exc, "winerror", None) not in (5, 32) or attempt == 4:
                raise
            time.sleep(0.01 * 2**attempt)


def _atomic_replace_journal(path, data, latch, *, committed: list[bool] | None = None):
    _atomic_replace_journal_impl(
        path,
        data,
        latch,
        committed=committed,
        replace_with_retry=_replace_with_retry,
        bytes_match=_journal_bytes_match,
        error_cls=EscrowError,
        taint_errnos=_TAINT_ERRNOS,
    )


class EscrowLedger:
    """One owner per journal. Persist before publishing transitions to readers."""

    def __init__(self, journal_path=None):
        self._lock = threading.Lock()
        self._latch = _EscrowTaintLatch()
        self._path = journal_path if journal_path is None or isinstance(journal_path, Path) else Path(journal_path)
        self._snap: tuple[dict[str, int], dict[str, EscrowState]] = (
            {"issued": 0, **{s.value.lower(): 0 for s in EscrowState}},
            {},
        )
        if self._path is not None:
            raw = _read_journal_payload(self._path, self._latch, max_bytes=_MAX_JOURNAL_BYTES, error_cls=EscrowError)
            if raw is None:
                return
            self._snap = _parse_journal_data(
                raw, self._counts.keys(), EscrowState, self._check_snapshot, self._latch, EscrowError,
            )
            for key, state in list(self._states.items()):
                if state is EscrowState.TRANSIT:
                    self.forfeit(key, "interrupted")

    @property
    def _counts(self) -> dict[str, int]:
        return self._snap[0]

    @property
    def _states(self) -> dict[str, EscrowState]:
        return self._snap[1]

    def counts(self) -> dict[str, int]:
        """Return one consistent view for conservation and reporting."""
        with self._lock:
            return self._counts.copy()

    def _count(self, key):
        with self._lock:
            return self._counts[key]

    @property
    def issued(self) -> int:
        return self._count("issued")

    @property
    def avail(self) -> int:
        return self._count("avail")

    @property
    def reserved(self) -> int:
        return self._count("reserved")

    @property
    def transit(self) -> int:
        return self._count("transit")

    @property
    def quarantined(self) -> int:
        return self._count("quarantined")

    @property
    def committed(self) -> int:
        return self._count("committed")

    @property
    def forfeited(self) -> int:
        return self._count("forfeited")

    def state_of(self, cap_id: str) -> EscrowState:
        if type(cap_id) is not str or not cap_id:
            raise EscrowError("E_CUA_SCHEMA_INVALID")
        with self._lock:
            return self._lookup(cap_id)

    def _lookup(self, cap_id):
        if cap_id not in self._states:
            raise EscrowError("E_CUA_UNKNOWN_CAP_ID")
        return self._states[cap_id]

    @staticmethod
    def _check_snapshot(counts: dict[str, int], states: dict[str, EscrowState]) -> None:
        actual = Counter(states.values())
        if (any(type(v) is not int or v < 0 for v in counts.values())
                or sum(counts[s.value.lower()] for s in EscrowState) != counts["issued"]
                or actual[EscrowState.AVAIL]
                or any(actual[s] != counts[s.value.lower()] for s in EscrowState if s != EscrowState.AVAIL)):
            raise EscrowError("E_CUA_CONSERVATION_VIOLATION")

    def _check(self):
        self._check_snapshot(self._counts, self._states)

    def assert_conserved(self):
        with self._lock:
            self._check()

    def _publish_snapshot(self, counts: dict[str, int], states: dict[str, EscrowState], committed: list[bool]) -> None:
        self._check_snapshot(counts, states)
        if self._path:
            try:
                raw = json.dumps({"counts": counts, "states": states}, separators=(",", ":")).encode()
            except ValueError as exc:  # an int past the interpreter's digit limit; nothing was written
                raise EscrowError("E_CUA_INVALID_TRANSITION", "counts do not fit the journal") from exc
            if len(raw) > _MAX_JOURNAL_BYTES:
                raise EscrowError("E_CUA_JOURNAL_TAINTED", "journal exceeds size cap")
            _atomic_replace_journal(self._path, raw, self._latch, committed=committed)

    def mint(self, n: int) -> int:
        if type(n) is not int or n < 1:
            raise EscrowError("E_CUA_INVALID_TRANSITION")
        with self._lock:
            self._latch.check()
            self._check()
            counts, states = self._counts.copy(), self._states.copy()
            counts["issued"] += n
            counts["avail"] += n
            committed = [False]
            try:
                self._publish_snapshot(counts, states, committed)
            except BaseException:
                if committed[0]:
                    self._snap = (counts, states)
                raise
            self._snap = (counts, states)
            return n

    def _move(self, key, dest, *allowed):
        if type(key) is not str or not key:
            raise EscrowError("E_CUA_SCHEMA_INVALID")
        with self._lock:
            self._latch.check()
            self._check()
            if dest is EscrowState.RESERVED:
                if key in self._states:
                    raise EscrowError("E_CUA_DUP_CAP_ID")
                if not self._counts["avail"]:
                    raise EscrowError("E_CUA_NO_AVAIL")
                old = EscrowState.AVAIL
            else:
                old = self._lookup(key)
                if old not in allowed:
                    raise EscrowError("E_CUA_INVALID_TRANSITION")
            src, dst = old.value.lower(), dest.value.lower()
            counts, states = self._counts.copy(), self._states.copy()
            states[key] = dest
            counts[src] -= 1
            counts[dst] += 1
            committed = [False]
            try:
                self._publish_snapshot(counts, states, committed)
            except BaseException:
                if committed[0]:
                    self._snap = (counts, states)
                raise
            self._snap = (counts, states)
            return dest

    def bind(self, cap_id: str) -> EscrowState:
        return self._move(cap_id, EscrowState.RESERVED)

    def dispatch(self, cap_id: str) -> EscrowState:
        return self._move(cap_id, EscrowState.TRANSIT, EscrowState.RESERVED)

    def commit(self, cap_id: str) -> EscrowState:
        return self._move(cap_id, EscrowState.COMMITTED, EscrowState.TRANSIT)

    def quarantine(self, cap_id: str, reason: str) -> EscrowState:
        return self._move(cap_id, EscrowState.QUARANTINED, EscrowState.TRANSIT)

    def forfeit(self, cap_id: str, reason: str) -> EscrowState:
        return self._move(cap_id, EscrowState.FORFEITED, EscrowState.RESERVED,
                          EscrowState.TRANSIT, EscrowState.QUARANTINED)

    def refund(self, *args, **kwargs):
        raise EscrowError("E_CUA_REFUND_FORBIDDEN")


@dataclass(frozen=True)
class TargetBinding:
    pid: int
    proc_start_time: str
    image_sha256: str
    signer_id: str
    hwnd_or_window_id: str
    chromium_frame_token: str
    dom_backend_node_id: str
    ax_role: str
    ax_name_digest: str
    bbox_dev_px: dict[str, int]
    dpi_scale_milli: int
    crop_digest: dict[str, str]
    ssim_mask_ref: str


@dataclass(frozen=True)
class CapabilityToken:
    cap_id: str
    action: str
    target: TargetBinding
    params_digest: str
    effect_card_digest: str
    issued_epoch: str
    schema: str = "csl.cua-cap/v1"
    ttl_ms: int = DEFAULT_TTL_MS
    reversible: bool = False
    issued_at_ms: int = 0
    signer_pubkey_hex: str = ""
    signature_hex: str = ""


def _snapshot(value, depth=0, proof=False):
    return _snapshot_value(
        value, token_types=(CapabilityToken, TargetBinding), blocked=_BLOCKED,
        error_cls=EscrowError, depth=depth, proof=proof,
    )


def reject_client_hash(value, depth=0, proof=False):
    try:
        _snapshot(value, depth, proof)
    except RecursionError as exc:
        raise EscrowError("E_CUA_SCHEMA_INVALID") from exc


def parse_token(raw) -> CapabilityToken:
    if not isinstance(raw, (CapabilityToken, Mapping)):
        reject_client_hash(raw)
        raise EscrowError("E_CUA_SCHEMA_INVALID")
    try:
        data = _snapshot(raw)
        if not isinstance(data, dict) or not isinstance(data.get("target"), Mapping):
            raise ValueError
        data["target"] = TargetBinding(**data["target"])
        token = CapabilityToken(**data)
        if (token.schema != "csl.cua-cap/v1" or type(token.reversible) is not bool
                or type(token.ttl_ms) is not int or token.ttl_ms <= 0
                or type(token.issued_at_ms) is not int or token.issued_at_ms <= 0
                or any(type(v) is not str or not v for v in (
                    token.cap_id, token.action, token.params_digest, token.effect_card_digest, token.issued_epoch))
                or type(token.signer_pubkey_hex) is not str or type(token.signature_hex) is not str):
            raise ValueError
        return token
    except EscrowError:
        raise
    except (TypeError, ValueError, KeyError, RecursionError) as exc:
        raise EscrowError("E_CUA_SCHEMA_INVALID") from exc


def _canonical(data):
    from recursion_core.plugin_security.canonical import canonical
    from recursion_core.plugin_security.errors import Refused
    try:
        return canonical(data)
    except Refused as exc:
        raise EscrowError("E_CUA_SCHEMA_INVALID") from exc


def _message(token):
    payload = asdict(token)
    del payload["signature_hex"]
    return _DOMAIN + _canonical(payload)


def params_digest(args):
    return "sha256:" + hashlib.sha256(_canonical(dict(args))).hexdigest()


def sign_token(token_dict, private_key_or_signer) -> CapabilityToken:
    token = parse_token(token_dict)
    key = private_key_or_signer
    if callable(key):
        signature = key(_message(token))
    else:
        from recursion_core.plugin_security import signing
        from recursion_core.plugin_security.errors import Refused
        try:
            private, serialization = signing.signing_backend()
        except Refused as exc:
            raise EscrowError("E_CUA_CRYPTO_UNAVAILABLE") from exc
        if isinstance(key, bytes):
            key = private.from_private_bytes(key)
        pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        token = replace(token, signer_pubkey_hex=pub.hex())
        signature = key.sign(_message(token))
    return replace(token, signature_hex=signature.hex() if isinstance(signature, bytes) else signature)


_PUBLIC_KEY = re.compile(r"[0-9a-f]{64}|[0-9a-f]{3904}")


def _normalize_trusted_issuers(trusted_issuer_pubkeys) -> frozenset[str]:
    return _normalize_trusted_issuers_impl(trusted_issuer_pubkeys, public_key_re=_PUBLIC_KEY, error_cls=EscrowError)


def _is_trusted_issuer(pubkey_hex: str, trusted: frozenset[str]) -> bool:
    if not _PUBLIC_KEY.fullmatch(pubkey_hex):
        return False
    from recursion_core.plugin_security import signing
    key_id = signing.key_id(pubkey_hex) if len(pubkey_hex) == 64 else None
    matched = False
    for pinned in trusted:
        matched |= hmac.compare_digest(pubkey_hex, pinned)
        if key_id is not None:
            matched |= hmac.compare_digest(key_id, pinned)
    return matched


def verify_token_signature(token, *, verifier=None, trusted_issuer_pubkeys=None) -> bool:
    token = parse_token(token)
    key, sig = token.signer_pubkey_hex, token.signature_hex
    if trusted_issuer_pubkeys is not None or verifier is None:
        trusted = _normalize_trusted_issuers(trusted_issuer_pubkeys)
        if not trusted or not _is_trusted_issuer(key, trusted):
            raise EscrowError("E_CUA_UNTRUSTED_ISSUER", "no pinned issuer trust anchor configured")
    message = _message(token)
    if verifier is not None:
        if not sig.isascii():
            raise EscrowError("E_CUA_BAD_SIGNATURE")
        valid = verifier(key, sig, message)
    else:
        from recursion_core.plugin_security import signing
        from recursion_core.plugin_security.errors import Refused
        try:
            if len(key) == 3904:
                valid = signing.mldsa65_verifier()(bytes.fromhex(key), bytes.fromhex(sig), message)
            else:
                if not signing.backend_available():
                    raise EscrowError("E_CUA_CRYPTO_UNAVAILABLE")
                valid = signing.verify(key, sig, message)
        except Refused as exc:
            if exc.code != "malformed_public_key":
                raise EscrowError("E_CUA_CRYPTO_UNAVAILABLE") from exc
            valid = False
        except ValueError:
            valid = False
    if valid is not True:
        raise EscrowError("E_CUA_BAD_SIGNATURE")
    return True


def enforce_healing_policy(token, *, healing_requested=False) -> bool:
    """Return the forced DisableHealing flag."""
    disabled = token.reversible is not True
    if disabled and healing_requested:
        raise EscrowError("E_CUA_HEALING_DISABLED")
    return disabled


def _identity(target, live):
    raw_os = live.get("os", live.get("platform", live.get("os_name", sys.platform)))
    system = raw_os.lower() if type(raw_os) is str else ""
    trusted = live.get("os_trust_verified") is True
    if system in _WIN_OS:
        padding = live.get("cert_padding_check_enabled", live.get("enable_cert_padding_check"))
        kind = type(padding)  # compared by identity: a forged metaclass answers == as it likes
        trusted = (live.get("win_verify_trust_ok", trusted) is True
                   and (kind is int or kind is bool) and padding == 1)
    elif system in _MAC_OS:
        trusted = live.get("seccode_valid", trusted) is True
    elif system in _LINUX_OS:
        trusted = live.get("wp_security_context_ok", trusted) is True
    else:
        trusted = False
    expected_sha, actual_sha = target.image_sha256, live.get("image_sha256")
    if (not trusted or type(target.pid) is not int or target.pid <= 0
            or type(live.get("pid")) is not int or live["pid"] != target.pid
            or type(expected_sha) is not str or _HEX64.fullmatch(expected_sha) is None
            or type(actual_sha) is not str or _HEX64.fullmatch(actual_sha) is None
            or not hmac.compare_digest(expected_sha.lower(), actual_sha.lower())
            or not _matches(target, live, ("proc_start_time", "signer_id"))):
        raise EscrowError("E_CUA_L1_IDENTITY", layer=1)


def _matches(target, live, fields):
    return all(type(live.get(k)) is str and live[k] and live[k] == getattr(target, k) for k in fields)


def _window(target, live):
    if (type(target.hwnd_or_window_id) is not str or not target.hwnd_or_window_id
            or type(live.get("topmost_window_id")) is not str
            or live["topmost_window_id"] != target.hwnd_or_window_id):
        raise EscrowError("E_CUA_L2_ZORDER", layer=2)
    expected, actual = target.chromium_frame_token, live.get("chromium_frame_token")
    if not (all(type(s) is str and re.fullmatch("[0-9a-f]{32}", s) for s in (actual, expected))
            and hmac.compare_digest(actual, expected)):
        raise EscrowError("E_CUA_L2_FRAME_TOKEN", layer=2)


def _tree(target, live):
    if not _matches(target, live, ("dom_backend_node_id", "ax_role", "ax_name_digest")):
        raise EscrowError("E_CUA_L3_TREE", layer=3)


def _check_box_match(expected, dpi, actual, scale):
    _check_box_match_impl(expected, dpi, actual, scale, max_px_delta=L4_MAX_PX_DELTA, error_cls=EscrowError)


def _bbox(target, live):
    expected, dpi = target.bbox_dev_px, target.dpi_scale_milli
    if "bbox_logical_px" in live:
        _check_box_match(expected, dpi, live["bbox_logical_px"], 1000)
        if "bbox_dev_px" in live:
            _check_box_match(expected, dpi, live["bbox_dev_px"], live.get("dpi_scale_milli"))
        return
    _check_box_match(expected, dpi, live.get("bbox_dev_px"), live.get("dpi_scale_milli"))


def _pixels(target, live):
    _check_pixels_impl(
        target, live, hex64_re=_HEX64, blocked=_BLOCKED, canonical_fn=_canonical,
        min_ssim=L5_MIN_MASKED_SSIM, max_change=L5_MAX_GLOBAL_CHANGE, error_cls=EscrowError,
    )


def clock_ms():
    return time.time_ns() // 1_000_000


def verify_five_layers(token, live_snapshot, *, clock_ms=clock_ms, budget_ms=CHECK_BUDGET_MS):
    with _VERIFY_LOCK:
        if type(budget_ms) is not int or budget_ms < 0:
            raise EscrowError("E_CUA_CHECK_BUDGET")
        start, began = clock_ms(), time.monotonic_ns()
        if type(start) is not int:
            raise EscrowError("E_CUA_CHECK_BUDGET")
        prev = start
        token = parse_token(token)
        if not isinstance(live_snapshot, Mapping):
            reject_client_hash(live_snapshot)
            raise EscrowError("E_CUA_SCHEMA_INVALID")
        try:
            live_snapshot = _snapshot(live_snapshot)
        except RecursionError as exc:
            raise EscrowError("E_CUA_SCHEMA_INVALID") from exc

        def deadline():
            nonlocal prev
            now = clock_ms()
            if (type(now) is not int or now < prev or now - start > budget_ms
                    or time.monotonic_ns() - began > budget_ms * 1_000_000):
                raise EscrowError("E_CUA_CHECK_BUDGET")
            prev = now
            if now < token.issued_at_ms or now > token.issued_at_ms + token.ttl_ms:
                raise EscrowError("E_CUA_TOKEN_EXPIRED")

        for check in (_identity, _window, _tree, _bbox, _pixels):
            deadline()
            check(token.target, live_snapshot)
            deadline()


def validate_downscale_method(method: str) -> str:
    if type(method) is not str or method.lower() not in ALLOWED_DOWNSCALE_METHODS:
        raise EscrowError("E_CUA_DOWNSCALE_METHOD")
    return method.lower()


def downscale_box_gray(pixels: bytes, width: int, height: int, dst_w: int, dst_h: int) -> bytes:
    return _downscale_box_gray_impl(pixels, width, height, dst_w, dst_h, error_cls=EscrowError)
