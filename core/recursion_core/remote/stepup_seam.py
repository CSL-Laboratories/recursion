"""One fresh hardware assertion for one dangerous frame, and what a relay key then holds for that frame.

A paired device may watch and Stop (``pairing.DEVICE_SCOPES``). ``run`` and ``approve`` are dangerous: a
device reaches one of them for ONE frame only, after a person confirmed that frame on a hardware factor.

* ``StepUpVerifier.verify`` takes a ``StepUpAssertion`` once. Its time to live is at most
  ``DANGEROUS_ASSERTION_TTL_S`` and no caller can extend it. ``issued_at`` is a reading of the verifier's own
  clock, sent to the device in the challenge and signed there. A time before it is of a clock that went back,
  and an age is counted to the latest time the verifier has read, so what has expired once stays expired.
* The caller supplies the cryptographic check (``check_factor``). It runs outside the lock, and everything
  that can change while it runs (time, revocation, replay) is decided again after it, under the lock.
* Used nonces are kept until they expire. A full cache refuses new assertions; it never forgets a live nonce.
* ``manage``, ``accept_risk`` and ``policy.widen`` are refused, whatever the assertion proves.
* ``StepUpReceipt`` is the verifier's answer. It is redeemed once, for the exact frame whose digest the
  person signed, and the device is checked against the live book again at that moment.

Nothing here opens a connection, reads a file or keeps state across a restart.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from recursion_core.remote.device_state import DeviceBook, DeviceRecord
from recursion_core.remote.pairing import (DANGEROUS_ACTIONS, DANGEROUS_ASSERTION_TTL_S, MANAGE, PairingRefused,
                                           finite_number, is_device_id, read_clock)
from recursion_core.remote.rights import METHOD_RIGHTS, RightsRefused, frame_method, key_rights, needs, shown_word

HARDWARE_FACTORS = ("fido2", "piv", "apple_se", "android_strongbox")
# Never reached by a step-up. A dotted name below one of them (``accept_risk.<row>``) is refused with it.
NEVER_STEPPED_UP = (MANAGE, "accept_risk", "policy.widen")
_MAX_RETAINED_ASSERTIONS = 4096
_MAX_SIGNATURE_BYTES = 16384
_SIGNED_DOMAIN = b"csl.remote-stepup.v1\x00"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_NONCE = re.compile(r"[0-9a-f]{32}")


def _spelled(pattern: re.Pattern[str], value: object) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def frame_digest(frame: Mapping[str, Any]) -> str:
    """The ``card_digest`` of a relay frame: the whole frame, so that no parameter can change after the signature.

    Only what JSON carries unchanged has a digest: a tuple or a key that is no string would share one with
    another frame, and is refused ``frame_invalid``."""
    same = False
    if type(frame) is dict:  # before it is encoded: a subclass could answer with its own items
        try:
            raw = _canonical(frame)
            same = json.loads(raw) == frame
        except (TypeError, ValueError, RecursionError):
            pass
    if not same:
        raise PairingRefused("frame_invalid", "a frame is one plain JSON object")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class StepUpAssertion:
    """What the device signed. It is only data: ``StepUpVerifier.verify`` checks every field."""

    device_id: str
    action: str
    card_digest: str
    nonce: str
    hardware_factor: str
    issued_at: float
    signature: bytes = field(repr=False)

    def signed_bytes(self) -> bytes:
        """The exact bytes the hardware factor signs: every field but the signature, under one domain."""
        return _SIGNED_DOMAIN + _canonical([self.device_id, self.action, self.card_digest, self.nonce,
                                            self.hardware_factor, self.issued_at])


CheckFactor = Callable[[StepUpAssertion, bytes], bool]


@dataclass(frozen=True)
class StepUpReceipt:
    """A verified assertion, good for one frame. Only the verifier that made it can redeem it."""

    device_id: str
    action: str
    card_digest: str
    nonce: str
    hardware_factor: str
    expires_at: float
    _issuer: StepUpVerifier = field(repr=False, compare=False)


@dataclass
class _Used:
    issued_at: float
    receipt: StepUpReceipt
    redeemed: bool = False


def _check_shape(assertion: object) -> StepUpAssertion:
    # Exactly this type: a subclass could answer one value to the check and another to the signature.
    if type(assertion) is not StepUpAssertion:
        raise PairingRefused("assertion_invalid", "a step-up is a StepUpAssertion")
    action = assertion.action
    if type(action) is not str:
        raise PairingRefused("action_invalid", "an action is a string")
    if any(action == word or action.startswith(word + ".") for word in NEVER_STEPPED_UP):
        raise PairingRefused("scope_refused", f"no step-up reaches {shown_word(action)}")
    if action not in DANGEROUS_ACTIONS:
        raise PairingRefused("action_not_dangerous", "only run and approve take a step-up")
    if not is_device_id(assertion.device_id):
        raise PairingRefused("assertion_invalid", "a device id is 1 to 64 letters, digits, '_' or '-'")
    if not _spelled(_DIGEST, assertion.card_digest):
        raise PairingRefused("assertion_invalid", "a card digest is sha256: and 64 lowercase hex digits")
    if not _spelled(_NONCE, assertion.nonce):
        raise PairingRefused("assertion_invalid", "a nonce is 128 bits as 32 lowercase hex digits")
    if type(assertion.hardware_factor) is not str or assertion.hardware_factor not in HARDWARE_FACTORS:
        raise PairingRefused("hardware_factor_refused", "a step-up needs one of " + ", ".join(HARDWARE_FACTORS))
    if not finite_number(assertion.issued_at):
        raise PairingRefused("assertion_invalid", "issued_at is a finite number on the verifier's clock")
    if type(assertion.signature) is not bytes or not 0 < len(assertion.signature) <= _MAX_SIGNATURE_BYTES:
        raise PairingRefused("assertion_invalid", "a step-up carries the signature bytes")
    return assertion


class StepUpVerifier:
    """Takes each assertion once, under one lock. ``clock`` is monotonic and is the clock of ``issued_at``."""

    def __init__(self, device_book: DeviceBook, *, clock: Callable[[], float] = time.monotonic,
                 ttl_s: float = DANGEROUS_ASSERTION_TTL_S) -> None:
        if not isinstance(device_book, DeviceBook):
            raise PairingRefused("setting_invalid", "a step-up is checked against a DeviceBook")
        if not callable(clock):
            raise PairingRefused("setting_invalid", "clock is a function that gives the time in seconds")
        if not finite_number(ttl_s) or not 0 < ttl_s <= DANGEROUS_ASSERTION_TTL_S:
            raise PairingRefused("setting_invalid",
                                 f"ttl_s is above 0 and at most {DANGEROUS_ASSERTION_TTL_S:g} seconds")
        self._book, self._clock, self._ttl_s = device_book, clock, float(ttl_s)
        self._lock = threading.Lock()
        self._used: dict[str, _Used] = {}
        # The latest time read. If the clock goes back, nothing that had expired looks fresh again: no receipt,
        # no assertion that was never submitted, and none whose nonce the cache has forgotten.
        self._max_now: float | None = None

    @property
    def ttl_s(self) -> float:
        return self._ttl_s

    def _check_device(self, device_id: str, action: str) -> None:
        # The book answers a device's state before its scopes, so scope_refused here means a live device:
        # pairing never grants run or approve, which is why there is a step-up. peek renews nothing.
        admission = self._book.peek(device_id, action)
        if not admission.ok and admission.code != "scope_refused":
            raise PairingRefused(admission.code or "device_unknown", admission.detail)

    def _check_fresh(self, issued_at: float) -> float:
        """Called with the lock held. Returns the latest time read, which the age is counted to."""
        now = read_clock(self._clock)
        self._max_now = latest = now if self._max_now is None else max(self._max_now, now)
        if now < issued_at or latest - issued_at >= self._ttl_s:
            raise PairingRefused("assertion_expired")
        return latest

    def _check_unused(self, assertion: StepUpAssertion) -> float:
        now = self._check_fresh(assertion.issued_at)
        if assertion.nonce in self._used:
            raise PairingRefused("assertion_replayed")
        return now

    def _forget_expired(self, now: float) -> None:
        for nonce in [key for key, used in self._used.items() if now - used.issued_at >= self._ttl_s]:
            del self._used[nonce]

    def verify(self, assertion: StepUpAssertion, *, check_factor: CheckFactor) -> StepUpReceipt:
        """Consume ``assertion`` once and return its receipt, or raise ``PairingRefused``.

        ``check_factor(assertion, signed_bytes)`` checks the signature against the key enrolled for that device
        and factor. Only ``True`` passes; an exception from it is a refusal. An assertion it refuses is not
        remembered, so no one can use up a nonce or fill the cache without the device's key."""
        checked = _check_shape(assertion)
        self._check_device(checked.device_id, checked.action)
        with self._lock:
            self._check_unused(checked)  # refused before the cost of a signature check
        try:
            proven = check_factor(checked, checked.signed_bytes()) is True
        except Exception as exc:  # noqa: BLE001 - a check that could not finish has proven nothing
            raise PairingRefused("assertion_unverified", "the factor check failed") from exc
        if not proven:
            raise PairingRefused("assertion_unverified")
        with self._lock:
            now = self._check_unused(checked)
            if len(self._used) >= _MAX_RETAINED_ASSERTIONS:
                self._forget_expired(now)
                if len(self._used) >= _MAX_RETAINED_ASSERTIONS:
                    raise PairingRefused("assertion_busy", "too many assertions are still live")
            self._check_device(checked.device_id, checked.action)
            receipt = StepUpReceipt(checked.device_id, checked.action, checked.card_digest, checked.nonce,
                                    checked.hardware_factor, checked.issued_at + self._ttl_s, self)
            self._used[checked.nonce] = _Used(checked.issued_at, receipt)
            return receipt

    def _redeem(self, receipt: StepUpReceipt) -> None:
        """Spend ``receipt``. It must be the very object ``verify`` returned: an equal one proves nothing."""
        with self._lock:
            used = self._used.get(receipt.nonce) if type(receipt.nonce) is str else None
            if used is None or used.receipt is not receipt:
                raise PairingRefused("assertion_invalid", "not a receipt of this verifier")
            self._check_fresh(used.issued_at)
            if used.redeemed:
                raise PairingRefused("assertion_replayed")
            self._check_device(receipt.device_id, receipt.action)
            used.redeemed = True


@dataclass(frozen=True)
class AttenuatedPrincipal:
    """What a relay key holds for one frame. It decides that frame only and is never the owner.

    ``scopes`` is the standing part. ``stepup_method`` is the one method a receipt added for this frame.
    ``missing`` is ``None`` when the frame is covered, else ``(name, right it needs)``. ``stepup_refused``
    says why a receipt that came along was not used."""

    device_id: str
    scopes: frozenset[str]
    missing: tuple[str, str] | None
    stepup_method: str | None = None
    stepup_refused: str | None = None
    never_owner: bool = field(default=True, init=False)

    @property
    def allowed(self) -> bool:
        return self.missing is None


def _spend_for(receipt: object, device_id: str, frame: Mapping[str, Any], right: str) -> str | None:
    """Redeem ``receipt`` for ``frame``, or the code it is refused with. One that does not match is not spent."""
    if type(receipt) is not StepUpReceipt or type(receipt._issuer) is not StepUpVerifier:
        return "assertion_invalid"
    try:
        if receipt.device_id != device_id or receipt.card_digest != frame_digest(frame):
            return "assertion_mismatch"
        if receipt.action != right:
            return "assertion_wrong_action"
        receipt._issuer._redeem(receipt)
    except PairingRefused as exc:
        return exc.code
    return None


def attenuate_relay_principal(*, device_record: DeviceRecord, relay_key_rights: Iterable[str],
                              frame: Mapping[str, Any],
                              stepup_receipt: StepUpReceipt | None = None) -> AttenuatedPrincipal:
    """The rights both the device and its relay key name, plus one method for this frame if a receipt covers it.

    The intersection is of the words themselves: a key that holds ``run`` and a device that holds
    ``run.stop`` share neither. ``manage``, and every method under it, is stripped from the result. A receipt
    is spent only when the frame needs it, and a refused one leaves the standing rights as they are, so a
    bad receipt never costs a device its Stop. The record is a snapshot: the caller admits the request with
    the live ``DeviceBook`` as for any other; a receipt is checked against that book here."""
    if type(device_record) is not DeviceRecord or not is_device_id(device_record.device_id):
        raise PairingRefused("device_unknown", "a relay principal is made from a DeviceRecord")
    if device_record.revoked_at is not None:
        raise PairingRefused("device_revoked")
    if type(frame) is not dict:
        raise PairingRefused("frame_invalid", "a frame is one plain JSON object")
    try:
        shared = frozenset(key_rights(device_record.scopes)) & frozenset(key_rights(relay_key_rights))
    except RightsRefused as exc:
        raise PairingRefused("scope_invalid", str(exc)) from None
    scopes = frozenset(word for word in shared if METHOD_RIGHTS.get(word, word) != MANAGE)
    missing = needs(scopes, frame)
    if missing is None or stepup_receipt is None:
        return AttenuatedPrincipal(device_record.device_id, scopes, missing)
    method, right = frame_method(frame)
    if right not in DANGEROUS_ACTIONS:  # manage, or a name the method table does not have
        return AttenuatedPrincipal(device_record.device_id, scopes, missing, stepup_refused="scope_refused")
    refused = _spend_for(stepup_receipt, device_record.device_id, frame, right)
    if refused is not None:
        return AttenuatedPrincipal(device_record.device_id, scopes, missing, stepup_refused=refused)
    return AttenuatedPrincipal(device_record.device_id, scopes, None, stepup_method=method)
