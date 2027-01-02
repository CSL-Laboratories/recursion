"""The L0 capability broker for outbound Hands (lane REMOTE, wave 3): grants, Stop, acks, revocation.

A pure library. It opens no socket, listens on nothing and reads no file, so it adds no network face
(the relay's rule, CX-026): whatever carries a grant or a frame to a Hand is the caller's transport.

What it holds, all in memory: the HMAC-SHA256 key it signs with (never shown), the capabilities it may
grant, the Stop epoch, the acknowledgement ledger and the head of the revocation chain. The ledger, the
revocation head and the Stop epoch share ONE lock, so a Stop and an ack are ordered: no ack is recorded
after the Stop that retires its epoch, also on a free-threaded interpreter with the GIL off.

The rules, each with a test that fails without it:

* A capability is a word of the relay's vocabulary (``rights.key_rights``: ``read``, ``run``,
  ``approve``, ``manage`` and the single methods of the method table); the broker grants only the ones
  it was given (``capabilities``, by default a paired device's watch and Stop, ``pairing.DEVICE_SCOPES``).
  Names of tier S0 (``polyglot_abi.is_reserved``: ``host`` and its dotted names, the safety marks) and
  ``accept_risk`` and ``policy.widen`` are refused to every remote grant, whatever was given (track H4).
* A grant names one hand, one session, one job, one capability and a number of chunks, for one epoch.
  It lives ``DEFAULT_TTL_S`` (60) seconds unless asked for less or more, at most ``MAX_TTL_S`` (300). At
  its expiry instant it is expired: ``now >= expires_at`` is refused. So is a time before its issue: a
  monotonic clock starts again with the host, and a grant kept across that would outlive its own ttl.
* The grant's MAC is HMAC-SHA256 under the domain ``outbound_hand.v1/grant`` over the canonical JSON of
  its signed fields (sorted keys, no spaces, ASCII), compared in constant time. A grant is a closed
  object: a field it does not have, or one it lacks, refuses it.
* ``stop()`` latches the current epoch under the shared lock. While stopped no grant is issued or
  honoured, and an ack is ``discarded``, leaving the ledger as it was; so is every later ack of a frame
  whose epoch is at or below the last stopped epoch. Only an ack under an authentic, unexpired grant of a
  hand not revoked, for its own job, chunks and epoch, is told so: any other is refused as it would be with
  no Stop, so an answer never tells a stranger of a Stop or an epoch. ``resume(epoch)`` is for the trusted
  local side only: it opens a fresh epoch above every earlier one, never a retired one, and never for a
  revoked hand.
* An ack of ``(job, seq)`` is recorded once. Its replay with the same frame returns the recorded outcome
  and records nothing; a different frame for the same ``(job, seq)`` is refused.
* The revocation chain is hash-linked and contiguous from version 1: a head is applied only when its
  version is the current one plus one, its ``prev_hash`` is the current head's hash, its MAC (domain
  ``outbound_hand.v1/revocation``) is authentic and it revokes at least every hand already revoked. An
  older head (a rollback), a gap and a fork are refused, and the state stays as it was. A revoked hand
  is refused at once on ``issue_grant``, ``check``, ``ack`` and ``resume``.

Every check compares exact types (``type(x) is int``, ``type(x) is str``), so ``True`` is not a number.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from recursion_core.plugin_host.polyglot_abi import U64, Refused, is_reserved

from .hand_frames import FrameRefused, decode_snapshot, holds_exactly
from .pairing import DEVICE_SCOPES
from .rights import RightsRefused, key_rights, listed_words

GRANT_DOMAIN = b"outbound_hand.v1/grant"
REVOCATION_DOMAIN = b"outbound_hand.v1/revocation"
GRANT_VERSION = 1
REVOCATION_VERSION = 1
DEFAULT_TTL_S = 60
MAX_TTL_S = 300
MAX_CHUNKS = 4096
KEY_BYTES = 32
GENESIS_HASH = "0" * 64
# Track H4: never granted to a remote principal, whatever the broker was given.
REMOTE_REFUSED = frozenset({"accept_risk", "policy.widen"})
# The signed fields of a grant, in the order a grant is built (not sorted: the MAC sorts them itself).
SIGNED_FIELDS = ("v", "hand", "sid", "job", "capability", "chunks", "epoch", "issued_at_ms", "expires_at_ms",
                 "nonce")
GRANT_FIELDS = frozenset(SIGNED_FIELDS) | {"mac"}
CALL_FIELDS = frozenset({"hand", "sid", "job", "capability", "chunk"})
HEAD_FIELDS = frozenset({"v", "version", "prev_hash", "revoked", "mac"})
MAX_REVOKED = 4096
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_NONCE = re.compile(r"[0-9a-f]{32}")


class BrokerRefused(Exception):
    """A refusal with a stable code (``.code``) and words for a person (``.detail``)."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Grant:
    """One signed grant. ``as_dict()`` is its closed wire object; ``check`` takes either form. The MAC makes the
    grant one that can be used, so the ``repr``, which a log or a traceback would keep, leaves it out."""

    v: int
    hand: str
    sid: str
    job: str
    capability: str
    chunks: int
    epoch: int
    issued_at_ms: int
    expires_at_ms: int
    nonce: str
    mac: str = field(repr=False)

    def as_dict(self) -> dict:
        return {name: getattr(self, name) for name in (*SIGNED_FIELDS, "mac")}


def _ident(value, what: str) -> str:
    if type(value) is not str or not _ID.fullmatch(value):
        raise BrokerRefused("bad_id", f"{what} is 1 to 64 letters, digits, '_' or '-'")
    return value


def _whole(value, low: int, high: int, what: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise BrokerRefused("bad_value", f"{what} must be an int from {low} to {high}")
    return value


def _hex(value, pattern: re.Pattern, what: str) -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        raise BrokerRefused("bad_value", f"{what} is lower case hex")
    return value


def _ttl_ms(ttl_s) -> int:
    # Compared, never converted: NaN and inf fail the range, and an int too large for a float does not raise.
    if (type(ttl_s) is not int and type(ttl_s) is not float) or not 0 < ttl_s <= MAX_TTL_S:
        raise BrokerRefused("bad_ttl", f"ttl_s is a finite number above 0 and at most {MAX_TTL_S}")
    ttl_ms = int(round(ttl_s * 1000))
    if ttl_ms < 1:
        raise BrokerRefused("bad_ttl", "ttl_s is at least one millisecond")
    return ttl_ms


def _signed_bytes(domain: bytes, body: dict) -> bytes:
    """What a MAC covers: the domain, a zero byte, then the body's canonical JSON."""
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return domain + b"\x00" + text.encode("ascii")


def head_hash(head: dict) -> str:
    """The hash a revocation head is linked by: SHA-256 of its canonical JSON, MAC included. What is not a
    well-formed head is refused, never hashed."""
    return hashlib.sha256(_signed_bytes(REVOCATION_DOMAIN, _head_body(head))).hexdigest()


def _head_body(head) -> dict:
    """A private, checked copy of a revocation head, its ``revoked`` a tuple. The MAC is not checked here."""
    if type(head) is not dict:
        raise BrokerRefused("bad_revocation_head", "a head is a dict")
    head = dict(head)
    if not holds_exactly(head, HEAD_FIELDS):
        raise BrokerRefused("bad_revocation_head", "a head holds exactly v, version, prev_hash, revoked, mac")
    if type(head["revoked"]) is not list:
        raise BrokerRefused("bad_revocation_head", "revoked is a list of hands")
    revoked = head["revoked"] = tuple(head["revoked"])
    if type(head["v"]) is not int or head["v"] != REVOCATION_VERSION:
        raise BrokerRefused("bad_revocation_head", f"a head is version {REVOCATION_VERSION}")
    _whole(head["version"], 1, U64, "version")
    _hex(head["prev_hash"], _HEX64, "prev_hash")
    _hex(head["mac"], _HEX64, "mac")
    if len(revoked) > MAX_REVOKED:
        raise BrokerRefused("bad_revocation_head", f"revoked is a list of at most {MAX_REVOKED} hands")
    for hand in revoked:
        _ident(hand, "hand")
    if revoked != tuple(sorted(set(revoked))):
        raise BrokerRefused("bad_revocation_head", "revoked is sorted and names each hand once")
    return head


def _grant_body(grant) -> dict:
    if type(grant) is Grant:
        body = grant.as_dict()
    elif type(grant) is dict:
        body = dict(grant)
    else:
        raise BrokerRefused("bad_grant", "a grant is a Grant or its dict")
    if not holds_exactly(body, GRANT_FIELDS):
        raise BrokerRefused("bad_grant", "a grant holds exactly its own fields")
    if type(body["v"]) is not int or body["v"] != GRANT_VERSION:
        raise BrokerRefused("bad_grant", f"a grant is version {GRANT_VERSION}")
    for name in ("hand", "sid", "job"):
        _ident(body[name], name)
    if type(body["capability"]) is not str:
        raise BrokerRefused("bad_grant", "a capability is a str")
    _whole(body["chunks"], 1, MAX_CHUNKS, "chunks")
    _whole(body["epoch"], 1, U64, "epoch")
    _whole(body["issued_at_ms"], 0, U64, "issued_at_ms")
    _whole(body["expires_at_ms"], body["issued_at_ms"] + 1, body["issued_at_ms"] + MAX_TTL_S * 1000,
           "expires_at_ms")
    _hex(body["nonce"], _NONCE, "nonce")
    _hex(body["mac"], _HEX64, "mac")
    return body


def _call_body(call) -> dict:
    if type(call) is not dict:
        raise BrokerRefused("bad_call", "a call is a dict")
    body = dict(call)
    if not holds_exactly(body, CALL_FIELDS):
        raise BrokerRefused("bad_call", "a call holds exactly hand, sid, job, capability and chunk")
    for name in ("hand", "sid", "job"):
        _ident(body[name], name)
    if type(body["capability"]) is not str:
        raise BrokerRefused("bad_call", "a capability is a str")
    _whole(body["chunk"], 0, MAX_CHUNKS, "chunk")
    return body


class CapabilityBroker:
    """Issue and check grants for outbound Hands, latch Stop, record acks and follow the revocation chain.

    ``capabilities`` are the words it may grant (``rights.key_rights``; default watch and Stop). ``key`` is
    the signing key (at least ``KEY_BYTES`` bytes; default fresh random bytes). ``clock`` gives seconds on a
    monotonic clock (default ``time.monotonic``).
    """

    def __init__(self, capabilities: Iterable[str] = DEVICE_SCOPES, *, key: bytes | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        try:
            words = listed_words(capabilities)
        except RightsRefused as exc:
            raise BrokerRefused("unknown_capability", str(exc)) from None
        for word in words:
            if type(word) is str and self._refused_remote(word):
                raise BrokerRefused("reserved_capability", f"{word} is never granted to a remote principal")
        try:
            self._capabilities = frozenset(key_rights(words))
        except RightsRefused as exc:
            raise BrokerRefused("unknown_capability", str(exc)) from None
        if key is None:
            key = secrets.token_bytes(KEY_BYTES)
        if type(key) is not bytes or len(key) < KEY_BYTES:
            raise BrokerRefused("bad_key", f"a key is at least {KEY_BYTES} bytes")
        if not callable(clock):
            raise BrokerRefused("bad_clock", "clock must be callable")
        self._key = key
        self._clock = clock
        # ONE lock: the ledger, the revocation head and the Stop epoch are read and written under it only.
        self._lock = threading.Lock()
        self._epoch = 1
        self._stopped = False
        self._stopped_epoch = 0
        self._stop_ordinal = 0
        self._ledger: dict[tuple[str, int], dict] = {}
        self._ordinal = 0
        self._rev_version = 0
        self._rev_hash = GENESIS_HASH
        self._revoked: frozenset = frozenset()

    def __repr__(self) -> str:
        return f"CapabilityBroker(capabilities={sorted(self._capabilities)!r})"

    @property
    def capabilities(self) -> frozenset:
        return self._capabilities

    # -- capabilities, MAC, clock ---------------------------------------------------------------

    @staticmethod
    def _refused_remote(name: str) -> bool:
        try:
            return is_reserved(name) or name in REMOTE_REFUSED
        except Refused:
            return False

    def _capability(self, name) -> str:
        if type(name) is not str:
            raise BrokerRefused("bad_capability", "a capability is a str")
        try:
            reserved = is_reserved(name)
        except Refused:
            raise BrokerRefused("undeclared_capability", f"{ascii(name)[:80]} is not a capability") from None
        if reserved or name in REMOTE_REFUSED:
            raise BrokerRefused("reserved_capability", f"{name} is never granted to a remote principal")
        if name not in self._capabilities:
            raise BrokerRefused("undeclared_capability", f"{name} is not one this broker grants")
        return name

    def _mac(self, domain: bytes, body: dict) -> str:
        return hmac.new(self._key, _signed_bytes(domain, body), hashlib.sha256).hexdigest()

    def _now_ms(self) -> int:
        now = self._clock()
        # In range before it is multiplied: a time past U64 milliseconds could overflow, or sign a grant that
        # ``check`` refuses. NaN, inf and an int too large for a float are out of range without a conversion.
        if (type(now) is not int and type(now) is not float) or not 0 <= now <= U64 // 1000:
            raise BrokerRefused("bad_clock", "the clock gave no finite time")
        return math.floor(now * 1000)

    # -- grants ---------------------------------------------------------------------------------

    def issue_grant(self, hand, sid, job, capability, chunks, ttl_s=DEFAULT_TTL_S) -> Grant:
        """Sign a grant of one capability to one hand, session and job, for ``chunks`` chunks."""
        _ident(hand, "hand")
        _ident(sid, "sid")
        _ident(job, "job")
        self._capability(capability)
        _whole(chunks, 1, MAX_CHUNKS, "chunks")
        ttl_ms = _ttl_ms(ttl_s)
        with self._lock:
            if hand in self._revoked:
                raise BrokerRefused("hand_revoked", f"{hand} is revoked")
            if self._stopped:
                raise BrokerRefused("stopped", "Stop is latched; no grant is issued until a fresh epoch")
            issued = self._now_ms()
            body = {"v": GRANT_VERSION, "hand": hand, "sid": sid, "job": job, "capability": capability,
                    "chunks": chunks, "epoch": self._epoch, "issued_at_ms": issued,
                    "expires_at_ms": issued + ttl_ms, "nonce": secrets.token_hex(16)}
            return Grant(**body, mac=self._mac(GRANT_DOMAIN, body))

    def _verify_locked(self, grant, *, stop_gate: bool, epoch_gate: bool = True) -> dict:
        """The authentic grant's fields. Its form, MAC, capability, hand and times are always checked, and before
        the Stop (``stop_gate``) and the epoch (``epoch_gate``), which a caller may leave to itself."""
        body = _grant_body(grant)
        expected = self._mac(GRANT_DOMAIN, {name: body[name] for name in SIGNED_FIELDS})
        if not hmac.compare_digest(expected.encode("ascii"), body["mac"].encode("ascii")):
            raise BrokerRefused("bad_mac", "the grant's MAC is not this broker's")
        self._capability(body["capability"])
        if body["hand"] in self._revoked:
            raise BrokerRefused("hand_revoked", f"{body['hand']} is revoked")
        now = self._now_ms()
        if now >= body["expires_at_ms"]:
            raise BrokerRefused("grant_expired", "the grant has expired")
        if now < body["issued_at_ms"]:
            raise BrokerRefused("grant_expired", "the clock is behind the grant's issue: it is of an earlier clock")
        if stop_gate and self._stopped:
            raise BrokerRefused("stopped", "Stop is latched")
        if epoch_gate and body["epoch"] != self._epoch:
            raise BrokerRefused("epoch_retired", "the grant is of a retired epoch")
        return body

    def check(self, grant, call) -> dict:
        """Whether ``call`` may run under ``grant`` now: the checked grant's words, or ``BrokerRefused``."""
        call = dict(call) if type(call) is dict else call
        with self._lock:
            body = self._verify_locked(grant, stop_gate=True)
            asked = _call_body(call)
            for name in ("hand", "sid", "job", "capability"):
                if asked[name] != body[name]:
                    raise BrokerRefused("call_mismatch", f"the call's {name} is not the grant's")
            if not asked["chunk"] < body["chunks"]:
                raise BrokerRefused("chunk_out_of_range", "the chunk is past the grant's chunks")
            return {"ok": True, "hand": body["hand"], "sid": body["sid"], "job": body["job"],
                    "capability": body["capability"], "chunk": asked["chunk"], "epoch": body["epoch"]}

    # -- Stop and resume ------------------------------------------------------------------------

    def stop(self) -> int:
        """Latch Stop on the current epoch and return it. Idempotent while stopped."""
        with self._lock:  # Stop latches under the ledger's own lock
            if not self._stopped:
                self._stopped = True
                self._stopped_epoch = self._epoch
                self._stop_ordinal = self._ordinal
            return self._stopped_epoch

    def resume(self, epoch, *, hand=None) -> int:
        """Trusted local only: open ``epoch``, above every earlier one, after a Stop. Never for a revoked hand."""
        _whole(epoch, 1, U64, "epoch")
        if hand is not None:
            _ident(hand, "hand")
        with self._lock:
            if hand is not None and hand in self._revoked:
                raise BrokerRefused("hand_revoked", f"{hand} is revoked and is never resumed")
            if not self._stopped:
                raise BrokerRefused("not_stopped", "resume opens a fresh epoch after a Stop")
            if epoch <= self._epoch:
                raise BrokerRefused("epoch_retired", "a retired epoch is never opened again")
            self._epoch = epoch
            self._stopped = False
            return self._epoch

    # -- acks -----------------------------------------------------------------------------------

    def ack(self, job, seq, frame, *, grant) -> dict:
        """Record the result frame ``seq`` of ``job`` under ``grant``, or discard it after a Stop."""
        _ident(job, "job")
        _whole(seq, 0, U64 - 1, "seq")
        try:
            snapshot = decode_snapshot(frame)
        except FrameRefused as exc:
            raise BrokerRefused("bad_frame", exc.code) from None
        if snapshot.seq != seq:
            raise BrokerRefused("frame_mismatch", "the frame's sequence is not the ack's")
        digest = hashlib.sha256(frame).hexdigest()
        with self._lock:
            # The grant first: what is refused here says nothing of the Stop or of the epochs.
            body = self._verify_locked(grant, stop_gate=False, epoch_gate=False)
            if job != body["job"]:
                raise BrokerRefused("call_mismatch", "the ack's job is not the grant's")
            if not seq < body["chunks"]:
                raise BrokerRefused("chunk_out_of_range", "the ack's sequence is past the grant's chunks")
            if snapshot.epoch > self._stopped_epoch and body["epoch"] != self._epoch:
                raise BrokerRefused("epoch_retired", "the grant is of a retired epoch")
            if snapshot.epoch != body["epoch"]:  # also under a Stop: a grant asks of no epoch but its own
                raise BrokerRefused("epoch_mismatch", "the frame is not of the grant's epoch")
            if self._stopped or snapshot.epoch <= self._stopped_epoch:
                return {"status": "discarded", "job": job, "seq": seq, "epoch": snapshot.epoch}
            cached = self._ledger.get((job, seq))
            if cached is not None:
                if hmac.compare_digest(cached["digest"], digest):
                    return dict(cached)
                raise BrokerRefused("ack_conflict", "another frame was already recorded for this job and sequence")
            self._ordinal += 1
            outcome = {"status": "recorded", "job": job, "seq": seq, "epoch": snapshot.epoch, "digest": digest,
                       "ordinal": self._ordinal}
            self._ledger[(job, seq)] = outcome
            return dict(outcome)

    def ledger(self) -> tuple:
        """The recorded acks, in the order they were recorded (copies)."""
        with self._lock:
            return tuple(dict(entry) for entry in sorted(self._ledger.values(), key=lambda e: e["ordinal"]))

    def state(self) -> dict:
        """The epoch, the Stop latch and the revocation head, read under the shared lock."""
        with self._lock:
            return {"epoch": self._epoch, "stopped": self._stopped, "stopped_epoch": self._stopped_epoch,
                    "stop_ordinal": self._stop_ordinal, "ledger_size": len(self._ledger),
                    "revocation_version": self._rev_version, "revocation_hash": self._rev_hash,
                    "revoked": tuple(sorted(self._revoked))}

    # -- revocation -----------------------------------------------------------------------------

    def sign_revocation_head(self, version, prev_hash, revoked) -> dict:
        """Trusted local only: the signed head ``version`` after ``prev_hash``, revoking ``revoked``."""
        _whole(version, 1, U64, "version")
        _hex(prev_hash, _HEX64, "prev_hash")
        if isinstance(revoked, (str, bytes, Mapping)):
            raise BrokerRefused("bad_revocation_head", "revoked is a list of hands")
        hands: set[str] = set()
        try:
            for hand in revoked:  # one at a time: nothing is read past the first item that is refused
                hands.add(_ident(hand, "hand"))
                if len(hands) > MAX_REVOKED:  # never sign a head that apply_revocation_head refuses
                    raise BrokerRefused("bad_revocation_head", f"revoked is a list of at most {MAX_REVOKED} hands")
        except TypeError:
            raise BrokerRefused("bad_revocation_head", "revoked is a list of hands") from None
        body = {"v": REVOCATION_VERSION, "version": version, "prev_hash": prev_hash, "revoked": sorted(hands)}
        return {**body, "mac": self._mac(REVOCATION_DOMAIN, body)}

    def apply_revocation_head(self, head) -> int:
        """Advance the revocation chain by exactly one authentic head, or refuse and change nothing."""
        head = _head_body(head)
        version, revoked = head["version"], head["revoked"]
        body = {name: head[name] for name in ("v", "version", "prev_hash", "revoked")}
        expected = self._mac(REVOCATION_DOMAIN, body)
        if not hmac.compare_digest(expected.encode("ascii"), head["mac"].encode("ascii")):
            raise BrokerRefused("bad_revocation_mac", "the head's MAC is not authentic")
        new_hash = head_hash({**head, "revoked": list(revoked)})
        new_revoked = frozenset(revoked)
        with self._lock:
            if version <= self._rev_version:
                raise BrokerRefused("revocation_rollback", "the head is not newer than the current one")
            if version != self._rev_version + 1:
                raise BrokerRefused("revocation_gap", "the head skips a version")
            if head["prev_hash"] != self._rev_hash:
                raise BrokerRefused("revocation_fork", "the head does not follow the current one")
            if not self._revoked <= new_revoked:
                raise BrokerRefused("revocation_shrink", "a head never lifts a revocation")
            self._rev_version = version
            self._rev_hash = new_hash
            self._revoked = new_revoked
            return version
