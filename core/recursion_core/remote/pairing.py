"""Pairing-state models (lane REMOTE, first slice): a one-time pairing offer and the limit on failed tries.

Pure and in memory: nothing here mints a token, writes a file or answers a request, and no daemon reads it.
The device store and the phone door of this lane's later slices keep these rules; the one token
authority (mint, hash, revoke) is lane CONTROL's credentials, not this file. What a successful
redemption returns is a ``PairingGrant``: what to ask that authority for, never a credential.

The rules, each with a test that fails without it:

* A device's rights are in the core's one vocabulary (read, run, approve, manage) plus single methods
  of the method table (``rights.py``), chosen by the person per device. Without a passkey a device may
  hold ``read``, single methods whose own right is read, and the one method ``run.stop``: watch and
  Stop, the default written ``read`` plus ``run.stop`` (``DEVICE_SCOPES``). This package has no passkey,
  so run and approve, whole or as a single method, are refused. Manage is never granted by pairing
  (PRODUCT.md 1017-1018, O34; grill Q40), and an unknown word (the old ``stop`` included) is refused.
* A grant's words go to two holders, never one widened for the other (``split_grant``). The token
  authority (``control.credentials.check_grant``) takes whole scopes only, so a device token is asked for
  with the grant's whole rights alone (``PairingGrant.token_scopes``: ``read`` for the default). A single
  method (``run.stop`` of the default) has no word in a token: it is held by the device's relay key, whose
  forced command names the device (``relay.py --device``), and the relay's own table forwards it
  (``PairingGrant.relay_methods``). Stop is never turned into the whole ``run`` scope to fit a token; until
  lane CONTROL's tokens carry single methods, a device's Stop goes by its relay key only.
* An offer is bound when it is issued to its scopes, its label and its deadline. Redeeming it cannot
  widen or change any of them: the redeemer sends only the offer id and the code.
* The code is 128 random bits, shown once. Only its SHA-256 is kept, and it is compared in constant
  time. (A QR code is enrollment, not authorization: the code proves only that its holder saw it.)
* The deadline is two minutes after issue and is never extended. At or after it the offer is expired.
* An offer is redeemed at most once, also when redemptions race; a reused code is refused.
* Five wrong codes lock the offer for good; a locked or cancelled offer redeems nothing.
* At most eight offers are open at once.
* Failed tries are limited per source in a sliding window, and all sources together too.
* A clock that gives no finite time (NaN, an infinity, an int no float holds, not a number) decides nothing:
  issuing, redeeming and accepting are refused ``bad_clock``. Cancelling an open offer still works, also when
  the clock raises. A time before an offer's, an assertion's or a pairing's own start is of a clock that started
  again: what it dates has ended, since on that clock it would outlive its own bound.
* The code and the ids are drawn whole or not at all: a random source that gives fewer bytes issues nothing.

Nothing here asks for a second factor, at pairing or per approval: there is no passkey in this package,
so a device is never given a scope that would need one.

What this package keeps is the settled values of record 20261115-csl238-harness-dr-09-phone-pairing-01,
named once below: a pairing lasts at most 30 days, and 7 days if unused; a dangerous action needs a
fresh assertion per action, valid 60 seconds; without a passkey a device may only watch and Stop.
There is no passkey here, so every device is passkey-less. A 90-day cap, a 15-minute step-up and a
TOTP fallback are not these values and are not built.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import math
import re
import secrets
import sys
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from recursion_core.remote.rights import (METHOD_RIGHTS, RIGHTS, RightsRefused, key_rights, listed_words,
                                          shown_word)

# Settled pairing values of csl-research record 20261115-csl238-harness-dr-09-phone-pairing-01.
# One block, and the only place these numbers are named. A pairing lasts at most 30 days, and
# 7 days if unused. A dangerous action needs a fresh assertion per action, valid 60 seconds.
# Without a passkey a paired device may watch and Stop only. This package has no passkey, so
# every device is passkey-less and DEVICE_SCOPES is watch and Stop only, in the core's words: the right
# read and the one method run.stop. No action here was marked dangerous; run and approve are treated as
# the dangerous actions.
PAIRING_MAX_AGE_S = 30 * 24 * 60 * 60
PAIRING_UNUSED_AGE_S = 7 * 24 * 60 * 60
DANGEROUS_ASSERTION_TTL_S = 60.0
DEVICE_SCOPES = ("read", "run.stop")
DANGEROUS_ACTIONS = ("run", "approve")
MANAGE = "manage"
OFFER_TTL_S = 120.0
CODE_BYTES = 16
MAX_WRONG_CODES = 5
MAX_OPEN_OFFERS = 8
_MAX_RETAINED_OFFERS = 1024
_MAX_RETAINED_ASSERTIONS = 4096
# The longest name of where a try came from (an overlay address is far shorter): each is kept by the limiter.
_SOURCE_MAX_CHARS = 256

OPEN, REDEEMED, EXPIRED, LOCKED, CANCELLED = "open", "redeemed", "expired", "locked", "cancelled"
# Printable ASCII, no leading or trailing space: no control or bidirectional characters in a label.
_LABEL = re.compile(r"[!-~](?:[ -~]{0,62}[!-~])?")
# The pairing origin, whole: https://, a DNS name (labels of letters, digits and inner hyphens) or a
# bracketed IPv6 address, an optional port of 1 to 5 digits, an optional final slash. Nothing else: no
# user, path, query, fragment, whitespace or control character.
_DNS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_ORIGIN = re.compile(rf"https://(?P<host>{_DNS_LABEL}(?:\.{_DNS_LABEL})*|\[(?P<ipv6>[0-9A-Fa-f:.]+)\])"
                     r"(?::(?P<port>[0-9]{1,5}))?/?")
# The link's grammar, as a format (not a setting): a host of at most 255 characters, a port of at most five
# digits, an offer id and a code of at most 64 URL-safe characters each. The longest link it allows is
# https://, the host, :65535, /pair#offer=, the offer id, &code= and the code: PAIRING_LINK_MAX_CHARS.
_HOST_MAX_CHARS = 255
_TOKEN_MAX_CHARS = 64
_TOKEN = re.compile(rf"[A-Za-z0-9_-]{{1,{_TOKEN_MAX_CHARS}}}")
PAIRING_LINK_MAX_CHARS = (len("https://") + _HOST_MAX_CHARS + len(":65535") + len("/pair#offer=") + _TOKEN_MAX_CHARS
                          + len("&code=") + _TOKEN_MAX_CHARS)


class PairingRefused(Exception):
    """A pairing step was refused. ``code`` is a typed word; ``detail`` is for the operator."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail


def device_scopes(scopes: Iterable[str]) -> tuple[str, ...]:
    """A paired device's rights, checked and in canonical order (``rights.key_rights``).

    ``manage``, and the dangerous actions ``run`` and ``approve``, are ``scope_refused``, whole or as a
    single method of the table whose own right they are (``run.stop`` excepted, the Stop of
    ``DEVICE_SCOPES``). There is no passkey in this package, so a device may only watch (``read``, and
    single methods whose right is read) and Stop (``run.stop``).
    """
    try:
        items = listed_words(scopes)  # a mapping is refused here: read by its keys, {"read": False} grants read
    except RightsRefused as exc:
        raise PairingRefused("scope_invalid", str(exc)) from None
    if not items:
        raise PairingRefused("scope_invalid", "a device needs at least one scope")
    for scope in items:
        if type(scope) is not str:
            raise PairingRefused("scope_invalid", f"unknown scope {shown_word(scope)}")
        right = METHOD_RIGHTS.get(scope, scope)  # a single method stands under its own row's right
        if right == MANAGE:
            raise PairingRefused("scope_refused", "pairing never grants manage")
        if right in DANGEROUS_ACTIONS and scope not in DEVICE_SCOPES:
            raise PairingRefused("scope_refused", "without a passkey a device may only watch and stop")
    try:
        return key_rights(items)
    except RightsRefused as exc:
        raise PairingRefused("scope_invalid", str(exc)) from None


def split_grant(scopes: Iterable[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """``(whole rights, single methods)`` of a device's rights, each checked (``device_scopes``) and in order.

    The whole rights are the only words ``control.credentials.check_grant`` takes, so they alone are what a
    device token is asked for; empty when the device holds single methods only, and then no token is asked
    for at all. The single methods are held by the device's relay key alone (the relay's table forwards
    them). No method is ever widened into its row's whole right: ``run.stop`` never becomes ``run``."""
    checked = device_scopes(scopes)
    return (tuple(word for word in checked if word in RIGHTS),
            tuple(word for word in checked if word in METHOD_RIGHTS))


def finite_number(value: object) -> bool:
    """True for an int or a float that is finite as a float; never raises.

    The type is compared by identity: a bool, a ``Decimal``, a subclass or a look-alike (``__class__``, a
    metaclass ``__eq__``) is not one, and none of its own code runs. An int too large for a float
    (``10**400``) makes ``math.isfinite`` raise ``OverflowError``: it is not one."""
    if type(value) is not int and type(value) is not float:
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _checked_time(now: float) -> float:
    """``now``, or ``bad_clock``: every comparison with NaN is false, so a deadline set from it never comes."""
    if not finite_number(now):
        raise PairingRefused("bad_clock", "the clock gave no finite time")
    return now


def read_clock(clock: Callable[[], float]) -> float:
    """One reading of ``clock``, refused ``bad_clock`` unless it is a finite number."""
    now = time_or_none(clock)
    if now is None:
        raise PairingRefused("bad_clock", "the clock gave no finite time")
    return now


def time_or_none(clock: Callable[[], float]) -> float | None:
    """One reading of ``clock``, or ``None`` when it raises or gives no finite time: for the steps that only
    take something away (a cancel, a revocation), which no broken clock may stop."""
    try:
        now = clock()
    except Exception:  # noqa: BLE001 - whatever the clock raises, the step goes on without a time
        return None
    return now if finite_number(now) else None


def _drawn(random_bytes: Callable[[int], bytes], count: int, code: str) -> str:
    """``count`` random bytes as URL-safe text, or the refusal ``code``: a short draw is a code one can guess."""
    try:
        raw = random_bytes(count)
    except Exception as exc:
        raise PairingRefused(code, "random source unavailable") from exc
    if type(raw) is not bytes or len(raw) != count:
        raise PairingRefused(code, "the random source did not give the bytes asked for")
    return _urlsafe(raw)


def _count(value: object, least: int) -> bool:
    return type(value) is int and value >= least


def _checked_offer_id(offer_id: object) -> str:
    """``offer_id``, or the refusal ``OfferBook.redeem`` gives it, before a lookup could hash or compare it."""
    if type(offer_id) is not str:
        raise PairingRefused("pairing_code_invalid", "an offer id is a string")
    return offer_id


def is_device_id(value: object) -> bool:
    """A device id is 1 to 64 letters, digits, ``_`` or ``-``, exactly a ``str``: what ``redeem`` draws and what a
    relay key's forced command can name (``relay.check_device_id``)."""
    return type(value) is str and _TOKEN.fullmatch(value) is not None


def pairing_lapsed(paired_at: float, last_accepted_at: float | None, now: float) -> bool:
    """True at the 30-day cap, or at 7 days with no accepted call since pairing or since the last one.

    ``last_accepted_at is None`` means there has been no accepted call since pairing, so the
    unused bound is measured from ``paired_at``. At the bound the pairing has lapsed. So it has at a time
    before either of them: the clock started again, and on it the pairing would outlive both bounds.
    """
    idle_from = paired_at if last_accepted_at is None else last_accepted_at
    if not all(finite_number(value) for value in (paired_at, idle_from, now)):
        return True
    if now < paired_at or now < idle_from:
        return True
    return now >= paired_at + PAIRING_MAX_AGE_S or now >= idle_from + PAIRING_UNUSED_AGE_S


def device_label(label: object) -> str:
    """A device's name as the owner typed it: 1 to 64 printable ASCII characters, no edge spaces."""
    if type(label) is not str or not _LABEL.fullmatch(label):
        raise PairingRefused("label_invalid", "a label is 1 to 64 printable ASCII characters")
    return label


def _urlsafe(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _digest(code: str) -> bytes:
    return hashlib.sha256(code.encode("ascii")).digest()


def pairing_link(origin: str, offer_id: str, code: str) -> str:
    """What the QR code carries: the overlay's HTTPS origin, then the offer id and the code in the fragment.

    The fragment is never sent in a request line, so neither the overlay's proxy nor a server log sees
    the code. The origin must be ``https://host[:port]`` with nothing else: a DNS name or a bracketed IPv6
    address, and a port from 1 to 65535 when one is given. The ``/pair`` path is provisional: the phone door
    that answers it is a later slice.
    """
    match = _ORIGIN.fullmatch(origin) if type(origin) is str else None
    if match is None or len(match.group("host")) > _HOST_MAX_CHARS:
        raise PairingRefused("origin_invalid", "the pairing origin is https://host[:port] and nothing else")
    if match.group("ipv6") is not None:
        try:
            ipaddress.IPv6Address(match.group("ipv6"))
        except ValueError:
            raise PairingRefused("origin_invalid", "the bracketed address is not an IPv6 address") from None
    port = match.group("port")
    if port is not None and not 1 <= int(port) <= 65535:
        raise PairingRefused("origin_invalid", "a port is 1 to 65535")
    for value in (offer_id, code):
        if type(value) is not str or not _TOKEN.fullmatch(value):
            raise PairingRefused("offer_invalid", "offer ids and codes are URL-safe base64")
    authority = match.group("host") + (f":{port}" if port is not None else "")
    return f"https://{authority}/pair#offer={offer_id}&code={code}"


@dataclass(frozen=True)
class IssuedOffer:
    """What the owner is shown once when an offer is issued; the code is not kept anywhere else, and is left
    out of the ``repr``, which a log or a traceback would keep."""

    offer_id: str
    code: str = field(repr=False)
    scopes: tuple[str, ...]
    label: str
    deadline: float


@dataclass(frozen=True)
class PairingGrant:
    """A redeemed offer: what to ask the token authority for. It is not a credential.

    ``scopes`` is every word the person chose. ``token_scopes`` is the part a device token can carry (whole
    rights, the words ``control.credentials.check_grant`` takes); ``relay_methods`` is the part only the
    device's relay key carries (single methods, ``run.stop`` of the default)."""

    offer_id: str
    device_id: str
    label: str
    scopes: tuple[str, ...]
    redeemed_at: float

    @property
    def token_scopes(self) -> tuple[str, ...]:
        """The whole rights to ask the token authority for (``("read",)`` for the default); empty when the
        grant names single methods only, and then no token is asked for."""
        return split_grant(self.scopes)[0]

    @property
    def relay_methods(self) -> tuple[str, ...]:
        """The single methods the device's relay key holds and no token can (``("run.stop",)`` for the default)."""
        return split_grant(self.scopes)[1]


@dataclass
class _Offer:
    offer_id: str
    code_digest: bytes
    scopes: tuple[str, ...]
    label: str
    issued_at: float
    deadline: float
    state: str = OPEN
    wrong: int = 0
    redeemed_at: float | None = None


def _check_source(source: str) -> None:
    if type(source) is not str or len(source) > _SOURCE_MAX_CHARS:
        raise PairingRefused("source_invalid", f"a source is a string of at most {_SOURCE_MAX_CHARS} characters")


def _deadline(now: float, ttl: float) -> float:
    end = now + ttl
    if not finite_number(end) or end <= now:
        raise PairingRefused("bad_clock", "the clock cannot represent the deadline")
    return end


class AttemptLimiter:
    """Failed tries in a sliding window: at most ``per_source`` from one source, ``overall`` from all.

    Not thread-safe on its own; ``OfferBook`` calls it under its lock. At most ``max_sources`` sources are
    tracked; the least recently seen is dropped first, and the overall limit still holds for all of them. Only
    the newest failures a limit can count are kept, however many are recorded.
    """

    def __init__(self, *, per_source: int = 5, overall: int = 30, window_s: float = 60.0,
                 max_sources: int = 1024) -> None:
        if not all(_count(value, 1) for value in (per_source, overall, max_sources)):
            raise ValueError("limits must be positive whole numbers")
        if not finite_number(window_s) or window_s <= 0:
            raise ValueError("limits must be positive: window_s is a finite number of seconds")
        self.per_source, self.overall, self.window_s, self.max_sources = per_source, overall, window_s, max_sources
        self._by_source: OrderedDict[str, deque[float]] = OrderedDict()
        self._all: deque[float] = deque(maxlen=min(overall, sys.maxsize))

    def _prune(self, times: deque[float], now: float) -> None:
        while times and now - times[0] >= self.window_s:
            times.popleft()

    def allow(self, source: str, now: float) -> bool:
        _check_source(source)
        _checked_time(now)
        self._prune(self._all, now)
        if len(self._all) >= self.overall:
            return False
        times = self._by_source.get(source)
        if times is None:
            return True
        self._prune(times, now)
        return len(times) < self.per_source

    def record_failure(self, source: str, now: float) -> None:
        _check_source(source)
        _checked_time(now)  # a NaN kept here would never leave the window, nor would any try after it
        self._all.append(now)
        times = self._by_source.pop(source, None)
        if times is None:
            times = deque(maxlen=min(self.per_source, sys.maxsize))
        times.append(now)
        self._by_source[source] = times  # most recently seen last
        while len(self._by_source) > self.max_sources:
            self._by_source.popitem(last=False)


@dataclass
class OfferBook:
    """The open pairing offers, in memory. Every decision is made under one lock.

    ``clock`` is a monotonic clock (seconds); ``random_bytes(n)`` is the random source. Both are
    injectable so that tests set the time and the codes instead of waiting or guessing.
    """

    clock: Callable[[], float] = time.monotonic
    random_bytes: Callable[[int], bytes] = secrets.token_bytes
    ttl_s: float = OFFER_TTL_S
    max_wrong: int = MAX_WRONG_CODES
    max_open: int = MAX_OPEN_OFFERS
    limiter: AttemptLimiter = field(default_factory=AttemptLimiter)

    def __post_init__(self) -> None:
        if not finite_number(self.ttl_s) or self.ttl_s <= 0:
            raise ValueError("ttl_s must be finite and positive")
        if not _count(self.max_wrong, 1) or not _count(self.max_open, 0):
            raise ValueError("max_wrong and max_open must be whole numbers, max_wrong at least 1")
        self._lock = threading.Lock()
        self._offers: dict[str, _Offer] = {}

    def issue(self, *, scopes: Iterable[str], label: str) -> IssuedOffer:
        """A new offer for a device with exactly ``scopes``; its code is returned once and kept only hashed."""
        checked = device_scopes(scopes)
        name = device_label(label)
        with self._lock:
            now = read_clock(self.clock)
            if sum(1 for offer in self._offers.values() if self._state(offer, now) == OPEN) >= self.max_open:
                raise PairingRefused("pairing_busy", f"at most {self.max_open} offers are open at once")
            deadline = _deadline(now, self.ttl_s)
            offer_id = _drawn(self.random_bytes, 9, "pairing_busy")
            code = _drawn(self.random_bytes, CODE_BYTES, "pairing_busy")
            if offer_id in self._offers:
                raise PairingRefused("pairing_busy", "offer id collision")
            if len(self._offers) >= _MAX_RETAINED_OFFERS:
                # Dict order is issue order. Never evict a still-redeemable offer.
                oldest = next((key for key, offer in self._offers.items() if self._state(offer, now) != OPEN), None)
                if oldest is None:
                    raise PairingRefused("pairing_busy", "offer book full")
                del self._offers[oldest]
            self._offers[offer_id] = _Offer(offer_id, _digest(code), checked, name, now, deadline)
            return IssuedOffer(offer_id, code, checked, name, deadline)

    def redeem(self, offer_id: object, code: object, *, source: str) -> PairingGrant:
        """Redeem an offer once. Every refusal but the rate limit counts as a failed try from ``source``.

        ``source`` is the door's name for where the try came from (the overlay peer's address, say): exactly a
        ``str``, since the failed tries are counted by it, of at most ``_SOURCE_MAX_CHARS`` characters.
        """
        _check_source(source)
        with self._lock:
            now = read_clock(self.clock)
            if not self.limiter.allow(source, now):
                raise PairingRefused("pairing_rate_limited")
            offer = self._offers.get(offer_id) if type(offer_id) is str else None
            if offer is None:
                self._fail(source, now, "pairing_code_invalid")
            state = self._state(offer, now)
            if state == OPEN and now < offer.issued_at:
                state = EXPIRED  # an earlier clock's offer: its deadline would come late, or never
            if state != OPEN:
                self._fail(source, now, {REDEEMED: "pairing_code_used", EXPIRED: "pairing_code_expired",
                                         LOCKED: "pairing_offer_locked", CANCELLED: "pairing_offer_cancelled"}[state])
            if not self._code_matches(offer, code):
                offer.wrong += 1
                if offer.wrong >= self.max_wrong:
                    offer.state = LOCKED
                self._fail(source, now, "pairing_code_invalid")
            # The device id is drawn before the offer is marked redeemed, inside the window a racing redemption
            # would use; tests/test_pairing.py stands in that window through ``random_bytes``.
            device_id = "dev_" + _drawn(self.random_bytes, 12, "pairing_busy")
            offer.state, offer.redeemed_at = REDEEMED, now
            return PairingGrant(offer.offer_id, device_id, offer.label, offer.scopes, now)

    def cancel(self, offer_id: str) -> bool:
        """End an open offer; ``False`` when it was not open. A clock with no finite time, or one that raises,
        does not stop it."""
        key = _checked_offer_id(offer_id)
        with self._lock:
            offer = self._offers.get(key)
            if offer is None or offer.state != OPEN:
                return False
            now = time_or_none(self.clock)
            if now is not None and self._state(offer, now) != OPEN:
                return False
            offer.state = CANCELLED
            return True

    def state(self, offer_id: str) -> str | None:
        """The offer's state now; ``None`` when the book holds no offer of that id."""
        key = _checked_offer_id(offer_id)
        with self._lock:
            offer = self._offers.get(key)
            return None if offer is None else self._state(offer, read_clock(self.clock))

    def _state(self, offer: _Offer, now: float) -> str:
        if offer.state == OPEN and now >= offer.deadline:
            return EXPIRED
        return offer.state

    @staticmethod
    def _code_matches(offer: _Offer, code: object) -> bool:
        # Longer than any code is wrong as it stands: hashing it would hold the book's lock for the length of it.
        if type(code) is not str or len(code) > _TOKEN_MAX_CHARS or not code.isascii():
            return False
        return hmac.compare_digest(_digest(code), offer.code_digest)

    def _fail(self, source: str, now: float, code: str) -> None:
        self.limiter.record_failure(source, now)
        raise PairingRefused(code)


@dataclass
class _Assertion:
    assertion_id: str
    action: str
    issued_at: float
    used: bool = False


@dataclass
class AssertionBook:
    """A fresh assertion for one dangerous action, valid for ``DANGEROUS_ASSERTION_TTL_S`` seconds.

    No action in this package was marked dangerous. ``run`` and ``approve`` are treated as the
    dangerous actions. Each assertion authorizes its own action once, and only while ``now`` is
    still before ``issued_at + DANGEROUS_ASSERTION_TTL_S`` (at 60 seconds, and later, it is
    refused). Replaying it, including for a second action, is refused. The assertion does not
    grant a scope: a passkey-less device still may not run or approve.

    ``clock`` is a monotonic clock (seconds). Tests inject one; nothing here reads the wall clock.
    """

    clock: Callable[[], float] = time.monotonic
    random_bytes: Callable[[int], bytes] = secrets.token_bytes

    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._by_id: dict[str, _Assertion] = {}

    def issue(self, action: str) -> str:
        """A new assertion id for one dangerous action. Watch and Stop take none."""
        if type(action) is not str or action not in DANGEROUS_ACTIONS:
            raise PairingRefused("action_not_dangerous", "only a dangerous action takes an assertion")
        with self._lock:
            now = read_clock(self.clock)
            _deadline(now, DANGEROUS_ASSERTION_TTL_S)
            assertion_id = _drawn(self.random_bytes, 9, "assertion_busy")
            if assertion_id in self._by_id:
                raise PairingRefused("assertion_busy", "assertion id collision")
            if len(self._by_id) >= _MAX_RETAINED_ASSERTIONS:
                oldest = next((key for key, record in self._by_id.items()
                               if record.used or now >= record.issued_at + DANGEROUS_ASSERTION_TTL_S), None)
                if oldest is None:
                    raise PairingRefused("assertion_busy", "assertion book full")
                del self._by_id[oldest]
            self._by_id[assertion_id] = _Assertion(assertion_id, action, now)
            return assertion_id

    def accept(self, assertion_id: object, action: str) -> None:
        """Consume ``assertion_id`` for ``action`` once, inside the 60-second window.

        The clock is read under the lock, before the assertion is marked used, so a second
        caller either waits and is then refused or does not run inside this one.
        """
        if type(action) is not str:
            raise PairingRefused("action_invalid", "an action is a string")
        with self._lock:
            now = read_clock(self.clock)
            record = self._by_id.get(assertion_id) if type(assertion_id) is str else None
            if record is None:
                raise PairingRefused("assertion_invalid")
            if not record.issued_at <= now < record.issued_at + DANGEROUS_ASSERTION_TTL_S:
                raise PairingRefused("assertion_expired")
            if record.used:
                raise PairingRefused("assertion_replayed")
            if record.action != action:
                raise PairingRefused("assertion_wrong_action")
            record.used = True
