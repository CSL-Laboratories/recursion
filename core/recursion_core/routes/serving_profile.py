"""Serving profiles for the core's own loop: the prompt laid out so a provider's prefix cache can reuse it.

A prompt is four tiers, written in this order:

* tier 0, static: the system text and the tool table, the tools in name order;
* tier 1, pinned: the workspace facts (keys in RFC 8785 order) and the standing rules (in the order given);
* tier 2, history: one record per message, appended and never rewritten;
* tier 3, tail: what changes every turn (the time, the working folder, reminders). Nothing after it is cached.

Every tier is RFC 8785 text (``control.methods.canonical_text``: keys in UTF-16 order, no spaces, numbers as
ECMAScript writes them, a lone surrogate, NaN or an infinity refused), one record per line. So the same inputs
give the same bytes whatever order a dict or a tool list arrived in, and tier 2 of a turn starts with tier 2
of the turn before it, byte for byte. Text is not normalised: two spellings of one name (NFC and NFD) are two
names, and the simulator counts the change (``prefix_sim``).

A key that only the tail may hold (``VOLATILE``) is refused anywhere in tiers 0 to 2. That is a guard, not a
proof: the measure is ``prefix_sim``, which reads the bytes.

The profiles describe where a provider's cache can break the prompt, including minimum cacheable prefix floors,
token block sizes, holdback tokens, lookback windows, and cache lifetime models. They hold no key and send
nothing; the routes that call a provider pass them in. ``billed_reuse`` reads the counts a route reported
(``usage``): an offline prefix figure is never given as a billed one.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence, Set
from datetime import datetime, timedelta
import hashlib
import hmac
import json
import re
from types import MappingProxyType, NoneType
from typing import NamedTuple

from recursion_core.routes import usage as u

STACKS = ("byok_api", "vllm_apc", "sglang_radix")
# Keys that change from turn to turn: only tier 3 may hold them.
VOLATILE = frozenset({"now_utc", "active_cwd", "request_id", "nonce", "git_status", "reminder", "retrieval_hint"})
MIN_ROUTING_KEY_BYTES = 32
# Local offline surrogate only. Never use to bill or size a live request.
PROXY_TOKEN_BYTES = 4
CACHE_MODES = ("explicit_lookback", "implicit_chunk", "pinned_handle", "apc_block", "radix_tree")
TTL_LIFETIMES = ("sliding", "idle_model", "creation_anchored")

_ROUTE_ID_RE = re.compile(r"\A[A-Za-z0-9_.-]{1,128}\Z", re.ASCII)
_RFC3339_RE = re.compile(
    r"\A(\d{4})-(\d\d)-(\d\d)[Tt](\d\d):(\d\d):(\d\d)(?:\.\d+)?"
    r"([Zz]|([+-])(\d\d):(\d\d))\Z",
    re.ASCII,
)
# IERS Bulletin C 72 positive UTC leap-second months.
_UTC_LEAP_MONTHS = frozenset((
    "197206", "197212", "197312", "197412", "197512", "197612", "197712", "197812", "197912",
    "198106", "198206", "198306", "198506", "198712", "198912", "199012", "199206", "199306",
    "199406", "199512", "199706", "199812", "200512", "200812", "201206", "201506", "201612",
))


class PrefixJitter(ValueError):
    """A value that changes every turn was given to a tier that the cache reuses."""


class Profile(NamedTuple):
    profile_id: str
    serving_stack: str
    max_breakpoints: int     # explicit cache marks the provider takes; 0 when it matches prefixes itself
    block_bytes: int         # the unit the simulator rounds a shared prefix down to
    cache_ttl_s: int         # how long a warm prefix is taken to stay warm
    input_counts_cache: bool  # the provider's input count already holds the cached tokens
    min_tokens: int = 1      # minimum cacheable prefix floor in tokens
    block_tokens: int = 1    # cache chunk or KV-page granularity in tokens
    holdback_tokens: int = 0  # trailing tokens excluded from prefix cache hit credit
    lookback_blocks: int = 0  # inclusive frame lookback window for explicit cache marks
    cache_mode: str = "implicit_chunk"
    ttl_lifetime: str = "idle_model"


PROFILES: Mapping[str, Profile] = MappingProxyType({p.profile_id: p for p in (
    Profile(
        "anthropic_messages_v1", "byok_api", 4, 256, 300, False,
        min_tokens=1024, block_tokens=1, holdback_tokens=0, lookback_blocks=20,
        cache_mode="explicit_lookback", ttl_lifetime="sliding",
    ),
    Profile(
        "openai_responses_v1", "byok_api", 0, 512, 600, True,
        min_tokens=1024, block_tokens=128, holdback_tokens=0, lookback_blocks=0,
        cache_mode="implicit_chunk", ttl_lifetime="idle_model",
    ),
    Profile(
        "gemini_context_cache_v1", "byok_api", 2, 256, 3600, True,
        min_tokens=2048, block_tokens=1, holdback_tokens=0, lookback_blocks=0,
        cache_mode="pinned_handle", ttl_lifetime="creation_anchored",
    ),
    Profile(
        "vllm_apc_v1", "vllm_apc", 0, 64, 1800, True,
        min_tokens=16, block_tokens=16, holdback_tokens=1, lookback_blocks=0,
        cache_mode="apc_block", ttl_lifetime="idle_model",
    ),
    Profile(
        "sglang_radix_v1", "sglang_radix", 0, 16, 1800, True,
        min_tokens=1, block_tokens=1, holdback_tokens=1, lookback_blocks=0,
        cache_mode="radix_tree", ttl_lifetime="idle_model",
    ),
)})


class Prompt(NamedTuple):
    tiers: tuple[bytes, bytes, bytes, bytes]
    epoch: tuple[int, int, int]   # (tool catalogue, workspace, rules): a change is a planned prefix change

    @property
    def stable(self) -> bytes:
        return self.tiers[0] + self.tiers[1] + self.tiers[2]

    @property
    def data(self) -> bytes:
        return self.stable + self.tiers[3]


class ProviderAttestation(NamedTuple):
    """Offline declarative capability attestation for an opt-in cooperative partner profile."""

    profile: Profile
    protocol: str = "recursion-jsonl-v1"
    affinity: str = "hmac-sha256-v1"
    telemetry: str = "off"
    stable_prefix: bool = True
    tail_after_prefix: bool = True


def is_strict_rfc3339(value: str) -> bool:
    """Strict RFC 3339 timestamp check: rejects hour 24, trailing newlines, non-ASCII digits, and bad dates."""

    match = _RFC3339_RE.fullmatch(value) if type(value) is str else None
    if not match:
        return False
    year, month, day, hour, minute, second = (int(group) for group in match.groups()[:6])
    offset_hour = int(match.group(9) or 0)
    offset_minute = int(match.group(10) or 0)
    if hour >= 24 or minute >= 60 or second > 60 or offset_hour >= 24 or offset_minute >= 60:
        return False
    try:
        stamp = datetime(year, month, day, hour, minute)
        if second != 60:
            return True
        sign = -1 if match.group(8) == "-" else 1
        utc_stamp = stamp - timedelta(minutes=sign * (60 * offset_hour + offset_minute))
    except (ValueError, OverflowError):
        return False
    expected_day = 30 if utc_stamp.month == 6 else 31
    return (
        utc_stamp.hour == 23
        and utc_stamp.minute == 59
        and utc_stamp.day == expected_day
        and f"{utc_stamp.year:04d}{utc_stamp.month:02d}" in _UTC_LEAP_MONTHS
    )


_FAST_CANONICAL = json.JSONEncoder(
    sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
).encode
_SAFE_INT_LIMIT = (1 << 53) - 1


def _is_fast_canonical(value: object, depth: int = 0) -> bool:
    if depth > 64:
        return False
    t = type(value)
    if t is str:
        return value.isascii()
    if t is int:
        return -_SAFE_INT_LIMIT <= value <= _SAFE_INT_LIMIT
    if t is bool or value is None:
        return True
    nd = depth + 1
    if t is dict:
        if value and nd > 64:
            return False
        for k, v in value.items():
            if type(k) is not str or not k.isascii():
                return False
            vt = type(v)
            if vt is str:
                if not v.isascii():
                    return False
            elif vt is int:
                if not (-_SAFE_INT_LIMIT <= v <= _SAFE_INT_LIMIT):
                    return False
            elif vt is bool or v is None:
                continue
            elif not _is_fast_canonical(v, nd):
                return False
        return True
    if t is list or t is tuple:
        if value and nd > 64:
            return False
        for v in value:
            vt = type(v)
            if vt is str:
                if not v.isascii():
                    return False
            elif vt is int:
                if not (-_SAFE_INT_LIMIT <= v <= _SAFE_INT_LIMIT):
                    return False
            elif vt is bool or v is None:
                continue
            elif not _is_fast_canonical(v, nd):
                return False
        return True
    return False


def canonical(value: object) -> bytes:
    if _is_fast_canonical(value):
        return _FAST_CANONICAL(value).encode("utf-8")
    return _slow_canonical(value)


def _slow_canonical(value: object) -> bytes:
    # Local import: loading this module does not load the control package (as routes/engines/opencode.py).
    from recursion_core.control.methods import canonical_text
    return canonical_text(value).encode("utf-8")


def is_leaf_type(t: type) -> bool:
    """Exact scalar types only, by identity: a metaclass ``__eq__`` can make a class equal ``str``."""

    return t is str or t is int or t is float or t is bool or t is NoneType


def _volatile_key(value: object, depth: int = 0) -> str | None:
    t = type(value)
    if is_leaf_type(t) or depth > 64:
        return None   # canonical_text refuses the depth itself
    nd = depth + 1
    if t is dict or isinstance(value, Mapping):
        for key, item in value.items():
            if key in VOLATILE:
                return key
            if not is_leaf_type(type(item)):
                found = _volatile_key(item, nd)
                if found is not None:
                    return found
    elif t is list or t is tuple or isinstance(value, (list, tuple)):
        for item in value:
            if not is_leaf_type(type(item)):
                found = _volatile_key(item, nd)
                if found is not None:
                    return found
    return None


def _stable(tier: int, value: object) -> bytes:
    key, text = _volatile_key(value), b""
    if key is None:
        if _is_fast_canonical(value):
            return _FAST_CANONICAL(value).encode("utf-8") + b"\n"
        # A str, dict or list subclass can show the walk above one thing and the encoder another: read what was written.
        text = _slow_canonical(value)
        key = _volatile_key(json.loads(text))
    if key is not None:
        raise PrefixJitter(f"tier {tier} holds {key!r}, which belongs in the tail")
    return text + b"\n"


def ordered_results(results: Iterable[tuple[int, object]]) -> list:
    """Tool results in the order the calls were made (index 0, 1, ...), whatever order they finished in."""

    by_index: dict[int, object] = {}
    for index, record in results:
        if type(index) is not int or index < 0 or index in by_index:
            raise ValueError(f"result index {index!r} is not a new call index")
        by_index[index] = record
    if sorted(by_index) != list(range(len(by_index))):
        raise ValueError("a call index is missing")
    return [by_index[i] for i in range(len(by_index))]


def compile_head(*, system: str, tools: Sequence[Mapping], facts: Mapping, rules: Sequence[str]) -> tuple[bytes, bytes]:
    """Validate and compile tiers 0 and 1 identically to ``compile_prompt``."""

    if type(system) is not str:
        raise ValueError("the system block is text")
    # Iterated, one rule would become a list of its characters, a mapping its keys, and a set an order of its own.
    if isinstance(rules, (str, bytes, Mapping, Set)):
        raise ValueError("rules are a list of texts")
    rules = list(rules)  # read once: what is checked is what is written
    snapped: list[dict] = []
    for tool in tools:
        if not isinstance(tool, Mapping):
            raise ValueError("a tool or history record must be a mapping")
        snapped.append(dict(tool))
    names = [tool.get("name") for tool in snapped]
    if not all(type(name) is str for name in names) or len(set(names)) != len(names):
        raise ValueError("every tool needs its own name")
    if not all(type(rule) is str for rule in rules):
        raise ValueError("a rule is text")
    if not isinstance(facts, Mapping):  # dict(["ab"]) is {"a": "b"}
        raise ValueError("the facts are a mapping")
    tier0 = _stable(0, {"system": system, "tools": sorted(snapped, key=lambda tool: tool["name"])})
    tier1 = _stable(1, {"facts": dict(facts), "rules": list(rules)})
    return tier0, tier1


def _stable_record(record: Mapping) -> bytes:
    if type(record) is dict:
        for k, v in record.items():
            if type(k) is not str or k in VOLATILE or not k.isascii() or type(v) is not str or not v.isascii():
                return _stable(2, dict(record))
        return _FAST_CANONICAL(record).encode("utf-8") + b"\n"
    if not isinstance(record, Mapping):
        raise ValueError("a tool or history record must be a mapping")
    return _stable(2, dict(record))


def compile_prompt_with_head(
    tier0: bytes,
    tier1: bytes,
    *,
    history: Sequence[Mapping],
    tail: Mapping,
    epoch: tuple[int, int, int] = (0, 0, 0),
) -> Prompt:
    """Compile tiers 2 and 3 onto pre-compiled ``(tier0, tier1)`` bytes."""

    if type(tier0) is not bytes or type(tier1) is not bytes:
        raise ValueError("tier0 and tier1 must be bytes")
    if type(epoch) is not tuple or len(epoch) != 3 or not all(type(n) is int and n >= 0 for n in epoch):
        raise ValueError("epoch is three whole numbers")
    if not isinstance(tail, Mapping):
        raise ValueError("the tail is a mapping")
    tier2 = b"".join(_stable_record(record) for record in history) if history else b""
    tier3 = canonical(dict(tail)) + b"\n"
    return Prompt((tier0, tier1, tier2, tier3), epoch)


def compile_prompt(*, system: str, tools: Sequence[Mapping], facts: Mapping, rules: Sequence[str],
                   history: Sequence[Mapping], tail: Mapping, epoch: tuple[int, int, int] = (0, 0, 0)) -> Prompt:
    if type(epoch) is not tuple or len(epoch) != 3 or not all(type(n) is int and n >= 0 for n in epoch):
        raise ValueError("epoch is three whole numbers")
    tier0, tier1 = compile_head(system=system, tools=tools, facts=facts, rules=rules)
    return compile_prompt_with_head(tier0, tier1, history=history, tail=tail, epoch=epoch)


def breakpoints(profile: Profile, prompt: Prompt) -> tuple[int, ...]:
    """Byte offsets of the explicit cache marks, at most ``max_breakpoints``: the end of tier 2 first (the
    longest reuse), then the end of tier 1, then of tier 0. Empty for a provider that matches prefixes itself."""

    if type(profile.max_breakpoints) is not int or profile.max_breakpoints < 0:
        raise ValueError("max_breakpoints must be a non-negative integer")
    t0 = len(prompt.tiers[0])
    t01 = t0 + len(prompt.tiers[1])
    stable_len = t01 + len(prompt.tiers[2])
    ends = (stable_len, t01, t0)
    marks = sorted({end for end in ends if end > 0})
    return tuple(marks[-profile.max_breakpoints:]) if profile.max_breakpoints else ()


def eligible_breakpoints(
    profile: Profile,
    prompt: Prompt,
    token_counter: Callable[[bytes], int],
) -> tuple[int, ...]:
    """Filter candidate byte breakpoints to prefixes meeting ``profile.min_tokens`` under ``token_counter``."""

    if not isinstance(profile, Profile) or not isinstance(prompt, Prompt):
        raise ValueError("profile and prompt are required")
    if type(profile.min_tokens) is not int or profile.min_tokens < 1:
        raise ValueError("min_tokens must be a positive integer")
    if not callable(token_counter):
        raise ValueError("token_counter must be callable")
    stable = prompt.stable
    kept: list[int] = []
    for mark in breakpoints(profile, prompt):
        count = token_counter(stable[:mark])
        if type(count) is not int or count < 0:
            raise ValueError("token_counter must return a non-negative integer")
        if count >= profile.min_tokens:
            kept.append(mark)
    return tuple(kept)


def require_routing_key(key: bytes, *, min_bytes: int = MIN_ROUTING_KEY_BYTES) -> bytes:
    """Enforce a strict bytes key of at least ``MIN_ROUTING_KEY_BYTES`` (32 bytes)."""

    if type(min_bytes) is not int or min_bytes < MIN_ROUTING_KEY_BYTES:
        raise ValueError(f"min_bytes must be an integer >= {MIN_ROUTING_KEY_BYTES}")
    if type(key) is not bytes or len(key) < min_bytes:
        raise ValueError(f"routing key must be at least {min_bytes} bytes")
    return key


def affinity_key(install_key: bytes, session_id: str, profile_id: str, prompt: Prompt) -> str:
    """The cache routing key a provider is sent: keyed, so no prompt digest leaves the machine, and each part
    length-framed, so no two different parts give one key."""

    key = require_routing_key(install_key)
    if type(session_id) is not str or type(profile_id) is not str or not isinstance(prompt, Prompt):
        raise ValueError("session_id, profile_id, and prompt are required")
    parts = (session_id.encode("utf-8"), profile_id.encode("utf-8"),
             hashlib.sha256(prompt.tiers[0] + prompt.tiers[1]).digest())
    framed = b"".join(len(part).to_bytes(4, "big") + part for part in parts)
    return hmac.new(key, b"serving.affinity.v1\x00" + framed, hashlib.sha256).hexdigest()[:32]


def derive_cache_key_strict(secret: bytes, tenant_id: str, session_id: str, profile: Profile) -> str:
    """Opaque HMAC-SHA256 routing key from opaque ASCII identifiers only, with zero prompt hash input."""

    key = require_routing_key(secret)
    if not isinstance(profile, Profile):
        raise ValueError("profile is required")
    labels = (profile.profile_id, tenant_id, session_id)
    if any(type(label) is not str or not _ROUTE_ID_RE.fullmatch(label) for label in labels):
        raise ValueError("opaque ASCII routing identifiers are required")
    data = b"serving.route.v1\x00" + b"\x00".join(label.encode("ascii") for label in labels)
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def validated_partner_profile(
    *,
    opt_in: bool = False,
    requested: str = "",
    attestation: ProviderAttestation | None = None,
) -> Profile:
    """Offline default-refused partner profile validation. No fallback, no network, no session reads."""

    if (
        opt_in is not True
        or type(requested) is not str
        or requested not in PROFILES
        or type(attestation) is not ProviderAttestation
        or type(attestation.profile) is not Profile
        or any(type(item) is not str for item in (attestation.protocol, attestation.affinity, attestation.telemetry))
        or attestation.telemetry != "off"
        or attestation.stable_prefix is not True
        or attestation.tail_after_prefix is not True
        or attestation != ProviderAttestation(PROFILES[requested])
        or not all(
            type(got) is type(want) and got == want
            for got, want in zip(attestation.profile, PROFILES[requested], strict=True)
        )
    ):
        raise PermissionError("partner profile requires explicit opt-in and exact capability attestation")
    return PROFILES[requested]


def billed_reuse(profile: Profile, counts: Mapping[str, Mapping]) -> float | None:
    """Cached input over all input, from counts a route reported (``usage.payload`` counts). None unless every
    count read is an observed, known whole number: a lower bound or a modelled figure is not a billed one."""

    if not isinstance(counts, Mapping):
        return None

    def read(name: str) -> int | None:
        figure = counts.get(name)
        if not isinstance(figure, Mapping):
            return None
        if figure.get("provenance") != "observed" or figure.get("quality") != "known":
            return None
        return u.whole(figure.get("value"))

    cached, given = read("cache_read_tokens"), read("input_tokens")
    if cached is None or given is None:
        return None
    if profile.input_counts_cache:
        total = given
    else:
        written = read("cache_write_tokens")
        if written is None:
            return None
        total = given + cached + written
    if total <= 0 or cached > total:
        return None
    return cached / total
