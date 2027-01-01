"""Local cache planning and reuse estimates. SHA-256 anchors are never sent to a provider."""

from __future__ import annotations

import bisect
import hashlib
import re
import threading
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date
from typing import NamedTuple

from recursion_core.routes import _prompt_cache_helpers as _cache, serving_profile as sp

STABLE_KINDS = ("system", "tool", "policy", "fact", "history")
TAIL_KINDS = ("clock", "counter", "workspace_state", "turn")
ANCHOR_NAMES = ("static", "pinned", "history")
ANCHOR_TAG = b"recursion.cache_anchor.v1\x00"

SPOOFED_CLIENT_HEADER_REFUSED = "SPOOFED_CLIENT_HEADER_REFUSED"
HEADER_NOT_ALLOWED = "HEADER_NOT_ALLOWED"
HEADER_VALUE_REFUSED = "HEADER_VALUE_REFUSED"

# Identity headers are forbidden even with custom settings or underscores in place of hyphens.
IDENTITY_HEADERS = frozenset({
    "x-app", "originator", "x-client-name", "x-client-version", "x-client-id", "client-name", "client-version",
    "chatgpt-account-id", "cookie", "x-goog-api-client", "x-session-id", "session-id",
})
IDENTITY_HEADER_STARTS = ("x-stainless-", "anthropic-client-", "x-client-", "x-vendor-client-")
VENDOR_CLIENT_MARKS = (
    "claude-cli", "claude-code", "claude_code", "claudecode", "codex_cli", "codex-cli", "codex-tui",
    "codex_vscode", "gemini-cli", "geminicli", "cursor", "copilot", "windsurf", "antigravity",
)
SUBSCRIPTION_MARKS = ("sk-ant-oat", "oauth")
CREDENTIAL_HEADERS = frozenset({"authorization", "x-api-key", "api-key", "x-goog-api-key"})
DEFAULT_ALLOWED_HEADERS = frozenset({
    "accept", "content-type", "user-agent", "authorization", "x-api-key", "api-key", "x-goog-api-key",
    "anthropic-version", "anthropic-beta", "openai-beta", "idempotency-key", "x-request-id",
})

_VENDOR_MARKS_RE = re.compile("|".join(re.escape(m) for m in VENDOR_CLIENT_MARKS), re.ASCII)
_SUBSCRIPTION_MARKS_RE = re.compile("|".join(re.escape(m) for m in SUBSCRIPTION_MARKS), re.ASCII)
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}", re.ASCII)
_HEADER_VALUE = re.compile(r"[\x20-\x7e]*", re.ASCII)
_CLIENT_NAME = re.compile(r"[a-z][a-z0-9._-]{1,63}", re.ASCII)
# Strict RFC 3339 subset with uppercase T and Z and no leap second.
_STAMP = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})"
    r"T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,9})?"
    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
    re.ASCII,
)
# Match the first digit before checking its left neighbor so the engine skips non-digits.
_HEAD_CLOCK = re.compile(r"[0-9](?<![0-9][0-9])(?:[0-9]{3}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}"
                         r"|[0-9]{7}[Tt][0-9]{4})", re.ASCII)
# Keys whose values are data, not schema: their lists keep the order given.
_DATA_KEYS = frozenset({"default", "const", "enum", "examples", "example"})
# Keys whose values map names of the caller's choosing to schemas: such a name is never read as a keyword.
_SCHEMA_MAPS = frozenset({"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"})
_MAX_DEPTH = 64
_BAD_TYPE = "block holds an unsupported value type; use exact str, int, float, bool or None, in lists or mappings"


class HeaderRefused(ValueError):
    """Report the refusal code and header name without revealing the value."""

    def __init__(self, code: str, name: str) -> None:
        super().__init__(f"{code}: header {name!r}")
        self.code = code
        self.name = name


class HeadJitter(ValueError):
    """A clock reading in text the cache reuses: give it as a ``clock`` block, which goes to the tail."""


class PlanSettings(NamedTuple):
    max_breakpoints: int | None = None    # None: the profile's own count; a number may lower it, never raise it
    min_anchor_tokens: int = 1024         # no cache mark before this many estimated tokens
    bytes_per_token: int = 4              # the estimate of tokens from bytes; no tokenizer is read
    max_blocks: int = 4096
    max_request_bytes: int = 16 * 1024 * 1024
    max_headers: int = 64
    max_header_value_bytes: int = 8192
    max_ledger_records: int = 4096        # cache records a ledger keeps before it drops the least recent
    lookback_blocks: int = 20             # record boundaries before a mark that a provider also matches
    allowed_headers: frozenset = DEFAULT_ALLOWED_HEADERS
    client_name: str = "recursion-core"   # the only user agent the core sends: this name, alone or "/" and a version
    sort_required: bool = True            # put each tool's JSON Schema ``required`` lists in order
    refuse_head_clock: bool = True        # refuse a clock reading in head text


DEFAULT_SETTINGS = PlanSettings()
_DEFAULT_UA_RE = re.compile(re.escape(DEFAULT_SETTINGS.client_name) + r"(?:/[A-Za-z0-9._-]+)?", re.ASCII)
_is_leaf = sp.is_leaf_type   # exact str, int, float, bool or None, by identity
_RANGES = (("min_anchor_tokens", 0, 1_000_000), ("bytes_per_token", 1, 64), ("max_blocks", 1, 1_000_000),
           ("max_request_bytes", 1, 1 << 31), ("max_headers", 0, 1024), ("max_header_value_bytes", 1, 1 << 20),
           ("max_ledger_records", 1, 1_000_000), ("lookback_blocks", 0, 4096))


def _whole(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def check_settings(settings: PlanSettings) -> PlanSettings:
    """``settings`` when every field is in range, or ``ValueError`` naming the field."""
    if settings is DEFAULT_SETTINGS:
        return settings
    if type(settings) is not PlanSettings:
        raise ValueError("settings must be a PlanSettings")
    s = settings
    if s.max_breakpoints is not None and not _whole(s.max_breakpoints, 0, 8):
        raise ValueError("max_breakpoints is None or a whole number from 0 to 8")
    for name, low, high in _RANGES:
        if not _whole(getattr(s, name), low, high):
            raise ValueError(f"{name} is a whole number from {low} to {high}")
    if type(s.allowed_headers) is not frozenset or not all(
            type(name) is str and _HEADER_NAME.fullmatch(name) and name == name.lower()
            for name in s.allowed_headers):
        raise ValueError("allowed_headers is a frozenset of lower-case header names")
    for name in s.allowed_headers:
        if name in IDENTITY_HEADERS or name.startswith(IDENTITY_HEADER_STARTS):
            raise ValueError(f"allowed_headers may not name the identity header {name!r}")
    if type(s.client_name) is not str or not _CLIENT_NAME.fullmatch(s.client_name):
        raise ValueError("client_name is a lower-case token")
    if any(mark in s.client_name for mark in VENDOR_CLIENT_MARKS):
        raise ValueError("client_name may not name another vendor's client")
    if type(s.sort_required) is not bool or type(s.refuse_head_clock) is not bool:
        raise ValueError("sort_required and refuse_head_clock are True or False")
    return s


def valid_timestamp(value: object) -> bool:
    """True for an RFC 3339 date-time in the strict subset (see ``_STAMP``) on a date that exists."""
    found = _STAMP.fullmatch(value) if type(value) is str else None
    if found is None:
        return False
    try:
        date(*map(int, found.groups()))
    except ValueError:
        return False
    return True


def own_user_agent(value: str, settings: PlanSettings = DEFAULT_SETTINGS) -> bool:
    """Accept only the client name with an optional single version token."""
    if type(value) is not str:
        return False
    if settings.client_name == DEFAULT_SETTINGS.client_name:
        return _DEFAULT_UA_RE.fullmatch(value) is not None
    pattern = re.escape(settings.client_name) + r"(?:/[A-Za-z0-9._-]+)?"
    return re.fullmatch(pattern, value, re.ASCII) is not None


def check_headers(headers: Mapping | Iterable, settings: PlanSettings = DEFAULT_SETTINGS) -> tuple:
    """Return pairs ordered by lowercase name. Identity checks take precedence over the allowlist."""
    check_settings(settings)
    if type(headers) is dict:
        pairs = headers.items()
    elif type(headers) is tuple:
        pairs = headers
    else:
        pairs = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
    if len(pairs) > settings.max_headers:
        raise ValueError(f"more than {settings.max_headers} headers")
    seen: dict[str, str] = {}
    for pair in pairs:
        if type(pair) is not tuple or len(pair) != 2:
            raise ValueError("a header is a (name, value) pair")
        raw, value = pair
        loose = raw.lower().replace("_", "-") if type(raw) is str and raw.isascii() and len(raw) <= 64 else ""
        if loose in IDENTITY_HEADERS or loose.startswith(IDENTITY_HEADER_STARTS):
            raise HeaderRefused(SPOOFED_CLIENT_HEADER_REFUSED, loose)
        if type(raw) is not str or not _HEADER_NAME.fullmatch(raw):
            raise HeaderRefused(HEADER_VALUE_REFUSED, str(raw)[:64])
        name = loose
        if name in seen:
            raise HeaderRefused(HEADER_VALUE_REFUSED, name)
        if (type(value) is not str or len(value) > settings.max_header_value_bytes
                or not _HEADER_VALUE.fullmatch(value)):
            raise HeaderRefused(HEADER_VALUE_REFUSED, name)
        lowered = value.lower()
        if _SUBSCRIPTION_MARKS_RE.search(lowered) is not None:
            raise HeaderRefused(SPOOFED_CLIENT_HEADER_REFUSED, name)
        if name == "user-agent" and not own_user_agent(value, settings):
            raise HeaderRefused(SPOOFED_CLIENT_HEADER_REFUSED, name)
        if name not in CREDENTIAL_HEADERS and _VENDOR_MARKS_RE.search(lowered) is not None:
            raise HeaderRefused(SPOOFED_CLIENT_HEADER_REFUSED, name)
        if name not in settings.allowed_headers:
            raise HeaderRefused(HEADER_NOT_ALLOWED, name)
        seen[name] = value
    return tuple(sorted(seen.items()))


def _required_in_order(items: list) -> list:
    if not all(type(item) is str for item in items) or len(set(items)) != len(items):
        raise ValueError("a required list holds distinct names")
    return sorted(items)


def _schema(value: object, depth: int = 0) -> object:
    """Sort schema required lists while preserving data and user-defined property names."""
    if depth > _MAX_DEPTH:
        raise ValueError("a tool definition nests too deep")
    t = type(value)
    if _is_leaf(t):
        return value
    if t is dict or isinstance(value, Mapping):
        out = {}
        nd = depth + 1
        for key, item in value.items():
            it = type(item)
            if key == "required" and (it is list or isinstance(item, list)):
                out[key] = _required_in_order(item)
            elif key in _SCHEMA_MAPS and (it is dict or isinstance(item, Mapping)):
                nd2 = depth + 2
                out[key] = {name: _schema(schema, nd2) for name, schema in item.items()}
            elif key in _DATA_KEYS:
                out[key] = item
            elif _is_leaf(it):
                if nd > _MAX_DEPTH:
                    raise ValueError("a tool definition nests too deep")
                out[key] = item
            else:
                out[key] = _schema(item, nd)
        return out
    if t is list or isinstance(value, list):
        nd = depth + 1
        return [_schema(item, nd) for item in value]
    return value


def _clock_in(value: object, depth: int = 0) -> bool:
    if depth > _MAX_DEPTH:
        return False   # canonical_text refuses the depth itself
    t = type(value)
    if t is str or isinstance(value, str):
        return len(value) >= 13 and _HEAD_CLOCK.search(value) is not None
    if _is_leaf(t):
        return False
    nd = depth + 1
    if t is dict or isinstance(value, Mapping):
        for key, item in value.items():
            if _clock_in(key, nd) or _clock_in(item, nd):
                return True
    elif isinstance(value, (list, tuple)):
        for item in value:
            if _clock_in(item, nd):
                return True
    return False


def _plain(value: object, depth: int = 0) -> bool:
    """Text and numbers must have an exact type. A subclass may read one way and be written another."""
    t = type(value)
    if _is_leaf(t) or depth > _MAX_DEPTH:
        return True   # canonical_text refuses excessive depth
    if isinstance(value, str):
        return False
    nd = depth + 1
    if t is dict or isinstance(value, Mapping):
        for key, item in value.items():
            if type(key) is not str and not _plain(key, nd):
                return False
            if not _is_leaf(type(item)) and not _plain(item, nd):
                return False
    elif isinstance(value, (list, tuple)):
        for item in value:
            if not _is_leaf(type(item)) and not _plain(item, nd):
                return False
    return t is dict or t is list or isinstance(value, (Mapping, list, tuple))


def _pair(body: object, kind: str) -> tuple:
    if type(body) is not tuple or len(body) != 2 or type(body[0]) is not str or not body[0]:
        raise ValueError(f"a {kind} block is a (name, value) pair")
    return body


def _add_head_block(kind: str, body: object, system: list[str], tools: list,
                    rules: list[str], facts: dict, sort_required: bool) -> bool:
    if kind == "system":
        if type(body) is not str or system:
            raise ValueError("one system block, and it is text")
        system.append(body)
    elif kind == "tool":
        if not isinstance(body, Mapping):
            raise ValueError("a tool block is a mapping")
        tools.append(_schema(body) if sort_required else dict(body))
    elif kind == "policy":
        if type(body) is not str:
            raise ValueError("a policy block is text")
        rules.append(body)
    elif kind == "fact":
        key, value = _pair(body, kind)
        if key in facts:
            raise ValueError(f"fact {key!r} is given twice")
        facts[key] = value
    else:
        return False
    return True


def _add_tail_block(kind: str, body: object, tail: dict, counters: dict) -> bool:
    if kind == "clock":
        if "now_utc" in tail or not valid_timestamp(body):
            raise ValueError("one clock block, an RFC 3339 date-time")
        tail["now_utc"] = body
    elif kind == "counter":
        name, value = _pair(body, kind)
        if name in counters or type(value) is not int:
            raise ValueError("a counter has its own name and a whole number")
        counters[name] = value
    elif kind == "workspace_state":
        if "workspace_state" in tail or not isinstance(body, Mapping):
            raise ValueError("one workspace_state block, a mapping")
        tail["workspace_state"] = dict(body)
    elif kind == "turn":
        if "turn" in tail or not (type(body) is str or isinstance(body, Mapping)):
            raise ValueError("one turn block, text or a mapping")
        tail["turn"] = body if type(body) is str else dict(body)
    else:
        return False
    return True


def _block(block):
    if type(block) is not tuple or len(block) != 2 or type(block[0]) is not str:
        raise ValueError("a block is a (kind, body) pair")
    kind, body = block
    if not _plain(body):
        raise ValueError(f"a {kind!r} {_BAD_TYPE}")
    return block


def _split(blocks, epoch, settings, *, head_only):
    check_settings(settings)
    blocks = blocks if type(blocks) is tuple else list(blocks)
    if len(blocks) > settings.max_blocks:
        raise ValueError(f"more than {settings.max_blocks} blocks")
    if head_only and (type(epoch) is not tuple or len(epoch) != 3 or not all(type(n) is int and n >= 0 for n in epoch)):
        raise ValueError("epoch is three whole numbers")
    system, tools, rules, facts = [], [], [], {}
    history, tail, counters = [], {}, {}
    for block in blocks:
        kind, body = _block(block)
        if _add_head_block(kind, body, system, tools, rules, facts, settings.sort_required):
            continue
        if head_only:
            raise ValueError(f"unsupported head block kind {kind!r}")
        if kind == "history":
            if not isinstance(body, Mapping):
                raise ValueError("a history block is a mapping")
            history.append(body)
        elif not _add_tail_block(kind, body, tail, counters):
            raise ValueError(f"unknown block kind {kind!r}")
    if not system:
        raise ValueError("a request needs its system block")
    if counters:
        tail["counters"] = counters
    if settings.refuse_head_clock and _clock_in((system, tools, rules, facts)):
        raise HeadJitter("a clock reading in the stable head changes it every turn; give it as a clock block")
    return system[0], tools, rules, facts, history, tail, len(blocks)


def partition(blocks: Iterable, *, epoch: tuple[int, int, int] = (0, 0, 0),
              settings: PlanSettings = DEFAULT_SETTINGS) -> sp.Prompt:
    """Compile one system block and any stable or tail blocks, retaining rule and history order."""
    system, tools, rules, facts, history, tail, _ = _split(blocks, epoch, settings, head_only=False)
    prompt = sp.compile_prompt(system=system, tools=tools, facts=facts, rules=rules, history=history,
                               tail=tail, epoch=epoch)
    if sum(map(len, prompt.tiers)) > settings.max_request_bytes:
        raise ValueError(f"the request is over {settings.max_request_bytes} bytes")
    return prompt


class Anchor(NamedTuple):
    name: str      # the tier it ends: static, pinned or history
    end: int       # its byte offset in the request
    sha256: str    # of ANCHOR_TAG and the request's bytes before ``end``


@dataclass(frozen=True, slots=True)
class CompiledHead(_cache.PrefixState):
    """Immutable validated tiers 0 and 1 compiled once for reuse across turns with identical stable head."""

    system: str; tools_key: str; rules: tuple[str, ...]; facts_key: str
    tier0: bytes; tier1: bytes; settings: PlanSettings; epoch: tuple[int, int, int]
    head_block_count: int; static_anchor: Anchor; pinned_anchor: Anchor


def compile_head(blocks: Iterable, *, epoch: tuple[int, int, int] = (0, 0, 0),
                 settings: PlanSettings = DEFAULT_SETTINGS) -> CompiledHead:
    """Validate and compile stable head blocks (system, tool, policy, fact) once for ``plan_request_with_head``."""
    system, tools, rules, facts, _, _, count = _split(blocks, epoch, settings, head_only=True)
    tier0, tier1 = sp.compile_head(system=system, tools=tools, facts=facts, rules=rules)
    if len(tier0) + len(tier1) > settings.max_request_bytes:
        raise ValueError(f"the request is over {settings.max_request_bytes} bytes")
    factory, tag = hashlib.sha256, ANCHOR_TAG
    h = factory(tag)
    h.update(tier0)
    static_anchor = Anchor("static", len(tier0), h.hexdigest())
    h.update(tier1)
    pinned_anchor = Anchor("pinned", len(tier0) + len(tier1), h.hexdigest())
    head = CompiledHead(system, static_anchor.sha256, tuple(rules), pinned_anchor.sha256, tier0, tier1,
                        settings, epoch, count, static_anchor, pinned_anchor)
    if callable(copy_hash := getattr(h, "copy", None)) and type(tier0) is bytes and type(tier1) is bytes:
        seed = _cache.Seed(factory, tag, tier0, tier1, copy_hash, static_anchor.sha256, pinned_anchor.sha256)
        object.__setattr__(head, "_prefix", seed)
    return head


def _snapshot(value, depth=0):
    """Detach plain records before encoding. Leave unusual inputs to the full validator."""
    t = type(value)
    if _is_leaf(t):
        return value
    if depth < _MAX_DEPTH:
        if t is dict:
            items = value.copy()
            if not all(type(key) is str for key in items):
                raise TypeError
            for key, item in items.items():
                if not _is_leaf(type(item)):
                    items[key] = _snapshot(item, depth + 1)
            return items
        elif t is list or t is tuple:
            return t(_snapshot(v, depth + 1) for v in tuple(value))
    raise TypeError


def _unchanged(value, saved):
    # Only immutable leaves can alias the snapshot. Equality alone conflates True and 1.
    if value is saved:
        return True
    t = type(value)
    if t is not type(saved):
        return False
    if t is dict:
        # Iterate a stable set of items even if a free-threaded caller edits the same dict.
        items = value.copy()
        if len(items) != len(saved):
            return False
        for key, item in items.items():
            if type(key) is not str or key not in saved:
                return False
            other = saved[key]
            if item is not other and not _unchanged(item, other):
                return False
        return True
    if t is list or t is tuple:
        items = tuple(value)
        return len(items) == len(saved) and all(map(_unchanged, items, saved))
    return False


class _History(NamedTuple):
    head: CompiledHead
    records: tuple
    tier2: bytes
    running: object
    digests: dict


class HistoryCache:
    """Publish one coherent snapshot. Readers can safely retain an older generation across reset or append."""

    _state: _History | None = None

    def reset(self):
        self._state = None

    def _extend(self, head, previous, added, suffix):
        if not added:
            if previous is None:
                self.reset()
                return b""
            return previous.tier2
        if previous is None:
            running = _cache.start(head, hashlib.sha256, ANCHOR_TAG, (head.tier0, head.tier1))
            digests = {a.end: a.sha256 for a in (head.static_anchor, head.pinned_anchor)}
            records, tier2 = (), b""
        else:
            running, digests = previous.running.copy(), previous.digests.copy()
            records, tier2 = previous.records, previous.tier2
        _cache.extend(running, digests, head.pinned_anchor.end + len(tier2), suffix)
        tier2 += suffix
        self._state = _History(head, records + added, tier2, running, digests)
        return tier2

    def _lookup(self, head, tier2):
        state = self._state
        return state.digests if state and state.head is head and state.tier2 is tier2 else None


def partition_with_head(head: CompiledHead, history: Iterable = (), tail_blocks: Iterable = (), *,
                        epoch: tuple[int, int, int] | None = None,
                        settings: PlanSettings | None = None, history_cache: HistoryCache | None = None) -> sp.Prompt:
    """Validate and compile history and tail blocks onto a pre-compiled ``CompiledHead``."""
    if type(head) is not CompiledHead: raise ValueError("expected a CompiledHead")
    eff_settings = head.settings if settings is None else check_settings(settings)
    if (eff_settings.sort_required != head.settings.sort_required
            or eff_settings.refuse_head_clock != head.settings.refuse_head_clock):
        raise ValueError("compiled head settings mismatch")
    eff_epoch = head.epoch if epoch is None else epoch
    hist_list = tuple(history)
    tail_list = tail_blocks if type(tail_blocks) is tuple else list(tail_blocks)
    if head.head_block_count + len(hist_list) + len(tail_list) > eff_settings.max_blocks:
        raise ValueError(f"more than {eff_settings.max_blocks} blocks")
    previous = history_cache._state if history_cache is not None else None
    if previous and (previous.head is not head or len(hist_list) < len(previous.records)
                     or not all(map(_unchanged, hist_list, previous.records))):
        previous = None
    added = hist_list[len(previous.records):] if previous else hist_list
    if history_cache is not None:
        try:
            if not all(type(record) is dict for record in added):
                raise TypeError
            added = tuple(map(_snapshot, added))
        except TypeError:
            history_cache, previous, added = None, None, hist_list
    for record in added:
        if type(record) is not dict and not isinstance(record, Mapping):
            raise ValueError("a history block is a mapping")
        if not _plain(record): raise ValueError(f"a 'history' {_BAD_TYPE}")
    tail, counters = {}, {}
    for block in tail_list:
        kind, body = _block(block)
        if not _add_tail_block(kind, body, tail, counters): raise ValueError(f"unknown tail block kind {kind!r}")
    if counters: tail["counters"] = counters
    prompt = sp.compile_prompt_with_head(head.tier0, head.tier1, history=added, tail=tail, epoch=eff_epoch)
    if (len(previous.tier2) if previous else 0) + sum(map(len, prompt.tiers)) > eff_settings.max_request_bytes:
        raise ValueError(f"the request is over {eff_settings.max_request_bytes} bytes")
    if history_cache is None: return prompt
    tier2 = history_cache._extend(head, previous, added, prompt.tiers[2])
    return sp.Prompt((head.tier0, head.tier1, tier2, prompt.tiers[3]), eff_epoch)


def cache_anchors(prompt: sp.Prompt) -> tuple[Anchor, ...]:
    """One anchor at the end of each cached tier, in request order."""
    if type(prompt) is not sp.Prompt:
        raise ValueError("expected a serving_profile.Prompt")
    h, end, anchors = hashlib.sha256(ANCHOR_TAG), 0, []
    for name, tier in zip(ANCHOR_NAMES, prompt.tiers):
        if not anchors or type(tier) is not bytes or tier:
            h.update(tier)
            end += len(tier)
            digest = h.hexdigest()
        anchors.append(Anchor(name, end, digest))
    return tuple(anchors)


def boundaries(prompt: sp.Prompt) -> tuple[int, ...]:
    """End offsets of tiers 0 and 1 and each history record."""
    tier0, tier1, tier2 = prompt.tiers[0], prompt.tiers[1], prompt.tiers[2]
    base = len(tier0) + len(tier1)
    ends = [len(tier0), base]
    at = 0
    while (at := tier2.find(b"\n", at) + 1):
        ends.append(base + at)
    return tuple(ends)


_DEFAULT_BOUNDARIES = boundaries


def estimated_tokens(size: int, settings: PlanSettings = DEFAULT_SETTINGS) -> int:
    """Tokens for ``size`` bytes, rounded up: an estimate, not a tokenizer's count."""
    return -(-size // settings.bytes_per_token)


def _profile(profile: object) -> sp.Profile:
    if type(profile) is str and profile in sp.PROFILES:
        return sp.PROFILES[profile]
    if type(profile) is not sp.Profile:
        raise ValueError("expected a serving_profile.Profile or its id")
    return profile


class RequestPlan(NamedTuple):
    profile_id: str
    prompt: sp.Prompt
    headers: tuple             # ((name, value), ...) as check_headers gave them
    anchors: tuple[Anchor, ...]
    marks: tuple[int, ...]     # byte offsets of the explicit cache marks, in order
    head_sha256: str           # the digest of the whole stable head (the last anchor)
    request_bytes: int
    request_tokens: int        # estimated


def breakpoint_budget(profile: sp.Profile, settings: PlanSettings = DEFAULT_SETTINGS) -> int:
    """The marks a plan may place: the profile's own count, or the setting when it is lower."""
    if settings.max_breakpoints is None:
        return profile.max_breakpoints
    return min(settings.max_breakpoints, profile.max_breakpoints)


def plan_request_with_head(profile: sp.Profile | str, head: CompiledHead, history: Iterable = (),
                           tail_blocks: Iterable = (), *, headers: Mapping | Iterable = (),
                           epoch: tuple[int, int, int] | None = None,
                           settings: PlanSettings | None = None, history_cache: HistoryCache | None = None) -> RequestPlan:
    """Plan one request using a pre-compiled ``CompiledHead``, preserving every header, tail, and anchor check."""
    if type(head) is not CompiledHead:
        raise ValueError("expected a CompiledHead")
    eff_settings = head.settings if settings is None else check_settings(settings)
    profile = _profile(profile)
    checked = check_headers(headers, eff_settings)
    prompt = partition_with_head(head, history, tail_blocks, epoch=epoch, settings=eff_settings, history_cache=history_cache)
    marks = _marks(profile, prompt, eff_settings)
    t2 = prompt.tiers[2]
    end = head.pinned_anchor.end + len(t2)
    if not t2:
        digest = head.pinned_anchor.sha256
    elif history_cache is not None and (digests := history_cache._lookup(head, t2)):
        digest = digests[end]
    else:
        h = _cache.start(head, hashlib.sha256, ANCHOR_TAG, prompt.tiers)
        h.update(t2)
        digest = h.hexdigest()
    anchors = (head.static_anchor, head.pinned_anchor, Anchor(ANCHOR_NAMES[2], end, digest))
    size = end + len(prompt.tiers[3])
    return RequestPlan(profile.profile_id, prompt, checked, anchors, marks, digest, size, estimated_tokens(size, eff_settings))


def _marks(profile, prompt, settings):
    budget = breakpoint_budget(profile, settings)
    if not budget: return ()
    if budget is not profile.max_breakpoints:
        profile = profile._replace(max_breakpoints=budget)
    ends = sp.breakpoints(profile, prompt)
    return tuple(end for end in ends if estimated_tokens(end, settings) >= settings.min_anchor_tokens)


def plan_request(profile: sp.Profile | str, blocks: Iterable, *, headers: Mapping | Iterable = (),
                 epoch: tuple[int, int, int] = (0, 0, 0),
                 settings: PlanSettings = DEFAULT_SETTINGS) -> RequestPlan:
    """Validate headers before blocks, then place the deepest eligible marks within budget."""
    check_settings(settings)
    profile = _profile(profile)
    checked = check_headers(headers, settings)
    prompt = partition(blocks, epoch=epoch, settings=settings)
    marks = _marks(profile, prompt, settings)
    anchors = cache_anchors(prompt)
    size = sum(map(len, prompt.tiers))
    return RequestPlan(profile.profile_id, prompt, checked, anchors, marks, anchors[-1].sha256, size,
                       estimated_tokens(size, settings))


class CacheLedger:
    """Match prefix digests at marks and lookback boundaries under one lock per ledger.

    Self-matching profiles read and write every boundary and round reuse down to whole blocks.
    """

    def __init__(self, profile: sp.Profile | str, settings: PlanSettings = DEFAULT_SETTINGS) -> None:
        self.profile = _profile(profile)
        self.settings = check_settings(settings)
        self._lock = threading.Lock()
        self._records: OrderedDict[str, int] = OrderedDict()
        self.turns = self.hits = self.evictions = 0
        self.request_bytes = self.reused_bytes = self.request_tokens = self.saved_tokens = 0

    def _points(self, plan: RequestPlan, bounds):
        if self.profile.max_breakpoints == 0:
            return bounds, bounds
        if not isinstance(bounds, tuple): bounds = tuple(bounds)
        reads: set[int] = set()
        for mark in plan.marks:
            upto = bisect.bisect_right(bounds, mark)
            reads.update(bounds[max(0, upto - 1 - self.settings.lookback_blocks):upto])
            reads.add(mark)
        return sorted(reads), list(plan.marks)

    def observe(self, plan: RequestPlan) -> int:
        """Return reused bytes and account for tokens at the ledger's own rate."""
        return self._observe_impl(plan, head_hint=None)

    def observe_with_head(self, plan: RequestPlan, head: CompiledHead, *, history_cache: HistoryCache | None = None) -> int:
        """Observe ``plan`` reusing verified ``CompiledHead`` digests when tiers 0 and 1 match by identity."""
        if type(head) is not CompiledHead:
            raise ValueError("expected a CompiledHead")
        return self._observe_impl(plan, head_hint=head, history_cache=history_cache)

    def _observe_impl(self, plan: RequestPlan, *, head_hint: CompiledHead | None, history_cache=None) -> int:
        if (type(plan) is not RequestPlan or type(plan.prompt) is not sp.Prompt
                or plan.profile_id != self.profile.profile_id):
            raise ValueError("a plan for this ledger's profile")
        tiers = plan.prompt.tiers
        t0_len, t1_len, t2_len, t3_len = len(tiers[0]), len(tiers[1]), len(tiers[2]), len(tiers[3])
        head = t0_len + t1_len + t2_len
        size = head + t3_len
        if not all(type(mark) is int and 0 < mark <= head for mark in plan.marks):
            raise ValueError("a plan's marks lie inside its stable head")
        same_head = head_hint is not None and tiers[0] is head_hint.tier0 and tiers[1] is head_hint.tier1
        digests = history_cache._lookup(head_hint, tiers[2]) if same_head and t2_len and history_cache else None
        if same_head and not t2_len and all(mark in (t0_len, head) for mark in plan.marks):
            digests = {t0_len: head_hint.static_anchor.sha256, head: head_hint.pinned_anchor.sha256}
        elif digests and not all(mark in digests for mark in plan.marks):
            digests = None
        bounds = None
        if self.profile.max_breakpoints and (digests or boundaries is _DEFAULT_BOUNDARIES):
            bounds = _cache.window(tiers, plan.marks, self.settings.lookback_blocks, digests)
        reads, writes = self._points(plan, bounds or digests or boundaries(plan.prompt))
        if not digests:
            digests = _cache.prefix_digests(tiers, reads, head_hint if same_head else None, hashlib.sha256, ANCHOR_TAG)
        with self._lock:
            reused = next((end for end in reversed(reads) if digests[end] in self._records), 0)
            if self.profile.max_breakpoints == 0: reused -= reused % self.profile.block_bytes
            for end in writes:
                d = digests[end]; self._records[d] = end; self._records.move_to_end(d)
            while len(self._records) > self.settings.max_ledger_records:
                self._records.popitem(last=False); self.evictions += 1
            self.turns += 1; self.hits += reused > 0; self.request_bytes += size; self.reused_bytes += reused
            self.request_tokens += estimated_tokens(size, self.settings)
            self.saved_tokens += reused // self.settings.bytes_per_token
            return reused

    def report(self) -> dict:
        """The ``prompt_cache_plan.v1`` record so far. Basis points are whole and rounded down."""
        with self._lock:
            def bps(part: int, whole: int) -> int:
                return part * 10000 // whole if whole else 0

            return {"schema": "prompt_cache_plan.v1", "profile_id": self.profile.profile_id,
                    "turns": self.turns, "hits": self.hits, "records": len(self._records),
                    "evictions": self.evictions, "request_bytes": self.request_bytes,
                    "reused_bytes": self.reused_bytes, "reuse_bps": bps(self.reused_bytes, self.request_bytes),
                    "request_tokens_estimated": self.request_tokens,
                    "prefill_tokens_estimated": self.request_tokens - self.saved_tokens,
                    "prefill_saving_bps": bps(self.saved_tokens, self.request_tokens),
                    "token_basis": f"estimated, {self.settings.bytes_per_token} bytes per token",
                    "billed_reuse": None}
