"""Prompt cache plans for the core's own loop: a request laid out so a provider's cache can serve its stable head,
the cache marks placed within a budget, and a local count of how much of each request the cache could serve.

Built on ``serving_profile``: it compiles the tiers (``compile_prompt``) and places the marks (``breakpoints``).
This module adds the steps around it, each pure, local and standard library only:

* ``partition`` takes the request as labelled blocks in any order and splits them in two. The stable head is the
  system text, the tools, the policy rules, the workspace facts and the history. The per-turn tail is the clock,
  the counters, the ephemeral workspace state and the user's turn. Kinds, not positions, decide where a block
  goes, so a clock given first still lands after the cached tiers. Each tool's ``required`` lists are put in
  order (JSON Schema reads them as sets); keys and tools are put in order by ``compile_prompt``. A clock reading
  in the head text is refused (``HeadJitter``): it would change the head every turn.
* ``cache_anchors`` gives the SHA-256 of the request at the end of each cached tier. Equal heads give equal
  digests, on every Python the core runs on; a digest is for local planning and is never sent.
* ``plan_request`` checks the outgoing headers first (``check_headers``), then partitions and places the marks:
  at most the breakpoint budget, and none before the minimum token count. No plan is made for a request whose
  headers claim to be another vendor's client, carry a subscription sign-in, or name a header not allowed.
* ``CacheLedger`` replays plans in order and counts the bytes a cache record of an earlier plan could serve
  (at a mark, or at one of the record boundaries a provider looks back over before it), the reuse ratio and
  the estimated prefill saving. Tokens are estimated from bytes (``bytes_per_token``); the ledger never reports
  a billed figure (``billed_reuse`` is always ``None``; ``serving_profile.billed_reuse`` reads what a provider
  reported).

Every limit is a field of ``PlanSettings`` with a default. Nothing here sends, logs or keeps anything outside
the objects it returns.
"""

from __future__ import annotations

import bisect
import hashlib
import re
import threading
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from datetime import date
from typing import NamedTuple

from recursion_core.routes import serving_profile as sp

STABLE_KINDS = ("system", "tool", "policy", "fact", "history")
TAIL_KINDS = ("clock", "counter", "workspace_state", "turn")
ANCHOR_NAMES = ("static", "pinned", "history")
ANCHOR_TAG = b"recursion.cache_anchor.v1\x00"

SPOOFED_CLIENT_HEADER_REFUSED = "SPOOFED_CLIENT_HEADER_REFUSED"
HEADER_NOT_ALLOWED = "HEADER_NOT_ALLOWED"
HEADER_VALUE_REFUSED = "HEADER_VALUE_REFUSED"

# Header names that carry a client's identity or a signed-in session. The core's own loop never sends them, and
# no setting allows them. A name is read in lower case with "_" as "-", so "session_id" is "session-id".
IDENTITY_HEADERS = frozenset({
    "x-app", "originator", "x-client-name", "x-client-version", "x-client-id", "client-name", "client-version",
    "chatgpt-account-id", "cookie", "x-goog-api-client", "x-session-id", "session-id",
})
IDENTITY_HEADER_STARTS = ("x-stainless-", "anthropic-client-", "x-client-", "x-vendor-client-")
# Marks of another vendor's own client in a header value, read in lower case.
VENDOR_CLIENT_MARKS = (
    "claude-cli", "claude-code", "claude_code", "claudecode", "codex_cli", "codex-cli", "codex-tui",
    "codex_vscode", "gemini-cli", "geminicli", "cursor", "copilot", "windsurf", "antigravity",
)
# Marks of a subscription sign-in (an OAuth access token or the OAuth feature flag) in a header value.
SUBSCRIPTION_MARKS = ("sk-ant-oat", "oauth")
CREDENTIAL_HEADERS = frozenset({"authorization", "x-api-key", "api-key", "x-goog-api-key"})
DEFAULT_ALLOWED_HEADERS = frozenset({
    "accept", "content-type", "user-agent", "authorization", "x-api-key", "api-key", "x-goog-api-key",
    "anthropic-version", "anthropic-beta", "openai-beta", "idempotency-key", "x-request-id",
})

_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}", re.ASCII)
_HEADER_VALUE = re.compile(r"[\x20-\x7e]*", re.ASCII)
_CLIENT_NAME = re.compile(r"[a-z][a-z0-9._-]{1,63}", re.ASCII)
# RFC 3339 date-time, the strict subset: upper-case T and Z, an hour to 23, a minute and a second to 59 (no leap
# second), an offset to 23:59, ASCII digits only, the whole text and nothing after it.
_STAMP = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})"
    r"T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]{1,9})?"
    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
    re.ASCII,
)
# A clock reading inside head text: a date and an hour, whatever the separator, or the compact form (20261212T0800).
_HEAD_CLOCK = re.compile(r"(?<![0-9])(?:[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}|[0-9]{8}[Tt][0-9]{4})",
                         re.ASCII)
# Keys whose values are data, not schema: their lists keep the order given.
_DATA_KEYS = frozenset({"default", "const", "enum", "examples", "example"})
# Keys whose values map names of the caller's choosing to schemas: such a name is never read as a keyword.
_SCHEMA_MAPS = frozenset({"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"})
_MAX_DEPTH = 64


class HeaderRefused(ValueError):
    """A header the core's own loop does not send. ``code`` says which rule refused it; the text names the header
    and never its value."""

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
_LEAF_SCALAR_TYPES = (str, int, float, bool, type(None))
_NON_STR_SCALAR_TYPES = (int, float, bool, type(None))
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

    if type(value) is not str:
        return False
    found = _STAMP.fullmatch(value)
    if found is None:
        return False
    try:
        date(*map(int, found.groups()))
    except ValueError:
        return False
    return True


# ------------------------------------------------------------------------------------------ headers
def own_user_agent(value: str, settings: PlanSettings = DEFAULT_SETTINGS) -> bool:
    """True for ``client_name`` alone or ``client_name/version``, the version one token of ASCII letters, digits,
    ".", "_" and "-". Nothing may follow it, so no other client's token rides after the core's name."""

    if type(value) is not str:
        return False
    if settings.client_name == DEFAULT_SETTINGS.client_name:
        return _DEFAULT_UA_RE.fullmatch(value) is not None
    pattern = re.escape(settings.client_name) + r"(?:/[A-Za-z0-9._-]+)?"
    return re.fullmatch(pattern, value, re.ASCII) is not None


def check_headers(headers: Mapping | Iterable, settings: PlanSettings = DEFAULT_SETTINGS) -> tuple:
    """The headers as ``((name, value), ...)``, names in lower case and in order, or ``HeaderRefused``.

    Fails shut: a name not in ``settings.allowed_headers`` is refused; an identity header (also written with
    "_"), a user agent other than ``own_user_agent``, another vendor's client mark in a value, and a subscription
    sign-in in any value are refused as ``SPOOFED_CLIENT_HEADER_REFUSED``, whatever the settings say."""

    check_settings(settings)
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
        name = raw.lower()
        if name in seen:
            raise HeaderRefused(HEADER_VALUE_REFUSED, name)
        if (type(value) is not str or len(value) > settings.max_header_value_bytes
                or not _HEADER_VALUE.fullmatch(value)):
            raise HeaderRefused(HEADER_VALUE_REFUSED, name)
        lowered = value.lower()
        if any(mark in lowered for mark in SUBSCRIPTION_MARKS):
            raise HeaderRefused(SPOOFED_CLIENT_HEADER_REFUSED, name)
        if name == "user-agent" and not own_user_agent(value, settings):
            raise HeaderRefused(SPOOFED_CLIENT_HEADER_REFUSED, name)
        if name not in CREDENTIAL_HEADERS and any(mark in lowered for mark in VENDOR_CLIENT_MARKS):
            raise HeaderRefused(SPOOFED_CLIENT_HEADER_REFUSED, name)
        if name not in settings.allowed_headers:
            raise HeaderRefused(HEADER_NOT_ALLOWED, name)
        seen[name] = value
    return tuple(sorted(seen.items()))


# ------------------------------------------------------------------------------------------ partition
def _required_in_order(items: list) -> list:
    if not all(type(item) is str for item in items) or len(set(items)) != len(items):
        raise ValueError("a required list holds distinct names")
    return sorted(items)


def _schema(value: object, depth: int = 0) -> object:
    """A copy of a tool definition with each JSON Schema ``required`` list in order. Data values are copied as
    given."""

    if depth > _MAX_DEPTH:
        raise ValueError("a tool definition nests too deep")
    t = type(value)
    if t in _LEAF_SCALAR_TYPES:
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
            elif it in _LEAF_SCALAR_TYPES:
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
    if t is str:
        return len(value) >= 13 and _HEAD_CLOCK.search(value) is not None
    if t in _NON_STR_SCALAR_TYPES:
        return False
    nd = depth + 1
    if t is dict:
        if nd > _MAX_DEPTH:
            return False
        search = _HEAD_CLOCK.search
        for key, item in value.items():
            if type(key) is str:
                if len(key) >= 13 and search(key) is not None:
                    return True
            elif _clock_in(key, nd):
                return True
            it = type(item)
            if it is str:
                if len(item) >= 13 and search(item) is not None:
                    return True
            elif it in _NON_STR_SCALAR_TYPES:
                continue
            elif _clock_in(item, nd):
                return True
        return False
    if t is list or t is tuple:
        if nd > _MAX_DEPTH:
            return False
        search = _HEAD_CLOCK.search
        for item in value:
            it = type(item)
            if it is str:
                if len(item) >= 13 and search(item) is not None:
                    return True
            elif it in _NON_STR_SCALAR_TYPES:
                continue
            elif _clock_in(item, nd):
                return True
        return False
    if isinstance(value, str):
        return len(value) >= 13 and _HEAD_CLOCK.search(value) is not None
    if isinstance(value, Mapping):
        for key, item in value.items():
            if _clock_in(key, nd) or _clock_in(item, nd):
                return True
        return False
    if isinstance(value, (list, tuple)):
        for item in value:
            if _clock_in(item, nd):
                return True
        return False
    return False


def _plain(value: object, depth: int = 0) -> bool:
    """True when every text in ``value``, keys included, is an exact ``str``: a subclass may read one way and be
    written another."""

    t = type(value)
    if t in _LEAF_SCALAR_TYPES:
        return True
    if depth > _MAX_DEPTH:
        return True   # canonical_text refuses the depth itself
    nd = depth + 1
    if t is dict:
        for key, item in value.items():
            if type(key) is not str and not _plain(key, nd):
                return False
            if type(item) not in _LEAF_SCALAR_TYPES and not _plain(item, nd):
                return False
        return True
    if t is list or t is tuple:
        for item in value:
            if type(item) not in _LEAF_SCALAR_TYPES and not _plain(item, nd):
                return False
        return True
    if isinstance(value, str):
        return False
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not _plain(key, nd) or not _plain(item, nd):
                return False
        return True
    if isinstance(value, (list, tuple)):
        for item in value:
            if not _plain(item, nd):
                return False
        return True
    return True


def _pair(body: object, kind: str) -> tuple:
    if type(body) is not tuple or len(body) != 2 or type(body[0]) is not str or not body[0]:
        raise ValueError(f"a {kind} block is a (name, value) pair")
    return body


def partition(blocks: Iterable, *, epoch: tuple[int, int, int] = (0, 0, 0),
              settings: PlanSettings = DEFAULT_SETTINGS) -> sp.Prompt:
    """The request's blocks, each a ``(kind, body)`` pair in any order, compiled as a ``serving_profile.Prompt``.

    Head kinds: ``system`` (text, exactly one), ``tool`` (a mapping with a ``name``), ``policy`` (a rule's text,
    order kept), ``fact`` (a ``(key, value)`` pair), ``history`` (a mapping, order kept). Tail kinds: ``clock``
    (an RFC 3339 date-time, at most one), ``counter`` (a ``(name, whole number)`` pair), ``workspace_state`` (a
    mapping, at most one), ``turn`` (the user's turn, text or a mapping, at most one)."""

    check_settings(settings)
    blocks = list(blocks)
    if len(blocks) > settings.max_blocks:
        raise ValueError(f"more than {settings.max_blocks} blocks")
    system: list[str] = []
    tools: list = []
    rules: list[str] = []
    facts: dict = {}
    history: list = []
    tail: dict = {}
    counters: dict = {}
    for block in blocks:
        if type(block) is not tuple or len(block) != 2 or type(block[0]) is not str:
            raise ValueError("a block is a (kind, body) pair")
        kind, body = block
        if not _plain(body):
            raise ValueError(f"a {kind!r} block holds text that is not a plain str")
        if kind == "system":
            if type(body) is not str or system:
                raise ValueError("one system block, and it is text")
            system.append(body)
        elif kind == "tool":
            if not isinstance(body, Mapping):
                raise ValueError("a tool block is a mapping")
            tools.append(_schema(body) if settings.sort_required else dict(body))
        elif kind == "policy":
            if type(body) is not str:
                raise ValueError("a policy block is text")
            rules.append(body)
        elif kind == "fact":
            key, value = _pair(body, kind)
            if key in facts:
                raise ValueError(f"fact {key!r} is given twice")
            facts[key] = value
        elif kind == "history":
            if not isinstance(body, Mapping):
                raise ValueError("a history block is a mapping")
            history.append(body)
        elif kind == "clock":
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
            raise ValueError(f"unknown block kind {kind!r}")
    if not system:
        raise ValueError("a request needs its system block")
    if counters:
        tail["counters"] = counters
    if settings.refuse_head_clock and _clock_in((system, tools, rules, facts)):
        raise HeadJitter("a clock reading in the stable head changes it every turn; give it as a clock block")
    prompt = sp.compile_prompt(system=system[0], tools=tools, facts=facts, rules=rules, history=history,
                               tail=tail, epoch=epoch)
    if len(prompt.data) > settings.max_request_bytes:
        raise ValueError(f"the request is over {settings.max_request_bytes} bytes")
    return prompt


# ------------------------------------------------------------------------------------------ anchors and plans
class Anchor(NamedTuple):
    name: str      # the tier it ends: static, pinned or history
    end: int       # its byte offset in the request
    sha256: str    # of ANCHOR_TAG and the request's bytes before ``end``


def cache_anchors(prompt: sp.Prompt) -> tuple[Anchor, ...]:
    """One anchor at the end of each cached tier, in request order."""

    if type(prompt) is not sp.Prompt:
        raise ValueError("expected a serving_profile.Prompt")
    data = prompt.data
    ends = (len(prompt.tiers[0]), len(prompt.tiers[0]) + len(prompt.tiers[1]), len(prompt.stable))
    return tuple(Anchor(name, end, hashlib.sha256(ANCHOR_TAG + data[:end]).hexdigest())
                 for name, end in zip(ANCHOR_NAMES, ends))


def boundaries(prompt: sp.Prompt) -> tuple[int, ...]:
    """Every record boundary of the stable head, in order: the end of tier 0, of tier 1, and of each history
    record. The last is the end of the head."""

    tier0, tier1, tier2 = prompt.tiers[0], prompt.tiers[1], prompt.tiers[2]
    base = len(tier0) + len(tier1)
    ends = [len(tier0), base]
    at = tier2.find(b"\n")
    while at >= 0:
        ends.append(base + at + 1)
        at = tier2.find(b"\n", at + 1)
    return tuple(ends)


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


def plan_request(profile: sp.Profile | str, blocks: Iterable, *, headers: Mapping | Iterable = (),
                 epoch: tuple[int, int, int] = (0, 0, 0),
                 settings: PlanSettings = DEFAULT_SETTINGS) -> RequestPlan:
    """The plan of one request: headers checked first, then the blocks partitioned and the marks placed (the
    deepest first, at most ``breakpoint_budget``, none before ``min_anchor_tokens``)."""

    check_settings(settings)
    profile = _profile(profile)
    checked = check_headers(headers, settings)
    prompt = partition(blocks, epoch=epoch, settings=settings)
    budget = breakpoint_budget(profile, settings)
    ends = sp.breakpoints(profile._replace(max_breakpoints=budget), prompt)
    marks = tuple(end for end in ends if estimated_tokens(end, settings) >= settings.min_anchor_tokens)
    anchors = cache_anchors(prompt)
    size = len(prompt.data)
    return RequestPlan(profile.profile_id, prompt, checked, anchors, marks, anchors[-1].sha256, size,
                       estimated_tokens(size, settings))


# ------------------------------------------------------------------------------------------ the ledger
class CacheLedger:
    """A local replay of plans against one profile's cache.

    A plan with marks writes a cache record at each mark, and is served up to the deepest of its marks, or of the
    ``lookback_blocks`` record boundaries before each mark, whose digest a record holds. A profile that matches by
    itself (no marks) writes and reads at every record boundary, and what it serves is rounded down to the
    profile's block. A record is the digest of the request's bytes up to it (as ``cache_anchors``), so a hit
    means those bytes are equal. One lock per ledger, so threads may share one."""

    def __init__(self, profile: sp.Profile | str, settings: PlanSettings = DEFAULT_SETTINGS) -> None:
        self.profile = _profile(profile)
        self.settings = check_settings(settings)
        self._lock = threading.Lock()
        self._records: OrderedDict[str, int] = OrderedDict()
        self.turns = 0
        self.hits = 0
        self.evictions = 0
        self.request_bytes = 0
        self.reused_bytes = 0
        self.request_tokens = 0
        self.saved_tokens = 0

    def _points(self, plan: RequestPlan) -> tuple[list[int], list[int]]:
        bounds = boundaries(plan.prompt)
        if self.profile.max_breakpoints == 0:
            return list(bounds), list(bounds)
        reads: set[int] = set()
        for mark in plan.marks:
            upto = bisect.bisect_right(bounds, mark)
            reads.update(bounds[max(0, upto - 1 - self.settings.lookback_blocks):upto])
            reads.add(mark)
        return sorted(reads), list(plan.marks)

    def observe(self, plan: RequestPlan) -> int:
        """Count one plan; the bytes of it the earlier plans' records could serve. Bytes are the plan's own and
        tokens are estimated by this ledger's ``bytes_per_token``, so the served share stays within the request."""

        if (type(plan) is not RequestPlan or type(plan.prompt) is not sp.Prompt
                or plan.profile_id != self.profile.profile_id):
            raise ValueError("a plan for this ledger's profile")
        data = plan.prompt.data
        size = len(data)
        head = len(plan.prompt.stable)
        if not all(type(mark) is int and 0 < mark <= head for mark in plan.marks):
            raise ValueError("a plan's marks lie inside its stable head")
        reads, writes = self._points(plan)
        digests: dict[int, str] = {}
        running = hashlib.sha256(ANCHOR_TAG)
        at = 0
        for end in sorted(set(reads) | set(writes)):
            running.update(data[at:end])
            at = end
            digests[end] = running.copy().hexdigest()
        with self._lock:
            reused = 0
            for end in reads:
                if digests[end] in self._records:
                    reused = max(reused, end)
            if self.profile.max_breakpoints == 0:
                reused -= reused % self.profile.block_bytes
            for end in writes:
                self._records[digests[end]] = end
                self._records.move_to_end(digests[end])
            while len(self._records) > self.settings.max_ledger_records:
                self._records.popitem(last=False)
                self.evictions += 1
            self.turns += 1
            self.hits += reused > 0
            self.request_bytes += size
            self.reused_bytes += reused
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
