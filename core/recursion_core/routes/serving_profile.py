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

The profiles describe where a provider's cache can break the prompt. They hold no key and send nothing; the
routes that call a provider pass them in. ``billed_reuse`` reads the counts a route reported (``usage``): an
offline prefix figure is never given as a billed one.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable, Mapping, Sequence
from types import MappingProxyType
from typing import NamedTuple

from recursion_core.routes import usage as u

STACKS = ("byok_api", "vllm_apc", "sglang_radix")
# Keys that change from turn to turn: only tier 3 may hold them.
VOLATILE = frozenset({"now_utc", "active_cwd", "request_id", "nonce", "git_status", "reminder", "retrieval_hint"})


class PrefixJitter(ValueError):
    """A value that changes every turn was given to a tier that the cache reuses."""


class Profile(NamedTuple):
    profile_id: str
    serving_stack: str
    max_breakpoints: int     # explicit cache marks the provider takes; 0 when it matches prefixes itself
    block_bytes: int         # the unit the simulator rounds a shared prefix down to
    cache_ttl_s: int         # how long a warm prefix is taken to stay warm
    input_counts_cache: bool  # the provider's input count already holds the cached tokens


PROFILES: Mapping[str, Profile] = MappingProxyType({p.profile_id: p for p in (
    Profile("anthropic_messages_v1", "byok_api", 4, 256, 300, False),
    Profile("openai_responses_v1", "byok_api", 1, 512, 600, True),
    Profile("gemini_context_cache_v1", "byok_api", 2, 256, 3600, True),
    Profile("vllm_apc_v1", "vllm_apc", 0, 64, 1800, True),
    Profile("sglang_radix_v1", "sglang_radix", 0, 16, 1800, True),
)})


class Prompt(NamedTuple):
    tiers: tuple[bytes, bytes, bytes, bytes]
    epoch: tuple[int, int, int]   # (tool catalogue, workspace, rules): a change is a planned prefix change

    @property
    def stable(self) -> bytes:
        return self.tiers[0] + self.tiers[1] + self.tiers[2]

    @property
    def data(self) -> bytes:
        if (type(self) is Prompt and type(self.tiers) is tuple and len(self.tiers) == 4
                and all(type(t) is bytes for t in self.tiers)):
            return b"".join(self.tiers)
        return self.stable + self.tiers[3]


def canonical(value: object) -> bytes:
    # Local import: loading this module does not load the control package (as routes/engines/opencode.py).
    from recursion_core.control.methods import canonical_text
    return canonical_text(value).encode("utf-8")


def _volatile_key(value: object, depth: int = 0) -> str | None:
    if depth > 64:
        return None   # canonical_text refuses the depth itself
    if isinstance(value, Mapping):
        for key, item in value.items():
            if key in VOLATILE:
                return key
            found = _volatile_key(item, depth + 1)
            if found is not None:
                return found
    elif isinstance(value, (list, tuple)):
        for item in value:
            found = _volatile_key(item, depth + 1)
            if found is not None:
                return found
    return None


def _stable(tier: int, value: object) -> bytes:
    key = _volatile_key(value)
    if key is not None:
        raise PrefixJitter(f"tier {tier} holds {key!r}, which belongs in the tail")
    return canonical(value) + b"\n"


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


def compile_prompt(*, system: str, tools: Sequence[Mapping], facts: Mapping, rules: Sequence[str],
                   history: Sequence[Mapping], tail: Mapping, epoch: tuple[int, int, int] = (0, 0, 0)) -> Prompt:
    names = [tool.get("name") for tool in tools]
    if not all(isinstance(name, str) for name in names) or len(set(names)) != len(names):
        raise ValueError("every tool needs its own name")
    if not all(isinstance(rule, str) for rule in rules):
        raise ValueError("a rule is text")
    if type(epoch) is not tuple or len(epoch) != 3 or not all(type(n) is int and n >= 0 for n in epoch):
        raise ValueError("epoch is three whole numbers")
    tier0 = _stable(0, {"system": system, "tools": sorted(tools, key=lambda tool: tool["name"])})
    tier1 = _stable(1, {"facts": dict(facts), "rules": list(rules)})
    tier2 = b"".join(_stable(2, record) for record in history)
    tier3 = canonical(dict(tail)) + b"\n"
    return Prompt((tier0, tier1, tier2, tier3), epoch)


def breakpoints(profile: Profile, prompt: Prompt) -> tuple[int, ...]:
    """Byte offsets of the explicit cache marks, at most ``max_breakpoints``: the end of tier 2 first (the
    longest reuse), then the end of tier 1, then of tier 0. None for a provider that matches prefixes itself."""

    if (type(prompt) is Prompt and type(prompt.tiers) is tuple and len(prompt.tiers) == 4
            and all(type(t) is bytes for t in prompt.tiers)):
        first = len(prompt.tiers[0])
        pinned = first + len(prompt.tiers[1])
        ends = (pinned + len(prompt.tiers[2]), pinned, first)
    else:
        ends = (len(prompt.stable), len(prompt.tiers[0]) + len(prompt.tiers[1]), len(prompt.tiers[0]))
    marks = sorted({end for end in ends[:profile.max_breakpoints] if end > 0})
    return tuple(marks)


def affinity_key(install_key: bytes, session_id: str, profile_id: str, prompt: Prompt) -> str:
    """The cache routing key a provider is sent: keyed, so no prompt digest leaves the machine, and each part
    length-framed, so no two different parts give one key."""

    if type(install_key) is not bytes or len(install_key) < 16:
        raise ValueError("the install key is at least 16 bytes")
    parts = (session_id.encode("utf-8"), profile_id.encode("utf-8"),
             hashlib.sha256(prompt.tiers[0] + prompt.tiers[1]).digest())
    framed = b"".join(len(part).to_bytes(4, "big") + part for part in parts)
    return hmac.new(install_key, b"serving.affinity.v1\x00" + framed, hashlib.sha256).hexdigest()[:32]


def billed_reuse(profile: Profile, counts: Mapping[str, Mapping]) -> float | None:
    """Cached input over all input, from counts a route reported (``usage.payload`` counts). None unless every
    count read is an observed, known whole number: a lower bound or a modelled figure is not a billed one."""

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
