"""An offline replay of prompts against a prefix cache: how much of each prompt the one before it could serve.

``PrefixCacheSimulator.observe`` takes each turn's ``serving_profile.Prompt`` in order and keeps three separate
figures, never mixed:

* ``unexpected_prefix_breaks``: turns whose tiers 0 to 2 do not start with the previous turn's tiers 0 to 2
  while the epoch is unchanged and no compaction was taken. The target is 0.
* the prefix opportunity: the longest common prefix of each prompt with the one before it, over all prompt
  bytes, in basis points (whole and rounded down to the profile's block). Offline bytes only.
* billed reuse: ``None`` here, always. Only counts a provider reported give it (``serving_profile.billed_reuse``).

``CacheModel`` adds optional per-provider offline cache simulation alongside byte-LCP replay:
explicit sliding lookback, parent-scoped chunk matching, creation-anchored pinned handles, parent-scoped
APC blocks with holdback, and compressed radix trees that retain untouched sibling ages on edge splits.
Its surrogate token counts stay separate from billed reuse (``billed_reuse`` is always ``None``).

Standard library only; one lock per simulator and cache model, so threads may share one.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
import threading
from typing import NamedTuple

from recursion_core.routes.serving_profile import (
    CACHE_MODES,
    PROXY_TOKEN_BYTES,
    Profile,
    Prompt,
)

CHUNK = 4096

Frames = tuple[bytes, ...]
Page = tuple[bytes, ...]


def common_prefix(a: bytes, b: bytes) -> int:
    """The length of the longest common prefix of ``a`` and ``b``: equal chunks are passed whole, then bytes."""

    limit = min(len(a), len(b))
    at = 0
    while at + CHUNK <= limit and a[at:at + CHUNK] == b[at:at + CHUNK]:
        at += CHUNK
    end = min(at + CHUNK, limit)
    while at < end and a[at] == b[at]:
        at += 1
    return at


def proxy_token_count(frames: Sequence[bytes], *, token_bytes: int = PROXY_TOKEN_BYTES) -> int:
    """Offline byte-chunk surrogate token count per frame. Never used for live billing or capacity guarantees."""

    if type(token_bytes) is not int or token_bytes < 1:
        raise ValueError("token_bytes must be a positive integer")
    total = 0
    for frame in frames:
        if type(frame) is not bytes:
            raise ValueError("each frame must be bytes")
        total += (len(frame) + token_bytes - 1) // token_bytes
    return total


def _split_tier_frames(data: bytes) -> Frames:
    if type(data) is not bytes:
        raise ValueError("tier data must be bytes")
    if not data:
        return ()
    parts = tuple(data.splitlines(keepends=True))
    for frame in parts:
        if not frame.endswith(b"\n") or frame.count(b"\n") != 1 or b"\r" in frame:
            raise ValueError("each frame must be one LF-terminated line without CR")
    return parts


def prompt_frames(prompt: Prompt) -> Frames:
    """Split stable prompt tiers 0 to 2 into immutable LF-terminated record frames."""

    if not isinstance(prompt, Prompt):
        raise ValueError("prompt must be a Prompt")
    return (
        _split_tier_frames(prompt.tiers[0])
        + _split_tier_frames(prompt.tiers[1])
        + _split_tier_frames(prompt.tiers[2])
    )


def pinned_frame_count(prompt: Prompt) -> int:
    """Count immutable pinned record frames across tiers 0 and 1."""

    if not isinstance(prompt, Prompt):
        raise ValueError("prompt must be a Prompt")
    return len(_split_tier_frames(prompt.tiers[0])) + len(_split_tier_frames(prompt.tiers[1]))


class CacheAccess(NamedTuple):
    hit_tokens: int
    total_tokens: int
    proxy_hit_bps: int
    now_s: int
    billed_reuse: None = None


class _Block:
    __slots__ = ("touched", "children")

    def __init__(self, touched: int) -> None:
        self.touched = touched
        self.children: dict[Page, _Block] = {}


class _Edge:
    __slots__ = ("label", "touched", "children")

    def __init__(self, label: tuple[bytes, ...], touched: int) -> None:
        self.label = label
        self.touched = touched
        self.children: dict[bytes, _Edge] = {}


def _drop_expired(tree: dict, now_s: int, ttl_s: int) -> None:
    """Remove every path past its lifetime. A child is never younger than its parent, and a chain of blocks can be
    longer than the recursion limit, so this walks with a stack."""

    stack = [tree]
    while stack:
        level = stack.pop()
        for key in [key for key, node in level.items() if now_s - node.touched > ttl_s]:
            del level[key]
        stack.extend(node.children for node in level.values() if node.children)


def _check_prompt(prompt: object) -> None:
    if (not isinstance(prompt, Prompt) or type(prompt.tiers) is not tuple or len(prompt.tiers) != 4
            or any(type(tier) is not bytes for tier in prompt.tiers)):
        raise ValueError("prompt must be a Prompt of four byte tiers")


class CacheModel:
    """Offline single-session provider cache simulator with synthetic caller-supplied clock.

    Paths stay warm through ``now_s - touched <= profile.cache_ttl_s`` inclusive.
    Each access inspects prior state before inserting newly prefetched prefixes.
    """

    def __init__(self, profile: Profile) -> None:
        if not isinstance(profile, Profile):
            raise ValueError("profile is required")
        if profile.cache_mode not in CACHE_MODES:
            raise ValueError(f"unsupported cache_mode: {profile.cache_mode!r}")
        for value in (profile.min_tokens, profile.block_tokens, profile.cache_ttl_s):
            if type(value) is not int or value < 1:
                raise ValueError("min_tokens, block_tokens, and cache_ttl_s must be positive integers")
        for value in (profile.max_breakpoints, profile.holdback_tokens, profile.lookback_blocks):
            if type(value) is not int or value < 0:
                raise ValueError("max_breakpoints, holdback_tokens, and lookback_blocks must be non-negative")
        if profile.cache_mode == "explicit_lookback" and (profile.lookback_blocks < 1 or profile.max_breakpoints < 1):
            raise ValueError("explicit_lookback requires positive lookback_blocks and max_breakpoints")
        self.profile = profile
        self._lock = threading.Lock()
        self._last_now_s = -1
        self._swept_s = 0  # when expired paths were last removed
        self._writes: dict[Frames, int] = {}
        self._handle: tuple[Frames, int] | None = None
        self._blocks: dict[Page, _Block] = {}
        self._radix: dict[bytes, _Edge] = {}

    def _validate_breakpoints(self, points: tuple[int, ...], frame_count: int) -> None:
        if type(points) is not tuple:
            raise ValueError("breakpoints must be a tuple of 1-based frame indices")
        mode = self.profile.cache_mode
        if mode in ("implicit_chunk", "apc_block", "radix_tree") and points:
            raise ValueError(f"cache_mode {mode!r} does not take explicit breakpoints")
        if mode == "pinned_handle" and len(points) > 1:
            raise ValueError("pinned_handle takes at most one pinned handle boundary")
        if mode == "explicit_lookback" and len(points) > self.profile.max_breakpoints:
            raise ValueError("breakpoint count exceeds profile.max_breakpoints")
        last = 0
        for point in points:
            if type(point) is not int or not last < point <= frame_count:
                raise ValueError("breakpoints must be strictly increasing 1-based frame indices")
            last = point

    def access(
        self,
        frames: Frames,
        now_s: int,
        *,
        breakpoints: tuple[int, ...] = (),
        tail_tokens: int = 0,
    ) -> int:
        """Return offline surrogate hit tokens for ``frames`` at monotonic timestamp ``now_s``."""

        p = self.profile
        if type(now_s) is not int or now_s < 0:
            raise ValueError("now_s must be a non-negative integer")
        if type(tail_tokens) is not int or tail_tokens < 0:
            raise ValueError("tail_tokens must be a non-negative integer")
        if (
            type(frames) is not tuple
            or not frames
            or any(
                type(frame) is not bytes or not frame.endswith(b"\n") or frame.count(b"\n") != 1 or b"\r" in frame
                for frame in frames
            )
        ):
            raise ValueError("frames must be a non-empty tuple of single-line LF-terminated bytes")
        self._validate_breakpoints(breakpoints, len(frames))

        with self._lock:
            if now_s < self._last_now_s:
                raise ValueError("now_s must be non-decreasing")
            self._last_now_s = now_s
            if now_s - self._swept_s > p.cache_ttl_s:  # once a lifetime: what expired can serve no later access
                self._swept_s = now_s
                self._writes = {key: at for key, at in self._writes.items() if now_s - at <= p.cache_ttl_s}
                _drop_expired(self._blocks, now_s, p.cache_ttl_s)
                _drop_expired(self._radix, now_s, p.cache_ttl_s)
            mode = p.cache_mode
            if mode == "explicit_lookback":
                return self._explicit_lookback(frames, breakpoints, now_s)
            if mode == "pinned_handle":
                return self._pinned_handle(frames[:breakpoints[0]], now_s) if breakpoints else 0
            size = p.block_tokens
            length = proxy_token_count(frames)
            writable = (length // size) * size
            if writable < p.min_tokens:
                return 0
            width = PROXY_TOKEN_BYTES
            tokens = tuple(frame[i:i + width] for frame in frames for i in range(0, len(frame), width))
            if mode == "radix_tree":
                matched = self._radix_match_and_insert(tokens[:writable], now_s)
            else:
                matched = self._parent_scoped_blocks(tokens, writable, now_s)
            ceiling = max(0, length + tail_tokens - p.holdback_tokens)
            hit = (min(matched, ceiling) // size) * size
            return hit if hit >= p.min_tokens else 0

    def access_prompt(
        self,
        prompt: Prompt,
        now_s: int,
        *,
        breakpoints: tuple[int, ...] | None = None,
    ) -> CacheAccess:
        """Evaluate a compiled ``Prompt`` under this provider's offline cache model."""

        frames = prompt_frames(prompt)
        tail_frames = _split_tier_frames(prompt.tiers[3])
        tail_tokens = proxy_token_count(tail_frames) if tail_frames else 0
        if breakpoints is None:
            mode = self.profile.cache_mode
            if mode == "explicit_lookback":
                t0 = len(_split_tier_frames(prompt.tiers[0]))
                t01 = t0 + len(_split_tier_frames(prompt.tiers[1]))
                candidates = tuple(sorted({idx for idx in (t0, t01, len(frames)) if 0 < idx <= len(frames)}))
                points = candidates[-self.profile.max_breakpoints:] if self.profile.max_breakpoints else ()
            elif mode == "pinned_handle":
                pinned = pinned_frame_count(prompt)
                points = (pinned,) if pinned > 0 else ()
            else:
                points = ()
        else:
            points = breakpoints
        hit = self.access(frames, now_s, breakpoints=points, tail_tokens=tail_tokens)
        total = proxy_token_count(frames) + tail_tokens
        hit_bps = hit * 10000 // total if total else 0
        return CacheAccess(hit, total, hit_bps, now_s, None)

    def _explicit_lookback(self, frames: Frames, points: tuple[int, ...], now_s: int) -> int:
        """Search inclusive lookback windows before writing current breakpoints."""

        p = self.profile
        best = 0
        for end in reversed(points):
            floor = max(best, end - p.lookback_blocks)
            for idx in range(end, floor, -1):
                prefix = frames[:idx]
                written = self._writes.get(prefix)
                if written is not None and now_s - written <= p.cache_ttl_s:
                    best = idx
                    break
        if best:
            self._writes[frames[:best]] = now_s
        for end in points:
            prefix = frames[:end]
            if proxy_token_count(prefix) >= p.min_tokens:
                self._writes[prefix] = now_s
        return proxy_token_count(frames[:best])

    def _pinned_handle(self, prefix: Frames, now_s: int) -> int:
        """Explicit creation-anchored resource handle: no read renewal and no implicit suffix credit."""

        length = proxy_token_count(prefix)
        if length < self.profile.min_tokens:
            return 0
        if self._handle is not None:
            prior_prefix, created_s = self._handle
            if prior_prefix == prefix and now_s - created_s <= self.profile.cache_ttl_s:
                return length
        self._handle = (prefix, now_s)
        return 0

    def _parent_scoped_blocks(self, tokens: Page, writable: int, now_s: int) -> int:
        """Parent-scoped block/chunk tree: each block matches only beneath its exact ancestor chain."""

        p = self.profile
        size = p.block_tokens
        node = self._blocks
        matched = 0
        for offset in range(0, writable, size):
            key = tokens[offset:offset + size]
            child = node.get(key)
            if child is None or now_s - child.touched > p.cache_ttl_s:
                child = node[key] = _Block(now_s)
            else:
                matched += size
                child.touched = now_s
            node = child.children
        return matched

    def _radix_match_and_insert(self, tokens: Page, now_s: int) -> int:
        """Compressed radix tree: splitting an edge preserves the existing sibling suffix's original age."""

        node = self._radix
        pos = 0
        total = len(tokens)
        ttl_s = self.profile.cache_ttl_s
        while pos < total:
            key = tokens[pos]
            edge = node.get(key)
            if edge is None or now_s - edge.touched > ttl_s:
                node[key] = _Edge(tokens[pos:], now_s)
                return pos
            step = 1
            limit = min(len(edge.label), total - pos)
            while step < limit and edge.label[step] == tokens[pos + step]:
                step += 1
            if step < len(edge.label):
                shared = _Edge(edge.label[:step], now_s)
                edge.label = edge.label[step:]
                shared.children[edge.label[0]] = edge
                node[key] = edge = shared
            edge.touched = now_s
            pos += step
            node = edge.children
        return pos


class PrefixCacheSimulator:
    def __init__(self, profile: Profile, *, cache_model: CacheModel | None = None) -> None:
        if not isinstance(profile, Profile) or type(profile.block_bytes) is not int or profile.block_bytes < 1:
            raise ValueError("a Profile with a positive whole block_bytes is required")
        if cache_model is not None:
            if not isinstance(cache_model, CacheModel) or cache_model.profile != profile:
                raise ValueError("cache_model must be a CacheModel for the same profile")
        self.profile = profile
        self._cache_model = cache_model
        self._lock = threading.Lock()
        self._last: Prompt | None = None
        self.turns = 0
        self.stable_hits = 0          # tiers 0 to 2 of the last turn start this turn's
        self.pinned_hits = 0          # tiers 0 and 1 are equal to the last turn's
        self.planned_breaks = 0       # an epoch change or a compaction
        self.unexpected_prefix_breaks = 0
        self.shared_bytes = 0
        self.block_bytes = 0
        self.prompt_bytes = 0
        self.model_observations = 0
        self.model_hit_tokens = 0
        self.model_total_tokens = 0

    def observe(self, prompt: Prompt, *, compacted: bool = False, now_s: int | None = None) -> None:
        _check_prompt(prompt)  # before anything is counted: a refused turn leaves the replay as it was
        if type(compacted) is not bool:
            raise ValueError("compacted is True or False")
        with self._lock:
            if self._cache_model is not None:
                if type(now_s) is not int or now_s < 0:
                    raise ValueError("now_s must be a non-negative integer when cache_model is attached")
                access = self._cache_model.access_prompt(prompt, now_s)
                self.model_observations += 1
                self.model_hit_tokens += access.hit_tokens
                self.model_total_tokens += access.total_tokens
            last, self._last = self._last, prompt
            self.turns += 1
            if last is None:
                return
            data = prompt.data
            shared = common_prefix(last.data, data)
            self.shared_bytes += shared
            self.block_bytes += shared - shared % self.profile.block_bytes
            self.prompt_bytes += len(data)
            if last.tiers[0] == prompt.tiers[0] and last.tiers[1] == prompt.tiers[1]:
                self.pinned_hits += 1
            if prompt.stable.startswith(last.stable):
                self.stable_hits += 1
            elif compacted or prompt.epoch != last.epoch:
                self.planned_breaks += 1
            else:
                self.unexpected_prefix_breaks += 1

    def _bps(self, part: int) -> int:
        return part * 10000 // self.prompt_bytes if self.prompt_bytes else 0

    def report(self) -> dict:
        """The ``serving_profile.v1`` record of the replay so far."""

        with self._lock:
            p = self.profile
            return {"schema": "serving_profile.v1", "profile_id": p.profile_id, "serving_stack": p.serving_stack,
                    "max_breakpoints": p.max_breakpoints, "block_bytes": p.block_bytes, "cache_ttl_s": p.cache_ttl_s,
                    "prefix_opportunity_bps": self._bps(self.shared_bytes),
                    "unexpected_prefix_breaks": self.unexpected_prefix_breaks}

    def meters(self) -> dict:
        with self._lock:
            return {"turns": self.turns, "compared": max(self.turns - 1, 0), "stable_hits": self.stable_hits,
                    "pinned_hits": self.pinned_hits, "planned_breaks": self.planned_breaks,
                    "unexpected_prefix_breaks": self.unexpected_prefix_breaks,
                    "shared_bytes": self.shared_bytes, "prompt_bytes": self.prompt_bytes,
                    "prefix_opportunity_bps": self._bps(self.shared_bytes),
                    "block_opportunity_bps": self._bps(self.block_bytes),
                    "billed_reuse": None}

    def model_meters(self) -> dict | None:
        """Return offline per-provider proxy cache meters when a ``CacheModel`` is attached, else ``None``."""

        with self._lock:
            if self._cache_model is None:
                return None
            bps = self.model_hit_tokens * 10000 // self.model_total_tokens if self.model_total_tokens else 0
            return {
                "cache_mode": self.profile.cache_mode,
                "observations": self.model_observations,
                "hit_tokens": self.model_hit_tokens,
                "total_tokens": self.model_total_tokens,
                "proxy_hit_bps": bps,
                "billed_reuse": None,
            }
