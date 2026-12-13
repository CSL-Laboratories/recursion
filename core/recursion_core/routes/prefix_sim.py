"""An offline replay of prompts against a prefix cache: how much of each prompt the one before it could serve.

``PrefixCacheSimulator.observe`` takes each turn's ``serving_profile.Prompt`` in order and keeps three separate
figures, never mixed:

* ``unexpected_prefix_breaks``: turns whose tiers 0 to 2 do not start with the previous turn's tiers 0 to 2
  while the epoch is unchanged and no compaction was taken. The target is 0.
* the prefix opportunity: the longest common prefix of each prompt with the one before it, over all prompt
  bytes, in basis points (whole and rounded down to the profile's block). Offline bytes only.
* billed reuse: ``None`` here, always. Only counts a provider reported give it (``serving_profile.billed_reuse``).

Standard library only; one lock per simulator, so threads may share one.
"""

from __future__ import annotations

import threading

from recursion_core.routes.serving_profile import Profile, Prompt

CHUNK = 4096


def common_prefix(a: bytes, b: bytes) -> int:
    """The length of the longest common prefix of ``a`` and ``b``: equal chunks are passed whole, then bytes."""

    limit = min(len(a), len(b))
    at = 0
    while at + CHUNK <= limit and a[at:at + CHUNK] == b[at:at + CHUNK]:
        at += CHUNK
    end = min(at + CHUNK, limit)
    if (type(a) is bytes and type(b) is bytes and end - at > 16
            and a[at:at + 16] == b[at:at + 16]):
        at += 16
        while end - at > 16:
            mid = (at + end) // 2
            if a[at:mid] == b[at:mid]:
                at = mid
            else:
                end = mid
    while at < end and a[at] == b[at]:
        at += 1
    return at


class PrefixCacheSimulator:
    def __init__(self, profile: Profile) -> None:
        self.profile = profile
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

    def observe(self, prompt: Prompt, *, compacted: bool = False) -> None:
        with self._lock:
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
