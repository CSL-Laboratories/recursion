"""Seeded random streams and the fault plan of one simulated run.

Never the module ``random``: every draw comes from a ``SeedStream``, a SplitMix64 generator whose
first state is an injective function of (seed, substream label). ``(key * 16 + label) * GOLDEN +
DOMAIN`` is a bijection of 64-bit words for any key below 2**60 (GOLDEN is odd), and ``_mix`` is a
bijection too, so two different (seed, label) pairs never start from the same state: streams are
collision-free by construction, and each seed owns its streams, so parallel workers never share
generator state.

The fault plan has one substream per family. Turning a family off (the reducer does) never shifts
the draws of another family, and a family that is off consumes nothing.
"""

from __future__ import annotations

import hashlib

MASK = (1 << 64) - 1
GOLDEN = 0x9E3779B97F4A7C15
DOMAIN = int.from_bytes(hashlib.sha256(b"recursion-dst/stream/v1").digest()[:8], "little")
KEY_LIMIT = 1 << 60

FAMILIES = (
    "crash",
    "partial_write",
    "wal_cut",
    "read_flip",
    "enospc",
    "busy_locked",
    "loss_dup",
    "reorder",
    "partition",
)
LABELS = ("sched", "client", "aux", "plan") + FAMILIES

# Per-mille ceilings of each family's rate; a seed draws its own rate below the ceiling, and a
# quarter of the seeds run a family at rate zero.
CEILING = {
    "crash": 40,
    "partial_write": 70,
    "wal_cut": 70,
    "read_flip": 150,
    "enospc": 120,
    "busy_locked": 150,
    "loss_dup": 150,
    "reorder": 250,
    "partition": 40,
}
# The most faults of the crash kind (crash, stall, torn write) one run takes, so every run ends.
CRASH_BUDGET = 2
PARTITION_BUDGET = 2


def _mix(z: int) -> int:
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK
    return z ^ (z >> 31)


class SeedStream:
    """One SplitMix64 stream. ``substream(label)`` is a sibling keyed by the same seed."""

    __slots__ = ("key", "_state")

    def __init__(self, key: int, label: int = 0) -> None:
        if type(key) is not int or not 0 <= key < KEY_LIMIT:
            raise ValueError("a stream key is an int in [0, 2**60)")
        if type(label) is not int or not 0 <= label < 16:
            raise ValueError("a substream label is an int in [0, 16)")
        self.key = key
        self._state = _mix(((key * 16 + label) * GOLDEN + DOMAIN) & MASK)

    def substream(self, name: str) -> "SeedStream":
        return SeedStream(self.key, LABELS.index(name))

    def next64(self) -> int:
        self._state = (self._state + GOLDEN) & MASK
        return _mix(self._state)

    def below(self, n: int) -> int:
        """An int in [0, n), by multiply-high; n is at most 2**32."""
        return (self.next64() * n) >> 64

    def chance(self, permille: int) -> bool:
        return permille > 0 and self.below(1000) < permille


class Crash(Exception):
    """The simulated process died here (a crash fault, or the end of a torn write)."""


class FaultPlan:
    """Which faults fire in one run: per-family rates drawn from the seed, one stream per family."""

    def __init__(self, root: SeedStream, families) -> None:
        enabled = tuple(families)
        unknown = [f for f in enabled if f not in FAMILIES]
        if unknown:
            raise ValueError(f"unknown fault family: {unknown[0]}")
        plan = root.substream("plan")
        self.rates = {}
        for family in FAMILIES:            # always every family, in order: a family off shifts nothing
            off = plan.below(4) == 0
            rate = plan.below(CEILING[family] + 1)
            self.rates[family] = 0 if (off or family not in enabled) else rate
        self._streams = {f: root.substream(f) for f in FAMILIES if self.rates[f]}
        self.injected = dict.fromkeys(FAMILIES, 0)
        self.crash_budget = CRASH_BUDGET
        self.partition_budget = PARTITION_BUDGET

    def draw(self, family: str) -> bool:
        """One draw of one family; True when the fault fires (and is counted)."""
        stream = self._streams.get(family)
        if stream is None:
            return False
        if family in ("crash", "partial_write", "wal_cut") and self.crash_budget <= 0:
            return False
        if family == "partition" and self.partition_budget <= 0:
            return False
        if not stream.chance(self.rates[family]):
            return False
        if family in ("crash", "partial_write", "wal_cut"):
            self.crash_budget -= 1
        elif family == "partition":
            self.partition_budget -= 1
        self.injected[family] += 1
        return True

    def pick(self, family: str, n: int) -> int:
        """A follow-up choice of a fault that fired (which variant, how long), from its own stream."""
        return self._streams[family].below(n)


class ScriptedFaults:
    """A fault plan for port tests: family -> the draw indexes (0-based) that fire. Nothing else does."""

    def __init__(self, script=None) -> None:
        self._script = {f: frozenset(v) for f, v in (script or {}).items()}
        self._count = dict.fromkeys(FAMILIES, 0)
        self.injected = dict.fromkeys(FAMILIES, 0)
        self.rates = {f: (1 if f in self._script else 0) for f in FAMILIES}
        self.crash_budget = CRASH_BUDGET
        self.partition_budget = PARTITION_BUDGET

    def draw(self, family: str) -> bool:
        index = self._count[family]
        self._count[family] = index + 1
        fired = index in self._script.get(family, ())
        if fired:
            self.injected[family] += 1
        return fired

    def pick(self, family: str, n: int) -> int:
        return 0
