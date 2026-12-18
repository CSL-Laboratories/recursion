"""The cryptography security floor, 50.0.2: every hash-pinned file pins it or a later release.

``requirements-runtime.txt`` (which the release SBOM lists), ``requirements-ci.txt`` and
``requirements-release.txt`` each pin one ``cryptography`` release with its hashes. Below 48 there is no
ML-DSA-65, and 48.0.1 alone accepts the identity key with R the identity and S 0 for every message
(``plugin_security/signing.py``); the floor here is 50.0.2. Each pin must be at or above it, so a lock
refresh cannot step back below the floor without this test failing.

``oldest_admitted`` reads a ``cryptography`` spec (the lowest release its >=, >, == and ~= clauses admit) for
the check of the ``plugins`` extra and ``plugin_security/requirements.txt`` that rides with the floor raise.
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

ROOT = Path(os.path.abspath(__file__)).parents[4]
FLOOR = (50, 0, 2)
BACKEND = "cryptography"
PINNED_FILES = ("requirements-runtime.txt", "requirements-ci.txt", "requirements-release.txt")
_CLAUSE = re.compile(r"\s*(>=|<=|==|~=|!=|<|>)\s*(\d+(?:\.\d+)*)\s*")
_PIN = re.compile(r"^cryptography==(\d+(?:\.\d+)*) \\$", re.M)


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def _at_least(version: tuple[int, ...], floor: tuple[int, ...]) -> bool:
    width = max(len(version), len(floor))
    return version + (0,) * (width - len(version)) >= floor + (0,) * (width - len(floor))


def oldest_admitted(spec: str) -> tuple[int, ...] | None:
    """The lowest release a ``cryptography<clauses>`` spec admits, from its >=, >, == and ~= clauses; None when
    it has no lower bound. Raises ValueError for a spec of another package or a clause it cannot read."""
    if not spec.startswith(BACKEND):
        raise ValueError(f"not a {BACKEND} spec: {spec!r}")
    bounds = []
    for clause in spec[len(BACKEND):].split(","):
        match = _CLAUSE.fullmatch(clause)
        if match is None:
            raise ValueError(f"cannot read the clause {clause!r} of {spec!r}")
        if match.group(1) in (">=", ">", "==", "~="):
            bounds.append(_version(match.group(2)))
    return max(bounds) if bounds else None


class EveryPinMeetsTheFloor(unittest.TestCase):
    def test_each_hash_pinned_file_pins_one_release_at_or_above_the_floor(self) -> None:
        for name in PINNED_FILES:
            with self.subTest(file=name):
                pins = _PIN.findall((ROOT / name).read_text(encoding="utf-8"))
                self.assertEqual(len(pins), 1, f"{name} pins {BACKEND} {len(pins)} times")
                self.assertTrue(_at_least(_version(pins[0]), FLOOR),
                                f"{name} pins {BACKEND}=={pins[0]}, below the security floor")


class TheSpecReader(unittest.TestCase):
    def test_the_oldest_admitted_release(self) -> None:
        cases = {
            "cryptography>=43": (43,),
            "cryptography>=50.0.2": (50, 0, 2),
            "cryptography >= 50.0.2 , < 52": (50, 0, 2),
            "cryptography>=48,>=50.0.2": (50, 0, 2),
            "cryptography==51.0.1": (51, 0, 1),
            "cryptography~=50.0": (50, 0),
            "cryptography<52": None,
            "cryptography!=48.0.1": None,
        }
        for spec, expected in cases.items():
            with self.subTest(spec=spec):
                self.assertEqual(oldest_admitted(spec), expected)

    def test_an_old_or_open_spec_is_below_the_floor(self) -> None:
        for spec in ("cryptography>=43", "cryptography>=50.0.1", "cryptography>=50", "cryptography~=49.9"):
            with self.subTest(spec=spec):
                self.assertFalse(_at_least(oldest_admitted(spec), FLOOR))
        self.assertTrue(_at_least((50, 0, 2), FLOOR))
        self.assertTrue(_at_least((51,), FLOOR))

    def test_another_package_or_an_unread_clause_is_refused(self) -> None:
        for spec in ("cffi>=2", "cryptography>=fifty", "cryptography===50.0.2", "cryptography>=50.0.2;"):
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    oldest_admitted(spec)


if __name__ == "__main__":
    unittest.main()
