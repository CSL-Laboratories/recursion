"""Rex-10: the M1A id pattern runs in linear time, and the canonical digest takes no copy and one encoder.

NF-1: ``ID_PATTERN`` nested a ``+`` group whose body could also match its own separator, so a long run of ``-a``
that ends in a character no id holds backtracked exponentially. The linear pattern matches exactly the same
strings. B-2.1: ``digest`` deep-copied every value it was given and ``canonical_bytes`` wrote each text with its own
``json.dumps``; a plain value now goes through one ``json.JSONEncoder`` and any other value through the code before,
with the same bytes or the same exception.

``reference_canonical_bytes`` is that code, copied in. The digests below were computed on master ``3711c5f2`` with
Python 3.12 and free-threaded 3.14 and agree on both.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import itertools
import json
import os
import random
import re
import subprocess
import sys
import textwrap
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.v3.planning.validation import canonical  # noqa: E402
from scripts.v3.planning.validation.canonical import M1AError  # noqa: E402

OLD_ID_PATTERN = r"^[A-Z][A-Z0-9]*(?:-[A-Za-z0-9][A-Za-z0-9._-]*)+$"
ADVERSARIAL_IDS = ("A" + "-a" * 30 + "!", "A" + "-a" * 63 + "!", "A" + "-a." * 40 + "!", "A" + "--a" * 40 + "!")
# On master 3711c5f2: the perf_bench 64-row document with a content_digest of "ab" * 32.
DOC_DIGEST = "4e76cf4353695a1b09ad7645b4d712297402535a1904d10263e937c8aa6ce063"
DOC_DIGEST_OMITTED = "a532c64941f6537056185748d0c2247db190a783fca2f837b20dc80bd0743e6e"
DOC_BYTES_LENGTH = 9423


def _bench_document() -> dict:
    spec = importlib.util.spec_from_file_location("rex10_perf_bench", ROOT / "tools" / "perf_bench.py")
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    document = bench._document()
    document["content_digest"] = "ab" * 32
    return document


def reference_canonical_bytes(value) -> bytes:
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > canonical.MAX_IJSON_INTEGER:
            raise M1AError("E-SCHEMA-BOUND", "integer bound exceeded")
        return str(value).encode("ascii")
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise M1AError("E-SCHEMA-INVALID", "unpaired surrogate") from exc
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if isinstance(value, list):
        return b"[" + b",".join(reference_canonical_bytes(item) for item in value) + b"]"
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise M1AError("E-SCHEMA-INVALID", "object key must be text")
        keys = sorted(value, key=lambda key: key.encode("utf-16be"))
        return b"{" + b",".join(
            reference_canonical_bytes(key) + b":" + reference_canonical_bytes(value[key]) for key in keys
        ) + b"}"
    raise M1AError("E-SCHEMA-INVALID", "unsupported canonical value")


class _Int(int):
    pass


class _Text(str):
    pass


class _Map(dict):
    pass


BOUND = canonical.MAX_IJSON_INTEGER
TEXTS = ("", "a", "plain text", "\"quoted\\", "tab\tline\n", chr(0x7F), chr(0xE9), chr(0x4E2D) + chr(0x6587),
         chr(0x1F600), chr(0xD800), "a" + chr(0xDC00), chr(0xFFFF), chr(0x2028), chr(0x0), "Z" * 40)
KEYS = ("a", "b", "B", "", "id", chr(0xE9), chr(0xFF21), chr(0xFFFF), chr(0x10000), chr(0x1F600), chr(0xD800),
        chr(0xE000), "a" + chr(0x10437), "a" + chr(0xFB01))


def _value(rng: random.Random, depth: int = 0):
    roll = rng.randrange(17 if depth < 4 else 11)
    if roll == 0:
        return None
    if roll == 1:
        return rng.choice((True, False))
    if roll == 2:
        return rng.choice((0, 1, -1, BOUND, -BOUND, BOUND + 1, -BOUND - 1, 2 ** 53, rng.randrange(-10 ** 6, 10 ** 6)))
    if roll == 3:
        return _Int(rng.choice((0, 7, BOUND, BOUND + 1)))
    if roll == 4:
        return rng.choice((0.0, 1.5, -2.25, float("inf")))
    if roll in (5, 6, 7):
        return rng.choice(TEXTS)
    if roll == 8:
        return _Text(rng.choice(TEXTS))
    if roll in (9, 10):
        return rng.randrange(-1000, 1000)
    if roll in (11, 12):
        return [_value(rng, depth + 1) for _ in range(rng.randrange(0, 5))]
    if roll == 13:
        return tuple(_value(rng, depth + 1) for _ in range(rng.randrange(0, 3)))
    if roll in (14, 15):
        return {rng.choice(KEYS): _value(rng, depth + 1) for _ in range(rng.randrange(0, 5))}
    made = {rng.choice(KEYS + (1, 2)): _value(rng, depth + 1) for _ in range(rng.randrange(0, 3))}
    return _Map(made) if rng.randrange(2) else made


def _outcome(fn, value):
    try:
        return ("bytes", fn(value))
    except Exception as exc:  # the same exception type and text, whichever it is
        return (type(exc), str(exc))


class IdPatternTests(unittest.TestCase):
    def test_the_id_validator_refuses_the_adversarial_inputs_in_linear_time(self) -> None:
        code = textwrap.dedent(f"""
            import sys, time
            sys.path.insert(0, {str(ROOT)!r})
            from scripts.v3.planning.validation import canonical
            for text in {ADVERSARIAL_IDS!r}:
                start = time.perf_counter()
                try:
                    canonical._validate_id(text)
                except canonical.M1AError:
                    pass
                else:
                    raise SystemExit("accepted " + repr(text))
                spent = time.perf_counter() - start
                if spent > 0.05:
                    raise SystemExit("slow: %.3f s for %d characters" % (spent, len(text)))
            print("refused all")
        """)
        done = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code], capture_output=True, text=True,
                              timeout=10, cwd=str(ROOT), env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "refused all"), done.stderr[-2000:])

    def test_the_id_pattern_matches_exactly_the_strings_the_old_one_did(self) -> None:
        checked = 0
        for size in range(8):
            for chars in itertools.product("Aa0-._!", repeat=size):
                text = "".join(chars)
                self.assertEqual(re.fullmatch(canonical.ID_PATTERN, text) is None,
                                 re.fullmatch(OLD_ID_PATTERN, text) is None, text)
                checked += 1
        self.assertGreater(checked, 900000)


class DigestTests(unittest.TestCase):
    def test_digest_takes_no_deep_copy(self) -> None:
        document = _bench_document()
        before = copy.deepcopy(document)
        with mock.patch.object(canonical.copy, "deepcopy", side_effect=AssertionError("digest took a deep copy")):
            self.assertEqual(canonical.digest(document), DOC_DIGEST)
            self.assertEqual(canonical.digest(document, omit_content_digest=True), DOC_DIGEST_OMITTED)
        self.assertEqual(document, before)

    def test_a_plain_value_is_written_by_the_one_encoder(self) -> None:
        document = _bench_document()
        with mock.patch.object(canonical.json, "dumps", side_effect=AssertionError("a text was written alone")):
            got = canonical.canonical_bytes(document)
        self.assertEqual((hashlib.sha256(got).hexdigest(), len(got)), (DOC_DIGEST, DOC_BYTES_LENGTH))

    def test_canonical_bytes_agrees_with_the_reference(self) -> None:
        rng = random.Random(238)
        for _ in range(20000):
            value = _value(rng)
            self.assertEqual(_outcome(canonical.canonical_bytes, value),
                             _outcome(reference_canonical_bytes, value), repr(value))
        deep: list = []
        for _ in range(2000):
            deep = [deep]
        self.assertEqual(_outcome(canonical.canonical_bytes, deep)[0], _outcome(reference_canonical_bytes, deep)[0])
        self.assertEqual(canonical.canonical_bytes(_bench_document()), reference_canonical_bytes(_bench_document()))


if __name__ == "__main__":
    unittest.main()
