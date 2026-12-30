"""Contracts: a URL password that holds a raw "?" or "#" never reaches a serialized flight bundle."""

from __future__ import annotations

import itertools
import json
import re
import time
import unittest

from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _flight_schema as schema
from recursion_core.workspace import _flight_store as store
from recursion_core.workspace import replay

KEY = bytes(32)
REDACTED = "<redacted>"
# The rule before userinfo was limited to the authority. Its user part could also hold "?" or "#".
FORMER_RE = re.compile(r"://[^/\s:@]+:[^/\s@]+@")


class UrlPasswordRedactionTests(unittest.TestCase):
    SECRET = (
        "https://u:p?w@h", "https://u:p#w@h", "https://u:p?w@h/pkg@1.2", "https://u:?w@h", "https://u:#w@h",
        "redis://:p?w@h:6379/0", "https://u:p?w#x@h", "https://u:p:q?w@h", "https://u:p'\"?w@h",
        "https://u'\"x:pw@h", "https://u:pw@h", "https://pw@h", "a=https://ok.local/x b=https://u:p?w@h",
    )
    PLAIN = (
        "https://host/pkg@1.2", "https://host/pkg@1.3", "https://host/path?email=a@b", "https://host?email=a@b",
        "https://host#a@b", "https://host?at=1:2@b", "https://host#at:2@b", "https://host:8080/path?email=a@b",
        "https://host:8080/@scope/pkg@1.2", "https://host:8080 a@b",
    )

    def envelope(self, value: str) -> tuple[bytes, dict]:
        """Take one value from a raw request to envelope bytes, and return them with the parsed ambient."""
        ambient, err = schema._parse_ambient({
            "permissions": ["read"], "env_boundary": {"UPSTREAM": value}, "target_constraints": {"upstream": value},
        })
        self.assertIsNone(err)
        mount = Mount(snapshot_from_files({"/note": b"x"}))
        bundle = replay.execute_trajectory(
            mount, mount.fork(mount.main), [replay.TrajectoryAction("vfs.cat", "/note")],
            run_id="run", ambient_boundary=ambient,
        )
        raw = store._serialize_bundle_envelope(
            "run", bundle, hmac_key=KEY, source="test", recorded_seq=1, recorded_at=1.0,
            promoted=False, promotion_reason="",
        )
        # The reader checks the HMAC and the ambient digest of the redacted boundary.
        restored = store._deserialize_bundle_envelope("run", raw, hmac_key=KEY)[0]
        self.assertEqual(restored.ambient_boundary, schema._redact_ambient(ambient))
        return raw, json.loads(raw)["bundle"]["ambient_boundary"]

    def test_credentials_never_reach_the_envelope(self) -> None:
        for value in self.SECRET:
            with self.subTest(value=value):
                raw, out = self.envelope(value)
                self.assertEqual(out["env_boundary"], {"UPSTREAM": REDACTED})
                self.assertEqual(out["target_constraints"], {"upstream": REDACTED})
                self.assertNotIn(json.dumps(value)[1:-1].encode("ascii"), raw)

    def test_plain_urls_survive_the_envelope(self) -> None:
        for value in self.PLAIN:
            with self.subTest(value=value):
                out = self.envelope(value)[1]
                self.assertEqual(out["env_boundary"], {"UPSTREAM": value})
                self.assertEqual(out["target_constraints"], {"upstream": value})

    def test_package_versions_keep_distinct_digests(self) -> None:
        digests = {json.loads(self.envelope(f"https://host/pkg@1.{n}")[0])["zdr_ambient_digest"] for n in (2, 3)}
        self.assertEqual(len(digests), 2)

    def test_every_short_url_the_former_rule_matched_is_still_redacted(self) -> None:
        for size in range(1, 7):
            for chars in itertools.product("a:@?#/ ", repeat=size):
                value = "://" + "".join(chars)
                former = FORMER_RE.search(value)
                # A "?" or "#" before the first ":" ends the authority, so what follows is not a password.
                if former is not None and not re.match(r"://[^:]*[?#]", former.group()):
                    self.assertIsNotNone(schema._URL_CRED_RE.search(value), value)

    def test_hostile_values_scan_in_linear_time(self) -> None:
        for size in (4096, 65536):
            for unit in ("://", "://a", "://a:", "://a:?", "://a:#", "a:", ":", "?", "#", "a", ":?#"):
                for value in ((unit * size)[:size], "://" + (unit * size)[:size], "://a:" + (unit * size)[:size]):
                    spent = []
                    for _ in range(5):
                        start = time.perf_counter_ns()
                        found = schema._URL_CRED_RE.search(value)
                        spent.append(time.perf_counter_ns() - start)
                    self.assertIsNone(found)
                    # The fastest of five leaves out scheduler pauses.
                    self.assertLess(min(spent) / 1e6, 2.0 * size / 4096, (unit, size))


if __name__ == "__main__":
    unittest.main()
