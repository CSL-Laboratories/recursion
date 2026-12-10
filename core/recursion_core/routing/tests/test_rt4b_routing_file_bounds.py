"""RT4-B tests for routing file size and JSON nesting bounds."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from recursion_core.routing import config
from recursion_core.routing.config import RoutingUnreadable, read_routing_file

_OPEN, _CLOSE = '{"a":', "}"


def _nested(depth: int) -> str:
    return _OPEN * depth + "0" + _CLOSE * depth


def _depth_json_cannot_read() -> int:
    """The first depth, doubling from 1024, at which json.loads raises RecursionError, the file under the size cap.

    The C stack an interpreter gives json.loads differs by build and machine (a free-threaded 3.14 on arm64 macOS
    reads far deeper than 3.12 on Linux), so the depth is found here, never written down. 0 when no depth that fits
    under the cap makes json.loads give up.
    """
    most = (config._MAX_ROUTING_BYTES - 1) // (len(_OPEN) + len(_CLOSE))
    depth = 1024
    while True:
        depth = min(depth, most)
        try:
            json.loads(_nested(depth), object_pairs_hook=config._no_duplicate_members)
        except RecursionError:
            return depth
        if depth == most:
            return 0
        depth *= 2


@unittest.skipUnless(hasattr(os, "geteuid"), "POSIX owner check required")
class RoutingFileBoundsTests(unittest.TestCase):
    def test_a_routing_file_over_one_mib_is_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "routing.json"
            payload = "{\"pad\": \"" + ("a" * (1024 * 1024 + 64)) + "\"}"
            path.write_text(payload, encoding="utf-8")
            os.chmod(path, 0o600)
            with self.assertRaises(RoutingUnreadable):
                read_routing_file(path)

    def test_deeply_nested_routing_json_is_unreadable(self) -> None:
        depth = _depth_json_cannot_read()
        if not depth:
            self.fail("no nesting depth under the 1 MiB cap made json.loads raise RecursionError here")
        text = _nested(depth)
        self.assertLessEqual(len(text.encode("utf-8")), config._MAX_ROUTING_BYTES)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "routing.json"
            path.write_text(text, encoding="utf-8")
            os.chmod(path, 0o600)
            with self.assertRaises(RoutingUnreadable) as caught:
                read_routing_file(path)
        self.assertIn("RecursionError", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
