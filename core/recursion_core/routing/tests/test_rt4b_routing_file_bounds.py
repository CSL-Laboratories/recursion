"""RT4-B tests for routing file size and JSON nesting bounds."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from recursion_core.routing.config import RoutingUnreadable, read_routing_file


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
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "routing.json"
            path.write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
            os.chmod(path, 0o600)
            with self.assertRaises(RoutingUnreadable):
                read_routing_file(path)


if __name__ == "__main__":
    unittest.main()
