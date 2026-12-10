"""The checked-in MCP client files name only servers that answer: no dead server and no secret header (W3a).

``.mcp.json`` and ``.cursor/mcp.json`` both parse, neither names the retired ``csl-bot-operations`` server, and no
server of either sends an ``Authorization`` header built from an environment variable. Committed blobs stay LF.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[4]
FILES = (".mcp.json", ".cursor/mcp.json")
RETIRED = "csl-bot-operations"


def _git_blob(relpath: str) -> bytes | None:
    if not (ROOT / ".git").exists():
        return None
    try:
        done = subprocess.run(
            ["git", "-C", str(ROOT), "show", f"HEAD:{relpath}"],
            capture_output=True, timeout=30, check=False,
        )
    except OSError:
        return None
    return done.stdout if done.returncode == 0 else None


class McpConfigTests(unittest.TestCase):
    def test_both_files_parse_and_name_no_retired_server(self):
        for name in FILES:
            with self.subTest(file=name):
                raw = (ROOT / name).read_bytes()
                self.assertTrue(raw.isascii())
                servers = json.loads(raw.decode("utf-8"))["mcpServers"]
                self.assertNotIn(RETIRED, servers)
                self.assertNotIn(RETIRED.encode(), raw)
                blob = _git_blob(name)
                if blob is not None:
                    self.assertNotIn(b"\r", blob)
                if os.name != "nt":
                    self.assertNotIn(b"\r", raw)

    def test_no_server_sends_an_authorization_header(self):
        for name in FILES:
            servers = json.loads((ROOT / name).read_text(encoding="utf-8"))["mcpServers"]
            for server, entry in servers.items():
                with self.subTest(file=name, server=server):
                    headers = {key.lower() for key in entry.get("headers", {})}
                    self.assertNotIn("authorization", headers)

    def test_the_same_servers_are_named_in_both_files(self):
        named = [set(json.loads((ROOT / name).read_text(encoding="utf-8"))["mcpServers"]) for name in FILES]
        self.assertEqual(named[0], named[1])


if __name__ == "__main__":
    unittest.main()
