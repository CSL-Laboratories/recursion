"""Hold the public architecture, README, install and changelog claims to the live code."""

from __future__ import annotations

import ast
import inspect
import os
import re
import sys
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core" / "recursion_core"
ARCH, README, INSTALL, CHANGES = "docs/ARCHITECTURE.md", "README.md", "docs/BETA-INSTALL.md", "CHANGELOG.md"
BLOB = "https://github.com/CSL-Laboratories/recursion/blob/master/"
POSTURE = "## Cryptographic & Native Dispatch Posture"
GLANCE = "## Platform & Verification At-a-Glance"
PURE_OPS = {"jcs_canonicalize", "cbor_canonicalize", "blake3_hash", "crc32c_masked", "lz4_compress_bounded",
            "lz4_decompress_bounded", "spsc_ring"}
# Split so that this file does not itself contain the tokens it refuses.
JARGON = re.compile(r"\b(?:Wave|W3\.\w+|M1\d\d|Entry \d+|CSL-\d+|sent" + r"ry|csl-" + r"research|CSL La" + r"bs)\b", re.I)


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _flat(rel: str) -> str:
    return " ".join(_read(rel).split())


def _section(rel: str, heading: str) -> str:
    _, found, rest = _read(rel).partition(f"\n{heading}\n")
    if not found:
        raise AssertionError(f"{rel} has no section {heading!r}")
    return rest.split("\n## ", 1)[0]


def _rows(text: str) -> list[list[str]]:
    lines = [line for line in text.splitlines() if line.startswith("|")]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines]


def _row(rows: list[list[str]], label: str) -> str:
    return " ".join(next(row for row in rows if label in row[0]))


class ArchitectureDriftTests(unittest.TestCase):
    def test_framed_control_api_and_json_rpc_mcp_are_distinct(self) -> None:
        text = _flat(ARCH)
        framing = (CORE / "control_transport" / "framing.py").read_text(encoding="utf-8")
        self.assertIn('struct.Struct(">I")', framing)
        self.assertNotIn("jsonrpc", framing.lower())
        self.assertIn('"jsonrpc": "2.0"', (CORE / "control/mcp/jsonrpc.py").read_text(encoding="utf-8"))
        self.assertIn("length-prefixed framed JSON control API (`control_transport/framing.py`)", text)
        self.assertIn("stdio JSON-RPC Control MCP (`control/mcp/`)", text)
        # The only thing the document may call JSON-RPC is the stdio Control MCP.
        self.assertEqual(text.count("JSON-RPC"), text.count("stdio JSON-RPC Control MCP"))
        self.assertNotIn("JSON-RPC", _read("docs/README.md"))

    def test_pure_python_primitives_match_the_dispatch_table(self) -> None:
        tree = ast.parse((CORE / "plugin_security/_native_dispatch.py").read_text(encoding="utf-8"))
        table = next(node.value for node in tree.body if isinstance(node, ast.Assign)
                     and getattr(node.targets[0], "id", "") == "_PURE")
        self.assertLessEqual(PURE_OPS, {key.value for key in table.keys if key is not None})
        pure = ast.parse((CORE / "plugin_security/_native_pure_ops.py").read_text(encoding="utf-8"))
        imported = {alias.name for node in ast.walk(pure) if isinstance(node, ast.Import) for alias in node.names}
        imported |= {node.module for node in ast.walk(pure) if isinstance(node, ast.ImportFrom) and node.module}
        self.assertFalse({"blake3", "cbor2", "lz4", "cryptography"} & imported)
        # The opt-in ring MAC is the one BLAKE3 user that does not go through the pure implementation.
        self.assertIn("from blake3 import blake3", (CORE / "plugin_host/shm_ring.py").read_text(encoding="utf-8"))
        text = _flat(ARCH)
        self.assertIn("E_RING_MAC_UNAVAILABLE", _row(_rows(_section(ARCH, POSTURE)), "Keyed ring MAC"))
        for stale in ("standalone BLAKE3 requires", "CBOR is native-only", "`blake3` or the native wheel"):
            self.assertNotIn(stale, text)
        row = _row(_rows(_section(ARCH, POSTURE)), "JCS")
        for token in ("canonical CBOR", "BLAKE3", "CRC32C", "LZ4", "ring", "zero dependencies"):
            self.assertIn(token, row)

    def test_signature_backends_match_the_code(self) -> None:
        rows = _rows(_section(ARCH, POSTURE))
        self.assertIn("RECURSION_NATIVE=0", " ".join(rows[0]))
        self.assertIn("cryptography>=43", _row(rows, "Plugin manifest"))
        self.assertIn("cryptography>=48", _row(rows, "ML-DSA-65"))
        row = _row(rows, "P-256")
        for token in ("validated", "refused by default", "opt-in", "`cryptography`", "wheel",
                      "E_MULTISIG_BACKEND_UNAVAILABLE"):
            self.assertIn(token, row)

    def test_p256_signatures_are_refused_without_an_explicit_opt_in(self) -> None:
        # Checks behavior, not source text, so it holds with or without an opt-in P-256 verifier.
        with mock.patch.object(sys, "path", [str(ROOT / "core"), *sys.path]), \
                mock.patch.dict(os.environ, {"RECURSION_NATIVE": "0"}):
            from recursion_core.mesh import MeshError
            from recursion_core.mesh import hw_dsse_multisig as dsse

            for name, option in inspect.signature(dsse.verify_dsse_multisig).parameters.items():
                if "p256" in name:
                    self.assertIs(option.default, False, name)
            principals, entry, keyid = ("human:a", "human:b"), "7" * 64, "hardware:a"
            key = bytes.fromhex("025b36890dacbd7c9a96bb74a1ee28b3d2d75b72e09a20ef25cf8e6fd8a9f0350d")
            pin = dsse.PinnedHardwareKey(
                principal=principals[0], keyid=keyid, ed25519_pubkey_b64=dsse.b64url_encode_nopad(key),
                attestation_sha256="0" * 64, rp_id="", expected_site="", alg="p256", authenticator="piv")
            # Not a DER signature: a verifier that is on by default reports another code, even with no backend.
            signature = {"principal": principals[0], "keyid": keyid, "authenticator": "piv", "alg": "p256",
                         "sig_b64": "A" * 64}
            envelope = {"payloadType": "application/json", "payload_jcs_b64": dsse.b64url_encode_nopad(b"{}"),
                        "policy": {"m": 2, "n": 2, "principals": list(principals), "policy_rsl_entry": entry},
                        "signatures": [signature]}
            record = dsse.PolicyRslRecord(entry, 2, 2, principals, (pin,))
            with self.assertRaises(MeshError) as refused:
                dsse.verify_dsse_multisig(envelope, {entry: record})
            self.assertEqual(refused.exception.code, "E_MULTISIG_BACKEND_UNAVAILABLE")

    def test_remote_exclusions_match_pyproject(self) -> None:
        backend = tomllib.loads(_read("pyproject.toml"))["tool"]["uv"]["build-backend"]
        prefix = "recursion_core/remote/"
        excluded = {item.removeprefix(prefix).removesuffix(".py")
                    for item in backend["wheel-exclude"] if item.startswith(prefix)}
        text = _flat(ARCH)
        named = re.findall(r"core/recursion_core/remote/\{([\w,]+)\}\.py", text)
        self.assertEqual([set(group.split(",")) for group in named], [excluded])
        self.assertTrue((CORE / "remote/device_state.py").is_file())
        self.assertNotIn("device_state", excluded)
        self.assertNotRegex(text, r"`remote/device_state\.py` is excluded|unbound \(`None`\)")
        self.assertIn("`device_state.py`", text)


class LaunchSurfaceTests(unittest.TestCase):
    def test_readme_glance_table_is_above_the_fold_and_linked(self) -> None:
        text = _read(README)
        self.assertLess(text.index(GLANCE), text.index("## Architecture"))
        section = _section(README, GLANCE)
        header = _rows(section)[0]
        self.assertEqual(header[1:], ["Linux", "macOS", "Windows"])
        for token in ("systemd", "`SO_PEERCRED`", "cgroup v2", "`LOCAL_PEERCRED`", "`local-serve`",
                      "authenticated loopback TCP", "Verus", "Kani", "Miri", "TLA+", "pure-Python", "Rust"):
            self.assertIn(token, section)
        for rel in (ARCH, INSTALL, "docs/README.md", "native/README.md", "verification/README.md",
                    "SECURITY.md", CHANGES):
            self.assertIn(f"]({BLOB}{rel})", section)
            self.assertTrue((ROOT / rel).is_file(), rel)

    def test_install_guide_opens_with_an_os_comparison(self) -> None:
        intro = _read(INSTALL).split("\n## 1. ", 1)[0]
        rows = _rows(intro)
        self.assertTrue(rows, "no comparison table before section 1")
        self.assertEqual(rows[0][1:], ["Linux", "macOS", "Windows"])
        self.assertTrue(all(len(row) == 4 for row in rows))
        for token in ("systemd", "`SO_PEERCRED`", "`LOCAL_PEERCRED`", "`loopback_auth`"):
            self.assertIn(token, intro)

    def test_changelog_records_companion_packaging_alignment(self) -> None:
        text = _flat(CHANGES)
        self.assertIn("**Companion packaging & documentation alignment:**", text)

    def test_public_surfaces_are_clean_ascii_without_internal_terms(self) -> None:
        for rel in (ARCH, README, INSTALL, CHANGES):
            with self.subTest(path=rel):
                raw = (ROOT / rel).read_bytes().replace(b"\r\n", b"\n")
                self.assertTrue(raw.isascii() and raw.endswith(b"\n"))
                text = raw.decode("ascii")
                self.assertIsNone(re.search(r"[^\n -~]| +$", text, re.M))
                self.assertEqual(JARGON.findall(text), [])


if __name__ == "__main__":
    unittest.main()
