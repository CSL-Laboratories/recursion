"""Regression tests for v3 route contract schema bounds and atomic materializers."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    import jsonschema
except ImportError:
    jsonschema = None

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.v3.route_contract import schema as route_schema


def _load_materializer(lane: str):
    path = ROOT / "schemas" / "control-plane" / "v3" / lane / "materialize.py"
    spec = importlib.util.spec_from_file_location(f"v3_materialize_{lane}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RouteContractSchemaHardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = route_schema.load_schema()
        if jsonschema is not None:
            jsonschema.Draft202012Validator.check_schema(cls.schema)

    def _token_valid_stdlib(self, value: str) -> bool:
        tok = self.schema["$defs"]["Token"]
        return (
            isinstance(value, str)
            and tok["minLength"] <= len(value) <= tok["maxLength"]
            and re.search(tok["pattern"], value) is not None
        )

    def _validator(self, name: str):
        assert jsonschema is not None
        return jsonschema.Draft202012Validator(
            {"$ref": f"#/$defs/{name}", "$defs": self.schema["$defs"]},
            format_checker=jsonschema.FormatChecker(),
        )

    def test_token_and_refs_reject_traversal_control_and_newline_payloads(self) -> None:
        defs = self.schema["$defs"]
        # CredentialRef and SessionRef must bind all identifier fields to #/$defs/Token.
        for field in ("tenant_id", "provider", "name"):
            self.assertEqual(defs["CredentialRef"]["properties"][field], {"$ref": "#/$defs/Token"})
        for field in ("tenant", "route", "session"):
            self.assertEqual(defs["SessionRef"]["properties"][field], {"$ref": "#/$defs/Token"})

        token_v = self._validator("Token") if jsonschema is not None else None
        cred_v = self._validator("CredentialRef") if jsonschema is not None else None
        sess_v = self._validator("SessionRef") if jsonschema is not None else None

        for good in ("a", "A9", "tenant-a", "route_1", "v1.2.3", "acct:prod.us-east", "x" * 96):
            with self.subTest(good=good):
                self.assertTrue(self._token_valid_stdlib(good))
                if token_v is not None:
                    self.assertTrue(token_v.is_valid(good))

        bad_tokens = (
            "",
            ".",
            "..",
            "a..b",
            "..a",
            "a..",
            ".hidden",
            "a.",
            "a/b",
            "a\\b",
            "a\x00b",
            "a\nb",
            "a\n",
            "a\r",
            "a\r\n",
            "a\tb",
            "a b",
            "a\x1fb",
            "a\x7fb",
            "caf\u00e9",
            "x" * 97,
        )
        for bad in bad_tokens:
            with self.subTest(bad=bad):
                self.assertFalse(self._token_valid_stdlib(bad), f"Token regex accepted {bad!r}")
                if token_v is not None:
                    self.assertFalse(token_v.is_valid(bad), f"Token accepted {bad!r}")

        if cred_v is not None and sess_v is not None:
            valid_cred = {"type": "CredentialRef@0", "tenant_id": "tenant-a", "provider": "fake", "name": "cred-1"}
            valid_sess = {"type": "SessionRef@0", "tenant": "tenant-a", "route": "route-1", "session": "sess-1"}
            self.assertTrue(cred_v.is_valid(valid_cred))
            self.assertTrue(sess_v.is_valid(valid_sess))

            for bad in ("..", "a\\b", "a\x00b", "a\nb", "a\n", "a\tb"):
                for field in ("tenant_id", "provider", "name"):
                    mutated = {**valid_cred, field: bad}
                    self.assertFalse(cred_v.is_valid(mutated), f"CredentialRef.{field} accepted {bad!r}")
                for field in ("tenant", "route", "session"):
                    mutated = {**valid_sess, field: bad}
                    self.assertFalse(sess_v.is_valid(mutated), f"SessionRef.{field} accepted {bad!r}")

    def test_frozen_closure_and_build_schema_are_hashseed_deterministic(self) -> None:
        probe = (
            "import json\n"
            "from scripts.v3.route_contract import schema as s\n"
            "frozen = json.loads(s.FROZEN_PATH.read_text(encoding='utf-8'))\n"
            "out = {'closure': list(s.frozen_closure(frozen).keys()), 'defs': list(s.build_schema()['$defs'].keys())}\n"
            "print(json.dumps(out))\n"
        )
        observed = []
        for seed in ("1", "2", "3", "4"):
            env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(ROOT)}
            done = subprocess.run(
                [sys.executable, "-X", "utf8", "-B", "-c", probe],
                cwd=str(ROOT), capture_output=True, text=True, env=env, check=True,
            )
            parsed = json.loads(done.stdout)
            self.assertEqual(parsed["closure"], sorted(parsed["closure"]))
            self.assertEqual(parsed["defs"], sorted(parsed["defs"]))
            observed.append(done.stdout)
        self.assertEqual(len(set(observed)), 1)

    def test_build_schema_refuses_frozen_def_collision(self) -> None:
        base_new = route_schema._new_defs()
        for colliding in ("Digest", "BrokerEvent"):
            with self.subTest(colliding=colliding):
                patched = {**base_new, colliding: {"type": "string"}}
                with mock.patch.object(route_schema, "_new_defs", return_value=patched):
                    with self.assertRaisesRegex(ValueError, colliding):
                        route_schema.build_schema()

    def test_route_contract_write_is_atomic_and_check_rejects_drift(self) -> None:
        expected = route_schema.render(route_schema.build_schema()).encode("utf-8")
        self.assertNotIn(b"\r", expected)
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "schema.json"
            target.write_bytes(b"previous\n")

            with mock.patch.object(route_schema, "CONTRACT_PATH", target):
                # Interrupted write preserves previous bytes and cleans temp staging files.
                real_write = os.write

                def fail_once(fd, buf):
                    real_write(fd, bytes(buf[:16]))
                    raise OSError("disk full")

                with mock.patch.object(os, "write", side_effect=fail_once):
                    with self.assertRaisesRegex(OSError, "disk full"):
                        route_schema.main(["--write"])
                self.assertEqual(target.read_bytes(), b"previous\n")
                self.assertEqual(list(Path(td).glob("*.tmp")), [])

                # Zero-progress short write fails closed and preserves previous bytes.
                with mock.patch.object(os, "write", return_value=0):
                    with self.assertRaisesRegex(OSError, "short write"):
                        route_schema.main(["--write"])
                self.assertEqual(target.read_bytes(), b"previous\n")
                self.assertEqual(list(Path(td).glob("*.tmp")), [])

                # Chunked short writes loop to completion and publish exact LF bytes.
                def chunked(fd, buf):
                    return real_write(fd, bytes(buf[:31]))

                with mock.patch.object(os, "write", side_effect=chunked):
                    self.assertEqual(route_schema.main(["--write"]), 0)
                self.assertEqual(target.read_bytes(), expected)
                self.assertEqual(list(Path(td).glob("*.tmp")), [])
                self.assertEqual(route_schema.main(["--check"]), 0)

                # Clean CRLF checkouts pass consistently across POSIX and Windows.
                target.write_bytes(expected.replace(b"\n", b"\r\n"))
                for platform_name in ("posix", "nt"):
                    with self.subTest(platform_name=platform_name), \
                            mock.patch.object(route_schema.os, "name", platform_name):
                        self.assertEqual(route_schema.main(["--check"]), 0)

                # BOM, bare CR, mixed EOLs, missing final LF, content drift, and missing file are rejected.
                for label, payload in (
                    ("bom", b"\xef\xbb\xbf" + expected),
                    ("bare-cr", expected.replace(b"\n", b"\r", 1)),
                    ("mixed-eol", expected.replace(b"\n", b"\r\n", 1)),
                    ("missing-trailing-lf", expected[:-1]),
                    ("content-drift", expected.replace(b"draft", b"drift", 1)),
                ):
                    with self.subTest(rejected=label):
                        target.write_bytes(payload)
                        self.assertEqual(route_schema.main(["--check"]), 1)
                target.unlink()
                self.assertEqual(route_schema.main(["--check"]), 1)


class PlanningMaterializerHardeningTests(unittest.TestCase):
    def test_planning_materializer_atomic_write_and_byte_identity(self) -> None:
        mod = _load_materializer("planning")
        rendered = mod.encoded()
        self.assertNotIn(b"\r", rendered)
        self.assertFalse(rendered.startswith(b"\xef\xbb\xbf"))

        # Checked-in planning schema stays byte-identical to its pinned manifest digest.
        checked_in = mod.OUTPUT.read_bytes()
        self.assertEqual(checked_in, rendered)
        manifest = json.loads(
            (ROOT / "scripts" / "tests" / "v3" / "planning" / "fixtures" / "manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(hashlib.sha256(checked_in).hexdigest(), manifest["schema_sha256"])

        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "schema.json"
            target.write_bytes(b"previous planning schema\n")

            created_staged: list[Path] = []
            real_open = Path.open

            class FailingStream:
                def __init__(self, inner, staged_path: Path) -> None:
                    self._inner = inner
                    self._staged_path = staged_path

                def __enter__(self):
                    self._inner.__enter__()
                    return self

                def __exit__(self, exc_type, exc, tb):
                    return self._inner.__exit__(exc_type, exc, tb)

                def write(self, data):
                    self._inner.write(data[:16])
                    self._inner.flush()
                    if not (self._staged_path.is_file() and self._staged_path.stat().st_size == 16):
                        raise AssertionError("staged file was not written to disk before failure")
                    raise OSError("disk full")

            def open_fail(self_path, mode="r", *args, **kwargs):
                handle = real_open(self_path, mode, *args, **kwargs)
                if self_path.parent == target.parent and "x" in mode:
                    created_staged.append(self_path)
                    return FailingStream(handle, self_path)
                return handle

            with mock.patch.object(mod, "OUTPUT", target):
                with mock.patch.object(Path, "open", open_fail):
                    with self.assertRaisesRegex(OSError, "disk full"):
                        mod.main(["--write"])
                self.assertEqual(len(created_staged), 1)
                self.assertFalse(created_staged[0].exists())
                self.assertEqual(target.read_bytes(), b"previous planning schema\n")
                self.assertEqual(list(Path(td).glob("*.tmp")), [])

                # Real staged temp file is unlinked if atomic replace fails.
                with mock.patch.object(Path, "replace", side_effect=OSError("replace failed")):
                    with self.assertRaisesRegex(OSError, "replace failed"):
                        mod.main(["--write"])
                self.assertEqual(target.read_bytes(), b"previous planning schema\n")
                self.assertEqual(list(Path(td).glob("*.tmp")), [])

                self.assertEqual(mod.main(["--write"]), 0)
                self.assertEqual(target.read_bytes(), rendered)
                self.assertEqual(list(Path(td).glob("*.tmp")), [])

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    self.assertEqual(mod.main(["--check"]), 0)
                self.assertIn("M1A_SCHEMA_MATERIALIZATION_PASS", buf.getvalue())

                # CRLF mutation or missing schema fails closed.
                target.write_bytes(rendered.replace(b"\n", b"\r\n"))
                with self.assertRaises(SystemExit):
                    mod.main(["--check"])
                target.unlink()
                with self.assertRaises(SystemExit):
                    mod.main(["--check"])

    def test_all_materializer_checks_and_protected_manifests_stay_aligned(self) -> None:
        for lane in ("planning", "execution", "integrity"):
            mod = _load_materializer(lane)
            self.assertEqual(mod.OUTPUT.read_bytes(), mod.encoded(), lane)
            self.assertNotIn(b"\r", mod.OUTPUT.read_bytes(), lane)
        self.assertEqual(route_schema.main(["--check"]), 0)


if __name__ == "__main__":
    unittest.main()
