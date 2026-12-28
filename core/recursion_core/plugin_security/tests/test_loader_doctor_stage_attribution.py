"""Regression tests for loader doctor stage attribution and polyglot ABI buffer errors."""

from __future__ import annotations

import hashlib
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import loader as loader_mod


class LoaderDoctorStageAttributionTests(unittest.TestCase):
    def _make_loader(self, *, host_reserved=False, cred_reserved=False, grants=None):
        host = SimpleNamespace(
            host_reserved=lambda _d: host_reserved,
            credential_reserved=lambda _c: cred_reserved,
        )
        trust = SimpleNamespace(
            revoked=frozenset(),
            classify=lambda *_a: ("unsigned", None, "signature_missing"),
            generation=lambda _k: 0,
        )
        return loader_mod.PluginLoader(trust, grants or {}, host, loader_mod.CoreHealth())

    def test_reserved_destination_and_credential_report_admit_stage(self) -> None:
        artifact = b"print('ok')\n"
        digest = hashlib.sha256(artifact).hexdigest()
        manifest = SimpleNamespace(
            plugin_id="demo-plugin",
            runtime="python-inprocess",
            network_destinations=("api.venue.example",),
            credential_refs=("venue:key",),
            artifact_sha256=digest,
            developer_key=b"0" * 32,
            permissions=("network",),
            install_scripts=(),
            dependency_lock_sha256=None,
            files=(),
            names_every_file=False,
        )
        with patch.object(loader_mod, "_parse_manifest_cached", return_value=manifest):
            dest_findings = self._make_loader(host_reserved=True).doctor(b"{}", None, artifact)
            self.assertEqual(dest_findings[-1]["code"], "reserved_destination")
            self.assertEqual(dest_findings[-1]["stage"], "admit")
            self.assertEqual(dest_findings[-1]["severity"], "refuse")

            manifest.network_destinations = ()
            cred_findings = self._make_loader(cred_reserved=True).doctor(b"{}", None, artifact)
            self.assertEqual(cred_findings[-1]["code"], "reserved_credential")
            self.assertEqual(cred_findings[-1]["stage"], "admit")
            self.assertEqual(cred_findings[-1]["severity"], "refuse")

    def test_grant_unbound_reports_admit_stage_and_verify_error_stays_verify(self) -> None:
        artifact = b"print('ok')\n"
        digest = hashlib.sha256(artifact).hexdigest()
        manifest = SimpleNamespace(
            plugin_id="demo-plugin",
            runtime="python-inprocess",
            network_destinations=(),
            credential_refs=(),
            artifact_sha256=digest,
            developer_key=b"0" * 32,
            permissions=("read",),
            install_scripts=(),
            dependency_lock_sha256=None,
            files=(),
            names_every_file=False,
        )
        grant = SimpleNamespace(signer_key_id=None, developer_key_id=None, permissions=("read",))
        with patch.object(loader_mod, "_parse_manifest_cached", return_value=manifest), \
             patch.object(loader_mod, "key_id", return_value="dev-kid"), \
             patch.object(loader_mod, "effective_permissions", return_value=((), ())), \
             patch.object(loader_mod, "_bound_developer_key", return_value=None):
            unbound_findings = self._make_loader(grants={"demo-plugin": grant}).doctor(b"{}", None, artifact)
        self.assertEqual(unbound_findings[-1]["code"], "grant_unbound")
        self.assertEqual(unbound_findings[-1]["stage"], "admit")

        with patch.object(loader_mod, "_parse_manifest_cached", return_value=manifest):
            bad_digest = self._make_loader().doctor(b"{}", None, b"other")
        self.assertEqual(bad_digest[-1]["code"], "artifact_digest_mismatch")
        self.assertEqual(bad_digest[-1]["stage"], "verify")


class PolyglotAbiReleasedMemoryviewTests(unittest.TestCase):
    def test_released_memoryview_raises_typed_bad_buffer_refusal(self) -> None:
        with memoryview(b"abc") as view:
            self.assertEqual(polyglot_abi.read_response(view, 0, 3, 3), b"abc")
        with self.assertRaises(polyglot_abi.Refused) as ctx:
            polyglot_abi.read_response(view, 0, 1, 3)
        self.assertEqual(ctx.exception.code, "bad_buffer")


if __name__ == "__main__":
    unittest.main()
