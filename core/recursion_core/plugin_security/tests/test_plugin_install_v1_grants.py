"""Persisted grants support both manifest versions without widening vNext requests."""
from __future__ import annotations

import json
import unittest
from unittest import mock

from recursion_core.daemon import plugins
from recursion_core.plugin_security import canonical, install, manifest
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.tests.test_manifest_v1 import v1_fields
from recursion_core.plugin_security.tests.test_plugin_cli_install import (
    LINUX, LINUX_ONLY, ProfileCase, _manifest, _sha,
)
from recursion_core.plugin_security.tests.support import PLUGIN_SOURCE


V1_ONLY = tuple(p for p in manifest.PERMISSIONS_V1 if p not in manifest.PERMISSIONS)
PLUGIN_ID = "fixture.unsigned"


def _v1(permissions):
    return canonical(v1_fields(
        plugin_id=PLUGIN_ID, permissions=permissions,
        files={"plugin.py": _sha(PLUGIN_SOURCE)},
    ))


def _profile(permissions):
    return json.dumps({"grants": [{
        "plugin_id": PLUGIN_ID,
        "artifact_sha256": _sha(PLUGIN_SOURCE),
        "signer_key_id": None,
        "permissions": permissions,
    }]}).encode("utf-8")


class PersistedGrantTests(unittest.TestCase):
    """Run real parsers on every OS; only the daemon's POSIX file read is replaced."""

    def test_existing_daemon_valid_grants_are_readable_by_installer(self):
        self.assertEqual(set(V1_ONLY), {"surface", "command", "subscribe", "tool", "run"})
        for permissions in [(p,) for p in manifest.PERMISSIONS_V1] + [manifest.PERMISSIONS_V1]:
            with self.subTest(permissions=permissions):
                raw = _profile(permissions)
                with mock.patch.object(plugins, "_read_owned", return_value=raw):
                    daemon = plugins.read_install("unused-profile")
                parsed = install._parse_install(raw)
                self.assertEqual(parsed["grants"], daemon["grants"])
                self.assertEqual(parsed["grants"][PLUGIN_ID].permissions, permissions)

    def test_unknown_reserved_and_malformed_grants_still_refused(self):
        for permission in ("invented", "schedule", "memory", "computer", "levers",
                           "SURFACE", "", None, 7, {}, []):
            with self.subTest(permission=permission):
                raw = _profile(["surface", permission])
                with self.assertRaises(install.InstallRefused) as caught:
                    install._parse_install(raw)
                self.assertEqual(caught.exception.code, "install_unreadable")
                with mock.patch.object(plugins, "_read_owned", return_value=raw):
                    with self.assertRaises(plugins.PluginRefused) as daemon:
                        plugins.read_install("unused-profile")
                self.assertEqual(daemon.exception.code, "plugin_install_config_invalid")

    def test_v1_grant_written_by_installer_round_trips(self):
        for permissions in [(p,) for p in V1_ONLY] + [V1_ONLY]:
            with self.subTest(permissions=permissions):
                parsed = manifest.parse_manifest(_v1(permissions))
                grant = install._grant_for_release(parsed, None)
                self.assertEqual(grant.permissions, parsed.permissions)
                self.assertEqual(install._parse_grant(install._grant_json(grant, {})), grant)

    def test_vnext_still_refuses_each_v1_only_permission(self):
        for permission in V1_ONLY:
            with self.subTest(permission=permission):
                raw = _manifest(PLUGIN_SOURCE, PLUGIN_ID, developer_key="11" * 32,
                                permissions=(permission,))
                with self.assertRaises(Refused) as caught:
                    manifest.parse_manifest(raw)
                self.assertEqual(caught.exception.code, "manifest_unknown_permission")
                with self.assertRaises(install.InstallRefused) as installer:
                    install._parsed_manifest(raw)
                self.assertEqual(installer.exception.code, "manifest_unknown_permission")


@unittest.skipUnless(LINUX, LINUX_ONLY)
class V1InstallLifecycleTests(ProfileCase):
    def setUp(self):
        super().setUp()
        # parents=True does not apply mode to intermediate directories under umask 002.
        self.config.parent.mkdir(mode=0o700)

    def _lifecycle(self, permissions):
        self.write_registry(manifest=_v1(permissions))
        self.assertEqual(self.codes_of(self.registry), [])
        result = self.install(write_grant=True)
        self.assertEqual(result["requested_permissions"], list(permissions))
        live = self.config / "plugins"
        parsed = install._parse_install((live / "install.json").read_bytes())
        self.assertEqual(parsed["grants"][PLUGIN_ID].permissions, permissions)
        self.assertEqual(plugins.read_install(live)["grants"], parsed["grants"])
        self.assertEqual([row["plugin_id"] for row in self.listed()["plugins"]], [PLUGIN_ID])
        self.remove()
        self.assertEqual(self.listed()["plugins"], [])
        self.assertEqual(plugins.read_install(live)["grants"], {})

    def test_surface_install_list_remove(self):
        self._lifecycle(("surface",))

    def test_all_five_v1_only_permissions_install_list_remove(self):
        self._lifecycle(V1_ONLY)

    def test_existing_daemon_valid_profile_can_be_listed(self):
        self.config.mkdir(mode=0o700)
        live = self.config / "plugins"
        live.mkdir(mode=0o700)
        plugin = live / PLUGIN_ID
        plugin.mkdir(mode=0o700)
        (plugin / "manifest.json").write_bytes(_v1(V1_ONLY))
        (plugin / "plugin.py").write_bytes(PLUGIN_SOURCE)
        (live / "install.json").write_bytes(_profile(V1_ONLY))
        for path in (plugin / "manifest.json", plugin / "plugin.py", live / "install.json"):
            path.chmod(0o600)
        self.assertEqual(plugins.read_install(live)["grants"][PLUGIN_ID].permissions, V1_ONLY)
        self.assertEqual([row["plugin_id"] for row in self.listed()["plugins"]], [PLUGIN_ID])
        # Unmanaged hand-placed folders refuse with plugin_directory_untrusted, never install_unreadable.
        with self.assertRaises(install.InstallRefused) as caught:
            self.remove()
        self.assertEqual(caught.exception.code, "plugin_directory_untrusted")


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401


if __name__ == "__main__":
    unittest.main()
