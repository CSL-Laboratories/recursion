"""Ordering, snapshot ownership and cleanup across the cross-OS plugin load paths."""

import json
import os
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core import plugin_security as security
from recursion_core.daemon import _crossos_plugins as plugins
from recursion_core.daemon import _local_endpoint_win32 as win


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(plugins, "_INSTALL_CACHE", {}))
        self.digest = "1" * 64
        self.grant = {"plugin_id": "alpha", "artifact_sha256": self.digest, "permissions": ["read", "run"]}

    def test_cache_hits_skip_decoding_and_isolate_all_mutable_maps(self):
        raw = json.dumps({"grants": [self.grant], "trusted_keys": {"dev": "key"},
                          "registry_labels": {self.digest: "verified"}}).encode()
        first = plugins._parse_install_bytes(raw, "install")
        for name in ("grants", "trusted_keys", "registry_labels"):
            first[name].clear()
        with mock.patch.object(plugins.json, "loads", side_effect=AssertionError("decoded again")):
            second = plugins._parse_install_bytes(raw, "install")
            for name in ("grants", "trusted_keys", "registry_labels"):
                second[name].clear()
            third = plugins._parse_install_bytes(raw, "install")
        self.assertEqual(third["trusted_keys"], {"dev": "key"})
        self.assertEqual(third["registry_labels"], {self.digest: "verified"})
        self.assertEqual(third["grants"]["alpha"].permissions, ("read", "run"))

    def test_invalid_grant_precedence_and_unhashable_permissions(self):
        bad = dict(self.grant, signer_key_id="bad", developer_key_id="bad")
        for grants, detail in [
            ([dict(bad, extra=0)], "grant fields"),
            ([dict(bad, permissions=[{}])], "grant value"),
            ([dict(bad, permissions=[["read"]])], "grant value"),
            ([dict(bad, order_after_revocation_generation=True)], "grant value"),
            ([self.grant, bad], "grant value"),
            ([bad], "the grant for 'alpha' in cfg/install.json has a signer_key_id"),
        ]:
            raw = json.dumps({"grants": grants, "reserved": False}).encode()
            with self.subTest(grants=grants), self.assertRaises(security.Refused) as refused:
                plugins._parse_install_bytes(raw, "cfg/install.json")
            self.assertEqual(refused.exception.code, "plugin_install_config_invalid")
            self.assertTrue(refused.exception.detail.startswith(detail), refused.exception.detail)
        self.assertEqual(plugins._INSTALL_CACHE, {})


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.opened, self.read, self.listed, self.closed = [], [], [], []
        self.real = SimpleNamespace(release_handle=self.closed.append)
        self.enterContext(mock.patch.object(win, "win32_open_verified_subdir", self.open_directory))
        self.enterContext(mock.patch.object(win, "win32_list_verified_dir", self.list_directory))
        self.enterContext(mock.patch.object(plugins, "_win32_read_plugin_file", self.read_file))

    def open_directory(self, real, parent, name, sid, owners, *, verified_volume_serial, list_dir):
        self.assertEqual((real, sid, owners, verified_volume_serial, list_dir), (self.real, "sid", {"sid"}, 7, True))
        self.opened.append((parent, name))
        if name == "busy":
            raise OSError("busy")
        return parent + "/" + name

    def list_directory(self, handle, *, fallback_path):
        self.listed.append((handle, fallback_path))
        return [("leaf", False, False)]

    def read_file(self, real, handle, name, sid, owners, limit, *, label, vol_serial):
        self.read.append((handle, name, label, vol_serial))
        return name.encode()

    def snapshot(self, paths):
        manifest = SimpleNamespace(files=[(name, "") for name in paths])
        return plugins._win32_verify_and_read_package_files(
            self.real, "root", "pkg", "demo", manifest, "sid", frozenset({"sid"}), vol_serial=7)

    def test_interleaved_siblings_reuse_only_verified_ancestors(self):
        paths = ["a/b/one", "plugin.py", "a/c/two", "a/b/three", "a/four"]
        entry, snapshot = self.snapshot(paths)
        self.assertEqual(entry, b"plugin.py")
        self.assertEqual(list(snapshot.files_bytes), paths)
        self.assertEqual(self.opened, [("root", "a"), ("root/a", "b"), ("root/a", "c")])
        self.assertEqual(self.read, [
            ("root/a/b", "one", "demo/a/b/one", 7), ("root", "plugin.py", "demo/plugin.py", 7),
            ("root/a/c", "two", "demo/a/c/two", 7), ("root/a/b", "three", "demo/a/b/three", 7),
            ("root/a", "four", "demo/a/four", 7),
        ])
        self.assertEqual(list(snapshot.dir_entries), ["", "a", "a/b", "a/c"])
        self.assertEqual(self.listed, [("root", "pkg"), ("root/a", os.path.join("pkg", "a")),
                                       ("root/a/b", os.path.join("pkg", "a", "b")),
                                       ("root/a/c", os.path.join("pkg", "a", "c"))])
        self.assertEqual(self.closed, ["root/a/c", "root/a/b", "root/a"])

    def test_refusal_closes_open_prefixes_before_any_listing(self):
        with self.assertRaises(security.Refused) as refused:
            self.snapshot(["a/b/one", "a/busy/two", "plugin.py"])
        self.assertEqual((refused.exception.code, refused.exception.detail),
                         ("plugin_directory_untrusted", "demo/a/busy: busy"))
        self.assertEqual(self.read, [("root/a/b", "one", "demo/a/b/one", 7)])
        self.assertEqual(self.listed, [])
        self.assertEqual(self.closed, ["root/a/b", "root/a"])


class LoadTests(unittest.TestCase):
    def test_first_directory_error_wins_even_if_workers_finish_first(self):
        events = []
        real = SimpleNamespace(release_handle=events.append)
        probe = SimpleNamespace(gil_enabled=lambda: False)
        trust = SimpleNamespace(close=lambda: events.append("trust"))
        entries = [("a", True, False), ("skip", False, False), ("b", False, True), ("c", True, False)]

        def submit(fn, args, results, errors, index, done, *, accepted):
            accepted[index] = True
            events.append(args[2])
            errors[index] = security.Refused("plugin_directory_untrusted", args[2])
            done.release()

        def prepare(_real, _root, name, *_args):
            events.append(name)
            if refuse_first:
                raise security.Refused("plugin_file_missing", name)
            return b"", "", b"", None, None

        self.enterContext(mock.patch.object(win, "win32_open_verified_directory",
                                            return_value=(real, "root", "sid", frozenset(), 7)))
        self.enterContext(mock.patch.object(win, "win32_list_verified_dir", return_value=entries))
        self.enterContext(mock.patch.object(plugins, "_win32_read_plugin_file", return_value=None))
        self.enterContext(mock.patch.object(plugins, "_win32_prepare_one_plugin", prepare))
        self.enterContext(mock.patch.object(plugins, "_get_win32_pool", return_value=SimpleNamespace(submit=submit)))
        self.enterContext(mock.patch.object(plugins, "harden_crossos_revocation_sidecars"))
        self.enterContext(mock.patch.object(security, "TrustStore", return_value=trust))
        loader = self.enterContext(mock.patch.object(security, "PluginLoader")).return_value
        for refuse_first, expected in [(True, ("plugin_file_missing", "a")), (False, ("plugin_directory_untrusted", "b"))]:
            events.clear()
            with self.subTest(first=refuse_first), self.assertRaises(security.Refused) as refused:
                plugins._load_plugins_win32("plugins", object(), probe)
            self.assertEqual((refused.exception.code, refused.exception.detail), expected)
            self.assertEqual(events, ["b", "c", "a", "trust", "root"])
            loader.load.assert_not_called()

    def test_registry_failure_closes_trust_after_publishing_ordered_records(self):
        trust, registry = mock.Mock(), mock.Mock()
        probe = SimpleNamespace(gil_enabled=lambda: False)
        loaded = {name: SimpleNamespace(plugin_id=name, permissions=("read",), findings=({"code": "ok"},),
                                        trust="signed", signer_key_id=None, registry_label="verified", artifact_sha256="abc")
                  for name in ("z", "a")}
        registry.set_security.side_effect = RuntimeError("registry unavailable")
        with (mock.patch.object(plugins, "is_native_win32", return_value=True),
              mock.patch.object(security.signing, "backend_available", return_value=True),
              mock.patch.object(plugins, "_load_plugins_win32", return_value=(None, loaded, trust)),
              self.assertRaisesRegex(RuntimeError, "registry unavailable")):
            plugins.load_crossos_signed_plugins("cfg", registry=registry, gil_probe=probe)
        host = registry.bind_plugin_host.call_args.args[0]
        self.assertEqual([r["plugin_id"] for r in host.records], ["z", "a"])
        loaded["z"].findings[0].clear()
        self.assertEqual(host.status("z")["plugin"]["findings"], [{"code": "ok"}])
        self.assertEqual(host.status("a")["plugin"]["permissions"], ["read"])
        trust.close.assert_called_once_with()
