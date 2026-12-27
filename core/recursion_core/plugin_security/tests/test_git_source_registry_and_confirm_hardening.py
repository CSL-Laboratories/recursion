"""Hardening contracts for git_source, runtime, confirm, and registry_list validation."""

from __future__ import annotations

import json
import unittest

from recursion_core.plugin_security import confirm, git_source, registry_list, runtime
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.install import InstallRefused


class _MemStore:
    def __init__(self, payload: bytes | None) -> None:
        self._payload = payload

    def read(self) -> bytes | None:
        return self._payload

    def write(self, data: bytes) -> None:
        self._payload = data


class GitSourceRegistryAddressHardeningTests(unittest.TestCase):
    def test_file_url_rejects_raw_control_bytes_and_non_absolute_hosts(self) -> None:
        bad_addresses = (
            "file://evil.com/repo",
            "file://localhost/tmp/repo",
            "file://",
            "/tmp/repo\r",
            "/tmp/repo\n",
            "/tmp/repo\x00",
        )
        for address in bad_addresses:
            with self.subTest(address=address):
                with self.assertRaises(git_source.SourceRefused) as caught:
                    git_source.registry_address(address)
                self.assertEqual(caught.exception.code, "registry_address_refused")

        # Percent-encoded control bytes decode to local paths refused by _require_local
        # as source_not_local (mapped by registry_source to registry_unreachable).
        encoded_controls = (
            "file:///tmp/repo%00evil",
            "file:///tmp/repo%0aevil",
            "file:///tmp/repo%0devil",
            "file:///tmp/repo%0Aevil",
            "file:///tmp/repo%0Devil",
        )
        for address in encoded_controls:
            with self.subTest(address=address):
                kind, decoded = git_source.registry_address(address)
                self.assertEqual(kind, "local")
                with self.assertRaises(git_source.SourceRefused) as caught:
                    git_source._require_local(decoded, git_source._REGISTRY_ABS)
                self.assertEqual(caught.exception.code, "source_not_local")

    def test_valid_percent_encoded_file_url_still_decodes(self) -> None:
        self.assertEqual(
            git_source.registry_address("file:///tmp/Plugin%20Registries/reg"),
            ("local", "/tmp/Plugin Registries/reg"),
        )


class RuntimeReportValidationTests(unittest.TestCase):
    def test_malformed_runtime_reports_raise_typed_refused(self) -> None:
        good = {
            "implementation": "cpython",
            "version": [3, 14, 10],
            "free_threaded_build": True,
            "gil_xoption": "0",
            "gil_enabled": False,
        }
        malformed = (
            {},
            "not-a-dict",
            123,
            [],
            {k: v for k, v in good.items() if k != "implementation"},
            {k: v for k, v in good.items() if k != "version"},
            {k: v for k, v in good.items() if k != "free_threaded_build"},
            {k: v for k, v in good.items() if k != "gil_xoption"},
            {k: v for k, v in good.items() if k != "gil_enabled"},
            {**good, "implementation": 1},
            {**good, "version": None},
            {**good, "version": [3]},
            {**good, "version": [3, "14"]},
            {**good, "version": [True, 14]},
            {**good, "free_threaded_build": 1},
            {**good, "gil_enabled": 0},
            {**good, "gil_xoption": 0},
        )
        for report in malformed:
            with self.subTest(report=report):
                with self.assertRaises(Refused) as caught:
                    runtime.require_production_runtime(report)  # type: ignore[arg-type]
                self.assertEqual(caught.exception.code, "core_internal_error")
                self.assertEqual(caught.exception.detail, "invalid runtime report")


class ConfirmEffectValidationTests(unittest.TestCase):
    def test_confirmation_effect_validates_handle_target_and_identifiers(self) -> None:
        with self.assertRaises(ValueError):
            confirm.confirmation_effect(
                "bogus",
                "api.example.com:443",
                plugin_id="demo.plugin",
                run_id="run-1",
                connection="conn-1",
            )
        for bad_target in ("", None, 42):
            with self.subTest(bad_target=bad_target):
                with self.assertRaises(TypeError):
                    confirm.confirmation_effect(
                        "network",
                        bad_target,  # type: ignore[arg-type]
                        plugin_id="demo.plugin",
                        run_id="run-1",
                        connection="conn-1",
                    )
        for field in ("plugin_id", "run_id", "connection"):
            kwargs = {"plugin_id": "demo.plugin", "run_id": "run-1", "connection": "conn-1"}
            kwargs[field] = ""
            with self.subTest(field=field):
                with self.assertRaises(TypeError):
                    confirm.confirmation_effect("network", "api.example.com:443", **kwargs)


class RegistryListHardeningTests(unittest.TestCase):
    def test_deeply_nested_json_refuses_as_registry_list_damaged(self) -> None:
        deep = b"[" * 200_000 + b"]" * 200_000
        with self.assertRaises(InstallRefused) as caught_shipped:
            registry_list.shipped_registries(deep)
        self.assertEqual(caught_shipped.exception.code, "registry_list_damaged")

        with self.assertRaises(InstallRefused) as caught_load:
            registry_list.load(_MemStore(deep), shipped=[])
        self.assertEqual(caught_load.exception.code, "registry_list_damaged")

    def test_non_list_registries_or_shipped_seen_or_bad_pin_keys_refuse_typed(self) -> None:
        payloads = (
            {"shape": 1, "registries": 123},
            {"shape": 1, "registries": None},
            {"shape": 1, "registries": {}},
            {"shape": 1, "registries": [], "shipped_seen": 123},
            {"shape": 1, "registries": [], "shipped_seen": None},
            {"shape": 1, "registries": [], "shipped_seen": "bad"},
            {"shape": 1, "registries": [], "pins": {"": "a" * 40}},
            {"shape": 1, "registries": [], "pins": {"BAD NAME": "a" * 40}},
        )
        for payload in payloads:
            with self.subTest(payload=payload):
                raw = json.dumps(payload).encode("utf-8")
                with self.assertRaises(InstallRefused) as caught:
                    registry_list.load(_MemStore(raw), shipped=[])
                self.assertEqual(caught.exception.code, "registry_list_damaged")


if __name__ == "__main__":
    unittest.main()
