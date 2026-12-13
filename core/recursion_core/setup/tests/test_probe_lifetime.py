"""Independent diagnostics and bounded startup waits."""

import io
import os
import sys
import unittest
from unittest.mock import Mock, patch

import recursion_core
from recursion_core.setup import doctor, up


class SetupBoundaries(unittest.TestCase):
    def test_root(self):
        seen = []

        def record():
            seen.append(doctor._injected_home()[0])
            return {"state": "ok", "detail": "sample"}

        def outer():
            record()
            doctor.run({"sample": record})
            return record()

        with patch.object(doctor, "_IDS", ("sample",)):
            doctor.run({"sample": outer}, root=os.path.abspath("."))
        self.assertEqual(seen, [True, False, True])

    def test_store(self):
        store = io.BytesIO()
        plugins = Mock()
        plugins.read_install.return_value = dict(
            trusted_keys=[], registry_labels={}, grants={}, reserved={})
        daemon = Mock(plugins=plugins)
        api = Mock(TrustStore=Mock(return_value=store), Refused=ValueError)
        api.PluginLoader.side_effect = RuntimeError("loader unavailable")
        with (
            patch.object(recursion_core, "daemon", daemon, create=True),
            patch.dict(sys.modules, {
                "recursion_core.daemon": daemon,
                "recursion_core.daemon.plugins": plugins,
                "recursion_core.plugin_security": api,
                "recursion_core.plugin_security.signing": api.signing,
            }),
            patch.object(doctor, "_folder_status", return_value=("ok", "data", "", None, ["one"])),
            patch.object(doctor, "_revocation", return_value=(None, "absent", "", None)),
            patch.object(doctor, "_denied", return_value=False),
            self.assertRaisesRegex(RuntimeError, "loader unavailable"),
        ):
            doctor._probe_plugins()
        with self.assertRaises(ValueError):
            store.tell()

    def test_version(self):
        error = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte")
        success = Mock(returncode=0, stdout="2.0", stderr="")

        def engines():
            return [doctor._version(name, name) for name in ("first", "second")]

        with (
            patch.object(doctor, "tempfile"),
            patch.object(doctor, "shutil"),
            patch.object(doctor.os, "chmod"),
            patch.object(doctor.subprocess, "run", side_effect=[error, success]),
        ):
            rows = doctor._invoke("engine.binary", {"engine.binary": engines})
        self.assertEqual([(r["subject"], r["state"]) for r in rows],
                         [("first", "unknown"), ("second", "ok")])

    def test_deadline(self):
        with (
            patch.object(up, "time") as clock,
            patch("socket.AF_UNIX", 1, create=True),
            patch("socket.socket") as factory,
        ):
            clock.monotonic.side_effect = [0.0, 0.0, 0.03]
            self.assertFalse(up.wait_for_socket("service", 0.01))
            factory.return_value.settimeout.assert_called_once_with(0.01)
            factory.reset_mock()
            factory.return_value.connect.side_effect = ConnectionRefusedError
            clock.monotonic.side_effect = [0.0, 0.0, 0.001, 0.02]
            self.assertFalse(up.wait_for_socket("service", 0.01))
            factory.assert_called_once()
            factory.return_value.connect.side_effect = None
            clock.monotonic.side_effect = [0.0, 0.0, 0.005]
            self.assertTrue(up.wait_for_socket("service", 0.01))
            factory.reset_mock()
            for bound in (0, -1, float("nan"), float("inf")):
                self.assertFalse(up.wait_for_socket("service", bound))
            factory.assert_not_called()
