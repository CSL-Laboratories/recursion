"""``recursiond doctor --json`` reports each installed plugin and does not run it.

A profile with one signed and one unsigned fixture plugin. Before this draft the report
lists no plugin. After it, both are listed with trust and a registry label when the
signature backend can classify them. With the plugin config folder made group-writable,
every plugin is reported refused. The revocation store is reported on its own: a store
that is gone after its folder exists refuses every plugin. No plugin code runs.
"""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import io
import json
import os
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import _entrypoints as entry
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.plugin_security.signing import backend_available
from recursion_core.setup.tests.test_doctor import _WINDOWS_HOST, _validate


# On a real Windows host the rest of these tests would read an accident, not the product: the
# doctor is Linux only (``recursiond doctor`` refuses platform_unsupported before it reaches the
# plugin checks; test_entrypoints asserts that refusal through entry.main), and the plugin config
# folder check reads POSIX mode bits, which Windows reports as 0o777 for every folder.
_LINUX_ONLY = ("the doctor is Linux only: recursiond doctor refuses platform_unsupported on this host before "
               "the plugin checks, and the plugin config folder check reads POSIX mode bits, which Windows "
               "reports as 0o777")


def _rows(report, check_id):
    return [row for row in report["checks"] if row["id"] == check_id]


def _doctor_json(env):
    """Run ``doctor --json`` with account probes bound to ``env["HOME"]``.

    The unit, linger and user-manager probes take that directory. A call that
    reads the password database, or that runs loginctl or systemctl, fails the test.

    On a non-Linux platform the command refuses before the doctor. The plugin
    checks still run, through ``doctor.run`` with the same root. The command's
    refusal is left as it is. The password-database tripwire is installed only
    when ``pwd`` can be imported: a host that has hidden it cannot be asked to
    import it.
    """
    import subprocess
    import sys

    import recursion_core.daemon as daemon_module
    import recursion_core.setup.doctor as doctor

    root = env["HOME"]
    real_run = doctor.run
    real_subprocess_run = subprocess.run

    def run_at_root(probes=None):
        return real_run(probes, root=root)

    def refuse_pwd(*_args, **_kwargs):
        raise AssertionError("pwd.getpwuid was called")

    def guard_subprocess(*args, **kwargs):
        command = args[0] if args else kwargs.get("args", ())
        if isinstance(command, (list, tuple)) and command:
            name = os.path.basename(str(command[0]))
            if name in ("loginctl", "systemctl"):
                raise AssertionError(f"{name} was called")
        return real_subprocess_run(*args, **kwargs)

    def refuse_linger(*_args, **_kwargs):
        raise AssertionError("loginctl linger probe was called")

    try:
        import pwd as pwd_module
    except ImportError:
        pwd_module = None

    out, err = io.StringIO(), io.StringIO()
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.dict(os.environ, env, clear=False))
        stack.enter_context(mock.patch.object(tempfile, "tempdir", env["TMPDIR"]))
        stack.enter_context(mock.patch("subprocess.run", guard_subprocess))
        stack.enter_context(mock.patch.object(daemon_module, "check_operator_linger", refuse_linger))
        if pwd_module is not None:
            stack.enter_context(mock.patch.object(pwd_module, "getpwuid", refuse_pwd))
        if sys.platform.startswith("linux"):
            stack.enter_context(mock.patch.object(doctor, "run", run_at_root))
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = entry.main(["doctor", "--json"])
            text = out.getvalue()
            report = json.loads(text)
            if text != json.dumps(report, sort_keys=True) + "\n":
                raise AssertionError("doctor --json did not print one object")
            if err.getvalue() != "":
                raise AssertionError(err.getvalue())
            if code == 2:
                raise AssertionError("doctor is still an unknown command")
        else:
            report = real_run(None, root=root)
    try:
        _validate(report)
    except Exception as exc:
        cause = exc.__cause__
        # A pretended win32 platform makes this host's ssl call enum_certificates,
        # which was not imported. jsonschema then cannot open the local schema.
        # The plain report rules already ran. Linux keeps the full schema check.
        if not (
            not sys.platform.startswith("linux")
            and type(exc).__name__ == "_RefResolutionError"
            and isinstance(cause, NameError)
            and "enum_certificates" in str(cause)
        ):
            raise
    return report


def _mkdir(path, mode=0o700):
    os.mkdir(path, mode)
    os.chmod(path, mode)


class PluginDoctorTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="plugin-doctor-", ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.tmp = folder.name
        os.chmod(self.tmp, 0o700)
        self.home = os.path.join(self.tmp, "home")
        self.config_home = os.path.join(self.home, ".config")
        self.state_home = os.path.join(self.home, ".local", "state")
        self.runtime = os.path.join(self.tmp, "runtime")
        self.empty_path = os.path.join(self.tmp, "bin")
        self.scratch = os.path.join(self.tmp, "tmp")
        for path in (self.home, self.config_home, self.state_home, self.runtime, self.empty_path, self.scratch):
            if path == self.state_home:
                _mkdir(os.path.join(self.home, ".local"))
            _mkdir(path)
        self.marker = os.path.join(self.tmp, "plugin-code-ran")
        self.source = ("open(%r, 'w').close()\nVALUE = 1\n" % self.marker).encode()

    def env(self):
        return {
            "HOME": self.home,
            "XDG_CONFIG_HOME": self.config_home,
            "XDG_STATE_HOME": self.state_home,
            "XDG_RUNTIME_DIR": self.runtime,
            "PATH": self.empty_path,
            "TMPDIR": self.scratch,
        }

    def profile(self, *, signed_key):
        """One signed and one unsigned plugin under ``$XDG_CONFIG_HOME/recursion/plugins``."""

        config = os.path.join(self.config_home, "recursion")
        trusted = {}
        grants = [fx.grant_for(self.source, plugin_id="fixture.unsigned", permissions=("read",))]
        if signed_key is not None:
            trusted["dev"] = signed_key.public
            grants.insert(0, fx.grant_for(
                self.source, key=signed_key, plugin_id="fixture.signed", permissions=("read",)))
        plugins = fx.write_install(config, trusted=trusted, grants=grants)
        if signed_key is not None:
            fx.write_plugin(plugins / "fixture.signed", self.source, key=signed_key,
                            plugin_id="fixture.signed", permissions=("read",))
        else:
            fx.write_plugin(plugins / "fixture.signed", self.source, plugin_id="fixture.signed",
                            permissions=("read",), signature="ab" * 64)
        fx.write_plugin(plugins / "fixture.unsigned", self.source, plugin_id="fixture.unsigned",
                        permissions=("read",))
        self.plugins = plugins
        self.install_bytes = (plugins / "install.json").read_bytes()
        return plugins

    def test_doctor_json_lists_each_plugin_and_an_untrusted_folder_refuses_every_plugin(self):
        key = None
        if backend_available():
            from recursion_core.plugin_security.tests.support import Key

            key = Key()
        plugins = self.profile(signed_key=key)
        report = _doctor_json(self.env())
        if hasattr(os, "geteuid"):
            listed = _rows(report, "plugin.installed")
            self.assertEqual(sorted(row["subject"] for row in listed), ["fixture.signed", "fixture.unsigned"])
            by_subject = {row["subject"]: row for row in listed}
            if key is not None:
                signed, unsigned = by_subject["fixture.signed"], by_subject["fixture.unsigned"]
                self.assertEqual(signed["state"], "ok")
                self.assertIn("version 1.0.0", signed["detail"])
                self.assertIn("trust signed", signed["detail"])
                self.assertIn("key_id ed25519:", signed["detail"])
                self.assertIn("label unlisted", signed["detail"])
                self.assertIn("signature_valid_trusted_key", signed["detail"])
                self.assertIn("registry_label", signed["detail"])
                self.assertEqual(unsigned["state"], "warn")
                self.assertIn("trust unsigned", unsigned["detail"])
                self.assertIn("key_id none", unsigned["detail"])
                self.assertIn("label unlisted", unsigned["detail"])
                self.assertIn("signer_not_on_trusted_list", unsigned["detail"])
            else:
                for row in listed:
                    self.assertEqual(row["state"], "fail")
                    self.assertIn("refused", row["detail"])
                    self.assertIn("plugin_verification_unavailable", row["detail"])
        else:
            # Owner checks call os.geteuid. This host has none, so the doctor
            # must not classify a plugin as trust signed. The mode-bit refusal
            # below still runs: that check does not need geteuid.
            self.assertNotIn("trust signed", json.dumps(report))
        folder = _rows(report, "plugin.config")
        self.assertEqual(len(folder), 1)
        if _WINDOWS_HOST:
            self.skipTest(_LINUX_ONLY)
        self.assertEqual(folder[0]["state"], "ok")
        self.assertFalse(os.path.exists(self.marker), "plugin code ran")
        self.assertEqual((plugins / "install.json").read_bytes(), self.install_bytes)

        os.chmod(plugins, 0o770)
        self.addCleanup(os.chmod, plugins, 0o700)
        refused = _doctor_json(self.env())
        again = _rows(refused, "plugin.installed")
        self.assertEqual(sorted(row["subject"] for row in again), ["fixture.signed", "fixture.unsigned"])
        for row in again:
            self.assertEqual(row["state"], "fail")
            self.assertIn("refused", row["detail"])
            self.assertIn("plugin_directory_untrusted", row["detail"])
        self.assertEqual(_rows(refused, "plugin.config")[0]["state"], "fail")
        self.assertIn("plugin_directory_untrusted", _rows(refused, "plugin.config")[0]["detail"])
        self.assertFalse(os.path.exists(self.marker), "plugin code ran after the folder was group-writable")
        self.assertEqual((plugins / "install.json").read_bytes(), self.install_bytes)
        for name in ("fixture.signed", "fixture.unsigned"):
            self.assertIn(b"plugin-code-ran", (plugins / name / "plugin.py").read_bytes())

    def test_revocation_store_is_reported_and_a_missing_store_refuses_every_plugin(self):
        report = _doctor_json(self.env())
        self.assertEqual(_rows(report, "plugin.revocation")[0]["state"], "unknown")
        self.assertEqual(_rows(report, "plugin.installed"), [])

        store_dir = os.path.join(self.state_home, "recursion", "plugin-security")
        _mkdir(os.path.join(self.state_home, "recursion"))
        _mkdir(store_dir)
        store = os.path.join(store_dir, "revoked.sqlite3")
        from recursion_core.plugin_security import stores

        try:
            stores.create_revocation_store(store)
        except AttributeError as exc:
            # The publish step opens the folder with os.O_DIRECTORY. A host
            # without that flag raises here, after the store file is linked.
            # The doctor still reads that file. A host that has the flag is
            # not excused.
            self.assertFalse(hasattr(os, "O_DIRECTORY"))
            self.assertIn("O_DIRECTORY", str(exc))
            self.assertTrue(os.path.isfile(store))
        present = _doctor_json(self.env())
        self.assertEqual(_rows(present, "plugin.revocation")[0]["state"], "ok")
        self.assertEqual(_rows(present, "plugin.installed"), [])

        os.unlink(store)
        # A normal create then close leaves no side file (measured: the directory
        # is empty after the main file is removed). The lost-file signal is a
        # leftover side file of revoked.sqlite3 itself, the same suffixes
        # stores.py already checks. The breaker file is not that signal.
        side = store + "-journal"
        fd = os.open(side, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        config = os.path.join(self.config_home, "recursion")
        plugins = fx.write_install(config, grants=[])
        for name in ("fixture.signed", "fixture.unsigned"):
            directory = plugins / name
            directory.mkdir(mode=0o700)
            os.chmod(directory, 0o700)
            artifact = directory / "plugin.py"
            artifact.write_bytes(self.source)
            os.chmod(artifact, 0o600)
        gone = _doctor_json(self.env())
        revocation = _rows(gone, "plugin.revocation")[0]
        self.assertEqual(revocation["state"], "fail")
        self.assertIn("revocation_store_missing", revocation["detail"])
        listed = _rows(gone, "plugin.installed")
        self.assertEqual(sorted(row["subject"] for row in listed), ["fixture.signed", "fixture.unsigned"])
        if _WINDOWS_HOST:
            self.skipTest(_LINUX_ONLY)
        for row in listed:
            self.assertEqual(row["state"], "fail")
            self.assertIn("refused", row["detail"])
            self.assertIn("revocation_store_missing", row["detail"])
        self.assertFalse(os.path.exists(self.marker), "plugin code ran without a revocation store")
        mode = stat.S_IMODE(os.lstat(plugins).st_mode)
        self.assertFalse(mode & stat.S_IWGRP)
        self.assertFalse(os.path.lexists(store))
        self.assertTrue(os.path.lexists(side))

    def signed_plugin(self):
        """One signed plugin under the temp config root. No plugin code is the source."""

        key = None
        if backend_available():
            from recursion_core.plugin_security.tests.support import Key

            key = Key()
        config = os.path.join(self.config_home, "recursion")
        trusted = {}
        grants = []
        if key is not None:
            trusted["dev"] = key.public
            grants.append(fx.grant_for(
                self.source, key=key, plugin_id="fixture.signed", permissions=("read",)))
        else:
            grants.append(fx.grant_for(self.source, plugin_id="fixture.signed", permissions=("read",)))
        plugins = fx.write_install(config, trusted=trusted, grants=grants)
        if key is not None:
            fx.write_plugin(plugins / "fixture.signed", self.source, key=key,
                            plugin_id="fixture.signed", permissions=("read",))
        else:
            fx.write_plugin(plugins / "fixture.signed", self.source, plugin_id="fixture.signed",
                            permissions=("read",), signature="ab" * 64)
        return plugins

    def legacy_store(self, mode=0o600):
        """A v0 revocation store: magic set, ``revoked(key_id)`` only, journal mode DELETE."""

        parent = os.path.join(self.state_home, "recursion")
        _mkdir(parent)
        store_dir = os.path.join(parent, "plugin-security")
        _mkdir(store_dir)
        path = os.path.join(store_dir, "revoked.sqlite3")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        db = sqlite3.connect(path, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
            db.execute("CREATE TABLE revoked (key_id TEXT PRIMARY KEY)")
            db.execute("INSERT INTO meta VALUES ('magic', 'csl-revocation-store/v0')")
        finally:
            db.close()
        os.chmod(path, mode)
        return store_dir, path

    def store_facts(self, store_dir, path):
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            digest.update(handle.read())
        uri = Path(path).as_uri() + "?mode=rw"
        db = sqlite3.connect(uri, uri=True, isolation_level=None)
        try:
            db.execute("PRAGMA query_only=ON")
            columns = [row[1] for row in db.execute("PRAGMA table_info(revoked)")]
        finally:
            db.close()
        return digest.hexdigest(), columns, sorted(os.listdir(store_dir))

    def assert_legacy_unchanged(self, store_dir, path, before, mode):
        if _WINDOWS_HOST:
            # Windows keeps one read-only flag, not POSIX modes: os.chmod(0o600) reads back 0o666 and
            # os.chmod(0o400) reads back 0o444. Unchanged is that reading, before and after the run.
            mode = 0o666 if mode & stat.S_IWUSR else 0o444
        after = self.store_facts(store_dir, path)
        self.assertEqual(after, before)
        self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), mode)
        report = _doctor_json(self.env())
        again = self.store_facts(store_dir, path)
        self.assertEqual(again, before)
        self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), mode)
        found = [row for row in report["checks"] if "revocation_store_legacy" in row["detail"]]
        self.assertTrue(found, report["checks"])
        for row in found:
            self.assertNotIn("revocation_store_invalid", row["detail"])
        if _WINDOWS_HOST:
            self.skipTest(_LINUX_ONLY)
        for row in _rows(report, "plugin.installed"):
            self.assertNotIn("trust signed", row["detail"])
            self.assertIn("revocation_store_legacy", row["detail"])
        return report

    def test_legacy_revocation_store_is_reported_and_not_migrated(self):
        store_dir, path = self.legacy_store()
        before = self.store_facts(store_dir, path)
        self.signed_plugin()
        self.assert_legacy_unchanged(store_dir, path, before, 0o600)

    def test_mode_0400_legacy_store_is_reported_and_not_rewritten(self):
        store_dir, path = self.legacy_store(0o400)
        before = self.store_facts(store_dir, path)
        self.signed_plugin()
        self.assert_legacy_unchanged(store_dir, path, before, 0o400)

    def test_breaker_directory_without_a_revocation_file_is_not_lost(self):
        from recursion_core.daemon import PlatformUnsupported
        from recursion_core.daemon.breaker import open_breaker_store

        state = os.path.join(self.state_home, "recursion")
        try:
            stored, _created = open_breaker_store(state, clock=lambda: 0)
        except PlatformUnsupported as refusal:
            # The launcher refuses before any directory on a non-Linux host.
            # That refusal is the result. The directory assertions below stay
            # on a host where the launcher opens the store.
            text = str(refusal)
            self.assertIn("platform_unsupported", text)
            self.assertIn("Linux", text)
            return
        stored.close()
        store_dir = os.path.join(state, "plugin-security")
        self.assertTrue(os.path.isfile(os.path.join(store_dir, "breaker.sqlite3")))
        self.assertFalse(os.path.lexists(os.path.join(store_dir, "revoked.sqlite3")))
        names_before = sorted(os.listdir(store_dir))
        self.signed_plugin()
        report = _doctor_json(self.env())
        for row in report["checks"]:
            self.assertNotIn("revocation_store_missing", row["detail"])
        self.assertFalse(os.path.lexists(os.path.join(store_dir, "revoked.sqlite3")))
        self.assertEqual(sorted(os.listdir(store_dir)), names_before)
        revocation = _rows(report, "plugin.revocation")[0]
        self.assertEqual(revocation["state"], "unknown")

    def test_symlinked_store_directory_refuses_every_plugin(self):
        target = os.path.join(self.tmp, "other-store")
        _mkdir(target)
        parent = os.path.join(self.state_home, "recursion")
        _mkdir(parent)
        link = os.path.join(parent, "plugin-security")
        try:
            os.symlink(target, link)
        except OSError as exc:
            if getattr(exc, "winerror", None) != 1314:
                raise
            self.skipTest("creating a symlink needs a right a plain Windows user lacks "
                          "(the create-symbolic-link privilege or Developer Mode; WinError 1314)")
        self.signed_plugin()
        report = _doctor_json(self.env())
        revocation = _rows(report, "plugin.revocation")[0]
        self.assertEqual(revocation["state"], "fail")
        self.assertIn("revocation_store_untrusted", revocation["detail"])
        self.assertIn("plugin-security is a symlink", revocation["detail"])
        listed = _rows(report, "plugin.installed")
        self.assertEqual([row["subject"] for row in listed], ["fixture.signed"])
        for row in listed:
            self.assertNotIn("trust signed", row["detail"])
            self.assertEqual(row["state"], "fail")
        self.assertEqual(os.listdir(target), [])
        self.assertFalse(os.path.lexists(os.path.join(target, "revoked.sqlite3")))

    def test_a_vanished_revocation_file_is_not_replaced(self):
        from recursion_core.plugin_security.errors import Refused
        from recursion_core.plugin_security.manifest import TrustStore

        path = os.path.join(self.tmp, "revoked.sqlite3")
        kwargs = {"revocation_store": path}
        if "read_only" in inspect.signature(TrustStore.__init__).parameters:
            kwargs["read_only"] = True
        with mock.patch("recursion_core.plugin_security.manifest.os.path.isfile", return_value=True):
            with self.assertRaises(Refused):
                TrustStore({}, **kwargs)
        self.assertFalse(os.path.exists(path))



    def _v1_manifest(self, key, files, *, plugin_id="fixture.v1.multi", runtime="python-sandboxed/1"):
        from recursion_core.plugin_security import canonical

        return canonical({
            "schema": "csl-plugin-manifest/1",
            "plugin_id": plugin_id,
            "version": "1.0.0",
            "artifact_sha256": hashlib.sha256(self.source).hexdigest(),
            "dependency_lock_sha256": "0" * 64,
            "install_scripts": [],
            "developer_key": key.public,
            "permissions": ["read"],
            "network_destinations": [],
            "credential_refs": [],
            "runtime": runtime,
            "interface": "csl-plugin-api/1",
            "files": files,
        })

    def test_signed_v1_multifile_package_passes_and_detects_missing_tampered_or_unlisted_files(self):
        if _WINDOWS_HOST or not hasattr(os, "geteuid"):
            self.skipTest(_LINUX_ONLY)
        if not backend_available():
            self.skipTest("cryptography signing backend is unavailable")
        from recursion_core.plugin_security.tests.support import Key

        key = Key()
        helper_bytes = b"VALUE = 42\n"
        config = os.path.join(self.config_home, "recursion")
        multi_manifest = self._v1_manifest(
            key,
            {
                "plugin.py": hashlib.sha256(self.source).hexdigest(),
                "helper.py": hashlib.sha256(helper_bytes).hexdigest(),
            },
            plugin_id="fixture.v1.multi",
        )
        entry_only_manifest = self._v1_manifest(
            key,
            {"plugin.py": hashlib.sha256(self.source).hexdigest()},
            plugin_id="fixture.v1.entry",
        )
        grants = [
            fx.grant_for(self.source, key=key, plugin_id="fixture.v1.multi", permissions=("read",)),
            fx.grant_for(self.source, key=key, plugin_id="fixture.v1.entry", permissions=("read",)),
        ]
        plugins = fx.write_install(config, trusted={"dev": key.public}, grants=grants)
        multi_dir = plugins / "fixture.v1.multi"
        fx.write_plugin(multi_dir, self.source, key=key, manifest=multi_manifest)
        helper_path = multi_dir / "helper.py"
        helper_path.write_bytes(helper_bytes)
        os.chmod(helper_path, 0o600)

        entry_dir = plugins / "fixture.v1.entry"
        fx.write_plugin(entry_dir, self.source, key=key, manifest=entry_only_manifest)

        # (1) Complete signed multi-file package and clean entry-only package pass without refusal.
        report = _doctor_json(self.env())
        by_subject = {row["subject"]: row for row in _rows(report, "plugin.installed")}
        self.assertEqual(sorted(by_subject), ["fixture.v1.entry", "fixture.v1.multi"])
        for pid in ("fixture.v1.multi", "fixture.v1.entry"):
            row = by_subject[pid]
            self.assertNotEqual(row["state"], "fail", row)
            self.assertNotIn("refused:", row["detail"])
            self.assertNotIn("package_file_missing", row["detail"])
            self.assertIn("trust signed", row["detail"])
            self.assertIn("signature_valid_trusted_key", row["detail"])
            self.assertIsNone(row["fix"])
        self.assertFalse(os.path.exists(self.marker), "plugin code ran")

        # (2) Tampering a listed sibling file is caught as package_file_digest_mismatch.
        helper_path.write_bytes(b"VALUE = 999\n")
        os.chmod(helper_path, 0o600)
        tampered = _doctor_json(self.env())
        tampered_row = {row["subject"]: row for row in _rows(tampered, "plugin.installed")}["fixture.v1.multi"]
        self.assertEqual(tampered_row["state"], "fail", tampered_row)
        self.assertIn("refused: package_file_digest_mismatch", tampered_row["detail"])
        self.assertFalse(os.path.exists(self.marker), "plugin code ran")

        # (3) Removing a listed sibling file is caught as package_file_missing.
        os.unlink(helper_path)
        missing = _doctor_json(self.env())
        missing_row = {row["subject"]: row for row in _rows(missing, "plugin.installed")}["fixture.v1.multi"]
        self.assertEqual(missing_row["state"], "fail", missing_row)
        self.assertIn("refused: package_file_missing", missing_row["detail"])
        self.assertFalse(os.path.exists(self.marker), "plugin code ran")

        # (4) Adding an unlisted sibling file into an entry-only v1 package is caught as package_file_unlisted.
        rogue_path = entry_dir / "unlisted.py"
        rogue_path.write_bytes(b"X = 1\n")
        os.chmod(rogue_path, 0o600)
        unlisted = _doctor_json(self.env())
        unlisted_row = {row["subject"]: row for row in _rows(unlisted, "plugin.installed")}["fixture.v1.entry"]
        self.assertEqual(unlisted_row["state"], "fail", unlisted_row)
        self.assertIn("refused: package_file_unlisted", unlisted_row["detail"])
        self.assertFalse(os.path.exists(self.marker), "plugin code ran")

    def test_install_registry_labels_reported_in_json_and_text_output(self):
        if _WINDOWS_HOST or not hasattr(os, "geteuid"):
            self.skipTest(_LINUX_ONLY)
        if not backend_available():
            self.skipTest("cryptography signing backend is unavailable")
        import sys
        import recursion_core.setup.doctor as doctor
        from recursion_core.plugin_security.tests.support import Key

        key = Key()
        config = os.path.join(self.config_home, "recursion")
        plugins = Path(config) / "plugins"
        signed_manifest = fx.write_plugin(
            plugins / "fixture.verified", self.source, key=key,
            plugin_id="fixture.verified", permissions=("read",),
        )
        non_verified_manifest = fx.write_plugin(
            plugins / "fixture.nonverified", self.source,
            plugin_id="fixture.nonverified", permissions=("read",),
        )
        fx.write_plugin(
            plugins / "fixture.unlisted", self.source,
            plugin_id="fixture.unlisted", permissions=("read",),
        )
        grants = [
            fx.grant_for(self.source, key=key, plugin_id="fixture.verified", permissions=("read",)),
            fx.grant_for(self.source, plugin_id="fixture.nonverified", permissions=("read",)),
            fx.grant_for(self.source, plugin_id="fixture.unlisted", permissions=("read",)),
        ]
        registry_labels = {
            hashlib.sha256(signed_manifest).hexdigest(): "verified",
            hashlib.sha256(non_verified_manifest).hexdigest(): "non_verified",
        }
        fx.write_install(
            config,
            trusted={"dev": key.public},
            grants=grants,
            registry_labels=registry_labels,
        )

        report = _doctor_json(self.env())
        by_subject = {row["subject"]: row for row in _rows(report, "plugin.installed")}
        self.assertEqual(sorted(by_subject), ["fixture.nonverified", "fixture.unlisted", "fixture.verified"])
        self.assertEqual(by_subject["fixture.verified"]["state"], "ok")
        self.assertIn("label verified;", by_subject["fixture.verified"]["detail"])
        self.assertNotIn("label unlisted", by_subject["fixture.verified"]["detail"])
        self.assertIn("label non_verified;", by_subject["fixture.nonverified"]["detail"])
        self.assertNotIn("label unlisted", by_subject["fixture.nonverified"]["detail"])
        self.assertIn("label unlisted;", by_subject["fixture.unlisted"]["detail"])

        rendered = doctor.text(report)
        lines = {line.split(":", 1)[0]: line for line in rendered.splitlines() if line.startswith("plugin.installed ")}
        self.assertIn("label verified;", lines["plugin.installed (fixture.verified)"])
        self.assertNotIn("label unlisted", lines["plugin.installed (fixture.verified)"])
        self.assertIn("label non_verified;", lines["plugin.installed (fixture.nonverified)"])
        self.assertNotIn("label unlisted", lines["plugin.installed (fixture.nonverified)"])
        self.assertIn("label unlisted;", lines["plugin.installed (fixture.unlisted)"])

        if sys.platform.startswith("linux"):
            out, err = io.StringIO(), io.StringIO()
            real_run = doctor.run
            with mock.patch.dict(os.environ, self.env(), clear=False),                     mock.patch.object(tempfile, "tempdir", self.scratch),                     mock.patch.object(doctor, "run", lambda probes=None: real_run(probes, root=self.home)),                     contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                entry.main(["doctor"])
            self.assertEqual(err.getvalue(), "")
            cli_lines = {
                line.split(":", 1)[0]: line
                for line in out.getvalue().splitlines()
                if line.startswith("plugin.installed ")
            }
            self.assertIn("label verified;", cli_lines["plugin.installed (fixture.verified)"])
            self.assertIn("label non_verified;", cli_lines["plugin.installed (fixture.nonverified)"])
            self.assertIn("label unlisted;", cli_lines["plugin.installed (fixture.unlisted)"])
        self.assertFalse(os.path.exists(self.marker), "plugin code ran")

    def test_probe_plugins_passes_open_package_dir_fd_and_registry_label_and_closes_fd(self):
        if _WINDOWS_HOST or not hasattr(os, "geteuid"):
            self.skipTest(_LINUX_ONLY)
        import recursion_core.plugin_security as plugin_security
        import recursion_core.plugin_security.signing as signing_mod
        import recursion_core.setup.doctor as doctor

        config = os.path.join(self.config_home, "recursion")
        plugin_dir = Path(config) / "plugins" / "fixture.stub"
        manifest_bytes = fx.write_plugin(
            plugin_dir, self.source, plugin_id="fixture.stub", permissions=("read",),
        )
        expected_stat = os.stat(plugin_dir)
        fx.write_install(
            config,
            grants=[fx.grant_for(self.source, plugin_id="fixture.stub", permissions=("read",))],
            registry_labels={hashlib.sha256(manifest_bytes).hexdigest(): "verified"},
        )

        seen = []

        class RecordingLoader:
            def __init__(self, trust, grants, reserved, health):
                pass

            def doctor(self, manifest, signature, artifact, registry_label=None, *, package_dir=None):
                fd_stat = os.fstat(package_dir) if isinstance(package_dir, int) else None
                seen.append((registry_label, package_dir, fd_stat))
                label_text = registry_label if registry_label in ("verified", "non_verified") else "unlisted"
                return [
                    {"stage": "verify", "code": "manifest_ok", "severity": "info", "detail": "fixture.stub"},
                    {"stage": "verify", "code": "signer_not_on_trusted_list", "severity": "warn", "detail": "unsigned"},
                    {"stage": "verify", "code": "registry_label", "severity": "info",
                     "detail": f"{label_text} (a label, not a gate)"},
                ]

        with mock.patch.dict(os.environ, self.env(), clear=False),                 mock.patch.object(tempfile, "tempdir", self.scratch),                 mock.patch.object(signing_mod, "backend_available", return_value=True),                 mock.patch.object(plugin_security, "PluginLoader", RecordingLoader):
            rows = doctor._probe_plugins()

        self.assertEqual(len(seen), 1)
        got_label, got_fd, got_stat = seen[0]
        self.assertEqual(got_label, "verified")
        self.assertIsInstance(got_fd, int)
        self.assertIsNotNone(got_stat)
        self.assertEqual((got_stat.st_dev, got_stat.st_ino), (expected_stat.st_dev, expected_stat.st_ino))
        with self.assertRaises(OSError):
            os.fstat(got_fd)
        self.assertEqual(len(rows), 1)
        self.assertIn("label verified;", rows[0]["detail"])

    def test_wal_uncheckpointed_revocation_is_visible_and_live_store_is_unchanged(self):
        import shutil
        from recursion_core.plugin_security import TrustStore, stores

        staging = os.path.join(self.tmp, "wal-staging")
        _mkdir(staging)
        stage_db = os.path.join(staging, "revoked.sqlite3")
        try:
            stores.create_revocation_store(stage_db)
        except AttributeError as exc:
            self.assertFalse(hasattr(os, "O_DIRECTORY"))
            self.assertIn("O_DIRECTORY", str(exc))
            self.assertTrue(os.path.isfile(stage_db))

        from recursion_core.plugin_security.signing import key_id

        key = None
        if backend_available():
            from recursion_core.plugin_security.tests.support import Key

            key = Key()
            revoked_kid = key_id(key.public)
        else:
            revoked_kid = key_id("ab" * 32)

        writer = sqlite3.connect(stage_db, isolation_level=None)
        try:
            writer.execute("PRAGMA wal_autocheckpoint=0")
            writer.execute(
                "INSERT INTO revoked (key_id, generation) VALUES (?, ?)",
                (revoked_kid, 2),
            )
            self.assertTrue(os.path.isfile(stage_db + "-wal"))
            self.assertGreater(os.path.getsize(stage_db + "-wal"), 0)

            parent = os.path.join(self.state_home, "recursion")
            _mkdir(parent)
            store_dir = os.path.join(parent, "plugin-security")
            _mkdir(store_dir)
            live_db = os.path.join(store_dir, "revoked.sqlite3")
            for suffix in ("", "-wal", "-shm"):
                src = stage_db + suffix
                if os.path.exists(src):
                    shutil.copyfile(src, live_db + suffix)
                    os.chmod(live_db + suffix, 0o600)
        finally:
            writer.close()

        self.assertTrue(os.path.isfile(live_db + "-wal"))
        self.assertTrue(os.path.isfile(live_db + "-shm"))
        db_sha_before = hashlib.sha256(Path(live_db).read_bytes()).hexdigest()
        wal_bytes_before = Path(live_db + "-wal").read_bytes()
        self.assertGreater(len(wal_bytes_before), 0)
        names_before = sorted(os.listdir(store_dir))

        if key is not None:
            config = os.path.join(self.config_home, "recursion")
            grants = [fx.grant_for(self.source, key=key, plugin_id="fixture.revoked", permissions=("read",))]
            plugins = fx.write_install(config, trusted={"dev": key.public}, grants=grants)
            fx.write_plugin(
                plugins / "fixture.revoked", self.source, key=key,
                plugin_id="fixture.revoked", permissions=("read",),
            )

        trust = TrustStore({}, revocation_store=live_db, read_only=True)
        try:
            self.assertIn(revoked_kid, trust.revoked)
            self.assertEqual(trust.generation(revoked_kid), 2)
        finally:
            trust.close()

        report = _doctor_json(self.env())
        revocation = _rows(report, "plugin.revocation")[0]
        self.assertEqual(revocation["state"], "ok", revocation)
        if key is not None and os.name == "posix" and hasattr(os, "geteuid") and not _WINDOWS_HOST:
            installed = _rows(report, "plugin.installed")
            self.assertEqual(len(installed), 1, installed)
            self.assertIn("signer_key_revoked", installed[0]["detail"])
            self.assertIn("trust unsigned", installed[0]["detail"])

        self.assertEqual(hashlib.sha256(Path(live_db).read_bytes()).hexdigest(), db_sha_before)
        self.assertTrue(os.path.isfile(live_db + "-wal"))
        self.assertEqual(Path(live_db + "-wal").read_bytes(), wal_bytes_before)
        self.assertTrue(os.path.isfile(live_db + "-shm"))
        self.assertEqual(sorted(os.listdir(store_dir)), names_before)

    def test_clean_wal_revocation_store_creates_no_side_files_during_doctor(self):
        from recursion_core.plugin_security import Refused, TrustStore, stores

        parent = os.path.join(self.state_home, "recursion")
        _mkdir(parent)
        store_dir = os.path.join(parent, "plugin-security")
        _mkdir(store_dir)
        live_db = os.path.join(store_dir, "revoked.sqlite3")
        try:
            stores.create_revocation_store(live_db)
        except AttributeError as exc:
            self.assertFalse(hasattr(os, "O_DIRECTORY"))
            self.assertIn("O_DIRECTORY", str(exc))
            self.assertTrue(os.path.isfile(live_db))

        self.assertEqual(sorted(os.listdir(store_dir)), ["revoked.sqlite3"])
        db_sha_before = hashlib.sha256(Path(live_db).read_bytes()).hexdigest()

        trust = TrustStore({}, revocation_store=live_db, read_only=True)
        try:
            self.assertEqual(sorted(os.listdir(store_dir)), ["revoked.sqlite3"])
            from recursion_core.plugin_security.signing import key_id

            with self.assertRaises(Refused) as caught:
                trust.revoke(key_id("11" * 32))
            self.assertEqual(caught.exception.code, "revocation_not_durable")
        finally:
            trust.close()
        self.assertEqual(sorted(os.listdir(store_dir)), ["revoked.sqlite3"])

        read_only_dir = os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0 and not _WINDOWS_HOST
        if read_only_dir:
            os.chmod(store_dir, 0o500)
            self.addCleanup(os.chmod, store_dir, 0o700)
        try:
            report = _doctor_json(self.env())
        finally:
            if read_only_dir:
                os.chmod(store_dir, 0o700)

        revocation = _rows(report, "plugin.revocation")[0]
        self.assertEqual(revocation["state"], "ok", revocation)
        self.assertEqual(sorted(os.listdir(store_dir)), ["revoked.sqlite3"])
        self.assertEqual(hashlib.sha256(Path(live_db).read_bytes()).hexdigest(), db_sha_before)

    def test_corrupt_owner_only_revocation_store_fails_doctor_with_zero_plugins(self):
        parent = os.path.join(self.state_home, "recursion")
        _mkdir(parent)
        store_dir = os.path.join(parent, "plugin-security")
        _mkdir(store_dir)
        live_db = os.path.join(store_dir, "revoked.sqlite3")
        Path(live_db).write_bytes(b"not sqlite")
        os.chmod(live_db, 0o600)

        report = _doctor_json(self.env())
        self.assertEqual(_rows(report, "plugin.installed"), [])
        revocation = _rows(report, "plugin.revocation")[0]
        self.assertEqual(revocation["state"], "fail", revocation)
        self.assertIn("revocation_store_invalid", revocation["detail"])
        self.assertIsNotNone(revocation["fix"])
        self.assertEqual(Path(live_db).read_bytes(), b"not sqlite")

        # Also verify a SQLite database with invalid generation row fails doctor with zero plugins.
        os.unlink(live_db)
        db = sqlite3.connect(live_db, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
            db.execute("CREATE TABLE revoked (key_id TEXT PRIMARY KEY, generation INTEGER NOT NULL)")
            db.execute("INSERT INTO meta VALUES ('magic', 'csl-revocation-store/v0')")
            from recursion_core.plugin_security.signing import key_id

            db.execute("INSERT INTO revoked VALUES (?, 0)", (key_id("22" * 32),))
        finally:
            db.close()
        os.chmod(live_db, 0o600)

        bad_gen = _doctor_json(self.env())
        self.assertEqual(_rows(bad_gen, "plugin.installed"), [])
        revocation2 = _rows(bad_gen, "plugin.revocation")[0]
        self.assertEqual(revocation2["state"], "fail", revocation2)
        self.assertIn("revocation_store_invalid", revocation2["detail"])
        self.assertIsNotNone(revocation2["fix"])


    def _setup_live_wal_revocation(self, *, key_hex="cc" * 32, with_plugin=False):
        from recursion_core.plugin_security import stores
        from recursion_core.plugin_security.signing import key_id

        parent = os.path.join(self.state_home, "recursion")
        _mkdir(parent)
        store_dir = os.path.join(parent, "plugin-security")
        _mkdir(store_dir)
        live_db = os.path.join(store_dir, "revoked.sqlite3")
        try:
            stores.create_revocation_store(live_db)
        except AttributeError as exc:
            self.assertFalse(hasattr(os, "O_DIRECTORY"))
            self.assertIn("O_DIRECTORY", str(exc))
            self.assertTrue(os.path.isfile(live_db))

        key = None
        if with_plugin and backend_available():
            from recursion_core.plugin_security.tests.support import Key

            key = Key()
            revoked_kid = key_id(key.public)
            config = os.path.join(self.config_home, "recursion")
            grants = [fx.grant_for(self.source, key=key, plugin_id="fixture.revoked", permissions=("read",))]
            plugins = fx.write_install(config, trusted={"dev": key.public}, grants=grants)
            fx.write_plugin(
                plugins / "fixture.revoked",
                self.source,
                key=key,
                plugin_id="fixture.revoked",
                permissions=("read",),
            )
        else:
            revoked_kid = key_id(key_hex)

        writer = sqlite3.connect(live_db, isolation_level=None)
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute(
            "INSERT INTO revoked (key_id, generation) VALUES (?, ?)",
            (revoked_kid, 1),
        )
        self.assertTrue(os.path.isfile(live_db + "-wal"))
        self.assertGreater(os.path.getsize(live_db + "-wal"), 0)
        return store_dir, live_db, writer, revoked_kid, key

    def test_wal_checkpoint_truncate_during_readonly_snapshot_retries_and_preserves_revocation(self):
        from unittest import mock
        from recursion_core.plugin_security import TrustStore

        before_tmp = {n for n in os.listdir(tempfile.gettempdir()) if n.startswith("csl-ro-store-")}
        _store_dir, live_db, writer, revoked_kid, key = self._setup_live_wal_revocation(
            key_hex="aa" * 32, with_plugin=True,
        )
        try:
            real_copy = TrustStore._copy_regular_file
            triggered = [False]

            def checkpoint_after_main_copy(src, dst, *, missing_ok):
                res = real_copy(src, dst, missing_ok=missing_ok)
                if src == live_db and not triggered[0]:
                    triggered[0] = True
                    writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                return res

            with mock.patch.object(
                TrustStore, "_copy_regular_file", staticmethod(checkpoint_after_main_copy),
            ):
                trust = TrustStore({}, revocation_store=live_db, read_only=True)
                try:
                    self.assertTrue(triggered[0])
                    self.assertIn(revoked_kid, trust.revoked)
                    self.assertEqual(trust.generation(revoked_kid), 1)
                finally:
                    trust.close()

            # Trigger checkpoint again during doctor's own read-only snapshot.
            writer.execute(
                "INSERT OR REPLACE INTO revoked (key_id, generation) VALUES (?, ?)",
                (revoked_kid, 2),
            )
            self.assertGreater(os.path.getsize(live_db + "-wal"), 0)
            triggered_doc = [False]

            def checkpoint_for_doctor(src, dst, *, missing_ok):
                res = real_copy(src, dst, missing_ok=missing_ok)
                if src == live_db and not triggered_doc[0]:
                    triggered_doc[0] = True
                    writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                return res

            with mock.patch.object(
                TrustStore, "_copy_regular_file", staticmethod(checkpoint_for_doctor),
            ):
                report = _doctor_json(self.env())
            self.assertTrue(triggered_doc[0])
            revocation = _rows(report, "plugin.revocation")[0]
            self.assertEqual(revocation["state"], "ok", revocation)
            if key is not None and os.name == "posix" and hasattr(os, "geteuid") and not _WINDOWS_HOST:
                installed = _rows(report, "plugin.installed")
                self.assertEqual(len(installed), 1, installed)
                self.assertIn("signer_key_revoked", installed[0]["detail"])
                self.assertIn("trust unsigned", installed[0]["detail"])
                self.assertNotIn("trust signed", installed[0]["detail"])
        finally:
            writer.close()
        after_tmp = {n for n in os.listdir(tempfile.gettempdir()) if n.startswith("csl-ro-store-")}
        self.assertTrue(after_tmp <= before_tmp, after_tmp - before_tmp)

    def test_wal_writer_close_during_readonly_snapshot_retries_and_preserves_revocation(self):
        from unittest import mock
        from recursion_core.plugin_security import TrustStore

        before_tmp = {n for n in os.listdir(tempfile.gettempdir()) if n.startswith("csl-ro-store-")}
        _store_dir, live_db, writer, revoked_kid, key = self._setup_live_wal_revocation(
            key_hex="bb" * 32, with_plugin=True,
        )
        closed = [False]
        try:
            real_copy = TrustStore._copy_regular_file

            def close_after_main_copy(src, dst, *, missing_ok):
                res = real_copy(src, dst, missing_ok=missing_ok)
                if src == live_db and not closed[0]:
                    closed[0] = True
                    writer.close()
                return res

            with mock.patch.object(
                TrustStore, "_copy_regular_file", staticmethod(close_after_main_copy),
            ):
                trust = TrustStore({}, revocation_store=live_db, read_only=True)
                try:
                    self.assertTrue(closed[0])
                    self.assertIn(revoked_kid, trust.revoked)
                    self.assertEqual(trust.generation(revoked_kid), 1)
                finally:
                    trust.close()

            report = _doctor_json(self.env())
            revocation = _rows(report, "plugin.revocation")[0]
            self.assertEqual(revocation["state"], "ok", revocation)
            if key is not None and os.name == "posix" and hasattr(os, "geteuid") and not _WINDOWS_HOST:
                installed = _rows(report, "plugin.installed")
                self.assertEqual(len(installed), 1, installed)
                self.assertIn("signer_key_revoked", installed[0]["detail"])
                self.assertIn("trust unsigned", installed[0]["detail"])
                self.assertNotIn("trust signed", installed[0]["detail"])
        finally:
            if not closed[0]:
                writer.close()
        after_tmp = {n for n in os.listdir(tempfile.gettempdir()) if n.startswith("csl-ro-store-")}
        self.assertTrue(after_tmp <= before_tmp, after_tmp - before_tmp)

    def test_continuously_mutating_revocation_store_refuses_busy_fail_closed(self):
        from unittest import mock
        from recursion_core.plugin_security import Refused, TrustStore
        from recursion_core.plugin_security.signing import key_id

        before_tmp = {n for n in os.listdir(tempfile.gettempdir()) if n.startswith("csl-ro-store-")}
        _store_dir, live_db, writer, _revoked_kid, key = self._setup_live_wal_revocation(
            key_hex="dd" * 32, with_plugin=True,
        )
        try:
            real_copy = TrustStore._copy_regular_file
            counter = [0]

            def mutate_every_main_copy(src, dst, *, missing_ok):
                res = real_copy(src, dst, missing_ok=missing_ok)
                if src == live_db:
                    counter[0] += 1
                    extra_kid = key_id(f"{counter[0]:064x}")
                    writer.execute(
                        "INSERT OR REPLACE INTO revoked (key_id, generation) VALUES (?, ?)",
                        (extra_kid, counter[0]),
                    )
                    writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                return res

            with mock.patch.object(
                TrustStore, "_copy_regular_file", staticmethod(mutate_every_main_copy),
            ):
                with self.assertRaises(Refused) as caught:
                    TrustStore({}, revocation_store=live_db, read_only=True)
                self.assertEqual(caught.exception.code, "revocation_store_busy")

                report = _doctor_json(self.env())
            revocation = _rows(report, "plugin.revocation")[0]
            self.assertEqual(revocation["state"], "fail", revocation)
            self.assertIn("revocation_store_busy", revocation["detail"])
            self.assertIsNotNone(revocation["fix"])
            if key is not None and os.name == "posix" and hasattr(os, "geteuid") and not _WINDOWS_HOST:
                installed = _rows(report, "plugin.installed")
                self.assertEqual(len(installed), 1, installed)
                self.assertEqual(installed[0]["state"], "fail", installed)
                self.assertIn("refused: revocation_store_busy", installed[0]["detail"])
                self.assertNotIn("trust signed", installed[0]["detail"])
        finally:
            writer.close()

        # Even though -shm is not copied into the private temp snapshot, a symlink at -shm still refuses invalid.
        shm_path = live_db + "-shm"
        if os.path.lexists(shm_path):
            os.unlink(shm_path)
        decoy = os.path.join(self.tmp, "shm-decoy")
        Path(decoy).write_bytes(b"decoy")
        try:
            os.symlink(decoy, shm_path)
        except OSError as exc:
            if getattr(exc, "winerror", None) != 1314:
                raise
        else:
            try:
                with self.assertRaises(Refused) as caught_shm:
                    TrustStore({}, revocation_store=live_db, read_only=True)
                self.assertEqual(caught_shm.exception.code, "revocation_store_invalid")
            finally:
                if os.path.lexists(shm_path):
                    os.unlink(shm_path)

        after_tmp = {n for n in os.listdir(tempfile.gettempdir()) if n.startswith("csl-ro-store-")}
        self.assertTrue(after_tmp <= before_tmp, after_tmp - before_tmp)

    # A revocation store the doctor cannot inspect is not an empty one. Each case below
    # holds a real store with the signer revoked, or one the doctor cannot reach, and
    # the installed plugin must never come out classified against an empty revoked set.

    def revoked_store_at(self, state_home, revoked_kid):
        """A real revocation store under ``state_home`` with ``revoked_kid`` at generation 1."""

        from recursion_core.plugin_security import stores

        folder = state_home
        parts = []
        while not os.path.isdir(folder):
            parts.append(folder)
            folder = os.path.dirname(folder)
        for path in reversed(parts):
            _mkdir(path)
        parent = os.path.join(state_home, "recursion")
        _mkdir(parent)
        store_dir = os.path.join(parent, "plugin-security")
        _mkdir(store_dir)
        live_db = os.path.join(store_dir, "revoked.sqlite3")
        try:
            stores.create_revocation_store(live_db)
        except AttributeError as exc:
            self.assertFalse(hasattr(os, "O_DIRECTORY"))
            self.assertIn("O_DIRECTORY", str(exc))
            self.assertTrue(os.path.isfile(live_db))
        db = sqlite3.connect(live_db, isolation_level=None)
        try:
            db.execute("INSERT INTO revoked (key_id, generation) VALUES (?, 1)", (revoked_kid,))
        finally:
            db.close()
        return store_dir, live_db

    def revoked_profile(self):
        """``(revoked_kid, backend)``: one plugin whose signer, or grant key, is the revoked id.

        With the signature backend, a plugin signed by a trusted key. Without it, the same
        unsigned grant the loader classifies with no backend; the doctor run then patches
        ``backend_available`` so the trust step is reached on either build.
        """

        from recursion_core.plugin_security.signing import key_id

        config = os.path.join(self.config_home, "recursion")
        if backend_available():
            from recursion_core.plugin_security.tests.support import Key

            key = Key()
            grants = [fx.grant_for(self.source, key=key, plugin_id="fixture.revoked", permissions=("read",))]
            plugins = fx.write_install(config, trusted={"dev": key.public}, grants=grants)
            fx.write_plugin(plugins / "fixture.revoked", self.source, key=key,
                            plugin_id="fixture.revoked", permissions=("read",))
            return key_id(key.public), True
        grants = [fx.grant_for(self.source, plugin_id="fixture.revoked", permissions=("read",))]
        plugins = fx.write_install(config, grants=grants)
        fx.write_plugin(plugins / "fixture.revoked", self.source, plugin_id="fixture.revoked",
                        permissions=("read",))
        return key_id("ee" * 32), False

    def doctor_with_backend(self, env, backend):
        if backend:
            return _doctor_json(env)
        import recursion_core.plugin_security.signing as signing_mod

        with mock.patch.object(signing_mod, "backend_available", return_value=True):
            return _doctor_json(env)

    def assert_trust_unknown(self, report, why):
        installed = _rows(report, "plugin.installed")
        self.assertEqual([row["subject"] for row in installed], ["fixture.revoked"], installed)
        row = installed[0]
        self.assertEqual(row["state"], "unknown", row)
        self.assertIn("trust unknown", row["detail"])
        self.assertIn(why, row["detail"])
        self.assertNotIn("trust signed", row["detail"])
        self.assertNotIn("trust unsigned", row["detail"])
        self.assertNotIn("signature_valid_trusted_key", row["detail"])
        self.assertFalse(os.path.exists(self.marker), "plugin code ran")

    def test_denied_xdg_state_home_keeps_plugin_trust_unknown_without_opening_the_store(self):
        if _WINDOWS_HOST or not hasattr(os, "geteuid"):
            self.skipTest(_LINUX_ONLY)
        from recursion_core.setup import deny
        from recursion_core.setup.tests import test_doctor

        revoked_kid, backend = self.revoked_profile()
        denied_state = os.path.join(self.home, ".pi", "state")
        _store_dir, live_db = self.revoked_store_at(denied_state, revoked_kid)
        self.assertTrue(deny.is_denied(denied_state, self.home))
        self.assertTrue(deny.is_denied(live_db, self.home))
        env = dict(self.env(), XDG_STATE_HOME=denied_state)

        test_doctor._watch_opens()
        before = len(test_doctor._OPENED)
        report = self.doctor_with_backend(env, backend)
        opened = list(test_doctor._OPENED[before:])

        revocation = _rows(report, "plugin.revocation")[0]
        self.assertEqual(revocation["state"], "unknown", revocation)
        self.assertEqual(revocation["detail"], "the revocation store is not read")
        self.assert_trust_unknown(report, "the revocation store is not read")
        for raw in opened:
            if isinstance(raw, int):
                continue
            self.assertFalse(deny.is_denied(raw, self.home), raw)

        # Control: the same store read from an allowed place reports the signer revoked.
        allowed_state = os.path.join(self.tmp, "allowed-state")
        self.revoked_store_at(allowed_state, revoked_kid)
        control = self.doctor_with_backend(dict(self.env(), XDG_STATE_HOME=allowed_state), backend)
        self.assertEqual(_rows(control, "plugin.revocation")[0]["state"], "ok")
        shown = _rows(control, "plugin.installed")[0]
        self.assertNotIn("trust unknown", shown["detail"])
        self.assertNotIn("trust signed", shown["detail"])
        if backend:
            self.assertIn("signer_key_revoked", shown["detail"])

    def test_uninspectable_revocation_store_keeps_plugin_trust_unknown(self):
        if _WINDOWS_HOST or not hasattr(os, "geteuid"):
            self.skipTest(_LINUX_ONLY)
        from recursion_core.plugin_security import stores

        revoked_kid, backend = self.revoked_profile()
        store_dir, live_db = self.revoked_store_at(self.state_home, revoked_kid)
        parent = os.path.dirname(store_dir)

        with self.subTest("XDG_STATE_HOME is not an absolute path"):
            report = self.doctor_with_backend(dict(self.env(), XDG_STATE_HOME="relative/state"), backend)
            revocation = _rows(report, "plugin.revocation")[0]
            self.assertEqual(revocation["state"], "unknown", revocation)
            self.assertIn("not an absolute path", revocation["detail"])
            self.assert_trust_unknown(report, "not an absolute path")

        real_check = stores.check_store
        seen = []

        def check_store_raises_for_revocation(path, magic):
            if os.path.basename(path) == "revoked.sqlite3":
                seen.append(path)
                raise RuntimeError("boom")
            return real_check(path, magic)

        with self.subTest("an unexpected exception while checking the store"):
            # doctor imports check_store from this module at call time; the control below
            # proves the patched name is the one the revocation check called.
            with mock.patch.object(stores, "check_store", check_store_raises_for_revocation):
                report = self.doctor_with_backend(self.env(), backend)
            # Once for plugin.revocation and once for plugin.installed.
            self.assertEqual(seen, [live_db, live_db])
            revocation = _rows(report, "plugin.revocation")[0]
            self.assertEqual(revocation["state"], "unknown", revocation)
            self.assertIn("RuntimeError: boom", revocation["detail"])
            self.assert_trust_unknown(report, "RuntimeError: boom")

        if os.geteuid() != 0:
            for label, folder in (("an unsearchable plugin-security folder", store_dir),
                                  ("an unsearchable recursion folder", parent)):
                with self.subTest(label):
                    self.addCleanup(os.chmod, folder, 0o700)
                    os.chmod(folder, 0o000)
                    try:
                        report = self.doctor_with_backend(self.env(), backend)
                    finally:
                        os.chmod(folder, 0o700)
                    revocation = _rows(report, "plugin.revocation")[0]
                    self.assertEqual(revocation["state"], "unknown", revocation)
                    self.assertIn("PermissionError", revocation["detail"])
                    self.assertNotIn("not there yet", revocation["detail"])
                    self.assert_trust_unknown(report, "PermissionError")
            self.assertTrue(os.path.isfile(live_db))

        with self.subTest("plugin-security is a regular file"):
            moved = os.path.join(self.tmp, "moved-store")
            os.rename(store_dir, moved)
            with open(store_dir, "xb") as handle:
                handle.write(b"not a folder")
            report = self.doctor_with_backend(self.env(), backend)
            revocation = _rows(report, "plugin.revocation")[0]
            self.assertEqual(revocation["state"], "fail", revocation)
            self.assertIn("revocation_store_untrusted: plugin-security is not a folder", revocation["detail"])
            installed = _rows(report, "plugin.installed")
            self.assertEqual(len(installed), 1, installed)
            self.assertEqual(installed[0]["state"], "fail", installed)
            self.assertIn("refused: revocation_store_untrusted", installed[0]["detail"])
            self.assertNotIn("trust signed", installed[0]["detail"])
            self.assertFalse(os.path.exists(self.marker), "plugin code ran")

    def stub_plugin(self):
        config = os.path.join(self.config_home, "recursion")
        fx.write_plugin(Path(config) / "plugins" / "fixture.stub", self.source,
                        plugin_id="fixture.stub", permissions=("read",))
        fx.write_install(config, grants=[fx.grant_for(self.source, plugin_id="fixture.stub", permissions=("read",))])

    def probe_with_spy(self, env, *extra):
        """``(rows, calls)`` from ``doctor._probe_plugins`` with ``TrustStore`` and the loader stood in.

        No signature backend is needed: ``backend_available`` is patched, and the loader
        stand-in returns one unsigned finding.
        """

        import recursion_core.plugin_security as plugin_security
        import recursion_core.plugin_security.signing as signing_mod
        import recursion_core.setup.doctor as doctor

        calls = []

        class Trust:
            def close(self):
                pass

        def spy(*args, **kwargs):
            calls.append((args, kwargs))
            return Trust()

        class Loader:
            def __init__(self, *_args):
                pass

            def doctor(self, *_args, **_kwargs):
                return [{"stage": "verify", "code": "signer_not_on_trusted_list", "severity": "warn",
                         "detail": "unsigned"}]

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, env, clear=False))
            stack.enter_context(mock.patch.object(tempfile, "tempdir", self.scratch))
            stack.enter_context(mock.patch.object(signing_mod, "backend_available", return_value=True))
            stack.enter_context(mock.patch.object(plugin_security, "TrustStore", spy))
            stack.enter_context(mock.patch.object(plugin_security, "PluginLoader", Loader))
            for item in extra:
                stack.enter_context(item)
            rows = doctor._probe_plugins()
        return rows, calls

    def test_probe_plugins_never_builds_an_empty_revoked_set_for_an_uninspectable_store(self):
        if _WINDOWS_HOST or not hasattr(os, "geteuid"):
            self.skipTest(_LINUX_ONLY)
        from recursion_core.plugin_security import stores

        self.stub_plugin()

        # Control: a store that is confirmed not there yet is classified with no store.
        rows, calls = self.probe_with_spy(self.env())
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(calls[0][1], {"revocation_store": None, "read_only": True})
        self.assertEqual([row["state"] for row in rows], ["warn"], rows)

        denied_state = os.path.join(self.home, ".pi", "state")
        cases = [
            ("denied", dict(self.env(), XDG_STATE_HOME=denied_state), (), "the revocation store is not read"),
            ("relative", dict(self.env(), XDG_STATE_HOME="relative/state"), (), "not an absolute path"),
        ]
        store_dir, live_db = self.revoked_store_at(self.state_home, "ed25519:" + "0" * 32)
        real_check = stores.check_store

        def raises(path, magic):
            if os.path.basename(path) == "revoked.sqlite3":
                raise RuntimeError("boom")
            return real_check(path, magic)

        cases.append(("check_store raises", self.env(),
                      (mock.patch.object(stores, "check_store", raises),), "RuntimeError: boom"))
        for label, env, extra, why in cases:
            with self.subTest(label):
                rows, calls = self.probe_with_spy(env, *extra)
                self.assertEqual(calls, [], "TrustStore was built for an uninspectable store")
                self.assertEqual(len(rows), 1, rows)
                self.assertEqual(rows[0]["state"], "unknown", rows)
                self.assertEqual(rows[0]["subject"], "fixture.stub")
                self.assertIn("trust unknown", rows[0]["detail"])
                self.assertIn(why, rows[0]["detail"])
        if os.geteuid() != 0:
            with self.subTest("unsearchable plugin-security"):
                self.addCleanup(os.chmod, store_dir, 0o700)
                os.chmod(store_dir, 0o000)
                try:
                    rows, calls = self.probe_with_spy(self.env())
                finally:
                    os.chmod(store_dir, 0o700)
                self.assertEqual(calls, [], "TrustStore was built for an uninspectable store")
                self.assertEqual([row["state"] for row in rows], ["unknown"], rows)
                self.assertIn("trust unknown", rows[0]["detail"])

        # Control: the same readable store is passed to TrustStore by its path.
        rows, calls = self.probe_with_spy(self.env())
        self.assertEqual(len(calls), 1, calls)
        self.assertEqual(calls[0][1], {"revocation_store": live_db, "read_only": True})

    def test_a_sqlite_error_reading_the_store_never_reports_a_plugin_ok(self):
        if _WINDOWS_HOST or not hasattr(os, "geteuid"):
            self.skipTest(_LINUX_ONLY)
        import recursion_core.plugin_security as plugin_security
        import recursion_core.plugin_security.manifest as manifest_mod
        import recursion_core.plugin_security.signing as signing_mod
        import recursion_core.setup.doctor as doctor

        self.stub_plugin()
        _store_dir, live_db = self.revoked_store_at(self.state_home, "ed25519:" + "0" * 32)
        real_connect = sqlite3.connect

        def failing_connect(after):
            seen = [0]

            def connect(database, *args, **kwargs):
                snapshot = (isinstance(database, str) and os.path.basename(database) == "revoked.sqlite3"
                            and os.path.basename(os.path.dirname(database)).startswith("csl-ro-store-"))
                if snapshot:
                    seen[0] += 1
                    if seen[0] > after:
                        raise sqlite3.OperationalError("unable to open database file")
                return real_connect(database, *args, **kwargs)

            return connect, seen

        class Loader:
            def __init__(self, *_args):
                pass

            def doctor(self, *_args, **_kwargs):
                return [{"stage": "verify", "code": "signer_not_on_trusted_list", "severity": "warn",
                         "detail": "unsigned"}]

        for label, after, revocation_state in (("every read-only open fails", 0, "fail"),
                                               ("only the trust read fails", 2, "ok")):
            with self.subTest(label):
                connect, seen = failing_connect(after)
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.dict(os.environ, self.env(), clear=False))
                    stack.enter_context(mock.patch.object(tempfile, "tempdir", self.scratch))
                    stack.enter_context(mock.patch.object(signing_mod, "backend_available", return_value=True))
                    stack.enter_context(mock.patch.object(plugin_security, "PluginLoader", Loader))
                    stack.enter_context(mock.patch.object(manifest_mod.sqlite3, "connect", connect))
                    revocation = doctor._probe_revocation()
                    rows = doctor._probe_plugins()
                self.assertGreater(seen[0], after)
                self.assertEqual(revocation["state"], revocation_state, revocation)
                self.assertEqual(len(rows), 1, rows)
                self.assertEqual(rows[0]["state"], "fail", rows)
                self.assertTrue(rows[0]["detail"].startswith("refused: revocation_store_invalid"), rows)
        self.assertTrue(os.path.isfile(live_db))


    def _write_credentials(self):
        claude_dir = os.path.join(self.home, ".claude")
        if not os.path.isdir(claude_dir):
            _mkdir(claude_dir)
        cred = os.path.join(claude_dir, ".credentials.json")
        with open(cred, "wb") as handle:
            handle.write(b'{"token": "CANARY-CRED-HARDLINK-9f3a2c1b"}\n')
        os.chmod(cred, 0o600)
        return cred

    def _assert_no_denied_open(self, opened, cred_path, base_dirs):
        from recursion_core.setup import deny

        cred_st = os.stat(cred_path)
        cred_id = (cred_st.st_dev, cred_st.st_ino)
        for raw in opened:
            if isinstance(raw, int):
                continue
            self.assertFalse(deny.is_denied(raw, self.home), f"opened denied path directly: {raw!r}")
            try:
                text = os.fsdecode(raw)
            except (TypeError, ValueError):
                continue
            candidates = [text] if os.path.isabs(text) else [os.path.join(base, text) for base in base_dirs]
            for cand in candidates:
                try:
                    st = os.stat(cand)
                except OSError:
                    continue
                if (st.st_dev, st.st_ino) == cred_id:
                    self.fail(f"opened hard-linked denied file via {raw!r} (resolved {cand!r})")

    def _fresh_single_plugin(self, *, v1_helper_bytes=None):
        import shutil
        from recursion_core.plugin_security import canonical
        from recursion_core.plugin_security.manifest import ENTRY_FILE, MANIFEST_SCHEMA_V1

        config = Path(self.config_home) / "recursion"
        if config.exists():
            shutil.rmtree(config)
        key = None
        if backend_available():
            from recursion_core.plugin_security.tests.support import Key

            key = Key()
        trusted = {"dev": key.public} if key is not None else {}
        grants = [fx.grant_for(self.source, key=key, plugin_id="fixture.hardlink", permissions=("read",))]
        plugins_dir = fx.write_install(config, trusted=trusted, grants=grants)
        plugin_dir = plugins_dir / "fixture.hardlink"
        if v1_helper_bytes is not None:
            dev_key = key.public if key is not None else fx.FAKE_DEVELOPER_KEY
            manifest = canonical({
                "schema": MANIFEST_SCHEMA_V1,
                "plugin_id": "fixture.hardlink",
                "version": "1.0.0",
                "artifact_sha256": hashlib.sha256(self.source).hexdigest(),
                "dependency_lock_sha256": None,
                "install_scripts": [],
                "developer_key": dev_key,
                "permissions": ["read"],
                "network_destinations": [],
                "credential_refs": [],
                "runtime": "python-inprocess/1",
                "interface": "csl-plugin-api/1",
                "files": {
                    ENTRY_FILE: hashlib.sha256(self.source).hexdigest(),
                    "helper.py": hashlib.sha256(v1_helper_bytes).hexdigest(),
                },
            })
            sig = key.sign(manifest) if key is not None else ("ab" * 64)
            fx.write_plugin(plugin_dir, self.source, manifest=manifest, signature=sig)
            helper = plugin_dir / "helper.py"
            helper.write_bytes(v1_helper_bytes)
            os.chmod(helper, 0o600)
        else:
            sig = "from key" if key is not None else ("ab" * 64)
            fx.write_plugin(plugin_dir, self.source, key=key, plugin_id="fixture.hardlink",
                            permissions=("read",), signature=sig)
        return plugins_dir, plugin_dir, key

    def test_hard_linked_denied_plugin_files_are_never_opened(self):
        if _WINDOWS_HOST or not hasattr(os, "geteuid"):
            self.skipTest(_LINUX_ONLY)
        import recursion_core.plugin_security.manifest as manifest_mod
        import recursion_core.plugin_security.signing as signing_mod
        from recursion_core.setup import deny
        from recursion_core.setup.tests import test_doctor

        cred = self._write_credentials()
        cred_bytes = Path(cred).read_bytes()
        self.assertTrue(deny.is_denied(cred, self.home))
        test_doctor._watch_opens()

        cases = [
            ("manifest.json (normal)", "manifest.json", False, False),
            ("manifest.json (peek without backend)", "manifest.json", True, False),
            ("plugin.py", "plugin.py", False, False),
            ("manifest.sig", "manifest.sig", False, False),
            ("helper.py (listed package file)", "helper.py", False, True),
            ("install.json", "install.json", False, False),
        ]
        for label, rel, peek_mode, is_v1_helper in cases:
            with self.subTest(label):
                plugins_dir, plugin_dir, key = self._fresh_single_plugin(
                    v1_helper_bytes=cred_bytes if is_v1_helper else None,
                )
                target = (plugins_dir / rel) if rel == "install.json" else (plugin_dir / rel)
                if target.exists() or target.is_symlink():
                    target.unlink()
                os.link(cred, target)
                self.assertTrue(deny.is_denied(str(target), self.home))

                before = len(test_doctor._OPENED)
                with contextlib.ExitStack() as stack:
                    if peek_mode:
                        stack.enter_context(mock.patch.object(signing_mod, "backend_available", return_value=False))
                    elif key is None:
                        stack.enter_context(mock.patch.object(signing_mod, "backend_available", return_value=True))
                        if is_v1_helper:
                            stack.enter_context(mock.patch.object(
                                manifest_mod.TrustStore,
                                "classify",
                                return_value=("signed", "ed25519:" + "0" * 32, "signature_valid_trusted_key"),
                            ))
                    report = _doctor_json(self.env())
                opened = list(test_doctor._OPENED[before:])

                self._assert_no_denied_open(opened, cred, (str(plugin_dir), str(plugins_dir)))
                self.assertNotIn("CANARY-CRED-HARDLINK-9f3a2c1b", json.dumps(report))
                self.assertFalse(os.path.exists(self.marker), "plugin code ran")

                installed = _rows(report, "plugin.installed")
                self.assertEqual(len(installed), 1, installed)
                row = installed[0]
                self.assertNotEqual(row["state"], "ok", row)
                if peek_mode:
                    self.assertEqual(row["state"], "fail", row)
                    self.assertEqual(row["subject"], "fixture.hardlink", row)
                    self.assertIn("version unknown", row["detail"])
                elif rel == "install.json":
                    self.assertEqual(row["state"], "unknown", row)
                    self.assertEqual(row["detail"], "the install configuration is not read", row)
                else:
                    self.assertEqual(row["state"], "unknown", row)
                    self.assertEqual(row["detail"], "a plugin file is not read", row)

    def test_hard_linked_denied_revocation_side_files_are_never_opened(self):
        # A SQLite side file of the revocation store that is a hard link to a sign-in file is
        # denied like the store itself: the doctor reports the store unknown and opens nothing of it.
        if _WINDOWS_HOST or not hasattr(os, "geteuid"):
            self.skipTest(_LINUX_ONLY)
        from recursion_core.setup import deny
        from recursion_core.setup.tests import test_doctor

        cred = self._write_credentials()
        self.assertTrue(deny.is_denied(cred, self.home))
        revoked_kid, backend = self.revoked_profile()
        store_dir, live_db = self.revoked_store_at(self.state_home, revoked_kid)
        test_doctor._watch_opens()

        for suffix in ("-wal", "-shm", "-journal"):
            with self.subTest(side=suffix):
                side = live_db + suffix
                for other in ("-wal", "-shm", "-journal"):
                    if os.path.lexists(live_db + other):
                        os.unlink(live_db + other)
                os.link(cred, side)
                try:
                    self.assertTrue(deny.is_denied(side, self.home))
                    before = len(test_doctor._OPENED)
                    report = self.doctor_with_backend(self.env(), backend)
                    opened = list(test_doctor._OPENED[before:])

                    # Checked while the link is still there, so a hard-linked open is seen by its inode.
                    self._assert_no_denied_open(opened, cred, (store_dir,))
                    self.assertNotIn(side, [os.fsdecode(raw) for raw in opened if not isinstance(raw, int)])
                    revocation = _rows(report, "plugin.revocation")[0]
                    self.assertEqual(revocation["state"], "unknown", revocation)
                    self.assertEqual(revocation["detail"], "the revocation store is not read", revocation)
                    self.assert_trust_unknown(report, "the revocation store is not read")
                    self.assertNotIn("CANARY-CRED-HARDLINK-9f3a2c1b", json.dumps(report))
                finally:
                    os.unlink(side)

        # Control: with no side file linked, the same store is read and the signer shows revoked.
        control = self.doctor_with_backend(self.env(), backend)
        self.assertEqual(_rows(control, "plugin.revocation")[0]["state"], "ok")
        shown = _rows(control, "plugin.installed")[0]
        self.assertNotIn("trust unknown", shown["detail"])
        if backend:
            self.assertIn("signer_key_revoked", shown["detail"])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == "__main__":
    unittest.main()
