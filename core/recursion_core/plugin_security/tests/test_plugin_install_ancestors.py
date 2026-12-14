"""Profile creation obeys the daemon's directory policy, including every ancestor."""
import os
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.daemon.plugins import plugin_directory_verdict
from recursion_core.plugin_security.install import InstallRefused
from recursion_core.plugin_security.tests.test_plugin_cli_install import LINUX, LINUX_ONLY, ProfileCase


@unittest.skipUnless(LINUX, LINUX_ONLY)
class InstallAncestorTests(ProfileCase):
    def test_first_install_creates_every_config_and_state_ancestor_privately(self):
        self.write_registry()
        for mask in (0o002, 0o000):
            with self.subTest(umask=mask):
                base = self.tmp / str(mask)
                self.config = base / "config" / "nested" / "recursion"
                self.state = base / "state" / "nested"
                previous = os.umask(mask)
                try:
                    self.install()
                finally:
                    os.umask(previous)
                for directory in (base, base / "config", self.config.parent, self.config,
                                  base / "state", self.state, self.state / "plugin-security"):
                    self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700, str(directory))
                self.assertEqual((self.config / "plugin-generations" / "current").read_text(), "1\n")
                self.assertIsNone(plugin_directory_verdict(self.config / "plugins" / "fixture.unsigned"))

    def test_writable_config_ancestor_refuses_with_existing_or_missing_config(self):
        self.write_registry()
        for mode in (0o775, 0o777):
            for existing in (False, True):
                with self.subTest(mode=mode, existing=existing):
                    parent = self.tmp / f"config-{mode}-{existing}"
                    parent.mkdir(mode=0o700)
                    self.config = parent / "recursion"
                    if existing:
                        self.config.mkdir(mode=0o700)
                    parent.chmod(mode)
                    with self.assertRaises(InstallRefused) as caught:
                        self.install()
                    self.assertEqual(caught.exception.code, "plugin_directory_untrusted")
                    self.assertEqual(stat.S_IMODE(parent.stat().st_mode), mode)
                    self.assertFalse((self.config / "plugin-generations").exists())
                    self.assertFalse((self.config / "plugin-install.lock").exists())

    def test_writable_state_ancestor_refuses_without_changing_it(self):
        self.write_registry()
        for mode in (0o775, 0o777):
            with self.subTest(mode=mode):
                self.state = self.tmp / f"state-{mode}"
                self.state.mkdir(mode=0o700)
                self.state.chmod(mode)
                with self.assertRaises(InstallRefused) as caught:
                    self.install()
                self.assertEqual(caught.exception.code, "revocation_store_invalid")
                self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), mode)
                self.assertFalse((self.state / "plugin-security").exists())
                self.assertFalse((self.config / "plugin-generations").exists())

    def test_existing_safe_ancestor_modes_are_preserved(self):
        self.write_registry()
        self.config.parent.mkdir(mode=0o700)
        self.config.parent.chmod(0o755)
        self.state.mkdir(mode=0o700)
        self.state.chmod(0o750)
        self.install()
        self.assertEqual(stat.S_IMODE(self.config.parent.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o750)
        self.assertIsNone(plugin_directory_verdict(self.config / "plugins" / "fixture.unsigned"))

    def test_trusted_symlink_ancestor_and_sticky_parent_match_daemon(self):
        self.write_registry()
        sticky = self.tmp / "sticky"
        sticky.mkdir(mode=0o700)
        sticky.chmod(0o1777)
        owned = sticky / "owned"
        owned.mkdir(mode=0o700)
        alias = self.tmp / "alias"
        alias.symlink_to(owned, target_is_directory=True)
        self.config = alias / "nested" / "recursion"
        self.install()
        self.assertEqual(stat.S_IMODE(sticky.stat().st_mode), 0o1777)
        self.assertTrue(alias.is_symlink())
        self.assertIsNone(plugin_directory_verdict(self.config / "plugins" / "fixture.unsigned"))

    def test_dangling_symlink_ancestor_creates_private_target(self):
        self.write_registry()
        target = self.tmp / "missing" / "target"
        alias = self.tmp / "alias"
        alias.symlink_to(target, target_is_directory=True)
        self.config = alias / "recursion"
        self.install()
        for directory in (target.parent, target, self.config):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        self.assertTrue(alias.is_symlink())
        self.assertIsNone(plugin_directory_verdict(self.config / "plugins" / "fixture.unsigned"))

    def test_foreign_owned_ancestor_refuses(self):
        self.write_registry()
        self.config.parent.mkdir(mode=0o700)
        original = os.lstat
        foreign = os.geteuid() + 1

        def lstat(path, *args, **kwargs):
            info = original(path, *args, **kwargs)
            if os.fspath(path) == str(self.config.parent):
                return SimpleNamespace(st_mode=info.st_mode, st_uid=foreign)
            return info

        with patch("os.lstat", side_effect=lstat):
            with self.assertRaises(InstallRefused) as caught:
                self.install()
        self.assertEqual(caught.exception.code, "plugin_directory_untrusted")
        self.assertFalse(self.config.exists())


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
