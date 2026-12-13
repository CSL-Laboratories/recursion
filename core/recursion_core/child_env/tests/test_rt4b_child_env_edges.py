"""RT4-B tests for child_env NUL argv, lstat/unreadable handling, IPv6 CIDR ports, and tmp base check."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.child_env import launch, policy
from recursion_core.child_env.policy import EnvRefused


class ChildEnvEdgeTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX spawn test")
    def test_nul_in_argv_is_argv_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            env = policy.build_child_env("codex", home=tmp, auth_mode='subscription', parent={"PATH": "/usr/bin"})
            with self.assertRaises(EnvRefused) as ctx:
                launch.spawn(["/bin/true", "bad\0arg"], env)
            self.assertEqual(ctx.exception.cause, "argv_malformed")

    def test_resolve_nul_returns_value_malformed(self) -> None:
        real, missing, cause = policy._resolve("/tmp/bad\0path")
        self.assertIsNone(real)
        self.assertEqual(cause, "value_malformed")

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX lstat test")
    def test_unsafe_file_reports_unreadable_not_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            vanished = str(Path(tmp) / "gone")
            with mock.patch.object(policy, "_resolve", return_value=(vanished, False, None)):
                self.assertEqual(policy._unsafe_file(vanished), "value_unreadable")
            with mock.patch.object(policy, "_resolve", return_value=(vanished, False, None)):
                self.assertEqual(policy._unsafe_dir(vanished), "value_unreadable")

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX symlink test")
    def test_unsafe_file_does_not_follow_a_link_swapped_in(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            target = Path(tmp) / "real.pem"
            target.write_text("ok", encoding="utf-8")
            os.chmod(target, 0o600)
            link = Path(tmp) / "swapped.pem"
            os.symlink(target, link)
            with mock.patch.object(policy, "_resolve", return_value=(str(link), False, None)):
                self.assertEqual(policy._unsafe_file(str(link)), "value_file_unsafe")

    def test_bracketed_ipv6_cidr_with_a_bad_port_is_no_block(self) -> None:
        for bad in ("[::1]:/128", "[::1]:0/128", "[::1]:99999/128"):
            with self.subTest(entry=bad):
                self.assertIsNone(policy._no_proxy_ip(bad))
        self.assertIsNotNone(policy._no_proxy_ip("[::1]:443/128"))
        self.assertIsNotNone(policy._no_proxy_ip("[::1]/128"))

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() != 0, "POSIX non-root tmp base test")
    def test_no_dir_is_made_in_an_unsafe_tmp_base(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            unsafe = Path(tmp) / "world"
            unsafe.mkdir()
            os.chmod(unsafe, 0o777)
            safe = Path(tmp) / "safe"
            safe.mkdir(mode=0o700)
            real_mkdtemp = tempfile.mkdtemp
            unsafe_real = os.path.realpath(str(unsafe))

            def guarded_mkdtemp(*args, **kwargs):
                if kwargs.get("dir") == unsafe_real:
                    raise AssertionError("mkdtemp called on unsafe base")
                return real_mkdtemp(*args, **kwargs)

            with mock.patch.object(policy, "_tmp_bases", return_value=[str(unsafe), str(safe)]), \
                    mock.patch.object(policy.tempfile, "mkdtemp", side_effect=guarded_mkdtemp):
                made = policy._make_route_tmp()
            self.addCleanup(lambda: os.path.isdir(made) and os.rmdir(made))
            self.assertTrue(made.startswith(os.path.realpath(str(safe)) + os.sep))


if __name__ == "__main__":
    unittest.main()
