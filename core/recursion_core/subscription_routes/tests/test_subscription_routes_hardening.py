"""Hardening regression tests for subscription_routes validated_launch and wrapper_pin."""

from __future__ import annotations

import errno
import os
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from recursion_core.child_env import EnvRefused
from recursion_core.subscription_routes import policy, validated_launch, wrapper_pin


class ValidatedLaunchHardeningTests(unittest.TestCase):
    def test_frozen_child_env_preserves_pairs_and_refuses_duplicates(self):
        pairs = (("HOME", "home"), ("OPENAI_API_KEY", "test=value"))
        self.assertEqual(validated_launch._snapshot_child_env(pairs), dict(pairs))
        self.assertEqual(validated_launch._snapshot_child_env(()), {})
        for value in ("home", "other"):
            with self.subTest(value=value):
                with self.assertRaises(EnvRefused) as caught:
                    validated_launch._snapshot_child_env(pairs + (("HOME", value),))
                self.assertEqual((caught.exception.name, caught.exception.cause), ("HOME", "value_malformed"))

    def test_frozen_child_env_requires_exact_pairs_and_valid_strings(self):
        class Pair(tuple):
            pass

        for bad in ([("K", "v")], ("Kv",), (["K", "v"],), (Pair(("K", "v")),),
                    (("K",),), (("K", "v", "x"),), ((1, "v"),), (("K", 1),),
                    (("", "v"),), (("A=B", "v"),), (("K\0", "v"),), (("K", "v\0"),)):
            with self.subTest(bad=bad):
                with self.assertRaises(EnvRefused) as caught:
                    validated_launch._snapshot_child_env(bad)
                self.assertEqual(caught.exception.cause, "value_malformed")

    @unittest.skipIf(os.name == "nt", "POSIX route home checks")
    def test_guard_then_spawn_launches_real_route_decision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            home, operator = root / "route", root / "operator"
            home.mkdir(mode=0o700)
            operator.mkdir(mode=0o700)
            env = {"HOME": str(home), "OPENAI_API_KEY": "test-key"}
            profile = {"provider": "openai", "auth": "api_key", "credential_env": "OPENAI_API_KEY",
                       "model": "openai/m"}
            launcher = mock.Mock()
            with mock.patch.object(policy.pwd, "getpwuid", return_value=mock.Mock(pw_dir=str(operator))):
                decision, result = policy.guard_then_spawn(
                    launcher, ["opencode", "run", "openai/m"], "opencode", profile, env,
                    route_home=str(home), parent_env={"HOME": str(operator)}, operator_home=str(operator),
                )
            self.assertIsInstance(decision, policy.RouteDecision)
            self.assertEqual(decision.child_env, tuple(sorted(env.items())))
            launcher.assert_called_once()
            self.assertIs(result, launcher.return_value)
            launched = launcher.call_args.kwargs["env"]
            self.assertEqual(launched["HOME"], str(home))
            self.assertEqual(launched["OPENAI_API_KEY"], env["OPENAI_API_KEY"])

    def test_malformed_child_env_and_credentials_refuse_closed(self):
        home = os.path.join(tempfile.gettempdir(), "route-home-test")
        for bad_env in (None, [1, 2], {1: "v"}, {"K": 1}, {"": "v"}, {"A=B": "v"}, {"K\0": "v"}, {"K": "v\0"}):
            with self.subTest(bad_env=bad_env), self.assertRaises(EnvRefused) as caught:
                validated_launch.launch_env(bad_env, route_home=home)
            self.assertEqual(caught.exception.cause, "value_malformed")

        class StrSub(str):
            pass

        with self.assertRaises(EnvRefused) as caught:
            validated_launch.launch_env(
                {"OPENAI_API_KEY": "sk-test"}, route_home=home, credential_env=StrSub("OPENAI_API_KEY")
            )
        self.assertEqual(caught.exception.cause, "route_key_malformed")

        for bad_val in ("", "a\x00b", "line1\nline2", "has\x7fdel", "surrogate\ud800val",
                        "a\x85b", "a\x80b", "a\x9fb", "a\u2028b", "a\u2029b"):
            with self.subTest(bad_val=repr(bad_val)):
                with self.assertRaises(EnvRefused) as caught:
                    validated_launch.launch_env(
                        {"OPENAI_API_KEY": bad_val}, route_home=home, credential_env="OPENAI_API_KEY"
                    )
                self.assertEqual((caught.exception.name, caught.exception.cause),
                                 ("OPENAI_API_KEY", "route_key_malformed"))

    def test_windows_case_ambiguous_home_or_credential_refuses(self):
        home = r"C:\route-home"
        with mock.patch.object(validated_launch.os, "name", "nt"):
            for env in (
                {"HOME": home, "home": r"C:\other"},
                {"OPENAI_API_KEY": "sk-1", "openai_api_key": "sk-2"},
                (("HOME", home), ("home", r"C:\other")),
            ):
                with self.subTest(env=env), self.assertRaises(EnvRefused) as caught:
                    validated_launch.launch_env(env, route_home=home, credential_env="OPENAI_API_KEY")
                self.assertEqual(caught.exception.cause, "env_name_ambiguous")


class WrapperPinHardeningTests(unittest.TestCase):
    def test_hash_regular_and_manifest_translate_oserror_to_typed_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            target = root / "run.js"
            target.write_text("ok\n", encoding="ascii")

            with mock.patch.object(wrapper_pin, "_RAW_OPEN", side_effect=PermissionError(errno.EACCES, "denied")):
                with self.assertRaises(wrapper_pin.WrapperPinRefused) as caught:
                    wrapper_pin._hash_regular(str(target), "launcher")
            self.assertEqual(caught.exception.cause, "wrapper_tree_unreadable")

            with mock.patch.object(wrapper_pin.os, "fstat", side_effect=OSError(errno.EIO, "io")):
                with self.assertRaises(wrapper_pin.WrapperPinRefused) as caught:
                    wrapper_pin._hash_regular(str(target), "run.js")
            self.assertEqual(caught.exception.cause, "wrapper_tree_unreadable")

            with mock.patch.object(wrapper_pin, "_RAW_OPEN", side_effect=FileNotFoundError("gone")):
                with self.assertRaises(wrapper_pin.WrapperPinRefused) as caught:
                    wrapper_pin._hash_regular(str(target), "launcher")
            self.assertEqual(caught.exception.cause, "wrapper_launcher_missing")

            orig_lstat = os.lstat

            def fail_entry_lstat(path):
                if os.path.basename(path) == "run.js":
                    raise OSError(errno.EIO, "io")
                return orig_lstat(path)

            with mock.patch.object(wrapper_pin.os, "lstat", side_effect=fail_entry_lstat):
                with self.assertRaises(wrapper_pin.WrapperPinRefused) as caught:
                    wrapper_pin._manifest(str(root), (), False)
            self.assertEqual(caught.exception.cause, "wrapper_tree_unreadable")

    def test_manifest_bounds_scandir_before_sorting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            for i in range(20):
                (root / f"f{i}.js").write_text("x", encoding="ascii")
            scandir = wrapper_pin.os.scandir
            pulled = 0

            def count(entries):
                nonlocal pulled
                for entry in entries:
                    pulled += 1
                    yield entry

            @contextmanager
            def counted_scandir(path):
                with scandir(path) as entries:
                    yield count(entries)

            with (
                mock.patch.object(wrapper_pin, "_MAX_FILES", 4),
                mock.patch.object(wrapper_pin.os, "scandir", counted_scandir),
                mock.patch.object(wrapper_pin.os, "listdir", wraps=os.listdir) as listdir,
            ):
                with self.assertRaises(wrapper_pin.WrapperPinRefused) as caught:
                    wrapper_pin._manifest(str(root), (), False)
            self.assertEqual(caught.exception.cause, "wrapper_tree_too_large")
            self.assertEqual(caught.exception.detail, "5")
            listdir.assert_not_called()
            self.assertEqual(pulled, 5)

    def test_manifest_posix_ordinary_dirs_do_not_call_realpath_per_subdir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            cur = root
            for i in range(12):
                cur = cur / f"d{i}"
            cur.mkdir(parents=True)
            (cur / "leaf.js").write_text("ok", encoding="ascii")

            with (
                mock.patch.object(wrapper_pin.os, "name", "posix"),
                mock.patch.object(wrapper_pin.os.path, "realpath", wraps=os.path.realpath) as rp,
            ):
                rows = wrapper_pin._manifest(str(root), (), False)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rp.call_count, 1)

    def test_first_package_diff_linear_and_noncanonical_match(self):
        h1, h2 = "1" * 64, "2" * 64
        cases = (
            ((("a", h1), ("b", h1)), (("a", h2), ("b", h1)), "a"),
            ((("a", h1), ("b", h1)), (("a", h1), ("b", h2)), "b"),
            ((("a", h1),), (("a", h1), ("b", h1)), "b"),
            ((("a", h1), ("b", h1)), (("b", h1),), "a"),
            ((("b", h1), ("c", h1)), (("a", h1), ("b", h1)), "a"),
            ((("a", h1), ("b", h1)), (("b", h1), ("a", h2)), "a"),
        )
        for measured, pinned, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(wrapper_pin._first_package_diff(measured, pinned), expected)

    def test_exact_str_and_bool_checks(self):
        class S(str):
            pass

        with self.assertRaises(wrapper_pin.WrapperPinRefused) as caught:
            wrapper_pin.check_link_requirements((S(os.path.abspath("sub")),), False)
        self.assertEqual(caught.exception.cause, "requirements_malformed")

        with self.assertRaises(wrapper_pin.WrapperPinRefused) as caught:
            wrapper_pin._check_hex(S("a" * 64), "launcher")
        self.assertEqual(caught.exception.cause, "wrapper_pin_malformed")


if __name__ == "__main__":
    unittest.main()
