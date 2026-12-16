import unittest
from unittest.mock import patch

from recursion_core.child_env import EnvRefused, launch
from recursion_core.child_env import policy as env
from recursion_core.subscription_routes import own_loop, policy


class RouteArguments(unittest.TestCase):
    def test_conflicting_model_flags(self):
        model = "vendor/one"
        self.assertTrue(policy._argv_binds_model(["run", "-m", model], model))
        for tail in (["-m", "vendor/two"], ["--model"], ["-m", "--"]):
            with self.subTest(tail=tail):
                argv = ["run", "--model", model, *tail]
                self.assertFalse(policy._argv_binds_model(argv, model))

    def test_attached_short_model_flag(self):
        model = "vendor/one"
        self.assertTrue(policy._argv_binds_model(["run", f"-m{model}"], model))
        self.assertTrue(policy._argv_binds_model(["run", "--model", model, f"-m{model}"], model))
        for argv in (
            ["run", "--model", model, "-mvendor/two"],
            ["run", "-mvendor/two"],
            ["run", f"-m{model}", "-mvendor/two"],
            ["run", f"-m={model}"],
        ):
            with self.subTest(argv=argv):
                self.assertFalse(policy._argv_binds_model(argv, model))

    def test_option_terminator_stops_model_binding(self):
        model = "vendor/one"
        for argv in (
            ["run", "--", f"--model={model}"],
            ["run", "--", "-m", model],
            ["run", "--", f"-m{model}"],
            ["run", "--", model],
        ):
            with self.subTest(argv=argv):
                self.assertFalse(policy._argv_binds_model(argv, model))
        self.assertTrue(policy._argv_binds_model(["run", "--model", model, "--", "--model=vendor/two"], model))

    def test_scalar_argv(self):
        route = dict(engine="copilot", auth="subscription", method="copilot_cli_sign_in")
        with patch.object(env, "_private_dir", return_value=True), \
                patch.object(env, "_nt_home_ok", return_value=True), \
                patch.object(launch, "_posix_supported", return_value=True), \
                patch.object(launch.shutil, "which", return_value=None) as lookup:
            with self.assertRaises(EnvRefused) as caught:
                own_loop.spawn_copilot_own_loop(route, {}, "engine", home="state", has_copilot_login=lambda: True)
            self.assertEqual(caught.exception.cause, "argv_malformed")
            lookup.assert_not_called()


if __name__ == "__main__":
    unittest.main()
