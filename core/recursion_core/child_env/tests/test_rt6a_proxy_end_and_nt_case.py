"""RT6-A: a proxy URL ends at the end of its text, and a Windows override meets the denied names in any case.

A-7: ``_PROXY_URL`` ended in ``$``, which also matches before a final line feed, so a proxy value with a trailing
LF passed as well formed. A-8 (1): on Windows a variable name is one name in any case, but the override deny list
was read with the exact name, so ``claude_code_client_key`` was refused only as ``override_not_allowed``. Every
value here is made up; nothing is spawned.
"""

from __future__ import annotations

import os
import unittest

from recursion_core.child_env import policy
from recursion_core.child_env.policy import EnvRefused, build_child_env


class ProxyEndTests(unittest.TestCase):
    def test_a_proxy_with_a_line_end_is_malformed(self) -> None:
        for value in ("http://proxy.example:8080\n", "http://proxy.example:8080/\n", "proxy.example:8080\n"):
            with self.subTest(value=value):
                self.assertEqual(policy._unsafe_proxy(value), "proxy_malformed")
        for value in ("http://proxy.example:8080", "http://proxy.example:8080/"):
            with self.subTest(value=value):
                self.assertIsNone(policy._unsafe_proxy(value))
        self.assertEqual(policy._unsafe_value("HTTPS_PROXY", "http://127.0.0.1:9\n"), "proxy_malformed")


class NtOverrideCaseTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "the Windows child environment is built on Windows (and its simulation)")
    def test_nt_override_of_a_denied_name_in_any_case_is_denied(self) -> None:
        home = os.path.join(os.path.abspath(os.sep), "Users", "someone", "route-home")
        for overrides, cause in (({"claude_code_client_key": "x"}, "override_denied"),
                                 ({"Claude_Config_Dir": "x"}, "override_denied"),
                                 ({"LD_PRELOAD": "x"}, "override_not_allowed")):
            with self.subTest(overrides=overrides):
                with self.assertRaises(EnvRefused) as caught:
                    build_child_env("claude_code", home=home, auth_mode="subscription", parent={},
                                    overrides=overrides)
                self.assertEqual((next(iter(overrides)), cause), (caught.exception.name, caught.exception.cause))

    def test_no_denied_name_folds_onto_an_inherited_name(self) -> None:
        inherited = {name.casefold() for name in policy.NT_INHERITED_NAMES}
        for engine, profile in policy.ENGINE_PROFILES.items():
            with self.subTest(engine=engine):
                denied = {name.casefold() for name in (*policy._OVERRIDE_DENIED_NAMES, *profile.scrub,
                                                       *profile.passthrough)}
                self.assertEqual(denied & inherited, set())


if __name__ == "__main__":
    unittest.main()
