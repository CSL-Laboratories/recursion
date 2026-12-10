"""ROUTE_PROFILES (R7, ENG-0): the child-env rules of ENGINE_PROFILES hold for the direct-CLI engines too.

The generic loops of test_child_env.py run over ENGINE_PROFILES, whose two rows are pinned by name there. The
same invariants are stated here over ROUTE_PROFILES (grok and gemini_cli), and the two tables stay apart:
guarded engines such as pi keep no child-env profile of their own.
"""

from __future__ import annotations

import os
import unittest

from recursion_core.child_env import (
    ENGINE_PROFILES,
    ROUTE_PROFILES,
    ChildRoute,
    EnvRefused,
    build_child_env,
    policy,
    profile_for,
)
from recursion_core.child_env.tests.test_child_env import API, FAKE, ROUTES, SUB, USER_KEY, _home


@unittest.skipIf(os.name == "nt", "POSIX rules")
class RouteProfilesTests(unittest.TestCase):
    def _refused(self, engine: str, home: str, **kwargs: object) -> tuple[str | None, str]:
        with self.assertRaises(EnvRefused) as caught:
            build_child_env(engine, home=home, **kwargs)
        return caught.exception.name, caught.exception.cause

    def test_the_two_tables_are_disjoint_and_profile_for_reads_both(self) -> None:
        self.assertEqual({"grok", "gemini_cli"}, set(ROUTE_PROFILES))
        self.assertTrue(set(ROUTE_PROFILES).isdisjoint(ENGINE_PROFILES))
        for engine, profile in {**ENGINE_PROFILES, **ROUTE_PROFILES}.items():
            with self.subTest(engine=engine):
                self.assertIs(profile, profile_for(engine))
                self.assertEqual(engine, profile.engine)
        for other in ("pi", "hermes", "opencode", "cursor", "antigravity", "recursion_loop", "", None, 1, b"grok"):
            with self.subTest(other=other):
                self.assertIsNone(profile_for(other))

    def test_a_guarded_engine_still_has_no_profile(self) -> None:
        home = _home(self)
        for engine in ("pi", "hermes", "opencode", "cursor", "antigravity"):
            with self.subTest(engine=engine):
                self.assertEqual((None, "unknown_engine"), self._refused(engine, home, auth_mode=SUB, parent={}))

    def test_planted_names_never_reach_a_route_profile_child(self) -> None:
        home = _home(self)
        planted = {name: FAKE for name in (
            "XAI_API_KEY", "GROK_HOME", "XAI_BASE_URL", "GEMINI_API_KEY", "GOOGLE_API_KEY", "GEMINI_CLI_HOME",
            "GOOGLE_APPLICATION_CREDENTIALS", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "SSH_AUTH_SOCK", "LD_PRELOAD",
            "NODE_OPTIONS", "PYTHONPATH", "XDG_CONFIG_HOME")}
        parent = {"PATH": "/usr/bin:/bin", "HOME": "/home/operator", "LANG": "C.UTF-8", **planted}
        for engine, profile in ROUTE_PROFILES.items():
            with self.subTest(engine=engine):
                env = build_child_env(engine, home=home, auth_mode=SUB, parent=parent)
                self.assertLessEqual(set(env), set(profile.allowed) | set(profile.passthrough))
                self.assertEqual((), profile.passthrough)
                self.assertFalse(set(profile.scrub) & set(env))
                self.assertFalse(set(planted) & set(env))
                self.assertEqual(home, env["HOME"])
                self.assertLessEqual(set(planted), set(env.dropped))
                self.assertNotIn(FAKE, repr(env))

    def test_scrub_names_are_listed_and_never_allowed(self) -> None:
        self.assertLessEqual({"XAI_API_KEY", "GROK_HOME"}, set(ROUTE_PROFILES["grok"].scrub))
        self.assertLessEqual({"GEMINI_API_KEY", "GOOGLE_API_KEY", "GEMINI_CLI_HOME"},
                             set(ROUTE_PROFILES["gemini_cli"].scrub))
        for profile in ROUTE_PROFILES.values():
            self.assertFalse(set(profile.scrub) & set(profile.allowed), profile.engine)
            self.assertIn(profile.key_name, profile.scrub)

    def test_api_key_mode_lifts_only_the_profiles_own_key_name(self) -> None:
        home = _home(self)
        for engine, profile in ROUTE_PROFILES.items():
            with self.subTest(engine=engine):
                env = build_child_env(engine, home=home, auth_mode=API, route=ChildRoute(api_key=USER_KEY),
                                      parent={"PATH": "/usr/bin"})
                self.assertEqual(USER_KEY, env[profile.key_name])
                self.assertEqual({profile.key_name}, {k for k, v in env.to_dict().items() if v == USER_KEY})
                self.assertFalse((set(profile.scrub) - {profile.key_name}) & set(env))
                sub = build_child_env(engine, home=home, auth_mode=SUB, parent={"PATH": "/usr/bin"})
                self.assertNotIn(profile.key_name, sub)

    def test_overrides_cannot_add_names_outside_the_allowlist(self) -> None:
        home = _home(self)
        for engine in ROUTE_PROFILES:
            for name in ("LD_PRELOAD", "NODE_OPTIONS", "PYTHONPATH", "XDG_CONFIG_HOME", "DISABLE_AUTOUPDATER"):
                with self.subTest(engine=engine, name=name):
                    self.assertEqual((name, "override_not_allowed"), self._refused(
                        engine, home, auth_mode=SUB, parent={"PATH": "/usr/bin"},
                        overrides={name: "/mock/not-loaded.so"}))

    def test_overrides_never_carry_the_routes_own_names(self) -> None:
        home = _home(self)
        for engine, profile in ROUTE_PROFILES.items():
            for name in profile.scrub:
                with self.subTest(engine=engine, name=name), self.assertRaises(EnvRefused) as caught:
                    build_child_env(engine, home=home, auth_mode=SUB, parent={}, overrides={name: FAKE})
                self.assertEqual("override_denied", caught.exception.cause)

    def test_auth_mode_is_required(self) -> None:
        home = _home(self)
        for engine in ROUTE_PROFILES:
            with self.subTest(engine=engine):
                self.assertEqual((None, "auth_mode_missing"), self._refused(engine, home, parent={"PATH": "/usr/bin"}))
                self.assertEqual((None, "auth_mode_missing"),
                                 self._refused(engine, home, route=ROUTES[API], parent={}))

    def test_a_no_proxy_entry_naming_the_engines_own_host_refuses_while_a_proxy_is_set(self) -> None:
        home = _home(self)
        for engine, profile in ROUTE_PROFILES.items():
            host = profile.hosts[0]
            parent = {"PATH": "/usr/bin", "HTTPS_PROXY": "http://127.0.0.1:3128", "NO_PROXY": host}
            with self.subTest(engine=engine):
                self.assertEqual(("NO_PROXY", "no_proxy_engine_host"),
                                 self._refused(engine, home, auth_mode=SUB, parent=parent))
                other = build_child_env(engine, home=home, auth_mode=SUB, parent={**parent, "NO_PROXY": ".openai.com"})
                self.assertEqual(".openai.com", other["NO_PROXY"])
        self.assertTrue(set(policy.__all__) >= {"ROUTE_PROFILES", "profile_for"})


if __name__ == "__main__":
    unittest.main()
