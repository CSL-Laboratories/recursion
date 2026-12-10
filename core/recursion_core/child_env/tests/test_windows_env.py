"""Windows child environment: an allow-list, asserted through the simulated-Windows harness.

On a POSIX host ``WindowsChildEnvTests`` is skipped and ``SimulatedWindowsEnvTests`` runs this
file again in a child whose ``os.name`` is ``nt`` (``test_simulated_windows.py``). On a Windows
host the class runs directly. Nothing is spawned. Every secret-shaped value is fake.

The route home's ``APPDATA`` and ``LOCALAPPDATA`` are the Windows locations of those variables
(``AppData/Roaming`` and ``AppData/Local`` under the route home). ``os.path.join`` supplies the
separator, so the simulated harness (posixpath) and a Windows host (ntpath) each use their own.

The route homes follow the same module. From Python 3.13 ``ntpath.isabs("/route/home")`` is
False (a path with no drive is not absolute there), so a Windows host gets a drive-qualified home
such as ``C:\\route\\home``; the simulated harness keeps ``/route/home``. ``WindowsPathRulesTests``
runs the same cases on a POSIX host with ``policy`` reading paths through ``ntpath``, so that rule
is checked before a Windows host meets it.
"""

from __future__ import annotations

import ntpath
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.child_env import ChildRoute, EnvRefused, build_child_env, policy, spawn

WINDOWS_ONLY = "Windows-only assertions; a POSIX host runs them simulated (child_env/tests/test_simulated_windows.py)"
CANARY = "fake-not-a-key"
OAUTH = "fake-oauth-not-a-token"
ROUTE_KEY = "fake-user-entered-key-not-a-credential"
INHERITED = (
    "SystemRoot",
    "windir",
    "PATHEXT",
    "ComSpec",
    "TEMP",
    "TMP",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
)


def _parent() -> dict[str, str]:
    """A Windows-shaped parent. One spelling of each name. The canary must not reach the child."""

    return {
        "systemroot": r"C:\Windows",
        "windir": r"C:\Windows",
        "PATHEXT": ".COM;.EXE;.BAT",
        "ComSpec": r"C:\Windows\System32\cmd.exe",
        "TEMP": r"C:\Temp",
        "TMP": r"C:\Temp",
        "NUMBER_OF_PROCESSORS": "4",
        "processor_architecture": "AMD64",
        "PATH": r"C:\Windows\System32",
        "ANTHROPIC_API_KEY": CANARY,
        "HOME": "/home/operator",
        "USERPROFILE": r"C:\Users\someone",
        "APPDATA": r"C:\Users\someone\AppData\Roaming",
        "LOCALAPPDATA": r"C:\Users\someone\AppData\Local",
        "CLAUDE_CODE_OAUTH_TOKEN": OAUTH,
        "HTTPS_PROXY": "http://127.0.0.1:9",
    }


def _root() -> str:
    """A root as the path module ``policy`` reads with spells it: ``C:\\`` under ntpath, ``/`` otherwise."""

    return "C:\\" if policy.os.path is ntpath else "/"


def _route(*names: str) -> str:
    """``<root>route/<names>`` joined by that module's separator: drive-qualified under ntpath."""

    return _root() + policy.os.path.sep.join(("route",) + names)


def _home() -> str:
    return _route("home")


def _profile_paths(home: str | None = None) -> dict[str, str]:
    home = _home() if home is None else home
    return {
        "USERPROFILE": home,
        "APPDATA": policy.os.path.join(home, "AppData", "Roaming"),
        "LOCALAPPDATA": policy.os.path.join(home, "AppData", "Local"),
    }


def _windows_os() -> types.SimpleNamespace:
    """``os`` as ``policy`` reads it on a Windows host: ``name`` is ``nt``, ``path`` is ``ntpath``, and the
    POSIX-only names the simulated harness deletes are absent. Every other name is this host's."""

    from recursion_core.child_env.tests.test_simulated_windows import POSIX_ONLY_OS_NAMES

    names = {name: value for name, value in vars(os).items() if name not in POSIX_ONLY_OS_NAMES}
    names.update(name="nt", path=ntpath, sep=ntpath.sep, altsep=ntpath.altsep)
    return types.SimpleNamespace(**names)


class _WindowsCases:
    def test_allow_list_drops_the_canary_and_sets_the_route_home(self) -> None:
        parent = _parent()
        for engine in ("codex", "claude_code"):
            with self.subTest(engine=engine):
                env = build_child_env(engine, home=_home(), auth_mode="subscription", parent=parent)
                self.assertEqual(set(INHERITED) | set(_profile_paths()), set(env))
                self.assertEqual(r"C:\Windows", env["SystemRoot"])
                self.assertEqual(r"C:\Windows", env["windir"])
                self.assertEqual(".COM;.EXE;.BAT", env["PATHEXT"])
                self.assertEqual(r"C:\Windows\System32\cmd.exe", env["ComSpec"])
                self.assertEqual(r"C:\Temp", env["TEMP"])
                self.assertEqual(r"C:\Temp", env["TMP"])
                self.assertEqual("4", env["NUMBER_OF_PROCESSORS"])
                self.assertEqual("AMD64", env["PROCESSOR_ARCHITECTURE"])
                self.assertEqual(_profile_paths(), {name: env[name] for name in _profile_paths()})
                self.assertNotIn(CANARY, env.to_dict().values())
                self.assertNotIn(OAUTH, env.to_dict().values())
                self.assertNotIn(r"C:\Users\someone", env.to_dict().values())
                self.assertNotIn("PATH", env)
                self.assertNotIn("HOME", env)
                self.assertNotIn(CANARY, repr(env))
                self.assertEqual(
                    ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "HOME", "HTTPS_PROXY", "PATH"),
                    env.dropped,
                )
                self.assertEqual(engine, env.engine)
                self.assertEqual("subscription", env.auth_mode)

    def test_two_spellings_of_one_name_are_refused(self) -> None:
        parent = _parent()
        parent["Path"] = r"C:\Other"
        with self.assertRaises(EnvRefused) as caught:
            build_child_env("codex", home=_home(), auth_mode="subscription", parent=parent)
        self.assertEqual(("PATH", "env_name_ambiguous"), (caught.exception.name, caught.exception.cause))
        self.assertNotIn(CANARY, str(caught.exception))
        # The same rule for an allow-listed name, not only for Path.
        parent = _parent()
        parent["Temp"] = r"C:\OtherTemp"
        with self.assertRaises(EnvRefused) as caught:
            build_child_env("claude_code", home=_home(), auth_mode="subscription", parent=parent)
        self.assertEqual(("TEMP", "env_name_ambiguous"), (caught.exception.name, caught.exception.cause))

    def test_spawn_still_refuses_platform_unsupported(self) -> None:
        env = build_child_env("codex", home=_home(), auth_mode="subscription", parent=_parent())
        calls: list = []
        with self.assertRaises(EnvRefused) as caught:
            spawn([sys.executable, "-c", "pass"], env, popen=lambda *args, **kwargs: calls.append(args))
        self.assertEqual((None, "platform_unsupported"), (caught.exception.name, caught.exception.cause))
        self.assertEqual([], calls)

    def test_a_route_key_is_the_routes_and_the_parent_canary_stays_out(self) -> None:
        parent = _parent()
        parent["CODEX_API_KEY"] = CANARY
        for engine, key_name in (("claude_code", "ANTHROPIC_API_KEY"), ("codex", "CODEX_API_KEY")):
            with self.subTest(engine=engine):
                env = build_child_env(
                    engine, home=_home(), auth_mode="api_key", route=ChildRoute(api_key=ROUTE_KEY), parent=parent,
                )
                self.assertEqual(ROUTE_KEY, env[key_name])
                self.assertNotIn(CANARY, env.to_dict().values())
                self.assertIn("ANTHROPIC_API_KEY", env.dropped)
                self.assertIn(key_name, env.dropped)
                self.assertNotIn(ROUTE_KEY, repr(env))
        with self.assertRaises(EnvRefused) as caught:
            build_child_env("claude_code", home=_home(), auth_mode="api_key", parent=parent)
        self.assertEqual(("ANTHROPIC_API_KEY", "route_key_missing"), (caught.exception.name, caught.exception.cause))

    def test_a_cloud_provider_switch_comes_from_the_route(self) -> None:
        parent = _parent()
        parent["CLAUDE_CODE_USE_BEDROCK"] = "0"
        env = build_child_env(
            "claude_code", home=_home(), auth_mode="cloud_provider",
            route=ChildRoute(provider_switches=("CLAUDE_CODE_USE_BEDROCK",)), parent=parent,
        )
        self.assertEqual("1", env["CLAUDE_CODE_USE_BEDROCK"])
        self.assertIn("CLAUDE_CODE_USE_BEDROCK", env.dropped)
        with self.assertRaises(EnvRefused) as caught:
            build_child_env(
                "codex", home=_home(), auth_mode="cloud_provider",
                route=ChildRoute(provider_switches=("CLAUDE_CODE_USE_BEDROCK",)), parent=parent,
            )
        self.assertEqual((None, "auth_mode_unsupported"), (caught.exception.name, caught.exception.cause))

    def test_refusals_that_are_not_an_unchecked_environment(self) -> None:
        parent = _parent()
        with self.assertRaises(EnvRefused) as caught:
            build_child_env("not-an-engine", home=_home(), auth_mode="subscription", parent=parent)
        self.assertEqual((None, "unknown_engine"), (caught.exception.name, caught.exception.cause))
        with self.assertRaises(EnvRefused) as caught:
            build_child_env("codex", home=_home(), parent=parent)
        self.assertEqual((None, "auth_mode_missing"), (caught.exception.name, caught.exception.cause))
        for home in ("not-absolute", "", _route("..", "etc"), _root()):
            with self.subTest(home=home), self.assertRaises(EnvRefused) as caught:
                build_child_env("codex", home=home, auth_mode="subscription", parent=parent)
            self.assertEqual(("HOME", "home_unsafe"), (caught.exception.name, caught.exception.cause))
        bad = _parent()
        bad["TEMP"] = "C:\\Temp\0hidden"
        with self.assertRaises(EnvRefused) as caught:
            build_child_env("codex", home=_home(), auth_mode="subscription", parent=bad)
        self.assertEqual(("TEMP", "value_malformed"), (caught.exception.name, caught.exception.cause))

    def test_overrides_cannot_widen_the_allow_list(self) -> None:
        parent = _parent()
        with self.assertRaises(EnvRefused) as caught:
            build_child_env("codex", home=_home(), auth_mode="subscription", parent=parent,
                            overrides={"ANTHROPIC_API_KEY": ROUTE_KEY})
        self.assertEqual(("ANTHROPIC_API_KEY", "override_denied"), (caught.exception.name, caught.exception.cause))
        with self.assertRaises(EnvRefused) as caught:
            build_child_env("codex", home=_home(), auth_mode="subscription", parent=parent,
                            overrides={"PATH": r"C:\Windows"})
        self.assertEqual(("PATH", "override_denied"), (caught.exception.name, caught.exception.cause))
        with self.assertRaises(EnvRefused) as caught:
            build_child_env("codex", home=_home(), auth_mode="subscription", parent=parent,
                            overrides={"USERPROFILE": "/other"})
        self.assertEqual(("USERPROFILE", "override_denied"), (caught.exception.name, caught.exception.cause))
        with self.assertRaises(EnvRefused) as caught:
            build_child_env("codex", home=_home(), auth_mode="subscription", parent=parent,
                            overrides={"LD_PRELOAD": "/mock/not-loaded.so"})
        self.assertEqual(("LD_PRELOAD", "override_not_allowed"), (caught.exception.name, caught.exception.cause))
        env = build_child_env("codex", home=_home(), auth_mode="subscription", parent=parent,
                               overrides={"comspec": r"C:\Windows\System32\cmd.exe"})
        self.assertEqual(r"C:\Windows\System32\cmd.exe", env["ComSpec"])
        self.assertNotIn(CANARY, env.to_dict().values())

    def test_a_second_call_does_not_keep_the_first_parents_values(self) -> None:
        first = build_child_env("codex", home=_home(), auth_mode="subscription", parent=_parent())
        other = _parent()
        other["systemroot"] = r"D:\Windows"
        second = build_child_env("claude_code", home=_route("other"), auth_mode="subscription", parent=other)
        self.assertEqual(r"C:\Windows", first["SystemRoot"])
        self.assertEqual(r"D:\Windows", second["SystemRoot"])
        self.assertEqual(_home(), first["USERPROFILE"])
        self.assertEqual(_route("other"), second["USERPROFILE"])
        self.assertNotIn(CANARY, second.to_dict().values())

    def test_owner_checks_stay_unavailable(self) -> None:
        # The allow-list does not turn the POSIX owner helpers on. spawn still reads this as unsupported.
        self.assertFalse(policy._posix_supported())
        self.assertIsNone(policy._posix_euid())


@unittest.skipUnless(os.name == "nt", WINDOWS_ONLY)
class WindowsChildEnvTests(_WindowsCases, unittest.TestCase):
    pass


@unittest.skipIf(os.path is ntpath, "a Windows host reads paths with ntpath itself and runs WindowsChildEnvTests")
class WindowsPathRulesTests(_WindowsCases, unittest.TestCase):
    """The same cases with ``policy`` reading ``os.name`` as ``nt`` and paths through ``ntpath``."""

    def setUp(self) -> None:
        patcher = mock.patch.object(policy, "os", _windows_os())
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_home_with_no_drive_is_refused_where_ntpath_says_it_is_not_absolute(self) -> None:
        # Python 3.13 and later: ntpath.isabs("/route/home") is False, so a drive-less home is refused.
        # Python 3.12 still reads it as absolute and builds. Either way the answer follows ntpath.isabs.
        if ntpath.isabs("/route/home"):
            env = build_child_env("codex", home="/route/home", auth_mode="subscription", parent=_parent())
            self.assertEqual("/route/home", env["USERPROFILE"])
            return
        with self.assertRaises(EnvRefused) as caught:
            build_child_env("codex", home="/route/home", auth_mode="subscription", parent=_parent())
        self.assertEqual(("HOME", "home_unsafe"), (caught.exception.name, caught.exception.cause))

    def test_the_home_is_split_by_ntpath_rules(self) -> None:
        for home in ("C:\\route\\..\\etc", "C:/route/../etc", "C:\\route\\home\\..", "C:\\", "\\\\server\\share"):
            with self.subTest(home=home):
                with self.assertRaises(EnvRefused) as caught:
                    build_child_env("codex", home=home, auth_mode="subscription", parent=_parent())
                self.assertEqual(("HOME", "home_unsafe"), (caught.exception.name, caught.exception.cause))
        for home in ("C:\\route\\home\\", "C:/route/home", "C:\\route\\.\\home", "\\\\server\\share\\home"):
            with self.subTest(home=home):
                env = build_child_env("codex", home=home, auth_mode="subscription", parent=_parent())
                self.assertEqual(home, env["USERPROFILE"])
                self.assertEqual(ntpath.join(home, "AppData", "Local"), env["LOCALAPPDATA"])


@unittest.skipIf(os.name == "nt", "simulation for POSIX hosts; a Windows host runs WindowsChildEnvTests")
class SimulatedWindowsEnvTests(unittest.TestCase):
    def test_the_suite_passes_under_the_simulated_windows_harness(self) -> None:
        from recursion_core.child_env.tests.test_simulated_windows import simulate

        result = simulate(str(Path(__file__).resolve()))
        bad = [f"{kind}: {row['test']}: {row['exception']}"
               for kind in ("errors", "failures") for row in result[kind]]
        self.assertEqual([], bad, f"{result['run']} run, {result['skipped']} skipped")
        # Nine WindowsChildEnvTests methods. The driver class itself is skipped in the child.
        self.assertGreaterEqual(result["run"], 8)
        for name in (
            "WindowsChildEnvTests.test_allow_list_drops_the_canary_and_sets_the_route_home",
            "WindowsChildEnvTests.test_two_spellings_of_one_name_are_refused",
            "WindowsChildEnvTests.test_spawn_still_refuses_platform_unsupported",
        ):
            self.assertNotIn(name, result["skipped_tests"])


if __name__ == "__main__":
    unittest.main()
