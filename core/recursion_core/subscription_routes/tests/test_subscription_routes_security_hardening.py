"""Subscription routes fail closed, with a typed refusal, on what they cannot read or were wrongly given.

* An own login store with a part that cannot be listed or read refuses: a link out could be hidden there.
* A route home whose ``.config`` (or another store's parent) cannot be read refuses: a store could be there.
* One failed lookup of a store, at any point of ``check_route``, refuses: no second look can call it absent.
* ``argv[0]`` is the program's name and never binds a model.
* ``nous_proxy_doctor`` never raises on, or reads letter by letter, a bad ``interactive_users``.
* A wrong type or an unreadable package file is the module's own refusal, never a raw exception.

Every case runs on every host. Where the host does not enforce a file mode (Windows, or root) the same
``PermissionError`` is injected at the ``os`` call that would raise it. Every value is made up; no engine,
login store, provider or network is touched and nothing launches.
"""

from __future__ import annotations

import contextlib
import errno
import os
import shutil
import stat
import tempfile
import types
import unittest
from collections import UserDict
from pathlib import Path
from unittest import mock

from recursion_core.child_env import EnvRefused
from recursion_core.subscription_routes import (
    OwnLoopRouteRefused,
    RouteDecision,
    SubscriptionRouteRefused,
    WrapperInstall,
    WrapperPinRefused,
    check_antigravity_route,
    check_copilot_own_loop,
    check_cursor_route,
    check_nous_own_loop,
    check_route,
    guard_then_spawn,
    launch_env,
    measure_antigravity_pin,
    measure_package_pin,
    nous_proxy_doctor,
    policy,
    validated_launch,
    wrapper_pin,
)

FAKE = "fake-value-not-a-credential"
MODEL = "chatgpt/m"
HOME = os.path.join(os.path.abspath(os.sep), "route-home-that-is-not-there")
BASE = {"PATH": "/usr/bin:/bin", "HOME": HOME}
API_KEY_PROFILE = {"provider": "openai", "auth": "api_key", "credential_env": "OPENAI_API_KEY"}
SIGN_IN_PROFILE = {"provider": "chatgpt", "auth": "subscription", "method": "sign_in_with_chatgpt", "model": MODEL}
GOOD_URL = "http://127.0.0.1:8645/v1"


def nous(**changes: object) -> dict:
    return {"engine": "nous", "auth": "subscription", "method": "hermes_local_proxy", "base_url": GOOD_URL, **changes}


def copilot() -> dict:
    return {"engine": "copilot", "auth": "subscription", "method": "copilot_cli_sign_in"}


def _inside(real: str, root: str) -> bool:
    """``policy._within`` for either separator: the policy itself runs on POSIX only."""

    real, root = os.path.normcase(real), os.path.normcase(root)
    return real == root or real.startswith(root.rstrip(os.sep) + os.sep)


def _denied(path: object) -> PermissionError:
    return PermissionError(13, "Permission denied", str(path))


class _Case(unittest.TestCase):
    """A raw exception is a failed assertion that names its type (never its text), not a test error."""

    def refusal(self, kind: type, call, *args, **kwargs):
        try:
            call(*args, **kwargs)
        except kind as exc:
            return exc
        except Exception as exc:
            raise AssertionError(f"raw {type(exc).__name__}, not {kind.__name__}") from None
        raise AssertionError(f"taken, not refused with {kind.__name__}")

    def value(self, call, *args, **kwargs):
        try:
            return call(*args, **kwargs)
        except Exception as exc:
            raise AssertionError(f"raised {type(exc).__name__}") from None


class _Scratch(_Case):
    def setUp(self) -> None:
        self.root = Path(os.path.realpath(tempfile.mkdtemp(prefix="subsec-")))
        self.addCleanup(shutil.rmtree, self.root, True)


class _StoreCase(_Scratch):
    def setUp(self) -> None:
        super().setUp()
        within = mock.patch.object(policy, "_within", _inside)
        within.start()
        self.addCleanup(within.stop)

    @contextlib.contextmanager
    def failing(self, call: str, *paths: Path):
        """``os.<call>`` raises PermissionError on each of ``paths`` and works as before on any other."""

        real, refused = getattr(os, call), {os.path.normcase(path) for path in paths}

        def fake(path=".", *args, **kwargs):
            if os.path.normcase(str(path)) in refused:
                raise _denied(path)
            return real(path, *args, **kwargs)

        with mock.patch.object(os, call, fake):
            yield


class UnreadableOwnStoreTests(_StoreCase):
    def setUp(self) -> None:
        super().setUp()
        self.home = self.root / "home"
        self.store = self.home / ".pi"
        self.locked = self.store / "agent" / "locked"
        self.locked.mkdir(parents=True)
        (self.store / "auth.json").write_text("{}", encoding="ascii")
        (self.locked / "inner").write_text("x", encoding="ascii")

    def check(self, entry: str = ".pi") -> None:
        policy._check_own_store("pi", str(self.home), str(self.home), entry)

    def assertUnreadable(self, entry: str = ".pi") -> None:
        exc = self.refusal(SubscriptionRouteRefused, self.check, entry)
        self.assertEqual((exc.engine, exc.cause, exc.detail), ("pi", "own_store_unreadable", entry))
        self.assertNotIn(str(self.root), str(exc))
        self.assertTrue(exc.__suppress_context__)

    def test_a_directory_with_no_mode_bits_that_hides_a_link_out_refuses(self) -> None:
        outside = self.root / "operator"
        outside.mkdir()
        with contextlib.suppress(OSError, NotImplementedError):  # a Windows account may not make links
            os.symlink(outside, self.locked / "out", target_is_directory=True)
        os.chmod(self.locked, 0)
        self.addCleanup(os.chmod, self.locked, 0o700)
        try:
            os.listdir(self.locked)
            guard = self.failing("scandir", self.locked)  # Windows or root: the mode is not enforced
        except PermissionError:
            guard = contextlib.nullcontext()
        with guard:
            self.assertUnreadable()

    def test_every_level_that_cannot_be_listed_refuses(self) -> None:
        for entry in (".pi", ".pi/auth.json", ".pi/auth.json/below-a-file", ".local/share/opencode"):
            self.value(self.check, entry)  # readable, or absent: still taken
        for path in (self.store, self.store / "agent", self.locked):
            with self.subTest(path=path.name), self.failing("scandir", path):
                self.assertUnreadable()

    def test_a_listing_that_fails_part_way_refuses(self) -> None:
        real = os.scandir

        class Broken:
            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

            def __iter__(self):
                return self

            def __next__(self):
                raise OSError(5, "Input/output error")

        with mock.patch.object(os, "scandir", lambda p=".": Broken() if str(p) == str(self.locked) else real(p)):
            self.assertUnreadable()

    def test_an_entry_that_is_listed_but_cannot_be_read_refuses(self) -> None:
        # Mode 0400: the names list, and islink answers False for each of them.
        with self.failing("lstat", self.locked / "inner"):
            self.assertUnreadable()

    def test_a_store_behind_an_unreadable_parent_is_not_absent(self) -> None:
        entry = ".local/share/opencode"
        (self.home / entry).mkdir(parents=True)
        with self.failing("lstat", self.home / ".local" / "share" / "opencode"):
            self.assertUnreadable(entry)

    def test_a_link_whose_target_cannot_be_read_refuses(self) -> None:
        item, target = str(self.locked / "inner"), str(self.home / "elsewhere" / "leaf")
        real_lstat, real_realpath = os.lstat, os.path.realpath

        def fake_lstat(path, *args, **kwargs):
            if str(path) == target:
                raise _denied(path)
            if str(path) == item:
                return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_reparse_tag=0, st_file_attributes=0)
            return real_lstat(path, *args, **kwargs)

        def fake_realpath(path, *args, **kwargs):
            return target if str(path) == item else real_realpath(path, *args, **kwargs)

        with mock.patch.object(os, "lstat", fake_lstat), mock.patch.object(os.path, "realpath", fake_realpath):
            self.assertUnreadable()
        # realpath hides one failed read of the link and gives the link's own path back: it still leads out.
        passes = iter([item, str(self.root / "operator")])
        with mock.patch.object(os, "lstat", fake_lstat), mock.patch.object(
                os.path, "realpath", lambda p, *a, **k: next(passes) if str(p) == item else real_realpath(p, *a, **k)):
            self.assertEqual(self.refusal(SubscriptionRouteRefused, self.check).cause,
                             "own_store_links_outside_route_home")


class _PosixOs:
    """``policy``'s view of ``os`` on any host: a POSIX account that owns a private route home.

    Only the platform name, the user id and the route home's own owner and mode are supplied. Every other
    name, and ``lstat`` of every other path, is the host's (looked up at the call, so an injected error shows).
    """

    name = "posix"

    def __init__(self, home: Path) -> None:
        self._home = str(home)

    def __getattr__(self, name: str):
        return getattr(os, name)

    def geteuid(self) -> int:
        return os.lstat(self._home).st_uid

    def lstat(self, path, *args, **kwargs):
        info = os.lstat(path, *args, **kwargs)
        if str(path) != self._home:
            return info
        return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=info.st_uid)


class UnreadableRouteHomeTests(_StoreCase):
    """``_check_home``: "cannot tell" is not "absent" for any store entry, a Claude Code one included."""

    def setUp(self) -> None:
        super().setUp()
        self.home = self.root / "home"
        self.config = self.home / ".config"
        self.config.mkdir(parents=True)
        for name, value in (("os", _PosixOs(self.home)), ("pwd", None)):
            patch = mock.patch.object(policy, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def check(self, engine: str = "pi", own: tuple = ()) -> None:
        policy._check_home(engine, {"HOME": str(self.home)}, str(self.home), {}, None, own)

    def assertCause(self, cause: str, detail: str, engine: str = "pi", own: tuple = ()) -> None:
        exc = self.refusal(SubscriptionRouteRefused, self.check, engine, own)
        self.assertEqual((exc.engine, exc.cause, exc.detail), (engine, cause, detail))
        self.assertNotIn(str(self.root), str(exc))

    @contextlib.contextmanager
    def config_mode_not_enforced(self):
        """What a mode 0 ``.config`` does, for a host that does not enforce it (Windows, or root)."""

        real = os.path.lexists  # on Windows this may be C code that calls no os.lstat
        with self.failing("lstat", self.config / "claude", self.config / "opencode"), \
                mock.patch.object(os.path, "lexists", lambda p: ".config" not in str(p) and real(p)):
            yield

    def test_an_unreadable_config_that_hides_a_claude_store_refuses(self) -> None:
        (self.config / "claude").mkdir()
        self.assertCause("claude_store_in_route_home", ".config/claude")  # readable: as before
        os.chmod(self.config, 0)
        self.addCleanup(os.chmod, self.config, 0o700)
        try:
            os.lstat(self.config / "claude")
            guard = self.config_mode_not_enforced
        except PermissionError:
            guard = contextlib.nullcontext
        for engine, own in (("pi", ()), *policy.OWN_STORE_ENTRIES.items()):
            with self.subTest(engine=engine, own=own), guard():
                self.assertCause("own_store_unreadable", ".config/claude", engine, own)

    def test_every_store_entry_that_cannot_be_told_from_absent_refuses(self) -> None:
        self.value(self.check)  # a clean home is still taken
        for entry in (*policy.CLAUDE_STORE_ENTRIES, *policy.ENGINE_STORE_ENTRIES):
            with self.subTest(entry=entry), self.failing("lstat", self.home / entry):
                self.assertCause("own_store_unreadable", entry)

    def test_a_parent_that_cannot_be_read_refuses(self) -> None:
        with self.failing("lstat", self.home / ".local"):
            self.assertCause("own_store_unreadable", ".local/share/opencode")

    @contextlib.contextmanager
    def one_error(self, path: Path, nth: int):
        """Only the ``nth`` lookup of ``path`` fails, as EIO; ``lexists`` is a lookup that hides the error."""

        real, seen = os.lstat, []
        def fake(name, *args, **kwargs):
            if os.path.normcase(str(name)) == os.path.normcase(path):
                seen.append(name)
                if len(seen) == nth:
                    raise OSError(errno.EIO, "Input/output error")
            return real(name, *args, **kwargs)

        def lexists(name):
            with contextlib.suppress(OSError):
                return bool(fake(name))
            return False
        with mock.patch.object(os, "lstat", fake), mock.patch.object(os.path, "lexists", lexists):
            yield seen

    def test_one_transient_error_on_any_lookup_of_a_store_refuses_the_route(self) -> None:
        env = {**BASE, "HOME": str(self.home)}
        keyed = (API_KEY_PROFILE, {**env, "OPENAI_API_KEY": FAKE})
        for entry, (profile, child) in ((".config/claude", keyed), (".config/claude", (SIGN_IN_PROFILE, env)),
                                        (".config/opencode", keyed)):
            args, store = ("opencode", profile, child), self.home / entry
            self.value(check_route, *args, route_home=str(self.home))  # absent: taken
            store.mkdir()
            for nth in range(1, 5):
                with self.subTest(entry=entry, auth=profile["auth"], nth=nth), self.one_error(store, nth) as seen:
                    exc = self.refusal(SubscriptionRouteRefused, check_route, *args, route_home=str(self.home))
                    if nth == 1 or len(seen) >= nth:  # the error was met
                        self.assertEqual((exc.cause, exc.detail), ("own_store_unreadable", entry))
            store.rmdir()


class ProgramNameTests(_Case):
    def test_the_program_name_never_binds_a_model(self) -> None:
        for argv in ([MODEL, "run"], [MODEL], [f"--model={MODEL}", "run"], [f"-m{MODEL}", "run"],
                     ["--model", "run"], [MODEL, "--", MODEL]):
            with self.subTest(argv=argv):
                self.assertFalse(policy._argv_binds_model(argv, MODEL))

    def test_the_launch_refuses_before_the_launcher_runs(self) -> None:
        launcher = mock.Mock()
        decision = RouteDecision("opencode", "chatgpt", "", auth="subscription", model=MODEL,
                                 child_env=tuple(BASE.items()))
        exc = self.refusal(SubscriptionRouteRefused, policy._launch_checked, launcher, [MODEL, "run"], decision,
                           HOME, (), {})
        self.assertEqual(exc.cause, "model_not_bound")
        launcher.assert_not_called()

    def test_a_program_name_is_not_read_as_a_flag_or_a_terminator(self) -> None:
        for name in ("--model=other/x", "-mother/x", "--"):
            with self.subTest(name=name):
                self.assertTrue(policy._argv_binds_model([name, "--model", MODEL], MODEL))
        for tail in ([MODEL], ["--model", MODEL], [f"--model={MODEL}"], [f"-m{MODEL}"], ["run", "-m", MODEL, "--"]):
            with self.subTest(tail=tail):
                self.assertTrue(policy._argv_binds_model(["opencode", *tail], MODEL))
        self.assertFalse(policy._argv_binds_model([], MODEL))


class InteractiveUsersTests(_Case):
    def warnings(self, users: object, current: object = "u") -> tuple:
        record = self.value(nous_proxy_doctor, GOOD_URL, current_user=current, interactive_users=users)
        self.assertEqual((record["ok"], record["address"], record["cause"]), (True, GOOD_URL, ""))
        decision = self.value(check_nous_own_loop, nous(), BASE, current_user=current, interactive_users=users)
        self.assertEqual(decision.warnings, record["warnings"])
        return record["warnings"]

    def test_mixed_types_name_the_text_ones_and_say_the_list_was_not_all_read(self) -> None:
        for users in (["u", "eve", 5, "bob"], ("eve", b"x", "bob"), ["bob", ["eve"], {}, "eve"], ["eve", None, "bob"]):
            with self.subTest(users=users):
                warnings = self.warnings(users)
                self.assertEqual(len(warnings), 2, warnings)
                named, unknown = warnings
                self.assertTrue(named.endswith(": bob, eve"), named)
                self.assertTrue(unknown.startswith("host users unknown"), unknown)

    def test_one_plain_text_is_not_read_letter_by_letter(self) -> None:
        for users in ("eve", "u", "", b"eve", bytearray(b"eve")):
            with self.subTest(users=users):
                warnings = self.warnings(users)
                self.assertEqual(len(warnings), 1, warnings)
                self.assertTrue(warnings[0].startswith("host users unknown"), warnings)

    def test_a_value_that_cannot_be_read_warns_and_never_raises(self) -> None:
        class Hostile:
            def __iter__(self):
                raise RuntimeError(FAKE)

        for make in (lambda: 5, object, Hostile, lambda: [5], lambda: [None], lambda: (1 // n for n in (1, 0))):
            users = make()
            with self.subTest(users=type(users).__name__):
                record = self.value(nous_proxy_doctor, GOOD_URL, current_user="u", interactive_users=users)
                self.assertEqual(len(record["warnings"]), 1)
                self.assertTrue(record["warnings"][0].startswith("host users unknown"))
                self.assertNotIn(FAKE, repr(record))
        self.assertFalse(self.value(nous_proxy_doctor, 5, interactive_users=5)["ok"])

        class Name(str):
            __hash__ = None
        for users, count in (([Name("abc")], 1), ((Name("abc"), 5), 1), (["eve", Name("abc")], 2)):
            warnings = self.warnings(users, current=Name("u"))
            self.assertEqual(len(warnings), count, warnings)
            self.assertTrue(warnings[-1].startswith("host users unknown"), warnings)
        # A good list reads as before.
        self.assertEqual(self.warnings(["u", ""]), ())
        self.assertEqual(self.warnings([]), ())
        self.assertEqual(len(self.warnings({"u", "eve"})), 1)
        self.assertEqual(len(self.warnings(iter(()), current=["u"])), 0)


class TypedEnvRefusalTests(_Case):
    def assertCause(self, cause: str, call, *args, **kwargs) -> None:
        exc = self.refusal(SubscriptionRouteRefused, call, *args, **kwargs)
        self.assertEqual(exc.cause, cause)
        self.assertNotIn(FAKE, str(exc))

    def test_a_key_that_is_not_text(self) -> None:
        for key in (5, FAKE.encode("ascii"), [FAKE], {"k": FAKE}):
            with self.subTest(key=type(key).__name__):
                env = {**BASE, "OPENAI_API_KEY": key}
                self.assertCause("credential_malformed", check_route, "opencode", API_KEY_PROFILE, env, route_home=HOME)
                launcher = mock.Mock()
                self.assertCause("credential_malformed", guard_then_spawn, launcher, ["opencode"], "opencode",
                                 API_KEY_PROFILE, env, route_home=HOME)
                launcher.assert_not_called()
        for key in (None, ""):
            self.assertCause("credential_missing", check_route, "opencode", API_KEY_PROFILE,
                             {**BASE, "OPENAI_API_KEY": key}, route_home=HOME)

    def test_a_child_env_of_the_wrong_shape_in_every_check(self) -> None:
        pin = measure = object()
        checks = {
            "api_key": lambda env: check_route("opencode", API_KEY_PROFILE, env, route_home=HOME),
            "sign_in": lambda env: check_route("opencode", SIGN_IN_PROFILE, env, route_home=HOME),
            "cursor": lambda env: check_cursor_route(env, route_home=HOME, wrapper=measure),
            "antigravity": lambda env: check_antigravity_route(
                env, version="1", binary_path="b", launcher_path="l", pin=pin, route_home=HOME),
        }
        for name, check in checks.items():
            for env in (None, 5, "HOME", [("HOME", HOME)], {**BASE, 5: "x"}, {**BASE, None: "x", 5: "y"},
                        {**BASE, b"TERM": "x"}, {**BASE, "TERM": 5}):
                with self.subTest(check=name, env=env):
                    self.assertCause("child_env_malformed", check, env)

    def test_a_parent_env_that_is_not_a_mapping(self) -> None:
        for parent in (5, "HOME", ["HOME"]):
            with self.subTest(parent=parent):
                self.assertCause("parent_env_malformed", check_route, "opencode", SIGN_IN_PROFILE, BASE,
                                 route_home=HOME, parent_env=parent)

    def test_the_own_loops_refuse_a_parent_name_or_passed_value_that_is_not_text(self) -> None:
        checks = {"nous": lambda env: check_nous_own_loop(nous(), env),
                  "copilot": lambda env: check_copilot_own_loop(copilot(), env, has_copilot_login=lambda: True)}
        for engine, check in checks.items():
            for extra in ({5: "x"}, {None: "x"}, {b"PATH": "x"}, {("a",): "x"}, {"LANG": 5}):
                with self.subTest(engine=engine, extra=extra):
                    exc = self.refusal(OwnLoopRouteRefused, check, {**BASE, **extra})
                    self.assertEqual((exc.engine, exc.cause), (engine, "parent_env_malformed"))
            self.assertEqual(check({**BASE, "UNRELATED": 5}).removed_env, ("UNRELATED",))

    def test_launch_env_refuses_with_its_own_type(self) -> None:
        for env in (None, 5, "HOME", [5], {**BASE, 5: "x"}, {**BASE, None: "x"}):
            with self.subTest(env=env):
                self.assertEqual(self.refusal(EnvRefused, launch_env, env, route_home=HOME).cause, "value_malformed")

    def test_launch_env_takes_a_mapping_or_text_pairs_and_no_other_shape(self) -> None:
        def failing(*_self):
            yield ("HOME", HOME)
            raise OSError(errno.EIO, FAKE)

        mapping, pairs = (type("Failing", (base,), {"__iter__": failing}) for base in (UserDict, list))
        for env in ("", b"", [], (), ["ab"], ("ab",), [("HOME",)], [("HOME", HOME, "x")], [("HOME", 5)],
                    [(5, "x")], [{"a", "b"}], iter(BASE.items()), failing(), mapping(BASE), pairs(["ab"])):
            with self.subTest(env=type(env).__name__):
                exc = self.refusal(EnvRefused, launch_env, env, route_home=HOME)
                self.assertEqual((exc.cause, exc.__context__), ("value_malformed", None))
        with mock.patch.object(validated_launch, "build_child_env") as build:
            for env in (BASE, tuple(BASE.items()), list(BASE.items())):  # RouteDecision's snapshot is the tuple
                self.value(launch_env, env, route_home=HOME)
                self.assertEqual(build.call_args.kwargs["parent"], {"PATH": BASE["PATH"]})


class UnreadablePackageFileTests(_Scratch):
    def setUp(self) -> None:
        super().setUp()
        self.lib, self.launcher = self.root / "sub" / "lib.js", self.root / "launcher.js"
        self.lib.parent.mkdir()
        for path in (self.lib, self.launcher):
            path.write_text("v1\n", encoding="ascii")
        self.pin = measure_package_pin(str(self.launcher), str(self.root))

    def failing_open(self, path: Path):
        real = wrapper_pin._RAW_OPEN

        def fake(name, flags):
            if os.path.normcase(str(name)) == os.path.normcase(str(path)):
                raise _denied(name)
            return real(name, flags)

        return mock.patch.object(wrapper_pin, "_RAW_OPEN", fake)

    def assertUnreadable(self, detail: str, call, *args, kind=WrapperPinRefused) -> None:
        exc = self.refusal(kind, call, *args)
        self.assertEqual((exc.cause, exc.detail), ("wrapper_tree_unreadable", detail))
        self.assertNotIn(str(self.root), str(exc))

    def test_a_package_file_that_cannot_be_opened(self) -> None:
        with self.failing_open(self.lib):
            self.assertUnreadable("sub/lib.js", measure_package_pin, str(self.launcher), str(self.root))
        for path, detail in ((self.lib, "binary"), (self.launcher, "launcher")):
            with self.subTest(detail=detail), self.failing_open(path):
                self.assertUnreadable(detail, measure_antigravity_pin, "1", str(self.lib), str(self.launcher))

    def test_the_route_turns_it_into_its_own_refusal(self) -> None:
        install = WrapperInstall(str(self.launcher), str(self.root), self.pin)
        with mock.patch.object(wrapper_pin, "_require_owned_path"):
            policy._verify_wrapper("pi", install, policy._Checked())
            with self.failing_open(self.lib):
                self.assertUnreadable("sub/lib.js", policy._verify_wrapper, "pi", install, policy._Checked(),
                                      kind=SubscriptionRouteRefused)

    def test_a_read_that_fails_part_way(self) -> None:
        with mock.patch.object(wrapper_pin.os, "fstat", side_effect=OSError(5, "Input/output error")):
            self.assertUnreadable("lib.js", wrapper_pin._hash_regular, str(self.lib), "lib.js")

    def test_a_package_entry_that_is_listed_but_cannot_be_read(self) -> None:
        real = os.lstat

        def fake(path, *args, **kwargs):
            if os.path.basename(str(path)) == "lib.js":
                raise _denied(path)
            return real(path, *args, **kwargs)

        with mock.patch.object(os, "lstat", fake):
            self.assertUnreadable("sub/lib.js", measure_package_pin, str(self.launcher), str(self.root))


if __name__ == "__main__":
    unittest.main()
