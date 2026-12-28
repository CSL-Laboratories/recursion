"""Security hardening tests for daemon_install layout symlink/NUL guards and unit PassEnvironment handling."""

from __future__ import annotations

import os
import posixpath
import stat
import tempfile
import unittest
from contextlib import ExitStack
from unittest import mock

from recursion_core.daemon_install import InstallRefused, layout, unit


class _FakeStat:
    def __init__(self, st_mode: int, st_uid: int) -> None:
        self.st_mode = st_mode
        self.st_uid = st_uid


class _PosixFsHarness:
    """Deterministic POSIX filesystem model for cross-platform layout verification."""

    def __init__(self, uid: int = 1000) -> None:
        self.uid = uid
        self.dirs: dict[str, int] = {}
        self.dir_modes: dict[str, int] = {}
        self.links: dict[str, tuple[str, int]] = {}
        self.lstat_calls: list[str] = []

    def add_dir(self, path: str, *, uid: int | None = None, mode: int = 0o700) -> None:
        norm = posixpath.normpath(path)
        self.dirs[norm] = self.uid if uid is None else uid
        self.dir_modes[norm] = mode

    def add_link(self, path: str, target: str, *, uid: int | None = None) -> None:
        norm = posixpath.normpath(path)
        self.links[norm] = (target, self.uid if uid is None else uid)

    def _lookup(self, path: str) -> str:
        cur = "/"
        parts = [p for p in path.split("/") if p]
        for idx, part in enumerate(parts):
            if part == ".":
                continue
            if part == "..":
                cur = posixpath.dirname(cur)
                continue
            nxt = posixpath.join(cur, part)
            if idx + 1 < len(parts):
                if nxt in self.links:
                    target, _ = self.links[nxt]
                    cur = posixpath.normpath(target if target.startswith("/") else posixpath.join(cur, target))
                    if cur not in self.dirs:
                        raise FileNotFoundError(path)
                elif nxt in self.dirs:
                    cur = nxt
                else:
                    raise FileNotFoundError(path)
            else:
                if nxt in self.dirs or nxt in self.links:
                    return nxt
                raise FileNotFoundError(path)
        return cur

    def lexists(self, path: str) -> bool:
        try:
            self._lookup(path)
            return True
        except FileNotFoundError:
            return False

    def lstat(self, path: str) -> _FakeStat:
        self.lstat_calls.append(path)
        norm = self._lookup(path)
        if norm in self.links:
            _, owner = self.links[norm]
            return _FakeStat(stat.S_IFLNK | 0o777, owner)
        if norm in self.dirs:
            return _FakeStat(stat.S_IFDIR | self.dir_modes[norm], self.dirs[norm])
        raise FileNotFoundError(path)

    def readlink(self, path: str) -> str:
        norm = posixpath.normpath(path)
        if norm not in self.links:
            raise OSError(f"not a link: {path}")
        return self.links[norm][0]

    def enter(self, stack: ExitStack) -> None:
        stack.enter_context(mock.patch.object(layout.os, "geteuid", return_value=self.uid, create=True))
        stack.enter_context(mock.patch.object(layout.os, "sep", "/"))
        stack.enter_context(mock.patch.object(layout.os, "lstat", side_effect=self.lstat))
        stack.enter_context(mock.patch.object(layout.os, "readlink", side_effect=self.readlink))
        stack.enter_context(mock.patch.object(layout.os.path, "isabs", side_effect=posixpath.isabs))
        stack.enter_context(mock.patch.object(layout.os.path, "dirname", side_effect=posixpath.dirname))
        stack.enter_context(mock.patch.object(layout.os.path, "join", side_effect=posixpath.join))
        stack.enter_context(mock.patch.object(layout.os.path, "relpath", side_effect=posixpath.relpath))
        stack.enter_context(mock.patch.object(layout.os.path, "normpath", side_effect=posixpath.normpath))
        stack.enter_context(mock.patch.object(layout.os.path, "lexists", side_effect=self.lexists))
        stack.enter_context(
            mock.patch.object(layout.os.path, "realpath", side_effect=AssertionError("realpath must not run"))
        )


class ChosenStateHomeHardeningTests(unittest.TestCase):
    def _base_fs(self) -> _PosixFsHarness:
        fs = _PosixFsHarness(uid=1000)
        fs.add_dir("/", uid=0, mode=0o755)
        fs.add_dir("/home", uid=0, mode=0o755)
        fs.add_dir("/home/me", uid=1000, mode=0o700)
        fs.add_dir("/home/me/.local", uid=1000, mode=0o700)
        fs.add_dir("/home/me/.local/state", uid=1000, mode=0o700)
        fs.add_dir("/tmp", uid=0, mode=0o1777)
        fs.add_dir("/tmp/case", uid=1000, mode=0o700)
        return fs

    def test_chosen_state_home_refuses_nul_bytes_and_non_strings_before_walk(self) -> None:
        self.assertIsNone(layout.chosen_state_home("/home/me", None))
        self.assertIsNone(layout.chosen_state_home("/home/me", ""))

        for bad in ("/tmp/bad\x00dir", r"C:\tmp\bad\x00dir".replace("\\x00", "\x00")):
            with self.subTest(bad=bad):
                with self.assertRaises(InstallRefused) as ctx:
                    layout.chosen_state_home("/home/me", bad)
                self.assertEqual(ctx.exception.kind, "state_home_invalid")

        with self.assertRaises(InstallRefused) as type_ctx:
            layout.chosen_state_home("/home/me", 123)  # type: ignore[arg-type]
        self.assertEqual(type_ctx.exception.kind, "roots")

        with self.assertRaises(InstallRefused) as rel_ctx:
            layout.chosen_state_home("/home/me", "relative/state")
        self.assertEqual(rel_ctx.exception.kind, "state_home_relative")

    def test_directory_root_refuses_nul_bytes(self) -> None:
        with mock.patch.object(layout.os, "geteuid", return_value=1000, create=True), \
                mock.patch.object(layout.os.path, "isabs", return_value=True):
            with self.assertRaises(InstallRefused) as ctx:
                layout._directory_root("/home/me\x00evil")
            self.assertEqual(ctx.exception.kind, "folder_untrusted")

    def test_chosen_state_home_refuses_attacker_symlink_pointing_to_default(self) -> None:
        fs = self._base_fs()
        fs.add_link("/tmp/case/evil-link", "/home/me/.local/state", uid=2000)

        with ExitStack() as stack:
            fs.enter(stack)
            with self.assertRaises(InstallRefused) as ctx:
                layout.chosen_state_home("/home/me", "/tmp/case/evil-link")
            self.assertEqual(ctx.exception.kind, "folder_untrusted")
            self.assertIn("link another user owns", ctx.exception.detail)

    def test_chosen_state_home_refuses_world_writable_parent_of_link_to_default(self) -> None:
        fs = self._base_fs()
        fs.add_dir("/tmp/case/open", uid=1000, mode=0o777)
        fs.add_link("/tmp/case/open/link", "/home/me/.local/state", uid=1000)

        with ExitStack() as stack:
            fs.enter(stack)
            with self.assertRaises(InstallRefused) as ctx:
                layout.chosen_state_home("/home/me", "/tmp/case/open/link")
            self.assertEqual(ctx.exception.kind, "folder_untrusted")
            self.assertIn("not sticky", ctx.exception.detail)

    def test_chosen_state_home_refuses_climbing_missing_tail_matching_default(self) -> None:
        fs = self._base_fs()
        with ExitStack() as stack:
            fs.enter(stack)
            with self.assertRaises(InstallRefused) as ctx:
                layout.chosen_state_home("/home/me", "/home/me/.local/state/missing/..")
            self.assertEqual(ctx.exception.kind, "folder_untrusted")

    def test_chosen_state_home_resolves_trusted_links_and_compares_without_realpath(self) -> None:
        fs = self._base_fs()
        fs.add_link("/tmp/case/my-default-link", "/home/me/.local/state", uid=1000)
        fs.add_dir("/tmp/case/custom-target", uid=1000, mode=0o700)
        fs.add_link("/tmp/case/my-custom-link", "/tmp/case/custom-target", uid=1000)

        with ExitStack() as stack:
            fs.enter(stack)
            self.assertIsNone(layout.chosen_state_home("/home/me", "/tmp/case/my-default-link"))
            self.assertIsNone(layout.chosen_state_home("/home/me", "/home/me/.local/state"))
            self.assertEqual(
                layout.chosen_state_home("/home/me", "/tmp/case/my-custom-link"),
                "/tmp/case/custom-target",
            )
            self.assertEqual(
                layout.state_home("/home/me", "/tmp/case/my-custom-link/sub"),
                "/tmp/case/custom-target/sub",
            )

    def test_chosen_state_home_allows_clean_custom_path_when_unused_default_is_untrusted(self) -> None:
        fs = self._base_fs()
        fs.add_dir("/home/me/.local/state", uid=2000, mode=0o777)
        fs.add_dir("/tmp/case/clean", uid=1000, mode=0o700)

        with ExitStack() as stack:
            fs.enter(stack)
            self.assertEqual(layout.chosen_state_home("/home/me", "/tmp/case/clean"), "/tmp/case/clean")

    def test_directory_root_collapses_dot_and_dotdot_during_walk(self) -> None:
        fs = self._base_fs()
        fs.add_dir("/home/me/sub", uid=1000, mode=0o700)

        with ExitStack() as stack:
            fs.enter(stack)
            resolved = layout._directory_root("/home/me/sub/.././sub")
            self.assertEqual(resolved, "/home/me/sub")
        self.assertEqual(
            fs.lstat_calls,
            ["/", "/home", "/home/me", "/home/me/sub", "/home/me/sub/..", "/home/me/.", "/home/me/sub", "/home/me/sub"],
        )

    @unittest.skipUnless(os.name == "posix" and hasattr(os, "geteuid") and hasattr(os, "symlink"),
                         "live POSIX symlink proof")
    def test_live_posix_untrusted_symlink_to_default_is_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="layout-sym-") as tmp:
            root = os.path.realpath(tmp)
            os.chmod(root, 0o700)
            home = os.path.join(root, "home")
            default = os.path.join(home, ".local", "state")
            os.makedirs(default, 0o700)
            link = os.path.join(root, "attacker-link")
            os.symlink(default, link)
            real_lstat = os.lstat

            def spoof_owner(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if os.fspath(path) == link:
                    fields = list(info[:10])
                    fields[4] = os.geteuid() + 1
                    return os.stat_result(fields)
                return info

            with mock.patch("os.lstat", side_effect=spoof_owner):
                with self.assertRaises(InstallRefused) as ctx:
                    layout.chosen_state_home(home, link)
            self.assertEqual(ctx.exception.kind, "folder_untrusted")
            self.assertIn("link another user owns", ctx.exception.detail)


class UnitPassEnvironmentHomeHardeningTests(unittest.TestCase):
    def _eval(self, unit_text: str, home: str = "/home/me", state_home: str | None = None) -> str | None:
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(unit.os.path, "isabs", side_effect=posixpath.isabs))
            stack.enter_context(mock.patch.object(unit.os.path, "realpath", side_effect=posixpath.normpath))
            stack.enter_context(mock.patch.object(layout.os.path, "join", side_effect=posixpath.join))
            return unit.state_elsewhere(unit_text.encode("utf-8"), home, state_home)

    def test_explicit_environment_home_takes_precedence_over_pass_environment(self) -> None:
        default_home_unit = "[Service]\nEnvironment=HOME=%h\nPassEnvironment=HOME\nExecStart=/old\n"
        self.assertIsNone(self._eval(default_home_unit, "/home/me", None))
        self.assertEqual(
            self._eval(default_home_unit, "/home/me", "/custom/state"),
            "sets no XDG_STATE_HOME, so the daemon keeps its state under /home/me/.local/state, "
            "not under the chosen /custom/state",
        )

        for pass_line in ("PassEnvironment=HOME", "PassEnvironment=FOO HOME BAR"):
            custom_home_unit = f"[Service]\nEnvironment=HOME=/srv/svc\n{pass_line}\nExecStart=/old\n"
            with self.subTest(pass_line=pass_line):
                self.assertIsNone(self._eval(custom_home_unit, "/home/me", "/srv/svc/.local/state"))
                self.assertEqual(
                    self._eval(custom_home_unit, "/home/me", None),
                    "sets HOME=/srv/svc, so the daemon's default state folder is under it",
                )
                self.assertEqual(
                    self._eval(custom_home_unit, "/home/me", "/custom/state"),
                    "sets HOME=/srv/svc, so the daemon keeps its state under /srv/svc/.local/state, "
                    "not under the chosen /custom/state",
                )

        for bad_home in ("relative/home", "%u/svc"):
            bad_unit = f"[Service]\nEnvironment=HOME={bad_home}\nPassEnvironment=HOME\nExecStart=/old\n"
            with self.subTest(bad_home=bad_home):
                self.assertEqual(
                    self._eval(bad_unit, "/home/me", None),
                    f"sets HOME={bad_home}, so the daemon's default state folder is under it",
                )

        reset_unit = "[Service]\nEnvironment=HOME=%h\nEnvironment=\nPassEnvironment=HOME\nExecStart=/old\n"
        self.assertIsNone(self._eval(reset_unit, "/home/me", None))
        self.assertEqual(
            self._eval(reset_unit, "/home/me", "/custom/state"),
            "passes the user manager's own HOME to the daemon (PassEnvironment)",
        )

    def test_pass_environment_home_with_chosen_state_home_reports_pass_environment(self) -> None:
        for directive in ("PassEnvironment=HOME", "PassEnvironment=FOO HOME BAR"):
            with self.subTest(directive=directive):
                text = f"[Service]\n{directive}\nExecStart=/old\n"
                why = self._eval(text, "/home/me", "/custom/state")
                self.assertEqual(why, "passes the user manager's own HOME to the daemon (PassEnvironment)")

    def test_valued_unset_environment_home_without_assignment_is_refused(self) -> None:
        text = "[Service]\nUnsetEnvironment=HOME=/srv/other\nExecStart=/old\n"
        why = self._eval(text, "/home/me", None)
        self.assertIsNotNone(why)
        self.assertIn("UnsetEnvironment=HOME=/srv/other", why)
        self.assertIn("cannot be told", why)

    def test_pass_environment_home_resets_and_explicit_xdg_still_behave_consistently(self) -> None:
        # Bare PassEnvironment=HOME alone on the default state home remains accepted.
        self.assertIsNone(self._eval("[Service]\nPassEnvironment=HOME\nExecStart=/old\n", "/home/me", None))
        # Empty PassEnvironment= clears earlier PassEnvironment=HOME.
        self.assertIsNone(
            self._eval(
                "[Service]\nEnvironment=HOME=/srv/svc\nPassEnvironment=HOME\nPassEnvironment=\nExecStart=/old\n",
                "/home/me",
                "/srv/svc/.local/state",
            )
        )
        # Bare UnsetEnvironment=HOME drops PassEnvironment=HOME and Environment=HOME.
        self.assertIsNone(
            self._eval(
                "[Service]\nEnvironment=HOME=/srv/svc\nPassEnvironment=HOME\nUnsetEnvironment=HOME\nExecStart=/old\n",
                "/home/me",
                None,
            )
        )
        # Explicit XDG_STATE_HOME matching expected takes precedence over PassEnvironment=HOME.
        self.assertIsNone(
            self._eval(
                "[Service]\nEnvironment=XDG_STATE_HOME=/custom/state\nPassEnvironment=HOME\nExecStart=/old\n",
                "/home/me",
                "/custom/state",
            )
        )
        # PassEnvironment=HOME XDG_STATE_HOME still reports XDG_STATE_HOME first.
        why = self._eval("[Service]\nPassEnvironment=HOME XDG_STATE_HOME\nExecStart=/old\n", "/home/me", None)
        self.assertEqual(why, "passes the user manager's own XDG_STATE_HOME to the daemon (PassEnvironment)")

    def test_pass_environment_home_respects_exact_valued_home_unset(self) -> None:
        exact_cases = (
            "[Service]\nEnvironment=HOME=%h\nUnsetEnvironment=HOME=%h\nPassEnvironment=HOME\nExecStart=/old\n",
            "[Service]\nPassEnvironment=HOME\nEnvironment=HOME=%h/svc\nUnsetEnvironment=HOME=/home/me/svc\nExecStart=/old\n",
            "[Service]\nPassEnvironment=HOME\nEnvironment=HOME=/home/me/svc\nUnsetEnvironment=HOME=%h/svc\nExecStart=/old\n",
        )
        for text in exact_cases:
            with self.subTest(text=text):
                self.assertIsNone(self._eval(text, "/home/me", None))
                for target in ("/custom/state", "/home/me/svc/.local/state"):
                    why_custom = self._eval(text, "/home/me", target)
                    self.assertEqual(why_custom, "passes the user manager's own HOME to the daemon (PassEnvironment)")

        # Non-matching valued unset leaves Environment=HOME active and overriding PassEnvironment=HOME.
        non_matching = (
            "[Service]\nPassEnvironment=HOME\nEnvironment=HOME=%h/svc\n"
            "UnsetEnvironment=HOME=/home/me/other\nExecStart=/old\n"
        )
        self.assertIsNone(self._eval(non_matching, "/home/me", "/home/me/svc/.local/state"))
        self.assertEqual(
            self._eval(non_matching, "/home/me", None),
            "sets HOME=%h/svc, so the daemon's default state folder is under it",
        )
        self.assertEqual(
            self._eval(non_matching, "/home/me", "/custom/state"),
            "sets HOME=%h/svc, so the daemon keeps its state under /home/me/svc/.local/state, "
            "not under the chosen /custom/state",
        )

        # Unexpanded specifier in valued unset still fails conservatively.
        indet = (
            "[Service]\nPassEnvironment=HOME\nEnvironment=HOME=%h/svc\n"
            "UnsetEnvironment=HOME=/home/%u/svc\nExecStart=/old\n"
        )
        why_indet = self._eval(indet, "/home/me", None)
        self.assertIsNotNone(why_indet)
        self.assertIn("UnsetEnvironment=HOME=/home/%u/svc", why_indet)
        self.assertIn("cannot be told", why_indet)


if __name__ == "__main__":
    unittest.main()
