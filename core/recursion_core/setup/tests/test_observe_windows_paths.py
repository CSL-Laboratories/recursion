"""Windows state path case and separator normalization tests for ``setup.observe``."""

from __future__ import annotations

import io
import json
import ntpath
import os
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock, skipUnless

from recursion_core.setup import _observe_paths as paths
from recursion_core.setup import observe


def _login_ok(argv):
    if list(argv) == ["claude", "auth", "status"]:
        return 0
    if list(argv) == ["codex", "login", "status"]:
        return 1
    raise AssertionError(argv)


class NtPathHelperTests(unittest.TestCase):
    def setUp(self):
        self.nt_os = SimpleNamespace(path=ntpath, sep="\\")

    def test_has_dot_part_folds_forward_slashes(self):
        self.assertTrue(paths.has_dot_part("C:/Users/Home/./state", self.nt_os))
        self.assertTrue(paths.has_dot_part("C:/Users/Home/new/../state", self.nt_os))
        self.assertFalse(paths.has_dot_part("C:/Users/Home/.local/state", self.nt_os))

    def test_text_under_and_same_norm_path_fold_case_and_separators(self):
        self.assertTrue(paths.text_under("C:/Users/HOME/.local/state", r"C:\Users\Home", self.nt_os))
        self.assertFalse(paths.text_under(r"C:\Users\HomeElsewhere\.local", r"C:\Users\Home", self.nt_os))
        self.assertTrue(paths.same_norm_path("C:/Users/HOME", r"C:\Users\Home", self.nt_os))


@skipUnless(sys.platform == "win32" and os.name == "nt" and os.path is ntpath, "Windows native path semantics only")
class WindowsStatePathTests(unittest.TestCase):
    def test_missing_state_parents_under_a_differently_cased_home_are_created(self):
        with tempfile.TemporaryDirectory() as root:
            home = os.path.join(root, "Home")
            os.mkdir(home)
            state = os.path.join(root, "HOME", ".local", "state")
            out = io.StringIO()
            code = observe.command(out, home=home, project=home, state_home=state, runner=_login_ok)
            self.assertEqual(code, 0, out.getvalue())
            record = os.path.join(home, ".local", "state", "recursion", "observe", "record.json")
            with open(record, encoding="ascii") as handle:
                self.assertEqual(json.load(handle)["code"], "ok")

    def test_forward_slash_dot_components_are_refused_before_any_work(self):
        for part in (".", "new/.."):
            with self.subTest(part=part), tempfile.TemporaryDirectory() as home:
                state = home.replace("\\", "/") + "/" + part + "/state"
                out = io.StringIO()
                runner = mock.Mock(return_value=0)
                code = observe.command(out, home=home, project=home, state_home=state, runner=runner)
                self.assertEqual(code, 1, out.getvalue())
                self.assertEqual(json.loads(out.getvalue())["code"], "state_home_unknown")
                runner.assert_not_called()
                self.assertEqual(os.listdir(home), [])

    def test_a_similarly_named_sibling_does_not_allow_missing_parents(self):
        with tempfile.TemporaryDirectory() as root:
            home = os.path.join(root, "Home")
            os.mkdir(home)
            state = os.path.join(root, "HomeElsewhere", ".local", "state")
            out = io.StringIO()
            code = observe.command(out, home=home, project=home, state_home=state, runner=_login_ok)
            self.assertEqual(code, 1, out.getvalue())
            self.assertEqual(json.loads(out.getvalue())["code"], "filesystem_error")
            self.assertEqual(os.listdir(root), ["Home"])

    def test_a_linked_home_spelled_in_another_case_is_taken_as_the_base(self):
        with tempfile.TemporaryDirectory() as root:
            home = os.path.join(root, "Home")
            os.mkdir(home)
            state = os.path.join(root, "HOME", ".local", "state")
            folded = os.path.normcase(home)
            real_lstat = os.lstat
            real_islink = os.path.islink

            def is_home(path):
                return os.path.normcase(os.path.normpath(path)) == folded

            def lstat(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if not is_home(path):
                    return info
                # The home reads as the link a linked home is; making a real link needs privilege here.
                return os.stat_result((stat.S_IFLNK | 0o777,) + tuple(info)[1:])

            with mock.patch.object(os, "lstat", lstat), mock.patch.object(
                os.path, "islink", lambda path: is_home(path) or real_islink(path)
            ):
                observe._ensure_dir(state, home=home, tighten=False, base=home)
            self.assertTrue(os.path.isdir(os.path.join(home, ".local", "state")))


if __name__ == "__main__":
    unittest.main()
