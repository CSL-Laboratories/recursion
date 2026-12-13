"""A file value spelled as a directory, or walking on through a regular file, is refused before the child sees it.

The kernel opens ``ca.pem/``, ``ca.pem/.`` and ``ca.pem/../ca.pem`` with ENOTDIR, so the child could never use
them; the plain spelling of the same file, and ``..`` out of a real directory, are still accepted. POSIX only:
on Windows the owner checks do not run and every such value is refused as ``owner_check_unsupported``.
"""

from __future__ import annotations

import os
import shutil
import stat
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.child_env import policy
from recursion_core.child_env.tests import cells

CASE = "/csl-policy-case/cert.pem"


def _fake_lstat(name: str) -> SimpleNamespace:
    mode = stat.S_IFREG if name == CASE else stat.S_IFDIR
    return SimpleNamespace(st_mode=mode | 0o700, st_uid=0)


@unittest.skipIf(os.name == "nt", "POSIX rules")
class FakedSpellingTests(unittest.TestCase):
    """Each spelling alone: every name but the file is one of our 0700 directories."""

    def setUp(self) -> None:
        for patcher in (mock.patch.object(policy.os, "lstat", side_effect=_fake_lstat),
                        mock.patch.object(policy, "_posix_euid", return_value=0),
                        mock.patch.object(policy, "_owned_chain", return_value=True)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_the_plain_spelling_is_accepted(self) -> None:
        self.assertIsNone(policy._unsafe_file(CASE))
        self.assertIsNone(policy._unsafe_file("/csl-policy-case/sub/../cert.pem"))

    def test_trailing_directory_syntax_is_refused(self) -> None:
        for tail in ("/", "/.", "/./", "//"):
            with self.subTest(tail=tail):
                self.assertEqual("value_file_unsafe", policy._unsafe_file(CASE + tail))

    def test_walking_back_out_of_a_regular_file_is_refused(self) -> None:
        for spelled in (CASE + "/../cert.pem", CASE + "/../../csl-policy-case/cert.pem"):
            with self.subTest(spelled=spelled):
                self.assertEqual("value_unreadable", policy._unsafe_file(spelled))
        self.assertEqual("value_unreadable", policy._unsafe_dir(CASE + "/.."))


@unittest.skipIf(os.name == "nt", "POSIX rules")
class RealTreeTests(unittest.TestCase):
    """No fakes: the kernel's own answer for each spelling is checked next to the policy's."""

    def setUp(self) -> None:
        self.base = Path(cells.owned_tmpdir("csl-policy-trail-"))
        self.addCleanup(shutil.rmtree, self.base, True)
        (self.base / "certs").mkdir()
        (self.base / "certs").chmod(0o755)
        self.cert = self.base / "ca.pem"
        self.cert.write_text("fake\n", encoding="ascii")
        self.cert.chmod(0o644)
        os.symlink("ca.pem", self.base / "link.pem")

    def test_spellings_the_child_can_open_are_accepted(self) -> None:
        for spelled in (str(self.cert), f"{self.base}/certs/../ca.pem", f"{self.base}/link.pem"):
            with self.subTest(spelled=spelled[len(str(self.base)):]):
                with open(spelled, "rb"):
                    pass
                self.assertIsNone(policy._unsafe_file(spelled))
        self.assertIsNone(policy._unsafe_dir(f"{self.base}/certs/"))

    def test_spellings_the_child_cannot_open_are_refused(self) -> None:
        refused = {
            f"{self.cert}/": "value_file_unsafe",
            f"{self.cert}/.": "value_file_unsafe",
            f"{self.cert}/../ca.pem": "value_unreadable",
            f"{self.base}/link.pem/../ca.pem": "value_unreadable",
            f"{self.cert}/x": "value_unreadable",  # refused as before: lstat itself says ENOTDIR
        }
        for spelled, cause in refused.items():
            with self.subTest(spelled=spelled[len(str(self.base)):]):
                with self.assertRaises(NotADirectoryError), open(spelled, "rb"):
                    pass
                self.assertEqual(cause, policy._unsafe_file(spelled))
        with self.assertRaises(NotADirectoryError):
            os.listdir(f"{self.cert}/..")
        self.assertEqual("value_unreadable", policy._unsafe_dir(f"{self.cert}/.."))


if __name__ == "__main__":
    unittest.main()
