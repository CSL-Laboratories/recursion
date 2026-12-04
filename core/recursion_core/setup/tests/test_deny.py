"""The deny check answers the same however a denied file is spelled.

Each case is a made-up sign-in file in a home this test made: the name with two leading
slashes (as text and as bytes), a link to the file, a link to its folder with the file's name,
the same two links when the file is not there, a hard link, and a home spelled with two
leading slashes. The spellings denied before stay denied, a file that is not denied stays not
denied, and the check opens no file.
"""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

from recursion_core.setup import deny

_OPENED: list = []
_WATCHING: list = []


def _remember_open(event, args):
    if _WATCHING and event == "open" and args:
        try:
            _OPENED.append(args[0])
        except Exception:
            return


sys.addaudithook(_remember_open)

# Exactly two leading slashes read as one is a POSIX rule. On Windows a path begins with a drive,
# so '/' before a drive path names no file; the Windows spellings with two leading separators are
# the device prefixes tested below and share paths (\\host\share\...), which the check does not fold.
_POSIX_ONLY = unittest.skipUnless(os.sep == "/", "a POSIX spelling: Windows paths begin with a drive")


class DenySpellingTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = os.path.join(os.path.realpath(folder.name), "home")
        os.mkdir(self.home, 0o700)
        self.folder = os.path.join(self.home, ".claude")
        os.mkdir(self.folder, 0o700)
        self.secret = os.path.join(self.folder, ".credentials.json")
        with open(self.secret, "w", encoding="utf-8") as handle:
            handle.write("made up for this test")
        self.assertIn(self.secret, deny.denied_paths(self.home))

    def denied(self, path):
        return deny.is_denied(path, self.home)

    @_POSIX_ONLY
    def test_two_leading_slashes_as_text(self):
        path = "/" + self.secret
        self.assertTrue(path.startswith("//") and not path.startswith("///"))
        self.assertTrue(self.denied(path))

    @_POSIX_ONLY
    def test_two_leading_slashes_as_bytes(self):
        self.assertTrue(self.denied(os.fsencode("/" + self.secret)))

    @_POSIX_ONLY
    def test_a_home_with_two_leading_slashes_names_the_same_entries(self):
        entries = deny.denied_paths("/" + self.home)
        self.assertEqual(entries, deny.denied_paths(self.home))
        self.assertFalse(any(entry.startswith("//") for entry in entries), entries)
        self.assertTrue(deny.is_denied(self.secret, "/" + self.home))

    def test_a_link_to_the_file(self):
        pointer = os.path.join(self.home, "pointer")
        os.symlink(self.secret, pointer)
        self.assertTrue(self.denied(pointer))

    def test_a_link_to_its_folder_and_the_name(self):
        door = os.path.join(self.home, "door")
        os.symlink(self.folder, door)
        self.assertTrue(self.denied(os.path.join(door, ".credentials.json")))

    def test_a_link_to_the_file_when_the_file_is_not_there(self):
        os.remove(self.secret)
        pointer = os.path.join(self.home, "pointer")
        os.symlink(self.secret, pointer)
        self.assertTrue(self.denied(pointer))

    def test_a_link_to_its_folder_when_the_file_is_not_there(self):
        os.remove(self.secret)
        door = os.path.join(self.home, "door")
        os.symlink(self.folder, door)
        self.assertTrue(self.denied(os.path.join(door, ".credentials.json")))

    def test_a_hard_link_to_the_file(self):
        twin = os.path.join(self.home, "twin")
        os.link(self.secret, twin)
        self.assertTrue(self.denied(twin))

    def test_the_spellings_denied_before_stay_denied(self):
        # The relative spelling is taken from a working folder beside the home: Windows has no
        # relative path from a working folder on one drive to a file on another.
        elsewhere = os.path.join(os.path.dirname(self.home), "elsewhere")
        os.mkdir(elsewhere)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(elsewhere)
        bare = self.secret.lstrip("/")
        for path in ("///" + bare, self.secret + "/", self.folder + "/./.credentials.json",
                     self.folder + "/../.claude/.credentials.json", self.folder + "//.credentials.json",
                     os.path.relpath(self.secret), os.fsencode(self.secret), self.secret):
            with self.subTest(path=path):
                if os.sep != "/" and path == "///" + bare:
                    self.skipTest("a POSIX spelling: Windows paths begin with a drive")
                self.assertTrue(self.denied(path))

    def test_a_file_that_is_not_denied_stays_not_denied(self):
        notes = os.path.join(self.home, "notes.txt")
        with open(notes, "w", encoding="utf-8") as handle:
            handle.write("not a sign-in file")
        pointer = os.path.join(self.home, "to-notes")
        os.symlink(notes, pointer)
        twin = os.path.join(self.home, "notes-twin")
        os.link(notes, twin)
        for path in (notes, "/" + notes, pointer, twin, self.secret + ".bak", self.folder + "-other",
                     os.path.join(self.home, ".config", "systemd", "user", "recursion-daemon.service")):
            with self.subTest(path=path):
                self.assertFalse(self.denied(path))

    def test_the_check_opens_no_file(self):
        pointer = os.path.join(self.home, "pointer")
        os.symlink(self.secret, pointer)
        twin = os.path.join(self.home, "twin")
        os.link(self.secret, twin)
        before = len(_OPENED)
        _WATCHING.append(True)
        try:
            for path in ("/" + self.secret, pointer, twin, self.secret, os.path.join(self.home, "absent")):
                deny.is_denied(path, self.home)
        finally:
            _WATCHING.pop()
        self.assertEqual(_OPENED[before:], [])


class _Text(str):
    """A str subclass, the kind a caller's own path type may be."""


class _GivesBytes:
    """A path object whose ``__fspath__`` gives bytes."""

    def __init__(self, raw: bytes):
        self.raw = raw

    def __fspath__(self):
        return self.raw


class _GivesNumber:
    """A path object whose ``__fspath__`` gives neither str nor bytes."""

    def __fspath__(self):
        return 7


class DenyPathKindTests(unittest.TestCase):
    """Every kind of path value goes through one decoding step; a value it cannot decode is refused."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = os.path.join(os.path.realpath(folder.name), "home")
        os.mkdir(self.home, 0o700)
        self.folder = os.path.join(self.home, ".claude")
        os.mkdir(self.folder, 0o700)
        self.secret = os.path.join(self.folder, ".credentials.json")
        self.notes = os.path.join(self.folder, "notes.txt")
        for path in (self.secret, self.notes):
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("made up for this test")
        self.assertIn(self.secret, deny.denied_paths(self.home))

    def entry(self, listing, name):
        with os.scandir(listing) as found:
            for item in found:
                if item.name == name:
                    return item
        raise AssertionError(f"{name!r} not in {listing!r}")

    def kinds(self, path):
        raw = os.fsencode(path)
        leaf = os.path.basename(path)
        return (
            ("str", path),
            ("a str subclass", _Text(path)),
            ("bytes", raw),
            ("a path object of str", pathlib.Path(path)),
            ("a path object of bytes", _GivesBytes(raw)),
            ("a folder entry of a str listing", self.entry(self.folder, leaf)),
            ("a folder entry of a bytes listing", self.entry(os.fsencode(self.folder), os.fsencode(leaf))),
        )

    def test_each_kind_names_the_denied_file(self):
        for kind, value in self.kinds(self.secret):
            with self.subTest(kind=kind):
                self.assertIs(deny.is_denied(value, self.home), True)

    def test_each_kind_of_a_file_that_is_not_denied_stays_not_denied(self):
        for kind, value in self.kinds(self.notes):
            with self.subTest(kind=kind):
                self.assertIs(deny.is_denied(value, self.home), False)

    def test_a_value_of_another_type_is_refused_with_its_type_named(self):
        for value in (7, True, 1.5, None, bytearray(os.fsencode(self.secret)), [self.secret], _GivesNumber()):
            with self.subTest(kind=type(value).__name__):
                with self.assertRaises(TypeError) as caught:
                    deny.is_denied(value, self.home)
                self.assertIn(type(value).__name__, str(caught.exception))

    def test_a_path_that_holds_a_nul_is_refused_with_its_type_named(self):
        for value in (self.secret + "\0", os.fsencode(self.secret) + b"\0", _GivesBytes(os.fsencode(self.secret) + b"\0")):
            with self.subTest(kind=type(value).__name__):
                with self.assertRaises(ValueError) as caught:
                    deny.is_denied(value, self.home)
                self.assertIn(type(value).__name__, str(caught.exception))


class DenyWideFormTests(unittest.TestCase):
    """The identity of a folder on the path's way, and the real name of each denied entry."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = os.path.realpath(folder.name)
        self.home = os.path.join(self.base, "home")
        os.mkdir(self.home, 0o700)

    def test_a_denied_folder_reached_by_a_second_name_is_denied_by_its_identity(self):
        # A bind mount gives a folder a second name that os.path.realpath cannot see. A stand-in
        # for os.stat gives one folder made here the identity of the denied folder ~/.pi.
        store = os.path.join(self.home, ".pi")
        self.assertIn(store, deny.denied_paths(self.home))
        os.makedirs(os.path.join(store, "agent"))
        mirror = os.path.join(self.home, "mirror")
        os.makedirs(os.path.join(mirror, "agent"))
        path = os.path.join(mirror, "agent", "auth.json")
        self.assertFalse(deny.is_denied(path, self.home))
        real_stat = os.stat

        def stat(target, *args, **kwargs):
            if target == mirror:
                return real_stat(store, *args, **kwargs)
            return real_stat(target, *args, **kwargs)

        with mock.patch.object(deny.os, "stat", stat):
            self.assertTrue(deny.is_denied(path, self.home))

    def test_a_home_given_by_a_link_denies_the_real_name_of_a_file_that_is_not_there(self):
        link = os.path.join(self.base, "home-link")
        os.symlink(self.home, link)
        secret = os.path.join(self.home, ".claude", ".credentials.json")
        self.assertFalse(os.path.lexists(secret))
        self.assertIn(os.path.join(link, ".claude", ".credentials.json"), deny.denied_paths(link))
        self.assertTrue(deny.is_denied(secret, link))


class DenyDevicePrefixTests(unittest.TestCase):
    """Windows also names a path through a device prefix: \\\\?\\C:\\..., \\\\.\\C:\\... and \\\\?\\UNC\\host\\share\\...."""

    def test_the_prefix_is_read_off_and_a_name_without_one_is_kept(self):
        for given, plain in (("\\\\?\\C:\\Users\\a\\.claude\\.credentials.json", "C:\\Users\\a\\.claude\\.credentials.json"),
                             ("\\\\.\\c:\\a", "c:\\a"), ("\\\\?\\UNC\\host\\share\\a", "\\\\host\\share\\a"),
                             ("\\\\?\\unc\\host\\share\\a", "\\\\host\\share\\a"),
                             ("\\\\?\\GLOBALROOT\\Device\\a", "\\\\?\\GLOBALROOT\\Device\\a"),
                             ("\\\\host\\share\\a", "\\\\host\\share\\a"), ("C:\\a", "C:\\a"), ("/home/a", "/home/a")):
            with self.subTest(given=given):
                self.assertEqual(deny._fold(given), plain)


@unittest.skipUnless(os.sep == "\\", "a device prefix is a Windows path")
class DenyDeviceSpellingOnWindowsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = os.path.join(os.path.realpath(folder.name), "home")
        os.mkdir(self.home, 0o700)
        self.secret = os.path.join(self.home, ".claude", ".credentials.json")
        self.notes = os.path.join(self.home, ".claude", "notes.txt")
        os.mkdir(os.path.dirname(self.secret), 0o700)
        for path in (self.secret, self.notes):
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("made up for this test")

    def device(self, path):
        # A share path \\host\share\x is spelled \\?\UNC\host\share\x; a drive path C:\x as \\?\C:\x.
        return "UNC" + path[1:] if path.startswith("\\\\") else path

    def spellings(self, path):
        tail = self.device(path)
        return ("\\\\?\\" + tail, "//?/" + tail.replace("\\", "/"), "\\\\.\\" + tail, os.fsencode("\\\\?\\" + tail))

    def test_a_device_spelling_is_denied_when_the_file_is_there_and_when_it_is_not(self):
        for there in (True, False):
            if not there:
                os.remove(self.secret)
            for path in self.spellings(self.secret):
                with self.subTest(there=there, path=path):
                    self.assertTrue(deny.is_denied(path, self.home))
            for path in self.spellings(self.notes):
                with self.subTest(there=there, path=path):
                    self.assertFalse(deny.is_denied(path, self.home))

    def test_a_home_given_by_a_device_spelling_names_the_same_entries(self):
        home = "\\\\?\\" + self.device(self.home)
        self.assertEqual(deny.denied_paths(home), deny.denied_paths(self.home))
        os.remove(self.secret)
        self.assertTrue(deny.is_denied(self.secret, home))

    def test_a_hard_link_under_a_name_only_a_device_spelling_gives_is_denied(self):
        # Windows reads a trailing dot or space off a name and takes nul for a device, except
        # after \\?\: only that spelling makes these names, and only it removes them again.
        folder = "\\\\?\\" + self.device(os.path.dirname(self.secret))
        links = []
        for name in ("twin.", "twin ", "nul"):
            link = folder + "\\" + name
            os.link(self.secret, link)
            self.addCleanup(os.remove, link)
            links.append(link)
        for home in (self.home, "\\\\?\\" + self.device(self.home), "\\\\.\\" + self.device(self.home)):
            for link in links:
                with self.subTest(home=home, path=link):
                    self.assertTrue(deny.is_denied(link, home))


if __name__ == "__main__":
    unittest.main()
