"""Helpers for the vfs tests: real checkout folders in a temporary directory, and their exact bytes."""

import os
import stat
import tempfile
import unittest

POSIX_ONLY = "POSIX hosts only"
WINDOWS_ONLY = "Windows hosts only"


def write(root, rel, data, mode=None):
    path = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)
    if mode is not None:
        os.chmod(path, mode)
    return path


def read(root, rel):
    with open(os.path.join(root, *rel.split("/")), "rb") as handle:
        return handle.read()


def tree_bytes(root):
    """Every entry under ``root``: relative path to bytes (files), "<dir>" or "<other>"."""
    found = {}
    for dirpath, dirs, files in os.walk(root):
        for name in dirs:
            found[os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/")] = "<dir>"
        for name in files:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            info = os.lstat(path)
            if stat.S_ISREG(info.st_mode):
                with open(path, "rb") as handle:
                    found[rel] = handle.read()
            else:
                found[rel] = "<other>"
    return found


class TreeCase(unittest.TestCase):
    """A case with one fresh checkout folder, removed afterwards without following any link."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="vfs-test-")
        self.root = os.path.realpath(self._tmp.name)
        self.links = []
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        for link in reversed(self.links):
            try:
                if os.path.isdir(link) and not os.path.islink(link):
                    os.rmdir(link)  # a junction is removed as a directory entry, never followed
                else:
                    os.unlink(link)
            except OSError:
                pass
        self._tmp.cleanup()

    def make(self, files, root=None):
        root = root or self.root
        for rel, data in files.items():
            write(root, rel, data)
        return root

    def sub(self, name):
        path = os.path.join(self.root, name)
        os.mkdir(path)
        return path


def outcome(fn, *args, **kwargs):
    """``("returned", None)``, or the refusal's class name and code: a refusal becomes a value to assert on,
    so a test fails by its assertion, never by an exception escaping it."""
    from recursion_core.vfs.capture import CaptureRefused
    from recursion_core.vfs.escalate import RecordRefused
    from recursion_core.vfs.names import NameRefused
    from recursion_core.vfs.overlay import VfsError
    from recursion_core.vfs.publish import PublishRefused

    try:
        fn(*args, **kwargs)
    except (CaptureRefused, NameRefused, PublishRefused, RecordRefused, VfsError) as exc:
        return type(exc).__name__, exc.code
    return "returned", None
