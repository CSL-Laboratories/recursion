"""CSL-973: one raw-byte reader of the kernel's mount table, taken by every product module that reads it.

Every table here is a temporary file of the test's own; nothing under /proc or /sys is written.
"""

from __future__ import annotations

import ast
import inspect
import os
import random
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon_install import mountinfo

CORE = Path(__file__).absolute().parents[3]  # core/
PACKAGE = CORE / "recursion_core"

# Bytes a text parser would take as a line end (str.splitlines) or a field end (str.split with no argument),
# and the kernel writes as they are. Only b"\n" ends a line and only b" " ends a field.
INJECTIONS = {
    "no-break space U+00A0": "\u00a0".encode(),
    "carriage return": b"\r",
    "line separator U+2028": "\u2028".encode(),
    "paragraph separator U+2029": "\u2029".encode(),
    "next line U+0085": "\u0085".encode(),
    "vertical tab": b"\x0b",
    "form feed": b"\x0c",
    "file separator": b"\x1c",
    "group separator": b"\x1d",
    "record separator": b"\x1e",
    "unit separator": b"\x1f",
    "raw tab": b"\t",
}


def master_inline_parse(raw: bytes, wanted: bytes) -> bool:
    """The parser ``held_cgroup2_mount`` held inline before CSL-973, kept word for word as the reference."""

    for line in raw.split(b'\n'):
        # id parent major:minor root mount-point options [optional fields] - type source options
        fields = line.split(b' ')
        try:
            separator = fields.index(b'-', 6)
        except ValueError:
            continue
        if fields[2] == wanted and len(fields) > separator + 1 and fields[separator + 1] == b'cgroup2':
            return True
    return False


def forged_tables(device: bytes, injected: bytes) -> list[tuple[bytes, bool, bytes]]:
    """Tables whose one real line has ``injected`` in its mount point, each with its true answer and mount point.

    A text parser would read a second line (or more fields) out of the mount point and answer otherwise.
    """

    tables = []
    # A line break then a whole cgroup2 line for ``device``: the real line is device 9:9, and its first
    # separator (field 7 or later) comes from those words, so its type reads cgroup2 for 9:9, never ``device``.
    tail = b"30 1 " + device + b" / /x rw - cgroup2 cgroup2 rw"
    tables.append((b"40 1 9:9 / /u" + injected + tail + b" - ext4 /dev/y rw\n", False, b"/u" + injected + b"30"))
    # The same words joined by the injected byte only: one mount point, then the real fields.
    joined = injected.join([b"/u", b"30", b"1", device, b"/", b"/x", b"rw", b"-", b"cgroup2", b"cgroup2", b"rw"])
    tables.append((b"40 1 9:9 / " + joined + b" rw - ext4 /dev/y rw\n", False, joined))
    # The real cgroup2 line for ``device`` holds the injected byte in its mount point: it stays one line.
    point = b"/c" + injected + b"g"
    tables.append((b"30 1 " + device + b" / " + point + b" rw - cgroup2 cgroup2 rw\n", True, point))
    # The real line for ``device`` is ext4; split at the injected byte, its mount point would add the fields
    # ``x - cgroup2`` and put a separator at field 7 with cgroup2 after it.
    point = injected.join([b"/a", b"x", b"-", b"cgroup2"])
    tables.append((b"30 1 " + device + b" / " + point + b" rw - ext4 /dev/x rw\n", False, point))
    return tables


WANTED = (b"0:99", b"8:1", b"", b"-")
_PIECES = (b"/x", b"-", b"cgroup2", b"ext4", b"0:99", b"8:1", b"30", b"1", b"rw", b"/", b"\\040", b"\\134", b"")


def text_parse(raw: bytes, wanted: bytes) -> bool:
    """The parse CSL-973 keeps out: the table decoded and split as text (str.splitlines, str.split)."""

    for text in raw.decode("utf-8", "surrogateescape").splitlines():
        fields = [field.encode("utf-8", "surrogateescape") for field in text.split()]
        try:
            separator = fields.index(b"-", 6)
        except ValueError:
            continue
        if fields[2] == wanted and len(fields) > separator + 1 and fields[separator + 1] == b"cgroup2":
            return True
    return False


def random_table(rng: random.Random) -> bytes:
    """A table of mostly well-formed lines whose names hold injected bytes, with some lines of noise."""

    def name() -> bytes:
        joins = [b""] * 4 + list(INJECTIONS.values())
        return b"/" + b"".join(rng.choice(_PIECES) + rng.choice(joins) for _ in range(rng.randrange(0, 5)))

    def word() -> bytes:
        return rng.choice((b"0:99", b"8:1", b"9:9", b"cgroup2", b"ext4", b"tmpfs", b"-", b"", name()))

    lines = []
    for _ in range(rng.randrange(0, 8)):
        if rng.random() < 0.2:
            lines.append(b" ".join(word() for _ in range(rng.randrange(0, 14))))
            continue
        optional = [rng.choice((b"shared:4", b"master:1", b"-", name())) for _ in range(rng.randrange(0, 3))]
        fields = [str(rng.randrange(20, 60)).encode(), b"1", rng.choice((b"0:99", b"8:1", b"9:9", name())), name(),
                  name(), b"rw", *optional, b"-", rng.choice((b"cgroup2", b"ext4", name())), name(), b"rw"]
        lines.append(b" ".join(fields[:rng.randrange(5, len(fields) + 1)] if rng.random() < 0.1 else fields))
    return b"\n".join(lines) + rng.choice((b"", b"\n"))


class TheSharedReaderTests(unittest.TestCase):
    def test_a_line_is_split_only_where_the_kernel_splits_it(self) -> None:
        raw = (b"29 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
               b"30 29 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw\n"
               b"31 29 0:27 / /a\xc2\xa0- cgroup2 rw - ext4 /dev/x rw\n"  # a no-break space is no field end
               b"32 29 0:28 / /b\rforged rw - tmpfs tmpfs rw\n"  # a carriage return is no line end
               b"no separator here\n"
               b"33 29 0:29 / /c rw -\n")  # a separator with no type after it
        lines = list(mountinfo.mount_lines(raw))
        self.assertEqual([(line.mount_id, line.device, line.fstype) for line in lines],
                         [(b"29", b"8:1", b"ext4"), (b"30", b"0:26", b"cgroup2"), (b"31", b"0:27", b"ext4"),
                          (b"32", b"0:28", b"tmpfs")])
        self.assertEqual(lines[1].mount_point, b"/sys/fs/cgroup")
        self.assertEqual(lines[1].parent_id, b"29")
        self.assertEqual(lines[1].root, b"/")
        self.assertEqual(lines[3].mount_point, b"/b\rforged")

    def test_each_injected_byte_leaves_exactly_one_line_with_its_own_fields(self) -> None:
        for name, injected in INJECTIONS.items():
            for index, (table, _, point) in enumerate(forged_tables(b"0:99", injected)):
                with self.subTest(injection=name, table=index):
                    lines = list(mountinfo.mount_lines(table))
                    self.assertEqual(len(lines), 1)
                    self.assertEqual(lines[0].mount_point, point)
                    self.assertEqual(lines[0].device, b"9:9" if index < 2 else b"0:99")
                    self.assertEqual(lines[0].fstype, b"cgroup2" if index in (0, 2) else b"ext4")

    def test_the_kernels_escapes_are_kept_in_the_field_and_put_back_by_unescape(self) -> None:
        point = b"/my\\040home\\011x\\012y\\134z"
        (line,) = mountinfo.mount_lines(b"30 1 0:99 / " + point + b" rw - cgroup2 cgroup2 rw\n")
        self.assertEqual((line.mount_point, line.device, line.fstype), (point, b"0:99", b"cgroup2"))
        self.assertEqual(mountinfo.unescape(point), b"/my home\tx\ny\\z")
        self.assertEqual(mountinfo.unescape(b"/\\777/\\08/\\x41"), b"/\\777/\\08/\\x41")

    def test_the_table_is_read_as_bytes_from_the_path_given(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "mountinfo"
            data = b"30 1 0:26 / /x\r\xc2\xa0 rw - cgroup2 cgroup2 rw\n"
            path.write_bytes(data)
            self.assertEqual(mountinfo.read_mountinfo(path), data)
            with self.assertRaises(OSError):
                mountinfo.read_mountinfo(Path(scratch) / "none")
        self.assertEqual(mountinfo.MOUNTINFO, "/proc/self/mountinfo")

    def test_the_reader_imports_nothing_of_recursion_core(self) -> None:
        tree = ast.parse(inspect.getsource(mountinfo))
        names = [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names]
        names += [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        self.assertEqual([name for name in names if name.split(".")[0] not in sys.stdlib_module_names
                          and name != "__future__"], [])


class TheReaderMatchesTheInlineParserTests(unittest.TestCase):
    def test_random_tables_get_the_same_answer_from_both(self) -> None:
        rng = random.Random(973)
        for count in range(5000):
            raw = random_table(rng)
            for wanted in WANTED:
                with self.subTest(table=count, wanted=wanted):
                    shared = any(line.device == wanted and line.fstype == b"cgroup2"
                                 for line in mountinfo.mount_lines(raw))
                    self.assertEqual(shared, master_inline_parse(raw, wanted), raw)

    def test_the_random_tables_tell_a_text_parser_apart(self) -> None:
        # The tables above are worth comparing only if a text parser would answer some of them otherwise.
        rng = random.Random(973)
        tables = [random_table(rng) for _ in range(5000)]
        differ = sum(text_parse(raw, wanted) != master_inline_parse(raw, wanted) for raw in tables for wanted in WANTED)
        self.assertGreater(differ, 500)

    def test_the_forged_tables_get_the_same_answer_from_both(self) -> None:
        for name, injected in INJECTIONS.items():
            for index, (table, answer, _) in enumerate(forged_tables(b"0:99", injected)):
                with self.subTest(injection=name, table=index):
                    self.assertEqual(master_inline_parse(table, b"0:99"), answer)


@unittest.skipUnless(hasattr(os, "major") and sys.platform.startswith("linux"), "major:minor is read on Linux")
class EveryCallerReadsThroughItTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        fd = os.open(self.scratch, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        self.fd = fd
        device = os.fstat(fd).st_dev
        self.number = f"{os.major(device)}:{os.minor(device)}".encode()

    def _table(self, name: str, data: bytes) -> Path:
        path = self.scratch / name
        path.write_bytes(data)
        return path

    def test_held_cgroup2_mount_parses_no_table_of_its_own(self) -> None:
        from recursion_core import daemon
        source = textwrap.dedent(inspect.getsource(daemon.held_cgroup2_mount))
        tree = ast.parse(source)
        called = {node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, "attr", "")
                  for node in ast.walk(tree) if isinstance(node, ast.Call)}
        self.assertIn("mount_lines", called)
        self.assertIn("read_mountinfo", called)
        self.assertNotIn("index", called)  # the field split lives in daemon_install.mountinfo only
        self.assertNotIn("split", called)
        self.assertNotIn("open", called)

    def test_the_daemon_and_the_reader_agree_on_each_table(self) -> None:
        from recursion_core.daemon import held_cgroup2_mount
        number = self.number
        tables = (b"30 1 " + number + b" / /x rw - cgroup2 cgroup2 rw\n",
                  b"30 1 " + number + b" / /x rw shared:5 - cgroup2 cgroup2 rw\n",
                  b"30 1 " + number + b" / /x rw - ext4 /dev/x rw\n",
                  b"30 1 " + number + b" / /a\xc2\xa0-\xc2\xa0cgroup2 rw - ext4 /dev/x rw\n",
                  b"40 1 9:9 / /u\r30 1 " + number + b" / /x rw - cgroup2 cgroup2 rw - ext4 /dev/y rw\n",
                  b"")
        for index, table in enumerate(tables):
            with self.subTest(index=index):
                path = self._table(f"mountinfo-{index}", table)
                wanted = any(line.device == number and line.fstype == b"cgroup2"
                             for line in mountinfo.mount_lines(table))
                self.assertEqual(held_cgroup2_mount(self.fd, mountinfo=path), wanted)
        self.assertEqual([held_cgroup2_mount(self.fd, mountinfo=self.scratch / f"mountinfo-{i}") for i in range(6)],
                         [True, True, False, False, False, False])

    def test_each_injection_gets_its_true_answer_from_every_caller(self) -> None:
        # held_cgroup2_mount with a table given, and with none: the daemon's Stop removal and the control
        # API's removal (control/api.py) both call it with none, so it reads CGROUP2_MOUNTINFO.
        from recursion_core import daemon
        for name, injected in INJECTIONS.items():
            for index, (table, answer, _) in enumerate(forged_tables(self.number, injected)):
                with self.subTest(injection=name, table=index):
                    path = self._table(f"forged-{index}", table)
                    self.assertIs(daemon.held_cgroup2_mount(self.fd, mountinfo=path), answer)
                    with mock.patch.object(daemon, "CGROUP2_MOUNTINFO", str(path)):
                        self.assertIs(daemon.held_cgroup2_mount(self.fd), answer)

    def test_an_escaped_mount_point_is_one_line_for_every_caller(self) -> None:
        from recursion_core import daemon
        point = b"/my\\040home\\011x\\012y\\134z"
        path = self._table("escaped", b"30 1 " + self.number + b" / " + point + b" rw - cgroup2 cgroup2 rw\n")
        self.assertTrue(daemon.held_cgroup2_mount(self.fd, mountinfo=path))
        with mock.patch.object(daemon, "CGROUP2_MOUNTINFO", str(path)):
            self.assertTrue(daemon.held_cgroup2_mount(self.fd))


class NoOtherReaderTests(unittest.TestCase):
    def test_every_product_module_that_names_the_table_reads_it_through_the_shared_reader(self) -> None:
        readers = []
        for path in sorted(PACKAGE.rglob("*.py")):
            relative = path.relative_to(CORE).as_posix()
            if "/tests/" in relative or "mountinfo" not in path.read_text(encoding="utf-8", errors="replace"):
                continue
            readers.append(relative)
            if path.name == "mountinfo.py" and path.parent.name == "daemon_install":
                continue
            with self.subTest(module=relative):
                tree = ast.parse(path.read_bytes())
                taken = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                         and (node.module or "").endswith("daemon_install.mountinfo") for alias in node.names}
                self.assertIn("mount_lines", taken)
        self.assertIn("recursion_core/daemon_install/mountinfo.py", readers)
        self.assertIn("recursion_core/daemon/__init__.py", readers)

    def test_the_control_api_reaches_the_table_only_through_held_cgroup2_mount(self) -> None:
        text = (PACKAGE / "control" / "api.py").read_text(encoding="utf-8")
        self.assertNotIn("mountinfo", text)
        self.assertIn("held_cgroup2_mount", text)


if __name__ == "__main__":
    unittest.main()
