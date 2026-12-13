import io
import unittest
from pathlib import Path
from unittest.mock import patch

from recursion_core import cgroup_leaf


class MemberPaths(unittest.TestCase):
    def test_member_keeps_line_separator_in_directory_name(self):
        fs = object.__new__(cgroup_leaf.Cgroup2)
        fs.mount = Path("tree")
        name = "batch\u2028one"
        data = f"0::/{name}/run-7\n".encode()

        def records(path, mode, **kwargs):
            stream = io.BytesIO(data)
            return stream if "b" in mode else io.TextIOWrapper(stream, encoding="utf-8")

        with patch.object(Path, "open", records):
            self.assertEqual(fs.member(7), fs.mount / name / "run-7")
