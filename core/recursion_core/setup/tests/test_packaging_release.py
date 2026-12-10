"""The build backend range and the uv the package workflow pins agree (W3a, W4a).

``build-system.requires`` is ``uv_build>=0.13.13,<0.14``: the uv that ``.github/workflows/linux-314t-package.yml``
and ``release-build.yml`` pin (``0.13.13``) builds this project offline with its own backend only when its version
is inside that range. No archive is built here.
"""

from __future__ import annotations

import os
import re
import tomllib
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
WORKFLOWS = ("linux-314t-package.yml", "release-build.yml")


def _pyproject() -> dict:
    with open(os.path.join(REPO, "pyproject.toml"), "rb") as handle:
        return tomllib.load(handle)


class BackendRangeTests(unittest.TestCase):
    def test_the_backend_range_is_the_pinned_uv_minor(self):  # T-W3-B1
        self.assertEqual(_pyproject()["build-system"]["requires"], ["uv_build>=0.13.13,<0.14"])

    def test_the_uv_each_workflow_pins_is_inside_the_backend_range(self):
        floor, cap = re.fullmatch(r"uv_build>=([0-9.]+),<([0-9.]+)", _pyproject()["build-system"]["requires"][0]).groups()
        floor, cap = tuple(map(int, floor.split("."))), tuple(map(int, cap.split(".")))
        for name in WORKFLOWS:
            path = os.path.join(REPO, ".github", "workflows", name)
            if not os.path.isfile(path):  # a copy of the package without the repository's workflows
                continue
            with open(path, encoding="utf-8") as handle:
                pinned = re.findall(r'^\s+version: "([0-9.]+)"$', handle.read(), re.M)
            with self.subTest(workflow=name):
                self.assertTrue(pinned)
                for version in pinned:
                    self.assertTrue(floor <= tuple(map(int, version.split("."))) < cap, version)


if __name__ == "__main__":
    unittest.main()
