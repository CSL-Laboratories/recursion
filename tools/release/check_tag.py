"""check_tag.py TAG: exit 0 only when TAG is "v" + pyproject.toml's project.version (D29 release workflow).

Standard library only. Anything else prints one line, ``tag <TAG> does not name version <VERSION>``, and exits 1.
A pyproject.toml that is not a small regular file, or whose version is not a PEP 440 version, names no version:
the line then says ``<unreadable>``. Control and non-ASCII characters of an argument are printed escaped, so the
line stays one line on every console and cannot carry a workflow command.
"""

from __future__ import annotations

import os
import re
import stat
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SIZE_LIMIT = 1 << 20
# PEP 440 public version, with an optional local part.
VERSION = re.compile(
    r"(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?"
    r"(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?"
)


def project_version(root: Path = ROOT) -> str:
    """Read project.version; ValueError or OSError where the file does not state one."""
    path = root / "pyproject.toml"
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("pyproject.toml is not a regular file")
    with open(path, "rb") as handle:
        data = handle.read(SIZE_LIMIT + 1)
    if len(data) > SIZE_LIMIT:
        raise ValueError("pyproject.toml is too large")
    try:
        project = tomllib.loads(data.decode("utf-8")).get("project")
    except RecursionError:
        raise ValueError("pyproject.toml is nested too deeply") from None
    version = project.get("version") if isinstance(project, dict) else None
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise ValueError("pyproject.toml states no PEP 440 project.version")
    return version


def check(tag: str, version: str) -> bool:
    # Exact str only: a subclass may answer == as it likes.
    return type(tag) is str and type(version) is str and bool(VERSION.fullmatch(version)) and tag == "v" + version


def _shown(text: str) -> str:
    return "".join(c if " " <= c <= "~" else c.encode("unicode_escape").decode("ascii") for c in text)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        version = project_version()
    except (OSError, ValueError):
        version = "<unreadable>"
    if len(args) != 1 or not check(args[0], version):
        shown = args[0] if len(args) == 1 else " ".join(args)
        print(f"tag {_shown(shown)} does not name version {version}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
