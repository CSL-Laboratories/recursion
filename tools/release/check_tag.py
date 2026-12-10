"""check_tag.py TAG: exit 0 only when TAG is "v" + pyproject.toml's project.version (D29 release workflow).

Standard library only. Anything else prints one line, ``tag <TAG> does not name version <VERSION>``, and exits 1.
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def project_version(root: Path = ROOT) -> str:
    with open(root / "pyproject.toml", "rb") as handle:
        return tomllib.load(handle)["project"]["version"]


def check(tag: str, version: str) -> bool:
    return tag == "v" + version


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    version = project_version()
    if len(args) != 1 or not check(args[0], version):
        shown = args[0] if len(args) == 1 else " ".join(args)
        print(f"tag {shown} does not name version {version}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
