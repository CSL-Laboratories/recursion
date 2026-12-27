"""check_tag.py TAG: exit 0 only when TAG is "v" + pyproject.toml's project.version (D29 release workflow).

Standard library only. Failures print a single diagnostic line and exit 1.
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def project_version(root: Path | None = None) -> str:
    base = ROOT if root is None else root
    with open(base / "pyproject.toml", "rb") as handle:
        project = tomllib.load(handle).get("project")
    version = project.get("version") if isinstance(project, dict) else None
    if (not isinstance(version, str) or not version or version != version.strip()
            or any(not ch.isprintable() for ch in version)):
        raise ValueError("project.version must be a non-empty printable string")
    return version


def check(tag: str, version: str) -> bool:
    return isinstance(tag, str) and isinstance(version, str) and tag == "v" + version


def _diagnostic(message: str) -> int:
    print("".join(ch if ch.isprintable() else repr(ch)[1:-1] for ch in message))
    return 1


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        version = project_version()
    except (OSError, ValueError, RecursionError) as error:
        return _diagnostic(f"cannot read project.version ({error})")
    if len(args) != 1 or not check(args[0], version):
        shown = args[0] if len(args) == 1 else " ".join(args)
        return _diagnostic(f"tag {shown} does not name version {version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
