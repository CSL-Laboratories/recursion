"""A plain-text archive of several files (the txtar layout): a comment, then ``-- name --`` sections.

The dev set keeps each task in one such file. Keeping the task's files inside one ``.txtar`` file
matters here: the repository's frozen gate fails on any file named like a test (``test_*.py``) that
lies outside its own globs, and a task's hidden tests are files with exactly such names.
"""
from __future__ import annotations

import re

# A line ends at "\n" only, as in git. str.splitlines also ends one at a form feed, a bare "\r" and others, so
# file content holding one of those before marker text would open a section the archive does not have.
_LINE = re.compile(r"[^\n]*\n|[^\n]+")
_MARKER = re.compile(r"-- ([^\r\n\x0b\x0c\x1c-\x1e\x85\u2028\u2029]+) --")
_INVALID = re.compile(r'[\x00-\x1f\x85\u2028\u2029\ud800-\udfff\\:*?"<>|]')
_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9\xb9\xb2\xb3])")


class TxtarError(ValueError):
    pass


def check_name(name: str) -> str:
    """A portable relative POSIX path. Validate before a path library can collapse components."""
    if type(name) is not str or _INVALID.search(name):
        raise TxtarError(f"bad file name {name!r}")
    for part in name.split("/"):
        stem = part.partition(".")[0].rstrip(" ").upper()
        if not part or part.endswith((".", " ")) or _DEVICE.fullmatch(stem):
            raise TxtarError(f"bad file name {name!r}")
    return name


def _marker(line: str):
    return _MARKER.fullmatch(line.removesuffix("\r\n").removesuffix("\n"))


def parse(text: str) -> tuple:
    """Return (comment, {name: content}) in file order. Content keeps its line endings."""
    comment: list = []
    files: dict = {}
    current = None
    for line in _LINE.findall(text):
        match = _marker(line)
        if match:
            current = check_name(match.group(1))
            if current in files:
                raise TxtarError(f"duplicate file {current!r}")
            files[current] = []
            continue
        if current is None:
            comment.append(line)
        else:
            files[current].append(line)
    return "".join(comment), {name: "".join(lines) for name, lines in files.items()}


def format(comment: str, files: dict) -> str:  # noqa: A001 - mirrors parse
    for where, content in (("the comment", comment), *files.items()):
        if any(map(_marker, _LINE.findall(content))):
            raise TxtarError(f"{where!r} holds a line that would read back as a section marker")
    out = [comment if comment.endswith("\n") or not comment else comment + "\n"]
    for name, content in files.items():
        check_name(name)
        out.append(f"-- {name} --\n")
        if content and not content.endswith("\n"):
            content += "\n"
        out.append(content)
    return "".join(out)
