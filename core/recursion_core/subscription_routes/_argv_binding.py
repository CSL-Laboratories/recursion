"""Launcher pinning and argv model-binding helpers for subscription routes."""

from __future__ import annotations

import os

_MODEL_FLAGS = ("--model", "-m")


def _is_full_abs(path: str) -> bool:
    if "\x00" in path:
        return False
    if os.path.__name__ == "ntpath":
        if path[:8].lower() == "\\\\?\\unc\\":
            return len([p for p in path[8:].replace("/", "\\").split("\\") if p]) >= 2
        body = path[4:] if path.startswith("\\\\?\\") else path
        if body.startswith("\\\\"):
            return len([p for p in body[2:].replace("/", "\\").split("\\") if p]) >= 2
        return len(body) >= 3 and body[0].isascii() and body[0].isalpha() and body[1] == ":" and body[2] in ("\\", "/")
    return os.path.isabs(path)


def _argv0_is_pinned(argv: list[str], pinned: tuple[str, ...]) -> bool:
    """``argv[0]`` is an absolute path that resolves to one of the pinned paths.

    A bare name such as ``cursor`` would be looked up on PATH by the launcher, so it is not the
    pinned file however it resolves here.
    """

    if not argv or not isinstance(argv[0], str):
        return False
    first = argv[0]
    if not _is_full_abs(first):
        return False
    real = os.path.realpath(first)
    if not any(isinstance(path, str) and _is_full_abs(path) and os.path.realpath(path) == real for path in pinned):
        return False
    # The caller may spell a pinned launcher through a different symlink. Its
    # actual spelling must have the same safe ownership chain as the pin itself.
    from recursion_core.child_env.policy import _unsafe_file
    try:
        return _unsafe_file(first) is None
    except OSError:
        return False


def _argv_binds_model(argv: list[str], model: str) -> bool:
    """True when argv before ``--`` binds ``model`` and no model flag before ``--`` names another one."""

    if not isinstance(model, str) or not model or not all(isinstance(x, str) for x in argv):
        return False
    stop = argv.index("--") if "--" in argv else len(argv)
    prefix = argv[:stop]
    bound_by_flag = False
    index = 0
    while index < len(prefix):
        item = prefix[index]
        if item.startswith("--model="):
            if item[len("--model="):] != model:
                return False
            bound_by_flag = True
        elif item in _MODEL_FLAGS:
            if index + 1 >= len(prefix) or prefix[index + 1] != model:
                return False
            bound_by_flag = True
            index += 1
        elif item.startswith("-m") and len(item) > 2:
            if item[2:] != model:
                return False
            bound_by_flag = True
        index += 1
    if bound_by_flag:
        return True
    return model in prefix
