"""Launcher pinning and argv model-binding helpers for subscription routes."""

from __future__ import annotations

import os

_MODEL_FLAGS = ("--model", "-m")


def _argv0_is_pinned(argv: list[str], pinned: tuple[str, ...]) -> bool:
    """``argv[0]`` is an absolute path that resolves to one of the pinned paths.

    A bare name such as ``cursor`` would be looked up on PATH by the launcher, so it is not the
    pinned file however it resolves here.
    """

    first = argv[0]
    if "\x00" in first or not os.path.isabs(first):
        return False
    real = os.path.realpath(first)
    if not any(isinstance(path, str) and os.path.isabs(path) and os.path.realpath(path) == real for path in pinned):
        return False
    # The caller may spell a pinned launcher through a different symlink. Its
    # actual spelling must have the same safe ownership chain as the pin itself.
    from recursion_core.child_env.policy import _unsafe_file
    try:
        return _unsafe_file(first) is None
    except OSError:
        return False


def _argv_binds_model(argv: list[str], model: str) -> bool:
    """True when the arguments before ``--`` bind ``model`` and no model flag before ``--`` names another one.

    ``argv[0]`` is the program's name, not an argument the engine reads, so it never binds a model.
    """

    args = argv[1:]
    prefix = args[:args.index("--")] if "--" in args else args
    bound_by_flag = False
    index = 0
    while index < len(prefix):
        item = prefix[index]
        if item.startswith("--model="):
            if item != f"--model={model}":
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
