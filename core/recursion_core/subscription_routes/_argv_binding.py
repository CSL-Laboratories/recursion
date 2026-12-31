"""Launcher pinning and argv model-binding helpers for subscription routes."""

from __future__ import annotations

import os

_MODEL_FLAGS = ("--model", "-m")


def _argv_snapshot(argv: object) -> tuple[str, ...]:
    """Freeze only ordered argument vectors with plain, encodable entries."""
    if type(argv) is not list and type(argv) is not tuple:
        return ()
    from recursion_core.child_env.policy import _plain_text

    args = tuple(argv)
    return args if args and all(map(_plain_text, args)) and args[0] else ()


def _argv0_is_pinned(argv: list[str], pinned: tuple[str, ...]) -> bool:
    """``argv[0]`` is an absolute path that resolves to one of the pinned paths.

    A bare name such as ``cursor`` would be looked up on PATH by the launcher, so it is not the
    pinned file however it resolves here.
    """

    args = _argv_snapshot(argv)
    if not args or not os.path.isabs(args[0]) or type(pinned) is not tuple or not pinned:
        return False
    # The caller may spell a pinned launcher through a different symlink. Its
    # actual spelling must have the same safe ownership chain as the pin itself.
    from recursion_core.child_env.policy import _plain_text, _unsafe_file
    first = args[0]
    try:
        if not all(_plain_text(path) and os.path.isabs(path) for path in pinned):
            return False
        real = os.path.realpath(first, strict=True)
        # _unsafe_file also accepts missing future files in safe directories.
        return (os.path.isfile(first) and _unsafe_file(first) is None
                and any(path == first or (os.path.realpath(path, strict=True) == real
                                          and _unsafe_file(path) is None) for path in pinned))
    except (OSError, ValueError, RecursionError):
        return False


def _argv_binds_model(argv: list[str], model: str) -> bool:
    """True when the arguments before ``--`` bind ``model`` and no model flag before ``--`` names another one.

    ``argv[0]`` is the program's name, not an argument the engine reads, so it never binds a model.
    """

    if type(model) is not str or not model or model.startswith("-") or not model.isprintable() or " " in model:
        return False
    args = _argv_snapshot(argv)[1:]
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
    # A value consumed by another option (for example --prompt) is not positional.
    return any(item == model and (i == 0 or not prefix[i - 1].startswith("-") or "=" in prefix[i - 1])
               for i, item in enumerate(prefix))
