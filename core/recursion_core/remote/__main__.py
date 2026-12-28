"""``python -P -m recursion_core.remote relay [--socket PATH] [--key-label NAME]``: the relay (``relay.main``).

This is how the owner's authorized_keys forced command starts the relay (README.md). It registers
nothing with the daemon; the ``recursiond relay`` spelling the client sends is what sshd hands over in
``SSH_ORIGINAL_COMMAND``.
"""

from __future__ import annotations

import sys

from .relay import main


def _relay_main(argv: list[str]) -> int:
    return main(argv)


def _mesh_main(argv: list[str]) -> int:
    from recursion_core.mesh import cli_main

    return cli_main(argv)


def _dispatch(argv: list[str]) -> int:
    if argv and argv[0] == "mesh":
        return _mesh_main(argv[1:])
    return _relay_main(argv)


if __name__ == "__main__":
    sys.exit(_dispatch(sys.argv[1:]))
