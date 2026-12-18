"""``python -m recursion_core.control``: the control CLI against this user's running daemon.

The API factory is the daemon's owner-only Unix socket (``$XDG_RUNTIME_DIR/recursion/control.sock``).
With the daemon down, every command answers ``control_api_unavailable`` and exits 1.

``status RUN_ID``, ``stop RUN_ID`` and ``ping`` are answered by ``_lean`` before ``cli`` is imported, so they
start without argparse and the command table (``IMPORT-BUDGET.json``). Every other argv runs ``cli.run`` as
before. ``cli`` and ``SocketAPI`` are still attributes of this module, imported the first time they are read.
"""

import sys


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    from recursion_core.control import _lean

    code = _lean.try_run(argv)
    if code is not None:
        return code
    cli, socket_api = _attribute("cli"), _attribute("SocketAPI")
    return cli.run(argv, socket_api, commands=cli.shipped_commands)


def _attribute(name):
    """This module's ``name``: a value set on it (a test's stand-in) or else the one ``__getattr__`` imports."""
    value = globals().get(name)
    return value if value is not None else __getattr__(name)


def __getattr__(name):
    if name == "cli":
        from recursion_core.control import cli

        globals()["cli"] = cli
        return cli
    if name == "SocketAPI":
        from recursion_core.control.client import SocketAPI

        globals()["SocketAPI"] = SocketAPI
        return SocketAPI
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if __name__ == "__main__":
    sys.exit(main())
