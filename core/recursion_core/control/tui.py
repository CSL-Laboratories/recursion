"""``python -m recursion_core.control.tui``: the TUI against this user's running daemon (CSL-799).

The TUI package owns no transport (its import boundary allows only the control API), so its
entry point lives here, beside the CLI's: both hand ``tui.term.main`` / ``cli.run`` the same API
factory, the daemon's owner-only Unix socket (``$XDG_RUNTIME_DIR/recursion/control.sock``). The
TUI's ``list``, ``status``, ``stop`` and ``start`` are therefore the daemon's own ``run.*`` calls,
byte-identical to the CLI's (PRODUCT.md d84cdd26, CSLR-D-012, section 3.6: a client of the same
control API; anything the TUI can do, the CLI can do).

With the daemon down, or on a platform without the Unix transport, every call answers
``control_api_unavailable`` and the TUI shows it as ``UNAVAILABLE``; nothing raises. Closing the TUI
sends nothing and stops no run.

``--help`` (or ``-h``) and ``--version`` as the first argument are answered before the settings file, the API
factory and the terminal are touched: they read nothing and send nothing. ``recursiond tui`` runs this entry.
"""

from __future__ import annotations

import os
import sys

from recursion_core import settings as settings_file
from recursion_core.control.client import SocketAPI
from recursion_core.tui import term


HELP = (term.USAGE + "\n\n"
        "The terminal UI of this user's running daemon. q or Ctrl-C closes it; closing sends nothing and stops no run.\n"
        "When stdin or stdout is not a terminal, or with --plain, it reads one command per line and prints lines.\n"
        "With the daemon down every answer reads UNAVAILABLE (control_api_unavailable); nothing raises.\n"
        "--print-keys prints the default key bindings. --version prints the installed csl-recursion version.")


def main(argv: list[str] | None = None, **streams) -> int:
    """``streams`` are ``tui.term.main``'s own keyword arguments (tests pass stdin and stdout)."""

    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] in (["-h"], ["--help"]):
        print(HELP, file=streams.get("stdout") or sys.stdout)
        return 0
    if argv[:1] == ["--version"]:
        import recursion_core

        print(recursion_core.__version__, file=streams.get("stdout") or sys.stdout)
        return 0
    if "close_stop_wait_ms" not in streams:
        env = os.environ if streams.get("environ") is None else streams["environ"]
        streams["close_stop_wait_ms"] = settings_file.load(env)["tui.close_stop_wait_ms"]
    return term.main(argv, SocketAPI, **streams)


if __name__ == "__main__":
    sys.exit(main())
