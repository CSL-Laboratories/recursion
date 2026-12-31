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
        "--resident keeps one authenticated control socket open across calls. --frame-hz 120 opts in to the 120 Hz frame budget.\n"
        "--print-keys prints the default key bindings. --version prints the installed csl-recursion version.")


def _take_resident(argv: list[str]) -> tuple[list[str], bool]:
    """Strip ``--resident`` when passed as an option (never when it is the value after ``--keys`` or ``--frame-hz``)."""
    rest, resident, i = [], False, 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("--keys", "--frame-hz") and i + 1 < len(argv):
            rest.extend((arg, argv[i + 1]))
            i += 2
        elif arg == "--resident":
            resident = True
            i += 1
        else:
            rest.append(arg)
            i += 1
    return rest, resident


def _close_each(close, clients) -> None:
    """``close`` every client, also when one of them raises (a second Ctrl-C while quitting); then raise the first."""
    raised: BaseException | None = None
    for client in clients:
        try:
            close(client)
        except BaseException as exc:  # noqa: BLE001 - raised below, once every connection was closed
            if raised is None:
                raised = exc
    if raised is not None:
        raise raised


class _ResidentTuiAPI:
    """Two independent resident connections so ``run.stop`` never queues behind an ordinary call,
    and ``close()`` aborts cleanly without waiting behind a stalled in-flight request."""

    def __init__(self, factory) -> None:
        self._ordinary = factory()
        try:
            self._stop = factory()
        except BaseException:
            self._close_one(self._ordinary)
            raise

    @staticmethod
    def _close_one(client) -> None:
        abort = getattr(client, "abort", None)
        if callable(abort):
            abort()
        else:
            client.close()

    def call(self, method: str, params: dict | None = None) -> dict:
        client = self._stop if method == "run.stop" else self._ordinary
        return client.call(method, params)

    def close(self) -> None:
        _close_each(self._close_one, (self._ordinary, self._stop))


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
    argv, resident = _take_resident(argv)
    if not resident:
        return term.main(argv, SocketAPI, **streams)
    from recursion_core.control.resident import ResidentAPI

    opened: list[_ResidentTuiAPI] = []

    def _make_resident() -> _ResidentTuiAPI:
        client = _ResidentTuiAPI(ResidentAPI)
        opened.append(client)
        return client

    try:
        return term.main(argv, _make_resident, **streams)
    finally:
        _close_each(_ResidentTuiAPI.close, opened)


if __name__ == "__main__":
    sys.exit(main())
