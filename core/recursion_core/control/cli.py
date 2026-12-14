"""Control CLI (CSL-798, candidate). See README.md.

A thin surface over the control API: it parses arguments, makes one ``api.call(method, params)``, prints
the API's answer verbatim as JSON and maps its code to an exit status. It has no process or signal
access of its own; Stop goes through the control API like every other surface.

``conditions`` (CSL-799) reads ``run.list`` and prints the conditions that answer exposes, with the
same labels and words as the TUI (``REFUSED``, ``UNCERTAIN``, ``STALE``, ``UNRECONCILED``,
``UNAVAILABLE``): ``{"code": ..., "conditions": [{"label": ..., "text": ...}]}``. It adds no control API
method; the TUI has the same command.

``list`` and ``conditions`` follow ``run.list``'s ``next_after`` until the last page
(``tui.protocol.list_all_runs``), so every run is read even when the daemon pages the list to fit its frame
(ADV1-5). A list that fits one page prints exactly what the daemon answered.

``--version`` as the first argument prints the installed csl-recursion version and exits 0. It is answered
before the arguments are parsed and before the API factory runs, so it needs no daemon and no socket.

Command families of other lanes (seam S2, ``control/commands/``) join the five through ``shipped_commands()``:
today the ``approval`` family (``approval list``, ``approval open``, ``approval answer``). The packaged command
passes that table; ``main`` called without one parses the five exactly as before.

Exit codes: 0 ok/started/stopped, 3 pending (stop not confirmed), 4 run_unknown, 1 other API error,
2 usage error.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from typing import TextIO

from recursion_core.tui.protocol import answer_conditions, list_all_runs

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_PENDING, EXIT_UNKNOWN = 0, 1, 2, 3, 4
_EXIT = {"ok": EXIT_OK, "started": EXIT_OK, "stopped": EXIT_OK, "pending": EXIT_PENDING, "run_unknown": EXIT_UNKNOWN}


def shipped_commands():
    """The frozen command table of the packaged ``recursion-control`` (seam S2): the five stay in this file.

    Each family module is imported here, by a literal statement, when the command runs; importing this module
    imports none of them. Today the one family is lane APPROVALS' ``approval``."""

    from recursion_core.control.commands import CommandTable
    from recursion_core.control.commands import approval

    table = CommandTable()
    table.register(approval.NAMES, approval.parser, approval.dispatch)
    table.freeze()
    return table


class _Parser(argparse.ArgumentParser):
    def error(self, message: str):  # usage errors return a code instead of exiting the process
        raise _Usage(message)


class _Usage(Exception):
    pass


def _parser(commands=None) -> argparse.ArgumentParser:
    p = _Parser(prog="recursion-control")
    p.add_argument("--version", action="store_true",
                   help="print the installed csl-recursion version and exit")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("list")
    sub.add_parser("status").add_argument("run_id")
    sub.add_parser("stop").add_argument("run_id")
    start = sub.add_parser("start")
    start.add_argument("--tenant", required=True)
    start.add_argument("--engine", required=True)
    start.add_argument("--prompt", required=True)
    start.add_argument("--client-key")
    sub.add_parser("conditions")
    if commands is not None:  # after the five; a family is handed a facade that reaches only its own names
        commands.add_parsers(sub)
    return p


def main(argv: list[str], api, out: TextIO | None = None, err: TextIO | None = None, commands=None) -> int:
    """Run one command against ``api`` (anything with ``call(method, params) -> dict``)."""

    out, err = out or sys.stdout, err or sys.stderr
    if list(argv[:1]) == ["--version"]:
        import recursion_core

        print(recursion_core.__version__, file=out)
        return EXIT_OK
    try:
        ns = _parser(commands).parse_args(argv)
    except _Usage as exc:
        print(f"usage error: {exc}", file=err)
        return EXIT_USAGE
    except SystemExit as exc:  # --help
        return exc.code if isinstance(exc.code, int) else EXIT_USAGE
    if commands is not None and ns.command in commands:
        ns.out, ns.err = out, err
        return commands.dispatch(ns, api)
    if ns.command == "conditions":  # no state between invocations, so read the list, then show its conditions
        result = list_all_runs(api.call)
        shown = [{"label": label, "text": text} for label, text in answer_conditions(result)]
        print(json.dumps({"code": result.get("code"), "conditions": shown}, sort_keys=True), file=out)
        return _EXIT.get(result.get("code"), EXIT_ERROR)
    if ns.command == "list":
        result = list_all_runs(api.call)
        print(json.dumps(result, sort_keys=True), file=out)
        return _EXIT.get(result.get("code"), EXIT_ERROR)
    if ns.command in ("status", "stop"):
        method, params = f"run.{ns.command}", {"run_id": ns.run_id}
    else:
        method = "run.start"
        params = {"tenant": ns.tenant, "engine": ns.engine, "prompt": ns.prompt}
        if ns.client_key is not None:
            params["client_key"] = ns.client_key
    result = api.call(method, params)
    print(json.dumps(result, sort_keys=True), file=out)
    return _EXIT.get(result.get("code"), EXIT_ERROR)


def run(argv: list[str], api_factory: Callable[[], object] | None,
        commands: Callable[[], object] | None = None) -> int:
    """Entry point for a packaged command: the daemon client factory is injected by the caller."""

    if (list(argv[:1]) in (["-h"], ["--help"], ["--version"])
            or (len(argv) == 2 and argv[1] in ("-h", "--help"))  # before the factory: no socket is named or reached
            or (len(argv) >= 2 and argv[-1] in ("-h", "--help")  # a command's help at any depth: approval list -h
                and all(arg and not arg.startswith("-") for arg in argv[:-1]))):  # after command words, never a value
        help_table = None if commands is None or list(argv[:1]) == ["--version"] else commands()  # families' help
        return main(argv, None, commands=help_table)
    if api_factory is None:
        print(json.dumps({"code": "control_api_unavailable"}), file=sys.stdout)
        return EXIT_ERROR
    try:
        api = api_factory()
    except Exception as err:  # noqa: BLE001 - a client that cannot be built is the API being unavailable
        print(json.dumps({"code": "control_api_unavailable", "detail": f"factory:{type(err).__name__}"}),
              file=sys.stdout)
        return EXIT_ERROR
    return main(argv, api, commands=None if commands is None else commands())
