"""Command line for ``python -m recursion_core.plugin_security plugin``.

The program is run as ``python -m recursion_core.plugin_security`` (COMMAND): no console script names it.
A refusal prints ``refused: CODE`` on stderr
and returns 1; a refusal that says how to end it prints that sentence on the
next line. A command that completes after keeping a plugin's extra entries aside
prints one line on stderr for each plugin, saying which and where. A read or
write the system refuses (a full or read-only disk, no permission, a path that
is not a folder) prints ``refused: filesystem_refused``
and the system's message, with no traceback, and returns 1. A usage error
returns 2; an empty ``--config`` or ``--state`` (an unset variable in a
script) is one, and so is a relative ``XDG_CONFIG_HOME`` or ``XDG_STATE_HOME``
when the command would use it: neither names the person's profile, and the
default one is never taken in its place. ``--help`` returns 0.
``install --git`` reads one local bare repository. The entry URL
is not fetched. Nothing from the fetched tree is executed. ``enable``,
``disable`` and ``rollback`` are one command each.

``unpin <id>``, and an install that would move a pin to another trusted key,
ask one question on stderr and read one line: only the typed word ``yes`` goes
on. Any other answer, or none, prints ``not changed:`` and why on stderr,
writes nothing and returns 1.

An install of a signed release of a pinned plugin that asks for more is held,
not installed: it prints one line on stderr for each thing it asks for more,
then one line with the commands that go on, and returns 0.
``quarantine list`` shows what is held; ``quarantine accept <id>`` asks one
question, as unpin does, and installs the held release only on ``yes``;
``quarantine drop <id>`` moves the held release into a kept place and names it.

``install <plugin_id> --registry <address>@<full commit>`` reads the registry's tree at that commit
(a local bare repository or its ``file://`` address; the commit must be on the registry's default
branch) and installs from it with the same checks; ``--registry <folder>`` reads a registry folder on disk by the
same road, with the same checks and status line. A withdrawn release named by its version is refused from a registry
at a commit unless ``--allow-withdrawn`` names it, and installed from a folder, as before; one that goes on is said to
be withdrawn, with the registry's reason and the newest release that is not, on stderr before the install goes on.
The id may be given as
the one word after ``install`` or with ``--plugin``. With no registry named the install refuses
``registry_not_named`` and says how to name one.

``install --yes`` writes one grant for the requested permissions except
``order``. ``install --no-grant`` writes none. With neither flag, a terminal
is asked once and only the answer ``y`` or ``yes`` grants; any other answer,
and a run that is not a terminal, writes no grant.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
from pathlib import Path

from .install import (InstallRefused, NothingChanged, disable_plugin, enable_plugin, list_plugins,
                      quarantine_accept, quarantine_drop, quarantine_list, remove_plugin, rollback_generation,
                      unpin_plugin)
from .registry_source import install_from_registry, list_not_wired, shown_lines, shown_usage

__all__ = ["main"]


class _Usage(Exception):
    pass


class _Help(Exception):
    """``--help`` was given: the help text, for the caller's own stream."""


class _Parser(argparse.ArgumentParser):
    """A parser that never writes to the process's streams and never exits: ``main`` answers for both."""

    def print_help(self, file=None) -> None:
        raise _Help(self.format_help())


# How the person runs this command line: the module invocation, the one the installed package can reach.
COMMAND = "python -m recursion_core.plugin_security"


def _error(message: str) -> None:
    raise _Usage(message)


def _config_dir(value: str | None) -> Path:
    if value:
        return Path(value)
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base) if base else Path.home() / ".config"
    return root / "recursion"


def _state_dir(value: str | None) -> Path:
    if value:
        return Path(value)
    base = os.environ.get("XDG_STATE_HOME")
    root = Path(base) if base else Path.home() / ".local" / "state"
    return root / "recursion"


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog=COMMAND)
    parser.error = _error  # type: ignore[method-assign]
    group = parser.add_subparsers(dest="group", required=True)
    plugin = group.add_parser("plugin")
    plugin.error = _error  # type: ignore[method-assign]
    commands = plugin.add_subparsers(dest="command", required=True)

    install = commands.add_parser("install")
    install.error = _error  # type: ignore[method-assign]
    install.add_argument("plugin_id", nargs="?")
    install.add_argument("--registry", help="<address>@<full commit>, or a registry folder")
    install.add_argument("--plugin")
    install.add_argument("--version")
    install.add_argument("--allow-withdrawn", metavar="VERSION",
                         help="install this one withdrawn release, named again by its version")
    install.add_argument("--git", help="local bare repository")
    install.add_argument("--config")
    install.add_argument("--state")
    install.add_argument("--yes", action="store_true",
                         help="write one grant for the requested permissions except order")
    install.add_argument("--no-grant", action="store_true", help="write no grant")

    listed = commands.add_parser("list")
    listed.error = _error  # type: ignore[method-assign]
    listed.add_argument("--config")
    listed.add_argument("--state")

    remove = commands.add_parser("remove")
    remove.error = _error  # type: ignore[method-assign]
    remove.add_argument("--plugin", required=True)
    remove.add_argument("--config")
    remove.add_argument("--state")

    enable = commands.add_parser("enable")
    enable.error = _error  # type: ignore[method-assign]
    enable.add_argument("--plugin", required=True)
    enable.add_argument("--config")
    enable.add_argument("--state")

    disable = commands.add_parser("disable")
    disable.error = _error  # type: ignore[method-assign]
    disable.add_argument("--plugin", required=True)
    disable.add_argument("--config")
    disable.add_argument("--state")

    rollback = commands.add_parser("rollback")
    rollback.error = _error  # type: ignore[method-assign]
    rollback.add_argument("--config")
    rollback.add_argument("--state")

    unpin = commands.add_parser("unpin")
    unpin.error = _error  # type: ignore[method-assign]
    unpin.add_argument("plugin_id")
    unpin.add_argument("--config")
    unpin.add_argument("--state")

    registry = commands.add_parser("registry")
    registry.error = _error  # type: ignore[method-assign]
    registry.add_argument("action", choices=("list", "add", "remove", "pin"))
    registry.add_argument("words", nargs="*")

    quarantine = commands.add_parser("quarantine")
    quarantine.error = _error  # type: ignore[method-assign]
    actions = quarantine.add_subparsers(dest="action", required=True)
    for action in ("list", "accept", "drop"):
        held = actions.add_parser(action)
        held.error = _error  # type: ignore[method-assign]
        if action != "list":
            held.add_argument("plugin_id")
        held.add_argument("--config")
        held.add_argument("--state")
    return parser


def _require_named_folders(args: argparse.Namespace) -> None:
    """Refuse, as a usage error, a profile folder that is named by nothing or by the working folder alone."""
    for name, variable in (("config", "XDG_CONFIG_HOME"), ("state", "XDG_STATE_HOME")):
        given = getattr(args, name, None)
        if given == "":
            raise _Usage(f"--{name} is empty; name a folder, or leave it out for the default one")
        if given is not None and "\0" in given:  # only a caller of main can give one; the system takes no such path
            raise _Usage(f"--{name} holds a NUL, so it names no folder")
        base = os.environ.get(variable)
        # The daemon refuses a relative one, or reads it from its own working folder: not this one's.
        if given is None and hasattr(args, name) and base and not os.path.isabs(base):
            raise _Usage(f"{variable} is {base}, a relative path; set an absolute one, or give --{name}")


def _confirm_grant(stdin, err):
    """Ask on a terminal. Only ``y`` or ``yes`` returns True. Anything else is no."""

    def confirm(requested, checks):
        try:
            if not getattr(stdin, "isatty", lambda: False)():
                return False
        except ValueError:  # a closed stream is no terminal
            return False
        err.write("Requested permissions: %s\n" % ", ".join(requested))
        for line in checks:
            err.write("%s\n" % line)
        err.write("Grant the requested permissions except order? [y/N] ")
        err.flush()
        try:
            line = stdin.readline()
        except ValueError:  # bytes that are no text: no answer
            return False
        if type(line) is not str:
            return False
        return line.strip().lower() in {"y", "yes"}

    return confirm


def main(argv: list[str] | None = None, out=None, err=None, inp=None, stdin=None) -> int:
    """Run one plugin command. Returns 0, 1 (refused, or a yes not given) or 2 (usage).

    ``inp`` and ``stdin`` name the one input stream; ``inp`` is used when both are given.
    """
    # A caller that supplies streams is not the operator's terminal. Do not
    # read the process stdin for the grant question unless that caller passes
    # one: a captured run must not block, and it must not take a silent yes.
    given = inp if inp is not None else stdin
    embedded = out is not None or err is not None or given is not None
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    # A typed-yes question (a pin, a held release) reads the given stream, else the process stdin.
    inp = sys.stdin if given is None else given
    # The grant question reads the given stream; with none, it reads stdin only for a caller
    # that supplied no stream.
    stdin = given if given is not None else (io.StringIO("") if embedded else sys.stdin)
    if argv is None:
        argv = sys.argv[1:]
    try:
        args = _parser().parse_args(argv)
        _require_named_folders(args)
    except _Help as exc:
        out.write(str(exc))
        return 0
    except _Usage as exc:
        err.write(f"usage: {COMMAND} plugin install|list|remove|enable|disable|rollback|unpin|quarantine|registry "
                  f"({shown_usage(str(exc))})\n")
        return 2
    said = []

    def report(line):
        # A kept place is named the moment it is made, before any later step can fail.
        err.write(f"{line}\n")
        flush = getattr(err, "flush", None)
        if flush is not None:
            flush()
        said.append(line)

    def ask(question):
        # One question on stderr, one typed line read back. An end of input is no answer, and neither is a
        # stream that is not there (python sets sys.stdin to None), is closed, or holds bytes that are no text.
        err.write(f"{question}\n")
        flush = getattr(err, "flush", None)
        if flush is not None:
            flush()
        if inp is None:
            return ""
        try:
            return inp.readline()
        except ValueError:
            return ""

    try:
        if args.command == "install":
            if args.yes and args.no_grant:
                err.write(f"usage: {COMMAND} plugin install (--yes and --no-grant)\n")
                return 2
            if args.plugin_id is not None and args.plugin is not None and args.plugin_id != args.plugin:
                err.write(f"usage: {COMMAND} plugin install <plugin_id> (two different ids given)\n")
                return 2
            plugin_id = args.plugin_id if args.plugin_id is not None else args.plugin
            if plugin_id is None:
                err.write(f"usage: {COMMAND} plugin install <plugin_id> [--registry <address>@<full commit>]\n")
                return 2
            if args.no_grant:
                write_grant, confirm = False, None
            elif args.yes:
                write_grant, confirm = True, None
            else:
                write_grant, confirm = None, _confirm_grant(stdin, err)
            options = dict(version=args.version, state=_state_dir(args.state), report_kept=report,
                           confirm=ask, git_repository=args.git, write_grant=write_grant, confirm_grant=confirm)
            # One road for a registry folder and a registry at a commit: the same checks, refusals and status
            # line. A folder install prints no label lines yet: the lines it printed before are kept as they were.
            # The command reads --registry <folder> as a folder read as it is (plain_folder), as it did before.
            result = install_from_registry(_config_dir(args.config), plugin_id, registry=args.registry,
                                           allow_withdrawn=args.allow_withdrawn, plain_folder=True, **options)
            if result.get("result") != "quarantined":
                folder = (result.get("registry") or {}).get("kind") == "local"
                for line in shown_lines(result, status_only=folder):
                    err.write(f"{line}\n")
        elif args.command == "registry":
            # The registry list lives in the person's settings file, which this build does not read yet.
            raise list_not_wired(f"{COMMAND} plugin registry {args.action}")
        elif args.command == "list":
            result = list_plugins(_config_dir(args.config), state=_state_dir(args.state))
        elif args.command == "enable":
            result = enable_plugin(_config_dir(args.config), args.plugin, state=_state_dir(args.state),
                                   report_kept=report)
        elif args.command == "disable":
            result = disable_plugin(_config_dir(args.config), args.plugin, state=_state_dir(args.state),
                                    report_kept=report)
        elif args.command == "rollback":
            result = rollback_generation(_config_dir(args.config), state=_state_dir(args.state))
        elif args.command == "unpin":
            result = unpin_plugin(_config_dir(args.config), args.plugin_id, state=_state_dir(args.state),
                                  report_kept=report, confirm=ask)
        elif args.command == "quarantine" and args.action == "list":
            result = quarantine_list(_config_dir(args.config), state=_state_dir(args.state))
        elif args.command == "quarantine" and args.action == "accept":
            result = quarantine_accept(_config_dir(args.config), args.plugin_id, state=_state_dir(args.state),
                                       report_kept=report, confirm=ask)
        elif args.command == "quarantine":
            result = quarantine_drop(_config_dir(args.config), args.plugin_id, state=_state_dir(args.state))
        else:
            result = remove_plugin(_config_dir(args.config), args.plugin, state=_state_dir(args.state),
                                   report_kept=report)
    except NothingChanged as exc:
        err.write(f"not changed: {exc.detail}\n")
        return 1
    except InstallRefused as exc:
        # A read or write the system refused is the typed refusal filesystem_refused. What was written stays
        # as after a stop of the process: the next command finishes or drops the stopped publish.
        for code in exc.codes:
            err.write(f"refused: {code}\n")
        if exc.show_detail:
            err.write(f"{exc.detail}\n")
        for line in getattr(exc, "kept", ()):
            if line not in said:
                err.write(f"{line}\n")
        return 1
    for line in result.get("kept", ()):
        if line not in said:
            err.write(f"{line}\n")
    if result.get("result") == "quarantined":
        # What the held release asks for more, one line each, then the commands that go on from there.
        for line in [*result["asks"], result["next"]]:
            err.write(f"{line}\n")
    out.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return 0
