"""The ``recursiond`` console script (distribution ``csl-recursion``). Standard library only.

    recursiond install | upgrade | uninstall    the per-user systemd unit (control/commands/setup.py)
    recursiond provision                        unit, stores and the route homes' custody root
    recursiond doctor [--json] [--show-remediation] [--show-native]
                                                report this machine; no daemon is required
    recursiond config-view [--preset NAME] [--operator] [--diff-from NAME] [--posture-summary]
                                                print the redacted agent or operator flat config view
    recursiond observe [--json]                 local tool setup, owner-only record
    recursiond import --from codex|claude|cursor --dry-run
                                                print a proposed config and write nothing
    recursiond up                               start the user unit and print the GUI address
    recursiond serve [daemon options]           run the daemon in the foreground
    recursiond tui [TUI options]                the terminal UI against the running daemon (options go to it)
    recursiond --version                        print the installed csl-recursion version
    recursiond explain CODE | -                 what a refusal code means and what to run next
    recursiond --human COMMAND                  the same command, its answer printed for a person

On Windows and macOS, ``doctor``, ``serve``, ``local-doctor``, ``local-serve``, ``--help``,
and ``--version`` run natively via the cross-OS local runtime, while the Linux systemd
installer commands refuse with ``platform_unsupported`` (exit 1) before anything else is
imported. ``install``, ``upgrade``, ``uninstall``, and ``provision`` each print one JSON
object. ``doctor --json`` prints one report; without ``--json`` it prints one line per check. ``--show-remediation`` adds settings to copy for each adapter
whose telemetry is not turned off (a ``remediation`` key with ``--json``); it writes no file.
``observe`` prints one JSON object with or without ``--json``;
secret values stay out. ``import`` prints one JSON object and writes nothing. ``up`` prints
one JSON object. 0 is ok, 1 a refusal, a report that has a fail, or a socket that did not
answer, 2 a usage error. In human mode a closed output pipe exits 1 and Ctrl-C exits 130.

``serve`` checks the build before it imports anything of the daemon's: the daemon needs
free-threaded CPython 3.14 (``build_not_free_threaded`` otherwise). It then replaces this process
with ``<this interpreter> -X gil=0 -m recursion_core.daemon <options>``, so the GIL is off from the
interpreter's first line, whatever ``PYTHON_GIL`` says, and the daemon module runs as a module
(review check.md, row C047). It re-executes into the daemon module, never into this one, so it
cannot loop; the daemon checks the GIL again itself. The installed unit does not go through
``serve``: it starts the daemon module directly (``daemon_install.unit.daemon_exec_args``).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import sysconfig


def _prog() -> str:
    name = os.path.basename(sys.argv[0]).lower() if sys.argv else ""
    return "recursion" if name in ("recursion", "recursion.exe", "recursion-script.py") else "recursiond"


DAEMON_MODULE = "recursion_core.daemon"
EXIT_OK, EXIT_REFUSED, EXIT_USAGE = 0, 1, 2
_IMPORT_SOURCES = ("codex", "claude", "cursor")
_POSTURE_NAMES = ("casual", "personal", "power", "power-builder", "enterprise", "enterprise-airgap")
_CROSSOS_COMMANDS = frozenset({"doctor", "local-doctor", "local-serve", "serve"})
_SETUP_SPECS = (
    ("install", "create the daemon's stores and write its per-user systemd unit (twice changes nothing)"),
    ("upgrade", "create any missing store and rewrite the unit for this interpreter and this version"),
    ("uninstall", "remove the unit `install` wrote; the daemon's state folder and its stores stay"),
)
_SETUP_COMMANDS = frozenset(name for name, _ in _SETUP_SPECS)
_DESCRIPTION = (
    "Cross-OS local runtime on Windows, macOS and Linux: local-doctor, local-serve, doctor, serve. "
    "Linux only: systemd management (install, upgrade, uninstall, provision, up) and "
    "Linux-only CLI commands (tui, config-view, observe, import, explain). "
    "--version prints the installed csl-recursion version."
)


def _configure_doctor(parser) -> None:
    parser.add_argument("--json", action="store_true",
                        help="print one doctor report; without this, print one line per check")
    parser.add_argument("--show-remediation", dest="show_remediation", action="store_true",
                        help="also print settings that turn off each adapter's telemetry; "
                             "Recursion writes no adapter config")
    parser.add_argument("--show-native", dest="show_native", action="store_true",
                        help="also report optional native accelerator probe status and ABI tag")
    parser.add_argument("--show-local", dest="show_local", action="store_true",
                        help="also report cross-OS local runtime readiness checks")


def _native_status() -> dict:
    import recursion_core._native as native_probe  # ast.Import: nested ImportFrom set stays unchanged

    loaded = native_probe.probe() is not None
    return {
        "build_tag": native_probe.build_tag(),
        "disabled": os.environ.get(native_probe.SWITCH) == "0",
        "free_threaded_build": native_probe.free_threaded_build(),
        "loaded": loaded,
        "module": native_probe.MODULE,
    }


def _configure_local_doctor(parser) -> None:
    parser.add_argument("--json", action="store_true", help="print one JSON doctor report")
    parser.add_argument("--show-native", action="store_true",
                        help="also report optional native accelerator probe status and ABI tag")
    parser.add_argument("--state-dir", dest="state_dir", default=None, help="optional state directory to inspect")
    parser.add_argument("--runtime-dir", dest="runtime_dir", default=None, help="optional runtime directory to inspect")


def _local_doctor(argv, *, prog: str | None = None) -> int:
    import recursion_core.daemon._win32_qos as _win32_qos  # ast.Import: keeps ImportFrom set unchanged
    _win32_qos.opt_out_win32_ecoqos()
    import recursion_core.daemon.crossos_runtime as crossos_runtime  # ast.Import: keeps ImportFrom set unchanged

    return crossos_runtime.run_local_doctor_cli(argv, prog=prog or f"{_prog()} local-doctor")


def _local_doctor_default(argv) -> int:
    return _local_doctor(argv, prog=f"{_prog()} doctor")


def _handle_local_doctor(args) -> int:
    argv = []
    if getattr(args, "json", False):
        argv.append("--json")
    if getattr(args, "show_native", False):
        argv.append("--show-native")
    if getattr(args, "state_dir", None):
        argv.extend(["--state-dir", args.state_dir])
    if getattr(args, "runtime_dir", None):
        argv.extend(["--runtime-dir", args.runtime_dir])
    return _local_doctor(argv)


def _configure_local_serve(parser) -> None:
    parser.add_argument("--state-dir", dest="state_dir", default=None, help="durable state directory path")
    parser.add_argument("--runtime-dir", dest="runtime_dir", default=None, help="owner-only runtime directory path")
    parser.add_argument("--transport", default="auto", choices=("auto", "unix", "loopback_auth"),
                        help="local control transport mode (default: auto)")
    parser.add_argument("--with-gui", dest="with_gui", action="store_true", help="also serve the loopback GUI")
    parser.add_argument("--gui-port", dest="gui_port", type=int, default=0, help="loopback GUI port (default: 0)")
    parser.add_argument("--once", action="store_true", help="boot, print JSON status line, shut down, and exit 0")


def _local_serve(argv, *, prog: str | None = None) -> int:
    if not any(word in ("-h", "--help") for word in argv):
        for name in ("RECURSION_STATE_DIR", "RECURSION_RUNTIME_DIR"):
            if not _valid_text(os.environ.get(name, "")):
                print(f"configuration error: unset {name} or set it to a UTF-8 path", file=sys.stderr)
                return EXIT_REFUSED
    import recursion_core.daemon._win32_qos as _win32_qos  # ast.Import: keeps ImportFrom set unchanged
    _win32_qos.opt_out_win32_ecoqos()
    gc_tuned = _win32_qos.enter_daemon_gc_tuning()
    try:
        import recursion_core.daemon.crossos_runtime as crossos_runtime
        return crossos_runtime.run_local_serve_cli(argv, prog=prog or f"{_prog()} local-serve")
    finally:
        if gc_tuned:
            _win32_qos.leave_daemon_gc_tuning()


def _handle_local_serve(args) -> int:
    port = getattr(args, "gui_port", 0)
    if type(port) is not int or not 0 <= port <= 65535:
        print("usage error: --gui-port must be between 0 and 65535", file=sys.stderr)
        return EXIT_USAGE
    argv = []
    if getattr(args, "routes_config", None):
        argv.extend(["--routes", args.routes_config])
    if getattr(args, "state_dir", None):
        argv.extend(["--state-dir", args.state_dir])
    if getattr(args, "runtime_dir", None):
        argv.extend(["--runtime-dir", args.runtime_dir])
    if getattr(args, "transport", None):
        argv.extend(["--transport", args.transport])
    if getattr(args, "with_gui", False):
        argv.append("--with-gui")
    if port:
        argv.extend(["--gui-port", str(port)])
    if getattr(args, "once", False):
        argv.append("--once")
    return _local_serve(argv)


def _handle_doctor(args) -> int:
    import recursion_core.setup.doctor as doctor

    report = doctor.run(None)
    # Printed from the report's rows: nothing is read again and no adapter file is written.
    show = getattr(args, "show_remediation", False) is True
    show_native = getattr(args, "show_native", False) is True
    show_local = getattr(args, "show_local", False) is True
    native = _native_status() if show_native else None
    local_report = None
    if show_local:
        import recursion_core.daemon.crossos_runtime as crossos_runtime

        local_report = crossos_runtime.run_crossos_doctor()
    if args.json:
        payload = dict(report)
        if show:
            import recursion_core.setup.adapter_posture as adapter_posture

            payload["remediation"] = adapter_posture.remediation(report)
        if native is not None:
            payload["native"] = native
        if local_report is not None:
            payload["local"] = local_report
        print(json.dumps(payload, sort_keys=True))
    else:
        sys.stdout.write(doctor.text(report))
        if show:
            import recursion_core.setup.adapter_posture as adapter_posture

            sys.stdout.write(adapter_posture.remediation_text(report))
        if native is not None:
            state = "ok" if native["loaded"] else "fallback"
            sys.stdout.write(
                f"native.accelerator: {state}  module={native['module']} "
                f"build_tag={native['build_tag']} disabled={str(native['disabled']).lower()}\n"
            )
        if local_report is not None:
            import recursion_core.daemon.crossos_runtime as crossos_runtime

            sys.stdout.write(crossos_runtime.format_doctor_text(local_report, prefix="local."))
    return doctor.exit_code(report)


def _configure_observe(parser) -> None:
    parser.add_argument("--json", action="store_true",
                        help="print one observe report")


def _handle_observe(args) -> int:
    import recursion_core.setup.observe as observe

    # One object either way. The flag is on the row so --help and --json agree.
    if type(args.json) is not bool:
        print("usage error: --json", file=sys.stderr)
        return EXIT_USAGE
    return observe.command(sys.stdout, sys.stderr)


def _configure_import(parser) -> None:
    parser.add_argument("--from", dest="source", required=True, choices=_IMPORT_SOURCES,
                        help="local tool to read: codex, claude or cursor")
    parser.add_argument("--dry-run", dest="dry_run", action="store_true",
                        help="print the proposal and write nothing")


def _handle_import(args) -> int:
    import recursion_core.setup.import_ as import_

    return import_.command(
        sys.stdout, sys.stderr, source=args.source, dry_run=args.dry_run is True,
    )


def _configure_plain(parser) -> None:
    """A subcommand with no options. The table's shape stays (name, help, configure, handle)."""


def _handle_provision(_args) -> int:
    import recursion_core.control.commands.setup as setup_commands

    return setup_commands.provision_command()


def _handle_up(_args) -> int:
    import recursion_core.setup.up as up

    return up.command()


def _configure_explain(parser) -> None:
    parser.add_argument("code", help="a refusal code, or - to read one JSON answer from stdin")


def _handle_explain(args) -> int:
    import recursion_core.control.recovery as recovery  # an ast.Import: the nested ImportFrom set is unchanged

    return recovery.explain_command(args.code, sys.stdin, sys.stdout, human=getattr(args, "human", False),
                                    environ=os.environ)


def _configure_config_view(parser) -> None:
    parser.add_argument("--preset", default=None, choices=_POSTURE_NAMES,
                        help="posture to inspect: casual (or personal), power (or power-builder) or enterprise "
                             "(or enterprise-airgap); your posture.profile setting when not given")
    parser.add_argument("--operator", action="store_true",
                        help="print operator provenance view instead of the redacted agent view")
    parser.add_argument("--diff-from", dest="diff_from", default=None, choices=_POSTURE_NAMES,
                        help="print what changes from this posture, each loosened permission named")
    parser.add_argument("--posture-summary", dest="posture_summary", action="store_true",
                        help="print the posture with the organization's policy file applied")


def _handle_config_view(args) -> int:
    import recursion_core.setup.config_introspect as config_introspect  # ast.Import: keeps ImportFrom set unchanged
    import recursion_core.setup.posture_profiles as posture_profiles

    name, operator = args.preset, getattr(args, "operator", False)
    diff_from = getattr(args, "diff_from", None)
    if name is None:
        name, warnings = posture_profiles.configured_posture(os.environ)
        for line in warnings:
            print(line, file=sys.stderr)
    if getattr(args, "posture_summary", False):
        found = posture_profiles.evaluate_posture(name, org_policy=posture_profiles.read_org_policy())
        show = posture_profiles.operator_posture_json if operator else posture_profiles.agent_posture_json
        try:
            out = show(found, diff_from=diff_from)
        except PermissionError:
            print("refused: agent.introspection is off, so an agent may not read this view; a person can add "
                  "--operator", file=sys.stderr)
            return EXIT_REFUSED
    elif diff_from is not None:
        out = posture_profiles.diff_json(diff_from, name)
    else:
        preset = posture_profiles.CONFIG_PRESETS[posture_profiles.resolve_posture_name(name)]
        eff = config_introspect.effective_config(preset)
        out = config_introspect.explain_for_operator(eff) if operator else config_introspect.agent_json(eff)
    sys.stdout.write(out)
    return EXIT_OK


# Commands that print for a person themselves under --human; every other command's output is held and rendered.
_SELF_RENDERING = ("explain",)


# Later cogs append a row: (name, help, configure, handle). configure adds that command's options.
# This is the one SUBCOMMANDS table. Doctor owns it; a later draft appends its row here.
SUBCOMMANDS = (
    ("doctor", "report what is ok, warn, fail or unknown on this machine",
     _configure_doctor, _handle_doctor),
    ("config-view", "print the redacted agent or operator flat configuration view for a preset",
     _configure_config_view, _handle_config_view),
    ("observe", "report local tool setup into an owner-only record; secret values stay out",
     _configure_observe, _handle_observe),
    ("import", "print a proposed Recursion config and write nothing",
     _configure_import, _handle_import),
    ("provision", "create the stores, the route homes' custody root and the per-user unit",
     _configure_plain, _handle_provision),
    ("up", "start the per-user unit and print the GUI address when the socket answers",
     _configure_plain, _handle_up),
    ("explain", "say what a refusal code means and what to run next; put --human first to print any "
                "command's answer for a person",
     _configure_explain, _handle_explain),
    ("local-doctor", "report cross-OS local runtime readiness on Windows, macOS, or Linux",
     _configure_local_doctor, _handle_local_doctor),
    ("local-serve", "run the cross-OS local daemon runtime in the foreground on Windows, macOS, or Linux",
     _configure_local_serve, _handle_local_serve),
)


class _Usage(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # a usage error is an exit status, as in recursion-control
        raise _Usage(message)

    def print_help(self, file=None):
        # argparse normally swallows OSError here, including an unbuffered broken pipe.
        text = self.format_help().encode("ascii", "backslashreplace").decode("ascii")
        (sys.stdout if file is None else file).write(text)


def _valid_text(value) -> bool:
    if type(value) is not str or "\x00" in value:
        return False
    try:
        value.encode("utf-8")  # POSIX argv and environ can contain surrogate-escaped bytes.
    except UnicodeError:
        return False
    return True


def _arguments(args) -> list[str]:
    if isinstance(args, (str, bytes, bytearray)):
        raise ValueError("expected a sequence of arguments")
    try:
        words = list(args)
    except (TypeError, ValueError):
        raise ValueError("pass a sequence of UTF-8 arguments") from None
    if not all(_valid_text(word) for word in words):
        raise ValueError("pass UTF-8 arguments without NUL")
    return words


def _usage_error(message: str) -> int:
    safe = "".join(ch if " " <= ch <= "~" else ch.encode("unicode_escape").decode("ascii") for ch in message)
    print(f"usage error: {safe}", file=sys.stderr)
    return EXIT_USAGE


def _closed_output(out, exc: OSError) -> bool:
    if isinstance(exc, BrokenPipeError):
        return True
    import errno
    # Windows can report EINVAL on a pipe write. A config read can raise it too.
    if exc.errno != errno.EBADF and not (sys.platform == "win32" and exc.errno == errno.EINVAL):
        return False
    import stat

    try:
        mode = os.fstat(out.fileno()).st_mode
    except OSError as probe:
        return exc.errno == probe.errno == errno.EBADF
    except (AttributeError, ValueError):
        return False
    return exc.errno == errno.EINVAL and stat.S_ISFIFO(mode)


def main(argv=None) -> int:
    def build_parser():
        parser = _Parser(prog=_prog(), description=_DESCRIPTION, allow_abbrev=False)
        parser.add_argument("--version", action="store_true",
                            help="print the installed csl-recursion version and exit")
        commands = parser.add_subparsers(dest="command", metavar="command")
        for name, help_text in _SETUP_SPECS:
            commands.add_parser(name, help=help_text, description=help_text)
        commands.add_parser("serve", help="run the daemon in the foreground; options after it go to the daemon",
                            add_help=False)
        commands.add_parser("tui", help="open the terminal UI against the running daemon; options after it go to the TUI",
                            add_help=False)
        handlers = {}
        for name, help_text, configure, handle in SUBCOMMANDS:
            sub = commands.add_parser(name, help=help_text, allow_abbrev=False)
            configure(sub)
            handlers[name] = handle
        return parser, commands, handlers

    try:
        argv = _arguments(sys.argv[1:] if argv is None else argv)
    except ValueError as exc:
        return _usage_error(str(exc))
    human = argv[:1] == ["--human"]  # only as the first word, so no command's own value is ever read as it
    try:
        # redirect_stdout is process-wide. Direct writers must share the capture lock too.
        with _HUMAN_LOCK:
            out = sys.stdout
            if out is None or getattr(out, "closed", False) is True:
                return EXIT_REFUSED
            try:
                status = _dispatch(argv, human, build_parser)
            except OSError as exc:
                if not _closed_output(out, exc):
                    raise
                status = EXIT_REFUSED
            try:
                out.flush()
            except OSError as exc:
                closed = _closed_output(out, exc)
                if out is sys.__stdout__:  # Suppress a second failed flush at interpreter shutdown.
                    import contextlib
                    with contextlib.suppress(OSError):
                        out.close()
                if not closed:
                    print("output error: check the output destination and available space", file=sys.stderr)
                return EXIT_REFUSED
            return status
    except KeyboardInterrupt:
        if not human:
            raise
        return 130
    except (ValueError, OSError):
        print("command failed: check environment settings, config file permissions and UTF-8 encoding",
              file=sys.stderr)
        return EXIT_REFUSED


def _dispatch(argv: list[str], human: bool, build_parser) -> int:
    if human:
        argv = argv[1:]
        if argv[:1] in (["serve"], ["tui"], ["local-serve"]):  # each hands the terminal or the process to another program
            print(f"usage error: --human does not apply to {argv[0]}", file=sys.stderr)
            return EXIT_USAGE
    if argv[:1] == ["serve"]:
        return serve(argv[1:])
    if argv[:1] == ["--version"]:  # like --help, answered on every system: it reads only the package metadata
        if len(argv) == 1:
            return _print_version()
        print("usage error: --version takes no other arguments", file=sys.stderr)
        return EXIT_USAGE
    # argparse can exit on subcommand help before reporting an unknown leading option.
    if argv and argv[0].startswith("-") and argv[0] not in ("-", "-h", "--help", "--"):
        return _usage_error(f"unrecognized option {argv[0]}")
    if argv[:1] == ["tui"] and len(argv) == 2 and argv[1] in ("-h", "--help", "--version"):
        return _tui(argv[1:])
    if argv[:1] == ["local-doctor"]:
        if human:
            return _as_human(_local_doctor, argv[1:])
        return _local_doctor(argv[1:])
    if argv[:1] == ["local-serve"]:
        return _local_serve(argv[1:])
    if argv[:1] == ["doctor"] and not _linux():
        if human:
            return _as_human(_local_doctor_default, argv[1:])
        return _local_doctor_default(argv[1:])
    if argv[:1] == ["tui"] and _linux():  # pass all TUI options through untouched
        return _tui(argv[1:])
    if not _linux():
        first = next((tok for tok in argv if tok != "--"), None)
        known = _SETUP_COMMANDS | {row[0] for row in SUBCOMMANDS} | {"serve", "tui"}
        if first in known and (argv[:1] == ["--"] or first not in _CROSSOS_COMMANDS):
            return _refuse_platform(human)
    parser, commands, handlers = build_parser()
    if not _linux():
        first = next((tok for tok in argv if tok != "--"), None)
        if first in commands.choices and (argv[:1] == ["--"] or first not in _CROSSOS_COMMANDS):
            return _refuse_platform(human)
    try:
        args = parser.parse_args(argv)
    except _Usage as exc:
        return _usage_error(str(exc))
    except SystemExit as exc:  # --help
        return exc.code if isinstance(exc.code, int) else EXIT_USAGE
    if args.command is None:
        return _usage_error(f"a command is required. Run {_prog()} --help for a list of commands")
    if not _linux():  # All cross-OS commands have already returned above.
        return _refuse_platform(human)
    if args.command in handlers:
        if human:
            args.human = True
            if args.command not in _SELF_RENDERING:
                return _as_human(handlers[args.command], args)
        return handlers[args.command](args)
    from recursion_core.control.commands import setup

    args.out, args.err = sys.stdout, sys.stderr
    if human:
        return _as_human(lambda parsed: setup.dispatch(parsed, None), args)
    return setup.dispatch(args, None)


def serve(args) -> int:
    """Run the daemon in this process's place, with the GIL off. Returns only on a refusal."""

    try:
        argv = _arguments(args)
    except ValueError as exc:
        return _usage_error(str(exc))
    if not _linux():
        if argv in (["-h"], ["--help"]):
            print(
                f"usage: {_prog()} serve [options]\n\n"
                "run the daemon in the foreground on Linux (options go to recursion_core.daemon) "
                "or the cross-OS local runtime on Windows and macOS\n"
                "options (Windows/macOS): --state-dir PATH, --runtime-dir PATH, "
                "--transport {auto,unix,loopback_auth}, --with-gui, --gui-port PORT, --once"
            )
            return EXIT_OK
        if any(tok in ("-h", "--help") for tok in argv):
            print("usage error: --help takes no extra arguments", file=sys.stderr)
            return EXIT_USAGE
        return _local_serve(argv, prog=f"{_prog()} serve")
    if not _daemon_build():
        return _refuse("build_not_free_threaded",
                       f"the daemon needs free-threaded CPython 3.14 (python3.14t); this is "
                       f"{sys.implementation.name} {sys.version_info[0]}.{sys.version_info[1]}"
                       f"{' free-threaded' if sysconfig.get_config_var('Py_GIL_DISABLED') else ' with the GIL'}")
    executable = sys.executable
    if type(executable) is not str or "\x00" in executable or not os.path.isabs(executable):
        return _refuse("interpreter_unknown", "this interpreter does not know its own path")
    try:
        os.execv(executable, daemon_argv(executable, argv))
    except (OSError, ValueError) as exc:  # execv returns only by raising
        return _refuse("interpreter_unknown", f"{executable} could not be started: {type(exc).__name__}: {exc}")
    return EXIT_REFUSED  # not reached: execv either replaces the process or raises


def _tui(args) -> int:
    import recursion_core.control.tui as tui_entry  # an ast.Import: the bootstrap's nested ImportFrom set is unchanged

    return tui_entry.main(args)


def _print_version() -> int:
    import recursion_core

    version = recursion_core.__version__
    print(version if version.isascii() and version.isprintable() else recursion_core.UNKNOWN_VERSION)
    return EXIT_OK


def daemon_argv(interpreter: str, args) -> list[str]:
    if type(interpreter) is not str or not interpreter or "\x00" in interpreter:
        raise ValueError("invalid interpreter path")
    return [interpreter, "-X", "gil=0", "-m", DAEMON_MODULE, *_arguments(args)]


def _linux() -> bool:
    return sys.platform.startswith("linux")


def _daemon_build() -> bool:
    return (sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14)
            and bool(sysconfig.get_config_var("Py_GIL_DISABLED")))


def _platform_detail() -> str:
    prog = _prog()
    return (f"This {prog} command is currently available only on Linux; this system is {sys.platform}. "
            "Windows and macOS are not supported yet for this command. "
            f"For the local runtime, run {prog} local-doctor or {prog} local-serve --with-gui "
            "(add --once for a smoke check).")


def _refuse_platform(human: bool) -> int:
    if human:
        return _refuse_human("platform_unsupported", _platform_detail())
    return _refuse("platform_unsupported", _platform_detail())


def _refuse(code: str, detail: str) -> int:
    print(json.dumps({"code": code, "detail": detail}, sort_keys=True), file=sys.stdout)
    return EXIT_REFUSED


def _refuse_human(code: str, detail: str) -> int:
    import recursion_core.control.recovery as recovery

    sys.stdout.write(recovery.render_answer({"code": code, "detail": detail},
                                            color=recovery.color_wanted(sys.stdout, os.environ)))
    return EXIT_REFUSED


def _capture_lock():
    import _thread
    return _thread.RLock()


_HUMAN_LOCK = _capture_lock()


def _as_human(handle, args) -> int:
    """Run ``handle`` with stdout held, then print what it printed, for a person. The exit status is the
    handler's own. Without a leading --human this is never called, so every JSON byte stays as it is."""
    import contextlib
    import io
    import recursion_core.control.recovery as recovery

    with _HUMAN_LOCK, io.StringIO() as held:
        real = sys.stdout
        missing = object()
        original = getattr(args, "out", missing)
        with contextlib.redirect_stdout(held):
            try:
                if original is not missing:
                    args.out = held
                status = handle(args)
            finally:
                if original is not missing:
                    args.out = original
        real.write(recovery.render_output(held.getvalue(), color=recovery.color_wanted(real, os.environ)))
        return status


if __name__ == "__main__":
    sys.exit(main())
