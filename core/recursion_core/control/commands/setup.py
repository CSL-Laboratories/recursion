"""``recursiond install | upgrade | uninstall``: the per-user service unit and the daemon's stores (lane INSTALL).

One command family in the shape of seam S2 (``control/commands/__init__.py`` on SPINE's #369):
``NAMES``, ``parser(family)`` and ``dispatch(args, client) -> exit status``. ``recursiond`` runs it
today (``recursion_core._entrypoints``); nothing is registered in the command table until SPINE's
seams merge, and then lane INSTALL's ``setup/hooks.py`` registers this same family.

Each command prints one JSON object on stdout. Success is ``"code": "ok"`` (exit 0), with
``changed`` (whether a file was written or removed), ``unit`` (its path) and ``next`` (the
``systemctl --user`` commands that apply the change; none is run here); ``install`` and
``upgrade`` add ``stores``, one ``{"kind", "path", "created"}`` for the breaker store and one for
the revocation store, and ``ledger`` (``kind``, ``path``, ``created``, ``detail``). ``install`` and
``upgrade`` bind the ledger to the install's own authority key: on a profile with none they make it
(Ed25519, owner-only, ``~/.config/recursion/authority/anchor.key``), create the ledger bound to its public
half (``created`` true, ``detail`` empty) and print one line on stderr saying so; the key itself is never
printed, logged or answered. A key, a ledger and ``install.json``'s ``authority_anchor`` that disagree are
refused ``authority_anchor_disagrees`` before anything is written. Where this interpreter cannot import
``cryptography`` no key is made and ``detail`` says so, with no ledger created. A refusal
is ``"code": <kind>`` with ``detail`` (exit 1). A file-system error
on the way (a folder the user cannot write, a full disk) is the refusal ``filesystem_error``, its
detail naming the error and the path; files written before it stay written, so the answer does not
say that nothing changed. ``XDG_CONFIG_HOME`` naming another folder than ``~/.config`` is refused
``config_home_elsewhere``, before anything is read: a user manager started with it reads its units
from there, not from ``~/.config/systemd/user`` where these commands write. ``XDG_STATE_HOME`` is the
person's choice of the state folder: ``install`` and ``upgrade`` make the stores in
``$XDG_STATE_HOME/recursion`` and write a unit that sets the daemon's ``XDG_STATE_HOME`` to that same
absolute place (``daemon_install.layout.state_home`` names it; unset or empty is ``~/.local/state``,
the standard's default). A relative value is refused ``state_home_relative``. With a chosen place the
answer adds ``state`` (the state folder in use) and, when the default's plugin-security folder holds a
store, ``stores_left``: one sentence saying those stores are left where they are and not used; the
product never moves or removes a store. Both variables are read from this command's own environment,
the nearest this package gets to the user manager's (it starts no process to ask it); the refusal of
``XDG_CONFIG_HOME`` says how to run the command without it. Off Linux the family refuses
``platform_unsupported`` before it reads
anything (``recursiond`` refuses there first; this holds the same once the family is registered in
the control CLI).

``XDG_CONFIG_HOME`` naming another folder than ``~/.config`` is refused ``config_home_elsewhere``,
before anything is read: a user manager started with it reads its units from there, not from
``~/.config/systemd/user`` where these commands write. ``XDG_STATE_HOME`` chooses the state folder, as
above; a relative value is refused ``state_home_relative`` by ``install`` and ``upgrade`` before anything
is read. ``uninstall`` touches no state and does not read it. A password database that gives no entry
for this user (none,
or a failed lookup: CPython raises ``KeyError`` for both) is ``home_unknown``, before anything is read.

``install`` and ``upgrade`` point the unit at the interpreter running this command, and first ask
that interpreter, isolated (``-I``, from ``/``) with ``-W error::RuntimeWarning`` and without
``-X gil=0``, what it is. An extension that would switch the GIL on raises during that probe
instead of loading silently. The interpreter must be
free-threaded CPython 3.14 (``interpreter_not_free_threaded``), and it must import this same
``recursion_core`` with no ``PYTHONPATH`` (``not_installed``), or the daemon could not start.

``provision`` is that same ``install``: the unit, the stores and the route homes' custody root,
as one JSON object. It runs no ``systemctl``. A second call, when those are already what
``install`` would write, changes nothing.
"""

from __future__ import annotations

import json
import os
import sys

_setup = sys.modules[__name__]

NAMES = ("install", "upgrade", "uninstall")
EXIT_OK, EXIT_REFUSED = 0, 1
_HELP = {
    "install": "create the daemon's stores and write its per-user systemd unit (twice changes nothing)",
    "upgrade": "create any missing store and rewrite the unit for this interpreter and this version",
    "uninstall": "remove the unit `install` wrote; the daemon's state folder and its stores stay",
}
_MISSING = object()
_LAZY_EXPORTS = (
    "ANCHOR_MADE",
    "InstallRefused",
    "Roots",
    "chosen_state_home",
    "daemon_exec_args",
    "install",
    "owned_paths",
    "subprocess",
    "uninstall",
    "upgrade",
)


def __getattr__(name: str):
    if name == "subprocess":
        import subprocess as value
    elif name == "InstallRefused":
        from recursion_core.daemon_install.errors import InstallRefused as value
    elif name == "Roots":
        from recursion_core.daemon_install.layout import Roots as value
    elif name == "chosen_state_home":
        from recursion_core.daemon_install.layout import chosen_state_home as value
    elif name == "owned_paths":
        from recursion_core.daemon_install.layout import owned_paths as value
    elif name == "daemon_exec_args":
        from recursion_core.daemon_install.unit import daemon_exec_args as value
    elif name == "ANCHOR_MADE":
        from recursion_core.daemon_install.install import ANCHOR_MADE as value
    elif name == "install":
        from recursion_core.daemon_install.install import install as value
    elif name == "uninstall":
        from recursion_core.daemon_install.install import uninstall as value
    elif name == "upgrade":
        from recursion_core.daemon_install.install import upgrade as value
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return globals().setdefault(name, value)


def __dir__() -> list[str]:
    return sorted({*globals(), *_LAZY_EXPORTS})


def _attr(name: str):
    value = globals().get(name, _MISSING)
    return __getattr__(name) if value is _MISSING else value

# Run by the interpreter the unit will run, as the unit runs it. Standard library only.
_PROBE = r"""
import json, sys, sysconfig
info = {"implementation": sys.implementation.name, "version": list(sys.version_info[:2]),
        "free_threaded_build": bool(sysconfig.get_config_var("Py_GIL_DISABLED")), "package": None}
try:
    import recursion_core
    info["package"] = recursion_core.__file__
except ImportError:
    pass
print(json.dumps(info))
"""


def parser(family) -> None:
    for name in NAMES:
        family.add_parser(name, help=_HELP[name], description=_HELP[name])


def dispatch(args, client) -> int:
    """S2's dispatch. ``client`` is unused: these commands work before any daemon exists."""

    import recursion_core

    out = getattr(args, "out", None) or sys.stdout
    if not sys.platform.startswith("linux"):
        _print(out, {"code": "platform_unsupported", "action": args.command,
                     "detail": f"the per-user service needs Linux with systemd; this system is {sys.platform}"})
        return EXIT_REFUSED
    try:
        roots = default_roots()
    except _setup.InstallRefused as exc:  # no password entry for this user, or the lookup failed
        _print(out, {"code": exc.kind, "action": args.command, "detail": exc.detail})
        return EXIT_REFUSED
    return run(args.command, out=out, roots=roots, interpreter=sys.executable,
               package=recursion_core.__file__)


def default_roots() -> _setup.Roots:
    """This user's home as the user manager sees it (``%h``): the password database, not ``$HOME``."""

    import pwd  # POSIX only; ``recursiond`` refuses every command elsewhere before this runs

    try:
        home = pwd.getpwuid(os.geteuid()).pw_dir
    # CPython 3.12 and 3.14 raise KeyError for no entry and for a lookup that failed (NSS, LDAP) alike
    # (Modules/pwdmodule.c); an OSError, from another implementation, is held to the same refusal (DeepSeek F10-2).
    except (KeyError, OSError):
        raise _setup.InstallRefused(
            "home_unknown",
            "the password database gives no entry for this user (none, or "
            "the lookup failed), so the user manager's %h is not known",
        ) from None
    return _attr("Roots")(home=home)


def run(action: str, *, out, roots: _setup.Roots, interpreter: str, package: str, probe=None, environ=None,
        err=None) -> int:
    probe = probe_interpreter if probe is None else probe
    environ = os.environ if environ is None else environ
    err = sys.stderr if err is None else err
    try:
        refuse_elsewhere(action, environ, roots)
        if action == "uninstall":
            plan = _attr("uninstall")(roots)
        elif action in ("install", "upgrade"):
            require_daemon_interpreter(probe(interpreter), interpreter, package)
            step = _attr("install") if action == "install" else _attr("upgrade")
            chosen = _attr("Roots")(home=roots.home, state_home=environ.get("XDG_STATE_HOME") or None)
            # A key made now is told once it is kept (the step ended made, or the unit is at its name): one line, its
            # path only. A failure before that removes the key with the ledger, and nothing is told.
            plan = step(chosen, _attr("daemon_exec_args")(interpreter), make_anchor=True,
                        on_anchor_made=lambda path: _emit_anchor_made(err, path))
        else:
            raise _setup.InstallRefused("action", repr(action))
    except _setup.InstallRefused as exc:
        _print(out, {"code": exc.kind, "action": action, "detail": exc.detail})
        return EXIT_REFUSED
    except OSError as exc:
        _print(out, {"code": "filesystem_error", "action": action, "detail": _filesystem_detail(exc, roots)})
        return EXIT_REFUSED
    answer = {"code": "ok", "action": action, "changed": plan.changed, "unit": plan.unit,
              "next": [list(command) for command in plan.commands]}
    if action != "uninstall":
        answer["interpreter"] = interpreter
        answer["stores"] = [{"kind": kind, "path": path, "created": created} for kind, path, created in plan.stores]
        if plan.ledger is not None:
            path, created, detail = plan.ledger
            answer["ledger"] = {"kind": "ledger", "path": path, "created": created, "detail": detail}
        if plan.state:  # a chosen place: the folder in use, and what is left in the default one
            answer["state"] = plan.state
            if plan.left:
                answer["stores_left"] = plan.left
        if plan.filesystem:
            answer["filesystem"] = list(plan.filesystem)
    _print(out, answer)
    return EXIT_OK


def refuse_elsewhere(action: str, environ, roots: _setup.Roots) -> None:
    """Refuse an ``XDG_CONFIG_HOME`` (every command) that names another folder than the default under the
    home, an ``XDG_STATE_HOME`` (``install``, ``upgrade``) that is relative (``state_home_relative``,
    from the one resolver), or an ``XDG_STATE_HOME`` (``provision``) that names another folder than the
    default under the home (``state_home_elsewhere``). Unset or empty is the default; a relative
    ``XDG_CONFIG_HOME`` names no folder for sure, so it is refused too."""

    roots_cls = _attr("Roots")
    if action in ("install", "upgrade"):
        home = roots.home if type(roots) is roots_cls and type(roots.home) is str else ""
        _attr("chosen_state_home")(home, environ.get("XDG_STATE_HOME") or None)
    checks = [("XDG_CONFIG_HOME", ".config", "config_home_elsewhere")]
    if action == "provision":
        checks.append(("XDG_STATE_HOME", ".local/state", "state_home_elsewhere"))
    for name, default, code in checks:
        value = environ.get(name) or ""
        if not value:
            continue
        home = roots.home if type(roots) is roots_cls and type(roots.home) is str else ""
        expected = os.path.join(home, *default.split("/"))
        if home and os.path.isabs(value) and os.path.realpath(value) == os.path.realpath(expected):
            continue
        if code == "config_home_elsewhere":
            detail = (f"XDG_CONFIG_HOME is {value}: a user manager started with it reads its units from "
                      f"{value}/systemd/user, and this command writes ~/.config/systemd/user. If "
                      f"`systemctl --user show-environment` does not list XDG_CONFIG_HOME, run "
                      f"`env -u XDG_CONFIG_HOME recursiond {action}`; if it does, the unit cannot be installed "
                      "for that user manager yet")
        else:
            detail = (f"XDG_STATE_HOME is {value}: a daemon started with it keeps its state (the revocation and "
                      f"breaker stores, the run registry) in {value}/recursion, and the unit puts it in "
                      "~/.local/state/recursion. Stop that daemon and move the folder there first; if no daemon "
                      f"ran with it, run `env -u XDG_STATE_HOME recursiond {action}`")
        raise _setup.InstallRefused(code, detail)


def _emit_anchor_made(err, path: str) -> None:
    """Print the informational anchor notice to ``err``; never abort setup or pollute stdout."""

    if err is None:
        return
    try:
        print(_attr("ANCHOR_MADE").format(path=path), file=err)
    except (OSError, ValueError):
        pass


def _filesystem_detail(exc: OSError, roots: _setup.Roots) -> str:
    """The error and the path. A call on an open file or folder (``fsync``, ``read``, ``write``) names
    no path, so the unit's folder, where every file these commands write or remove is, is named, under
    the home resolved as every other message names it. The sentences the error carries as notes (``add_note``:
    what a failed step could not remove, a unit kept in place) follow on the same line, so the person reads them."""

    detail = f"{type(exc).__name__}: {exc}"
    if exc.filename is None:
        detail += f" (in {os.path.join(os.path.realpath(roots.home), '.config', 'systemd', 'user')})"
    notes = [" ".join(note.split()) for note in getattr(exc, "__notes__", ()) if isinstance(note, str)]
    return " ".join([detail] + [note for note in notes if note])


def probe_interpreter(interpreter: str) -> dict:
    """What ``interpreter`` is, asked with ``-I`` and ``-W error::RuntimeWarning``, from ``/``.

    ``-X gil=0`` is not passed. An extension that would switch the GIL on warns, and that warning
    is an error, so the probe refuses instead of loading the extension silently.
    """

    sp = _attr("subprocess")
    try:
        done = sp.run(
            [interpreter, "-I", "-W", "error::RuntimeWarning", "-c", _PROBE],
            cwd="/", capture_output=True, text=True, timeout=120, check=False)
    except (OSError, sp.SubprocessError, UnicodeDecodeError) as exc:
        raise _setup.InstallRefused(
            "interpreter_unknown", f"{interpreter} could not be run: {type(exc).__name__}",
        ) from None
    try:
        info = json.loads(done.stdout) if done.returncode == 0 else None
    except ValueError:
        info = None
    if type(info) is not dict:
        raise _setup.InstallRefused(
            "interpreter_unknown", f"{interpreter} did not answer the probe (exit {done.returncode})",
        )
    return info


def require_daemon_interpreter(info: dict, interpreter: str, package: str) -> None:
    version = info.get("version")
    if (info.get("implementation") != "cpython" or version != [3, 14]
            or info.get("free_threaded_build") is not True):
        shown = ".".join(str(part) for part in version) if type(version) is list else "unknown"
        build = "free-threaded" if info.get("free_threaded_build") is True else "with the GIL"
        raise _setup.InstallRefused(
            "interpreter_not_free_threaded",
            f"the daemon needs free-threaded CPython 3.14 (python3.14t); {interpreter} is "
            f"{info.get('implementation')} {shown} {build}. Install csl-recursion into a python3.14t "
            "environment and run its recursiond.")
    found = info.get("package")
    if type(found) is not str:
        raise _setup.InstallRefused(
            "not_installed",
            f"{interpreter} cannot import recursion_core without PYTHONPATH, so the unit could not start "
            "the daemon. Install csl-recursion into that interpreter's environment and run its recursiond.")
    if os.path.realpath(os.path.dirname(found)) != os.path.realpath(os.path.dirname(package)):
        raise _setup.InstallRefused(
            "not_installed",
            f"{interpreter} imports recursion_core from {os.path.dirname(found)}, not the copy running this "
            f"command ({os.path.dirname(package)}). Run the recursiond installed beside that interpreter.")


def _print(out, answer: dict) -> None:
    print(json.dumps(answer, sort_keys=True), file=out)


def provision_command(out=None) -> int:
    """``recursiond provision``: this user's roots, this interpreter, one JSON object on stdout."""

    import recursion_core

    out = sys.stdout if out is None else out
    if not sys.platform.startswith("linux"):
        _print(out, {"code": "platform_unsupported", "action": "provision",
                     "detail": f"the per-user service needs Linux with systemd; this system is {sys.platform}"})
        return EXIT_REFUSED
    try:
        roots = default_roots()
    except _setup.InstallRefused as exc:
        _print(out, {"code": exc.kind, "action": "provision", "detail": exc.detail})
        return EXIT_REFUSED
    return provision(out, roots=roots, interpreter=sys.executable, package=recursion_core.__file__)


def provision(out, *, roots: _setup.Roots, interpreter: str, package: str, probe=None, environ=None) -> int:
    """Write the unit, the stores and the route homes' custody root. A second call changes nothing.

    This is ``install`` (``daemon_install.install``): on this branch that creates the breaker
    store, the revocation store and ``<state>/homes``, then the unit. The printed ``next``
    commands are the ones ``install`` returns; none is run here. ``KeyboardInterrupt`` and
    ``SystemExit`` propagate. A second caller, with its own roots, gets its own answer.
    """

    probe = probe_interpreter if probe is None else probe
    environ = os.environ if environ is None else environ
    try:
        refuse_elsewhere("provision", environ, roots)
        require_daemon_interpreter(probe(interpreter), interpreter, package)
        paths = _attr("owned_paths")(roots)
        homes_before = os.path.lexists(paths.homes)
        plan = _attr("install")(roots, _attr("daemon_exec_args")(interpreter))
    except _setup.InstallRefused as exc:
        _print(out, {"code": exc.kind, "action": "provision", "detail": exc.detail})
        return EXIT_REFUSED
    except OSError as exc:
        _print(out, {"code": "filesystem_error", "action": "provision", "detail": _filesystem_detail(exc, roots)})
        return EXIT_REFUSED
    answer = {
        "code": "ok",
        "action": "provision",
        "changed": bool(plan.changed),
        "unit": plan.unit,
        "interpreter": interpreter,
        "stores": [{"kind": kind, "path": path, "created": created} for kind, path, created in plan.stores],
        "homes": {"root": paths.homes, "created": (not homes_before) and os.path.lexists(paths.homes)},
        "next": [list(command) for command in plan.commands],
    }
    if plan.filesystem:
        answer["filesystem"] = list(plan.filesystem)
    _print(out, answer)
    return EXIT_OK
