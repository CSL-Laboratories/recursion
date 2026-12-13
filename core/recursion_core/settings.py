"""A person's own settings: one owner-only file, ``$XDG_CONFIG_HOME/recursion/settings.toml``.

A trade-off the core makes is a setting with a default, declared once in ``SETTINGS``; it is never a
second mechanism. The file is optional: with no file every default is in force. Its form::

    version = 1

    [plugin_host]
    gil_check = true      # a comment may say why

The rules this module keeps:

* ONE place. The file is read only at ``$XDG_CONFIG_HOME/recursion/settings.toml`` of the daemon's own
  environment (``$HOME/.config`` when the variable is unset, as for ``routes.json``; a relative value is
  ignored, so the current folder is never the place). ``load`` takes that environment and nothing else: never the current folder, a
  project, a run's workspace or environment, a plugin's folder, message or manifest, or a command-line value.
* OWNER-ONLY. The file is used only if it is a regular file, not a link, owned by the daemon's user and not
  writable by group or others (``owner_only_file``, the check ``load_routes`` makes on ``routes.json``).
* NEVER WRITTEN. Nothing here writes the file; the standard library reads TOML and cannot write it. A model or
  a plugin never writes it: a person keeps what a model proposes.
* A WRONG FILE STARTS NOTHING WRONG. A file that fails the owner check, is not TOML, has another ``version``
  or cannot be read leaves every default in force (note ``settings_unreadable``, a warning that names the fault
  and the way out; the command then ends with ``EXIT_WARNED``). A key ``SETTINGS`` does not
  declare is skipped and reported (``settings_unknown_key``): a newer file read by an older core keeps the
  keys this core knows. That note is a warning, names a close known key or table when there is one, and makes
  the command end with ``EXIT_WARNED``; nothing is ever corrected. So is a quoted key that holds a dot
  (``"plugin_host.gil_check" = ...``): it is never a second spelling of a setting. A value of the wrong type
  or outside its floor and ceiling keeps that setting's default, never a clamped value
  (``settings_value_out_of_range``). Each note names the key, the value found and what is allowed.
  Rows that must hold together (``TOGETHER``, declared beside the rows with the rule in a person's words) and
  do not keep their defaults, all of them (``settings_values_do_not_fit``, a warning that names each row, its
  value and the rule in those words).
* SHOWN. ``python -m recursion_core.settings`` prints the file path and the values a daemon started
  from this environment would take, with their defaults, sources and any notes. With no argument it
  writes nothing. The daemon that holds the one-daemon lock records the path and its values in its
  log at start, with the process id and a time on each line.
* THE RISKS A PERSON ACCEPTS. A row that carries ``risk`` (one sentence of what it lets happen) is named
  ``accept_risk.<words>``, ships off and has a policy key. In this build its value in the file is NEVER in
  force: accepting a risk is not available yet (``control/accept_risk.py``: ``--risks``, ``--accept <row>``, which
  says so, and ``--refuse <row>`` of this command); no confirmation is read from any file,
  and this module still writes nothing. Such a row may be written as its value or as a table with ``value``
  and ``until`` (a time with its offset). A LIST row (type ``tuple``) holds ids in the form the plugin loader
  takes, each once; it is read as a tuple.

Read at daemon start in this build; a later reload may call ``load`` again. ``load`` keeps no state between
calls. ``SETTINGS`` is append-only: a row is added, never renamed or given another meaning.
"""

from __future__ import annotations

import datetime
import difflib
import math
import os
import re
import stat
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

FILE_VERSION = 1
SETTINGS_FILE = ("recursion", "settings.toml")  # under $XDG_CONFIG_HOME, or ~/.config
MAX_BYTES = 65536                                # a settings file is small; a larger one is not read
SOURCE_DEFAULT = "default"
SOURCE_FILE = "settings file"
# The typed notes.
UNREADABLE = "settings_unreadable"
UNKNOWN_KEY = "settings_unknown_key"
OUT_OF_RANGE = "settings_value_out_of_range"
NOT_READ_HERE = "settings_not_read_on_this_system"
DO_NOT_FIT = "settings_values_do_not_fit"
WARNED = "warning: "  # what begins the line of a note that warns, in the start log and in the command
EXIT_WARNED = 1      # the command's end when a note warns: a key, a table or the whole file skipped (2: usage)
# A LIST row's ids: the form the plugin loader takes (plugin_security/manifest.py _ID), each id at most once.
LIST_ID = re.compile(r"[a-z][a-z0-9_.-]{1,63}")
# What a row that lets a risk happen ships as (its default): off, nothing named, or refused.
RISK_OFF = (False, (), "off", "refuse")
# The family's own rows: named under accept_risk, they only bound the rows that let a risk happen.
FAMILY_ROWS = ("accept_risk.longest_hours",)
REQUESTS = ("--risks", "--accept", "--refuse")   # the settings command's requests (control/accept_risk.py)


@dataclass(frozen=True)
class Together:
    """Rows bound by one rule: the parts may add up to at most the whole. ``says`` is the rule in the words a
    person reads in the note when values in the file break it; it names every row it binds."""

    whole: str
    parts: tuple[str, ...]
    says: str

    @property
    def names(self) -> tuple[str, ...]:
        return (self.whole, *self.parts)

    def holds(self, values) -> bool:
        """Whether ``values`` (each bound row's name to its value) keep the rule."""
        return sum(values[name] for name in self.parts) <= values[self.whole]


@dataclass(frozen=True)
class Setting:
    """One declared setting: its dotted name, type, default, floor and ceiling (numbers only), what it does, and the
    texts it may take (a text setting whose values are a closed list; any other text keeps the default). A row that
    lets a risk happen carries ``risk``, one sentence of what it lets happen (None for an ordinary row), and
    ``policy_key``, the key by which the organization's policy file locks it off (its own name)."""

    name: str
    type: type
    default: object
    says: str
    floor: int | float | None = None
    ceiling: int | float | None = None
    choices: tuple | None = None
    risk: str | None = None
    policy_key: str | None = None


# Append-only. The type is bool, int, float, str or tuple (a list of ids). A row that loosens safety has the safe
# value as its default, so a file that cannot be read as a whole, which leaves every default in force, can never
# loosen anything.
SETTINGS: tuple[Setting, ...] = (
    Setting("plugin_host.gil_check", bool, True,
            "Whether each plugin host makes its GIL check; on by default, and a person may turn it off."),
    Setting("daemon.stop_reserved_connections", int, 4,
            "Connections the daemon keeps for Stop when every ordinary one is taken; 0 keeps none, with "
            "daemon.stop_reserved_local and daemon.stop_reserved_per_peer set to 0 too.", floor=0),
    Setting("daemon.stop_reserved_local", int, 2,
            "Of those, how many only a Stop from this machine may use; with daemon.stop_reserved_per_peer it "
            "may be at most daemon.stop_reserved_connections.", floor=0),
    Setting("daemon.stop_reserved_per_peer", int, 1,
            "Of those, how many one paired key may hold at once; 0 keeps every Stop a relay forwards off "
            "them.", floor=0),
    Setting("daemon.stop_reserved_silent_ms", int, 2000,
            "Milliseconds every connection to the daemon has to send its whole first request; one that has not "
            "sent it in this long is closed. Until that request is read a connection holds no connection slot "
            "and no connection kept for Stop.", floor=1, ceiling=30000),
    Setting("daemon.control_idle_ms", int, 30000,
            "Milliseconds a connection may stay silent between an answer and its next whole request before it is "
            "closed.", floor=100, ceiling=600000),
    Setting("daemon.control_reading_frame_bytes", int, 65536,
            "The largest first request, in bytes, the daemon reads before a connection holds a slot; a connection "
            "whose first request is announced larger is read on an ordinary connection slot, or answered busy when "
            "none is free.", floor=4096, ceiling=1048576),
    Setting("daemon.control_reading_max", int, 512,
            "How many connections that have not yet sent their whole first request the daemon reads at once; "
            "when one more comes, the oldest such connection of the process that holds the most of them is "
            "closed with a busy answer (reason reading_full). At start it must be at most the soft limit of open "
            "descriptors less 64, or the daemon does not start.", floor=16, ceiling=65536),
    Setting("daemon.control_listen_backlog", int, 4096,
            "How many connections may wait to be taken in by the daemon's control socket (its listen queue); the "
            "system's own limit (net.core.somaxconn on Linux) still applies.", floor=16, ceiling=65535),
    Setting("tui.close_stop_wait_ms", int, 2000,
            "Milliseconds the TUI waits on quit for an in-flight Stop answer before exiting; 0 exits at once.",
            floor=0),
    Setting("accept_risk.longest_hours", int, 0,
            "The longest an accepted risk stays on after you confirm it, in hours; 0 sets no limit of ours, and a "
            "policy may set a shorter one.", 0),
)
DECLARED = MappingProxyType({row.name: row for row in SETTINGS})


def _naming_declared_rows(rules: tuple[Together, ...], declared) -> tuple[Together, ...]:
    """``rules`` as they are when each names only rows of ``declared``. A rule that names a row the registry does
    not declare (a misspelled name, a row taken out) stops the import here with that row's name: it is never
    skipped in silence."""
    for rule in rules:
        missing = [name for name in rule.names if name not in declared]
        if missing:
            raise ValueError(f"settings.TOGETHER: the rule {rule.says!r} names {', '.join(missing)}, which no row of "
                             "settings.SETTINGS declares; declare that row or name a declared one")
    return tuple(rules)


# Rows whose values must hold together, each rule declared once here, in data, with its words. Values that break a
# rule are not used: each row it binds keeps its default, and the note says the rule in these words. The README's
# section 'What holds for the file' and the schema's description give each rule in the same words.
TOGETHER: tuple[Together, ...] = _naming_declared_rows((
    Together("daemon.stop_reserved_connections", ("daemon.stop_reserved_local", "daemon.stop_reserved_per_peer"),
             "daemon.stop_reserved_local plus daemon.stop_reserved_per_peer may be at most "
             "daemon.stop_reserved_connections, so that the share kept for this machine and one paired key's share "
             "both fit"),
), DECLARED)


@dataclass(frozen=True)
class Value:
    name: str
    value: object
    default: object
    source: str  # SOURCE_DEFAULT or SOURCE_FILE
    until: datetime.datetime | None = None  # a row that lets a risk happen: its bound, in UTC, when the file gives one


@dataclass(frozen=True)
class Note:
    code: str
    detail: str
    warns: bool = False  # a key, a table or the whole file of the person's was skipped

    def __str__(self) -> str:
        return f"{self.code}: {self.detail}"


@dataclass(frozen=True)
class Loaded:
    """The settings in force: one ``Value`` per declared setting, the file looked at, and the notes.

    A row that carries ``risk`` is in force only when the family's own check (``control/accept_risk.py``) says so,
    and in this build it never does. So for such a row every reader of these settings (``loaded[name]``, ``values``
    by index, ``get`` or iteration, and what is made from them: ``lines``, a log, a child's environment) is handed
    its off default with source default, whatever the file says. What the file sets for it is kept only to be
    shown as set and not in force, through ``set_in_file``."""

    path: str | None
    values: MappingProxyType
    notes: tuple[Note, ...]

    def __post_init__(self) -> None:
        in_force, in_file = dict(self.values), {}
        for name, found in self.values.items():
            row = DECLARED.get(name)
            if row is not None and row.risk is not None and found.source != SOURCE_DEFAULT:
                in_file[name] = found
                in_force[name] = Value(name, row.default, row.default, SOURCE_DEFAULT)
        object.__setattr__(self, "values", MappingProxyType(in_force))
        # Not a field: it is in no repr, no comparison and no field list; only set_in_file reads it.
        object.__setattr__(self, "_set_in_file", MappingProxyType(in_file).get)

    def __getitem__(self, name: str) -> object:
        return self.values[name].value

    def set_in_file(self, name: str) -> Value | None:
        """For SHOWING a row that carries ``risk``: the ``Value`` the person's file sets for it, which is NOT in force
        (None when the file does not set it, and for every ordinary row). Only the family's own module and the
        settings command read it; a use of a setting never does."""
        return self._set_in_file(name)


def settings_path(environ) -> Path | None:
    """``$XDG_CONFIG_HOME/recursion/settings.toml`` of ``environ``, or under ``$HOME/.config``. A relative
    ``XDG_CONFIG_HOME`` is ignored (the base directory specification); None when no absolute folder is known."""

    base = environ.get("XDG_CONFIG_HOME") or ""
    if not os.path.isabs(base):
        home = environ.get("HOME") or ""
        base = os.path.join(home, ".config") if os.path.isabs(home) else ""
    return Path(base, *SETTINGS_FILE) if base else None


def owner_only_file(info: os.stat_result) -> bool:
    """A regular file (an ``lstat`` of a link is not), owned by this user, writable by no group or other."""

    return stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022


def _shown(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        text = repr(value)
    elif isinstance(value, tuple):  # a LIST row's value in force; a list found in the file stays 'a list'
        text = "[" + ", ".join(repr(item) for item in value) + "]"
    elif isinstance(value, (int, float)):
        try:
            text = repr(value)
        except ValueError:  # a whole number past the interpreter's digit limit cannot be printed
            text = "a whole number too long to show"
    else:
        text = f"a {type(value).__name__}"
    return text if len(text) <= 80 else text[:77] + "..."


def _allowed(row: Setting) -> str:
    if row.type is bool:
        return "true or false"
    if row.choices is not None:
        return "one of " + ", ".join(_shown(choice) for choice in row.choices)
    if row.type is tuple:
        return ("a list of ids, each once, each a lower-case letter and then 1 to 63 lower-case letters, digits, "
                "'.', '_' or '-'")
    kind = {int: "a whole number", float: "a number", str: "a text"}[row.type]
    if row.floor is not None and row.ceiling is not None:
        return f"{kind} from {_shown(row.floor)} to {_shown(row.ceiling)}"
    return kind


def _fits(row: Setting, value: object) -> bool:
    if row.type is bool:
        return isinstance(value, bool)
    if row.type is str:
        return isinstance(value, str) and (row.choices is None or value in row.choices)
    if row.type is tuple:
        return (isinstance(value, list) and all(type(item) is str and LIST_ID.fullmatch(item) for item in value)
                and len(set(value)) == len(value))
    if isinstance(value, bool) or not isinstance(value, (int, float) if row.type is float else int):
        return False
    if isinstance(value, float) and not math.isfinite(value):
        return False
    return not ((row.floor is not None and value < row.floor) or (row.ceiling is not None and value > row.ceiling))


_QUOTED = object()  # a key that itself holds a dot (a quoted dotted key): never joined into a setting name


def _flatten(table: dict, prefix: str = ""):
    for key, value in table.items():
        name = prefix + key
        if "." in key:  # TOML sees another key than the dotted one, so one setting would have two spellings
            yield name, _QUOTED
        elif isinstance(value, dict) and name not in DECLARED and any(n.startswith(name + ".") for n in DECLARED):
            yield from _flatten(value, name + ".")
        else:
            yield name, value


def _read(path: Path) -> tuple[dict | None, str | None]:
    """The parsed file, or (None, None) when there is no file, or (None, why) when it cannot be used."""

    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, f"cannot be looked at ({type(exc).__name__})"
    if not owner_only_file(info):
        if not stat.S_ISREG(info.st_mode):
            fault = "it is a link or another kind of file; put a regular file there"
        elif info.st_uid != os.geteuid():
            fault = "it is owned by another user; put a file of your own there"
        else:
            fault = f"its mode is {stat.S_IMODE(info.st_mode):04o}; run chmod 600 on it"
        return None, f"must be a regular file (not a link) owned by this user and not group or other writable: {fault}"
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        return None, f"cannot be opened ({type(exc).__name__})"
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino) or not owner_only_file(opened):
            return None, "changed while it was opened"
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(MAX_BYTES + 1)
    except OSError as exc:
        return None, f"cannot be read ({type(exc).__name__})"
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        return None, f"is larger than {MAX_BYTES} bytes"
    try:
        doc = tomllib.loads(data.decode("utf-8"))
    except UnicodeDecodeError as exc:
        return None, f"is not UTF-8 (at byte {exc.start}); save it as UTF-8"
    except tomllib.TOMLDecodeError as exc:  # its text ends with the line and column, as the reader reports them
        return None, f"is not TOML: {exc}; correct the file there"
    except (ValueError, RecursionError) as exc:  # the parser raises plain ones too, with no line or column
        return None, f"holds a value or a nesting the TOML reader cannot take ({exc}); shorten it"
    if "version" not in doc:
        return None, f"has no version line; add `version = {FILE_VERSION}` at its top"
    if type(doc["version"]) is not int or doc["version"] != FILE_VERSION:  # true and 1.0 are not 1
        return None, f"version must be {FILE_VERSION}, found {_shown(doc['version'])}; write `version = {FILE_VERSION}`"
    return doc, None


def _bounded(row: Setting, table: dict):
    """A risk row written as ``{value = ..., until = <a time with its offset>}``: (value, until in UTC or None), or
    (None, _QUOTED) when the table holds another key, no value, a value that does not fit or a time without offset."""
    if not set(table) <= {"value", "until"} or "value" not in table or not _fits(row, table["value"]):
        return None, _QUOTED
    until = table.get("until")
    if until is None:
        return table["value"], None
    if type(until) is not datetime.datetime or until.tzinfo is None or until.utcoffset() is None:
        return None, _QUOTED
    return table["value"], until.astimezone(datetime.timezone.utc)


def _defaults() -> dict:
    return {row.name: Value(row.name, row.default, row.default, SOURCE_DEFAULT) for row in SETTINGS}


def load(environ) -> Loaded:
    """The settings in force for a daemon whose environment is ``environ`` (in the daemon: ``os.environ``).

    Read at daemon start in this build; a later reload may call ``load`` again. Nothing is cached and
    nothing is written. Every declared setting gets a value; the notes say what was not used and why."""

    values = _defaults()
    if not hasattr(os, "geteuid"):  # Windows: the owner check has no uid, so no file is read
        note = Note(NOT_READ_HERE, "this system has no owner check for the settings file; every default is in force")
        return Loaded(None, MappingProxyType(values), (note,))
    path = settings_path(environ)
    if path is None:
        note = Note(UNREADABLE, "no absolute XDG_CONFIG_HOME or HOME; every default is in force")
        return Loaded(None, MappingProxyType(values), (note,))
    try:
        doc, why = _read(path)
    except OSError as exc:
        doc, why = None, f"cannot be read ({type(exc).__name__})"
    if why is not None:
        note = Note(UNREADABLE, f"{path} {why}; every default is in force", warns=True)
        return Loaded(str(path), MappingProxyType(values), (note,))
    notes: list[Note] = []
    for name, found in _flatten({k: v for k, v in (doc or {}).items() if k != "version"}):
        row = DECLARED.get(name)
        if found is _QUOTED:
            notes.append(Note(UNKNOWN_KEY, f"{_shown(name)} is a quoted key that holds a dot, not a setting; it is "
                                           "skipped; write it without the quotes", warns=True))
        elif row is None:
            known = sorted({*DECLARED, *(n.rsplit(".", 1)[0] for n in DECLARED)})  # its keys and its tables
            close = difflib.get_close_matches(name, known, n=1, cutoff=0.8)  # text only; never applied
            hint = f"; did you mean {close[0]}?" if close else ""
            notes.append(Note(UNKNOWN_KEY, f"{_shown(name)} is not a setting this version knows; it is skipped{hint}",
                              warns=True))
        elif row.risk is not None and isinstance(found, dict):
            value, until = _bounded(row, found)
            if until is _QUOTED:
                notes.append(Note(OUT_OF_RANGE, f"{name}: found {_shown(found)}; allowed: {_allowed(row)}, or a "
                                                "table with that value as value and until as a time with its offset "
                                                "(such as 2026-12-01T09:00:00Z); the default "
                                                f"{_shown(row.default)} stays in force"))
            else:
                values[name] = Value(name, tuple(value) if row.type is tuple else value, row.default, SOURCE_FILE,
                                     until)
        elif not _fits(row, found):
            notes.append(Note(OUT_OF_RANGE, f"{name}: found {_shown(found)}; allowed: {_allowed(row)}; "
                                            f"the default {_shown(row.default)} stays in force"))
        else:
            values[name] = Value(name, tuple(found) if row.type is tuple else found, row.default, SOURCE_FILE)
    for rule in TOGETHER:
        names = rule.names
        # Every rule names declared rows (checked at import); a registry a test sets in place of SETTINGS may lack them.
        if not all(name in values for name in names) or all(values[n].source == SOURCE_DEFAULT for n in names):
            continue
        found = [values[n].value for n in names]
        if rule.holds(dict(zip(names, found))):
            continue
        shown = ", ".join(f"{n} = {_shown(v)}" for n, v in zip(names, found))
        defaults = [_shown(DECLARED[n].default) for n in names]
        notes.append(Note(DO_NOT_FIT, f"{shown} do not fit together: {rule.says}; the defaults "
                                      f"{', '.join(defaults[:-1])} and {defaults[-1]} stay in force; change the "
                                      "file so that they fit", warns=True))
        for n in names:
            values[n] = Value(n, DECLARED[n].default, DECLARED[n].default, SOURCE_DEFAULT)
    return Loaded(str(path), MappingProxyType(values), tuple(notes))


def lines(loaded: Loaded) -> list[str]:
    """What status and the daemon's start log show: each setting, its value, default and source, then the notes."""

    # A future secret row must show set or not set here and keep raw values out of notes.
    out = [f"{v.name} = {_shown(v.value)} (default {_shown(v.default)}; source: {v.source})"
           for v in loaded.values.values()]
    return out + [f"{WARNED if note.warns else ''}note {note}" for note in loaded.notes]


def main(argv: list[str] | None = None, environ=None, out=None, err=None) -> int:
    """Show what a daemon started from this environment would read. It takes no argument and writes nothing."""

    argv = sys.argv[1:] if argv is None else argv
    out, err = out or sys.stdout, err or sys.stderr
    if argv and argv[0] in REQUESTS:
        from recursion_core.control import accept_risk  # the risks a person accepts: their confirmations live there
        return accept_risk.main(list(argv), os.environ if environ is None else environ, out, err)
    if argv:
        print("usage: python -m recursion_core.settings   (no argument; it reads the one settings file and "
              "writes nothing), or with --risks, --accept <row> or --refuse <row> for the risks you accept",
              file=err)
        return 2
    loaded = load(os.environ if environ is None else environ)
    print(f"settings file: {loaded.path or 'none'}", file=out)
    uid = os.geteuid() if hasattr(os, "geteuid") else None
    owner = "<your user id>" if uid is None else uid
    whose = (f"{uid} is the user id of the account that ran this command" if uid is not None else
             "put in place of <your user id> the number `id -u` prints for the account whose daemon you mean, "
             "on the machine that runs it")
    print("These are the values a daemon started from this environment would take; a daemon already running "
          "keeps the values it read at its own start, which it wrote to its log in the lines beginning "
          "`settings file:` and `settings:` (for the shipped user unit, `journalctl --user -u recursion-daemon` "
          "shows them only where the system journal is stored on disk; where there is no per-user journal, "
          "someone allowed to read the system journal can match the unit and its owner with "
          f"`journalctl _SYSTEMD_USER_UNIT=recursion-daemon.service _SYSTEMD_OWNER_UID={owner}` ({whose}; the "
          "unit has this same name for every account, so the unit match alone also shows the daemons of other "
          "accounts on a shared host); a daemon started another way writes them "
          "to its standard error, wherever that start sent it).", file=out)
    for line in lines(loaded):
        print(line, file=out)
    from recursion_core.control import accept_risk
    for line in accept_risk.start_lines(loaded, os.environ if environ is None else environ):
        print(line, file=out)
    return EXIT_WARNED if any(note.warns for note in loaded.notes) else 0


if __name__ == "__main__":
    raise SystemExit(main())
