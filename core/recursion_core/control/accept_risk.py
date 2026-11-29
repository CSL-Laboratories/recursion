"""The risks a person may accept: one family of rows of the person's settings, each in force only once confirmed.

A row of ``recursion_core.settings`` that carries ``risk`` (one sentence of what it lets happen) is a row of this
family. It is named ``accept_risk.<words>``, ships off (false, an empty list, "off" or "refuse") and can be locked
off by the organization's policy file. Its value in the settings file is only what the person wrote: it is IN
FORCE only when all of this holds, checked at every use against the clock the caller gives:

* CONFIRMED. The person confirmed exactly this value with ``python -m recursion_core.settings --accept <row>``,
  run where standard input and standard output are both a terminal and not inside a run's unit. The command prints
  what the row lets happen and what it never lets happen, and asks the person to type the named thing back. The
  confirmation is kept in the core's own state folder (``$XDG_STATE_HOME/recursion/accept_risk/confirmations.json``),
  keyed by the row's name and the SHA-256 of its value and bound; the settings file is never written. A changed
  value is not in force until it is confirmed again. ``--refuse <row>`` withdraws the confirmation at once and prints
  the one line to remove from the file.
* NOT ENDED. A value may carry ``until`` (a time with its offset; it is kept in UTC). The row
  ``accept_risk.longest_hours`` (0: no limit of ours) and the policy's ``longest_hours`` cap it, counted from the
  confirmation.
* NOT LOCKED. ``[accept_risk] <row> = "locked_off"`` in the policy file refuses the row; the policy's
  ``longest_hours`` caps every bound. The policy file is honoured only when the system account owns it and its
  folder and no other account can write either; otherwise it is ignored, and one status line says so.

Nothing here is reachable from a plugin's connection, a paired device or a run: no method of the control door,
the plugin protocol or the host channel names it. The status line (``risk_line``) is one line while any row is in
force, and nothing at all otherwise.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import stat
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from recursion_core import settings

FAMILY = "accept_risk"
COMMAND = "python -m recursion_core.settings"   # the settings command the person runs
CONFIRMATIONS = ("accept_risk", "confirmations.json")   # under the core's state folder
STORE_VERSION = 1
LOCKED_OFF = "locked_off"
# The organization's policy file, by platform. Honoured only when the system account owns it and its folder.
POLICY_PATHS = MappingProxyType({
    "linux": "/etc/recursion/policy.toml",
    "darwin": "/Library/Application Support/Recursion/policy.toml",
    "win32": "%ProgramData%\\Recursion\\policy.toml",
})
SYSTEM_UID = 0
# What a row of the family never lets happen, under any value: the second of the four lines of each row.
NEVER = ("It never lets anything place orders, stop or hide Stop, change your settings or the policy, or turn on "
         "another risk.")


def short(name: str) -> str:
    return name[len(FAMILY) + 1:] if name.startswith(FAMILY + ".") else name


def rows() -> tuple:
    """Every declared row of the family, in the registry's order."""
    return tuple(row for row in settings.SETTINGS if getattr(row, "risk", None) is not None)


def family_faults(registry) -> list[str]:
    """What breaks the family's rule in ``registry`` (rows of ``Setting``), in words naming the row; empty when
    whole. A row with ``risk`` is named ``accept_risk.<words>``, ships off, carries its policy key (its own name)
    and says in one sentence beginning "This lets" what it lets happen. A row without ``risk`` is never named under
    the family, except the family's own rows (``settings.FAMILY_ROWS``), which only bound the others."""
    faults = []
    for row in registry:
        risk = getattr(row, "risk", None)
        under = isinstance(row.name, str) and row.name.startswith(FAMILY + ".")
        if risk is None:
            if under and row.name not in settings.FAMILY_ROWS:
                faults.append(f"the row {row.name!r} is named under {FAMILY} but says no risk; give it `risk` or "
                              "another name")
            continue
        if not under or len(row.name) == len(FAMILY) + 1:
            faults.append(f"the row {row.name!r} lets a risk happen but is not named {FAMILY}.<words>; rename it")
        if not any(type(row.default) is type(off) and row.default == off for off in settings.RISK_OFF):
            faults.append(f"the row {row.name!r} lets a risk happen but does not ship off (found {row.default!r}); "
                          "ship it false, an empty list, \"off\" or \"refuse\"")
        if getattr(row, "policy_key", None) != row.name:
            faults.append(f"the row {row.name!r} has no policy key; give it policy_key={row.name!r}")
        if (not isinstance(risk, str) or not risk.startswith("This lets ") or not risk.endswith(".")
                or "\n" in risk):
            faults.append(f"the row {row.name!r} has a risk that is not one sentence beginning \"This lets\"")
    return faults


def state_folder(environ) -> Path:
    """The core's own state folder, as the daemon makes it: ``$XDG_STATE_HOME/recursion`` or under
    ``$HOME/.local/state``."""
    base = environ.get("XDG_STATE_HOME") or os.path.join(environ.get("HOME") or str(Path.home()), ".local", "state")
    return Path(base, "recursion")


def _plain(value):
    return list(value) if isinstance(value, tuple) else value


def digest(name: str, value, until) -> str:
    """The SHA-256 a confirmation is kept under: the row's name, its value and its bound."""
    shown = until.astimezone(_dt.timezone.utc).isoformat() if until is not None else None
    text = json.dumps({"row": name, "value": _plain(value), "until": shown}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---- the confirmations, in the core's own state folder ------------------------------------------------------

def _owner_only_dir(info) -> bool:
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022


def read_confirmations(environ) -> tuple[dict, str | None]:
    """The kept confirmations by row name, and why none could be used (None when the file is fine or absent)."""
    path = state_folder(environ).joinpath(*CONFIRMATIONS)
    try:
        folder = os.lstat(path.parent)
        info = os.lstat(path)
    except FileNotFoundError:
        return {}, None
    except OSError as exc:
        return {}, f"{path} cannot be looked at ({type(exc).__name__})"
    if not _owner_only_dir(folder) or not settings.owner_only_file(info):
        return {}, (f"{path} is not used: it and its folder must be yours and writable by no group or other; "
                    "every accepted risk is off until you confirm it again")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, f"{path} cannot be read ({type(exc).__name__}); every accepted risk is off until you confirm it again"
    found = doc.get("rows") if isinstance(doc, dict) and doc.get("version") == STORE_VERSION else None
    if not isinstance(found, dict):
        return {}, f"{path} is not a confirmations file of version {STORE_VERSION}; every accepted risk is off"
    return {k: v for k, v in found.items() if isinstance(k, str) and isinstance(v, dict)}, None


def _write_confirmations(environ, kept: dict) -> Path:
    path = state_folder(environ).joinpath(*CONFIRMATIONS)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not _owner_only_dir(os.lstat(path.parent)):
        raise PermissionError(f"{path.parent} must be your own folder, writable by no group or other")
    temp = path.with_name(path.name + f".{os.getpid()}.new")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": STORE_VERSION, "rows": kept}, fh, sort_keys=True, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temp, path)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
    return path


# ---- the organization's policy file -------------------------------------------------------------------------

@dataclass(frozen=True)
class Policy:
    path: str | None
    honoured: bool
    locked: frozenset
    longest_hours: int | None
    notes: tuple = ()


def read_policy(path: str | None = None, *, system_uid: int = SYSTEM_UID, platform: str | None = None) -> Policy:
    """The policy file's ``[accept_risk]`` table: the rows locked off and the longest bound in hours.

    The file is honoured only when it is a regular file owned by ``system_uid``, its folder too, and no other
    account can write either; otherwise it is ignored and the one note says why. No file is no policy."""
    if path is None:
        path = POLICY_PATHS.get(platform or sys.platform)
    none = Policy(path, False, frozenset(), None)
    if path is None or not hasattr(os, "geteuid"):
        return none
    try:
        info = os.lstat(path)
        folder = os.lstat(os.path.dirname(path) or ".")
    except FileNotFoundError:
        return none
    except OSError as exc:
        return Policy(path, False, frozenset(), None, (f"the policy file {path} cannot be looked at "
                                                       f"({type(exc).__name__}); no lock or limit of it is in force",))
    owned = (stat.S_ISREG(info.st_mode) and info.st_uid == system_uid and not info.st_mode & 0o022
             and stat.S_ISDIR(folder.st_mode) and folder.st_uid == system_uid and not folder.st_mode & 0o022)
    if not owned:
        return Policy(path, False, frozenset(), None, (
            f"the policy file {path} is ignored: it and its folder must belong to the system account and be "
            "writable by no other account; no lock or limit of it is in force",))
    try:
        with open(path, "rb") as fh:
            data = fh.read(settings.MAX_BYTES + 1)
        doc = tomllib.loads(data.decode("utf-8")) if len(data) <= settings.MAX_BYTES else None
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
        doc, why = None, type(exc).__name__
    else:
        why = "it is too large"
    if not isinstance(doc, dict):
        # A policy that cannot be read locks every row of the family: an administrator's lock never fails open.
        return Policy(path, True, frozenset(row.name for row in rows()), None, (
            f"the policy file {path} cannot be read ({why}); every accepted risk is locked off until it is mended",))
    table = doc.get(FAMILY) if isinstance(doc.get(FAMILY), dict) else {}
    names = {short(row.name): row.name for row in rows()}
    locked, notes, hours = set(), [], None
    for key, value in table.items():
        if key == "longest_hours":
            if type(value) is int and value >= 0:
                hours = value
            else:
                notes.append(f"the policy file {path}: longest_hours must be a whole number of 0 or more; it is "
                             "skipped")
        elif key in names and value == LOCKED_OFF:
            locked.add(names[key])
        elif key in names:
            notes.append(f"the policy file {path}: {key} may only be \"{LOCKED_OFF}\"; it is skipped")
        else:
            notes.append(f"the policy file {path}: {key} names no row this version knows; it is skipped")
    return Policy(path, True, frozenset(locked), hours, tuple(notes))


# ---- one row's state ----------------------------------------------------------------------------------------

@dataclass(frozen=True)
class RowState:
    name: str
    value: object
    source: str
    until: _dt.datetime | None   # the bound in force: the file's, capped by the longest-hours rows
    confirmed: bool
    locked: bool
    ended: bool
    in_force: bool
    words: str                   # the state in the words --risks shows


def _off(row, value) -> bool:
    return value == row.default


def state(loaded, row, *, confirmations: dict, policy: Policy, now: _dt.datetime) -> RowState:
    """Whether ``row`` is in force at ``now``: set by the person, confirmed for exactly this value, not ended,
    not locked."""
    found = loaded.values[row.name]
    until = getattr(found, "until", None)
    locked = row.name in policy.locked
    if _off(row, found.value):
        return RowState(row.name, found.value, found.source, None, False, locked, False, False, "off")
    kept = confirmations.get(row.name) or {}
    confirmed = (kept.get("withdrawn") is not True and kept.get("sha256") == digest(row.name, found.value, until))
    caps = [h for h in (loaded["accept_risk.longest_hours"] if "accept_risk.longest_hours" in loaded.values else 0,
                        policy.longest_hours or 0) if h > 0]
    at = _when(kept.get("confirmed_at")) if confirmed else None
    if caps and at is not None:
        capped = at + _dt.timedelta(hours=min(caps))
        until = capped if until is None or capped < until else until
    ended = until is not None and now >= until
    if locked:
        words = f"locked off by the policy file {policy.path}; only its administrator can change that"
    elif not confirmed:
        words = f"set, not in force: confirm with {COMMAND} --accept {short(row.name)}"
    elif ended:
        words = f"ended at {_utc(until)}; it is off now"
    else:
        words = "on" + (f" until {_utc(until)}" if until is not None else "")
    in_force = confirmed and not locked and not ended
    return RowState(row.name, found.value, found.source, until, confirmed, locked, ended, in_force, words)


def _when(text):
    try:
        moment = _dt.datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo is not None else None


def _utc(moment: _dt.datetime) -> str:
    return moment.astimezone(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def now_utc() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def states(loaded, environ, *, policy: Policy | None = None, now: _dt.datetime | None = None) -> tuple:
    kept, _ = read_confirmations(environ)
    policy = read_policy() if policy is None else policy
    now = now_utc() if now is None else now
    return tuple(state(loaded, row, confirmations=kept, policy=policy, now=now) for row in rows())


def in_force(loaded, name: str, environ, *, policy: Policy | None = None, now: _dt.datetime | None = None) -> bool:
    """The one question a use of a risk row asks, at the moment of the use."""
    row = settings.DECLARED.get(name)
    if row is None or getattr(row, "risk", None) is None:
        return False
    kept, _ = read_confirmations(environ)
    policy = read_policy() if policy is None else policy
    return state(loaded, row, confirmations=kept, policy=policy, now=now_utc() if now is None else now).in_force


# ---- the words a person reads -------------------------------------------------------------------------------

def _scope(value) -> str:
    if isinstance(value, tuple):
        return "for " + ", ".join(value)
    if isinstance(value, str):
        return f"set to {value}"
    return ""


def risk_line(row_states, names=None) -> str | None:
    """The one line of every status view while any row is in force, or None. ``names`` limits it to a run's own
    rows (a run's start line)."""
    on = [s for s in row_states if s.in_force and (names is None or s.name in names)]
    if not on:
        return None
    parts = "; ".join(short(s.name) + (" " + _scope(s.value) if _scope(s.value) else "") for s in on)
    return f"Risks you accepted: {len(on)} on ({parts}). See: {COMMAND} --risks"


def four_lines(row) -> list[str]:
    """What switching ``row`` on means, the same at confirmation and in ``--risks``."""
    return [
        row.risk,
        NEVER,
        f"What it allows stays on the record, and this list shows it at any time: {COMMAND} --risks",
        f"To turn this off in one step: {COMMAND} --refuse {short(row.name)}",
    ]


def start_lines(loaded, environ, *, policy: Policy | None = None, now: _dt.datetime | None = None) -> list[str]:
    """What the daemon's start log and the settings command add: a locked row that the file sets, the policy's
    notes, a confirmations file that is not used, and the status line."""
    policy = read_policy() if policy is None else policy
    out = [settings.WARNED + note for note in policy.notes]
    _, why = read_confirmations(environ)
    if why:
        out.append(settings.WARNED + why)
    found = states(loaded, environ, policy=policy, now=now)
    for s in found:
        if s.locked and s.source == settings.SOURCE_FILE and not _off(settings.DECLARED[s.name], s.value):
            out.append(f"{settings.WARNED}{s.name} is refused: it is locked off by the policy file {policy.path}, "
                       "and only its administrator can change that; it stays off")
    line = risk_line(found)
    return out + ([line] if line else [])


def risks_lines(loaded, environ, *, policy: Policy | None = None, now: _dt.datetime | None = None) -> list[str]:
    policy = read_policy() if policy is None else policy
    kept, _ = read_confirmations(environ)
    out = []
    for s in states(loaded, environ, policy=policy, now=now):
        row = settings.DECLARED[s.name]
        entry = kept.get(s.name) or {}
        if s.confirmed:
            confirmation = f"confirmed {entry.get('confirmed_at', '')}".rstrip()
        elif entry.get("withdrawn") is True:
            confirmation = "withdrawn"
        else:
            confirmation = "none"
        out.append(f"{s.name}: {s.words}")
        out += ["  " + line for line in four_lines(row)]
        out.append(f"  source: {s.source}; scope: {_scope(s.value) or 'this daemon'}; confirmation: {confirmation}; "
                   f"bound: {_utc(s.until) if s.until else 'none'}; lock: "
                   f"{'locked off by ' + str(policy.path) if s.locked else 'none'}")
    hours = loaded["accept_risk.longest_hours"] if "accept_risk.longest_hours" in loaded.values else 0
    out.append(f"accept_risk.longest_hours = {hours} ({'no limit of ours' if hours == 0 else f'{hours} hours at most'}"
               + (f"; the policy allows {policy.longest_hours} hours at most" if policy.longest_hours else "") + ")")
    if not rows():
        out.append("No row of this version lets a risk happen; nothing can be turned on.")
    return out + [settings.WARNED + note for note in policy.notes]


# ---- the requests of the settings command -------------------------------------------------------------------

def _row_named(text: str):
    for name in (text, f"{FAMILY}.{text}"):
        row = settings.DECLARED.get(name)
        if row is not None and getattr(row, "risk", None) is not None:
            return row
    return None


def _typed_back(value, row) -> str:
    return " ".join(value) if isinstance(value, tuple) else short(row.name)


def default_in_run_unit(pid: int) -> bool:
    """The control door's own predicate for a peer inside a run's unit (``in_run_unit``), asked for this process."""
    from recursion_core.daemon.control_adapter import peer_is_engine
    return peer_is_engine(pid)


def accept(name: str, environ, *, stdin=None, out=None, err=None, terminal=None, in_run_unit=None,
           policy: Policy | None = None, now=None) -> int:
    stdin, out, err = stdin or sys.stdin, out or sys.stdout, err or sys.stderr
    row = _row_named(name)
    if row is None:
        print(f"{name} is not a row that lets a risk happen; {COMMAND} --risks lists them", file=err)
        return 2
    is_terminal = terminal if terminal is not None else (stdin.isatty() and out.isatty())
    if not is_terminal:
        print(f"Not turned on: {short(row.name)} can be confirmed only by you, typing at a terminal; this command "
              "was not given one, so nothing changed.", file=err)
        return 1
    asked = default_in_run_unit if in_run_unit is None else in_run_unit
    if asked(os.getpid()) is not False:
        print(f"Not turned on: {short(row.name)} can be confirmed only by you, not from inside a run; open a "
              "terminal of your own and run the command there. Nothing changed.", file=err)
        return 1
    policy = read_policy() if policy is None else policy
    if row.name in policy.locked:
        print(f"Not turned on: {short(row.name)} is locked off by the policy file {policy.path}; only its "
              "administrator can change that.", file=err)
        return 1
    loaded = settings.load(environ)
    found = loaded.values[row.name]
    if found.source != settings.SOURCE_FILE or _off(row, found.value):
        print(f"Not turned on: {short(row.name)} is off in your settings file ({loaded.path or 'none'}); write the "
              "value you want there first, then run this again.", file=err)
        return 1
    for line in four_lines(row):
        print(line, file=out)
    want = _typed_back(found.value, row)
    what = "the plugin's id" if isinstance(found.value, tuple) and len(found.value) == 1 else (
        "the ids, separated by spaces" if isinstance(found.value, tuple) else "its name")
    print(f"Type {what} ({want}) to turn it on:", file=out, end=" ")
    out.flush()
    typed = stdin.readline().strip()
    if typed != want:
        print(f"Not turned on: what you typed is not {want}. Nothing changed.", file=err)
        return 1
    kept, _ = read_confirmations(environ)
    moment = now_utc() if now is None else now
    until = getattr(found, "until", None)
    kept[row.name] = {"sha256": digest(row.name, found.value, until), "confirmed_at": moment.isoformat()}
    _write_confirmations(environ, kept)
    print(f"On: {short(row.name)} {_scope(found.value)}".rstrip() + "." + (f" It ends at {_utc(until)}." if until
                                                                           else ""), file=out)
    return 0


def refuse(name: str, environ, *, out=None, err=None) -> int:
    """Withdraw a confirmation at once; it needs no terminal, since it only takes away."""
    out, err = out or sys.stdout, err or sys.stderr
    row = _row_named(name)
    if row is None:
        print(f"{name} is not a row that lets a risk happen; {COMMAND} --risks lists them", file=err)
        return 2
    kept, _ = read_confirmations(environ)
    kept[row.name] = {"withdrawn": True, "withdrawn_at": now_utc().isoformat()}
    _write_confirmations(environ, kept)
    loaded = settings.load(environ)
    found = loaded.values[row.name]
    print(f"Off now: {short(row.name)} is no longer in force.", file=out)
    if found.source == settings.SOURCE_FILE:
        print(f"To keep it off, remove this line from {loaded.path} (under [{FAMILY}]): {short(row.name)} = "
              f"{_toml(found.value)}", file=out)
    return 0


def _toml(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, tuple):
        return "[" + ", ".join(json.dumps(v) for v in value) + "]"
    return json.dumps(value)


def main(argv: list[str], environ, out=None, err=None) -> int:
    """``--risks``, ``--accept <row>`` or ``--refuse <row>`` of the settings command."""
    out, err = out or sys.stdout, err or sys.stderr
    if argv == ["--risks"]:
        for line in risks_lines(settings.load(environ), environ):
            print(line, file=out)
        return 0
    if len(argv) == 2 and argv[0] == "--accept":
        return accept(argv[1], environ, out=out, err=err)
    if len(argv) == 2 and argv[0] == "--refuse":
        return refuse(argv[1], environ, out=out, err=err)
    print(f"usage: {COMMAND} --risks | --accept <row> | --refuse <row>", file=err)
    return 2
