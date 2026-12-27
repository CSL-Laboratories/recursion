"""The risks a person may accept: one family of rows of the person's settings. In this build NONE can be accepted.

A row of ``recursion_core.settings`` that carries ``risk`` (one sentence of what it lets happen) is a row of this
family. It is named ``accept_risk.<words>``, ships off (false, an empty list, "off" or "refuse") and can be locked
off by the organization's policy file. Its value in the settings file is only what the person wrote, and in this
build it is NEVER in force, whatever that file or any other file says:

* NOTHING CAN BE ACCEPTED YET. A program that runs as the person can do what the person can do: open a terminal
  of its own, leave a run's unit, write any file the person can write. So no check of a terminal, a unit's name or
  a stored record proves that the person is present. Accepting a risk becomes available with a confirming step
  that proves the person's presence; until then ``python -m recursion_core.settings --accept <row>`` refuses with
  words that say so and what the person can do today.
* NO CONFIRMATION IS READ FROM ANY FILE. A confirmations file left in the core's state folder
  (``accept_risk/confirmations.json``, the form an earlier frame kept) is never trusted and never deleted: one
  status line says it is ignored and why each record in it is no confirmation. The reading behind that line fails
  closed: a link, a file another account can write, a file that cannot be read, a record with no readable time, a
  time later than now and a value that does not match are each named, and none is ever a confirmation.
* A REFUSAL ALWAYS HOLDS. ``--refuse <row>`` records the refusal in ``accept_risk/refusals.json`` and prints the
  one line to remove from the settings file. Every write of this family's state takes ONE lock (an exclusive lock
  on ``accept_risk/.lock``), and no write ever undoes a refusal, so two calls that race never lose one.
* NOT LOCKED. ``[accept_risk] <row> = "locked_off"`` in the policy file refuses the row. The policy file is honoured
  only when the system account owns it and its folder and no other account can write either; a link or any other
  file is ignored, and one status line says so.

* SHOWN AS SET, NEVER HANDED OUT AS ON. Every reader of the loaded settings gets a row's off default; what the
  file sets is read here only through ``Loaded.set_in_file``, to be shown as set and not in force: ``--risks``, and
  one line for each set row in the settings command's listing and in the daemon's start log.

* ROWS OPEN TO CONFIRMATION ARE NAMED, AND NONE IS NAMED YET. ``LIVE_ROWS`` lists the rows that ``--accept`` may
  confirm. It is empty in this build, so every rule above holds for every row. A row named there is in force only
  while the file sets it on, the policy file does not lock it, its bound has not passed, ``--accept`` wrote a
  record for exactly that value and bound into ``accept_risk/confirmations.json`` (under the one lock) within
  ``longest_hours``, and no refusal is as recent as that record. Such a record is a file the person's own programs
  can also write, so a row is named there only when that is the trust its risk asks for.
* NO SETTING ELSEWHERE ACCEPTS A RISK. ``bypass_faults`` names any row outside ``[accept_risk]`` that carries a
  risk, a policy key, or a name or choice that says ``accept_risk``: there is one table, and no side door.

Nothing here is reachable from a plugin's connection, a paired device or a run: no method of the control door,
the plugin protocol or the host channel names it. The status line (``risk_line``) is one line while any row is in
force; in this build no row is, so it is never shown.

Every file of this family is read through descriptors: its folder is opened without following a link, checked
with ``fstat``, and the file is opened inside it without following a link and without waiting on a pipe, then
checked with ``fstat`` again before a byte is read. A system with no uid (Windows) reads none of them.
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import errno
import hashlib
import json
import os
import stat
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

try:  # the one lock of this family's state; a system without it writes nothing (the settings file is not read there)
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None

from recursion_core import settings

FAMILY = "accept_risk"
# The rows ``--accept`` may confirm (see the module text). None in this build: every row stays off.
LIVE_ROWS: frozenset[str] = frozenset()
COMMAND = "python -m recursion_core.settings"   # the settings command the person runs
FOLDER = "accept_risk"                          # under the core's state folder
CONFIRMATIONS = "confirmations.json"            # an earlier frame's file: read only to say why it is ignored
REFUSALS = "refusals.json"                      # the refusals the person made, kept under the lock
LOCK = ".lock"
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
NOT_AVAILABLE = "accepting a risk is not available in this build"
# The refusal of --accept, the same for every row: what is true, what the person can do today, and what comes.
ACCEPT_REFUSED = (
    "Not turned on: {row} stays off. Accepting a risk is not available in this build: every row of [accept_risk] "
    "stays off, "
    "whatever your settings file or any other file says.",
    "What you can do today: see each row and what it would allow with " + COMMAND + " --risks, and set nothing.",
    "Accepting becomes available with a confirming step that proves you are present, which a program running as "
    "you cannot take in your place. Nothing changed.",
)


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


def bypass_faults(registry) -> list[str]:
    """Every row of ``registry`` outside ``[accept_risk]`` that could accept a risk by another road, in words
    naming the row; empty when there is none. Such a row carries ``risk`` or a policy key, or says ``accept_risk``
    in its name, its default or one of its choices (``stores.sqlite_wal_bug = "accept_risk"`` is one)."""
    faults = []
    for row in registry:
        name = row.name if isinstance(row.name, str) else repr(row.name)
        if name.startswith(FAMILY + "."):
            continue
        why = []
        if getattr(row, "risk", None) is not None:
            why.append("carries a risk")
        if getattr(row, "policy_key", None) is not None:
            why.append("carries a policy key")
        if FAMILY in name.lower():
            why.append(f"says {FAMILY} in its name")
        default = getattr(row, "default", None)
        if isinstance(default, str) and FAMILY in default.lower():
            why.append(f"says {FAMILY} in its default")
        if any(isinstance(choice, str) and FAMILY in choice.lower() for choice in getattr(row, "choices", None) or ()):
            why.append(f"offers {FAMILY} as a choice")
        if why:
            faults.append(f"the row {name!r} is outside [{FAMILY}] but {', '.join(why)}: a risk is accepted only by "
                          f"a row of [{FAMILY}]; move it there or take that out")
    return faults


def state_folder(environ) -> Path:
    """The core's own state folder, as the daemon makes it: ``$XDG_STATE_HOME/recursion`` or under
    ``$HOME/.local/state``."""
    base = environ.get("XDG_STATE_HOME") or os.path.join(environ.get("HOME") or str(Path.home()), ".local", "state")
    return Path(base, "recursion")


def _folder(environ) -> Path:
    return state_folder(environ) / FOLDER


def _uid() -> int:
    return os.geteuid() if hasattr(os, "geteuid") else -1   # no uid: nothing is anyone's, nothing is read


def as_written(loaded, name: str):
    """The ``Value`` of row ``name`` as the person's file writes it, for SHOWING it: for a row that carries ``risk``
    what the file sets (``Loaded.set_in_file``), which is not in force; else what is in force."""
    return loaded.set_in_file(name) or loaded.values[name]


# ---- reading a file of this family, failing closed ----------------------------------------------------------

NO_OWNER_CHECK = "this system has no owner check for this file"


def _read_owned(path, *, owner: int, limit: int) -> tuple[bytes | None, str | None]:
    """The bytes of ``path``, or (None, None) when there is none, or (None, why) when it must not be used: a link,
    not a plain file, a file or folder of another account or one another account can write, too large or
    unreadable. Never follows a link and never waits on a pipe.

    Everything is judged on open descriptors: the folder is opened with O_DIRECTORY and O_NOFOLLOW and judged by
    ``fstat``, the file is opened inside that folder (``dir_fd``) with O_NOFOLLOW and O_NONBLOCK and judged by
    ``fstat`` before a byte is read, so nothing can be swapped between a look and the open. A system with no uid
    (Windows), or an owner below 0, reads no file: one that is there is refused, and none is no file."""
    raw_path = os.fspath(path)
    if not hasattr(os, "geteuid") or owner < 0:
        try:
            info = os.lstat(raw_path)
        except FileNotFoundError:
            return None, None
        except OSError as exc:
            return None, f"it cannot be looked at ({type(exc).__name__})"
        if stat.S_ISLNK(info.st_mode):
            return None, "it is a link"
        if not stat.S_ISREG(info.st_mode):
            return None, "it is not a plain file"
        return None, NO_OWNER_CHECK
    parent, name = os.path.split(raw_path)
    if not name or name in (".", ".."):
        return None, "it is not a plain file"
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(parent or ".", dir_flags)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK):
            return None, "it is a link"
        if exc.errno == errno.ENOTDIR:
            # Linux answers a link opened with O_DIRECTORY and O_NOFOLLOW so; the look only words the refusal.
            if os.path.islink(parent or "."):
                return None, "it is a link"
            return None, "another account owns it or its folder, or can write either"
        return None, f"it cannot be looked at ({type(exc).__name__})"
    try:
        folder = os.fstat(dir_fd)
        if not stat.S_ISDIR(folder.st_mode) or folder.st_uid != owner or folder.st_mode & 0o022:
            # Refused either way; a file that is not in the folder is still no file (looked at through dir_fd,
            # never opened, so nothing in a folder of another account is ever opened).
            try:
                os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                return None, None
            except OSError:
                pass
            return None, "another account owns it or its folder, or can write either"
        file_flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                      | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
        try:
            fd = os.open(name, file_flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return None, None
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                return None, "it is a link"
            if exc.errno == errno.EISDIR:
                return None, "it is not a plain file"
            if isinstance(exc, PermissionError):
                try:
                    if stat.S_ISDIR(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode):
                        return None, "it is not a plain file"
                except OSError:
                    pass
            return None, f"it cannot be opened ({type(exc).__name__})"
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                return None, "it is not a plain file"
            if opened.st_uid != owner or opened.st_mode & 0o022:
                return None, "another account owns it or its folder, or can write either"
            with os.fdopen(fd, "rb", closefd=False) as fh:
                data = fh.read(limit + 1)
        finally:
            os.close(fd)
    except OSError as exc:
        return None, f"it cannot be read ({type(exc).__name__})"
    finally:
        os.close(dir_fd)
    if len(data) > limit:
        return None, "it is too large"
    return data, None


class _RepeatedKey(ValueError):
    """A JSON object that names one key twice: which of the two counts is not known, so the file is not used."""


def _no_duplicate_keys(pairs) -> dict:
    found = {}
    for key, value in pairs:
        if key in found:
            raise _RepeatedKey("a key is written twice")
        found[key] = value
    return found


def _json_rows(path, *, owner: int) -> tuple[dict | None, str | None]:
    data, why = _read_owned(path, owner=owner, limit=settings.MAX_BYTES)
    if data is None:
        return None, why
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except _RepeatedKey:
        return None, "it cannot be read (a key is written twice)"
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        return None, f"it cannot be read ({type(exc).__name__})"
    found = doc.get("rows") if isinstance(doc, dict) and doc.get("version") == STORE_VERSION else None
    if not isinstance(found, dict):
        return None, f"it is not a file of version {STORE_VERSION} this version knows"
    return found, None


def _digest(name: str, value, until) -> str:
    """The SHA-256 an earlier frame kept a record under (row, value, bound). Used ONLY to say whether a leftover
    record matches the file; a match is never a confirmation."""
    shown = until.astimezone(_dt.timezone.utc).isoformat() if until is not None else None
    plain = list(value) if isinstance(value, tuple) else value
    text = json.dumps({"row": name, "value": plain, "until": shown}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _when(text):
    try:
        moment = _dt.datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return moment if moment.tzinfo is not None else None


def _record_reason(loaded, name: str, record, now: _dt.datetime) -> str:
    """Why one leftover record is no confirmation; every road ends in no confirmation."""
    row = settings.DECLARED.get(name)
    if row is None or getattr(row, "risk", None) is None:
        return f"{name} names no row that lets a risk happen"
    who = f"the record of {short(name)}"
    if not isinstance(record, dict):
        return f"{who} is not a record"
    if record.get("withdrawn") is True:
        return f"{who} is withdrawn"
    at = _when(record.get("confirmed_at"))
    if at is None:
        return f"{who} has no readable time"
    if at > now:
        return f"{who} is dated later than now"
    found = as_written(loaded, row.name)
    if record.get("sha256") != _digest(row.name, found.value, getattr(found, "until", None)):
        return f"{who} does not match the value in your settings file"
    return f"{who} would match your settings file, but no record is trusted"


def _effective_hours(loaded, policy: Policy | None) -> int | None:
    """The longest a confirmation holds, in hours: the smaller of ``accept_risk.longest_hours`` and the policy
    file's ``longest_hours``, where 0 (or none) sets no limit; None when neither sets one."""
    ours = loaded["accept_risk.longest_hours"] if "accept_risk.longest_hours" in loaded.values else 0
    theirs = policy.longest_hours if policy is not None else None
    limits = [hours for hours in (ours, theirs) if type(hours) is int and hours > 0]
    return min(limits) if limits else None


def _live_confirm_reason(loaded, name: str, record, now: _dt.datetime, *, policy: Policy | None = None) -> str | None:
    """None when ``record`` confirms row ``name`` at ``now``; else why it does not. Only a row of ``LIVE_ROWS`` can
    be confirmed, by a record for exactly the value and bound the file sets, dated no later than now, within its
    bound and within ``longest_hours`` of its time."""
    row = settings.DECLARED.get(name)
    if name not in LIVE_ROWS or row is None or getattr(row, "risk", None) is None:
        return f"{name} names no row that may be confirmed"
    who = f"the record of {short(name)}"
    if not isinstance(record, dict):
        return f"{who} is not a record"
    if record.get("withdrawn") is True:
        return f"{who} is withdrawn"
    at = _when(record.get("confirmed_at"))
    if at is None:
        return f"{who} has no readable time"
    if at > now:
        return f"{who} is dated later than now"
    found = loaded.set_in_file(name)
    if found is None or _off(row, found.value):
        return f"{who} confirms a row your settings file does not set on"
    until = getattr(found, "until", None)
    if record.get("sha256") != _digest(name, found.value, until):
        return f"{who} does not match the value in your settings file"
    if until is not None and now >= until:
        return f"{who} is for a bound that passed at {_utc(until)}"
    hours = _effective_hours(loaded, policy)
    if hours is not None and now >= at + _dt.timedelta(hours=hours):
        return f"{who} is older than {hours} hours (longest_hours)"
    return None


def _refused_since(refusal, confirmed_at: _dt.datetime) -> bool:
    """Whether a refusal holds against a confirmation made at ``confirmed_at``: it does when it is as recent or
    later, and when its time cannot be read."""
    if refusal is None:
        return False
    at = _when(refusal.get("refused_at")) if isinstance(refusal, dict) else None
    return at is None or at >= confirmed_at


def confirmations(environ) -> tuple[dict, str | None]:
    """The records of ``accept_risk/confirmations.json`` by row name, and why the file could not be used (None when
    it is fine or absent). Only a row of ``LIVE_ROWS`` is ever confirmed by one, and only as ``state`` says."""
    found, why = _json_rows(str(_folder(environ) / CONFIRMATIONS), owner=_uid())
    return (found or {}), why


def confirmations_note(loaded, environ, *, now: _dt.datetime | None = None,
                       policy: Policy | None = None) -> str | None:
    """The one status line for a confirmations file in the state folder, or None when there is none (or it went
    away while it was read) or when it holds only records that confirm a row of ``LIVE_ROWS``. The file is never
    deleted, and a record of any other row is never trusted."""
    path = _folder(environ) / CONFIRMATIONS
    now = now_utc() if now is None else now
    found, why = _json_rows(str(path), owner=_uid())
    if found is None:
        if why is None:
            return None
        reasons = [why]
    else:
        reasons = []
        for name, record in sorted(found.items(), key=str):
            if name in LIVE_ROWS:
                live_why = _live_confirm_reason(loaded, name, record, now, policy=policy)
                if live_why is not None:
                    reasons.append(live_why)
            else:
                reasons.append(_record_reason(loaded, name, record, now))
        if not reasons and found and all(name in LIVE_ROWS for name in found):
            return None
    if not LIVE_ROWS:
        return (f"{settings.WARNED}{path} is ignored: {NOT_AVAILABLE}, and no file can confirm one; "
                f"{'; '.join(reasons) or 'it holds no record'}. Every row of [{FAMILY}] stays off; the file is not "
                "used and not deleted.")
    return (f"{settings.WARNED}{path}: {'; '.join(reasons) or 'it holds no record'}. Those records confirm nothing "
            f"and the rows they name stay off; only {COMMAND} --accept <row> confirms a row that may be confirmed. "
            "The file is not deleted.")


# ---- the refusals, written under the one lock ---------------------------------------------------------------

def refusals(environ) -> tuple[dict, str | None]:
    """The refusals kept by row name, and why the file could not be used (None when it is fine or absent). A
    refusal only takes away: what cannot be read here leaves every row off as before. Every row the file names is
    kept as refused; a record that is not a table is kept as an empty one, so it reaches ``_refused_since`` as a
    refusal whose time cannot be read, and holds."""
    found, why = _json_rows(str(_folder(environ) / REFUSALS), owner=_uid())
    if found is None:
        return {}, (f"{_folder(environ) / REFUSALS} is not used: {why}; every row stays off" if why else None)
    return {k: (v if isinstance(v, dict) else {}) for k, v in found.items() if isinstance(k, str)}, None


def _owner_only_dir(info) -> bool:
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o022


def _write_rows(folder: Path, kept: dict) -> None:
    _write_store(folder, REFUSALS, kept)


def _write_confirmations(folder: Path, rows_: dict) -> None:
    """Replace ``confirmations.json`` at once; called only under the one lock."""
    _write_store(folder, CONFIRMATIONS, rows_)


def _write_store(folder: Path, filename: str, kept: dict) -> None:
    temp = folder / f"{filename}.{os.getpid()}.{id(kept)}.new"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        try:
            with os.fdopen(fd, "w", encoding="utf-8", closefd=False) as fh:
                json.dump({"version": STORE_VERSION, "rows": kept}, fh, sort_keys=True, indent=1)
                fh.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, folder / filename)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp)
        raise


@contextlib.contextmanager
def _locked(environ):
    """Hold the ONE lock of this family's state (an exclusive lock on ``accept_risk/.lock``); yields the folder."""
    if fcntl is None:
        raise PermissionError("this system has no lock for the state of the risks you accept; nothing was written")
    folder = _folder(environ)
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not _owner_only_dir(os.lstat(folder)):
        raise PermissionError(f"{folder} must be your own folder, writable by no group or other; nothing was written")
    fd = os.open(folder / LOCK, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
                 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield folder
    finally:
        os.close(fd)   # closing the descriptor lets the lock go


def change_state(environ, change) -> dict:
    """The ONE way the refusals are written: under the one lock it reads the refusals, applies ``change`` (a
    function of a copy of them) and replaces the file. No change ever undoes a refusal: every row refused before
    stays refused, so a refusal wins any tie. A refusals file that cannot be used is left as it is and nothing is
    written. Returns what was written."""
    with _locked(environ) as folder:
        before, why = refusals(environ)
        if why is not None:
            raise PermissionError(f"{why}; nothing was written")
        after = change(dict(before))
        after = dict(after) if isinstance(after, dict) else {}
        kept = {k: v for k, v in after.items() if isinstance(k, str) and isinstance(v, dict) and "refused_at" in v}
        for name, record in before.items():   # a refusal always holds, a record whose time cannot be read too
            kept.setdefault(name, record)
        _write_rows(folder, kept)
        return kept


def _keep_confirmation(environ, name: str, record: dict) -> Path:
    """Write one confirmation of a row of ``LIVE_ROWS`` under the one lock; every other record in the file is kept
    as it is. A confirmations file that cannot be used is left as it is and nothing is written."""
    with _locked(environ) as folder:
        path = folder / CONFIRMATIONS
        found, why = _json_rows(str(path), owner=_uid())
        if found is None and why is not None:
            raise PermissionError(f"{path} cannot be used ({why}); nothing was written")
        kept = dict(found or {})
        kept[name] = record
        _write_confirmations(folder, kept)
        return path


# ---- the organization's policy file -------------------------------------------------------------------------

@dataclass(frozen=True)
class Policy:
    path: str | None
    honoured: bool
    locked: frozenset
    longest_hours: int | None
    notes: tuple = ()
    # ``[tiers.first_tier]``: the cap per class of a plugin's own rows, ``{class: tier}`` (settings.tier_in_force).
    first_tier: MappingProxyType = field(default_factory=lambda: MappingProxyType({}))


def _policy_first_tier(doc: dict, path: str, notes: list) -> dict:
    """The policy's ``[tiers.first_tier]`` caps, ``{class: tier}``. A cap only narrows, so a line that would let a
    model move more than the class's shipped value is skipped, with a note that names the file."""
    tiers = doc.get("tiers")
    table = tiers.get("first_tier") if isinstance(tiers, dict) else None
    if table is None:
        return {}
    if not isinstance(table, dict):
        notes.append(f"the policy file {path}: [tiers.first_tier] must be a table; it is skipped")
        return {}
    caps = {}
    for key, value in table.items():
        row = settings.DECLARED.get(settings.FIRST_TIER + key) if key in settings.CLASSES else None
        if row is None:
            notes.append(f"the policy file {path}: [tiers.first_tier] {key} names no class this version knows "
                         f"({', '.join(settings.CLASSES)}); it is skipped")
        elif not isinstance(value, str) or value not in settings.TIERS:
            notes.append(f"the policy file {path}: [tiers.first_tier] {key} must be one of "
                         f"{', '.join(settings.TIERS)}; it is skipped")
        elif settings.TIER_ORDER.index(value) < settings.TIER_ORDER.index(row.default):
            notes.append(f"the policy file {path}: [tiers.first_tier] {key} = \"{value}\" would let a model move "
                         f"more than {row.default}, the shipped value; a policy only narrows, so the line is skipped "
                         "and its administrator can write a stricter one")
        else:
            caps[key] = value
    return caps


def _expand_windows_policy_path(template: str, environ=None) -> str | None:
    """Expand ``%ProgramData%`` in ``template``, or return None when ProgramData is unset."""
    prefix = "%ProgramData%"
    if not template.startswith(prefix):
        return template
    env = os.environ if environ is None else environ
    base = next((value for key, value in env.items() if key.lower() == "programdata" and value), None)
    if not base:
        return None
    return base.rstrip("\\/") + template[len(prefix):]


def read_policy(
    path: str | None = None,
    *,
    system_uid: int = SYSTEM_UID,
    platform: str | None = None,
    environ=None,
) -> Policy:
    """The policy file's ``[accept_risk]`` table: the rows locked off and the longest bound in hours.

    The file is honoured only when it is a plain file owned by ``system_uid``, its folder too, and no other account
    can write either; a link or any other file is ignored and the one note says why. On a system with no uid
    (Windows), nothing is read: an absent file is no policy, and a file present at the path is ignored with one note
    saying so. No file is no policy."""
    target_platform = platform or sys.platform
    if path is None:
        template = POLICY_PATHS.get(target_platform)
        if template is None:
            return Policy(None, False, frozenset(), None)
        if target_platform == "win32":
            expanded = _expand_windows_policy_path(template, environ)
            if expanded is None:
                return Policy(template, False, frozenset(), None)
            path = expanded
        else:
            path = template
    elif target_platform == "win32" and path.startswith("%ProgramData%"):
        expanded = _expand_windows_policy_path(path, environ)
        if expanded is None:
            return Policy(path, False, frozenset(), None)
        path = expanded
    none = Policy(path, False, frozenset(), None)
    if not hasattr(os, "geteuid") or target_platform == "win32":
        data, why = _read_owned(path, owner=-1, limit=settings.MAX_BYTES)
    else:
        data, why = _read_owned(path, owner=system_uid, limit=settings.MAX_BYTES)
    if data is None and why is None:
        return none
    if data is None and why.startswith(("it cannot be read", "it is too large", "it cannot be opened",
                                         "it was replaced")):
        doc = None
    elif data is None:
        if why == "another account owns it or its folder, or can write either":
            why = "it and its folder must belong to the system account and be writable by no other account"
        return Policy(path, False, frozenset(), None, (
            f"the policy file {path} is ignored: {why}; no lock or limit of it is in force",))
    else:
        try:
            doc = tomllib.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
            doc, why = None, f"it cannot be read ({type(exc).__name__})"
    if not isinstance(doc, dict):
        # A policy that cannot be read locks every row of the family: an administrator's lock never fails open.
        return Policy(path, True, frozenset(row.name for row in rows()), None, (
            f"the policy file {path} cannot be read ({why}); every accepted risk is locked off until it is mended",),
            MappingProxyType({cls: settings.PERSON_ONLY for cls in settings.CLASSES}))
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
    first_tier = _policy_first_tier(doc, path, notes)
    return Policy(path, True, frozenset(locked), hours, tuple(notes), MappingProxyType(first_tier))


# ---- one row's state ----------------------------------------------------------------------------------------

@dataclass(frozen=True)
class RowState:
    name: str
    value: object
    source: str
    until: _dt.datetime | None   # the bound the file writes, shown as written; it puts nothing in force
    locked: bool
    ended: bool
    refused: bool
    in_force: bool               # True only for a row of LIVE_ROWS that state confirms; none in this build
    words: str                   # the state in the words --risks shows


def _off(row, value) -> bool:
    return value == row.default


def state(loaded, row, *, policy: Policy, now: _dt.datetime, refused=frozenset(), confirmed=None,
          refusal_records=None, refusals_why: str | None = None) -> RowState:
    """The state of ``row`` at ``now``. A row not in ``LIVE_ROWS`` is never in force: nothing can accept it, and no
    file is read for its confirmation. A row of ``LIVE_ROWS`` is in force only when the file sets it on, the
    policy does not lock it, its bound has not passed, the refusals file could be used (``refusals_why``, why it
    could not, is None), ``confirmed`` (the confirmations by row) holds a record that confirms it now and no
    refusal is as recent as that record (a refusal whose time cannot be read, or a refused row whose record is not
    given, holds)."""
    found = as_written(loaded, row.name)
    until = getattr(found, "until", None)
    locked = row.name in policy.locked
    ended = until is not None and now >= until
    on = False
    if _off(row, found.value):
        words = "off"
    elif locked:
        words = f"locked off by the policy file {policy.path}; only its administrator can change that"
    elif ended:
        words = f"set in your settings file, its bound passed at {_utc(until)}; not in force"
    elif row.name in LIVE_ROWS and refusals_why is not None:
        words = f"set in your settings file, not in force: {refusals_why}"
    elif row.name in LIVE_ROWS:
        record = (confirmed or {}).get(row.name)
        why = ("it has no confirmation" if record is None
               else _live_confirm_reason(loaded, row.name, record, now, policy=policy))
        if why is None:
            at = _when(record.get("confirmed_at"))
            default = {} if row.name in refused else None
            if _refused_since((refusal_records or {}).get(row.name, default), at):
                why = "a refusal is as recent as its confirmation"
        if why is None:
            on = True
            words = f"on: confirmed at {_utc(at)}" + (f", until {_utc(until)}" if until is not None else "")
        else:
            words = (f"set in your settings file, not in force: {why}; {COMMAND} --accept {short(row.name)} "
                     "confirms it")
    else:
        words = f"set in your settings file, not in force: {NOT_AVAILABLE}"
    return RowState(row.name, found.value, found.source, until, locked, ended, row.name in refused, on, words)


def _utc(moment: _dt.datetime) -> str:
    return moment.astimezone(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def now_utc() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def states(loaded, environ, *, policy: Policy | None = None, now: _dt.datetime | None = None) -> tuple:
    policy = read_policy() if policy is None else policy
    now = now_utc() if now is None else now
    kept, why = refusals(environ)
    confirmed = confirmations(environ)[0] if LIVE_ROWS else {}
    return tuple(state(loaded, row, policy=policy, now=now, refused=frozenset(kept), confirmed=confirmed,
                       refusal_records=kept, refusals_why=why) for row in rows())


def in_force(loaded, name: str, environ, *, policy: Policy | None = None, now: _dt.datetime | None = None) -> bool:
    """The one question a use of a risk row asks, at the moment of the use. Never for a row not in ``LIVE_ROWS``
    (none is in this build); for one in it, as ``state`` says with the files read now."""
    row = settings.DECLARED.get(name)
    if row is None or getattr(row, "risk", None) is None:
        return False
    policy = read_policy() if policy is None else policy
    now = now_utc() if now is None else now
    if row.name not in LIVE_ROWS:
        return state(loaded, row, policy=policy, now=now).in_force
    kept, why = refusals(environ)
    return state(loaded, row, policy=policy, now=now, refused=frozenset(kept), confirmed=confirmations(environ)[0],
                 refusal_records=kept, refusals_why=why).in_force


# ---- the words a person reads -------------------------------------------------------------------------------

def _scope(value) -> str:
    if isinstance(value, tuple):
        return "for " + ", ".join(value)
    if isinstance(value, str):
        return f"set to {value}"
    return ""


def risk_line(row_states, names=None) -> str | None:
    """The one line of every status view while any row is in force, or None. ``names`` limits it to a run's own
    rows (a run's start line). In this build no state is in force, so it is always None."""
    on = [s for s in row_states if s.in_force and (names is None or s.name in names)]
    if not on:
        return None
    parts = "; ".join(short(s.name) + (" " + _scope(s.value) if _scope(s.value) else "") for s in on)
    return f"Risks you accepted: {len(on)} on ({parts}). See: {COMMAND} --risks"


def four_lines(row) -> list[str]:
    """What switching ``row`` on would mean, shown in ``--risks``."""
    return [
        row.risk,
        NEVER,
        f"This list shows it at any time, on or off: {COMMAND} --risks",
        f"To turn this off in one step: {COMMAND} --refuse {short(row.name)}",
    ]


def start_lines(loaded, environ, *, policy: Policy | None = None, now: _dt.datetime | None = None) -> list[str]:
    """What the daemon's start log and the settings command add: the policy's notes, a confirmations file that is
    ignored, a refusals file that is not used, one line for each row the file sets (locked off, or not in force),
    and the status line."""
    policy = read_policy() if policy is None else policy
    out = [settings.WARNED + note for note in policy.notes]
    note = confirmations_note(loaded, environ, now=now, policy=policy)
    if note:
        out.append(note)
    _, why = refusals(environ)
    if why:
        out.append(settings.WARNED + why)
    found = states(loaded, environ, policy=policy, now=now)
    for s in found:
        row = settings.DECLARED[s.name]
        if s.source != settings.SOURCE_FILE or _off(row, s.value):
            continue
        if s.locked:
            out.append(f"{settings.WARNED}{s.name} is refused: it is locked off by the policy file {policy.path}, "
                       "and only its administrator can change that; it stays off")
        elif s.name in LIVE_ROWS and not s.in_force:
            out.append(f"{settings.WARNED}{s.name}: {s.words}")
        elif not s.in_force:
            out.append(set_line(row, s.value))
    line = risk_line(found)
    return out + ([line] if line else [])


def set_line(row, value) -> str:
    """The one line for a row that the file sets and nothing puts in force, in the listing and the start log."""
    return (f"{row.name} is set in your settings file to {settings._shown(value)} and is NOT in force: {NOT_AVAILABLE}"
            f", so a daemon takes its default {settings._shown(row.default)}; there is nothing to do today, and "
            f"{COMMAND} --risks shows what it would allow")


def risks_lines(loaded, environ, *, policy: Policy | None = None, now: _dt.datetime | None = None) -> list[str]:
    policy = read_policy() if policy is None else policy
    kept, _ = refusals(environ)
    out = []
    for s in states(loaded, environ, policy=policy, now=now):
        row = settings.DECLARED[s.name]
        when = (kept.get(s.name) or {}).get("refused_at")
        refusal = ("" if not s.refused else f"; refused {when}" if isinstance(when, str) and when
                   else "; refused, at a time that cannot be read")
        if s.name in LIVE_ROWS:
            confirmation = "kept, in force" if s.in_force else "none in force"
        else:
            confirmation = f"none, {NOT_AVAILABLE}"
        out.append(f"{s.name}: {s.words}")
        out += ["  " + line for line in four_lines(row)]
        out.append(f"  source: {s.source}; scope: {_scope(s.value) or 'this daemon'}; confirmation: "
                   f"{confirmation}{refusal}; bound: {_utc(s.until) if s.until else 'none'}; lock: "
                   f"{'locked off by ' + str(policy.path) if s.locked else 'none'}")
    hours = loaded["accept_risk.longest_hours"] if "accept_risk.longest_hours" in loaded.values else 0
    out.append(f"accept_risk.longest_hours = {hours} ({'no limit of ours' if hours == 0 else f'{hours} hours at most'}"
               + (f"; the policy allows {policy.longest_hours} hours at most" if policy.longest_hours else "") + ")")
    live = [short(row.name) for row in rows() if row.name in LIVE_ROWS]
    if not rows():
        out.append("No row of this version lets a risk happen; nothing can be turned on.")
    elif live:
        out.append(f"Only {', '.join(live)} may be confirmed, with {COMMAND} --accept <row> after your settings "
                   "file sets it on; every other row above is off, whatever any file says.")
    else:
        out.append("Accepting a risk is not available in this build: every row above is off, whatever any file "
                   "says.")
    note = confirmations_note(loaded, environ, now=now, policy=policy)
    return out + [settings.WARNED + n for n in policy.notes] + ([note] if note else [])


# ---- the requests of the settings command -------------------------------------------------------------------

def _row_named(text: str):
    for name in (text, f"{FAMILY}.{text}"):
        row = settings.DECLARED.get(name)
        if row is not None and getattr(row, "risk", None) is not None:
            return row
    return None


def accept(name: str, environ, *, out=None, err=None, now=None) -> int:
    """``--accept <row>``: for a row not in ``LIVE_ROWS`` (every row in this build) a refusal, the same for every
    caller, with words that say what is true, what the person can do today and what comes; it reads no terminal,
    no unit and no file, and writes nothing. For a row of ``LIVE_ROWS``, see ``_accept_live``."""
    err = err or sys.stderr
    row = _row_named(name)
    if row is not None and row.name in LIVE_ROWS:
        return _accept_live(row, environ, out=out or sys.stdout, err=err, now=now)
    if row is None:
        print(f"{name} is not a row that lets a risk happen; {COMMAND} --risks lists them", file=err)
    for line in ACCEPT_REFUSED:
        print(line.format(row=short(row.name) if row is not None else name), file=err)
    return 1 if row is not None else 2


def _accept_live(row, environ, *, out, err, now=None) -> int:
    """Confirm a row of ``LIVE_ROWS``: only when the settings file sets it on, the policy file does not lock it, its
    bound has not passed, the refusals file can be used and no refusal in it would hold against a confirmation made
    now. The record (row, value, bound, time) is written under the one lock, and the lines
    printed name the row, what it allows, the file that keeps the record, the bound and the way to refuse it."""
    moment = now_utc() if now is None else now
    who = short(row.name)
    loaded = settings.load(environ)
    found = loaded.set_in_file(row.name)
    if found is None or _off(row, found.value):
        print(f"Not turned on: {who} stays off. Set it on in your settings file under [{FAMILY}] first; "
              f"{COMMAND} --risks shows what it would allow. Nothing changed.", file=err)
        return 1
    policy = read_policy()
    if row.name in policy.locked:
        print(f"Not turned on: {who} is locked off by the policy file {policy.path}, and only its administrator "
              "can change that. Nothing changed.", file=err)
        return 1
    until = getattr(found, "until", None)
    if until is not None and moment >= until:
        print(f"Not turned on: the bound your settings file gives {who} passed at {_utc(until)}. Nothing changed.",
              file=err)
        return 1
    kept, why = refusals(environ)
    if why is not None:
        print(f"Not turned on: {why}, so {who} stays off. Nothing changed.", file=err)
        return 1
    if _refused_since(kept.get(row.name), moment):
        print(f"Not turned on: {_folder(environ) / REFUSALS} holds a refusal of {who} dated now or later, or at a "
              f"time that cannot be read, so it stays off. {COMMAND} --refuse {who} dates the refusal now, and a "
              f"later {COMMAND} --accept {who} confirms it. Nothing changed.", file=err)
        return 1
    record ={"sha256": _digest(row.name, found.value, until), "confirmed_at": moment.isoformat()}
    try:
        path = _keep_confirmation(environ, row.name, record)
    except OSError as exc:
        print(f"Not turned on: your confirmation of {who} could not be kept ({exc}); it stays off.", file=err)
        return 1
    hours = _effective_hours(loaded, policy)
    ends = [end for end in (until, moment + _dt.timedelta(hours=hours) if hours else None) if end is not None]
    bound = _utc(min(ends)) if ends else "none; it holds until you refuse it or change its value"
    print(f"On now: {who} is confirmed for the value {settings._shown(found.value)} in your settings file.", file=out)
    print(f"  {row.risk}", file=out)
    print(f"  The confirmation is kept in {path}; it holds only while the value and bound stay as written. "
          f"Bound: {bound}.", file=out)
    print(f"  To turn it off in one step: {COMMAND} --refuse {who}", file=out)
    return 0


def refuse(name: str, environ, *, out=None, err=None, now=None) -> int:
    """Withdraw at once; it needs no terminal, since it only takes away. The refusal is kept under the one lock."""
    out, err = out or sys.stdout, err or sys.stderr
    row = _row_named(name)
    if row is None:
        print(f"{name} is not a row that lets a risk happen; {COMMAND} --risks lists them", file=err)
        return 2
    moment = (now_utc() if now is None else now).isoformat()
    try:
        change_state(environ, lambda kept: {**kept, row.name: {"refused_at": moment}})
    except OSError as exc:
        print(f"Your refusal of {short(row.name)} could not be kept ({exc}); it stays off in this build all the "
              "same.", file=err)
        return 1
    loaded = settings.load(environ)
    found = as_written(loaded, row.name)
    print(f"Off now: {short(row.name)} is not in force, and your refusal is kept.", file=out)
    if found.source == settings.SOURCE_FILE:
        written = _toml(found.value)
        if getattr(found, "until", None) is not None:
            written = f"{{ value = {written}, until = {found.until.strftime('%Y-%m-%dT%H:%M:%SZ')} }}"
        print(f"To keep it off, remove this line from {loaded.path} (under [{FAMILY}]): {short(row.name)} = "
              f"{written}", file=out)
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
