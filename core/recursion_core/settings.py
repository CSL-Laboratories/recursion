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
* WHO MAY MOVE A ROW. Every row carries a ``tier``, one of ``TIERS``: ``model_sets`` (the model may set this for
  you), ``model_tunes`` (the model tunes this as it works) or ``person_only`` (only you change this). A row that
  does not say is ``person_only``. A row that decides who moves what is declared ``meta`` (a row whose name
  begins with one of ``META_PREFIXES`` must say so; nothing is inferred from a name), and a ``meta`` row, a row
  with ``risk`` and a row marked ``never_model`` are ``person_only`` by structure; a ``model_tunes`` row is
  bounded, harmless and applied live, and only a number row names which side is stricter (``direction``); ``tier_faults`` says what a row breaks, and a table that breaks it is refused when
  this module is imported (``DeclarationRefused``). Nothing in this build lets a model move any row. The command
  and the start log give each row's tier on a line of its own after the lines of ``lines``: ``tier_lines``.
* WHERE A PLUGIN'S ROWS START. A plugin's own row belongs to a class (``CLASSES``: look, work, reach, risk). The
  person's rows ``tiers.first_tier.<class>`` give the tier a row of that class takes when its declaration names
  none, and a person's table ``[tiers.first_tier.plugins."<plugin id>"]`` (``look`` and ``work``) caps one
  plugin. ``tier_in_force`` is the one function that gives a declared row its tier: the strictest of the
  declaration (or the class value), what the person set, and the policy's cap; a declaration above its class's
  ceiling is refused (``plugin_settings_tier_above_class``).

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
from dataclasses import dataclass, field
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
# Who may move a row: a program reads the token, a person reads the words; a tier is never shown as a number.
TIERS = ("model_sets", "model_tunes", "person_only")
PERSON_ONLY = "person_only"
TIER_WORDS = MappingProxyType({
    "model_sets": "The model may set this for you",
    "model_tunes": "The model tunes this as it works",
    "person_only": "Only you change this",
})
# The tiers from the loosest to the strictest: tuning moves a row most often, a stated move less, a person's row never.
TIER_ORDER = ("model_tunes", "model_sets", "person_only")
HARMS = ("none", "some")            # what a wrong value can do: nothing, or something a person would mind
DIRECTIONS = ("both", "higher_is_stricter", "lower_is_stricter")  # the stricter side, for a number row only
APPLIES = ("live", "start")         # when a value reaches the work: between calls, or at the daemon's next start
# A core row whose name begins so decides who moves what (the tiers' own rows, the risks a person accepts, the bounds
# on plugins) and must be declared ``meta``; a row of another name that decides it is declared ``meta`` too.
META_PREFIXES = ("tiers.", "accept_risk.", "plugins.")
# The classes of a plugin's own rows, the person's row that says where each starts, and the loosest tier a plugin's
# declaration may give a row of each (work: only a bounded row whose wrong value harms nothing; else the person's).
CLASSES = ("look", "work", "reach", "risk")
FIRST_TIER = "tiers.first_tier."
PLUGIN_TIERS = "tiers.first_tier.plugins"      # the person's table of caps, one table per plugin id
PLUGIN_CLASSES = ("look", "work")              # the classes a person caps per plugin
CLASS_CEILINGS = MappingProxyType({"look": "model_tunes", "work": "model_tunes", "reach": "person_only",
                                   "risk": "person_only"})
TIER_ABOVE_CLASS = "plugin_settings_tier_above_class"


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
    # Who may move it (``TIERS``; a row that does not say is the person's alone) and the loosest tier the person may
    # raise it to (None: its own tier). The rest bound a row a model tunes: ``band`` (floor and ceiling inside the
    # range, or the choices a model may pick), ``harm``, ``noticeable``, ``direction`` and ``applies``;
    # ``never_model`` keeps a row out of every model's reach whatever else is set. ``meta``: the row decides tiers,
    # bands, rates, the door, the policy, proposals' bounds, or bounds what plugins or a model may reach.
    tier: str = PERSON_ONLY
    tier_ceiling: str | None = None
    band: tuple | None = None
    harm: str = "some"
    noticeable: bool = False
    direction: str = "both"
    never_model: bool = False
    applies: str = "start"
    meta: bool = False

    def __post_init__(self) -> None:
        if self.tier_ceiling is None:
            object.__setattr__(self, "tier_ceiling", self.tier)


class DeclarationRefused(ValueError):
    """A table of rows that breaks the rule no tier breaks: a model's move never widens what a model may move."""


def strictest(*tiers: str) -> str:
    """The strictest of ``tiers`` (each one of ``TIERS``)."""
    return max(tiers, key=TIER_ORDER.index)


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _band_faults(row: Setting, who: str) -> list[str]:
    """What keeps ``row`` from being tuned by a model, in words that name what to give it."""
    faults = []
    closed = row.type is bool or row.choices is not None
    if not closed and not (row.type in (int, float) and row.floor is not None and row.ceiling is not None):
        faults.append(f"{who} is tuned by a model but has no closed choices and no floor and ceiling; bound it "
                      "or make it person_only")
    elif row.band is None:
        faults.append(f"{who} is tuned by a model but has no band; give it band=(floor, ceiling) inside its range, "
                      "or the choices a model may pick")
    elif closed:
        allowed = (True, False) if row.type is bool else row.choices
        if not (isinstance(row.band, tuple) and row.band and all(v in allowed and type(v) is type(allowed[0])
                                                                 for v in row.band)):
            faults.append(f"{who} has a band that is not a list of its own choices; name only choices it has")
    elif not (isinstance(row.band, tuple) and len(row.band) == 2 and all(_number(v) for v in row.band)
              and row.floor <= row.band[0] <= row.band[1] <= row.ceiling):
        faults.append(f"{who} has a band that is not (floor, ceiling) inside its range {row.floor} to "
                      f"{row.ceiling}; give one inside it")
    if row.harm != "none":
        faults.append(f"{who} is tuned by a model but its harm is {row.harm!r}; only a row whose wrong value "
                      "harms nothing (harm='none') may be tuned, else make it person_only")
    if row.applies != "live":
        faults.append(f"{who} is tuned by a model but applies at {row.applies!r}; a row with no live path yet "
                      "cannot be tuned, so make it model_sets or person_only")
    return faults


def tier_faults(rows) -> list[str]:
    """What each row of ``rows`` breaks of the rule no tier breaks, in words that name the row and the way out;
    empty for a whole table. It reads only what the rows declare, so a row added later is judged with no new code."""
    faults = []
    for row in rows:
        who = f"the row {row.name!r}"
        tier, ceiling = getattr(row, "tier", PERSON_ONLY), getattr(row, "tier_ceiling", None)
        ceiling = tier if ceiling is None else ceiling
        if tier not in TIERS or ceiling not in TIERS:
            faults.append(f"{who} has the tier {tier!r} and the ceiling {ceiling!r}; give each one of "
                          + ", ".join(TIERS))
            continue
        if TIER_ORDER.index(ceiling) > TIER_ORDER.index(tier):
            faults.append(f"{who} has the ceiling {ceiling!r} below its tier {tier!r}; a ceiling is the loosest tier "
                          "the person may raise it to, never stricter than its tier")
        for field, value, allowed in (("harm", row.harm, HARMS), ("direction", row.direction, DIRECTIONS),
                                      ("applies", row.applies, APPLIES)):
            if value not in allowed:
                faults.append(f"{who} has {field}={value!r}; give one of " + ", ".join(allowed))
        for field, value in (("noticeable", row.noticeable), ("never_model", row.never_model),
                             ("meta", getattr(row, "meta", False))):
            if type(value) is not bool:
                faults.append(f"{who} has {field}={value!r}; give true or false")
        mine = []  # why a row is the person's alone, whatever its declaration says
        if row.risk is not None:
            mine.append("it lets a risk happen")
            if row.never_model is not True:
                faults.append(f"{who} lets a risk happen and is not marked never_model; give it never_model=True")
        prefix = next((p for p in META_PREFIXES if str(row.name).startswith(p)), None)
        if prefix is not None and getattr(row, "meta", False) is not True:
            faults.append(f"{who} is the person's alone: its name begins {prefix!r}, so it decides who moves what, "
                          "but it is not declared meta; give it meta=True with tier and tier_ceiling 'person_only'")
        if getattr(row, "meta", False) is True:
            mine.append("it is declared meta, so it decides who moves what")
        if row.direction != "both" and row.direction in DIRECTIONS and row.type not in (int, float):
            faults.append(f"{who} has direction={row.direction!r} but is not a number; a row of choices, a text or "
                          "a list has no stricter side, so give it direction='both'")
        if row.never_model is True:
            mine.append("it is marked never_model")
        if mine and (tier, ceiling) != (PERSON_ONLY, PERSON_ONLY):
            faults.append(f"{who} is the person's alone because {' and '.join(mine)}, but it is declared {tier!r} "
                          f"with the ceiling {ceiling!r}; give it tier and tier_ceiling 'person_only'")
        if "model_tunes" in (tier, ceiling):
            faults += _band_faults(row, who)
        elif row.band is not None:
            faults.append(f"{who} has a band but no model tunes it; a band bounds only a model_tunes row")
    return faults


class TierAboveClass(ValueError):
    """A plugin's declaration gives its row a tier above its class's ceiling; the plugin does not load."""

    code = TIER_ABOVE_CLASS


def _refuse_a_wrong_table(rows) -> None:
    faults = tier_faults(rows)
    if faults:
        raise DeclarationRefused("the table of settings breaks the rule that a model never widens what a model may "
                                 "move, so the core does not start: " + "; ".join(faults))


# Append-only. The type is bool, int, float, str or tuple (a list of ids). A row that loosens safety has the safe
# value as its default, so a file that cannot be read as a whole, which leaves every default in force, can never
# loosen anything.
SETTINGS: tuple[Setting, ...] = (
    Setting("plugin_host.gil_check", bool, True,
            "Whether each plugin host makes its GIL check; on by default, and a person may turn it off.",
            tier=PERSON_ONLY),
    Setting("daemon.stop_reserved_connections", int, 4,
            "Connections the daemon keeps for Stop when every ordinary one is taken; 0 keeps none, with "
            "daemon.stop_reserved_local and daemon.stop_reserved_per_peer set to 0 too.", floor=0, tier=PERSON_ONLY),
    Setting("daemon.stop_reserved_local", int, 2,
            "Of those, how many only a Stop from this machine may use; with daemon.stop_reserved_per_peer it "
            "may be at most daemon.stop_reserved_connections.", floor=0, tier=PERSON_ONLY),
    Setting("daemon.stop_reserved_per_peer", int, 1,
            "Of those, how many one paired key may hold at once; 0 keeps every Stop a relay forwards off "
            "them.", floor=0, tier=PERSON_ONLY),
    Setting("daemon.stop_reserved_silent_ms", int, 2000,
            "Milliseconds every connection to the daemon has to send its whole first request; one that has not "
            "sent it in this long is closed. Until that request is read a connection holds no connection slot "
            "and no connection kept for Stop.", floor=1, ceiling=30000, tier=PERSON_ONLY),
    Setting("daemon.control_idle_ms", int, 30000,
            "Milliseconds a connection may stay silent between an answer and its next whole request before it is "
            "closed.", floor=100, ceiling=600000, tier=PERSON_ONLY),
    Setting("daemon.control_reading_frame_bytes", int, 65536,
            "The largest first request, in bytes, the daemon reads before a connection holds a slot; a connection "
            "whose first request is announced larger is read on an ordinary connection slot, or answered busy when "
            "none is free.", floor=4096, ceiling=1048576, tier=PERSON_ONLY),
    Setting("daemon.control_reading_max", int, 512,
            "How many connections that have not yet sent their whole first request the daemon reads at once; "
            "when one more comes, the oldest such connection of the process that holds the most of them is "
            "closed with a busy answer (reason reading_full). At start it must be at most the soft limit of open "
            "descriptors less 64, or the daemon does not start.", floor=16, ceiling=65536, tier=PERSON_ONLY),
    Setting("daemon.control_listen_backlog", int, 4096,
            "How many connections may wait to be taken in by the daemon's control socket (its listen queue); the "
            "system's own limit (net.core.somaxconn on Linux) still applies.", floor=16, ceiling=65535,
            tier=PERSON_ONLY),
    Setting("tui.close_stop_wait_ms", int, 2000,
            "Milliseconds the TUI waits on quit for an in-flight Stop answer before exiting; 0 exits at once.",
            floor=0, tier=PERSON_ONLY),
    Setting("accept_risk.longest_hours", int, 0,
            "The longest an accepted risk stays on after you confirm it, in hours; 0 sets no limit of ours, and a "
            "policy may set a shorter one.", 0, tier=PERSON_ONLY, meta=True),
    Setting("tiers.first_tier.look", str, "model_sets",
            "Who may change a plugin's setting of how it shows itself when the plugin does not say: the model may "
            "set it (model_sets), the model tunes it as it works (model_tunes) or only you (person_only); what you "
            "write here also caps every such setting.",
            choices=("model_sets", "model_tunes", "person_only"), tier=PERSON_ONLY, meta=True),
    Setting("tiers.first_tier.work", str, "person_only",
            "Who may change a plugin's setting of how it does its work when the plugin does not say: only you "
            "(person_only), the model may set it (model_sets) or the model tunes it as it works (model_tunes, "
            "only for a bounded setting that harms nothing); what you write here also caps every such setting.",
            choices=("person_only", "model_sets", "model_tunes"), tier=PERSON_ONLY, meta=True),
    Setting("tiers.first_tier.reach", str, "person_only",
            "Who may change a plugin's setting of what it may reach: only you, always; it is here so that you see "
            "the rule.", choices=("person_only",), tier=PERSON_ONLY, meta=True),
    Setting("tiers.first_tier.risk", str, "person_only",
            "Who may change a plugin's setting that lets a risk happen: only you, always; it is here so that you "
            "see the rule.", choices=("person_only",), tier=PERSON_ONLY, meta=True),
)
DECLARED = MappingProxyType({row.name: row for row in SETTINGS})
_refuse_a_wrong_table(SETTINGS)  # a row that breaks the rule no tier breaks stops the import, with its words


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
    # The person's caps per plugin, ``{plugin id: {class: tier}}``, from ``[tiers.first_tier.plugins."<id>"]``.
    plugin_tiers: MappingProxyType = field(default_factory=lambda: MappingProxyType({}))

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


_MIN_INT_VALUE = -(1 << 63)
_MAX_INT_VALUE = (1 << 63) - 1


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
    if isinstance(value, int) and (value < _MIN_INT_VALUE or value > _MAX_INT_VALUE):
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
    if info.st_nlink > 1:
        return None, "must not have multiple hard links; put an unlinked regular file there"
    try:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        return None, f"cannot be opened ({type(exc).__name__})"
    try:
        opened = os.fstat(fd)
        if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                or not owner_only_file(opened) or opened.st_nlink > 1):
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


def _take_plugin_tiers(doc: dict) -> tuple[dict, dict, list]:
    """The file without the person's table of caps per plugin, the caps it holds, and a note for each part of it
    that is not used. A cap is checked by the class's own row, so it takes exactly what that row takes."""
    tiers = doc.get("tiers")
    first = tiers.get("first_tier") if isinstance(tiers, dict) else None
    if not isinstance(first, dict) or "plugins" not in first:
        return doc, {}, []
    table = first["plugins"]
    doc = {**doc, "tiers": {**tiers, "first_tier": {k: v for k, v in first.items() if k != "plugins"}}}
    if not isinstance(table, dict):
        return doc, {}, [Note(OUT_OF_RANGE, f"{PLUGIN_TIERS}: found {_shown(table)}; allowed: a table with one "
                                            "table per plugin id, each with look or work; nothing of it is in force")]
    caps, notes = {}, []
    for plugin_id, part in table.items():
        where = f'{PLUGIN_TIERS}."{plugin_id}"'
        if not LIST_ID.fullmatch(plugin_id):
            notes.append(Note(UNKNOWN_KEY, f"{_shown(where)} is not a plugin id (a lower-case letter and then 1 to 63 "
                                           "lower-case letters, digits, '.', '_' or '-'); it is skipped", warns=True))
            continue
        if not isinstance(part, dict):
            notes.append(Note(OUT_OF_RANGE, f"{where}: found {_shown(part)}; allowed: a table with look or work; "
                                            "nothing of it is in force"))
            continue
        for key, value in part.items():
            row = DECLARED.get(FIRST_TIER + key) if key in PLUGIN_CLASSES else None
            if row is None:
                notes.append(Note(UNKNOWN_KEY, f"{_shown(where + '.' + key)} is not a class a person caps for one "
                                               "plugin (look or work); it is skipped", warns=True))
            elif not _fits(row, value):
                notes.append(Note(OUT_OF_RANGE, f"{where}.{key}: found {_shown(value)}; allowed: {_allowed(row)}; "
                                                f"it is not in force, and {row.name} applies to this plugin"))
            else:
                caps.setdefault(plugin_id, {})[key] = value
    return doc, {k: MappingProxyType(v) for k, v in caps.items()}, notes


def plugin_tier_lines(loaded: Loaded, installed=None) -> list[str]:
    """One line per cap of the person's table per plugin; with ``installed`` (the ids of the plugins installed),
    a cap for an id that names none is shown unused: it changes nothing."""
    out = []
    for plugin_id, caps in loaded.plugin_tiers.items():
        for key, value in caps.items():
            line = f'{PLUGIN_TIERS}."{plugin_id}".{key} = {_shown(value)} (source: {SOURCE_FILE})'
            if installed is not None and plugin_id not in installed:
                line += "; unused: no plugin of this id is installed, so it changes nothing"
            out.append(line)
    return out


def _class_ceiling(cls: str, bounded: bool, harm: str) -> str:
    if cls == "work" and not (bounded is True and harm == "none"):
        return PERSON_ONLY
    return CLASS_CEILINGS[cls]


def tier_in_force(plugin_id: str, cls: str, loaded: Loaded, *, tier: str | None = None, bounded: bool = False,
                  harm: str = "some", policy_caps=None) -> str:
    """The tier a row of a plugin's own declaration takes: the strictest of (a) its declared ``tier``, or, where it
    declares none, the value in force of ``tiers.first_tier.<cls>``; (b) the person's caps, each present only where
    the person set it: the person's value of that row (a row at its shipped value caps nothing) and the plugin's own
    line of the table per plugin, so the plugin's line only narrows the class's row, never widens it; (c) the
    policy's cap for the class (``policy_caps``, ``{class: tier}``). It is never looser than the class's ceiling; a
    declared tier above that ceiling raises ``TierAboveClass``."""
    if cls not in CLASSES:
        raise ValueError(f"{cls!r} is not a class of a plugin's rows; use one of " + ", ".join(CLASSES))
    ceiling = _class_ceiling(cls, bounded, harm)
    row = FIRST_TIER + cls
    if tier is None:
        found = [loaded[row]]
    elif tier not in TIERS:
        raise ValueError(f"{tier!r} is not a tier; use one of " + ", ".join(TIERS))
    elif TIER_ORDER.index(tier) < TIER_ORDER.index(ceiling):
        raise TierAboveClass(f"{TIER_ABOVE_CLASS}: the plugin {plugin_id} declares a {cls} setting {tier}, above "
                             f"what a {cls} setting may be ({ceiling}"
                             + (" unless it is bounded and declares harm none" if cls == "work" else "")
                             + "); declare it at most that, or the plugin does not load")
    else:
        found = [tier]
    # Each of the person's caps counts where the person wrote it: the class's row caps every plugin, and the plugin's
    # own line only narrows that plugin further; it never lets a model move more than the class's row allows.
    if loaded.values[row].source == SOURCE_FILE:
        found.append(loaded[row])
    person = loaded.plugin_tiers.get(plugin_id, {}).get(cls)
    if person is not None:
        found.append(person)
    cap = (policy_caps or {}).get(cls)
    if cap is not None:
        found.append(cap)
    return strictest(ceiling, *found)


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
    doc, plugin_tiers, notes = _take_plugin_tiers(doc or {})
    for name, found in _flatten({k: v for k, v in doc.items() if k != "version"}):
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
    return Loaded(str(path), MappingProxyType(values), tuple(notes), MappingProxyType(plugin_tiers))


def lines(loaded: Loaded) -> list[str]:
    """What status and the daemon's start log show: each setting, its value, default and source, then the notes."""

    # A future secret row must show set or not set here and keep raw values out of notes.
    out = [f"{v.name} = {_shown(v.value)} (default {_shown(v.default)}; source: {v.source})"
           for v in loaded.values.values()]
    return out + [f"{WARNED if note.warns else ''}note {note}" for note in loaded.notes]


def tier_lines(loaded: Loaded) -> list[str]:
    """Who may change each row: one line per row, in the table's order, ``tier: <row name> <token>``, the token one
    of ``TIERS`` (its words for a person are ``TIER_WORDS``). The command prints them after the lines of ``lines``
    and the start log gives them after every ``settings: `` line; neither changes a line of ``lines``."""
    return [f"tier: {name} {DECLARED[name].tier if name in DECLARED else PERSON_ONLY}" for name in loaded.values]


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
    for line in tier_lines(loaded):
        print(line, file=out)
    for line in plugin_tier_lines(loaded):
        print(line, file=out)
    from recursion_core.control import accept_risk
    for line in accept_risk.start_lines(loaded, os.environ if environ is None else environ):
        print(line, file=out)
    return EXIT_WARNED if any(note.warns for note in loaded.notes) else 0


if __name__ == "__main__":
    raise SystemExit(main())
