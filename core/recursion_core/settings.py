"""Read the person's optional, owner-only recursion/settings.toml.

Read at daemon start in this build; a later reload may call ``load`` again.
"""

from __future__ import annotations

import datetime, difflib, math, os, re, stat, sys, tomllib
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

FILE_VERSION = 1
SETTINGS_FILE = ("recursion", "settings.toml")
MAX_BYTES = 65536
SOURCE_DEFAULT, SOURCE_FILE = "default", "settings file"
UNREADABLE = "settings_unreadable"
UNKNOWN_KEY = "settings_unknown_key"
OUT_OF_RANGE = "settings_value_out_of_range"
NOT_READ_HERE = "settings_not_read_on_this_system"
DO_NOT_FIT = "settings_values_do_not_fit"
WARNED, EXIT_WARNED = "warning: ", 1
LIST_ID = re.compile(r"[a-z][a-z0-9_.-]{1,63}")  # plugin_security/manifest.py _ID
RISK_OFF = (False, (), "off", "refuse")
FAMILY_ROWS = ("accept_risk.longest_hours",)  # bounds on accepted risks
REQUESTS = ("--risks", "--accept", "--refuse")
TIERS = ("model_sets", "model_tunes", "person_only")
PERSON_ONLY = "person_only"
TIER_WORDS = MappingProxyType({
    "model_sets": "The model may set this for you",
    "model_tunes": "The model tunes this as it works",
    "person_only": "Only you change this",
})
TIER_ORDER = ("model_tunes", "model_sets", "person_only")  # loosest to strictest
HARMS = ("none", "some")
DIRECTIONS = ("both", "higher_is_stricter", "lower_is_stricter")
APPLIES = ("live", "start")
META_PREFIXES = ("tiers.", "accept_risk.", "plugins.")  # require meta=True
CLASSES = ("look", "work", "reach", "risk")
FIRST_TIER = "tiers.first_tier."
PLUGIN_TIERS = "tiers.first_tier.plugins"      # the person's table of caps, one table per plugin id
PLUGIN_CLASSES = ("look", "work")              # the classes a person caps per plugin
CLASS_CEILINGS = MappingProxyType({"look": "model_tunes", "work": "model_tunes", "reach": "person_only",
                                   "risk": "person_only"})
TIER_ABOVE_CLASS = "plugin_settings_tier_above_class"


@dataclass(frozen=True)
class Together:
    """The parts may sum to at most the whole."""
    whole: str
    parts: tuple[str, ...]
    says: str

    @property
    def names(self) -> tuple[str, ...]:
        return (self.whole, *self.parts)

    def holds(self, values) -> bool:
        return sum(values[name] for name in self.parts) <= values[self.whole]


@dataclass(frozen=True)
class Setting:
    """One dotted row. Risk rows describe the risk and name the policy key that locks them off."""
    name: str
    type: type
    default: object
    says: str
    floor: int | float | None = None
    ceiling: int | float | None = None
    choices: tuple | None = None
    risk: str | None = None
    policy_key: str | None = None
    tier: str = PERSON_ONLY
    tier_ceiling: str | None = None  # loosest permitted tier
    band: tuple | None = None
    harm: str = "some"
    noticeable: bool = False
    direction: str = "both"
    never_model: bool = False
    applies: str = "start"
    meta: bool = False

    def __post_init__(self) -> None:
        for name in ("choices", "band", "default"):
            value = getattr(self, name)
            if type(value) is list:
                object.__setattr__(self, name, tuple(value))
        if self.tier_ceiling is None:
            object.__setattr__(self, "tier_ceiling", self.tier)


class DeclarationRefused(ValueError):
    """A table of rows that breaks the rule no tier breaks: a model's move never widens what a model may move."""


def strictest(*tiers: str) -> str:
    for tier in tiers:
        if type(tier) is not str:
            raise ValueError("invalid tier")
    return max(tiers, key=TIER_ORDER.index)


def _number(value) -> bool:
    return type(value) is int or (type(value) is float and math.isfinite(value))

def _valid_bounds(row: Setting) -> bool:
    return (row.floor is None or _number(row.floor)) and (row.ceiling is None or _number(row.ceiling))


def _band_faults(row: Setting, who: str) -> list[str]:
    """What keeps ``row`` from being tuned by a model, in words that name what to give it."""
    faults = []
    closed = row.type is bool or row.choices is not None
    if not closed and not ((row.type is int or row.type is float) and _number(row.floor) and _number(row.ceiling)):
        faults.append(f"{who} is tuned by a model but has no closed choices and no floor and ceiling; bound it "
                      "or make it person_only")
    elif row.band is None:
        faults.append(f"{who} is tuned by a model but has no band; give it band=(floor, ceiling) inside its range, "
                      "or the choices a model may pick")
    elif closed:
        allowed = (True, False) if row.type is bool else row.choices
        if not (type(row.band) is tuple and row.band and all(type(v) is row.type and v in allowed for v in row.band)):
            faults.append(f"{who} has a band that is not a list of its own choices; name only choices it has")
    elif not (type(row.band) is tuple and len(row.band) == 2 and all(_number(v) for v in row.band)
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
    """Report declaration faults and their remedies in row order."""
    faults = []
    for row in rows:
        who = f"the row {row.name!r}"
        tier, ceiling = getattr(row, "tier", PERSON_ONLY), getattr(row, "tier_ceiling", None)
        ceiling = tier if ceiling is None else ceiling
        if type(row.name) is not str or not _valid_bounds(row):
            faults.append(f"{who} needs a plain name and finite bounds")
            continue
        if type(tier) is not str or type(ceiling) is not str or tier not in TIERS or ceiling not in TIERS:
            faults.append(f"{who} has the tier {tier!r} and the ceiling {ceiling!r}; give each one of "
                          + ", ".join(TIERS))
            continue
        if TIER_ORDER.index(ceiling) > TIER_ORDER.index(tier):
            faults.append(f"{who} has the ceiling {ceiling!r} below its tier {tier!r}; a ceiling is the loosest tier "
                          "the person may raise it to, never stricter than its tier")
        for field, value, allowed in (("harm", row.harm, HARMS), ("direction", row.direction, DIRECTIONS),
                                      ("applies", row.applies, APPLIES)):
            if type(value) is not str or value not in allowed:
                faults.append(f"{who} has {field}={value!r}; give one of " + ", ".join(allowed))
        meta = getattr(row, "meta", False)
        for field, value in (("noticeable", row.noticeable), ("never_model", row.never_model), ("meta", meta)):
            if type(value) is not bool:
                faults.append(f"{who} has {field}={value!r}; give true or false")
        mine = []  # why a row is the person's alone, whatever its declaration says
        if row.risk is not None:
            mine.append("it lets a risk happen")
            if row.never_model is not True:
                faults.append(f"{who} lets a risk happen and is not marked never_model; give it never_model=True")
        if meta is True:
            mine.append("it is declared meta, so it decides who moves what")
        elif (prefix := next((p for p in META_PREFIXES if row.name.startswith(p)), None)) is not None:
            faults.append(f"{who} is the person's alone: its name begins {prefix!r}, so it decides who moves what, "
                          "but it is not declared meta; give it meta=True with tier and tier_ceiling 'person_only'")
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
    """Refuse a plugin setting above its class ceiling."""
    code = TIER_ABOVE_CLASS


def _refuse_a_wrong_table(rows) -> None:
    faults = tier_faults(rows)
    if faults:
        raise DeclarationRefused("the table of settings breaks the rule that a model never widens what a model may "
                                 "move, so the core does not start: " + "; ".join(faults))


# Append-only. Defaults must be safe when the entire file is refused.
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
    Setting("posture.profile", str, "casual",
            "Suggested customer posture preset (casual, power or enterprise); suggests defaults only and never hides "
            "or locks a setting.", choices=("casual", "power", "enterprise"), tier=PERSON_ONLY),
)
DECLARED = MappingProxyType({row.name: row for row in SETTINGS})
_refuse_a_wrong_table(SETTINGS)


def _naming_declared_rows(rules: tuple[Together, ...], declared) -> tuple[Together, ...]:
    """Stop import if any rule names an undeclared row."""
    for rule in rules:
        missing = [name for name in rule.names if name not in declared]
        if missing:
            raise ValueError(f"settings.TOGETHER: the rule {rule.says!r} names {', '.join(missing)}, which no row of "
                             "settings.SETTINGS declares; declare that row or name a declared one")
    return tuple(rules)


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
    """Immutable snapshot. Risk rows stay off and only set_in_file exposes requests for display."""
    path: str | None
    values: MappingProxyType
    notes: tuple[Note, ...]
    plugin_tiers: MappingProxyType = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        in_force, in_file = dict(self.values), {}
        caps = {k: MappingProxyType(dict(v)) for k, v in self.plugin_tiers.items()}
        object.__setattr__(self, "plugin_tiers", MappingProxyType(caps))
        object.__setattr__(self, "notes", tuple(self.notes))
        for name, found in in_force.items():
            row = DECLARED.get(name)
            if row is not None and row.risk is not None:
                if found.source != SOURCE_DEFAULT:
                    in_file[name] = found
                in_force[name] = Value(name, row.default, row.default, SOURCE_DEFAULT)
        object.__setattr__(self, "values", MappingProxyType(in_force))
        # Not a field: it is in no repr, no comparison and no field list; only set_in_file reads it.
        object.__setattr__(self, "_set_in_file", MappingProxyType(in_file).get)

    def __getitem__(self, name: str) -> object:
        return self.values[name].value

    def set_in_file(self, name: str) -> Value | None:
        return self._set_in_file(name)


def settings_path(environ) -> Path | None:
    """Use an absolute XDG_CONFIG_HOME, falling back to HOME/.config."""
    if type(environ) is not dict and type(environ) is not MappingProxyType and environ is not os.environ:
        return None
    for key, suffix in (("XDG_CONFIG_HOME", ()), ("HOME", (".config",))):
        base = environ.get(key, "")
        if type(base) is not str or not base.isprintable() or (".." in base and ".." in Path(base).parts):
            return None
        if os.path.isabs(base):
            return Path(base, *suffix, *SETTINGS_FILE)
    return None


def _reparse(info):
    return getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT

def owner_only_file(info: os.stat_result) -> bool:
    """A regular file owned by this user, writable by no group or other."""
    uid = getattr(os, "geteuid", lambda: None)()
    return (type(uid) is int and 0 <= uid < 0xffffffff and type(info.st_uid) is int and info.st_uid == uid
            and stat.S_ISREG(info.st_mode) and not _reparse(info) and not info.st_mode & 0o022)


def _file_info(path):
    """Expand only root-owned ancestor links. Leave the final entry unfollowed."""
    if not path.is_absolute() or ".." in path.parts or "\0" in str(path):
        raise ValueError("invalid settings path")
    if not hasattr(os, "O_DIRECTORY"):
        return os.lstat(path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    pending = list(reversed(path.parts[1:-1]))
    uid, hops = os.geteuid(), 0
    fd = os.open(path.anchor, flags)
    try:
        while True:
            info = os.fstat(fd)
            sticky = bool(pending) and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            if _reparse(info) or info.st_uid not in (0, uid) or (info.st_mode & 0o022 and not sticky):
                raise PermissionError("unsafe settings directory")
            if not pending:
                return os.stat(path.name, dir_fd=fd, follow_symlinks=False)
            part = pending.pop()
            entry = os.lstat(part, dir_fd=fd)
            if stat.S_ISLNK(entry.st_mode):
                hops += 1
                if entry.st_uid != 0 or info.st_mode & 0o022 or hops > 40:
                    raise PermissionError("unsafe settings link")
                # An absolute target starts with '/', which reopens the root below.
                pending.extend(reversed(Path(os.readlink(part, dir_fd=fd)).parts))
                continue
            parent, fd = fd, os.open(part, flags, dir_fd=fd)
            os.close(parent)
    finally:
        os.close(fd)


def _shown(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        try:
            text = repr(value)
        except ValueError:  # a whole number past the interpreter's digit limit cannot be printed
            text = "a whole number too long to show"
    elif isinstance(value, str):
        text = repr(value)
    elif isinstance(value, tuple):  # a LIST row's value in force; a list found in the file stays 'a list'
        text = "[" + ", ".join(map(repr, value)) + "]"
    else:
        text = f"a {type(value).__name__}"
    return text if len(text) <= 80 else text[:77] + "..."


def _allowed(row: Setting) -> str:
    if row.type is bool:
        return "true or false"
    if row.choices is not None:
        return "one of " + ", ".join(map(_shown, row.choices))
    if row.type is tuple:
        return ("a list of ids, each once, each a lower-case letter and then 1 to 63 lower-case letters, digits, "
                "'.', '_' or '-'")
    kind = {int: "a whole number", float: "a number", str: "a text"}[row.type]
    if row.floor is not None and row.ceiling is not None:
        return f"{kind} from {_shown(row.floor)} to {_shown(row.ceiling)}"
    return kind


_MIN_INT_VALUE, _MAX_INT_VALUE = -(1 << 63), (1 << 63) - 1


def _fits(row: Setting, value: object) -> bool:
    if row.type is bool:
        return type(value) is bool
    if row.type is str:
        return type(value) is str and (row.choices is None or value in row.choices)
    if row.type is tuple:
        return (type(value) is list and all(type(item) is str and LIST_ID.fullmatch(item) for item in value)
                and len(set(value)) == len(value))
    if not _number(value) or (row.type is not float and (row.type is not int or type(value) is not int)):
        return False
    if (type(value) is int and not _MIN_INT_VALUE <= value <= _MAX_INT_VALUE) or not _valid_bounds(row):
        return False
    return not ((row.floor is not None and value < row.floor) or (row.ceiling is not None and value > row.ceiling))


def _table_names():
    return frozenset(n[:i] for n in DECLARED for i, c in enumerate(n) if c == ".")


_QUOTED = object()  # never join a quoted dot into a setting name
_REGISTRY, _TABLES = DECLARED, _table_names()


def _flatten(table: dict, prefix: str = ""):
    yield from _walk(table, prefix, _TABLES if DECLARED is _REGISTRY else _table_names())

def _walk(table, prefix, tables):
    for key, value in table.items():
        name = prefix + key
        if "." in key:
            yield name, _QUOTED
        elif isinstance(value, dict) and name not in DECLARED and name in tables:
            yield from _walk(value, name + ".", tables)
        else:
            yield name, value


def _finite_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    return value


def _read(path: Path) -> tuple[dict | None, str | None]:
    try:
        info = os.lstat(path) if path.name == str(path) and path.name != ".." else _file_info(path)
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError) as exc:
        return None, f"cannot be opened ({type(exc).__name__})"
    if not owner_only_file(info):
        if not stat.S_ISREG(info.st_mode):
            fault = "it is a link or another kind of file; put a regular file there"
        elif info.st_uid != os.geteuid():
            fault = "it is owned by another user; put a file of your own there"
        else:
            fault = f"its mode is {stat.S_IMODE(info.st_mode):04o}; run chmod 600 on it"
        return None, f"must be a regular file (not a link) owned by this user and not group or other writable: {fault}"
    if info.st_nlink != 1:
        return None, "must not have multiple hard links; put an unlinked regular file there"
    if not path.is_absolute():
        return None, "cannot be opened (expected an absolute path)"
    try:
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        return None, f"cannot be opened ({type(exc).__name__})"
    try:
        opened = os.fstat(fd)
        if ((opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)
                or not owner_only_file(opened) or opened.st_nlink != 1):
            return None, "changed while it was opened"
        # Size is a hint. A growing file must still be checked against the same limit.
        limit = MAX_BYTES + 1
        size = min(limit, max(0, getattr(opened, "st_size", MAX_BYTES)) + 1)
        with os.fdopen(fd, "rb", buffering=4096, closefd=False) as fh:
            data = fh.read(size)
            if len(data) == size < limit:
                data += fh.read(limit - size)
    except OSError as exc:
        return None, f"cannot be read ({type(exc).__name__})"
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        return None, f"is larger than {MAX_BYTES} bytes"
    try:
        doc = tomllib.loads(data.decode("utf-8"), parse_float=_finite_float)
    except UnicodeDecodeError as exc:
        return None, f"is not UTF-8 (at byte {exc.start}); save it as UTF-8"
    except tomllib.TOMLDecodeError as exc:
        return None, f"is not TOML: {exc}; correct the file there"
    except (ValueError, RecursionError) as exc:
        return None, f"holds a value or a nesting the TOML reader cannot take ({exc}); shorten it"
    if "version" not in doc:
        return None, f"has no version line; add `version = {FILE_VERSION}` at its top"
    if type(doc["version"]) is not int or doc["version"] != FILE_VERSION:  # true and 1.0 are not 1
        return None, f"version must be {FILE_VERSION}, found {_shown(doc['version'])}; write `version = {FILE_VERSION}`"
    return doc, None


def _bounded(row: Setting, table: dict):
    """Return the risk value and optional UTC expiry, or (None, _QUOTED) for an invalid table."""
    if (type(table) is not dict or "value" not in table or not table.keys() <= {"value", "until"}
            or not _fits(row, table["value"])):
        return None, _QUOTED
    until = table.get("until")
    if until is None:
        return table["value"], None
    if type(until) is not datetime.datetime or until.tzinfo is None or until.utcoffset() is None:
        return None, _QUOTED
    try:
        return table["value"], until.astimezone(datetime.timezone.utc)
    except (ValueError, OverflowError):
        return None, _QUOTED


def _take_plugin_tiers(doc: dict) -> tuple[dict, dict, list]:
    """Separate plugin caps from the document and validate each against its class row."""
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
        valid = {}
        for key, value in part.items():
            row = DECLARED.get(FIRST_TIER + key) if key in PLUGIN_CLASSES else None
            if row is None:
                notes.append(Note(UNKNOWN_KEY, f"{_shown(where + '.' + key)} is not a class a person caps for one "
                                               "plugin (look or work); it is skipped", warns=True))
            elif not _fits(row, value):
                notes.append(Note(OUT_OF_RANGE, f"{where}.{key}: found {_shown(value)}; allowed: {_allowed(row)}; "
                                                f"it is not in force, and {row.name} applies to this plugin"))
            else:
                valid[key] = value
        if valid:
            caps[plugin_id] = MappingProxyType(valid)
    return doc, caps, notes


def plugin_tier_lines(loaded: Loaded, installed=None) -> list[str]:
    """Show caps, marking those for absent plugins unused when installed ids are known."""
    out = []
    for plugin_id, caps in loaded.plugin_tiers.items():
        for key, value in caps.items():
            line = f'{PLUGIN_TIERS}."{plugin_id}".{key} = {_shown(value)} (source: {SOURCE_FILE})'
            if installed is not None and plugin_id not in installed:
                line += "; unused: no plugin of this id is installed, so it changes nothing"
            out.append(line)
    return out


def _class_ceiling(cls: str, bounded: bool, harm: str) -> str:
    return PERSON_ONLY if cls == "work" and not (bounded is True and harm == "none") else CLASS_CEILINGS[cls]


def tier_in_force(plugin_id: str, cls: str, loaded: Loaded, *, tier: str | None = None, bounded: bool = False,
                  harm: str = "some", policy_caps=None) -> str:
    """Apply the class ceiling and personal and policy caps. A shipped default caps nothing."""
    if (type(plugin_id) is not str or type(harm) is not str or type(bounded) is not bool
            or (tier is not None and type(tier) is not str)
            or (policy_caps is not None and type(policy_caps) is not dict and type(policy_caps) is not MappingProxyType)):
        raise ValueError("invalid plugin tier declaration")
    if type(cls) is not str or cls not in CLASSES:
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
    if loaded.values[row].source == SOURCE_FILE:
        found.append(loaded[row])
    if (caps := loaded.plugin_tiers.get(plugin_id)) and (person := caps.get(cls)) is not None:
        found.append(person)
    if policy_caps and (cap := policy_caps.get(cls)) is not None:
        found.append(cap)
    return strictest(ceiling, *found)


def _defaults() -> dict:
    return {row.name: Value(row.name, row.default, row.default, SOURCE_DEFAULT) for row in SETTINGS}


def load(environ) -> Loaded:
    """Read fresh values and notes for the daemon's environment."""
    values = _defaults()
    if os.name == "nt" or not hasattr(os, "geteuid"):
        note = Note(NOT_READ_HERE, "this system has no owner check for the settings file; every default is in force")
        return Loaded(None, values, (note,))
    path = settings_path(environ)
    if path is None:
        note = Note(UNREADABLE, "no absolute XDG_CONFIG_HOME or HOME; every default is in force")
        return Loaded(None, values, (note,))
    try:
        doc, why = _read(path)
    except (OSError, ValueError, OverflowError, RecursionError) as exc:
        doc, why = None, f"cannot be read ({type(exc).__name__})"
    if why is not None:
        note = Note(UNREADABLE, f"{path} {why}; every default is in force", warns=True)
        return Loaded(str(path), values, (note,))
    doc, plugin_tiers, notes = _take_plugin_tiers(doc or {})
    known = None
    for name, found in _flatten({k: v for k, v in doc.items() if k != "version"}):
        row = DECLARED.get(name)
        if found is _QUOTED:
            notes.append(Note(UNKNOWN_KEY, f"{_shown(name)} is a quoted key that holds a dot, not a setting; it is "
                                           "skipped; write it without the quotes", warns=True))
        elif row is None:
            if known is None:
                known = sorted({*DECLARED, *(n.rsplit(".", 1)[0] for n in DECLARED)})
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
                values[name] = Value(name, tuple(value) if row.type is tuple else value, row.default, SOURCE_FILE, until)
        elif not _fits(row, found):
            notes.append(Note(OUT_OF_RANGE, f"{name}: found {_shown(found)}; allowed: {_allowed(row)}; "
                                            f"the default {_shown(row.default)} stays in force"))
        else:
            values[name] = Value(name, tuple(found) if row.type is tuple else found, row.default, SOURCE_FILE)
    for rule in TOGETHER:
        names = rule.names
        if not all(name in values for name in names) or all(values[n].source == SOURCE_DEFAULT for n in names):
            continue
        found = {n: values[n].value for n in names}
        if rule.holds(found):
            continue
        shown = ", ".join(f"{n} = {_shown(found[n])}" for n in names)
        defaults = [_shown(DECLARED[n].default) for n in names]
        notes.append(Note(DO_NOT_FIT, f"{shown} do not fit together: {rule.says}; the defaults "
                                      f"{', '.join(defaults[:-1])} and {defaults[-1]} stay in force; change the "
                                      "file so that they fit", warns=True))
        for n in names:
            values[n] = Value(n, DECLARED[n].default, DECLARED[n].default, SOURCE_DEFAULT)
    return Loaded(str(path), values, tuple(notes), plugin_tiers)


def lines(loaded: Loaded) -> list[str]:
    # A future secret row must show set or not set here and keep raw values out of notes.
    out = []
    for v in loaded.values.values():
        shown = _shown(v.value)
        default = shown if v.value is v.default else _shown(v.default)
        out.append(f"{v.name} = {shown} (default {default}; source: {v.source})")
    for note in loaded.notes:
        out.append(f"{WARNED if note.warns else ''}note {note}")
    return out


def tier_lines(loaded: Loaded) -> list[str]:
    return [f"tier: {name} {DECLARED[name].tier if name in DECLARED else PERSON_ONLY}" for name in loaded.values]


def main(argv: list[str] | None = None, environ=None, out=None, err=None) -> int:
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
    for render in (lines, tier_lines, plugin_tier_lines):
        for line in render(loaded):
            print(line, file=out)
    from recursion_core.control import accept_risk
    for line in accept_risk.start_lines(loaded, os.environ if environ is None else environ):
        print(line, file=out)
    return EXIT_WARNED if any(note.warns for note in loaded.notes) else 0


if __name__ == "__main__":
    raise SystemExit(main())
