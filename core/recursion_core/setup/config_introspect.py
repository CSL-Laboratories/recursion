"""Flat configuration: three presets a person may switch, each key its own setting, and a view an agent may read.

Every permission, approval, sandbox, budget, network and surface setting is one key of ``KEYS``: typed, shown and
set on its own. The presets ``personal``, ``power`` and ``enterprise`` are only suggested values. A preset never
hides a key, never locks one and never changes what a person may give: the same check takes a value under every
preset, and a person's own value (``user_override``) or a session flag (``session_flag``) wins over the preset's
suggestion in either direction, looser or stricter.

What may stand above a person's own value, strongest first:

* ``hard_invariant``: the few keys the core never lets go (Stop always passes the approval queue; the core sends no
  telemetry). A value given for one is kept and shown as shadowed, never in force.
* ``policy_lock``: an organization's policy holds a key at exactly one value.
* ``policy_floor``: an organization's policy holds a key at least as strict as one value. A person may still set it
  stricter; a looser value is shadowed and the floor's own value is in force. A floor is only taken by a key whose
  values are ordered; a key whose values are not (a deadline, a credential reference) takes a lock or nothing.

Below a person's own value: ``held_on_switch`` (a value kept when a switch of preset would loosen it and the person
did not accept that), the preset's suggestion, and the key's default.

An agent reads only ``agent_view`` (or its text, ``agent_json``): an allowlisted, read-only projection. A
credential reference is shown as ``[REDACTED_SECRET_REF]`` whether or not one is set, beside a ``configured`` flag;
no alias, shadowed value, held value or policy text reaches it. A change an agent asks for that touches a
credential reference is judged a security expansion whatever its value, so asking cannot tell an agent whether its
guess equals the alias in force.

An agent's change applies on its own (``AUTO_APPLY``) only when the session was started with the yolo flag AND a
person turned ``agent.yolo_auto_apply`` on as their own value or a session flag. Even then a change to a locked
key, below a floor, to a credential reference or to an ``agent.`` key is never applied on its own, and one such key
refuses the whole batch or sends it to a person. Anything else fails toward a person. With ``agent.proposals`` off
(a person's own value, a session flag, a policy lock or a policy floor), no change an agent asks for applies at all,
whatever the yolo flag or a person's approval says.

Nothing here reads a file, the environment or the network, and nothing writes. Standard library only. Every value
is checked by its exact type, so a subclass of ``str``, ``int`` or ``bool`` is refused, and ``True`` is not an
integer. A message names the key, never the value given.
"""

from __future__ import annotations

import json
import re
import threading
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

__all__ = (
    "AGENT_FIELDS", "AUTO_APPLY", "DEFAULT", "FORBIDDEN_LOCKED", "HARD", "HELD", "HUMAN_REQUIRED", "KEYS",
    "NO_POLICY", "POLICY_FLOOR", "POLICY_LOCK", "PRESET", "PRESETS", "REDACTED", "SAFE_TUNING",
    "SECURITY_EXPANSION", "SESSION", "USER", "Cell", "ConfigError", "ConfigSession", "Effective", "Key", "Policy",
    "agent_json", "agent_view", "check", "classify", "decide", "effective_config", "explain_for_operator",
    "is_looser", "load_layer_text", "load_policy", "preset_differences", "valid_timestamp",
)

REDACTED = "[REDACTED_SECRET_REF]"

# How a key's values order, loosest to strictest.
ORDERED = "ordered_choices"      # the choices are listed loosest first
HIGHER = "higher_is_stricter"
LOWER = "lower_is_stricter"
NEUTRAL = "neutral"              # no value is stricter than another

# The layers, strongest first.
HARD = "hard_invariant"
POLICY_LOCK = "policy_lock"
POLICY_FLOOR = "policy_floor"
SESSION = "session_flag"
USER = "user_override"
HELD = "held_on_switch"
PRESET = "preset"
DEFAULT = "default"

# What a change an agent asks for is, and what may happen with it.
SAFE_TUNING = "SAFE_TUNING"
SECURITY_EXPANSION = "SECURITY_EXPANSION"
FORBIDDEN_LOCKED = "FORBIDDEN_LOCKED"
AUTO_APPLY = "AUTO_APPLY"
HUMAN_REQUIRED = "HUMAN_REQUIRED"

INTROSPECTION = "agent.introspection"
PROPOSALS = "agent.proposals"
YOLO = "agent.yolo_auto_apply"
MAX_LAYER_CHARS = 32 * 1024  # a layer that names every key is under 3 KiB; tomllib's work grows faster than its text
NEVER_AUTO_DOMAINS = ("agent",)  # an agent never loosens or tightens its own leash on its own

# RFC 3339 date-time: upper-case T and Z, ASCII digits only, years 0001 to 9999, no hour 24, no leap second.
# A leap year ends in a nonzero multiple of 4, or is a century whose first two digits are a nonzero multiple of 4.
_LEAP_TWO = r"(?:0[48]|[2468][048]|[13579][26])"
_LEAP_YEAR = rf"(?:[0-9]{{2}}{_LEAP_TWO}|{_LEAP_TWO}00)"
_COMMON_DATE = (r"(?!0000)[0-9]{4}-(?:(?:0[13578]|1[02])-(?:0[1-9]|[12][0-9]|3[01])"
                r"|(?:0[469]|11)-(?:0[1-9]|[12][0-9]|30)|02-(?:0[1-9]|1[0-9]|2[0-8]))")
_HOUR = r"(?:[01][0-9]|2[0-3])"
_TIMESTAMP = re.compile(rf"(?:{_COMMON_DATE}|{_LEAP_YEAR}-02-29)T{_HOUR}:[0-5][0-9]:[0-5][0-9](?:\.[0-9]{{1,9}})?"
                        rf"(?:Z|[+-]{_HOUR}:[0-5][0-9])")
# A credential reference: empty (none set) or a vault alias. Never a path, an address or a key.
_SECRET_REF = re.compile(r"(?:vault:[A-Za-z0-9_-]{1,64})?")
_MODE = ("allow", "ask", "deny")


class ConfigError(ValueError):
    """A key, value, layer, preset or policy that is refused. The message names the key, never the value."""


def valid_timestamp(value: object) -> bool:
    """Whether ``value`` is an exact ``str`` holding one RFC 3339 date-time and nothing after it."""
    if type(value) is not str:
        return False
    return _TIMESTAMP.fullmatch(value) is not None


@dataclass(frozen=True, slots=True)
class Key:
    """One setting: its dotted name, exact type, default, how its values order, and what it does."""

    name: str
    kind: type
    default: object
    polarity: str
    says: str
    choices: tuple = ()
    minimum: int | None = None
    maximum: int | None = None
    secret_ref: bool = False
    hard: bool = False

    @property
    def domain(self) -> str:
        return self.name.split(".", 1)[0]


def _keys() -> MappingProxyType:
    def mode(name, default, says):
        return Key(name, str, default, ORDERED, says, choices=_MODE)

    def count(name, default, low, high, polarity, says):
        return Key(name, int, default, polarity, says, minimum=low, maximum=high)

    rows = (
        Key("permissions.file_write", str, "workspace", ORDERED, "Where a run may write.",
            choices=("anywhere", "workspace", "nowhere")),
        mode("permissions.process_exec", "ask", "Whether a run may start a child process."),
        mode("permissions.credential_use", "ask", "Whether a run may use the configured credential."),
        Key("permissions.credential_ref", str, "", NEUTRAL,
            "Which vault alias the credential is; empty when none is set.", secret_ref=True),
        Key("approvals.mode", str, "on_request", ORDERED, "When a person is asked before an action.",
            choices=("never", "on_request", "always")),
        mode("approvals.remote_requests", "deny", "Requests that arrive from a paired device."),
        count("approvals.expire_s", 900, 30, 86400, LOWER, "Seconds an approval stays usable."),
        Key("approvals.stop_bypasses_queue", bool, True, HIGHER, "Stop never waits behind an approval.",
            hard=True),
        Key("sandbox.mode", str, "workspace_write", ORDERED, "What the sandbox lets a run touch.",
            choices=("off", "workspace_write", "read_only")),
        Key("sandbox.child_env", str, "allowlist", ORDERED, "What environment a child process is given.",
            choices=("inherit", "allowlist", "empty")),
        count("sandbox.max_parallel_agents", 4, 1, 256, LOWER, "Agents that may run at once."),
        count("budget.max_spend_cents_per_day", 500, 0, 10_000_000, LOWER, "Spend allowed per day, in cents."),
        count("budget.max_turns_per_run", 200, 1, 100_000, LOWER, "Turns one run may take."),
        count("budget.call_deadline_s", 60, 1, 3600, NEUTRAL, "Seconds one call may take."),
        count("budget.disk_write_mib", 512, 0, 1_048_576, LOWER, "MiB a run may write; 0 writes nothing."),
        mode("network.egress", "deny", "Outbound connections a run may open."),
        Key("network.zero_egress", bool, False, HIGHER, "No outbound connection at all."),
        Key("network.core_telemetry", bool, False, LOWER, "The core sends no telemetry.", hard=True),
        Key("surfaces.widgets", bool, True, LOWER, "Whether widgets are shown."),
        Key("surfaces.html_host", bool, False, LOWER, "Whether the HTML host is shown."),
        count("surfaces.max_active_widgets", 8, 0, 256, LOWER, "Widgets shown at once."),
        Key("surfaces.plain_mode", bool, False, HIGHER, "Only plain surfaces are drawn."),
        Key(INTROSPECTION, bool, True, LOWER, "Whether an agent may read the redacted view."),
        Key(PROPOSALS, bool, True, LOWER, "Whether an agent may ask for a change."),
        Key(YOLO, bool, False, LOWER, "Whether an agent's change may apply without a person, with the yolo flag."),
    )
    table: dict[str, Key] = {}
    for row in rows:
        if row.name in table:
            raise RuntimeError("a key is declared twice")
        table[row.name] = row
    return MappingProxyType(table)


KEYS = _keys()


def check(key: object, value: object) -> None:
    """Refuse an unknown key, a value of another exact type, outside its choices or bounds, or a bad reference."""
    if type(key) is not str or key not in KEYS:
        raise ConfigError("unknown configuration key")
    spec = KEYS[key]
    if type(value) is not spec.kind:
        raise ConfigError(f"{key}: wrong type")
    if spec.choices and value not in spec.choices:
        raise ConfigError(f"{key}: not one of its choices")
    if spec.minimum is not None and not spec.minimum <= value <= spec.maximum:
        raise ConfigError(f"{key}: outside its bounds")
    if spec.secret_ref and _SECRET_REF.fullmatch(value) is None:
        raise ConfigError(f"{key}: not a vault alias")


def is_looser(key: str, before: object, after: object) -> bool:
    """Whether moving ``key`` from ``before`` to ``after`` loosens it. Any new credential reference counts."""
    check(key, before)
    check(key, after)
    spec = KEYS[key]
    if spec.secret_ref:
        return before != after
    if spec.polarity == ORDERED:
        return spec.choices.index(after) < spec.choices.index(before)
    if spec.polarity == HIGHER:
        return after < before
    if spec.polarity == LOWER:
        return after > before
    return False


def _layer(values: object) -> MappingProxyType:
    """A checked, read-only copy of one flat layer (key to value). ``None`` is an empty layer."""
    if values is None:
        return MappingProxyType({})
    if not isinstance(values, Mapping):
        raise ConfigError("a layer is a flat mapping of key to value")
    snapshot = dict(values)
    for key, value in snapshot.items():
        check(key, value)
    return MappingProxyType(snapshot)


DEFAULTS = MappingProxyType({name: spec.default for name, spec in KEYS.items()})
HARD_VALUES = MappingProxyType({name: spec.default for name, spec in KEYS.items() if spec.hard})
# Suggestions only. A preset names no hard key and no credential reference; it never locks anything.
PRESETS = MappingProxyType({
    "personal": _layer({
        "network.egress": "ask",
        "surfaces.max_active_widgets": 6,
        "budget.call_deadline_s": 45,
    }),
    "power": _layer({
        "permissions.file_write": "anywhere",
        "permissions.process_exec": "allow",
        "approvals.remote_requests": "ask",
        "approvals.expire_s": 3600,
        "sandbox.child_env": "inherit",
        "sandbox.max_parallel_agents": 16,
        "budget.max_spend_cents_per_day": 5000,
        "budget.max_turns_per_run": 2000,
        "budget.call_deadline_s": 120,
        "budget.disk_write_mib": 4096,
        "network.egress": "allow",
        "surfaces.html_host": True,
        "surfaces.max_active_widgets": 32,
    }),
    "enterprise": _layer({
        "permissions.process_exec": "deny",
        "permissions.credential_use": "deny",
        "approvals.mode": "always",
        "approvals.expire_s": 300,
        "sandbox.mode": "read_only",
        "sandbox.child_env": "empty",
        "sandbox.max_parallel_agents": 2,
        "budget.max_spend_cents_per_day": 100,
        "budget.max_turns_per_run": 100,
        "budget.call_deadline_s": 30,
        "budget.disk_write_mib": 128,
        "network.zero_egress": True,
        "surfaces.widgets": False,
        "surfaces.max_active_widgets": 2,
        "surfaces.plain_mode": True,
    }),
})


def _preset(name: object) -> str:
    if type(name) is not str or name not in PRESETS:
        raise ConfigError("unknown preset")
    return name


@dataclass(frozen=True, slots=True)
class Policy:
    """An organization's policy: when it was issued, the keys it locks, and the keys it floors."""

    issued_at: str | None
    lock: Mapping
    floor: Mapping


NO_POLICY = Policy(None, MappingProxyType({}), MappingProxyType({}))
_POLICY_FIELDS = frozenset({"issued_at", "lock", "floor"})


def load_policy(document: object) -> Policy:
    """Check a policy: ``issued_at`` (RFC 3339, required), ``lock`` (key to its one value) and ``floor`` (key to
    the least strict value allowed). A hard invariant is never managed; a key is locked or floored, not both."""
    if not isinstance(document, Mapping):
        raise ConfigError("a policy is a mapping")
    snapshot = dict(document)
    if any(type(name) is not str for name in snapshot) or not set(snapshot) <= _POLICY_FIELDS:
        raise ConfigError("a policy holds issued_at, lock and floor, nothing else")
    if not valid_timestamp(snapshot.get("issued_at")):
        raise ConfigError("policy issued_at is not an RFC 3339 date-time")
    lock = _layer(snapshot.get("lock"))
    floor = _layer(snapshot.get("floor"))
    for key in (*lock, *floor):
        if KEYS[key].hard:
            raise ConfigError(f"{key}: a hard invariant is not managed by policy")
    for key in floor:
        if key in lock:
            raise ConfigError(f"{key}: locked and floored at once")
        if KEYS[key].polarity == NEUTRAL or KEYS[key].secret_ref:
            raise ConfigError(f"{key}: its values are not ordered, so it takes a lock, not a floor")
    return Policy(snapshot["issued_at"], lock, floor)


def _policy(policy: object) -> Policy:
    if policy is None or policy is NO_POLICY:
        return NO_POLICY
    if isinstance(policy, Policy):
        policy = {"issued_at": policy.issued_at, "lock": policy.lock, "floor": policy.floor}
    return load_policy(policy)


@dataclass(frozen=True, slots=True)
class Cell:
    """One key as it stands: the value in force, the layer it came from, what locks or floors it, the values
    given below it (strongest first), what the active preset suggests, and the preset a held value came from."""

    value: object
    source: str
    locked_by: str | None
    floor: object
    shadowed: tuple
    suggested: object
    held_from: str | None


@dataclass(frozen=True, slots=True)
class Effective:
    """Every key as it stands under one preset at one revision. Read-only."""

    preset: str
    revision: int
    policy_issued_at: str | None
    cells: Mapping

    def value(self, key: str) -> object:
        if type(key) is not str:
            raise ConfigError("unknown configuration key")
        return self.cells[key].value


def _compute(preset: str, policy: Policy, user: Mapping, session: Mapping, held: Mapping,
             revision: int) -> Effective:
    suggestions = PRESETS[preset]
    held_values = {key: pair[0] for key, pair in held.items()}
    layers = (
        (HARD, HARD_VALUES),
        (POLICY_LOCK, policy.lock),
        (SESSION, session),
        (USER, user),
        (HELD, held_values),
        (PRESET, suggestions),
        (DEFAULT, DEFAULTS),
    )
    cells = {}
    for key in KEYS:
        given = [(name, layer[key]) for name, layer in layers if key in layer]
        (source, value), rest = given[0], given[1:]
        locked_by = source if source in (HARD, POLICY_LOCK) else None
        floor = None if locked_by else policy.floor.get(key)
        if floor is not None and is_looser(key, floor, value):
            source, value, rest = POLICY_FLOOR, floor, given
        held_from = held[key][1] if source == HELD else None
        cells[key] = Cell(value, source, locked_by, floor, tuple(rest), suggestions.get(key, DEFAULTS[key]),
                          held_from)
    return Effective(preset, revision, policy.issued_at, MappingProxyType(cells))


def effective_config(preset: str = "personal", *, policy: object = None, user: object = None,
                     session: object = None) -> Effective:
    """Every key under ``preset`` with ``policy``, a person's own values and session flags. Pure: no state."""
    return _compute(_preset(preset), _policy(policy), _layer(user), _layer(session), {}, 0)


def preset_differences(before: str, after: str) -> tuple:
    """(key, value before, value after, whether it loosens) for each key the two presets suggest differently."""
    a, b = effective_config(before), effective_config(after)
    return tuple((key, a.value(key), b.value(key), is_looser(key, a.value(key), b.value(key)))
                 for key in KEYS if a.value(key) != b.value(key))


AGENT_FIELDS = ("can_propose", "choices", "configured", "domain", "editable", "floor", "kind", "locked_by",
                "maximum", "minimum", "polarity", "secret_ref", "source", "value")
_KIND_NAMES = {bool: "boolean", int: "integer", str: "string"}


def agent_view(effective: Effective) -> MappingProxyType:
    """The only view an agent may read: allowlisted fields per key, read-only all the way down. A credential
    reference is ``REDACTED`` whether set or not; ``configured`` says whether one is set."""
    if type(effective) is not Effective:
        raise TypeError("an agent view is made from an Effective")
    if effective.value(INTROSPECTION) is not True:
        raise PermissionError("INTROSPECTION_DISABLED")
    proposals = effective.value(PROPOSALS) is True
    view = {}
    for key, spec in KEYS.items():
        cell = effective.cells[key]
        if spec.secret_ref:
            shown, configured = REDACTED, cell.value != ""
        else:
            shown, configured = cell.value, True
        view[key] = MappingProxyType({
            "can_propose": proposals and cell.locked_by is None,
            "choices": spec.choices,
            "configured": configured,
            "domain": spec.domain,
            "editable": cell.locked_by is None,
            "floor": None if spec.secret_ref else cell.floor,
            "kind": _KIND_NAMES[spec.kind],
            "locked_by": cell.locked_by,
            "maximum": spec.maximum,
            "minimum": spec.minimum,
            "polarity": spec.polarity,
            "secret_ref": spec.secret_ref,
            "source": cell.source,
            "value": shown,
        })
    return MappingProxyType(view)


def _canonical(document: object) -> str:
    return json.dumps(document, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n"


def agent_json(effective: Effective) -> str:
    """``agent_view`` as canonical ASCII JSON, one line."""
    return _canonical({key: dict(row) for key, row in agent_view(effective).items()})


def explain_for_operator(effective: Effective) -> str:
    """Every key with every layer given for it, aliases included. For the person at the host; never an agent."""
    if type(effective) is not Effective:
        raise TypeError("an operator view is made from an Effective")
    rows = {}
    for key, cell in effective.cells.items():
        rows[key] = {"value": cell.value, "source": cell.source, "locked_by": cell.locked_by, "floor": cell.floor,
                     "shadowed": [list(pair) for pair in cell.shadowed], "suggested": cell.suggested,
                     "held_from": cell.held_from}
    return _canonical({"preset": effective.preset, "revision": effective.revision,
                       "policy_issued_at": effective.policy_issued_at, "keys": rows})


def _changes(changes: object) -> MappingProxyType:
    asked = _layer(changes)
    if not asked:
        raise ConfigError("a change names at least one key")
    return asked


def _risk(effective: Effective, asked: Mapping) -> str:
    risk = SAFE_TUNING
    for key, value in asked.items():
        cell = effective.cells[key]
        if cell.locked_by is not None or (cell.floor is not None and is_looser(key, cell.floor, value)):
            return FORBIDDEN_LOCKED
        if KEYS[key].secret_ref or is_looser(key, cell.value, value):
            risk = SECURITY_EXPANSION
    return risk


def _classify(effective: Effective, asked: Mapping) -> str:
    if effective.value(PROPOSALS) is not True:
        return FORBIDDEN_LOCKED
    return _risk(effective, asked)


def classify(effective: Effective, changes: object) -> str:
    """``FORBIDDEN_LOCKED`` when agent proposals are off or any key is locked or would go below its floor, else
    ``SECURITY_EXPANSION`` when any key loosens or is a credential reference (equal or not), else ``SAFE_TUNING``."""
    if type(effective) is not Effective:
        raise TypeError("a change is judged against an Effective")
    return _classify(effective, _changes(changes))


def _decide(effective: Effective, asked: Mapping, yolo: object) -> str:
    # Checked here on its own, not only through ``_classify``: with proposals off nothing applies, yolo or not.
    if effective.value(PROPOSALS) is not True:
        return FORBIDDEN_LOCKED
    if _risk(effective, asked) == FORBIDDEN_LOCKED:
        return FORBIDDEN_LOCKED
    if yolo is not True:
        return HUMAN_REQUIRED
    switch = effective.cells[YOLO]
    if switch.value is not True or switch.source not in (USER, SESSION):
        return HUMAN_REQUIRED
    for key in asked:
        if KEYS[key].secret_ref or KEYS[key].domain in NEVER_AUTO_DOMAINS:
            return HUMAN_REQUIRED
    return AUTO_APPLY


def decide(effective: Effective, changes: object, *, yolo: object = False) -> str:
    """What may happen with a change an agent asks for: ``FORBIDDEN_LOCKED``, ``HUMAN_REQUIRED`` or
    ``AUTO_APPLY``. Only ``yolo is True`` counts as the flag. With agent proposals off it is always
    ``FORBIDDEN_LOCKED``."""
    if type(effective) is not Effective:
        raise TypeError("a change is judged against an Effective")
    return _decide(effective, _changes(changes), yolo)


def _no_duplicates(pairs: list) -> dict:
    seen: dict = {}
    for key, value in pairs:
        if key in seen:
            raise ConfigError("a key is given twice")
        seen[key] = value
    return seen


def _no_constant(_name: str) -> None:
    raise ConfigError("NaN and Infinity are not values")


# A flat layer has no bare dots: keys are quoted and no setting takes a float.
# Skip comments and quoted text before looking for dotted keys. Even a layer
# below MAX_LAYER_CHARS can otherwise cause quadratic work in tomllib.
_TOML_TOKEN = re.compile(r"""#[^\n]*+|"(?:[^"\\]|\\.)*+"|'[^']*+'|(\.)""", re.DOTALL)


def load_layer_text(text: object, form: object) -> MappingProxyType:
    """One flat layer from JSON or TOML text. TOML keys are quoted dotted names; a table is never flattened."""
    if type(text) is not str or type(form) is not str or form not in ("json", "toml"):
        raise ConfigError("a layer is JSON or TOML text")
    if len(text) > MAX_LAYER_CHARS:
        raise ConfigError("a layer is at most 32768 characters")
    try:
        if form == "toml":
            if any(match[1] for match in _TOML_TOKEN.finditer(text)):
                raise ConfigError("not a readable flat layer")
            data = tomllib.loads(text)
        else:
            data = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except ConfigError:
        raise
    except (ValueError, RecursionError):
        raise ConfigError("not a readable flat layer") from None
    if type(data) is not dict:
        raise ConfigError("a layer is a flat mapping of key to value")
    return _layer(data)


def _accepted(accept: object) -> frozenset:
    if isinstance(accept, (str, bytes)) or not isinstance(accept, (tuple, list, set, frozenset)):
        raise ConfigError("accept is a collection of keys")
    keys = tuple(accept)
    for key in keys:
        if type(key) is not str or key not in KEYS:
            raise ConfigError("unknown configuration key")
    return frozenset(keys)


class ConfigSession:
    """One live session: a preset, a policy, a person's own values and session flags. Every change takes the
    session's lock and publishes a new read-only ``Effective`` with the next revision.

    The layers and the ``Effective`` made from them are one tuple, stored in one step after it is computed: a change
    interrupted before that leaves neither, so no later change can publish a value that was never accepted."""

    def __init__(self, preset: str = "personal", *, policy: object = None, user: object = None,
                 session: object = None) -> None:
        self._lock = threading.Lock()
        self._policy = _policy(policy)
        layers = {"user": _layer(user), "session": _layer(session), "held": MappingProxyType({}),
                  "preset": _preset(preset)}
        self._now = (layers, _compute(policy=self._policy, revision=0, **layers))

    def _advance(self, **changed: object) -> Effective:
        """Publish the layers with ``changed`` ones put in place of theirs, at the next revision. Lock held."""
        layers = {**self._now[0], **changed}
        state = _compute(policy=self._policy, revision=self._now[1].revision + 1, **layers)
        self._now = (layers, state)
        return state

    @staticmethod
    def _layer_name(layer: object) -> str:
        if type(layer) is str and layer == USER:
            return "user"
        if type(layer) is str and layer == SESSION:
            return "session"
        raise ConfigError("a person sets user_override or session_flag")

    def snapshot(self) -> Effective:
        with self._lock:
            return self._now[1]

    def set(self, key: str, value: object, *, layer: str = USER) -> Effective:
        """A person's own value or a session flag for one key, under any preset, looser or stricter."""
        check(key, value)
        name = self._layer_name(layer)
        with self._lock:
            return self._advance(**{name: MappingProxyType({**self._now[0][name], key: value})})

    def unset(self, key: str, *, layer: str = USER) -> Effective:
        if type(key) is not str or key not in KEYS:
            raise ConfigError("unknown configuration key")
        name = self._layer_name(layer)
        with self._lock:
            kept = {own: value for own, value in self._now[0][name].items() if own != key}
            return self._advance(**{name: MappingProxyType(kept)})

    def _beneath_person(self, preset: str, held: Mapping) -> Effective:
        """The keys as they stand under ``preset`` and ``held`` with no person's own value and no session flag."""
        empty = MappingProxyType({})
        return _compute(preset, self._policy, empty, empty, held, self._now[1].revision)

    def _loosened(self, target: str) -> dict:
        # Compared beneath a person's own values and session flags: a value standing over a key now must not hide
        # that the switch loosens what lies under it, or taking that value away later would loosen the key unseen.
        preset, held = self._now[0]["preset"], self._now[0]["held"]
        now, then = self._beneath_person(preset, held), self._beneath_person(target, {})
        return {key: (now.value(key), then.value(key), now.cells[key].held_from or preset) for key in KEYS
                if now.cells[key].locked_by is None and is_looser(key, now.value(key), then.value(key))}

    def looser_on_switch(self, target: str) -> tuple:
        """(key, value now, value after) for each key a switch to ``target`` would loosen, judged beneath a
        person's own values and session flags (which still stand over a held value)."""
        target = _preset(target)
        with self._lock:
            loosened = self._loosened(target)
        return tuple((key, now, after) for key, (now, after, _origin) in sorted(loosened.items()))

    def switch_preset(self, target: str, *, accept: object = ()) -> Effective:
        """Switch preset. A key the switch would loosen keeps its value (held, and shown so) unless it is in
        ``accept``, which the host passes only after a person saw that key's change. A key in ``accept`` that the
        switch does not loosen refuses the switch, and nothing changes."""
        target = _preset(target)
        accepted = _accepted(accept)
        with self._lock:
            loosened = self._loosened(target)
            if not accepted <= loosened.keys():
                raise ConfigError("an accepted key is not loosened by this switch")
            held = {}
            for key, (value, _after, origin) in loosened.items():
                if key not in accepted:
                    held[key] = (value, origin)
            return self._advance(preset=target, held=MappingProxyType(held))

    def apply(self, changes: object, *, base_revision: int, yolo: object = False,
              human_approved: object = False) -> Effective:
        """Apply a change an agent asked for, as session flags, all keys or none. Refused when the session moved
        past ``base_revision``, when agent proposals are off (``PROPOSALS_DISABLED``, whatever ``yolo`` or
        ``human_approved`` says; a person changes a key with ``set``), when ``decide`` says ``FORBIDDEN_LOCKED``
        (a person cannot approve that either), or when it says ``HUMAN_REQUIRED`` and ``human_approved is not
        True``."""
        asked = _changes(changes)
        with self._lock:
            current = self._now[1]
            if type(base_revision) is not int or base_revision != current.revision:
                raise PermissionError("STALE_REVISION")
            if current.value(PROPOSALS) is not True:
                raise PermissionError("PROPOSALS_DISABLED")
            verdict = _decide(current, asked, yolo)
            if verdict == FORBIDDEN_LOCKED:
                raise PermissionError(FORBIDDEN_LOCKED)
            if verdict == HUMAN_REQUIRED and human_approved is not True:
                raise PermissionError(HUMAN_REQUIRED)
            return self._advance(session=MappingProxyType({**self._now[0]["session"], **asked}))
