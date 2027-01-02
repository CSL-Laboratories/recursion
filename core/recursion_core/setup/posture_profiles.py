"""Three customer postures, casual, power and enterprise: suggested values a person may always override.

A posture is a name over one preset of ``config_introspect`` and one effect-card policy. It suggests defaults and
nothing else: it hides no setting, locks none and never decides what a person may give. ``evaluate_posture`` shows
every setting as it stands. From strongest to weakest:

* a hard invariant (Stop always passes the approval queue; the core sends no telemetry);
* the organization's policy file: a lock holds a setting at one value, a floor holds it at least that strict;
* the person's session flag, then the person's own value, looser or stricter than the suggestion;
* the posture's suggestion, then the setting's default.

THE ORGANIZATION'S POLICY is the file ``control/accept_risk.py`` reads, honoured by that reader's own rule (the
system account owns the file and its folder, and no other account can write either). Its table ``[posture]`` holds:

    [posture]
    issued_at = "2026-12-01T00:00:00Z"     # required; quoted
    enterprise_lockdown = true             # optional: a floor at the enterprise value of each ordered setting
    [posture.lock]
    "network.egress" = "deny"
    [posture.floor]
    "approvals.mode" = "always"

A line of ``lock`` or ``floor`` stands for its own setting in place of the lockdown's floor. A policy file that
cannot be read, or whose ``[posture]`` table has anything wrong in it, FAILS CLOSED: every ordered setting is
floored at its enterprise value until the file is mended. A file the reader ignores (a link, another account's, or
any file on a system with no owner check) is not the organization's: it locks nothing and its note is kept.

EFFECT CARDS. ``effect_card_policy`` declares the signature algorithms a posture suggests for approval cards and
whether the key must be hardware-backed, under the names ``effect_cards.algorithms`` and
``effect_cards.hardware_backed_required``, which every layer above takes. It is a declaration: the card verifier
(``approvals/effect_card.py``) does not read it in this build, and accepts no ``p256`` key yet.

An agent is shown only ``agent_posture_json``: no credential reference, shadowed value, path or policy text.
Standard library only. Only ``read_org_policy`` and ``configured_posture`` read a file; nothing here writes.
"""

from __future__ import annotations

import json
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import NamedTuple

from recursion_core import settings
from recursion_core.control import accept_risk
from recursion_core.setup import adapter_posture
from recursion_core.setup import config_introspect as ci

__all__ = (
    "ALGORITHMS", "CONFIG_PRESETS", "EFFECT_CARD_POLICIES", "IGNORED", "NO_POLICY", "POSTURES", "POSTURE_ALIASES",
    "UNREADABLE", "VERIFIED", "EffectCardPolicy", "Evaluation", "OrgPolicy", "PostureChange", "agent_posture_json",
    "check_adapter_posture_compliance", "configured_posture", "diff_document", "diff_json", "diff_postures",
    "evaluate_posture", "operator_posture_json", "org_policy", "read_org_policy", "resolve_posture_name",
)

SETTING = "posture.profile"
POSTURES = ("casual", "power", "enterprise")
POSTURE_ALIASES = MappingProxyType({
    "casual": "casual", "personal": "casual",
    "power": "power", "power-builder": "power",
    "enterprise": "enterprise", "enterprise-airgap": "enterprise",
})
CONFIG_PRESETS = MappingProxyType({"casual": "personal", "power": "power", "enterprise": "enterprise"})

# What was found where the organization's policy stands.
NO_POLICY = "none"
IGNORED = "ignored"          # a file is there, but it is not shown to be the organization's
VERIFIED = "verified"
UNREADABLE = "unreadable"    # it cannot be read or is wrong: the enterprise floor holds

ALGORITHMS = ("ed25519", "p256", "ml-dsa-65")
_CARD_ALGORITHMS = "effect_cards.algorithms"
_CARD_HARDWARE = "effect_cards.hardware_backed_required"
_CARD_PREFIX = "effect_cards."
_NO_TIME = "0001-01-01T00:00:00Z"  # stands in where a policy gives no time; never shown
_ORG_FIELDS = frozenset({"issued_at", "enterprise_lockdown", "lock", "floor"})
_EMPTY: Mapping = MappingProxyType({})


def resolve_posture_name(name: object) -> str:
    """The posture an edition's name stands for. Refuses any other name."""
    if type(name) is not str or name not in POSTURE_ALIASES:
        raise ci.ConfigError("unknown posture")
    return POSTURE_ALIASES[name]


@dataclass(frozen=True)
class EffectCardPolicy:
    """What an approval card may be signed with, and the layer each part came from."""

    algorithms: tuple
    hardware_backed_required: bool
    algorithms_source: str = ci.PRESET
    hardware_source: str = ci.PRESET


EFFECT_CARD_POLICIES = MappingProxyType({
    "casual": EffectCardPolicy(ALGORITHMS, False),
    "power": EffectCardPolicy(ALGORITHMS, False),
    "enterprise": EffectCardPolicy(("p256", "ml-dsa-65"), True),
})


def _card_values(policy: EffectCardPolicy) -> dict:
    return {_CARD_ALGORITHMS: policy.algorithms, _CARD_HARDWARE: policy.hardware_backed_required}


def _card_value(key: str, value: object) -> object:
    """``value`` as it is kept, or ``ConfigError``. Algorithms are kept in the order of ``ALGORITHMS``."""
    if key == _CARD_HARDWARE:
        if type(value) is not bool:
            raise ci.ConfigError(f"{key}: wrong type")
        return value
    if key != _CARD_ALGORITHMS:
        raise ci.ConfigError("unknown configuration key")
    if type(value) not in (list, tuple) or any(type(name) is not str for name in value):
        raise ci.ConfigError(f"{key}: wrong type")
    if not value or len(set(value)) != len(value) or not set(value) <= set(ALGORITHMS):
        raise ci.ConfigError(f"{key}: not one or more of its choices, each once")
    return tuple(name for name in ALGORITHMS if name in value)


def _card_looser(key: str, before: object, after: object) -> bool:
    """Whether ``after`` accepts a card that ``before`` does not."""
    return before and not after if key == _CARD_HARDWARE else not set(after) <= set(before)


def _split(values: object) -> tuple:
    """(settings, effect-card values) of one flat layer. The settings are checked by ``config_introspect``."""
    if values is None:
        return _EMPTY, _EMPTY
    if not isinstance(values, Mapping):
        raise ci.ConfigError("a layer is a flat mapping of key to value")
    config, cards = {}, {}
    for key, value in dict(values).items():
        if type(key) is str and key.startswith(_CARD_PREFIX):
            cards[key] = _card_value(key, value)
        else:
            config[key] = value
    return config, MappingProxyType(cards)


_ENTERPRISE = ci.effective_config(CONFIG_PRESETS["enterprise"])
# The enterprise value of every setting whose values have a stricter side. A deadline and a credential reference
# have none, so they stay the person's own under lockdown.
LOCKDOWN_FLOOR = MappingProxyType({key: _ENTERPRISE.value(key) for key, spec in ci.KEYS.items()
                                   if not spec.hard and not spec.secret_ref and spec.polarity != ci.NEUTRAL})
CARD_LOCKDOWN_FLOOR = MappingProxyType(_card_values(EFFECT_CARD_POLICIES["enterprise"]))


@dataclass(frozen=True)
class OrgPolicy:
    """The organization's policy as it bears on a posture. Made by ``org_policy`` or ``read_org_policy``."""

    file: accept_risk.Policy
    state: str
    config: ci.Policy
    card_lock: Mapping
    card_floor: Mapping
    enterprise_lockdown: bool
    notes: tuple


def _without_policy(file: accept_risk.Policy, state: str) -> OrgPolicy:
    return OrgPolicy(file, state, ci.NO_POLICY, _EMPTY, _EMPTY, False, tuple(file.notes))


def _locked_down(file: accept_risk.Policy, *said: str) -> OrgPolicy:
    config = ci.load_policy({"issued_at": _NO_TIME, "floor": LOCKDOWN_FLOOR})
    notes = (*file.notes, *said, "every ordered setting is held at least as strict as the enterprise posture until "
                                 "the policy file is mended")
    return OrgPolicy(file, UNREADABLE, config, _EMPTY, CARD_LOCKDOWN_FLOOR, True, notes)


def _from_table(file: accept_risk.Policy, table: object) -> OrgPolicy:
    """The policy of a verified file whose ``[posture]`` table is ``table``. Raises ``ConfigError`` on any fault."""
    if type(table) is not dict:
        raise ci.ConfigError("[posture] is not a table")
    if not set(table) <= _ORG_FIELDS:
        raise ci.ConfigError("[posture] holds issued_at, enterprise_lockdown, lock and floor, nothing else")
    lockdown = table.get("enterprise_lockdown", False)
    if type(lockdown) is not bool:
        raise ci.ConfigError("enterprise_lockdown is not true or false")
    (lock, card_lock), (floor, card_floor) = _split(table.get("lock")), _split(table.get("floor"))
    if set(card_lock) & set(card_floor):
        raise ci.ConfigError("an effect-card setting is locked and floored at once")
    config = ci.load_policy({"issued_at": table.get("issued_at"), "lock": lock, "floor": floor})
    if lockdown:
        below = {key: value for key, value in LOCKDOWN_FLOOR.items() if key not in config.lock}
        config = replace(config, floor=MappingProxyType({**below, **config.floor}))
        cards = {key: value for key, value in CARD_LOCKDOWN_FLOOR.items() if key not in card_lock}
        card_floor = MappingProxyType({**cards, **card_floor})
    return OrgPolicy(file, VERIFIED, config, card_lock, card_floor, lockdown, tuple(file.notes))


def org_policy(file: accept_risk.Policy) -> OrgPolicy:
    """What the shared reader's own answer, without the file's ``[posture]`` table, means for a posture. A name in
    its ``locked`` that is a setting here is locked at its enterprise value."""
    if type(file) is not accept_risk.Policy:
        raise TypeError("an organization's policy is an accept_risk.Policy or an OrgPolicy")
    if any("it cannot be looked at" in note for note in file.notes):
        return _locked_down(file)
    if not file.honoured:
        return _without_policy(file, IGNORED if file.notes else NO_POLICY)
    if any(" cannot be read (" in note for note in file.notes):
        return _locked_down(file)
    lock = {key: _ENTERPRISE.value(key) for key in ci.KEYS if key in file.locked and not ci.KEYS[key].hard}
    found = _without_policy(file, VERIFIED)
    return replace(found, config=ci.load_policy({"issued_at": _NO_TIME, "lock": lock})) if lock else found


def read_org_policy(path: str | None = None, *, system_uid: int = accept_risk.SYSTEM_UID,
                    platform: str | None = None, environ=None) -> OrgPolicy:
    """The organization's policy file, its ``[posture]`` table included. Never raises for what the file holds."""
    file = accept_risk.read_policy(path, system_uid=system_uid, platform=platform, environ=environ)
    found = org_policy(file)
    if found.state != VERIFIED:
        return found
    # Read again by the same guarded reader, which keeps only its own tables. A file that changed in between is
    # judged as it now is, and one that is gone or no longer sound is not taken as an absent policy.
    data, why = accept_risk._read_owned(file.path, owner=system_uid, limit=settings.MAX_BYTES)
    if data is None:
        return _locked_down(file, f"the policy file changed while it was read ({why or 'it is gone'})")
    try:
        document = tomllib.loads(data.decode("utf-8"))
        return _from_table(file, document["posture"]) if "posture" in document else found
    except ci.ConfigError as exc:
        return _locked_down(file, f"the policy file's [posture] table is refused: {exc}")
    except (ValueError, RecursionError) as exc:
        return _locked_down(file, f"the policy file cannot be read ({type(exc).__name__})")


@dataclass(frozen=True)
class Evaluation:
    """Every setting as it stands under one posture. Read-only."""

    posture: str
    config: ci.Effective
    effect_card_policy: EffectCardPolicy
    org: OrgPolicy

    @property
    def enterprise_lockdown(self) -> bool:
        """What ``control.scopes`` takes as ``enterprise_lockdown``."""
        return self.org.enterprise_lockdown


def _card_cell(key: str, posture: str, org: OrgPolicy, session: Mapping, user: Mapping) -> tuple:
    if key in org.card_lock:
        return org.card_lock[key], ci.POLICY_LOCK
    suggested = _card_values(EFFECT_CARD_POLICIES[posture])
    value, source = next((layer[key], name) for name, layer in (
        (ci.SESSION, session), (ci.USER, user), (ci.PRESET, suggested)) if key in layer)
    if key in org.card_floor and _card_looser(key, org.card_floor[key], value):
        return org.card_floor[key], ci.POLICY_FLOOR
    return value, source


def evaluate_posture(posture: str = "casual", *, user_overrides: object = None, session_flags: object = None,
                     org_policy: object = None) -> Evaluation:
    """Every setting under ``posture`` with a person's own values, session flags and the organization's policy (an
    ``OrgPolicy``, or the shared reader's ``accept_risk.Policy``). A value that fits no setting raises
    ``ConfigError``; none is dropped in silence."""
    name = resolve_posture_name(posture)
    org = _org(org_policy)
    (user, user_cards), (session, session_cards) = _split(user_overrides), _split(session_flags)
    effective = ci.effective_config(CONFIG_PRESETS[name], policy=org.config, user=user, session=session)
    if effective.policy_issued_at == _NO_TIME:
        effective = replace(effective, policy_issued_at=None)
    algorithms, algorithms_source = _card_cell(_CARD_ALGORITHMS, name, org, session_cards, user_cards)
    hardware, hardware_source = _card_cell(_CARD_HARDWARE, name, org, session_cards, user_cards)
    return Evaluation(name, effective, EffectCardPolicy(algorithms, hardware, algorithms_source, hardware_source), org)


def _org(given: object) -> OrgPolicy:
    if given is None:
        return _without_policy(accept_risk.Policy(None, False, frozenset(), None), NO_POLICY)
    return given if type(given) is OrgPolicy else org_policy(given)


class PostureChange(NamedTuple):
    """One setting two postures suggest differently, and whether the move loosens it."""

    key: str
    before: object
    after: object
    loosened: bool


def diff_postures(from_profile: str, to_profile: str) -> tuple:
    """Each setting the two postures suggest differently, effect cards included. ``loosened`` marks every one that
    permits more after the move; a setting with no stricter side is never marked."""
    before, after = resolve_posture_name(from_profile), resolve_posture_name(to_profile)
    rows = [PostureChange(*row) for row in ci.preset_differences(CONFIG_PRESETS[before], CONFIG_PRESETS[after])]
    old, new = (_card_values(EFFECT_CARD_POLICIES[name]) for name in (before, after))
    rows += [PostureChange(key, old[key], new[key], _card_looser(key, old[key], new[key]))
             for key in old if old[key] != new[key]]
    return tuple(rows)


def diff_document(from_profile: str, to_profile: str) -> dict:
    """``diff_postures`` as plain data, with the loosened settings named apart."""
    rows = diff_postures(from_profile, to_profile)
    return {"from": resolve_posture_name(from_profile), "to": resolve_posture_name(to_profile),
            "changes": [row._asdict() for row in rows], "loosened": [row.key for row in rows if row.loosened]}


def check_adapter_posture_compliance(posture_name: str, adapter_postures: object) -> dict:
    """Whether the engine CLIs' telemetry posture (``adapter_posture.inspect``) fits a posture.

    Enterprise asks that each CLI on this machine is ``hardened``; one that could not be read, or that was not
    reported, does not pass. Casual and power only advise. This reports and changes nothing."""
    posture = resolve_posture_name(posture_name)
    if type(adapter_postures) not in (list, tuple):
        raise ci.ConfigError("adapter postures are a list")
    seen = {}
    for item in adapter_postures:
        name = item.get("adapter") if isinstance(item, Mapping) else None
        if type(name) is not str or name not in adapter_posture.ADAPTERS or name in seen:
            raise ci.ConfigError("an adapter posture names one known adapter, once")
        status = item.get("status")
        known = type(status) is str and status in adapter_posture.STATUSES
        seen[name] = status if known else "unparseable"
    rows = []
    for name in adapter_posture.ADAPTERS:
        status = seen.get(name, "not_reported")
        sound = status in ("hardened", "not_detected")
        rows.append({"adapter": name, "status": status, "ok": sound or posture != "enterprise", "advice": not sound})
    return {"posture": posture, "compliant": all(row["ok"] for row in rows), "adapters": rows}


def _canonical(document: object) -> str:
    return json.dumps(document, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n"


def _common(evaluation: Evaluation, diff_from: str | None) -> dict:
    if type(evaluation) is not Evaluation:
        raise TypeError("a posture view is made from an Evaluation")
    cards = evaluation.effect_card_policy
    document = {"posture": evaluation.posture, "preset": evaluation.config.preset,
                "enterprise_lockdown": evaluation.enterprise_lockdown,
                "effect_card_policy": {
                    "algorithms": cards.algorithms, "algorithms_source": cards.algorithms_source,
                    "hardware_backed_required": cards.hardware_backed_required,
                    "hardware_source": cards.hardware_source}}
    if diff_from is not None:
        document["diff"] = diff_document(diff_from, evaluation.posture)
    return document


def agent_posture_json(evaluation: Evaluation, *, diff_from: str | None = None) -> str:
    """The only posture view for an agent: the redacted settings view, one line of ASCII JSON. Raises
    ``PermissionError`` while ``agent.introspection`` is off."""
    document = _common(evaluation, diff_from)
    document["policy_state"] = evaluation.org.state
    document["settings"] = {key: dict(row) for key, row in ci.agent_view(evaluation.config).items()}
    return _canonical(document)


def operator_posture_json(evaluation: Evaluation, *, diff_from: str | None = None) -> str:
    """Every layer of every setting and the policy's own facts, aliases included. For the person at the host;
    never an agent."""
    document = _common(evaluation, diff_from)
    org = evaluation.org
    document["policy"] = {"state": org.state, "path": org.file.path, "honoured": org.file.honoured,
                          "issued_at": evaluation.config.policy_issued_at, "notes": org.notes,
                          "longest_hours": org.file.longest_hours, "first_tier": dict(org.file.first_tier),
                          "locked": sorted(org.file.locked)}
    document["keys"] = json.loads(ci.explain_for_operator(evaluation.config))["keys"]
    return _canonical(document)


def diff_json(from_profile: str, to_profile: str) -> str:
    return _canonical(diff_document(from_profile, to_profile))


def configured_posture(environ) -> tuple:
    """(the posture the person's settings file suggests, the warnings that bear on it)."""
    loaded = settings.load(environ)
    said = tuple(f"{settings.WARNED}{note}" for note in loaded.notes
                 if (note.code == settings.UNREADABLE and note.warns) or note.detail.startswith(f"{SETTING}: "))
    return resolve_posture_name(loaded[SETTING]), said
