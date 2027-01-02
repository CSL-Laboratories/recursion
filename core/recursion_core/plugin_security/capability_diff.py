"""Compare the authority of an installed plugin release with a candidate release, before install.

A capability record names what one plugin release may use, on seven axes:

* ``filesystem``: roots, each ``read`` or ``read_write``;
* ``network``: destinations ``host:port`` (a host may be ``*.name`` or ``*``, a port may be ``*``);
* ``exec``: program names the host may start for it (``*`` is any program);
* ``env``: environment variable names it may read (``NAME_*`` is a stem, ``*`` is any name);
* ``surface_rings``: the surfaces it may draw on, ``S1``, ``S2`` or ``S3``;
* ``secret_scopes``: secret scopes it may use (``name/*`` is every scope under ``name/``);
* ``budgets``: three integer caps.

``diff_upgrade(installed, candidate)`` returns one ``Decision``:

* ``CAPABILITY_UNCHANGED``: the same authority. Spelling may differ: a rule another rule of the same record
  already covers adds nothing, and a Windows path may use either separator.
* ``CAPABILITY_NARROWED``: authority was only taken away. The upgrade may go ahead without asking.
* ``CAPABILITY_EXPANDED``: something was added or widened. The upgrade waits for the owner's consent;
  ``consent_items`` lists every added or widened capability and ``summary()`` prints them.
* ``CAPABILITY_REJECTED``: a record is malformed, names a key this module does not know, asks for the host
  ring S0, belongs to another plugin, or is not a newer release. Nothing proceeds; ``reason`` says why.

A gain on any axis outweighs every loss on every axis: a release that drops a root and adds a destination
is EXPANDED.

Surface rings. S0 is the host's own safety chrome (the approval surface, the stop control, security
badges) and no plugin may hold it: a record that names S0 is refused with ``INVALID_HOST_RING``, whatever
the other record says. S1, S2 and S3 have an explicit integer rank (``_RING_RANK``); the order of their
names as text is never used. The rings are separate surfaces, so holding one never covers another: a ring
the installed record did not hold is an added capability, in whichever direction its rank moved
(S3 to S2, S2 to S1, S1 to S3 are all EXPANDED).

Paths. A root is absolute: POSIX (``/srv/data``) or a Windows drive (``C:\\data`` or ``C:/data``). The drive
letter is upper-cased and Windows separators become ``/``; empty and ``.`` components are dropped. Refused:
relative and drive-relative paths, UNC and device paths (``\\\\server\\share``, ``//server``, ``\\\\?\\``,
``\\\\.\\``), any ``..`` component, a colon after the drive (an alternate data stream), a backslash in a POSIX
path, a component ending in a dot or a space, a Windows device name in any case and with any extension (spaces
before the extension included: Windows reads ``nul .txt`` as ``nul``),
an 8.3 short name (``PROGRA~1``), and any character outside a small ASCII set. Coverage compares text
exactly, case included: on a case-insensitive volume that can only report EXPANDED where the authority
did not grow, never NARROWED or UNCHANGED where it did. Two roots of one record that differ only by case
are refused as ambiguous.

This module checks two records. It opens no file, looks up no name and starts nothing, so it behaves the
same on Linux, macOS and Windows. It enforces nothing at run time: the host must still check every open,
connection and start (a link or a junction under a granted root can point outside it). It imports only
the standard library and its own siblings, never ``cryptography``.
"""

from __future__ import annotations

import enum
import hashlib
import re
from dataclasses import dataclass
from datetime import date

from .canonical import MAX_INT, canonical
from .errors import Refused
# The grammar the manifest parser holds for a plugin ID, a host name and a Windows device name: one
# definition for both parsers.
from .manifest import _HOSTNAME, _ID, _PORT_NUMBER, _WINDOWS_DEVICE, RESERVED_PLUGIN_IDS

__all__ = [
    "AXES", "BUDGET_KEYS", "SCHEMA", "CapabilityDiff", "Change", "Decision",
    "AMBIGUOUS_RULE", "DOWNGRADE", "INVALID_HOST_RING", "INVALID_RULE", "INVALID_TIMESTAMP",
    "MALFORMED_RECORD", "PLUGIN_MISMATCH", "UNKNOWN_CAPABILITY",
    "diff_upgrade", "normalize_record",
]

SCHEMA = "csl-plugin-capabilities/v1"


class Decision(enum.Enum):
    UNCHANGED = "CAPABILITY_UNCHANGED"
    NARROWED = "CAPABILITY_NARROWED"
    EXPANDED = "CAPABILITY_EXPANDED"
    REJECTED = "CAPABILITY_REJECTED"


# Reasons for CAPABILITY_REJECTED. Each is also the ``code`` of the Refused that normalize_record raises.
MALFORMED_RECORD = "MALFORMED_RECORD"        # a wrong type, a missing key, a wrong schema, a bad ID or number
UNKNOWN_CAPABILITY = "UNKNOWN_CAPABILITY"    # a key this module does not know, at any level
INVALID_HOST_RING = "INVALID_HOST_RING"      # S0, the host's own ring
INVALID_RULE = "INVALID_RULE"                # a rule outside its axis's grammar
AMBIGUOUS_RULE = "AMBIGUOUS_RULE"            # the same rule twice, or two roots that differ only by case
INVALID_TIMESTAMP = "INVALID_TIMESTAMP"      # issued_at is not a strict RFC 3339 date-time
PLUGIN_MISMATCH = "PLUGIN_MISMATCH"          # the records belong to two plugins
DOWNGRADE = "DOWNGRADE"                      # the candidate is not a later release than the installed one

_TOP_KEYS = frozenset({"schema", "plugin_id", "release_seq", "issued_at", "capabilities"})
AXES = ("filesystem", "network", "exec", "env", "surface_rings", "secret_scopes", "budgets")
BUDGET_KEYS = ("egress_bytes_per_day", "requests_per_minute", "spend_minor_units_per_day")
_FS_KEYS = frozenset({"root", "mode"})
_MAX_RULES = 256

# The host's own ring: never a plugin's.
_HOST_RINGS = frozenset({"S0"})
# The rings a plugin may hold, by an explicit integer rank. Ring identity is the rank, never the name's
# text order.
_RING_RANK = {"S1": 1, "S2": 2, "S3": 3}
_MODE_RANK = {"read": 1, "read_write": 2}

_SEGMENT = re.compile(r"[A-Za-z0-9 _.+@=,()~#&!-]{1,255}")
_SHORT_NAME = re.compile(r"~[0-9]")
_MORE_DEVICES = re.compile(r"(?:com0|lpt0|conin\$|conout\$|clock\$)(?:\..*)?")
_DRIVE = re.compile(r"[A-Za-z]:[\\/]")
_PORT = re.compile(_PORT_NUMBER)
_PROGRAM = re.compile(r"[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?")
_ENV = re.compile(r"[A-Z_][A-Z0-9_]{0,127}\*?")
_SCOPE = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?(?:/[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?){0,7}(?:/\*)?")
_STAMP = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?"
                    r"(Z|[+-][0-9]{2}:[0-9]{2})")


def _refuse(code: str, where: str, why: str) -> Refused:
    # The detail names a location and a rule, never the refused value, so it is safe to print.
    return Refused(code, f"{where}: {why}")


# ---------------------------------------------------------------------------------------------------------------
# One rule of each axis: parse to its normal text, refuse anything else.


def _path(text: str, where: str) -> str:
    if not 1 <= len(text) <= 4096 or not text.isascii() or not text.isprintable():
        raise _refuse(INVALID_RULE, where, "a root is 1 to 4096 printable ASCII characters")
    if text.startswith(("\\\\", "//", "\\/", "/\\")):
        raise _refuse(INVALID_RULE, where, "a UNC or device path is not a root")
    if _DRIVE.match(text):
        head, rest = text[0].upper() + ":", text[3:].replace("\\", "/")
    elif text.startswith("/"):
        if "\\" in text:
            raise _refuse(INVALID_RULE, where, "a backslash in a POSIX path")
        head, rest = "", text[1:]
    else:
        raise _refuse(INVALID_RULE, where, "a root is absolute: /name or a drive letter, a colon and a separator")
    if ":" in rest:
        raise _refuse(INVALID_RULE, where, "a colon after the drive names an alternate data stream")
    parts = [part for part in rest.split("/") if part not in ("", ".")]
    for part in parts:
        if part == "..":
            raise _refuse(INVALID_RULE, where, "a '..' component")
        if not _SEGMENT.fullmatch(part):
            raise _refuse(INVALID_RULE, where, "a component outside the allowed characters")
        if part[-1] in ". " or part[0] == " ":
            raise _refuse(INVALID_RULE, where, "a component that starts with a space or ends in a dot or a space")
        stem = part.lower().partition(".")[0].rstrip(" ")  # Windows drops both before it looks for a device
        if _WINDOWS_DEVICE.fullmatch(stem) or _MORE_DEVICES.fullmatch(stem):
            raise _refuse(INVALID_RULE, where, "a Windows device name")
        if _SHORT_NAME.search(part):
            raise _refuse(INVALID_RULE, where, "an 8.3 short name")
    return head + "/" + "/".join(parts)


def _filesystem(item: object, where: str) -> tuple[str, str]:
    if type(item) is not dict:
        raise _refuse(MALFORMED_RECORD, where, "a filesystem rule is an object")
    item = _keys(item, _FS_KEYS, where)
    root, mode = item["root"], item["mode"]
    if type(root) is not str or type(mode) is not str:
        raise _refuse(MALFORMED_RECORD, where, "root and mode are text")
    if mode not in _MODE_RANK:
        raise _refuse(INVALID_RULE, where, "mode is read or read_write")
    return _path(root, where + ".root"), mode


def _network(text: str, where: str) -> tuple[str, str]:
    host, sep, port = text.rpartition(":")
    if not sep or not (port == "*" or _PORT.fullmatch(port)):
        raise _refuse(INVALID_RULE, where, "a destination is host:port, the port 1 to 65535 or *")
    name = host[2:] if host.startswith("*.") else host
    if host != "*" and (len(host) > 253 or not _HOSTNAME.fullmatch(name)):
        raise _refuse(INVALID_RULE, where, "a host is a lower-case DNS name, *.name or *; never an address")
    return host, port


def _text_rule(axis: str, text: str, where: str) -> str:
    if axis == "exec" and (text == "*" or _PROGRAM.fullmatch(text)):
        if _WINDOWS_DEVICE.fullmatch(text) or _MORE_DEVICES.fullmatch(text):
            raise _refuse(INVALID_RULE, where, "a Windows device name is not a program")
        return text
    if axis == "env" and (text == "*" or _ENV.fullmatch(text)):
        return text
    if axis == "secret_scopes" and (text == "*" or _SCOPE.fullmatch(text)):
        return text
    if axis == "surface_rings":
        if text in _HOST_RINGS:
            raise _refuse(INVALID_HOST_RING, where, "S0 is the host's own ring and no plugin may hold it")
        if text in _RING_RANK:
            return text
    raise _refuse(INVALID_RULE, where, f"not a {axis} rule")


# ---------------------------------------------------------------------------------------------------------------
# Coverage: does the grant ``g`` already allow everything the rule ``r`` allows?


def _ring_covers(g: str, r: str) -> bool:
    return _RING_RANK[g] == _RING_RANK[r]


def _roots(path: str, root_lengths):
    """Only materialize prefixes as long as an actual root, including / and C:/."""
    shortest, lengths = root_lengths
    root_length = path.index("/") + 1
    end = len(path)
    while end >= shortest:
        if end in lengths:
            yield path[:end]
        if end == root_length:
            break
        end = max(root_length, path.rindex("/", 0, end))


def _hosts(host: str):
    yield host
    if host != "*":
        yield "*"
        # A wildcard excludes the apex. Skip its own dot if the target is already a wildcard.
        dot = host.find(".", 2 if host.startswith("*.") else 0)
        while dot >= 0:
            yield "*" + host[dot:]
            dot = host.find(".", dot + 1)


def _possible_grants(axis: str, rule, root_lengths):
    """Enumerate exactly the normalized rules covering this rule, once each.

    Look these up in the record's set. Work depends on the rule's own length
    and component boundaries, independent of how many sibling rules there are.
    """
    if axis == "filesystem":
        path, mode = rule
        for root in _roots(path, root_lengths):
            for grant, rank in _MODE_RANK.items():
                if rank >= _MODE_RANK[mode]:
                    yield root, grant
    elif axis == "network":
        host, port = rule
        for grant in _hosts(host):
            yield grant, port
            if port != "*":
                yield grant, "*"
    elif axis == "surface_rings":
        for grant in _RING_RANK:
            if _ring_covers(grant, rule):
                yield grant
    else:
        yield rule
        if rule == "*":
            return
        yield "*"
        if axis == "env":
            # NAME* includes NAME itself. Do not emit the rule twice for a stem.
            last = len(rule) - 2 if rule.endswith("*") else len(rule)
            for end in range(1, last + 1):
                yield rule[:end] + "*"
        elif axis == "secret_scopes":
            for i, ch in enumerate(rule.removesuffix("/*")):
                if ch == "/":
                    yield rule[:i + 1] + "*"


def _covering(axis, grants):
    """Index a single validated set of rules. No caller data survives the comparison."""
    available = set(grants)
    root_lengths = None
    if axis == "filesystem":
        lengths = {len(root) for root, _ in grants}
        root_lengths = min(lengths, default=0), lengths

    def covering(rule):
        for grant in _possible_grants(axis, rule, root_lengths):
            if grant in available:
                yield grant
    return covering


def _coverage(axis, grants, targets):
    """Both directions of coverage, preserving target order for consent text."""
    covered, children = set(), {}
    if not grants:
        return covered, children
    covering = _covering(axis, grants)
    for rule in targets:
        for grant in covering(rule):
            covered.add(rule)
            children.setdefault(grant, []).append(rule)
    return covered, children


def _render(axis: str, rule) -> str:
    if axis == "filesystem":
        return f"{rule[1]} {rule[0]}"
    if axis == "network":
        return f"{rule[0]}:{rule[1]}"
    return rule


def _sort_key(axis: str, rule):
    return (_RING_RANK[rule], rule) if axis == "surface_rings" else rule


# ---------------------------------------------------------------------------------------------------------------
# A whole record.


def _keys(value: dict, allowed: frozenset, where: str) -> dict:
    """A private copy of ``value``, holding exactly the ``allowed`` keys. Only the copy is read afterwards: another
    thread can change the caller's, and what is compared and hashed must be what was checked."""
    # Don't rebuild a sparse dict with untrusted, potentially colliding keys.
    # Only the small, fixed set of recognized keys can enter the snapshot.
    result = {}
    try:
        for key, item in value.items():
            if type(key) is not str:
                raise _refuse(MALFORMED_RECORD, where, "a key is text")
            if key not in allowed:
                raise _refuse(UNKNOWN_CAPABILITY, where, "unknown key")
            if key in result:
                raise _refuse(MALFORMED_RECORD, where, "duplicate key")
            result[key] = item
    except RuntimeError:
        raise _refuse(MALFORMED_RECORD, where, "record changed while reading") from None
    if len(result) != len(allowed):
        raise _refuse(MALFORMED_RECORD, where, "a required key is missing")
    return result


def _axis(axis: str, items: object, where: str) -> tuple:
    items = items[:_MAX_RULES + 1] if type(items) is list else None  # one read: the caller's list can still grow
    if items is None or len(items) > _MAX_RULES:
        raise _refuse(MALFORMED_RECORD, where, f"a list of at most {_MAX_RULES} rules")
    rules: list = []
    for index, item in enumerate(items):
        here = f"{where}[{index}]"
        if axis == "filesystem":
            rule = _filesystem(item, here)
        elif type(item) is not str:
            raise _refuse(MALFORMED_RECORD, here, "a rule is text")
        elif axis == "network":
            rule = _network(item, here)
        else:
            rule = _text_rule(axis, item, here)
        rules.append(rule)
    names = [rule[0] if axis == "filesystem" else rule for rule in rules]
    if len(set(names)) != len(names):
        raise _refuse(AMBIGUOUS_RULE, where, "the same rule twice")
    if axis == "filesystem" and len({name.lower() for name in names}) != len(names):
        raise _refuse(AMBIGUOUS_RULE, where, "two roots that differ only by case")
    if len(rules) < 2:
        return tuple(rules)
    covering = _covering(axis, rules)
    kept = [r for r in rules if not any(g != r for g in covering(r))]
    return tuple(sorted(kept, key=lambda rule: _sort_key(axis, rule)))


def _budgets(value: object, where: str) -> tuple:
    if type(value) is not dict:
        raise _refuse(MALFORMED_RECORD, where, "budgets is an object")
    value = _keys(value, frozenset(BUDGET_KEYS), where)
    caps = []
    for key in BUDGET_KEYS:
        cap = value[key]
        if type(cap) is not int or not 0 <= cap <= MAX_INT:
            raise _refuse(MALFORMED_RECORD, f"{where}.{key}", f"an integer from 0 to {MAX_INT}")
        caps.append((key, cap))
    return tuple(caps)


def _instant(text: object, where: str) -> tuple[int, int]:
    """Seconds since 0001-01-01 UTC and nanoseconds of a strict RFC 3339 date-time.

    Upper-case T and Z only, at most nine fraction digits, a numeric offset up to 23:59, no leap second.
    """
    if type(text) is not str:
        raise _refuse(MALFORMED_RECORD, where, "issued_at is text")
    found = _STAMP.fullmatch(text)
    if not found:
        raise _refuse(INVALID_TIMESTAMP, where, "not an RFC 3339 date-time")
    year, month, day, hour, minute, second = (int(found.group(n)) for n in range(1, 7))
    try:
        days = date(year, month, day).toordinal()
    except ValueError:
        raise _refuse(INVALID_TIMESTAMP, where, "not a calendar date") from None
    zone = found.group(8)
    offset = 0
    if zone != "Z":
        zone_hours, zone_minutes = int(zone[1:3]), int(zone[4:6])
        if zone_hours > 23 or zone_minutes > 59:
            raise _refuse(INVALID_TIMESTAMP, where, "offset out of range")
        offset = (zone_hours * 60 + zone_minutes) * 60 * (1 if zone[0] == "+" else -1)
    if hour > 23 or minute > 59 or second > 59:
        raise _refuse(INVALID_TIMESTAMP, where, "time of day out of range")
    nanos = int((found.group(7) or "").ljust(9, "0"))
    return days * 86400 + hour * 3600 + minute * 60 + second - offset, nanos


def _record(record: object, where: str) -> dict:
    if type(record) is not dict:
        raise _refuse(MALFORMED_RECORD, where, "a record is an object")
    record = _keys(record, _TOP_KEYS, where)
    if type(record["schema"]) is not str or record["schema"] != SCHEMA:
        raise _refuse(MALFORMED_RECORD, where + ".schema", f"schema is {SCHEMA}")
    plugin_id = record["plugin_id"]
    if type(plugin_id) is not str or not _ID.fullmatch(plugin_id) or plugin_id in RESERVED_PLUGIN_IDS:
        raise _refuse(MALFORMED_RECORD, where + ".plugin_id", "not a plugin ID")
    seq = record["release_seq"]
    if type(seq) is not int or not 1 <= seq <= MAX_INT:
        raise _refuse(MALFORMED_RECORD, where + ".release_seq", f"an integer from 1 to {MAX_INT}")
    issued = _instant(record["issued_at"], where + ".issued_at")
    caps = record["capabilities"]
    if type(caps) is not dict:
        raise _refuse(MALFORMED_RECORD, where + ".capabilities", "capabilities is an object")
    caps = _keys(caps, frozenset(AXES), where + ".capabilities")
    rules = {}
    for axis in AXES:
        here = f"{where}.capabilities.{axis}"
        rules[axis] = _budgets(caps[axis], here) if axis == "budgets" else _axis(axis, caps[axis], here)
    return {"plugin_id": plugin_id, "release_seq": seq, "issued_at": record["issued_at"], "instant": issued,
            "rules": rules}


def _wire(parsed: dict) -> dict:
    rules = parsed["rules"]
    caps = {axis: [_render(axis, rule) for rule in rules[axis]] for axis in AXES if axis != "budgets"}
    caps["filesystem"] = [{"mode": mode, "root": root} for root, mode in rules["filesystem"]]
    caps["budgets"] = dict(rules["budgets"])
    return {"schema": SCHEMA, "plugin_id": parsed["plugin_id"], "release_seq": parsed["release_seq"],
            "issued_at": parsed["issued_at"], "capabilities": caps}


def normalize_record(record: object) -> dict:
    """The normal form of one capability record (redundant rules dropped, rules sorted), or Refused."""
    return _wire(_record(record, "record"))


# ---------------------------------------------------------------------------------------------------------------
# The diff.


@dataclass(frozen=True, slots=True)
class Change:
    """One itemized change on one axis. ``old`` and ``new`` hold rendered rules (or one budget value)."""
    axis: str
    kind: str                     # added, broadened (gains); removed, narrowed (losses)
    old: tuple[str, ...]
    new: tuple[str, ...]

    def to_dict(self) -> dict:
        return {"axis": self.axis, "kind": self.kind, "old": list(self.old), "new": list(self.new)}

    def line(self) -> str:
        sign = "+" if self.kind in ("added", "broadened") else "-"
        if self.kind == "added":
            return f"{sign} {self.axis}: added {self.new[0]}"
        if self.kind == "removed":
            return f"{sign} {self.axis}: removed {self.old[0]}"
        if self.kind == "broadened":
            return f"{sign} {self.axis}: {', '.join(self.old)} widened to {self.new[0]}"
        return f"{sign} {self.axis}: {self.old[0]} narrowed to {', '.join(self.new)}"


@dataclass(frozen=True, slots=True)
class CapabilityDiff:
    decision: Decision
    reason: str | None            # a reason code, only when the decision is CAPABILITY_REJECTED
    detail: str                   # where and why it was refused; never a refused value
    plugin_id: str | None
    from_release: int | None
    to_release: int | None
    gains: tuple[Change, ...]
    losses: tuple[Change, ...]
    installed_sha256: str | None  # of the canonical bytes of each normal record
    candidate_sha256: str | None

    @property
    def requires_consent(self) -> bool:
        return self.decision is Decision.EXPANDED

    @property
    def auto_upgrade(self) -> bool:
        return self.decision is Decision.UNCHANGED or self.decision is Decision.NARROWED

    @property
    def consent_items(self) -> tuple[Change, ...]:
        return self.gains if self.decision is Decision.EXPANDED else ()

    def to_dict(self) -> dict:
        return {
            "decision": self.decision.value, "reason": self.reason, "detail": self.detail,
            "plugin_id": self.plugin_id, "from_release": self.from_release, "to_release": self.to_release,
            "gains": [change.to_dict() for change in self.gains],
            "losses": [change.to_dict() for change in self.losses],
            "installed_sha256": self.installed_sha256, "candidate_sha256": self.candidate_sha256,
        }

    @property
    def digest(self) -> str:
        """SHA-256 of the canonical bytes of ``to_dict()``: what an owner's consent can be bound to."""
        return hashlib.sha256(canonical(self.to_dict())).hexdigest()

    def summary(self) -> str:
        """Plain ASCII lines for a person: the decision, then one line per change, gains first."""
        if self.decision is Decision.REJECTED:
            return f"plugin upgrade refused: {self.decision.value} {self.reason} ({self.detail})"
        head = f"plugin {self.plugin_id} release {self.from_release} -> {self.to_release}: {self.decision.value}"
        if self.decision is Decision.EXPANDED:
            head += f"; owner consent required for {len(self.gains)} added or widened capabilities"
        elif self.decision is Decision.NARROWED:
            head += "; authority only reduced, the upgrade may proceed"
        else:
            head += "; same authority, the upgrade may proceed"
        return "\n".join([head, *("  " + change.line() for change in (*self.gains, *self.losses))])


def _rejected(code: str, detail: str) -> CapabilityDiff:
    return CapabilityDiff(Decision.REJECTED, code, detail, None, None, None, (), (), None, None)


def _compare(axis: str, before: tuple, after: tuple) -> tuple[list[Change], list[Change]]:
    gains: list[Change] = []
    losses: list[Change] = []
    if before == after:
        return gains, losses
    if axis == "budgets":
        for (key, old), (_, new) in zip(before, after):
            if new != old:
                change = Change(axis, "broadened" if new > old else "narrowed", (f"{key} {old}",), (f"{key} {new}",))
                (gains if new > old else losses).append(change)
        return gains, losses
    covered_after, by_old = _coverage(axis, before, after)
    covered_before, by_new = _coverage(axis, after, before)
    for rule in after:
        if rule in covered_after:
            continue
        widened = tuple(_render(axis, old) for old in by_new.get(rule, ()))
        gains.append(Change(axis, "broadened" if widened else "added", widened, (_render(axis, rule),)))
    for rule in before:
        if rule in covered_before:
            continue
        kept = tuple(_render(axis, new) for new in by_old.get(rule, ()))
        losses.append(Change(axis, "narrowed" if kept else "removed", (_render(axis, rule),), kept))
    return gains, losses


def diff_upgrade(installed: object, candidate: object) -> CapabilityDiff:
    """Classify an upgrade from ``installed`` to ``candidate``. Never raises Refused: a bad input is REJECTED."""
    try:
        old = _record(installed, "installed")
        new = _record(candidate, "candidate")
    except Refused as exc:
        return _rejected(exc.code, exc.detail)
    try:
        installed_sha256 = hashlib.sha256(canonical(_wire(old))).hexdigest()
        candidate_sha256 = hashlib.sha256(canonical(_wire(new))).hexdigest()
    except (Refused, RecursionError):
        # Unreachable while every check above holds; if one is ever weakened, still refuse.
        return _rejected(MALFORMED_RECORD, "record: a value outside the canonical form")
    if old["plugin_id"] != new["plugin_id"]:
        return _rejected(PLUGIN_MISMATCH, "candidate.plugin_id: another plugin's record")
    if new["release_seq"] <= old["release_seq"]:
        return _rejected(DOWNGRADE, "candidate.release_seq: not later than the installed release")
    if new["instant"] < old["instant"]:
        return _rejected(DOWNGRADE, "candidate.issued_at: earlier than the installed release")
    gains: list[Change] = []
    losses: list[Change] = []
    for axis in AXES:
        axis_gains, axis_losses = _compare(axis, old["rules"][axis], new["rules"][axis])
        gains += axis_gains
        losses += axis_losses
    if gains:
        decision = Decision.EXPANDED
    elif losses:
        decision = Decision.NARROWED
    else:
        decision = Decision.UNCHANGED
    return CapabilityDiff(
        decision, None, "", new["plugin_id"], old["release_seq"], new["release_seq"], tuple(gains), tuple(losses),
        installed_sha256, candidate_sha256,
    )
