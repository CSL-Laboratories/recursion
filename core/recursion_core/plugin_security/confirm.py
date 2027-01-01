"""The person confirms each sensitive use of a plugin written by a model, by default.

A plugin's origin is ``person``, ``model`` or ``unknown``; ``unknown`` counts as
``model``, and ``None`` (no origin recorded yet) is ``unknown``. Until the install record
carries an origin, every plugin is ``unknown``, so every use below asks.

``decide`` is one pure function. It answers ``"ask"`` or ``"go"`` for one use of a handle:

* ``credential``: ask on each use;
* ``network``: ask on the first use per plugin and destination since the daemon started,
  then go for that plugin and that destination until the daemon starts again; an approval
  given for one plugin never lets another plugin reach that destination unasked;
* ``process``: ask on each start;
* origin ``person``: go (the grant suffices);
* lifted by the person for this plugin: go.

``confirm`` acts on that answer. On ``"ask"`` it goes through the core's existing
``ApprovalGate``, unchanged: ``request`` draws the use in the approval area, the caller's
``wait`` returns once the person decided or the time passed, and ``take`` consumes the one
approval. A refusal or a time-out of that approval refuses the use with the approval's
own refusal, raised as the gate's ``take`` raises it: today ``approval_not_granted`` with
the approval's state (``vetoed`` after a refusal, ``pending`` when the person has not
answered in time), or ``approval_expired`` once the gate has retired it. The approval is an ordinary ``csl-effect/vNext`` effect whose kind
names the handle and whose payload names the handle and the target, so the person sees
which reference, destination or program is asked. The target is a name, never a secret.

The gate's own rule applies: a veto is final for that effect until the daemon starts
again. The effect names the plugin, the handle, the target, the run and the connection,
so once the person refuses a use, the same use is refused without asking again for as
long as ``decide`` answers ``"ask"`` for it. For a credential or a program that is until
the daemon starts again. For a network use it is until the daemon starts again or until
the person approves the same plugin and destination in any run, whichever comes first:
from then on ``decide`` answers ``"go"`` for that pair, so the refused run's same use
goes without asking and without reaching the gate. A lift by the person, or the origin
``person``, lets the refused use go the same way.

``NetworkFirstUses`` is the record of the network first uses the person approved since
the daemon started, each held as the pair of plugin and destination: the approval the
person was shown named one plugin, so it holds for that plugin only. ``decide`` lets a
network use go only when it is given the asking plugin's ``plugin_id`` and that pair is
recorded; without a ``plugin_id`` it asks. The record lives in memory only: the daemon
makes a new, empty one at each start, so a restart asks again. A pair is recorded only
after its approval was taken, never on a refusal or a time-out; after the take the gate
is asked once more whether the person refused this same use, and if so the use is
refused with ``approval_vetoed`` and nothing is recorded. A refusal that reaches the
gate after that question is not seen: the use goes and the pair is recorded. The plugin
and the destination are compared exactly as given.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Container

from .approval import ApprovalGate, EFFECT_SCHEMA, SCOPE_FIELDS
from .errors import Refused

__all__ = ["ASK", "GO", "HANDLES", "ORIGINS", "NetworkFirstUses", "confirm", "confirmation_effect", "decide"]

ASK = "ask"
GO = "go"
ORIGINS = frozenset({"person", "model", "unknown"})
HANDLES = frozenset({"credential", "network", "process"})

# The effect kind drawn for each handle.
_KINDS = {"credential": "confirm.credential_use", "network": "confirm.network_first_use",
          "process": "confirm.process_start"}
# A confirmation moves no money and names no account: the scope fields the effect schema
# requires are "none", the currency is ISO 4217 "XXX" (no currency), the amount is 0.
_NO_SCOPE = "none"
_NO_CURRENCY = "XXX"

LIFTED = "lifted by the person"
PERSON = "origin person"
APPROVED = "approved by the person"
KNOWN_DESTINATION = "destination approved since the daemon started"


def _name(value: object) -> bool:
    return type(value) is str and value.isascii() and value.isprintable() and bool(value.strip())


def _identity(plugin_id, run_id, connection):
    if not (_name(plugin_id) and _name(run_id) and _name(connection)):
        raise Refused("effect_fields")


class NetworkFirstUses:
    """The (plugin, destination) pairs the person approved since this daemon started.

    In memory only. ``(plugin_id, destination) in record`` says whether that plugin's first
    use of that destination was approved; ``destination in record`` says whether any
    plugin's was. Only plain text names either: a ``str`` subclass answers ``==`` and ``hash``
    itself, and could stand for another plugin's pair, so it is in no record.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: set[tuple[str, str]] = set()

    def __contains__(self, key: object) -> bool:
        pair = type(key) is tuple
        if pair and not (len(key) == 2 and type(key[0]) is str and type(key[1]) is str):
            return False
        if not pair and type(key) is not str:
            return False
        with self._lock:
            if pair:
                return key in self._seen
            return any(destination == key for _, destination in self._seen)

    def record(self, plugin_id: str, destination: str) -> None:
        if not _name(plugin_id) or not _name(destination):
            raise TypeError("plugin_id and destination must be printable names")
        with self._lock:
            self._seen.add((plugin_id, destination))


def _check(origin: object, handle: object, target: object, lifted: object) -> str:
    if origin is None:
        origin = "unknown"
    if type(origin) is not str or origin not in ORIGINS:  # exact: a subclass could say it equals "person"
        raise ValueError("origin must be 'person', 'model', 'unknown' or None")
    if type(handle) is not str or handle not in HANDLES:
        raise ValueError("handle must be 'credential', 'network' or 'process'")
    if not _name(target):
        raise TypeError("target must be a non-empty str")
    if type(lifted) is not bool:
        raise TypeError("lifted must be a bool")
    return origin


def decide(origin: str | None, handle: str, target: str, *, lifted: bool = False,
           first_uses: Container[object], plugin_id: str | None = None) -> str:
    """Answer ``"ask"`` or ``"go"`` for one use by the plugin ``plugin_id``. Pure: it changes nothing."""
    origin = _check(origin, handle, target, lifted)
    if origin == "person":
        return GO
    if lifted:
        return GO
    if handle == "network" and _name(plugin_id):
        if type(first_uses) is NetworkFirstUses:
            return GO if (plugin_id, target) in first_uses else ASK
        # For plain collections of pairs, never ask an untrusted __contains__
        # or compare an unvalidated entry with the plugin's identity.
        kind = type(first_uses)
        if kind is tuple or kind is list or kind is set or kind is frozenset or kind is dict:
            for entry in tuple(first_uses):
                if (type(entry) is tuple and len(entry) == 2 and type(entry[0]) is str
                        and type(entry[1]) is str and entry == (plugin_id, target)):
                    return GO
    return ASK


def confirmation_effect(handle: str, target: str, *, plugin_id: str, run_id: str, connection: str) -> dict:
    """The effect the approval area draws for one use."""
    _check(None, handle, target, False)
    _identity(plugin_id, run_id, connection)
    return {
        "schema": EFFECT_SCHEMA, "kind": _KINDS[handle], "plugin_id": plugin_id, "run_id": run_id,
        "connection": connection, "scope": {field: _NO_SCOPE for field in SCOPE_FIELDS},
        "currency": _NO_CURRENCY, "amount_minor": 0, "payload": {"handle": handle, "target": target},
    }


def confirm(gate: ApprovalGate, wait: Callable[[str, str], None], *, origin: str | None, handle: str,
            target: str, plugin_id: str, run_id: str, connection: str, lifted: bool = False,
            first_uses: NetworkFirstUses) -> str:
    """Let one use go, asking the person first when ``decide`` says so.

    Returns why the use may go: ``"origin person"``, ``"lifted by the person"``,
    ``"destination approved since the daemon started"`` or ``"approved by the person"``.
    Raises the gate's ``Refused`` when the approval is refused, timed out or not given, and
    ``approval_vetoed`` when the person refused this same use after the approval was taken
    and before the gate was asked again, right after the take; then nothing is recorded.
    A refusal that reaches the gate after that question is not seen by this call: the use
    goes and, for a network use, the pair is recorded.
    """
    _identity(plugin_id, run_id, connection)
    if type(handle) is str and handle == "network" and type(first_uses) is not NetworkFirstUses:
        raise TypeError("network confirmations require NetworkFirstUses")
    if decide(origin, handle, target, lifted=lifted, first_uses=first_uses, plugin_id=plugin_id) == GO:
        if origin == "person":
            return PERSON
        if lifted:
            return LIFTED
        return KNOWN_DESTINATION
    effect = confirmation_effect(handle, target, plugin_id=plugin_id, run_id=run_id, connection=connection)
    approval_id, digest = gate.request(effect)
    if type(approval_id) is not str or not approval_id:
        raise Refused("approval_required")
    if type(digest) is not str or not digest:
        raise Refused("approval_digest_mismatch")
    wait(approval_id, digest)
    # Rebuild from the checked names. The request side may still hold its copy.
    expected = confirmation_effect(handle, target, plugin_id=plugin_id, run_id=run_id, connection=connection)
    taken = gate.take(approval_id, expected)
    if type(taken) is not str or taken != digest:
        raise Refused("approval_digest_mismatch")
    # A refusal of this same use that the person gave after the take returned is final too,
    # when it reaches the gate before this question: ask the gate again before anything is
    # recorded, as the core's commit section does. A later refusal is not seen here.
    if gate.is_vetoed(digest) is not False:
        raise Refused("approval_vetoed")
    if handle == "network":
        first_uses.record(plugin_id, target)
    return APPROVED
