"""The approval queue's durable state, in the event store (lane EVENTS' helper), through the transaction a
caller passes in.

Every function here takes ``tx``, an open transaction of the one event store (``with store.transaction()
as tx``), and opens none of its own: the code that opened it owns it, a method handler gets the
dispatcher's (``ctx.tx``), and the queue's own work opens one at a time. Inside a transaction nothing calls
the registry, the daemon or an engine; drawing and telling a driver happen after the commit.

Tables (version 2, declared once per process by ``register(store)``, which upgrades a store of version 1 in
place; named ``<lane>_<name>`` by the Liaison's ruling of Nov 14, 4:03 PM):

* ``approvals_records``: one row per request, the whole record as RFC 8785 text plus the columns the
  queue looks up by (state, deadline, log, whether a surface was told of it).
* ``approvals_bindings``: the PRIVATE binding of an engine's request (approval id to the driver's pending
  engine request). It is never on the wire: no method returns it, no event carries it.

Events, in the same transaction as the change they report: ``approval.requested`` (the record as it was
requested, immutable) and ``approval.answered`` (approved, denied, expired; vetoed comes with the plugin
path).

``consume_in`` is the one place a record is consumed, whoever consumes it (the approval queue's ``consume`` and
the plugin gate's ``take``): the deadline and the veto are read there, in the transaction that marks it consumed.
The deadline read there is the end every gate and every consumer of the store enforces (``end_of``): the
record's own ``expires_at``, or, if earlier, its request time plus the shortest end a plugin gate on that store
declared (``declare_end``), so a gate made again with a shorter deadline or stall time ends a record for every
consumer at once. Two consumers of one record therefore never disagree, whichever comes first, and a gate's
shorter figure is not a rule of that gate alone. The queue's own answer path does not read that end: it reads
the record's stored ``expires_at`` (as the queue's deadline sweep and its listing do), so an answer given after
a gate's shorter end is still taken, and the record is then refused by both consumers.
"""

from __future__ import annotations

import json
import re
import threading
import weakref

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.approvals import model
from recursion_core.approvals.model import _DIGEST, ApprovalRefused, restored
from recursion_core.approvals.record import _text, binding_problem, milliseconds, shape_problem, summary_of

log = lazy_logger(__name__)

__all__ = ["DDL", "LANE", "MIGRATIONS", "VERSION", "answered_event", "binding_of", "consume_in", "declare_end", "due",
           "end_of", "insert", "list_summaries", "load", "log_of", "mark_shown", "next_deadline", "past_deadline",
           "pending", "register", "requested_event", "retire_binding", "save", "set_aside", "unresolved_engine",
           "unshown", "vetoed"]

LANE = "approvals"
VERSION = 2
# Version 1, exactly as every store of it was declared: a store is upgraded only from this text (by its SHA-256).
_V1_DDL = ("CREATE TABLE approvals_records (approval_id TEXT PRIMARY KEY, state TEXT NOT NULL, "
           "expires_ms INTEGER NOT NULL, log_id TEXT NOT NULL, source TEXT NOT NULL, shown INTEGER NOT NULL, "
           "record TEXT NOT NULL); "
           "CREATE TABLE approvals_bindings (approval_id TEXT PRIMARY KEY, binding TEXT NOT NULL)")
# In order: pending, due, next_deadline and unshown; vetoed; unresolved_engine; list_summaries of a log and a state;
# list_summaries of a log in any state.
_V2_INDEXES = ("CREATE INDEX approvals_records_pending_idx ON approvals_records(expires_ms, approval_id, shown) "
               "WHERE state = 'pending'; "
               "CREATE INDEX approvals_records_vetoed_idx ON approvals_records(source, state) "
               "WHERE source = 'plugin_effect' AND state IN ('vetoed', 'denied'); "
               "CREATE INDEX approvals_records_engine_open_idx ON approvals_records(approval_id, state) "
               "WHERE source = 'engine_tool' AND state IN ('pending', 'approved'); "
               "CREATE INDEX approvals_records_log_state_idx ON approvals_records(log_id, state, approval_id); "
               "CREATE INDEX approvals_records_log_idx ON approvals_records(log_id, approval_id) "
               "WHERE state != 'unreadable'")
DDL = _V1_DDL + "; " + _V2_INDEXES
MIGRATIONS = ((1, _V1_DDL, 2, _V2_INDEXES),)


def register(store) -> None:
    """Declare the tables on ``store``, once per process; an event store that holds version 1 is upgraded in place. A
    stand-in store that takes no ``migrations`` is given the declaration alone."""
    if getattr(store, "SUPPORTS_LANE_MIGRATIONS", False):
        store.register_tables(LANE, VERSION, DDL, migrations=MIGRATIONS)
    else:
        store.register_tables(LANE, VERSION, DDL)


def __getattr__(name):
    if name != "text_of":
        raise AttributeError(name)
    from recursion_core.approvals.effects import text_of
    return globals().setdefault(name, text_of)


def __dir__():
    return sorted(set(globals()) | {"text_of"})


def log_of(record: dict) -> str:
    """The log an approval's events go to: its session, or ``run:<run_id>`` for a run with no session."""
    if record["session_id"] is not None:
        return record["session_id"]
    return "run:" + (record["run_id"] if record["run_id"] is not None else record["effect"]["run_id"])


def _envelope(record: dict, kind: str, payload: dict) -> dict:
    return {"session_id": log_of(record), "run_id": record["run_id"], "turn_id": record["turn_id"], "type": kind,
            "source": "core", "trust": "trusted", "payload": payload}


def requested_event(record: dict) -> dict:
    return _envelope(record, "approval.requested", restored(record))


def answered_event(record: dict) -> dict:
    return _envelope(record, "approval.answered", {
        "approval_id": record["approval_id"], "answer": record["answer"], "answered_by": record["answered_by"],
        "revision": record["revision"], "state": record["state"]})


# An insert by any writer (including the plugin gate) invalidates an empty backlog
# seen during startup. A rolled-back insert just causes a conservative recheck.
insert_generation = object()


def insert(tx, record: dict, binding: dict | None) -> None:
    """A new request: its row, its private binding (an engine's), and ``approval.requested``, together."""
    from recursion_core.approvals.effects import text_of
    global insert_generation
    insert_generation = object()
    tx.execute("INSERT INTO approvals_records VALUES (?, ?, ?, ?, ?, ?, ?)",
               (record["approval_id"], record["state"], milliseconds(record["expires_at"]), log_of(record),
                record["source"], 0, text_of(record)))
    if binding is not None:
        tx.execute("INSERT INTO approvals_bindings VALUES (?, ?)", (record["approval_id"], text_of(binding)))
    tx.append(requested_event(record))


_DEEPEST = 65  # the deepest value of a whole record: 64 levels of an engine's effect, inside the record
_REFUSED = ("vetoed", "denied")
_ROW = "SELECT approval_id, state, expires_ms, CAST(record AS BLOB) FROM approvals_records"


def _object(pairs) -> dict:
    held = dict(pairs)
    if len(held) != len(pairs):
        raise ValueError("a member is written twice")
    return held


def _no_number(token):
    raise ValueError("not a number")


def _keepable(value, depth: int = 0) -> None:
    """Refuse (``ValueError``) what JSON's reader takes and the core never writes, so could not write back: half a
    surrogate pair, a number past every float, nesting past a whole record's."""
    if depth > _DEEPEST or type(value) is str and not _text(value) or type(value) is float and value - value != 0:
        raise ValueError("not a value the core keeps")
    if type(value) is dict:
        for name, item in value.items():
            _keepable(name, depth)
            _keepable(item, depth + 1)
    elif type(value) is list:
        for item in value:
            _keepable(item, depth + 1)


def _parsed(raw):
    """A kept text, read as strictly as it was written. The queries hand it over as bytes: text that is not UTF-8 is
    one damaged row here, and would fail SQLite's own reading of every row asked for with it."""
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_no_number)
    _keepable(value)
    return value


def _kept(key, state, expires_ms, raw) -> dict:
    """The record of one row, or ``record_invalid``. The row's own columns must say what the record says: the queries
    go by the columns and the rules by the record, so a row where they differ would be due for ever, or carried out
    again. (The two refused states stand for each other: ``vetoed`` reads both.)"""
    try:
        held = _parsed(raw)
        if (shape_problem(held) is None and held["approval_id"] == key and type(expires_ms) is int
                and expires_ms == milliseconds(held["expires_at"])
                and (state == held["state"] or state in _REFUSED and held["state"] in _REFUSED)):
            return held
    except (ValueError, TypeError, AttributeError, RecursionError):  # nested too deep to read is damage too
        pass
    raise ApprovalRefused("record_invalid")


def load(tx, approval_id: str):
    """The record as the core holds it (``restored``), or ``None`` when there is no such row. A row that is
    there but is not a JSON object of approval.v1's shape, holds another approval's record, or is not what its own
    columns say (``_kept``; one set aside is not), is ``record_invalid``: it is not an unknown approval, and nothing
    (the deadline worker included) reads its members.
    So is an id that is not plain text: the record is held to the row's own key, never to what the caller passed."""
    if type(approval_id) is not str:
        raise ApprovalRefused("record_invalid")
    rows = tx.execute(_ROW + " WHERE approval_id = ?", (approval_id,))
    return restored(_kept(*rows[0])) if rows else None


def set_aside(tx, approval_id: str) -> None:
    """A row that cannot be read leaves the pending queries: it is never drawn, answered or swept again."""
    tx.execute("UPDATE approvals_records SET state = 'unreadable' WHERE approval_id IS ?", (approval_id,))


def retire_binding(tx, approval_id: str) -> None:
    """The private binding of an engine request whose driver is gone: nothing can carry it out through it."""
    tx.execute("DELETE FROM approvals_bindings WHERE approval_id = ?", (approval_id,))


def unresolved_engine(tx) -> list:
    """Engine requests a restart must deal with: still pending, or approved and not carried out."""
    return [row[0] for row in tx.execute("SELECT approval_id FROM approvals_records WHERE source = 'engine_tool' "
                                         "AND state IN ('pending', 'approved') ORDER BY approval_id")]


def binding_of(tx, approval_id: str):
    """The private binding kept for this approval, or ``None``: a damaged one, or one that names another approval,
    is no binding, so nothing is told or carried out through it."""
    rows = tx.execute("SELECT approval_id, CAST(binding AS BLOB) FROM approvals_bindings WHERE approval_id = ?",
                      (approval_id,))
    if not rows:
        return None
    try:
        key, binding = rows[0][0], _parsed(rows[0][1])
    except (ValueError, TypeError, AttributeError, RecursionError):
        return None
    return binding if binding_problem(binding) is None and binding["approval_id"] == key else None


def save(tx, record: dict, *, answered: bool = False) -> None:
    """Write a changed record back; with ``answered``, append ``approval.answered`` in the same transaction."""
    from recursion_core.approvals.effects import text_of
    tx.execute("UPDATE approvals_records SET state = ?, expires_ms = ?, record = ? WHERE approval_id = ?",
               (record["state"], milliseconds(record["expires_at"]), text_of(record), record["approval_id"]))
    if answered:
        tx.append(answered_event(record))


_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


class _Members(list):
    """A JSON object as its (name, value) pairs, so a name written twice is seen twice."""


def _unescaped(text) -> str:
    """A row's text with every JSON ``\\uXXXX`` in it read as its character, whether or not the text parses."""
    if type(text) is not str:
        text = bytes(text).decode("utf-8", "replace")
    return _ESCAPE.sub(lambda found: chr(int(found[1], 16)), text)


def vetoed(tx, digest: str) -> bool:
    """Whether the store holds a refused plugin approval for this digest: vetoed through a gate on the store, or
    denied through the approval queue. A veto is final for that intent. Read inside the caller's transaction.

    Every refused row whose text names the digest anywhere is read: as it stands (``instr``: whatever the spacing
    around it, and past a NUL byte, where LIKE stops), or with some of it written as JSON escapes, which takes a
    ``\\u`` (no shorter escape writes a hex digit). Only a row that names one digest of its own, whole and
    another one, is no veto of this."""
    found = tx.execute("SELECT CAST(record AS BLOB), instr(record, ?) > 0 FROM approvals_records "
                       "WHERE source = 'plugin_effect' AND state IN ('vetoed', 'denied') "
                       "AND (instr(record, ?) > 0 OR instr(record, ?) > 0)",
                       (digest, digest, "\\u"))
    for text, plain in found:
        if not plain and (type(digest) is not str or digest not in _unescaped(text)):
            continue  # read for its \u escape alone: it does not name this digest, whole or damaged
        try:
            held = json.loads(text.decode("utf-8"), object_pairs_hook=_Members)
        except (ValueError, TypeError, AttributeError, RecursionError):
            return True  # the row's state says refused and its text names the digest: damage never lifts a veto
        own = [value for name, value in held if name == "digest"] if type(held) is _Members else []
        if len(own) != 1 or type(own[0]) is not str or not _DIGEST.fullmatch(own[0]) or own[0] == digest:
            return True  # a record whose own digest is missing, written twice, empty or cut short is damage as well
    return False


# The ends declared on each store in this process. A plugin gate given an event store declares here, for as long
# as it lives, the figure after which it ends a record of its source: the earlier of its deadline and its stall
# time. Held per process, because an event store has one writer process (EVENTS takes a file lock on it).
_ENDS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()  # the declaring gate -> (store, source, seconds)
_ENDS_LOCK = threading.Lock()


def declare_end(store, reader, source: str, seconds: int) -> None:
    """``reader``, the declaring gate, ends every record of ``source`` on ``store`` at its request time plus
    ``seconds``, for as long as it lives. The shortest end declared on a store is the one every gate and every
    consumer of it enforces (``end_of``); the queue's answer path reads the record's stored ``expires_at``.
    ``seconds`` is a whole number of at least one, else ``timeout``: a NaN would order before no other figure and
    so lift the shorter end of every gate on the store. ``source`` is one of the two, else ``source``: an end for a
    word no record has would end nothing."""
    if type(source) is not str or source not in ("engine_tool", "plugin_effect"):
        raise ApprovalRefused("source")
    if type(seconds) is not int or seconds < 1:
        raise ApprovalRefused("timeout")
    with _ENDS_LOCK:
        _ENDS[reader] = (store, source, seconds)


def end_of(store, record: dict) -> int:
    """The moment (epoch milliseconds) a record ends for every gate and every consumer of ``store`` (each gate's
    read and take, and the queue's ``consume``; the queue's answer path reads the record's stored ``expires_at``
    instead): its own ``expires_at``, or, if earlier, its request time plus the shortest end a living gate
    declared for its source on that store. What an end has already written (an ``expired`` record) stays so: a
    longer figure declared later brings nothing back."""
    end = milliseconds(record["expires_at"])
    with _ENDS_LOCK:
        figures = [seconds for held, source, seconds in list(_ENDS.values())
                   if held is store and source == record["source"]]
    if figures:
        end = min(end, milliseconds(record["requested_at"]) + min(figures) * 1000)
    return end


def past_deadline(store, record: dict, now_ms: int) -> bool:
    """Whether an approved record's end has come (``end_of``): at that moment or after it nothing carries it out.
    ``now_ms`` is a whole number, else ``timestamp``: no end ever comes for a clock that reads NaN or -inf."""
    if type(now_ms) is not int:
        raise ApprovalRefused("timestamp")
    return record["state"] == "approved" and now_ms >= end_of(store, record)


def consume_in(tx, record: dict, kept, revision, digest, binding, now_ms: int, *, store) -> tuple:
    """Consume a record inside the caller's transaction: THE one place it is done, by whichever consumer (the
    approval queue's ``consume``, the plugin gate's ``take``), so two consumers of one record never disagree and
    a later one cannot leave a rule out. ``store`` is the event store ``tx`` belongs to: the end read here is the
    one every gate and every consumer of it enforces.

    An approved record whose end has come (``now_ms`` at or after ``end_of(store, record)``: its own deadline, or
    its request time plus a shorter end a gate on the store declared) is written ``expired``
    here, with ``approval.answered`` (approval.v1 keeps no answer on an expired record; the event written when it
    was approved still says who approved it), and refused ``approval_expired``. An approved record whose effect
    was refused on this store (vetoed through a gate, or denied through the queue) is refused ``approval_vetoed``
    and nothing is written. Both are read here, in the transaction that would mark it consumed, so a deadline or
    a veto that commits before it is never missed. Then ``model.consume`` holds its own rules (state, revision,
    digest, binding), raising its typed refusal, and the record is written ``consumed``.

    Returns ``(None, the consumed record)``, or ``(code, the record as it now stands)``: the caller raises the
    refusal only once its transaction has ended, so an expiry that was due is kept."""
    if past_deadline(store, record, now_ms):
        ended = dict(record, state="expired", answered_by=None, answer=None, answered_at=None)
        save(tx, ended, answered=True)
        return "approval_expired", ended
    if record["state"] == "approved" and vetoed(tx, record["digest"]):
        return "approval_vetoed", record
    consumed = model.consume(record, kept, revision, digest, binding)
    save(tx, consumed)
    return None, consumed


def mark_shown(tx, approval_id: str) -> None:
    tx.execute("UPDATE approvals_records SET shown = 1 WHERE approval_id = ?", (approval_id,))


def pending(tx) -> list:
    return [row[0] for row in tx.execute("SELECT approval_id FROM approvals_records WHERE state = 'pending' "
                                         "ORDER BY expires_ms, approval_id")]


def due(tx, now_ms: int) -> list:
    """Pending requests whose deadline has come (``expires_at`` at or before now), and every one whose deadline
    column is no whole number: it would never come, and reading the row sets it aside."""
    return [row[0] for row in tx.execute("SELECT approval_id FROM approvals_records WHERE state = 'pending' "
                                         "AND (expires_ms <= ? OR typeof(expires_ms) != 'integer') "
                                         "ORDER BY expires_ms, approval_id", (now_ms,))]


def next_deadline(tx):
    rows = tx.execute("SELECT MIN(expires_ms) FROM approvals_records WHERE state = 'pending'")
    first = rows[0][0] if rows else None
    return first if first is None or type(first) is int else 0  # a damaged deadline is due now (``due``)


def unshown(tx) -> list:
    """Pending requests that committed but whose surfaces were never told (the daemon stopped in between)."""
    return [row[0] for row in tx.execute("SELECT approval_id FROM approvals_records WHERE state = 'pending' "
                                         "AND shown = 0 ORDER BY expires_ms, approval_id")]


def list_summaries(tx, *, session_id=None, state=None, limit: int = 100, after: str | None = None) -> tuple:
    """Summaries (never a whole record, never a binding), in approval-id order, from just after ``after``."""
    clauses, params = [], []
    if session_id is not None:
        clauses.append("log_id = ?")
        params.append(session_id)
    if state is not None:
        clauses.append("state = ?")
        params.append(state)
    if after is not None:
        clauses.append("approval_id > ?")
        params.append(after)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = tx.execute(_ROW + where
                      + (" AND " if where else " WHERE ") + "state != 'unreadable' ORDER BY approval_id LIMIT ?",
                      (*params, limit + 1))
    summaries = []
    for row in rows[:limit]:
        try:
            summaries.append(summary_of(_kept(*row)))
        except ApprovalRefused:  # an unreadable row cannot be shown or answered
            log.error("approval %s cannot be read; left out of the list", row[0])
    more = len(rows) > limit
    return summaries, (rows[limit - 1][0] if more and rows[:limit] else None)
