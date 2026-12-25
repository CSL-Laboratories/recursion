"""The approval queue's durable state, in the event store (lane EVENTS' helper), through the transaction a
caller passes in.

Every function here takes ``tx``, an open transaction of the one event store (``with store.transaction()
as tx``), and opens none of its own: the code that opened it owns it, a method handler gets the
dispatcher's (``ctx.tx``), and the queue's own work opens one at a time. Inside a transaction nothing calls
the registry, the daemon or an engine; drawing and telling a driver happen after the commit.

Tables (declared once per process, ``register_tables("approvals", 1, DDL)``; named ``<lane>_<name>`` by
the Liaison's ruling of Nov 14, 4:03 PM):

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
import threading
import weakref

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.approvals import model
from recursion_core.approvals.model import ApprovalRefused, restored
from recursion_core.approvals.record import milliseconds, shape_problem, summary_of

log = lazy_logger(__name__)

__all__ = ["DDL", "DIGEST_EXPR", "INDEXES", "LANE", "VERSION", "answered_event", "binding_of", "consume_in", "declare",
           "declare_end", "due", "end_of", "insert", "list_summaries", "load", "log_of", "mark_shown", "next_deadline",
           "past_deadline", "pending", "requested_event", "retire_binding", "save", "set_aside", "unresolved_engine",
           "unshown", "vetoed"]

LANE = "approvals"
VERSION = 1
DDL = ("CREATE TABLE approvals_records (approval_id TEXT PRIMARY KEY, state TEXT NOT NULL, "
       "expires_ms INTEGER NOT NULL, log_id TEXT NOT NULL, source TEXT NOT NULL, shown INTEGER NOT NULL, "
       "record TEXT NOT NULL); "
       "CREATE TABLE approvals_bindings (approval_id TEXT PRIMARY KEY, binding TEXT NOT NULL)")
# Indexes on those tables (D46), declared beside them through ``register_indexes``; the lane's VERSION and DDL above
# do not change. An index only makes a query faster: every query below is right on a store without them. A shipped
# name's SQL never changes; a changed index ships under a new name. The digest is read by ONE expression, the same
# text in the index and in ``vetoed``'s query; a record that is not JSON leaves the index instead of failing a write.
DIGEST_EXPR = "CASE WHEN json_valid(record) THEN json_extract(record, '$.digest') END"
INDEXES = (
    ("approvals__ix_pending_deadline",
     "CREATE INDEX approvals__ix_pending_deadline ON approvals_records (expires_ms, approval_id) "
     "WHERE state = 'pending'"),
    ("approvals__ix_veto_digest",
     "CREATE INDEX approvals__ix_veto_digest ON approvals_records (" + DIGEST_EXPR + ") "
     "WHERE source = 'plugin_effect' AND state IN ('vetoed', 'denied')"),
)
# The WHERE terms are those of the partial index, word for word: SQLite uses a partial index only then.
_VETOED = ("SELECT record FROM approvals_records WHERE source = 'plugin_effect' AND state IN ('vetoed', 'denied') "
           "AND " + DIGEST_EXPR + " = ?")


def declare(store) -> bool:
    """Declare the lane's tables (``register_tables``), then its indexes where the store has ``register_indexes``:
    the one declaration both declaring sites make (the queue's ``attach`` and the plugin gate), each behind its own
    ``declare_tables``. True when every index is in place and checked. False on a store without indexes, or when one
    could not be made or checked: every query is still right, only slower. Logged; nothing branches on it."""
    store.register_tables(LANE, VERSION, DDL)
    register = getattr(store, "register_indexes", None)
    if register is None:
        log.info("approvals: this store keeps no indexes; the approvals queries scan the table")
        return False
    made = register(LANE, INDEXES)
    if not made:
        log.warning("approvals: the indexes are not all in place; every approvals query is still right, and slower")
    return made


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


def load(tx, approval_id: str):
    """The record as the core holds it (``restored``), or ``None`` when there is no such row. A row that is
    there but is not a JSON object of approval.v1's shape is ``record_invalid``: it is not an unknown
    approval, and nothing (the deadline worker included) reads its members."""
    rows = tx.execute("SELECT record FROM approvals_records WHERE approval_id = ?", (approval_id,))
    if not rows:
        return None
    try:
        held = json.loads(rows[0][0])
    except (ValueError, TypeError):
        raise ApprovalRefused("record_invalid") from None
    if type(held) is not dict or shape_problem(held) is not None:
        raise ApprovalRefused("record_invalid")
    return restored(held)


def set_aside(tx, approval_id: str) -> None:
    """A row that cannot be read leaves the pending queries: it is never drawn, answered or swept again."""
    tx.execute("UPDATE approvals_records SET state = 'unreadable' WHERE approval_id = ?", (approval_id,))


def retire_binding(tx, approval_id: str) -> None:
    """The private binding of an engine request whose driver is gone: nothing can carry it out through it."""
    tx.execute("DELETE FROM approvals_bindings WHERE approval_id = ?", (approval_id,))


def unresolved_engine(tx) -> list:
    """Engine requests a restart must deal with: still pending, or approved and not carried out."""
    return [row[0] for row in tx.execute("SELECT approval_id FROM approvals_records WHERE source = 'engine_tool' "
                                         "AND state IN ('pending', 'approved') ORDER BY approval_id")]


def binding_of(tx, approval_id: str):
    rows = tx.execute("SELECT binding FROM approvals_bindings WHERE approval_id = ?", (approval_id,))
    if not rows:
        return None
    try:
        return json.loads(rows[0][0])
    except ValueError:
        return None


def save(tx, record: dict, *, answered: bool = False) -> None:
    """Write a changed record back; with ``answered``, append ``approval.answered`` in the same transaction."""
    from recursion_core.approvals.effects import text_of
    tx.execute("UPDATE approvals_records SET state = ?, expires_ms = ?, record = ? WHERE approval_id = ?",
               (record["state"], milliseconds(record["expires_at"]), text_of(record), record["approval_id"]))
    if answered:
        tx.append(answered_event(record))


def vetoed(tx, digest: str) -> bool:
    """Whether the store holds a refused plugin approval for this digest: vetoed through a gate on the store, or
    denied through the approval queue. A veto is final for that intent. Read inside the caller's transaction. The
    digest is read from each record by ``DIGEST_EXPR``, so a store with the index searches it and a store without it
    scans, with the same answer; the record's JSON, checked again below, is the only truth."""
    if not isinstance(digest, str):
        raise TypeError("digest must be a str")
    found = tx.execute(_VETOED, (digest,))
    for (text,) in found:
        try:
            held = json.loads(text)
        except (ValueError, TypeError):
            continue
        if type(held) is dict and held.get("digest") == digest:
            return True
    return False


# The ends declared on each store in this process. A plugin gate given an event store declares here, for as long
# as it lives, the figure after which it ends a record of its source: the earlier of its deadline and its stall
# time. Held per process, because an event store has one writer process (EVENTS takes a file lock on it).
_ENDS: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()  # the declaring gate -> (store, source, seconds)
_ENDS_LOCK = threading.Lock()


def declare_end(store, reader, source: str, seconds: int) -> None:
    """``reader``, the declaring gate, ends every record of ``source`` on ``store`` at its request time plus
    ``seconds``, for as long as it lives. The shortest end declared on a store is the one every gate and every
    consumer of it enforces (``end_of``); the queue's answer path reads the record's stored ``expires_at``."""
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
    """Whether an approved record's end has come (``end_of``): at that moment or after it nothing carries it out."""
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
    """Pending requests whose deadline has come (``expires_at`` at or before now)."""
    return [row[0] for row in tx.execute("SELECT approval_id FROM approvals_records WHERE state = 'pending' "
                                         "AND expires_ms <= ? ORDER BY expires_ms, approval_id", (now_ms,))]


def next_deadline(tx):
    rows = tx.execute("SELECT MIN(expires_ms) FROM approvals_records WHERE state = 'pending'")
    return rows[0][0] if rows else None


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
    rows = tx.execute("SELECT approval_id, record FROM approvals_records" + where
                      + (" AND " if where else " WHERE ") + "state != 'unreadable' ORDER BY approval_id LIMIT ?",
                      (*params, limit + 1))
    summaries = []
    for approval_id, text in rows[:limit]:
        try:
            record = json.loads(text)
            if shape_problem(record) is not None:
                raise ValueError("record_invalid")
            summaries.append(summary_of(record))
        except (ValueError, TypeError, KeyError):  # an unreadable row cannot be shown or answered
            log.error("approval %s cannot be read; left out of the list", approval_id)
    more = len(rows) > limit
    return summaries, (rows[limit - 1][0] if more and rows[:limit] else None)
