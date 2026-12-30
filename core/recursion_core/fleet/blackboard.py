"""Lease-checked provenance DAG and compare-and-swap file claims."""
from __future__ import annotations

import hashlib, json, os, sqlite3, threading, time
from collections.abc import Sequence
from contextlib import contextmanager, nullcontext, suppress
from dataclasses import dataclass
from itertools import islice

from recursion_core.fleet.taint_airlock import (
    TaintLabel, _deferred_keep, _joint_gate, _note_deferred, _ordered_airlocks, _propagate_deferred,
    _restore_frame, _snapshot_frame, _track_airlock,
)

E_BB_SQLITE_WAL_AFFECTED = "E_BB_SQLITE_WAL_AFFECTED"
E_BB_APPEND_ONLY = "E_BB_APPEND_ONLY"
E_BB_LEASE = "E_BB_LEASE"
E_BB_CLAIM_CONFLICT = "E_BB_CLAIM_CONFLICT"
E_BB_READONLY_AGENT = "E_BB_READONLY_AGENT"
E_BB_SCHEMA = "E_BB_SCHEMA"
E_BB_FENCED = "E_BB_FENCED"
SCALEMAS_TOP_K = 4
MAX_BODY_BYTES = 262_144

SCHEMA = """
PRAGMA page_size = 4096; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON; PRAGMA recursive_triggers = ON;
CREATE TABLE IF NOT EXISTS bb_entry(entry_id INTEGER PRIMARY KEY,
  type       TEXT NOT NULL CHECK (type IN ('fact','plan','result','claim_audit','retraction')),
  author     TEXT NOT NULL CHECK (author GLOB 'agent:*' OR author GLOB 'human:*' OR author GLOB 'host:*'),
  body_jcs   BLOB NOT NULL CHECK (length(body_jcs) <= 262144),
  body_sha256 BLOB NOT NULL CHECK (length(body_sha256) = 32),
  created_ms INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS bb_edge(            -- provenance DAG, append-only
  child_id  INTEGER NOT NULL REFERENCES bb_entry(entry_id),
  parent_id INTEGER NOT NULL REFERENCES bb_entry(entry_id),
  CHECK (parent_id < child_id), PRIMARY KEY (child_id, parent_id)) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS bb_taint(taint_id INTEGER PRIMARY KEY,  -- append-only taint events
  entry_id  INTEGER NOT NULL REFERENCES bb_entry(entry_id),
  labels    INTEGER NOT NULL CHECK (labels > 0),  -- taint_airlock.TaintLabel bits
  at_ms     INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS bb_taint_by_entry ON bb_taint(entry_id, labels);
CREATE TABLE IF NOT EXISTS bb_claim(           -- the ONLY mutable table; CAS updates only
  path_sha256 BLOB PRIMARY KEY CHECK (length(path_sha256) = 32), holder TEXT,
  lease_until_ms INTEGER NOT NULL DEFAULT 0, claim_epoch INTEGER NOT NULL DEFAULT 0) STRICT, WITHOUT ROWID;
""" + "".join(f"CREATE TRIGGER IF NOT EXISTS {table}_ro_{op[0].lower()} BEFORE {op} ON {table} "
              "BEGIN SELECT RAISE(ABORT,'E_BB_APPEND_ONLY'); END;\n"
              for table in ("bb_entry", "bb_edge", "bb_taint") for op in ("UPDATE", "DELETE"))


class BlackboardError(RuntimeError):
    def __init__(self, error_code: str, detail: str = ""):
        self.code, self.detail = error_code, detail
        super().__init__(error_code, detail)


@dataclass(frozen=True)
class BBLease:
    author: str
    epoch: int
    expires_at_ms: int
    lease_id: str


def _whole(value, low=1, high=2**53 - 1):
    # SQLite stores True and "1" as row 1, and overflows past 64 bits.
    if type(value) is not int or not low <= value <= high:
        raise BlackboardError(E_BB_SCHEMA, "whole number out of range")
    return value


def _labels(value, low=1):
    return _whole(value.value if type(value) is TaintLabel else value, low, 2**63 - 1)


def _names(values):
    # A lone str would iterate as its characters and name nobody.
    names = (None,) if isinstance(values, (str, bytes)) else tuple(values)
    if any(type(name) is not str or not name for name in names):
        raise BlackboardError(E_BB_SCHEMA, "exact names required")
    return names


def _check_body(body):
    # Charge every visit before encoding. Shared containers can expand exponentially.
    pending, room = [body], MAX_BODY_BYTES
    while pending:
        kind = type(item := pending.pop())
        sized = kind is str or kind is dict or kind is list or kind is tuple
        room -= len(item) + 1 if sized else 1
        if room < 0 or not sized and isinstance(item, (str, dict, list, tuple)):
            raise BlackboardError(E_BB_SCHEMA, "body is not plain JSON within 256 KiB")
        if kind is not str and sized:
            pending.extend((*item, *item.values()) if kind is dict else item)


def _path_digest(path_key):
    # An undecodable file name holds surrogates and is still one claimable path.
    return hashlib.sha256(_names((path_key,))[0].encode("utf-8", "surrogatepass")).digest()


class Blackboard:
    def __init__(self, path=":memory:", *, clock_ms=None, airlock=None):
        self._lock = threading.RLock()
        self._sp, self._depth, self._aborted = 0, 0, False
        self._owner = self._airlock = None
        self._undo: list[list[tuple]] = []
        self._deferred_undo: list[tuple[list[tuple], object, dict, dict]] = []
        self._source = None, None
        self._clock = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self._leases, self._agent_order, self._ranking = {}, {}, ()
        self.attach_airlock(airlock)
        self._agent_taint: dict[str, int] = {}
        self._fenced: set[str] = set()
        self._readers: dict[int, set[str]] = {}
        self.epoch = 1
        from recursion_core.events.db import sqlite_wal_affected
        if sqlite_wal_affected(sqlite3.sqlite_version):
            raise BlackboardError(E_BB_SQLITE_WAL_AFFECTED, sqlite3.sqlite_version)
        self.conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        try:
            self.conn.executescript(SCHEMA)
        except BaseException:
            self.close()
            raise

    def close(self):
        with self._lock:
            self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def _note(self, store, agent, added, old):
        # A context read mirrors the airlock's entire mask and fence back
        # to us. Only the row's own labels and newly imported bits are fresh.
        source, mask = self._source
        if mask is not None and store is self._agent_taint:
            added = mask | (added & ~(old or 0))
        if self._undo and added != 0 and not (source and old and store is self._fenced):
            self._undo[-1].append(("state", source, store, agent, old, added))
        if not self._undo and self._deferred_undo and added != 0:
            _note_deferred((self._deferred_undo[-1][3],), store, agent, None if isinstance(store, set) else added)

    @contextmanager
    def _joint_lock(self, extra=None):
        # Serialize joint entry ahead of airlock and board locks.
        with _joint_gate():
            air = self._airlock
            with _ordered_airlocks(air, extra), self._lock:
                yield air

    def _recover(self):
        # An interrupt can outlast both rollback attempts. Restore memory only
        # after SQLite has discarded the writes, while the original airlock is held.
        if self.conn.in_transaction:
            self.conn.rollback()
        while self._deferred_undo:
            frame, air, snap, post = self._deferred_undo.pop()
            if air is not None:
                # Two stuck boards can have equal (even empty) dictionaries.
                air._deferred[:] = [pending for pending in air._deferred if pending is not post]
            _restore_frame(self, frame, air, _deferred_keep(air, snap, post))

    @contextmanager
    def transaction(self):
        with self._joint_lock() as air:
            nested = self._depth > 0
            if nested and (self._aborted or not self.conn.in_transaction):
                raise BlackboardError(E_BB_SCHEMA, "outer transaction aborted")
            if nested and air is not None and (not air._bb_stack or air._bb_stack[-1] is not self):
                raise BlackboardError(E_BB_SCHEMA, "cannot re-enter board under sibling transaction")
            if not nested:
                self._recover()
            self._sp += int(nested)
            savepoint = f"bb_sp_{self._sp}"
            self.conn.execute(f"SAVEPOINT {savepoint}" if nested else "BEGIN IMMEDIATE")
            self._owner = threading.get_ident()
            self._depth, self._aborted = self._depth + 1, False
            self._undo.append(frame := [])
            source, stack = self._source, air._bb_stack if air is not None else []
            stack.append(self)
            committed = False
            try:
                # Only the outer scope may let sqlite3 commit or roll back
                # the connection. A savepoint is released independently.
                with nullcontext() if nested else self.conn:
                    yield
                    if self._aborted or not self.conn.in_transaction:
                        raise BlackboardError(E_BB_SCHEMA, "outer transaction aborted")
                    if nested:
                        self.conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                        self._undo[-2].extend(frame)
                committed = True
                if not nested:
                    _propagate_deferred(air, frame, self)
            except BaseException as exc:
                if committed:
                    raise
                try:
                    if nested and not self._aborted and self.conn.in_transaction:
                        # Allow outer commit only after both cleanup statements succeed.
                        self._aborted = True
                        self.conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                        self.conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                        self._aborted = False
                finally:
                    if (not nested or self._aborted) and self.conn.in_transaction:
                        with suppress(sqlite3.Error):
                            self.conn.rollback()
                    if not self.conn.in_transaction or (nested and not self._aborted):
                        _restore_frame(self, frame, air)
                    elif nested:
                        # Keep tracking the rows until a full rollback succeeds.
                        self._undo[-2].extend(frame)
                    else:
                        snap, post = _snapshot_frame(frame), {}
                        self._deferred_undo.append((frame, air, snap, post))
                        if air is not None:
                            air._deferred.append(post)
                if isinstance(exc, sqlite3.IntegrityError):
                    raise BlackboardError(E_BB_APPEND_ONLY if str(exc) == E_BB_APPEND_ONLY else E_BB_SCHEMA) from exc
                raise
            finally:
                self._source = source
                stack.pop()
                self._undo.pop()
                self._depth -= 1
                if not self._depth:
                    self._owner = None

    def attach_airlock(self, airlock):
        if self._depth and self._owner == threading.get_ident():
            raise BlackboardError(E_BB_SCHEMA, "cannot attach airlock in transaction")
        with self._joint_lock(airlock):
            if self._depth:
                raise BlackboardError(E_BB_SCHEMA, "cannot attach airlock in transaction")
            if self._deferred_undo:
                self._recover()
            _track_airlock(airlock)
            self._airlock = airlock

    def record_agent_taint(self, agent_id, labels):
        with self._lock:
            agent_id, labels = _names((agent_id,))[0], _labels(labels, 0)
            self._note(self._agent_taint, agent_id, labels, self._agent_taint.get(agent_id))
            self._agent_taint[agent_id] = self._agent_taint.get(agent_id, 0) | labels

    def fence_agents(self, agents):
        with self._lock:
            for agent in _names(agents):
                self._note(self._fenced, agent, True, agent in self._fenced)
                self._fenced.add(agent)

    def agent_taint(self, agent_id) -> int:
        with self._joint_lock() as air:
            return self._agent_taint.get(agent_id, 0) | (air.agent_taint(agent_id) if air is not None else 0)

    def is_fenced(self, agent_id) -> bool:
        with self._joint_lock() as air:
            return agent_id in self._fenced or air is not None and air.is_fenced(agent_id)

    def _require_not_fenced(self, author):
        if self.is_fenced(author):
            raise BlackboardError(E_BB_FENCED)

    def issue_lease(self, author, ttl_ms=60_000) -> BBLease:
        with self._lock:
            if (type(author) is not str or not author.startswith(("agent:", "host:", "human:"))
                    or not author.isprintable() or type(ttl_ms) is not int or not 0 < ttl_ms < 2**53):
                raise BlackboardError(E_BB_LEASE)
            now = self._clock()
            # Two checks per insertion keep expired leases from accumulating.
            for key in tuple(islice(self._leases, 2)):
                self._live(key, now)
            lease = BBLease(author, self.epoch, now + ttl_ms, os.urandom(16).hex())
            self._leases[lease.lease_id] = lease
            if author.startswith("agent:"):
                self._agent_order.setdefault(author, len(self._agent_order))
            return lease

    def advance_epoch(self):
        with self._lock:
            self.epoch += 1
            self._leases.clear()
            self._agent_order.clear()
            self._ranking = ()
            return self.epoch

    def revoke_lease(self, lease):
        with self._lock:
            self._leases.pop(lease.lease_id, None)

    def _live(self, lease_id, now):
        # Expiry is final: a clock rollback cannot revive a dropped lease. A live one goes behind the unchecked.
        held = self._leases.pop(lease_id, None)
        if held is None or now > held.expires_at_ms:
            return None
        self._leases[lease_id] = held
        return held

    def _require_lease(self, author, lease):
        # A subclass is asked first by ==, so it could claim to equal any lease, even None.
        exact = type(lease) is BBLease and type(lease.lease_id) is str
        held = self._live(lease.lease_id, self._clock()) if exact else None
        if held is None or held != lease or type(author) is not str or held.author != author or held.epoch != self.epoch:
            raise BlackboardError(E_BB_LEASE)

    def _insert(self, entry_type, author, body):
        from recursion_core.control.methods import canonical_text
        try:
            _check_body(body)
            # Escapes can still lengthen the text. The table's CHECK holds the exact limit.
            raw = canonical_text(body).encode("utf-8")
        except (TypeError, ValueError, RecursionError, OverflowError) as exc:
            raise BlackboardError(E_BB_SCHEMA, "invalid canonical body") from exc
        item = self.conn.execute(
            "INSERT INTO bb_entry(type,author,body_jcs,body_sha256,created_ms) VALUES (?,?,?,?,?)",
            (entry_type, author, raw, hashlib.sha256(raw).digest(), self._clock())).lastrowid
        self._undo[-1].append(("inserted", item))
        return item

    def append(self, entry_type, author, body, *, lease=None, parent_ids=(), taint_labels=0) -> int:
        with self.transaction():
            self._require_lease(author, lease)
            self._require_not_fenced(author)
            taint_labels = _labels(taint_labels, 0)
            child = self._insert(_names((entry_type,))[0], author, body)
            self.conn.executemany("INSERT INTO bb_edge(child_id,parent_id) VALUES (?,?)",
                                  ((child, _whole(parent)) for parent in parent_ids))
            # Include retroactive taints on ancestors, even when a parent predates discovery.
            if combined := taint_labels | self.effective_taint(child) | self.agent_taint(author):
                self.record_taint(child, combined, lease=lease)
            return child

    def record_taint(self, entry_id, labels, *, lease=None):
        with self.transaction():
            self._require_lease(getattr(lease, "author", None), lease)
            self.conn.execute("INSERT INTO bb_taint(entry_id,labels,at_ms) VALUES (?,?,?)",
                              (_whole(entry_id), _labels(labels), self._clock()))
            self._undo[-1].append(("db_taint", entry_id))

    def readers_of(self, entry_id):
        with self._lock:
            return tuple(self._readers.get(entry_id, ()))

    def read_since(self, since_id=0, limit=100, *, reader=None):
        window = _whole(since_id, 0), min(_whole(limit, 0), 1000)
        reader = reader if reader is None else _names((reader,))[0]
        # An attached airlock joins this transaction for the entire batch.
        with self.transaction() if reader is not None else self._lock:
            # Skip lineage queries only when the same SQLite snapshot has no taint events.
            rows = self.conn.execute("""SELECT entry_id,type,author,body_jcs,created_ms,EXISTS(SELECT 1 FROM bb_taint)
                FROM bb_entry WHERE entry_id > ? ORDER BY entry_id LIMIT ?""", window)
            entries = [dict(entry_id=i, type=t, author=a, body=json.loads(b), created_ms=ms,
                            taint_labels=self.effective_taint(i) if taints else 0) for i, t, a, b, ms, taints in rows]
            if reader is not None:
                for entry in entries:
                    item = entry["entry_id"]
                    if reader not in (readers := self._readers.setdefault(item, set())):
                        self._undo[-1].append(("reader", item, reader))
                        readers.add(reader)
                    self._source = item, entry["taint_labels"]
                    if self._airlock is not None:
                        self._airlock.record_context_read(reader, item, blackboard=self)
                    elif entry["taint_labels"]:
                        self.record_agent_taint(reader, entry["taint_labels"])
            return entries

    def _closure(self, entry_id, near, far):
        with self._lock:
            return [row[0] for row in self.conn.execute(f"""WITH RECURSIVE c(id) AS (
                SELECT {far} FROM bb_edge WHERE {near}=? UNION SELECT {far} FROM bb_edge JOIN c ON {near}=c.id)
                SELECT id FROM c ORDER BY id""", (_whole(entry_id),))]

    def descendants(self, entry_id: int) -> list[int]:
        return self._closure(entry_id, "parent_id", "child_id")

    def ancestors(self, entry_id: int) -> list[int]:
        return self._closure(entry_id, "child_id", "parent_id")

    def effective_taint(self, entry_id: int) -> int:
        with self._lock:
            labels = None
            for (mask,) in self.conn.execute("""WITH RECURSIVE a(id) AS (
                SELECT entry_id FROM bb_entry WHERE entry_id=?
                UNION SELECT parent_id FROM bb_edge JOIN a ON child_id=a.id)
                SELECT COALESCE(labels,0) FROM a LEFT JOIN bb_taint ON entry_id=a.id""", (_whole(entry_id),)):
                labels = (labels or 0) | mask
            if labels is None:
                raise BlackboardError(E_BB_SCHEMA, "unknown entry")
            return labels

    def _audit(self, op, digest, holder, epoch):
        self._insert("claim_audit", "host:claims",
                     dict(operation=op, path_sha256=digest.hex(), holder=holder, claim_epoch=epoch))

    def set_scalemas_ranking(self, ranked_agents: Sequence[str], *, host_lease: BBLease):
        with self._joint_lock():
            author = getattr(host_lease, "author", None)
            self._require_lease(author, host_lease)
            if not author.startswith(("host:", "human:")):
                raise BlackboardError(E_BB_LEASE)
            self._require_not_fenced(author)
            ranked = _names(ranked_agents if isinstance(ranked_agents, Sequence) else "")
            if len(set(ranked)) != len(ranked) or not all(a.startswith("agent:") for a in ranked):
                raise BlackboardError(E_BB_SCHEMA)
            self._ranking = ranked

    def _require_selected(self, holder, now):
        if not holder.startswith("agent:"):
            return
        active = {lease.author for lease in self._leases.values() if lease.author.startswith("agent:")
                  and lease.epoch == self.epoch and now <= lease.expires_at_ms and not self.is_fenced(lease.author)}
        if len(active) > SCALEMAS_TOP_K:
            order = dict.fromkeys((*self._ranking, *self._agent_order))
            selected = [a for a in order if a in active][:SCALEMAS_TOP_K]
            if holder not in selected:
                raise BlackboardError(E_BB_READONLY_AGENT)

    def claim(self, path_key: str, holder: str, lease_ms: int, *, lease: BBLease | None = None):
        _names((holder,))
        _whole(lease_ms)
        digest = _path_digest(path_key)
        with self.transaction():
            self._require_lease(holder, lease)
            self._require_not_fenced(holder)
            now = self._clock()
            self._require_selected(holder, now)
            self.conn.execute("INSERT OR IGNORE INTO bb_claim(path_sha256) VALUES (?)", (digest,))
            epoch, = self.conn.execute("SELECT claim_epoch FROM bb_claim WHERE path_sha256=?", (digest,)).fetchone()
            changed = self.conn.execute(
                "UPDATE bb_claim SET holder=?, lease_until_ms=?, claim_epoch=claim_epoch+1 "
                "WHERE path_sha256=? AND (holder IS NULL OR lease_until_ms < ?) AND claim_epoch=?",
                (holder, now + lease_ms, digest, now, epoch))
            if changed.rowcount != 1:
                raise BlackboardError(E_BB_CLAIM_CONFLICT)
            self._audit("claim", digest, holder, epoch + 1)
            return epoch + 1

    def _release(self, digest, holder, claim_epoch, operation):
        row = self.conn.execute(
            "UPDATE bb_claim SET holder=NULL, lease_until_ms=0, claim_epoch=claim_epoch+1 "
            "WHERE path_sha256=? AND holder=? AND claim_epoch=? RETURNING claim_epoch",
            (digest, holder, claim_epoch)).fetchone()
        if row is None:
            raise BlackboardError(E_BB_CLAIM_CONFLICT)
        self._audit(operation, digest, holder, row[0])
        return row[0]

    def release_claim(self, path_key: str, holder: str, claim_epoch: int, *, lease: BBLease | None = None):
        _names((holder,))
        _whole(claim_epoch)
        with self.transaction():
            self._require_lease(holder, lease)
            self._require_not_fenced(holder)
            return self._release(_path_digest(path_key), holder, claim_epoch, "release")

    def revoke_claims_for_holders(self, holders):
        with self.transaction():
            affected = set(_names(holders))
            rows = self.conn.execute(
                "SELECT path_sha256, holder, claim_epoch FROM bb_claim WHERE holder IS NOT NULL").fetchall()
            count = 0
            for digest, holder, claim_epoch in rows:
                if holder in affected:
                    self._release(digest, holder, claim_epoch, "revoke")
                    count += 1
            return count

    def handle_mcp_tool(self, headers, body, *, session_id, transport_kind="loopback", lease=None):
        from recursion_core.routes.acp_adapter import validate_mcp_causal_request
        validate_mcp_causal_request(headers, body, session_id=session_id, transport_kind=transport_kind)
        params = body.get("params", {})
        name, args = params.get("name"), params.get("arguments", {})
        if body["method"] != "tools/call" or not isinstance(args, dict):
            raise BlackboardError(E_BB_SCHEMA)
        try:
            # An argument that repeats lease or reader, or that a tool does not declare, is a TypeError.
            if name == "bb.append":
                return self.append(lease=lease, **args)
            if name == "bb.read_since":
                with self._joint_lock():
                    self._require_lease(getattr(lease, "author", None), lease)
                    self._require_not_fenced(lease.author)
                    return self.read_since(reader=lease.author, **args)
            if name == "bb.taint_query":
                return self.effective_taint(**args)
            if name == "bb.claim":
                return self.claim(lease=lease, **args)
            if name == "bb.release":
                return self.release_claim(lease=lease, **args)
        except (KeyError, TypeError, ValueError) as exc:
            raise BlackboardError(E_BB_SCHEMA) from exc
        raise BlackboardError(E_BB_SCHEMA, "unknown tool")
