"""Lease-checked provenance DAG and compare-and-swap file claims."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from collections.abc import Sequence
from contextlib import contextmanager, nullcontext, suppress
from dataclasses import dataclass

from recursion_core.fleet.taint_airlock import (
    _deferred_keep, _joint_gate, _note_deferred, _ordered_airlocks, _propagate_deferred,
    _restore_value, _snapshot_frame, _track_airlock,
)

E_BB_SQLITE_WAL_AFFECTED = "E_BB_SQLITE_WAL_AFFECTED"
E_BB_APPEND_ONLY = "E_BB_APPEND_ONLY"
E_BB_LEASE = "E_BB_LEASE"
E_BB_CLAIM_CONFLICT = "E_BB_CLAIM_CONFLICT"
E_BB_READONLY_AGENT = "E_BB_READONLY_AGENT"
E_BB_SCHEMA = "E_BB_SCHEMA"
E_BB_FENCED = "E_BB_FENCED"
SCALEMAS_TOP_K = 4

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
  labels    INTEGER NOT NULL CHECK (labels > 0),  -- bit0 UNTRUSTED_WEB bit1 UNTRUSTED_REPO
                                                  -- bit2 TOOL_OUTPUT bit3 SECRET_ADJACENT
  at_ms     INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS bb_taint_by_entry ON bb_taint(entry_id, labels);
CREATE TABLE IF NOT EXISTS bb_claim(           -- the ONLY mutable table; CAS updates only
  path_sha256 BLOB PRIMARY KEY CHECK (length(path_sha256) = 32), holder TEXT,
  lease_until_ms INTEGER NOT NULL DEFAULT 0, claim_epoch INTEGER NOT NULL DEFAULT 0) STRICT, WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS bb_entry_ro_u BEFORE UPDATE ON bb_entry BEGIN SELECT RAISE(ABORT,'E_BB_APPEND_ONLY'); END;
CREATE TRIGGER IF NOT EXISTS bb_entry_ro_d BEFORE DELETE ON bb_entry BEGIN SELECT RAISE(ABORT,'E_BB_APPEND_ONLY'); END;
CREATE TRIGGER IF NOT EXISTS bb_edge_ro_u  BEFORE UPDATE ON bb_edge  BEGIN SELECT RAISE(ABORT,'E_BB_APPEND_ONLY'); END;
CREATE TRIGGER IF NOT EXISTS bb_edge_ro_d  BEFORE DELETE ON bb_edge  BEGIN SELECT RAISE(ABORT,'E_BB_APPEND_ONLY'); END;
CREATE TRIGGER IF NOT EXISTS bb_taint_ro_u BEFORE UPDATE ON bb_taint BEGIN SELECT RAISE(ABORT,'E_BB_APPEND_ONLY'); END;
CREATE TRIGGER IF NOT EXISTS bb_taint_ro_d BEFORE DELETE ON bb_taint BEGIN SELECT RAISE(ABORT,'E_BB_APPEND_ONLY'); END;
"""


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


def _path_digest(path_key):
    if not isinstance(path_key, str) or not path_key:
        raise BlackboardError(E_BB_SCHEMA)
    return hashlib.sha256(path_key.encode()).digest()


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

    def _restore(self, frame, air, keep=None):
        # Compare positions as well as ids: a subsequent quarantine cannot
        # invalidate an earlier discovery from a committed row.
        backwards = range(len(frame) - 1, -1, -1)
        inserted = {frame[i][1] for i in backwards if frame[i][0] == "inserted"}
        writes = {frame[i][1]: i for i in backwards if frame[i][0] in ("inserted", "db_taint", "quarantine")}
        for i, (op, key, *_) in enumerate(frame):
            if op == "db_taint":
                with suppress(sqlite3.Error):
                    for child in self.descendants(key):
                        writes[child] = min(writes.get(child, len(frame)), i)
        keep = {} if keep is None else dict(keep)
        masks, retained = {}, []
        for i in backwards:
            op, key, *args = frame[i]
            if op in ("reader", "context"):
                # A read cannot be undone. Only an aborted insert frees its row id.
                mapping = self._readers if op == "reader" else air._contexts
                row = key if op == "reader" else args[0]
                if row in inserted:
                    mapping[key].discard(args[0])
                if not mapping[key] and (op == "reader" or row is None):
                    del mapping[key]
                elif row not in inserted:
                    retained.append(frame[i])
            elif op in ("state", "quarantine"):
                store, agent, old, added = args
                slot = id(store), agent
                if i < writes.get(key, len(frame)):
                    # Preserve even an external reassertion of a provisional bit.
                    keep[slot] = keep.get(slot, 0) | (added or 0)
                    retained.append(frame[i])
                    continue
                if op == "state" and isinstance(store, dict) and isinstance(key, int) and key not in inserted:
                    # A surviving row can still carry labels from other ancestors.
                    if key not in masks:
                        masks[key] = 0
                        with suppress(BlackboardError, sqlite3.Error):
                            masks[key] = self.effective_taint(key)
                    committed = masks[key]
                    if committed and (added is not None or store is air._discovered):
                        keep[slot] = keep.get(slot, 0) | committed
                        retained.append((op, key, store, agent, old, committed if added is not None else None))
                _restore_value(store, agent, old, added, keep.get(slot))
        if self._depth > 1:
            # Preserve chronological order for another rollback at the parent level.
            self._undo[-2].extend(reversed(retained))
        elif air is not None and air._deferred and retained:
            _propagate_deferred(air, retained)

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
            self._restore(frame, air, _deferred_keep(air, snap, post))

    @contextmanager
    def transaction(self):
        with self._joint_lock() as air:
            nested = self._depth > 0
            if nested and (self._aborted or not self.conn.in_transaction):
                raise BlackboardError(E_BB_SCHEMA, "outer transaction aborted")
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
                if not nested and air is not None and air._deferred:
                    _propagate_deferred(air, frame)
            except BaseException as exc:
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
                        self._restore(frame, air)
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
            if not isinstance(labels, int) or not 0 <= labels < 2**63:
                raise BlackboardError(E_BB_SCHEMA, "invalid taint")
            self._note(self._agent_taint, agent_id, int(labels), self._agent_taint.get(agent_id))
            self._agent_taint[agent_id] = self._agent_taint.get(agent_id, 0) | int(labels)

    def fence_agents(self, agents):
        with self._lock:
            for agent in agents:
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
            if (not isinstance(author, str) or not author.startswith(("agent:", "host:", "human:"))
                    or type(ttl_ms) is not int or ttl_ms <= 0):
                raise BlackboardError(E_BB_LEASE)
            lease = BBLease(author, self.epoch, self._clock() + ttl_ms, os.urandom(16).hex())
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

    def _require_lease(self, author, lease):
        if (not isinstance(lease, BBLease) or lease.author != author or lease.epoch != self.epoch
                or self._leases.get(lease.lease_id) != lease or self._clock() > lease.expires_at_ms):
            raise BlackboardError(E_BB_LEASE)

    def _insert(self, entry_type, author, body):
        from recursion_core.control.methods import canonical_text
        try:
            raw = canonical_text(body).encode("utf-8")
            if len(raw) > 262144:
                raise BlackboardError(E_BB_SCHEMA, "body exceeds 256 KiB")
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
            if not isinstance(taint_labels, int) or not 0 <= taint_labels < 2**63:
                raise BlackboardError(E_BB_SCHEMA, "invalid taint")
            child = self._insert(entry_type, author, body)
            self.conn.executemany("INSERT INTO bb_edge(child_id,parent_id) VALUES (?,?)",
                                  ((child, parent) for parent in parent_ids))
            # Include retroactive taints on ancestors, even when a parent predates discovery.
            if combined := int(taint_labels) | self.effective_taint(child) | self.agent_taint(author):
                self.record_taint(child, combined, lease=lease)
            return child

    def record_taint(self, entry_id, labels, *, lease=None):
        with self.transaction():
            self._require_lease(getattr(lease, "author", None), lease)
            if not isinstance(labels, int) or not 0 < labels < 2**63:
                raise BlackboardError(E_BB_SCHEMA, "invalid taint")
            self.conn.execute("INSERT INTO bb_taint(entry_id,labels,at_ms) VALUES (?,?,?)",
                              (entry_id, int(labels), self._clock()))
            self._undo[-1].append(("db_taint", entry_id))

    def readers_of(self, entry_id):
        with self._lock:
            return tuple(self._readers.get(entry_id, ()))

    def read_since(self, since_id=0, limit=100, *, reader=None):
        # An attached airlock joins this transaction for the entire batch.
        with self.transaction() if reader is not None else self._lock:
            # Skip lineage queries only when the same SQLite snapshot has no taint events.
            rows = self.conn.execute("""SELECT entry_id,type,author,body_jcs,created_ms,EXISTS(SELECT 1 FROM bb_taint)
                FROM bb_entry WHERE entry_id > ? ORDER BY entry_id LIMIT ?""", (since_id, max(0, min(limit, 1000))))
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

    def descendants(self, entry_id: int) -> list[int]:
        with self._lock:
            return [row[0] for row in self.conn.execute("""WITH RECURSIVE d(id) AS (
                SELECT child_id FROM bb_edge WHERE parent_id=?
                UNION SELECT child_id FROM bb_edge JOIN d ON parent_id=d.id)
                SELECT id FROM d ORDER BY id""", (entry_id,))]

    def ancestors(self, entry_id: int) -> list[int]:
        with self._lock:
            return [row[0] for row in self.conn.execute("""WITH RECURSIVE a(id) AS (
                SELECT parent_id FROM bb_edge WHERE child_id=?
                UNION SELECT parent_id FROM bb_edge JOIN a ON child_id=a.id)
                SELECT id FROM a ORDER BY id""", (entry_id,))]

    def effective_taint(self, entry_id: int) -> int:
        with self._lock:
            labels = None
            for (mask,) in self.conn.execute("""WITH RECURSIVE a(id) AS (
                SELECT entry_id FROM bb_entry WHERE entry_id=?
                UNION SELECT parent_id FROM bb_edge JOIN a ON child_id=a.id)
                SELECT COALESCE(labels,0) FROM a LEFT JOIN bb_taint ON entry_id=a.id""", (entry_id,)):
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
            if not isinstance(ranked_agents, Sequence) or isinstance(ranked_agents, (str, bytes)):
                raise BlackboardError(E_BB_SCHEMA)
            ranked = tuple(ranked_agents)
            if (any(not isinstance(a, str) or not a.startswith("agent:") for a in ranked)
                    or len(set(ranked)) != len(ranked)):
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
        if not isinstance(holder, str) or not holder or type(lease_ms) is not int or lease_ms <= 0:
            raise BlackboardError(E_BB_SCHEMA)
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
        if not isinstance(holder, str) or not holder or type(claim_epoch) is not int or claim_epoch <= 0:
            raise BlackboardError(E_BB_SCHEMA)
        with self.transaction():
            self._require_lease(holder, lease)
            self._require_not_fenced(holder)
            return self._release(_path_digest(path_key), holder, claim_epoch, "release")

    def revoke_claims_for_holders(self, holders):
        with self.transaction():
            affected = set(holders)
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
            if name == "bb.append":
                return self.append(lease=lease, **args)
            if name == "bb.read_since":
                with self._joint_lock():
                    self._require_lease(getattr(lease, "author", None), lease)
                    self._require_not_fenced(lease.author)
                    if "reader" in args:
                        raise BlackboardError(E_BB_SCHEMA)
                    return self.read_since(reader=lease.author, **args)
            if name == "bb.taint_query":
                return self.effective_taint(**args)
            if name == "bb.claim":
                if "active_agents" in args or "selected_agents" in args:
                    raise BlackboardError(E_BB_SCHEMA)
                return self.claim(lease=lease, **args)
            if name == "bb.release":
                return self.release_claim(lease=lease, **args)
        except (KeyError, TypeError, ValueError) as exc:
            raise BlackboardError(E_BB_SCHEMA) from exc
        raise BlackboardError(E_BB_SCHEMA, "unknown tool")
