"""Lease-checked provenance DAG and compare-and-swap file claims."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from collections.abc import Sequence
from contextlib import contextmanager
from dataclasses import dataclass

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
PRAGMA foreign_keys = ON;
PRAGMA recursive_triggers = ON;
CREATE TABLE IF NOT EXISTS bb_entry(
  entry_id   INTEGER PRIMARY KEY,
  type       TEXT NOT NULL CHECK (type IN ('fact','plan','result','claim_audit','retraction')),
  author     TEXT NOT NULL CHECK (author GLOB 'agent:*' OR author GLOB 'human:*' OR author GLOB 'host:*'),
  body_jcs   BLOB NOT NULL CHECK (length(body_jcs) <= 262144),
  body_sha256 BLOB NOT NULL CHECK (length(body_sha256) = 32),
  created_ms INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS bb_edge(            -- provenance DAG, append-only
  child_id  INTEGER NOT NULL REFERENCES bb_entry(entry_id),
  parent_id INTEGER NOT NULL REFERENCES bb_entry(entry_id),
  CHECK (parent_id < child_id),
  PRIMARY KEY (child_id, parent_id)
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS bb_taint(           -- append-only taint events
  taint_id  INTEGER PRIMARY KEY,
  entry_id  INTEGER NOT NULL REFERENCES bb_entry(entry_id),
  labels    INTEGER NOT NULL CHECK (labels > 0),  -- bit0 UNTRUSTED_WEB bit1 UNTRUSTED_REPO
                                                  -- bit2 TOOL_OUTPUT bit3 SECRET_ADJACENT
  at_ms     INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS bb_claim(           -- the ONLY mutable table; CAS updates only
  path_sha256 BLOB PRIMARY KEY CHECK (length(path_sha256) = 32),
  holder      TEXT,
  lease_until_ms INTEGER NOT NULL DEFAULT 0,
  claim_epoch INTEGER NOT NULL DEFAULT 0
) STRICT, WITHOUT ROWID;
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
        self._clock = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self._leases = {}
        self._agent_order = {}
        self._ranking = ()
        self._airlock = airlock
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

    @contextmanager
    def transaction(self):
        """Serialize writers across connections. Nested writes share the outer transaction."""
        with self._lock:
            if self.conn.in_transaction:
                yield
                return
            try:
                self.conn.execute("BEGIN IMMEDIATE")
                yield
                self.conn.commit()
            except BaseException as exc:
                self.conn.rollback()
                if isinstance(exc, sqlite3.IntegrityError):
                    reason = E_BB_APPEND_ONLY if str(exc) == E_BB_APPEND_ONLY else E_BB_SCHEMA
                    raise BlackboardError(reason) from exc
                raise

    def attach_airlock(self, airlock):
        with self._lock:
            self._airlock = airlock

    def record_agent_taint(self, agent_id, labels):
        with self._lock:
            if not isinstance(labels, int) or not 0 <= labels < 2**63:
                raise BlackboardError(E_BB_SCHEMA, "invalid taint")
            self._agent_taint[agent_id] = self._agent_taint.get(agent_id, 0) | int(labels)

    def fence_agents(self, agents):
        with self._lock:
            self._fenced.update(agents)

    def agent_taint(self, agent_id) -> int:
        with self._lock:
            attached = self._airlock.agent_taint(agent_id) if self._airlock is not None else 0
            return self._agent_taint.get(agent_id, 0) | attached

    def is_fenced(self, agent_id) -> bool:
        with self._lock:
            return agent_id in self._fenced or self._airlock is not None and self._airlock.is_fenced(agent_id)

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
        return self.conn.execute(
            "INSERT INTO bb_entry(type,author,body_jcs,body_sha256,created_ms) VALUES (?,?,?,?,?)",
            (entry_type, author, raw, hashlib.sha256(raw).digest(), self._clock())).lastrowid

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
            writer_taint = self.agent_taint(author)
            combined = int(taint_labels) | self.effective_taint(child) | writer_taint
            if combined:
                self.record_taint(child, combined, lease=lease)
            return child

    def record_taint(self, entry_id, labels, *, lease=None):
        with self.transaction():
            self._require_lease(getattr(lease, "author", None), lease)
            if not isinstance(labels, int) or not 0 < labels < 2**63:
                raise BlackboardError(E_BB_SCHEMA, "invalid taint")
            self.conn.execute("INSERT INTO bb_taint(entry_id,labels,at_ms) VALUES (?,?,?)",
                              (entry_id, int(labels), self._clock()))

    def readers_of(self, entry_id):
        with self._lock:
            return tuple(self._readers.get(entry_id, ()))

    def read_since(self, since_id=0, limit=100, *, reader=None):
        # An attached airlock joins this transaction for the entire batch.
        with self.transaction() if reader is not None else self._lock:
            rows = self.conn.execute("SELECT entry_id,type,author,body_jcs,created_ms FROM bb_entry "
                                     "WHERE entry_id > ? ORDER BY entry_id LIMIT ?", (since_id, max(0, min(limit, 1000))))
            entries = [dict(entry_id=i, type=t, author=a, body=json.loads(b), created_ms=ms,
                            taint_labels=self.effective_taint(i)) for i, t, a, b, ms in rows]
            if reader is not None:
                for entry in entries:
                    item = entry["entry_id"]
                    self._readers.setdefault(item, set()).add(reader)
                    self.record_agent_taint(reader, entry["taint_labels"])
                    if self._airlock is not None:
                        self._airlock.record_context_read(reader, item, blackboard=self)
            return entries

    def descendants(self, entry_id: int) -> list[int]:
        with self._lock:
            return [row[0] for row in self.conn.execute("""
                WITH RECURSIVE d(id) AS (
                    SELECT child_id FROM bb_edge WHERE parent_id=?
                    UNION SELECT child_id FROM bb_edge JOIN d ON parent_id=d.id
                ) SELECT id FROM d ORDER BY id""", (entry_id,))]

    def ancestors(self, entry_id: int) -> list[int]:
        with self._lock:
            return [row[0] for row in self.conn.execute("""
                WITH RECURSIVE a(id) AS (
                    SELECT parent_id FROM bb_edge WHERE child_id=?
                    UNION SELECT parent_id FROM bb_edge JOIN a ON child_id=a.id
                ) SELECT id FROM a ORDER BY id""", (entry_id,))]

    def effective_taint(self, entry_id: int) -> int:
        with self._lock:
            labels = None
            for (mask,) in self.conn.execute("""
                WITH RECURSIVE a(id) AS (
                    SELECT entry_id FROM bb_entry WHERE entry_id=?
                    UNION SELECT parent_id FROM bb_edge JOIN a ON child_id=a.id
                ) SELECT COALESCE(labels,0) FROM a LEFT JOIN bb_taint ON entry_id=a.id""", (entry_id,)):
                labels = (labels or 0) | mask
            if labels is None:
                raise BlackboardError(E_BB_SCHEMA, "unknown entry")
            return labels

    def _audit(self, op, digest, holder, epoch):
        self._insert("claim_audit", "host:claims",
                     dict(operation=op, path_sha256=digest.hex(), holder=holder, claim_epoch=epoch))

    def set_scalemas_ranking(self, ranked_agents: Sequence[str], *, host_lease: BBLease):
        with self._lock:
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
                with self._lock:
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
