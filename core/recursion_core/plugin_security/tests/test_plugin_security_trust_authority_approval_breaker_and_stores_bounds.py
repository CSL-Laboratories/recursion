"""Interrupts, damaged records and values no store can hold, at the trust, authority, approval, breaker and store
entry points.

The regression classes each fail on the code before their fix. ``ContractTests`` holds rules that were already
right, checked here against a second, simpler statement of the same rule. No key is made and no ``cryptography`` is
needed: where a signature verdict is wanted the verifier is a stub, so nothing here is evidence that a signature
verifies.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import random
import sqlite3
import unittest
from unittest import mock

from recursion_core.plugin_security import _signature_policy, approval, authority, breaker, stores
from recursion_core.plugin_security import capability_diff as diff
from recursion_core.plugin_security import confirm
from recursion_core.plugin_security._merkle_batch import inclusion_proofs_batch
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.tests.support import (
    OPERATOR_TOKEN, Clock, authenticate, effect, scope_of, temp_dir,
)

ANCHOR = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"  # RFC 8032's public test key
ARTIFACT = "a" * 64
RUN = ("run-1", "conn-a", "demo.plugin", "fake-provider", "fake-model-1")
SURROGATE = "\ud800"
REAL_CONNECT, REAL_UNLINK = sqlite3.connect, os.unlink


class Interrupted(sqlite3.Connection):
    """A real connection that raises ``error`` once a statement holding ``word`` has run, as a signal that lands
    while the statement returns does."""

    word, error, closed = "", KeyboardInterrupt, False

    def execute(self, sql, *args):
        found = super().execute(sql, *args)
        if self.word and self.word in sql:
            found.close()  # as the interpreter drops it: a live cursor would keep the file open past the close
            raise self.error("stop")
        return found

    def close(self) -> None:
        self.closed = True
        super().close()


class MemoryStore:
    """The part of the event store a gate uses, over SQLite in memory: the real one runs only where fcntl does."""

    def __init__(self) -> None:
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.events: list = []

    def register_tables(self, _lane, _version, ddl) -> None:
        self.db.executescript(ddl)

    @contextlib.contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        appended: list = []
        tx = mock.Mock(spec=["execute", "append"], append=appended.append,
                       execute=lambda sql, params=(): self.db.execute(sql, params).fetchall())
        try:
            yield tx
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")
        self.events += appended


def note(number: int = 1) -> dict:
    return effect(kind="note.post", amount=0, payload={"n": number})


class _Base(unittest.TestCase):
    def refused(self, code: str, call, *args, **kwargs) -> Refused:
        with self.assertRaises(Refused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def folder(self) -> str:
        return os.path.realpath(temp_dir(self))

    @contextlib.contextmanager
    def interrupting(self, word: str, error: type = KeyboardInterrupt):
        """Every connection opened inside is a real one that raises ``error`` after a statement holding ``word``."""
        made: list = []

        def connect(*args, **kwargs):
            db = REAL_CONNECT(*args, factory=Interrupted, **kwargs)
            self.addCleanup(sqlite3.Connection.close, db)
            db.word, db.error = word, error
            made.append(db)
            return db
        with mock.patch.object(sqlite3, "connect", connect):
            yield made


class SignatureBytesTests(_Base):
    def test_a_buffer_that_grows_after_it_is_measured_stays_inside_the_limit(self) -> None:
        raw = bytearray(b"a" * 10)

        def grows(value) -> int:
            size = len(value)
            raw.extend(b"b" * 9_000)  # another thread, at the worst moment
            return size
        with mock.patch.object(_signature_policy, "len", grows, create=True):
            self.assertEqual(_signature_policy.decode_signature_bytes(raw), "a" * 10)
        self.assertGreater(len(raw), 9_000)

    def test_the_limit_itself_is_unchanged(self) -> None:
        limit = _signature_policy._MAX_SIGNATURE_BYTES
        for kind in (bytes, bytearray):
            self.assertEqual(_signature_policy.decode_signature_bytes(kind(b"a" * limit)), "a" * limit)
            for size in (limit + 1, limit * 3):
                self.refused("signature_invalid", _signature_policy.decode_signature_bytes, kind(b"a" * size))


class HalfMadeStoreTests(_Base):
    """A factory that cannot finish leaves nothing at the path, so the next create is not refused by its remains."""

    MAKERS = {
        "breaker": (breaker.create_breaker_store, stores.BREAKER_MAGIC,
                    ("journal_mode", "TABLE meta", "TABLE runs", "TABLE tripped", "probes", "INSERT INTO meta")),
        "ledger": (lambda path: authority.create_ledger(path, ANCHOR), stores.LEDGER_MAGIC,
                   ("journal_mode", "TABLE charges", "INSERT INTO meta")),
    }

    def test_an_interrupted_create_leaves_nothing_and_can_be_repeated(self) -> None:
        for name, (create, magic, words) in self.MAKERS.items():
            for word in words:
                for error in (KeyboardInterrupt, sqlite3.OperationalError):
                    with self.subTest(store=name, after=word, error=error.__name__):
                        folder = self.folder()
                        path = os.path.join(folder, "store.sqlite3")
                        with self.interrupting(word, error) as made, self.assertRaises(error):
                            create(path)
                        self.assertEqual([db.closed for db in made], [True])
                        self.assertEqual(os.listdir(folder), [])
                        create(path)
                        stores.open_store(path, magic).close()

    def test_a_store_sqlite_cannot_open_leaves_nothing(self) -> None:
        for name, (create, _, _) in self.MAKERS.items():
            with self.subTest(store=name):
                folder = self.folder()
                with mock.patch.object(sqlite3, "connect", side_effect=sqlite3.OperationalError("no memory")):
                    with self.assertRaises(sqlite3.OperationalError):
                        create(os.path.join(folder, "store.sqlite3"))
                self.assertEqual(os.listdir(folder), [])

    def test_a_removal_that_fails_never_replaces_the_error_that_ended_the_create(self) -> None:
        for name, (create, _, _) in self.MAKERS.items():
            with self.subTest(store=name):
                tried: list = []

                def held(path, *_args, **_kwargs) -> None:
                    tried.append(os.path.basename(path))
                    raise PermissionError(13, "held by another process")
                path = os.path.join(self.folder(), "store.sqlite3")
                with self.interrupting("INSERT INTO meta"), mock.patch.object(os, "unlink", held):
                    with self.assertRaises(KeyboardInterrupt):
                        create(path)
                self.assertEqual(tried, ["store.sqlite3"])

    def test_a_file_that_was_there_first_is_never_removed(self) -> None:
        for name, (create, _, _) in self.MAKERS.items():
            with self.subTest(store=name):
                path = os.path.join(self.folder(), "store.sqlite3")
                with open(path, "wb") as handle:
                    handle.write(b"kept")
                with self.assertRaises(FileExistsError):
                    create(path)
                with open(path, "rb") as handle:
                    self.assertEqual(handle.read(), b"kept")


class CheckedCreateCleanupTests(_Base):
    def left_after(self, error: type) -> tuple[list, list]:
        folder, tried = self.folder(), []

        def half_made(path) -> None:
            for suffix in ("", "-wal", "-shm", "-journal"):
                with open(path + suffix, "wb"):
                    pass
            raise error("stop")

        def unlink(path, *args, **kwargs) -> None:
            tried.append(os.fspath(path).rpartition(".tmp")[2])
            if os.fspath(path).endswith(".tmp"):
                raise PermissionError(13, "held by another process")
            REAL_UNLINK(path, *args, **kwargs)
        with mock.patch.object(breaker, "create_breaker_store", half_made), mock.patch.object(os, "unlink", unlink):
            with self.assertRaises(error):
                stores.create_breaker_store(os.path.join(folder, "store.sqlite3"))
        return tried, os.listdir(folder)

    def test_one_file_that_cannot_be_removed_keeps_no_other_and_hides_no_error(self) -> None:
        for error in (KeyboardInterrupt, sqlite3.OperationalError):
            with self.subTest(error=error.__name__):
                tried, left = self.left_after(error)
                self.assertEqual(tried, ["", "-wal", "-shm", "-journal"])
                self.assertEqual([name.endswith(".tmp") for name in left], [True])


class OpenedConnectionTests(_Base):
    """A connection its caller never got is closed, whatever ended the open."""

    ERRORS = (KeyboardInterrupt, SystemExit, MemoryError)

    def setUp(self) -> None:
        folder = self.folder()
        self.store, self.ledger = os.path.join(folder, "breaker.sqlite3"), os.path.join(folder, "ledger.sqlite3")
        breaker.create_breaker_store(self.store)
        authority.create_ledger(self.ledger, ANCHOR)

    def closes(self, word: str, error: type, raised: type, call) -> BaseException:
        with self.interrupting(word, error) as made, self.assertRaises(raised) as caught:
            call()
        self.assertEqual([db.closed for db in made], [True])
        return caught.exception

    def test_open_store_closes_it(self) -> None:
        def call():
            return stores.open_store(self.store, stores.BREAKER_MAGIC)
        for word in ("synchronous", "FROM meta"):
            for error in self.ERRORS:
                with self.subTest(after=word, error=error.__name__):
                    self.closes(word, error, error, call)
            self.assertEqual(self.closes(word, sqlite3.OperationalError, Refused, call).code, "breaker_store_invalid")

    def test_the_authority_closes_it(self) -> None:
        def call():
            return authority.Authority(ANCHOR, self.ledger, Clock())
        for word in ("busy_timeout", "SELECT k, v", "charges_by_profile"):
            for error in self.ERRORS:
                with self.subTest(after=word, error=error.__name__):
                    self.closes(word, error, error, call)
            self.assertEqual(self.closes(word, sqlite3.OperationalError, Refused, call).code, "ledger_invalid")


class InterruptedBeginTests(_Base):
    """An interrupt as ``BEGIN IMMEDIATE`` returns: the transaction it opened holds the store's write lock."""

    def setUp(self) -> None:
        folder = self.folder()
        self.store, self.ledger = os.path.join(folder, "breaker.sqlite3"), os.path.join(folder, "ledger.sqlite3")
        breaker.create_breaker_store(self.store)
        authority.create_ledger(self.ledger, ANCHOR)

    def opened(self, make):
        with self.interrupting("") as made:
            held = make()
        self.addCleanup(held.close)
        made[0].execute("PRAGMA busy_timeout=0")  # a lock left behind is an error at once, not a wait
        return held, made[0]

    def interrupt(self, db: Interrupted, call) -> None:
        db.word = "BEGIN IMMEDIATE"
        with self.assertRaises(KeyboardInterrupt):
            call()
        db.word = ""
        self.assertFalse(db.in_transaction)

    def test_a_binding_leaves_no_transaction_and_can_be_made_again(self) -> None:
        first, db = self.opened(lambda: breaker.ConnectionBreaker(self.store))
        other, _ = self.opened(lambda: breaker.ConnectionBreaker(self.store))
        self.interrupt(db, lambda: first.bind_run(*RUN))
        other.fault_run("run-2")  # the store is free for every other handle
        self.refused("run_unknown", other.check, *RUN[:3])  # and nothing was bound
        first.bind_run(*RUN)
        self.assertEqual(other.check(*RUN[:3]), {"provider": RUN[3], "model_version": RUN[4]})

    def charge(self, held: authority.Authority, key: str = "key-1", **changes) -> dict:
        profile = {
            "schema": authority.PROFILE_SCHEMA, "profile_id": "prof-1", "issuer": "installer",
            "plugin_id": "demo.plugin", "artifact_sha256": ARTIFACT, "scope": scope_of(), "provider": RUN[3],
            "model_version": RUN[4], "actions": ["order.submit"], "permission": "order", "not_before": 0,
            "expires_at": 2_000_000, "budgets": {"currency": "USD", "max_effect_minor": 600, "total_minor": 1_000},
        }
        with mock.patch.object(authority, "verify", return_value=True):
            return held.charge({"profile": profile, "signature": "0" * 128}, plugin_id="demo.plugin",
                               artifact_sha256=ARTIFACT, scope=scope_of(), kind="order.submit", provider=RUN[3],
                               model_version=RUN[4], currency="USD", amount_minor=600, idempotency_key=key, **changes)

    def test_a_charge_leaves_no_transaction_and_spends_nothing(self) -> None:
        first, db = self.opened(lambda: authority.Authority(ANCHOR, self.ledger, Clock()))
        other, _ = self.opened(lambda: authority.Authority(ANCHOR, self.ledger, Clock()))
        entered: list = []

        @contextlib.contextmanager
        def guard():
            entered.append(1)
            yield
        self.interrupt(db, lambda: self.charge(first, commit_guard=guard()))
        self.assertEqual(entered, [])
        self.assertEqual(self.charge(other)["spent_minor"], 600)  # another handle, and the first charge there is
        self.refused("effect_replayed", self.charge, first)
        self.refused("budget_total_exceeded", self.charge, first, "key-2")

    def test_a_begin_that_is_refused_raises_its_own_error_and_touches_no_other_writer(self) -> None:
        first, _ = self.opened(lambda: breaker.ConnectionBreaker(self.store))
        ledger, _ = self.opened(lambda: authority.Authority(ANCHOR, self.ledger, Clock()))
        for path, call in ((self.store, lambda: first.bind_run(*RUN)), (self.ledger, lambda: self.charge(ledger))):
            with self.subTest(store=os.path.basename(path)):
                writer = sqlite3.connect(path, isolation_level=None)
                self.addCleanup(writer.close)
                writer.execute("BEGIN IMMEDIATE")
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    call()
                self.assertTrue(writer.in_transaction)
                writer.execute("ROLLBACK")
                call()


class KeptApprovalTests(_Base):
    def setUp(self) -> None:
        self.store, self.clock, self.drawn = MemoryStore(), Clock(1_000), []
        self.addCleanup(self.store.db.close)
        self.gate = self.made(self.store)

    def made(self, store) -> approval.ApprovalGate:
        return approval.ApprovalGate(lambda *drawn: self.drawn.append(drawn), authenticate, self.clock,
                                     ttl_seconds=30, store=store)

    def approved(self) -> tuple[str, str]:
        approval_id, digest = self.gate.request(note())
        self.assertEqual(self.gate.decide(approval_id, digest, OPERATOR_TOKEN, True), "approved")
        return approval_id, digest

    def rows(self) -> list:
        return self.store.db.execute("SELECT * FROM approvals_records").fetchall()

    def test_an_id_no_store_can_hold_is_an_unknown_id_not_a_broken_store(self) -> None:
        _, digest = self.approved()
        before = self.rows()
        for gate in (self.gate, self.made(None)):
            for bad in (SURROGATE, "apr-" + SURROGATE, "apr-\u00e9"):
                with self.subTest(kept=gate is self.gate, id=ascii(bad)):
                    self.refused("approval_unknown", gate.decide, bad, digest, OPERATOR_TOKEN, True)
                    self.refused("approval_required", gate.take, bad, note())
        self.assertEqual(self.rows(), before)

    def test_a_digest_no_store_can_hold_is_never_answered(self) -> None:
        for gate in (self.gate, self.made(None)):
            for bad in (SURROGATE, "\u00e9" * 64, "\uff10" * 64):  # the last is 64 full-width zeros
                with self.subTest(kept=gate is self.gate, digest=ascii(bad[:2])):
                    self.refused("approval_digest_mismatch", gate.is_vetoed, bad)
            self.assertFalse(gate.is_vetoed("0" * 64))

    def test_a_clock_no_record_can_write_is_named_and_writes_nothing(self) -> None:
        approval_id, digest = self.approved()
        before, events, drawn = self.rows(), len(self.store.events), len(self.drawn)
        calls = {
            "request": lambda: self.gate.request(note(2)),
            "decide": lambda: self.gate.decide(approval_id, digest, OPERATOR_TOKEN, True),
            "take": lambda: self.gate.take(approval_id, note()),
            "run_state": lambda: self.gate.run_state("run-1"),
        }
        # Milliseconds where seconds belong, a number past every calendar, and a time before the year 1.
        for now in (1_700_000_000_000, 10**30, -10**12):
            for name, call in calls.items():
                with self.subTest(clock=now, call=name):
                    self.clock.now = now
                    self.refused("clock_invalid", call)
        self.assertEqual((self.rows(), len(self.store.events), len(self.drawn)), (before, events, drawn))
        self.clock.now = 1_001
        self.assertEqual(self.gate.take(approval_id, note()), digest)

    def test_a_damaged_effect_is_a_record_that_cannot_be_read(self) -> None:
        for name, damage in (("float", 1.5), ("not ascii", "\u00e9"), ("too large", 2**63)):
            with self.subTest(damage=name):
                self.store.db.execute("DELETE FROM approvals_records")
                approval_id, _ = self.approved()
                (text,), = self.store.db.execute("SELECT record FROM approvals_records").fetchall()
                record = json.loads(text)
                record["effect"]["payload"]["n"] = damage
                self.store.db.execute("UPDATE approvals_records SET record = ?",
                                      (json.dumps(record, ensure_ascii=False, separators=(",", ":")),))
                before = self.rows()
                refusal = self.refused("record_invalid", self.gate.take, approval_id, note())
                self.assertIsNotNone(approval.words_for(refusal.code))
                self.assertEqual(self.rows(), before)  # not consumed

    def test_another_effect_is_still_a_mismatch(self) -> None:
        approval_id, digest = self.approved()
        self.refused("approval_digest_mismatch", self.gate.take, approval_id, note(2))
        self.assertEqual(self.gate.take(approval_id, note()), digest)
        self.refused("approval_replayed", self.gate.take, approval_id, note())


def _root(leaves: tuple) -> bytes:
    """RFC 9162 section 2.1.1, as written."""
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    split = 1
    while split * 2 < len(leaves):
        split *= 2
    return hashlib.sha256(b"\x01" + _root(leaves[:split]) + _root(leaves[split:])).digest()


def _path(index: int, leaves: tuple) -> tuple:
    """RFC 9162 section 2.1.3.1, as written."""
    if len(leaves) == 1:
        return ()
    split = 1
    while split * 2 < len(leaves):
        split *= 2
    if index < split:
        return (*_path(index, leaves[:split]), _root(leaves[split:]))
    return (*_path(index - split, leaves[split:]), _root(leaves[:split]))


class ContractTests(_Base):
    def test_every_proof_is_the_one_the_rfc_defines(self) -> None:
        for size in range(1, 18):
            leaves = tuple(bytes([n]) * n for n in range(size))
            root, paths = inclusion_proofs_batch(leaves, tuple(range(size)))
            self.assertEqual(root, _root(leaves))
            self.assertEqual(paths, tuple(_path(index, leaves) for index in range(size)))

    def test_a_malformed_tree_or_query_proves_nothing(self) -> None:
        for leaves, indices in ((b"ab", (0,)), ([b"a"], (0,)), ((b"a", "b"), (0,)), ((bytearray(b"a"),), (0,)),
                                ((b"a", b"b"), (True,)), ((b"a",), (1,)), ((b"a",), (-1,)), ((b"a",), [0]),
                                ((), (0,)), ((b"a",), (0.0,))):
            with self.subTest(leaves=leaves, indices=indices):
                self.refused("merkle_input_invalid", inclusion_proofs_batch, leaves, indices)

    @staticmethod
    def record(seq: int, axis: str, rules: list) -> dict:
        caps = {name: [] for name in diff.AXES}
        caps["budgets"] = dict.fromkeys(diff.BUDGET_KEYS, 1)
        caps[axis] = rules
        return {"schema": diff.SCHEMA, "plugin_id": "demo", "release_seq": seq, "issued_at": "2026-01-01T00:00:00Z",
                "capabilities": caps}

    def test_an_upgrade_that_allows_one_more_use_always_asks(self) -> None:
        """The uses each side allows are enumerated and compared, so no gain is called narrowed or unchanged."""
        def env(rule, use):
            return rule in ("*", use) or rule.endswith("*") and use.startswith(rule[:-1])

        def scope(rule, use):
            return rule in ("*", use) or rule.endswith("/*") and use.startswith(rule[:-1])

        def network(rule, use):
            (host, port), (name, number) = rule.split(":"), use.split(":")
            return port in ("*", number) and (host in ("*", name) or host[:2] == "*." and name.endswith(host[1:]))

        def files(rule, use):
            return use[0].startswith(rule["root"].rstrip("/") + "/") and rule["mode"] in ("read_write", use[1])
        hosts = ("a.com", "x.a.com", "y.x.a.com", "b.com", "q.b.com", "z.org")
        folders = ("/z", "/a/z", "/a/b/z", "/ab/z", "C:/z", "C:/a/z")
        modes = ("read", "read_write")
        axes = {
            "env": (env, ("*", "A*", "AB*", "B*", "A", "AB", "ABC"), ("A", "AB", "ABC", "ABD", "AX", "B", "BA", "C")),
            "secret_scopes": (scope, ("*", "a/*", "a/b/*", "a", "a/b", "a/b/c", "b"),
                              ("a", "a/x", "a/b", "a/b/x", "a/b/c", "b", "b/x")),
            "network": (network, ("*:80", "*:*", "*.a.com:80", "*.a.com:*", "a.com:80", "x.a.com:*", "*.x.a.com:80"),
                        tuple(f"{host}:{port}" for host in hosts for port in (80, 443))),
            "filesystem": (files, ("/", "/a", "/a/b", "/ab", "C:/", "C:/a"),
                           tuple((folder, mode) for folder in folders for mode in modes)),
        }
        rnd = random.Random(608)
        for axis, (allows, rules, uses) in axes.items():
            for _ in range(400):
                sides = [rnd.sample(rules, rnd.randint(0, 4)) for _ in range(2)]
                if axis == "filesystem":
                    sides = [[{"root": root, "mode": rnd.choice(modes)} for root in side] for side in sides]
                old, new = ({use for use in uses if any(allows(rule, use) for rule in side)} for side in sides)
                found = diff.diff_upgrade(self.record(1, axis, sides[0]), self.record(2, axis, sides[1]))
                self.assertIsNot(found.decision, diff.Decision.REJECTED, found.detail)
                if new - old:
                    self.assertTrue(found.requires_consent, (axis, sides))
                if old - new:
                    self.assertTrue(found.losses, (axis, sides))

    def test_only_the_approved_pair_goes_without_asking(self) -> None:
        clock, uses, asked = Clock(1_000), confirm.NetworkFirstUses(), []
        gate = approval.ApprovalGate(lambda *_drawn: None, authenticate, clock)

        def use(answer: bool, target: str, plugin_id: str = "demo.plugin", handle: str = "network") -> str:
            def wait(approval_id: str, digest: str) -> None:
                asked.append((plugin_id, target))
                gate.decide(approval_id, digest, OPERATOR_TOKEN, answer)
            return confirm.confirm(gate, wait, origin="model", handle=handle, target=target, plugin_id=plugin_id,
                                   run_id="run-1", connection="conn-a", first_uses=uses)
        self.refused("approval_not_granted", use, False, "a.example")
        self.refused("approval_vetoed", use, True, "a.example")  # a refusal is final and is not asked again
        self.assertNotIn(("demo.plugin", "a.example"), uses)
        self.assertEqual(use(True, "b.example"), confirm.APPROVED)
        self.assertEqual(use(False, "b.example"), confirm.KNOWN_DESTINATION)
        self.refused("approval_not_granted", use, False, "b.example", "other.plugin")
        self.assertEqual([use(True, "key", handle="credential") for _ in range(2)], [confirm.APPROVED] * 2)
        self.assertEqual(asked, [("demo.plugin", "a.example"), ("demo.plugin", "b.example"),
                                 ("other.plugin", "b.example"), ("demo.plugin", "key"), ("demo.plugin", "key")])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
