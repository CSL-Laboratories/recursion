"""Installer-signed authority profiles (lane K3, grill Q28) with a durable spend ledger.

A profile (``csl-authority-profile/vNext``) is the order permission's authority: one
plugin artifact; one scope (account, venue, contract family, adapter and environment);
the provider and model version the proposing run must be bound to; the permitted
actions (effect kinds); a validity window; and spending budgets in integer minor units.
Every field is required and matched exactly, so an unknown value fails closed rather
than selecting a more permissive profile (PRODUCT.md 4.1). Not built yet from the 4.1
field set: legal perimeter, information restrictions, stop and recovery owners,
evidence dossier and human receipt. The installer signs the canonical profile bytes with a key made
on the user's machine. The composition root injects only the installer's *public* key;
nothing a plugin supplies can become the anchor, and a key on CSL's published list is
refused as an anchor (the profile is signed on the user's machine, never by CSL).

Budgets are enforced against a SQLite ledger opened in WAL mode with
``synchronous=FULL``. Each charge runs in one ``BEGIN IMMEDIATE`` transaction, so
threads, processes and restarts all see one total:

* split effects add up against ``total_minor`` (N small charges over budget refuse);
* each charge has a unique idempotency key, so a replayed effect is refused, not
  re-charged;
* a ``profile_id`` is bound to its first signed bytes, so re-signing or editing a
  profile under the same id cannot reset its spend;
* the daemon never creates the ledger; ``create_ledger`` is the installer's step. A
  missing ledger refuses, so deleting the file does not silently reset spend.

The anchor can change without losing spend. ``rotate_anchor`` needs both keys' signatures; the old one verifies until
``overlap_until``. ``emergency_revoke_anchor`` needs the recovery key enrolled beforehand and cuts the old one off at
once. The host must then configure the new key: a handle with the old one is refused ``ledger_anchor_mismatch``.

Same-uid limit (B17, stated, not solved): every guard above lives in the daemon's
process and files, which in-process plugin code running as the same uid can rewrite
(replace the anchor attribute, patch ``verify``, plant an entry in the per-instance
verify cache, edit or recreate the ledger). The
tests record which of those mutants succeed. Containment needs a separate OS user or
process for the anchor and ledger (F11, F21); F21 is not done.

2026-11-11 same-uid fallback (O69, ``policy.SAME_UID_FALLBACK_POLICY``; the owner,
2026-11-08, t1418u; not accepted text in CSL-Laboratories/csl-research
contracts/PRODUCT.md 055cc7a5c793b7135e5d0565dc4198cf96230531, SHA-256
e64783152f6d67d4ede774dc41d112fe46c2d7536d53cb2c04e71a3566044daf, receipt
CSLR-D-011). Implementation explanation, not a quote:
an in-process paper-order plugin holds paper-order permission. Under that
fallback the signed authority profile is tamper evidence, not a boundary. Paper only
(PRODUCT.md 5.2 / CP0-v2, order authority stays paper-first; O69 is the signed-profile item);
live capital stays separately authorised (PRODUCT.md 5.2). This module has one
``order`` permission. ``scope.environment`` is signed into the profile and the effect's
approval digest and must match exactly, so a profile signed for ``paper`` cannot charge
a ``live`` effect; but the core takes no view on which environment names are allowed,
so "paper only" is still what the installer signs, not a value ``charge`` refuses.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import sqlite3
import threading
from collections import OrderedDict
from typing import Callable, ContextManager

from .approval import SCOPE_FIELDS
from .breaker import ConnectionBreaker
from .canonical import MAX_INT, canonical, parse
from .errors import Refused, refuse_sqlite_wal_bug
from .key_lifecycle import MAX_OVERLAP_S, check_window
from .signing import key_id, parse_public_key, verify
from .stores import open_store

__all__ = ["PROFILE_SCHEMA", "Authority", "anchor_statement", "create_ledger"]

PROFILE_SCHEMA = "csl-authority-profile/vNext"
_FIELDS = frozenset({"schema", "profile_id", "issuer", "plugin_id", "artifact_sha256", "scope",
                     "provider", "model_version", "actions", "permission", "not_before",
                     "expires_at", "budgets"})
_BUDGETS = frozenset({"currency", "max_effect_minor", "total_minor"})
_ID = re.compile(r"[a-z0-9][a-z0-9_.:-]{0,127}")
_SCOPE_VALUE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
# A profile names its provider in the id grammar ``ConnectionBreaker.bind_run`` holds a provider to
# (``breaker._ID``), and its model version by the rule ``bind_run`` records one by, which is asked of
# the store and not written again here. So whatever a run can be bound to (``vendor/model``,
# ``model@rev``, ``opus[1m]``) can be named in a profile, and nothing else can.
_PROVIDER_VALUE = re.compile(r"[A-Za-z0-9_.:@/-]{1,128}")
_KIND = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+")
_LEDGER_MAGIC = "csl-authority-ledger/v0"
_VERIFY_CACHE_SIZE = 256  # positive signature verdicts kept per Authority
_NUMBER = re.compile(r"0|[1-9][0-9]{0,15}")  # how the ledger's meta writes a generation or a time
_OVERLAP_ROWS = ("anchor_prev", "anchor_prev_key", "anchor_not_before", "anchor_overlap_until")


def _int(value: object, low: int = 0) -> bool:
    return type(value) is int and value >= low


# Each charge sums prior charges for its profile; index that lookup (no full scan).
_CHARGES_INDEX = "CREATE INDEX IF NOT EXISTS charges_by_profile ON charges (profile_id)"


def _model_version_ok(value: object) -> bool:
    """Whether a profile may name this model version: exactly when a run can be bound to it."""
    return ConnectionBreaker.model_recordable(value)


def _same(given: object, signed: object) -> bool:
    """Whether a call's value is the signed text. Exact ``str`` on both sides: a subclass answers ``==`` itself,
    and a signed ``null`` must not match a caller's ``None``."""
    return type(given) is str and type(signed) is str and given == signed


def _same_scope(given: object, signed: dict) -> bool:
    """``_same`` for a scope, over one private copy: another thread can change the caller's dict."""
    if type(given) is not dict:
        return False
    held = given.copy()
    return all(type(k) is str and type(v) is str for k, v in held.items()) and held == signed


def anchor_statement(change: str, generation: int, outgoing_key_id: str, incoming_key: str,
                     not_before: int = 0, overlap_until: int = 0) -> bytes:
    """The bytes both keys sign to ``rotate`` or ``revoke`` the anchor (``generation`` is ``anchor_generation + 1``,
    so no statement applies twice) or to ``enroll`` a recovery key (the current one). Only ``rotate`` has a window."""
    return canonical({"schema": "csl-anchor-change/v1", "change": change, "generation": generation,
                      "outgoing_key_id": outgoing_key_id, "incoming_key": incoming_key,
                      "not_before": not_before, "overlap_until": overlap_until})


def create_ledger(path: str, anchor_public_key: str) -> None:
    """Installer step: create the ledger bound to one anchor. Refuses if it exists."""
    parse_public_key(anchor_public_key)
    refuse_sqlite_wal_bug()  # before the file is made
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.close(fd)
        with contextlib.closing(sqlite3.connect(path, isolation_level=None)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
            db.execute("CREATE TABLE profiles (profile_id TEXT PRIMARY KEY, digest TEXT NOT NULL)")
            db.execute("CREATE TABLE charges (idempotency_key TEXT PRIMARY KEY, profile_id TEXT NOT NULL,"
                       " amount_minor INTEGER NOT NULL CHECK (amount_minor > 0))")
            db.execute(_CHARGES_INDEX)
            db.execute("INSERT INTO meta VALUES ('magic', ?), ('anchor', ?)",
                       (_LEDGER_MAGIC, key_id(anchor_public_key)))
    except BaseException:
        with contextlib.suppress(OSError):  # the error that ended the create is the one raised
            os.unlink(path)
        raise


class Authority:
    def __init__(self, anchor_public_key: str, ledger_path: str, clock: Callable[[], int],
                 csl_key_ids: frozenset = frozenset()) -> None:
        parse_public_key(anchor_public_key)
        self._anchor_id = key_id(anchor_public_key)
        if self._anchor_id in csl_key_ids:
            raise Refused("anchor_is_csl_key")
        self._anchor = anchor_public_key
        self._csl_key_ids = frozenset(csl_key_ids)
        self._clock = clock
        self._db = None
        try:
            # stores.open_store: the ledger, its folder, the folders above it and its side files are held to the
            # store rules (no link, ours, not group- or world-writable), and a ledger removed after that check is
            # never created by the open (mode=rw).
            self._db = open_store(ledger_path, _LEDGER_MAGIC)
            self._db.execute("PRAGMA busy_timeout=30000")
            meta = dict(self._db.execute("SELECT k, v FROM meta").fetchall())
        except Refused as refusal:
            if refusal.code in ("ledger_missing", "ledger_invalid"):
                raise Refused(refusal.code) from None  # the codes and empty detail this class always raised
            raise
        except BaseException as error:  # an interrupt too: no caller holds this connection yet
            if self._db is not None:
                self._db.close()
            if isinstance(error, sqlite3.Error):
                raise Refused("ledger_invalid") from None
            raise
        if meta.get("magic") != _LEDGER_MAGIC or meta.get("anchor") != self._anchor_id:
            self._db.close()
            raise Refused("ledger_anchor_mismatch")
        try:
            self._generation, self._overlap = self._read_anchor(meta)
            self._db.execute(_CHARGES_INDEX)  # ledgers created before the index gain it here
        except BaseException as error:
            self._db.close()
            if isinstance(error, sqlite3.Error):
                raise Refused("ledger_invalid") from None
            raise
        self._lock = threading.Lock()
        # Positive Ed25519 verdicts of ``_anchor`` alone, keyed by the exact (signature hex, canonical bytes) pair;
        # LRU, bounded, own lock (free-threaded safe), under which the anchor changes and its verdicts go.
        self._verified: OrderedDict[tuple[str, bytes], None] = OrderedDict()
        self._verified_lock = threading.Lock()

    @staticmethod
    def _read_anchor(meta: dict) -> tuple[int, tuple | None]:
        """The anchor generation, and ``(previous key, not_before, overlap_until)`` while an overlap is recorded."""
        overlap = "anchor_prev" in meta
        numbers = [meta.get("anchor_generation", "0"), meta.get("anchor_clock", "0"),
                   *(meta.get(k) for k in _OVERLAP_ROWS[2:] if overlap)]
        with contextlib.suppress(Refused, ValueError):  # a malformed previous key is a damaged ledger too
            if (all(type(n) is str and _NUMBER.fullmatch(n) for n in numbers)
                    and (not overlap or key_id(meta.get("anchor_prev_key")) == meta["anchor_prev"])):
                generation, _, *window = map(int, numbers)
                return generation, (meta["anchor_prev_key"], *window) if overlap else None
        raise Refused("ledger_invalid")

    @property
    def anchor_generation(self) -> int:
        """How many times this ledger's anchor has changed; the next change signs the number after it."""
        return self._generation

    def _accepted(self, now: int | None = None) -> tuple[str, ...]:
        """The keys a profile may be signed by: the anchor and, inside its overlap, the one before it."""
        anchor, overlap = self._anchor, self._overlap  # in this order: a rotation writes them the other way round
        if overlap is None:
            return (anchor,)
        now = self._now() if now is None else now
        return (anchor, overlap[0]) if overlap[1] <= now <= overlap[2] else (anchor,)

    def _retire_overlap(self) -> None:
        """Once the overlap is over, end it here and in the ledger, so a clock set back does not reopen it."""
        overlap = self._overlap
        if overlap is None or self._now() <= overlap[2]:
            return
        with self._lock:
            self._retire_overlap_locked(overlap)

    def _retire_overlap_locked(self, overlap: tuple) -> None:
        """End this overlap for good. The caller holds ``_lock``; an open transaction could still undo the write."""
        over = (*overlap[:2], -1)
        if self._overlap is not overlap and self._overlap != over:
            return  # another call has retired it, or a rotation has replaced it
        self._overlap = over  # for this handle already, whatever the clock says next
        with contextlib.suppress(sqlite3.Error):  # a failed write is tried again at the next use
            if not getattr(self._db, "in_transaction", False):
                self._db.execute("DELETE FROM meta WHERE k IN (?, ?, ?, ?) AND EXISTS (SELECT 1 FROM meta"
                                 " WHERE k='anchor_generation' AND v=?)", (*_OVERLAP_ROWS, str(self._generation)))
                self._overlap = None

    def _verify(self, signature: object, raw: bytes) -> str | None:
        """The accepted anchor that signed ``raw``, or None, remembering only successes for these exact bytes.

        Only the signature verdict is cached. Parsing, field checks, the window, the
        call's plugin/scope/model/action/amount, idempotency, the ``profile_id`` binding
        and spend are still decided per charge from the private parse of ``raw``.
        """
        self._retire_overlap()
        key = (signature, raw) if type(signature) is str else None
        if key is not None:
            with self._verified_lock:
                if key in self._verified:
                    self._verified.move_to_end(key)
                    return self._anchor
        signer = next((anchor for anchor in self._accepted() if verify(anchor, signature, raw)), None)
        if signer is not None and key is not None:
            with self._verified_lock:
                if signer == self._anchor:  # never a verdict of the key before it
                    self._verified[key] = None
                    self._verified.move_to_end(key)
                while len(self._verified) > _VERIFY_CACHE_SIZE:
                    self._verified.popitem(last=False)
        return signer

    def _check_profile(self, envelope: object, signed_by: list | None = None) -> tuple[dict, str]:
        """The private parse of a signed profile and its digest. The anchor that signed it joins ``signed_by``."""
        if type(envelope) is not dict:
            raise Refused("profile_envelope")
        # One private pair: a member removed or replaced after this check cannot be the one read below.
        envelope = envelope.copy()
        if set(envelope) != {"profile", "signature"}:
            raise Refused("profile_envelope")
        caller_profile = envelope["profile"]
        try:
            raw = canonical(caller_profile)
        except Refused:
            raise Refused("profile_noncanonical") from None
        signer = self._verify(envelope["signature"], raw)
        if not signer:
            raise Refused("profile_signature_invalid")
        if signed_by is not None:
            signed_by.append(signer)
        # Every later check, the result and the ledger read a private parse of the exact
        # signed bytes, never the caller's dict: another plugin thread can still change that
        # dict after the check (3.14t, GIL off). The one exception is the ``actions`` shape
        # rule below, which can only refuse.
        try:
            profile = parse(raw)
        except Refused:  # pragma: no cover - canonical() output always round-trips
            raise Refused("profile_noncanonical") from None
        if type(profile) is not dict or set(profile) != _FIELDS or profile["schema"] != PROFILE_SCHEMA:
            raise Refused("profile_fields")
        if profile["issuer"] != "installer" or profile["permission"] != "order":
            raise Refused("profile_issuer_or_permission")
        if type(profile["profile_id"]) is not str or not _ID.fullmatch(profile["profile_id"]):
            raise Refused("profile_id")
        scope = profile["scope"]
        if (type(scope) is not dict or set(scope) != SCOPE_FIELDS
                or any(type(v) is not str or not _SCOPE_VALUE.fullmatch(v) for v in scope.values())):
            raise Refused("profile_scope")
        if (type(profile["provider"]) is not str or not _PROVIDER_VALUE.fullmatch(profile["provider"])
                or not _model_version_ok(profile["model_version"])):
            raise Refused("profile_model")
        # TODO(CSL-738 follow-up): the tuple refusal is a shape rule kept by owner call
        # Nov 11 2:20am PST; review it and possibly change it later (the signed bytes of a
        # tuple and a list are identical, so the private parse cannot tell them apart).
        # One read and one type() check of the caller's object: a racing list<->tuple swap
        # or removal can only change this refusal, never what is charged, which the
        # private parse alone decides.
        if type(caller_profile.get("actions")) is not list:
            raise Refused("profile_actions")
        actions = profile["actions"]
        # Every member's type is checked before the set and the sort, which raise TypeError for an
        # unhashable member or one that does not order with a string (PS4).
        if (type(actions) is not list or not actions
                or any(type(a) is not str or not _KIND.fullmatch(a) for a in actions)
                or actions != sorted(set(actions))):
            raise Refused("profile_actions")
        budgets = profile["budgets"]
        if (type(budgets) is not dict or set(budgets) != _BUDGETS
                or type(budgets["currency"]) is not str or not re.fullmatch(r"[A-Z]{3}", budgets["currency"])
                or not _int(budgets["max_effect_minor"], 1) or not _int(budgets["total_minor"], 1)
                or budgets["max_effect_minor"] > budgets["total_minor"]):
            raise Refused("profile_budgets")
        if not _int(profile["not_before"]) or not _int(profile["expires_at"]) \
                or profile["expires_at"] <= profile["not_before"]:
            raise Refused("profile_window")
        return profile, hashlib.sha256(raw).hexdigest()

    def _now(self) -> int:
        """The clock as an exact int; one that raises is the same refusal as one that gives anything else."""
        try:
            now = self._clock()
        except Exception:
            raise Refused("clock_invalid") from None
        if type(now) is not int:
            raise Refused("clock_invalid")
        return now

    def charge(self, envelope: object, *, plugin_id: str, artifact_sha256: str, scope: dict,
               kind: str, provider: str, model_version: str, currency: str, amount_minor: object,
               idempotency_key: str, commit_guard: ContextManager[object] | None = None) -> dict:
        """Charge one effect against the profile. Refuses before writing anything if any check fails.

        ``commit_guard``, when given, is a context manager entered once the ledger's write
        transaction has begun, after the signature and the shape checks, with the ledger reads
        and the window re-read inside it, and held until that transaction has committed or
        rolled back. It must not call ``charge`` on this Authority: the ledger lock is not
        re-entrant, so that call would wait forever. Anything that is not a context manager
        raises ``TypeError`` after the transaction has begun, and the transaction is rolled
        back. If entering it raises, or anything raises before ``COMMIT``, the transaction rolls
        back and nothing is written. Its exit runs after ``COMMIT`` or ``ROLLBACK``: if it raises after a ``COMMIT``,
        the charge stands and the error reaches the caller, and a retry with the same idempotency
        key is refused ``effect_replayed``, never charged twice. If its exit raises on the way out
        of a refusal or an error, its error reaches the caller in their place, with the refusal or
        error as its context, and nothing is written. If its exit swallows a refusal or an error,
        ``charge`` raises it all the same: a guard can refuse a charge, never turn a refusal into a
        success. The core passes its commit section with the halt recheck (R4-1), whose exit only
        releases the fence; so signature verification never runs under it and a halt never waits
        for one.
        """
        signed_by: list = []
        profile, digest = self._check_profile(envelope, signed_by)
        now = self._now()
        if now < profile["not_before"]:
            raise Refused("profile_not_yet_valid")
        if now >= profile["expires_at"]:
            raise Refused("profile_expired")
        if not _same(plugin_id, profile["plugin_id"]) or not _same(artifact_sha256, profile["artifact_sha256"]):
            raise Refused("profile_plugin_mismatch")
        if not _same_scope(scope, profile["scope"]):
            raise Refused("profile_scope_mismatch")
        if not _same(provider, profile["provider"]) or not _same(model_version, profile["model_version"]):
            raise Refused("profile_model_mismatch")
        if type(kind) is not str or kind not in profile["actions"]:
            raise Refused("profile_action_not_permitted")
        if not _same(currency, profile["budgets"]["currency"]):
            raise Refused("profile_currency_mismatch")
        if not _int(amount_minor, 1) or amount_minor > MAX_INT:
            raise Refused("amount_invalid")
        if amount_minor > profile["budgets"]["max_effect_minor"]:
            raise Refused("budget_max_effect_exceeded")
        if type(idempotency_key) is not str or not _ID.fullmatch(idempotency_key):
            raise Refused("idempotency_key_invalid")
        failure: BaseException | None = None
        expired_overlap: tuple | None = None
        with self._lock:
            try:
                with contextlib.ExitStack() as guarded:
                    try:
                        # Inside the try: an interrupt that lands as BEGIN returns must not leave the transaction open.
                        self._db.execute("BEGIN IMMEDIATE")
                        if commit_guard is not None:
                            guarded.enter_context(commit_guard)
                        # Another handle or process can have changed the anchor since this one read it.
                        meta = dict(self._db.execute("SELECT k, v FROM meta"
                                                     " WHERE k IN ('anchor_generation', 'anchor_prev')"))
                        if meta.get("anchor_generation", "0") != str(self._generation):
                            raise Refused("ledger_anchor_mismatch")
                        row = self._db.execute("SELECT digest FROM profiles WHERE profile_id=?",
                                               (profile["profile_id"],)).fetchone()
                        if row is None:
                            self._db.execute("INSERT INTO profiles VALUES (?, ?)", (profile["profile_id"], digest))
                        elif row[0] != digest:
                            raise Refused("profile_id_rebound")
                        if self._db.execute("SELECT 1 FROM charges WHERE idempotency_key=?",
                                            (idempotency_key,)).fetchone():
                            raise Refused("effect_replayed")
                        # The signed window is read again here, under the ledger's lock, its write transaction
                        # and the commit guard, so a profile that expired (or a clock that moved) while the
                        # charge waited for any of them refuses and writes nothing. The read before the lock
                        # stays: it refuses early, before the lock is waited for (PS2).
                        now = self._now()
                        overlap = self._overlap
                        if overlap is not None and now > overlap[2]:  # over, even if the clock is set back later
                            expired_overlap = overlap
                            self._overlap = (*overlap[:2], -1)
                        if now < profile["not_before"]:
                            raise Refused("profile_not_yet_valid")
                        if now >= profile["expires_at"]:
                            raise Refused("profile_expired")
                        # The anchor ``_verify`` named can be out by now, here or by another handle's record
                        # (True names none).
                        if (signed_by[0] is not True
                                and signed_by[0] not in self._accepted(now)[:1 + ("anchor_prev" in meta)]):
                            raise Refused("profile_signature_invalid")
                        spent = self._db.execute("SELECT COALESCE(SUM(amount_minor), 0) FROM charges"
                                                 " WHERE profile_id=?", (profile["profile_id"],)).fetchone()[0]
                        if spent + amount_minor > profile["budgets"]["total_minor"]:
                            raise Refused("budget_total_exceeded")
                        self._db.execute("INSERT INTO charges VALUES (?, ?, ?)",
                                         (idempotency_key, profile["profile_id"], amount_minor))
                        self._db.execute("COMMIT")
                    except BaseException as error:
                        failure = error
                        # Only while a transaction is open (a connection that cannot say is rolled back as before); a
                        # ROLLBACK that fails never replaces the error that ended the charge.
                        if getattr(self._db, "in_transaction", True):
                            try:
                                self._db.execute("ROLLBACK")
                            except sqlite3.Error:
                                pass  # the error that ended the charge is the one raised
                        raise
            finally:  # past the COMMIT or ROLLBACK, which would undo it, and past the guard, which would wait for it
                if expired_overlap is not None:
                    self._retire_overlap_locked(expired_overlap)
        if failure is not None:  # only a guard whose exit swallowed it gets here: nothing was written
            raise failure
        return {"profile_id": profile["profile_id"], "spent_minor": spent + amount_minor,
                "remaining_minor": profile["budgets"]["total_minor"] - spent - amount_minor}

    @contextlib.contextmanager
    def _anchor_change(self, incoming: str, csl_key_ids: frozenset):
        """One ledger transaction. Yields the ledger's meta, the time and a dict of rows to write; the handle takes up
        a new anchor only after they are committed, and before any charge can run."""
        incoming_id = key_id(incoming)
        if incoming_id in self._csl_key_ids or incoming_id in csl_key_ids:
            raise Refused("anchor_is_csl_key")
        rows: dict = {}
        with self._lock:
            try:
                self._db.execute("BEGIN IMMEDIATE")
                meta = dict(self._db.execute("SELECT k, v FROM meta").fetchall())
                if meta.get("anchor") != self._anchor_id or self._read_anchor(meta)[0] != self._generation:
                    raise Refused("ledger_anchor_mismatch")
                now = self._now()
                if now < int(meta.get("anchor_clock", "0")):
                    raise Refused("trust_clock_invalid", "earlier than the last rotation")
                if "anchor_spent:" + incoming_id in meta:
                    raise Refused("signer_key_revoked", "a retired or revoked anchor never returns")
                if incoming_id in (meta["anchor"], meta.get("anchor_recovery")):
                    raise Refused("trust_policy_invalid", "the key already has a place in this ledger")
                yield meta, now, rows
                if "anchor_generation" in rows:  # the whole key too: recovery must be able to open what a thief rotated
                    rows.update({"anchor": incoming_id, "anchor_key": incoming})
                    self._db.execute("DELETE FROM meta WHERE k IN (?, ?, ?, ?)", _OVERLAP_ROWS)
                self._db.executemany("REPLACE INTO meta VALUES (?, ?)", [(k, str(v)) for k, v in rows.items()])
                after = dict(self._db.execute("SELECT k, v FROM meta").fetchall())
                self._db.execute("COMMIT")
            except BaseException as error:
                with contextlib.suppress(sqlite3.Error):  # the error that ended the change is the one raised
                    self._db.execute("ROLLBACK")
                if isinstance(error, sqlite3.Error):
                    raise Refused("revocation_not_durable", "anchor change") from None
                raise
            if "anchor" in rows:
                self._generation, self._overlap = self._read_anchor(after)
                with self._verified_lock:
                    self._anchor, self._anchor_id = incoming, incoming_id
                    self._verified.clear()

    def _proven(self, change: str, incoming: str, proof: str, signer: str, signature: str, *window: int) -> int:
        """The generation a change makes, once ``signer`` and the incoming key have both signed its statement."""
        generation = self._generation + (change != "enroll")
        raw = anchor_statement(change, generation, self._anchor_id, incoming, *window)
        if not (verify(signer, signature, raw) and verify(incoming, proof, raw)):
            raise Refused("checkpoint_signature_invalid", "anchor change")
        return generation

    def rotate_anchor(self, new_anchor_public_key: str, rotation_signature_old: str, rotation_signature_new: str, *,
                      not_before: int, overlap_until: int, csl_key_ids: frozenset = frozenset()) -> int:
        """Make the new key the anchor now, keep the old one until ``overlap_until`` and return the generation. Both
        keys sign the ``rotate`` statement. Its window must be open, and an earlier overlap must be over."""
        check_window(not_before, overlap_until, MAX_OVERLAP_S)
        with self._anchor_change(new_anchor_public_key, csl_key_ids) as (meta, now, rows):
            if not not_before <= now <= overlap_until:
                raise Refused("trust_policy_invalid", "the overlap window is not open")
            if "anchor_prev" in meta and now <= int(meta["anchor_overlap_until"]):
                raise Refused("trust_policy_invalid", "an earlier overlap is still open")
            generation = self._proven("rotate", new_anchor_public_key, rotation_signature_new, self._anchor,
                                      rotation_signature_old, not_before, overlap_until)
            rows.update(zip((*_OVERLAP_ROWS, "anchor_generation", "anchor_clock", "anchor_spent:" + self._anchor_id),
                            (self._anchor_id, self._anchor, not_before, overlap_until, generation, now, "rotated")))
        return generation

    def enroll_recovery_anchor(self, recovery_anchor_key: str, signature_anchor: str, signature_recovery: str, *,
                               csl_key_ids: frozenset = frozenset()) -> None:
        """Record, once, the offline key that may replace this ledger's anchor. Do it while the anchor is sound."""
        with self._anchor_change(recovery_anchor_key, csl_key_ids) as (meta, _, rows):
            if "anchor_recovery" in meta:
                raise Refused("trust_policy_invalid", "a recovery key is already enrolled")
            self._proven("enroll", recovery_anchor_key, signature_recovery, self._anchor, signature_anchor)
            rows["anchor_recovery"] = key_id(recovery_anchor_key)

    def emergency_revoke_anchor(self, recovery_anchor_key: str, new_anchor_public_key: str, recovery_signature: str,
                                new_signature: str, *, csl_key_ids: frozenset = frozenset()) -> int:
        """Replace a compromised anchor at once and return the generation. The enrolled recovery key and the new anchor
        sign the ``revoke`` statement. If the ledger cannot record it, this handle stops charging all the same."""
        with self._anchor_change(new_anchor_public_key, csl_key_ids) as (meta, _, rows):
            if meta.get("anchor_recovery") != key_id(recovery_anchor_key):
                raise Refused("trust_policy_invalid", "not this ledger's enrolled recovery key")
            generation = self._proven("revoke", new_anchor_public_key, new_signature, recovery_anchor_key,
                                      recovery_signature)
            self._generation = -1  # matches no ledger: put right only by the commit
            rows.update({"anchor_generation": generation, "anchor_spent:" + self._anchor_id: "revoked"})
        return generation

    def close(self) -> None:
        with self._lock:
            self._db.close()
