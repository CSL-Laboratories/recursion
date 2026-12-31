"""Exact types, clocks and single reads at the approval, confirm, diff, destination, signing and store entry points.

Each test drives a production entry point with a value that answers comparisons itself, reads differently the
second time, or names more than one thing. No key is made and no ``cryptography`` is needed: where a signature
verdict is wanted the verifier is a stub, so nothing in this file is evidence that a signature verifies.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import sqlite3
import sys
import threading
import unittest
from unittest import mock

from recursion_core.plugin_security import approval, capability_diff, confirm, destinations, signing, stores
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.manifest import ReservedEffects
from recursion_core.plugin_security.tests.support import OPERATOR_TOKEN, Clock, authenticate, effect, temp_dir

TTL = 30
HOST = "api.example.com"
PUBLIC_V4, PUBLIC_V6 = "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"
NAN, INF = float("nan"), float("inf")


class Agrees(str):
    """A ``str`` that says it equals everything and hashes as ``as_text``, as a plugin's own class can."""

    def __new__(cls, text: str, as_text: str | None = None):
        made = super().__new__(cls, text)
        made.as_text = text if as_text is None else as_text
        return made

    def __hash__(self) -> int:
        return hash(self.as_text)

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False


def watching(lock, seen: list) -> type:
    """A ``str`` type that notes whether ``lock`` is held each time it is hashed or compared.

    A type that asked the lock's owner anything there would wait for ever; this one only looks."""
    class Watching(str):
        def __hash__(self) -> int:
            seen.append(lock.locked())
            return str.__hash__(self)

        def __eq__(self, other: object) -> bool:
            seen.append(lock.locked())
            return str.__eq__(self, other)
    return Watching


def note(number: int = 1, run_id: str = "run-1") -> dict:
    return effect(kind="note.post", amount=0, run_id=run_id, payload={"n": number})


class MemoryStore:
    """The part of the event store a gate uses, over SQLite in memory: the real one runs only where fcntl does."""

    def __init__(self) -> None:
        self._db = sqlite3.connect(":memory:", isolation_level=None)
        self.close = self._db.close
        self.events: list = []

    def register_tables(self, _lane, _version, ddl) -> None:
        self._db.executescript(ddl)

    @contextlib.contextmanager
    def transaction(self):
        self._db.execute("BEGIN IMMEDIATE")
        appended: list = []
        tx = mock.Mock(spec=["execute", "append"], append=appended.append,
                       execute=lambda sql, params=(): self._db.execute(sql, params).fetchall())
        try:
            yield tx
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")
        self.events += appended


class _Base(unittest.TestCase):
    def refused(self, code: str, call, *args, **kwargs) -> Refused:
        with self.assertRaises(Refused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception


class ApprovalClockTests(_Base):
    def setUp(self) -> None:
        self.clock = Clock(1_000)
        self.drawn: list = []
        self.gate = approval.ApprovalGate(lambda *drawn: self.drawn.append(drawn), authenticate, self.clock,
                                          ttl_seconds=TTL)

    def approved(self, number: int) -> str:
        approval_id, digest = self.gate.request(note(number))
        self.gate.decide(approval_id, digest, OPERATOR_TOKEN, True)
        return approval_id

    def test_a_clock_that_is_not_an_int_never_keeps_an_approval_alive(self) -> None:
        for bad in (NAN, INF, -INF, 1_000.0, True, "1000", None):
            with self.subTest(clock=repr(bad)):
                self.clock.now = 1_000
                pending, digest = self.gate.request(note(1))
                taken = self.approved(2)
                drawn = len(self.drawn)
                self.clock.now = bad
                self.refused("clock_invalid", self.gate.request, note(3))
                self.refused("clock_invalid", self.gate.decide, pending, digest, OPERATOR_TOKEN, True)
                self.refused("clock_invalid", self.gate.take, taken, note(2))
                self.refused("clock_invalid", self.gate.run_state, "run-1")
                self.assertEqual(len(self.drawn), drawn)  # a request with no time is not drawn
                self.clock.now = 1_000 + TTL  # nothing above changed either approval: both now end at their deadline
                self.refused("approval_expired", self.gate.take, taken, note(2))
                self.refused("approval_expired", self.gate.decide, pending, digest, OPERATOR_TOKEN, True)

    def test_a_clock_that_raises_is_clock_invalid_and_releases_the_lock(self) -> None:
        with mock.patch.object(self.gate, "_clock", side_effect=OverflowError("cannot convert float infinity")):
            self.refused("clock_invalid", self.gate.request, note())
        self.assertFalse(self.gate._lock.locked())
        self.assertTrue(approval.words_for("clock_invalid").endswith("."))

    def test_a_deadline_seen_by_any_call_is_final_when_the_clock_goes_back(self) -> None:
        def take_other() -> None:
            self.refused("approval_expired", self.gate.take, self.other, note(2))

        def decide_other() -> None:
            self.refused("approval_already_decided", self.gate.decide, self.other, "0" * 64, OPERATOR_TOKEN, True)

        def take_unknown() -> None:
            self.refused("approval_required", self.gate.take, "apr_none", note(2))

        for call in (take_other, decide_other, take_unknown):
            with self.subTest(call=call.__name__):
                self.clock.now = 1_000
                kept, self.other = self.approved(1), self.approved(2)
                pending, digest = self.gate.request(note(3))
                self.clock.now = 1_000 + TTL
                call()
                self.clock.now = 1_000  # set back: the deadline has already been seen
                self.refused("approval_expired", self.gate.take, kept, note(1))
                self.refused("approval_expired", self.gate.decide, pending, digest, OPERATOR_TOKEN, True)
                self.assertEqual(self.gate._live, 0)

    def test_a_clock_set_back_before_the_deadline_changes_nothing(self) -> None:
        kept = self.approved(1)
        self.clock.now = 900
        self.assertEqual(self.gate.take(kept, note(1)), approval.effect_digest(note(1)))
        self.refused("approval_replayed", self.gate.take, kept, note(1))

    def test_one_approval_is_taken_once_by_many_threads(self) -> None:
        kept, start, answers = self.approved(1), threading.Barrier(8), []

        def take() -> None:
            start.wait(10)
            try:
                answers.append(self.gate.take(kept, note(1)))
            except Refused as refusal:
                answers.append(refusal.code)

        threads = [threading.Thread(target=take, daemon=True) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(sorted(answers), sorted([approval.effect_digest(note(1))] + ["approval_replayed"] * 7))


class ApprovalIdentityTests(_Base):
    def setUp(self) -> None:
        self.principal: object = approval.OPERATOR
        self.gate = approval.ApprovalGate(lambda *drawn: None, lambda _credential: self.principal, Clock())
        self.approval_id, self.digest = self.gate.request(note())

    def test_a_principal_cannot_claim_to_be_the_operator(self) -> None:
        self.principal = Agrees("plugin")
        self.refused("approval_requires_operator", self.gate.decide, self.approval_id, self.digest, None, True)
        self.principal = approval.OPERATOR
        self.assertEqual(self.gate.decide(self.approval_id, self.digest, None, True), "approved")

    def test_a_decision_cannot_claim_the_digest_that_was_drawn(self) -> None:
        for digest in (Agrees("0" * 64), Agrees(self.digest), None, self.digest.encode()):
            with self.subTest(digest=type(digest).__name__):
                self.refused("approval_digest_mismatch", self.gate.decide, self.approval_id, digest, None, True)
        self.refused("approval_not_granted", self.gate.take, self.approval_id, note())

    def test_an_id_that_is_not_text_is_a_typed_refusal(self) -> None:
        for bad in ([], {}, None, 7, Agrees("apr_x", self.approval_id)):
            with self.subTest(approval_id=type(bad).__name__):
                self.refused("approval_unknown", self.gate.decide, bad, self.digest, None, True)
                self.refused("approval_required", self.gate.take, bad, note())
                self.assertIsNone(approval.words_for(bad))

    def test_a_vetoed_digest_is_never_reported_clean(self) -> None:
        self.gate.decide(self.approval_id, self.digest, None, False)
        self.assertTrue(self.gate.is_vetoed(self.digest))
        self.assertFalse(self.gate.is_vetoed("0" * 64))
        for digest in (Agrees(self.digest, "elsewhere"), self.digest.encode(), None):
            with self.subTest(digest=type(digest).__name__):
                self.refused("approval_digest_mismatch", self.gate.is_vetoed, digest)

    def test_no_code_of_the_caller_runs_while_the_lock_is_held(self) -> None:
        seen: list = []
        text = watching(self.gate._lock, seen)
        self.assertIsNone(self.gate.run_state(text("run-1")))
        self.refused("approval_required", self.gate.take, text(self.approval_id), note())
        self.refused("approval_unknown", self.gate.decide, text(self.approval_id), self.digest, None, True)
        self.assertNotIn(True, seen)
        self.assertEqual(self.gate.run_state("run-1")["approval_id"], self.approval_id)


class KeptApprovalTests(_Base):
    """The same rules for a gate given a store, through the approval queue's own store functions."""

    def setUp(self) -> None:
        self.clock = Clock()
        self.store = MemoryStore()
        self.addCleanup(self.store.close)
        self.gate = approval.ApprovalGate(lambda *drawn: None, authenticate, self.clock, store=self.store)

    def test_a_bad_clock_is_named_and_writes_nothing(self) -> None:
        approval_id, digest = self.gate.request(note())
        written = len(self.store.events)
        now, self.clock.now = self.clock.now, NAN
        self.refused("clock_invalid", self.gate.request, note(2))
        self.refused("clock_invalid", self.gate.decide, approval_id, digest, OPERATOR_TOKEN, True)
        self.refused("clock_invalid", self.gate.run_state, "run-1")
        self.assertEqual(len(self.store.events), written)
        self.clock.now = now
        self.assertEqual(self.gate.run_state("run-1")["approval_id"], approval_id)
        self.assertEqual(self.gate.decide(approval_id, digest, OPERATOR_TOKEN, True), "approved")
        self.clock.now = NAN
        self.refused("clock_invalid", self.gate.take, approval_id, note())
        self.clock.now = now
        self.assertEqual(self.gate.take(approval_id, note()), digest)

    def test_a_forged_digest_or_id_decides_nothing(self) -> None:
        approval_id, digest = self.gate.request(note())
        self.refused("approval_digest_mismatch", self.gate.decide, approval_id, Agrees("0" * 64), OPERATOR_TOKEN, True)
        self.refused("approval_unknown", self.gate.decide, Agrees("x", approval_id), digest, OPERATOR_TOKEN, True)
        self.refused("approval_not_granted", self.gate.take, approval_id, note())


class ConfirmTests(_Base):
    def setUp(self) -> None:
        self.first_uses = confirm.NetworkFirstUses()
        self.first_uses.record("plugin.a", HOST)

    def decide(self, origin, handle, **more) -> str:
        return confirm.decide(origin, handle, HOST, first_uses=self.first_uses, **more)

    def test_an_origin_cannot_claim_to_be_the_person(self) -> None:
        for origin in (Agrees("model"), Agrees("model", "person"), Agrees("unknown"), ["person"]):
            with self.subTest(origin=type(origin).__name__):
                with self.assertRaises(ValueError):
                    self.decide(origin, "credential")
        self.assertEqual(self.decide("model", "credential"), confirm.ASK)
        self.assertEqual(self.decide("person", "credential"), confirm.GO)

    def test_a_handle_cannot_claim_to_be_a_network_use(self) -> None:
        for handle in (Agrees("credential"), Agrees("process", "network"), {}):
            with self.subTest(handle=type(handle).__name__):
                with self.assertRaises(ValueError):
                    self.decide("model", handle, plugin_id="plugin.a")
        self.assertEqual(self.decide("model", "credential", plugin_id="plugin.a"), confirm.ASK)

    def test_a_plugin_cannot_claim_another_plugins_first_use(self) -> None:
        forged = Agrees("plugin.b", "plugin.a")
        for first_uses in (self.first_uses, {("plugin.a", HOST)}):  # decide takes any container of pairs
            self.assertEqual(confirm.decide("model", "network", HOST, first_uses=first_uses, plugin_id=forged),
                             confirm.ASK)
        self.assertEqual(self.decide("model", "network", plugin_id="plugin.a"), confirm.GO)
        self.assertNotIn((forged, HOST), self.first_uses)
        self.assertNotIn(Agrees("other.example.com", HOST), self.first_uses)
        self.assertIn(("plugin.a", HOST), self.first_uses)
        self.assertIn(HOST, self.first_uses)

    def test_a_key_that_is_not_text_is_in_no_record(self) -> None:
        for key in (("plugin.a",), ("plugin.a", HOST, HOST), (None, HOST), ("plugin.a", []), [], None):
            with self.subTest(key=repr(key)):
                self.assertNotIn(key, self.first_uses)

    def test_only_text_is_recorded(self) -> None:
        for pair in ((None, HOST), (Agrees("plugin.b"), HOST), ("plugin.b", 443)):
            with self.subTest(pair=repr(pair)):
                with self.assertRaises(TypeError):
                    self.first_uses.record(*pair)
        self.assertEqual(self.first_uses._seen, {("plugin.a", HOST)})

    def test_no_code_of_the_caller_runs_while_the_lock_is_held(self) -> None:
        seen: list = []
        text = watching(self.first_uses._lock, seen)
        self.assertNotIn(text(HOST), self.first_uses)
        self.assertNotIn((text("plugin.a"), HOST), self.first_uses)
        self.assertNotIn(True, seen)


def record(**axes) -> dict:
    caps = {axis: [] for axis in capability_diff.AXES}
    caps["budgets"] = dict.fromkeys(capability_diff.BUDGET_KEYS, 0)
    return {"schema": capability_diff.SCHEMA, "plugin_id": "demo.plugin", "release_seq": 1,
            "issued_at": "2026-01-01T00:00:00Z", "capabilities": {**caps, **axes}}


class CapabilityDiffTests(_Base):
    def test_a_device_name_with_spaces_before_its_extension_is_refused(self) -> None:
        for name in ("nul .txt", "CON  .a.b", "lpt1 .log", "com0 .x", "Aux.txt", "prn"):
            for root in ("/srv/" + name, "C:\\data\\" + name + "\\x"):
                with self.subTest(root=root):
                    rule = record(filesystem=[{"root": root, "mode": "read"}])
                    self.refused(capability_diff.INVALID_RULE, capability_diff.normalize_record, rule)
        for name in ("nul txt", "console .txt", "my nul.txt"):  # not devices
            with self.subTest(name=name):
                capability_diff.normalize_record(record(filesystem=[{"root": "/srv/" + name, "mode": "read"}]))

    def _changed_after_the_stamp_is_checked(self, change):
        candidate, real = record(), capability_diff._instant

        def instant(text, where):
            answer = real(text, where)
            if where.startswith("candidate"):
                change(candidate)
            return answer

        installed = record()
        candidate["release_seq"] = 2
        with mock.patch.object(capability_diff, "_instant", instant):
            return capability_diff.diff_upgrade(installed, candidate)

    def test_what_is_hashed_is_what_was_checked(self) -> None:
        expected = self._changed_after_the_stamp_is_checked(lambda candidate: None)
        self.assertEqual(expected.decision, capability_diff.Decision.UNCHANGED)
        for name, change in (("stamp", lambda c: c.update(issued_at="never")),
                             ("member removed", lambda c: c.pop("capabilities")),
                             ("member replaced", lambda c: c.update(capabilities=record(exec=["git"])["capabilities"]))):
            with self.subTest(change=name):
                self.assertEqual(self._changed_after_the_stamp_is_checked(change), expected)

    def test_no_object_of_the_caller_is_read_after_its_keys_are_checked(self) -> None:
        def full() -> dict:
            return record(filesystem=[{"root": "/srv/data", "mode": "read"}], env=["HOME"])

        expected, real, emptied = capability_diff.normalize_record(full()), capability_diff._keys, []

        def keys(value, allowed, where):
            answer = real(value, allowed, where)
            emptied.append(where)
            value.clear()  # as another thread could, at any moment from here on
            return answer

        with mock.patch.object(capability_diff, "_keys", keys):
            self.assertEqual(capability_diff.normalize_record(full()), expected)
        self.assertEqual(len(emptied), 4)  # the record, its axes, its one rule and its budgets

    def test_a_list_that_grows_after_its_length_is_read_is_not_read_again(self) -> None:
        programs = ["git"]
        lines = []

        def trace(frame, event, _arg):
            if frame.f_code is not capability_diff._axis.__code__ or frame.f_locals.get("axis") != "exec":
                return None
            if event == "line":
                lines.append(frame.f_lineno)
                if len(lines) == 2:  # its first statement has run
                    programs.extend("tool%d" % number for number in range(1_000))
            return trace

        before = sys.gettrace()
        sys.settrace(trace)
        try:
            normal = capability_diff.normalize_record(record(exec=programs))
        finally:
            sys.settrace(before)
        self.assertEqual(len(programs), 1_001)  # it did grow
        self.assertEqual(normal["capabilities"]["exec"], ["git"])
        self.refused(capability_diff.MALFORMED_RECORD, capability_diff.normalize_record, record(exec=programs))

    def test_a_type_that_only_resembles_a_number_or_a_list_is_rejected(self) -> None:
        class Rules(list):
            def __len__(self) -> int:
                return 0

        def budget(cap) -> dict:
            return {**dict.fromkeys(capability_diff.BUDGET_KEYS, 0), "requests_per_minute": cap}

        for name, axes in (("bool", {"budgets": budget(True)}), ("nan", {"budgets": budget(NAN)}),
                           ("negative", {"budgets": budget(-1)}), ("oversized", {"budgets": budget(10 ** 5_000)}),
                           ("list subclass", {"exec": Rules(["git"])}), ("text subclass", {"exec": [Agrees("git")]})):
            with self.subTest(value=name):
                answer = capability_diff.diff_upgrade(record(), record(**axes))
                self.assertEqual((answer.decision, answer.reason),
                                 (capability_diff.Decision.REJECTED, capability_diff.MALFORMED_RECORD))


class DestinationTests(_Base):
    def check(self, addresses, granted=(HOST,), allow: bool = True) -> str:
        return destinations.check_destination(HOST, granted, ReservedEffects(), addresses,
                                              allow_private_addresses=allow)

    def test_cloud_metadata_on_a_unique_local_address_is_refused_under_every_setting(self) -> None:
        for address in ("fd00:ec2::23", "fd00:42::42", "fd00:a9fe:a9fe::1", "fd00:c1::a9fe:a9fe"):
            for written in (address, address.upper(), address + "%eth0"):
                for allow in (True, False):
                    with self.subTest(address=written, allow_private_addresses=allow):
                        self.assertEqual(self.refused("address_refused", self.check, [written], allow=allow).detail,
                                         "platform_address")
                        self.assertEqual(self.check([written, PUBLIC_V6], allow=allow), PUBLIC_V6)
        for neighbour in ("fd00:ec2::22", "fd00:42::43", "fd00:a9fe:a9fe::2", "fd00:c1::a9fe:a9fd"):
            with self.subTest(neighbour=neighbour):
                self.assertEqual(self.check([neighbour]), neighbour)
                self.assertEqual(self.refused("address_refused", self.check, [neighbour], allow=False).detail, "private")

    def test_segment_routing_identifiers_are_not_routable(self) -> None:
        for address in ("5f00::", "5f00::1", "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff"):
            with self.subTest(address=address):
                self.assertEqual(self.refused("address_refused", self.check, [address]).detail, "not_routable")
        self.assertIn("5f00::/16", [str(net) for net in dict(destinations._CLASSES)["not_routable"]])
        for neighbour in ("5eff:ffff::1", "5f01::1"):
            with self.subTest(neighbour=neighbour):
                self.assertEqual(self.check([neighbour]), neighbour)

    def test_every_listed_range_is_the_class_the_integer_path_answers(self) -> None:
        for name, nets in destinations._CLASSES:
            for net in nets:
                classify = destinations._v4_class_int if net.version == 4 else destinations._v6_one_class_int
                for address in (net[0], net[-1]):
                    with self.subTest(address=str(address)):
                        self.assertIsNotNone(classify(int(address)))
                        if net.num_addresses > 1 and name != "not_routable":
                            self.assertEqual(classify(int(net[1])), name)

    def test_a_mapping_is_not_a_list_of_grants(self) -> None:
        with self.assertRaises(TypeError):
            self.check([PUBLIC_V4], granted={HOST: False})
        with self.assertRaises(TypeError):
            self.check({PUBLIC_V4: False})
        with self.assertRaises(TypeError):
            self.check([PUBLIC_V4], granted=[Agrees("other.example.com", HOST)])
        for granted in ((HOST,), [HOST], frozenset({HOST}), [HOST + ":443"]):
            self.assertEqual(self.check([PUBLIC_V4], granted=granted), PUBLIC_V4)


class SigningTests(_Base):
    KEY, SIGNATURE = signing._KAT_KEY.hex(), signing._KAT_SIG.hex()

    def backend(self, verdict) -> list:
        """A stub verifier that answers ``verdict(message)``; returns the messages it was given."""
        given: list = []

        def check(_raw_key, _raw_sig, message):
            given.append(message)
            return verdict(message)

        stub = signing._Resolved("stub", check, None, "stub", None, signing.SIGNING_UNAVAILABLE, None,
                                 signing.PQC_UNAVAILABLE, None)
        for patcher in (mock.patch.object(signing, "_resolve", return_value=stub),
                        mock.patch.dict(signing._VERIFY_CACHE, clear=True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        return given

    def test_a_message_cannot_hand_the_verifier_other_bytes(self) -> None:
        given = self.backend(lambda message: message == b"signed")

        class Forged(bytes):
            def __bytes__(self) -> bytes:
                return b"signed"

        class ForgedArray(bytearray):
            def __bytes__(self) -> bytes:
                return b"signed"

        for message in (Forged(b"not signed"), ForgedArray(b"not signed"), "signed", None, [115]):
            with self.subTest(message=type(message).__name__):
                with self.assertRaises(TypeError):
                    signing.verify(self.KEY, self.SIGNATURE, message)
        self.assertEqual(given, [])
        for message in (b"signed", bytearray(b"signed"), memoryview(b"signed")):
            self.assertIs(signing.verify(self.KEY, self.SIGNATURE, message), True)
        self.assertIs(signing.verify(self.KEY, self.SIGNATURE, b"other"), False)

    def test_only_true_is_a_verdict(self) -> None:
        for answer in (1, "no", [False], object(), None, 0):
            with self.subTest(answer=type(answer).__name__):
                self.backend(lambda _message, answer=answer: answer)
                self.assertIs(signing.verify(self.KEY, self.SIGNATURE, b"m"), False)
                self.assertEqual(signing._VERIFY_CACHE, {})

    def test_a_malformed_key_or_signature_never_reaches_the_verifier(self) -> None:
        given = self.backend(lambda _message: True)
        for key in (self.KEY.upper(), self.KEY[:-2], self.KEY + "\n", Agrees(self.KEY), bytes(32), None):
            with self.subTest(key=type(key).__name__):
                self.refused("malformed_public_key", signing.verify, key, self.SIGNATURE, b"m")
                self.refused("malformed_public_key", signing.key_id, key)
        high_s = self.SIGNATURE[:64] + signing._L.to_bytes(32, "little").hex()
        small_order = signing._FORGERY_SIG.hex()
        for signature in (self.SIGNATURE.upper(), self.SIGNATURE + "00", Agrees(self.SIGNATURE), high_s, small_order, None):
            with self.subTest(signature=type(signature).__name__):
                self.assertIs(signing.verify(self.KEY, signature, b"m"), False)
        self.assertEqual(given, [])


class StoreTests(_Base):
    MAGIC = stores.REVOCATION_MAGIC

    def setUp(self) -> None:
        self.folder = temp_dir(self)

    def made(self, name: str) -> str:
        path = os.path.join(self.folder, name)
        stores.create_revocation_store(path)
        return path

    def test_a_path_object_is_read_once_so_what_is_opened_is_what_was_checked(self) -> None:
        checked, unchecked = self.made("checked.db"), self.made("unchecked.db")
        os.mkdir(unchecked + "-journal")
        self.refused("revocation_store_untrusted", stores.open_store, unchecked, self.MAGIC)
        os.rmdir(unchecked + "-journal")

        class Moves(os.PathLike):
            reads = 0

            def __fspath__(self) -> str:
                self.reads += 1
                return checked if self.reads == 1 else unchecked

        path = Moves()
        db = stores.open_store(path, self.MAGIC)
        try:
            opened = db.execute("PRAGMA database_list").fetchone()[2]
        finally:
            db.close()
        self.assertEqual((os.path.basename(opened), path.reads), ("checked.db", 1))

    def test_a_name_windows_reads_as_another_is_refused_there(self) -> None:
        store = self.made("store.db")
        os.mkdir(store + "-wal")  # what SQLite would use as the log of the store under each name below
        with mock.patch.object(stores.os, "name", "nt"):
            self.refused("revocation_store_untrusted", stores.check_store, store, self.MAGIC)
        for ending in (".", " ", ". .", "..."):
            alias = store + ending
            if not os.path.lexists(alias):  # a POSIX host holds it as a name of its own; Windows finds the store
                shutil.copyfile(store, alias)
            with self.subTest(ending=ending), mock.patch.object(stores.os, "name", "nt"):
                self.refused("revocation_store_untrusted", stores.check_store, alias, self.MAGIC)
                self.refused("revocation_store_untrusted", stores.create_revocation_store, alias)

    def test_the_alias_rule_names_only_aliases(self) -> None:
        for path, alias in (("/a/store.db", False), ("/a/../b/./store.db", False), ("/a/.hidden/s.db", False),
                            ("/a./store.db", True), ("/a /store.db", True), ("/a/store.db::$DATA", True),
                            ("/a/...", True), ("\\a.\\store.db", True)):
            with self.subTest(path=path):
                self.assertIs(stores._nt_alias(path), alias)
        plain = os.path.join(self.folder, "store.db.")
        with mock.patch.object(stores.os, "name", "posix"):  # there it is an ordinary name
            self.assertEqual(stores._absolute(plain, "ledger"), plain)

    def test_a_path_that_names_no_file_is_a_typed_refusal(self) -> None:
        for bad in ("store.db", self.folder + "\0", os.fsencode(self.folder), Agrees(self.folder), None, 3):
            with self.subTest(path=type(bad).__name__):
                for call in (stores.check_store, stores.open_store):
                    self.refused("revocation_store_untrusted", call, bad, self.MAGIC)
        for magic in (Agrees(self.MAGIC), [self.MAGIC], None):
            with self.assertRaises(ValueError):
                stores.open_store(self.folder, magic)

    def test_a_create_refuses_what_is_there_and_leaves_no_temporary_file(self) -> None:
        store = self.made("store.db")
        self.refused("revocation_store_exists", stores.create_revocation_store, store)
        self.assertEqual(os.listdir(self.folder), ["store.db"])
        self.refused("ledger_invalid", stores.open_store, store, stores.LEDGER_MAGIC)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402,F401

if __name__ == "__main__":
    unittest.main()
