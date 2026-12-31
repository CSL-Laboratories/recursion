"""Damage, spoofed names, locks and interruptions at the bounds of the approval core.

* store: a row SQLite or JSON reads but the core could never have written (or whose columns say another thing than its
  record) is one damaged row: it stops no start, sweep or list, and carries nothing out twice.
* queue and model: whoever calls, what is refused is refused by a typed code before anything is compared or kept.
* registry: one key id names one principal, a ledger is a regular file, and no callback runs into the registry's lock.
* soundgate: a stop, an effect or a retirement that is interrupted leaves no caller waiting and no false record, and
  repeated stops do not grow the barrier.

Every wait is bounded, so that a broken build fails instead of hanging.
"""

from __future__ import annotations

import base64
import json
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.approvals import hooks, model, principal_registry, record, soundgate, store
from recursion_core.approvals.model import ApprovalRefused
from recursion_core.approvals.queue import ApprovalQueue, timestamp_of
from recursion_core.control.methods import NotAccepted
from recursion_core.events.db import FakeStore
from recursion_core.plugin_security import signing
from recursion_core.workspace._durable_io import DurableIOError

BOUND_S = 8
T0 = 1_767_225_600  # 2026-01-01T00:00:00Z
WINDOW = 300
OWNER = {"kind": "owner", "id": "local"}
NAN, INF = float("nan"), float("inf")
HALF = "\ud800"  # half a surrogate pair: JSON reads it, UTF-8 cannot write it
EFFECT = {"kind": "engine_tool", "engine": "claude", "session_id": None, "run_id": "r1", "tool": "Bash",
          "cwd": "/w", "input": {"a": 1}}


class Strict(str):
    """Text that must never be compared."""

    __hash__ = str.__hash__

    def __eq__(self, other):
        raise RuntimeError("unexpected comparison")


class Word(str):
    """Text in every way but its type."""


class Uncopyable(dict):
    def __deepcopy__(self, memo):
        raise RuntimeError("not copied")


def in_time(case: unittest.TestCase, call):
    """What ``call`` returned or raised on a thread of its own, or a failure when it is still running at the bound."""
    out: list = []

    def run() -> None:
        try:
            out.append(call())
        except BaseException as exc:  # noqa: BLE001 - handed to the test
            out.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(BOUND_S)
    case.assertFalse(thread.is_alive(), "the call never came back")
    return out[0]


class OnAStore(unittest.TestCase):
    """A queue over the event store's own code, on a temporary file."""

    def setUp(self) -> None:
        self.now = float(T0)
        self.store = FakeStore()
        self.addCleanup(self.store.close)
        self.minted = 0
        self.queue = self.another(declare_tables=True)

    def another(self, *, declare_tables: bool = False) -> ApprovalQueue:
        queue = ApprovalQueue(clock=lambda: self.now, mint=self.mint, retry_seconds=0.01,
                              deadlines={"engine_tool": WINDOW, "plugin_effect": WINDOW})
        queue.attach(self.store, declare_tables=declare_tables)
        return queue

    def mint(self) -> str:
        self.minted += 1
        return "apr-%d" % self.minted

    def ask(self, **changed) -> str:
        return self.queue.ask({**EFFECT, **changed}, {"engine_request_id": "toolu_1"})

    def sql(self, statement: str, *params) -> list:
        with self.store.transaction() as tx:
            return tx.execute(statement, params)

    def row(self, approval_id: str) -> dict:
        return self.store.rows[("approvals_records", approval_id)]

    def rewrite(self, approval_id: str, text: str) -> None:
        self.sql("UPDATE approvals_records SET record = ? WHERE approval_id = ?", text, approval_id)

    def load(self, approval_id):
        with self.store.transaction() as tx:
            return store.load(tx, approval_id)

    def approve(self, approval_id: str) -> dict:
        params = {"approval_id": approval_id, "surface": "cli"}
        with self.store.transaction() as tx:
            self.assertEqual(self.queue.open_in(tx, OWNER, params)["code"], "ok")
            held = store.load(tx, approval_id)
            said = self.queue.answer_in(tx, OWNER, {**params, "expected_revision": 1, "digest": held["digest"],
                                                    "answer": "approve"}, lambda call: None)
        self.assertEqual(said["code"], "ok")
        return said["approval"]

    def binding(self, approval_id: str):
        with self.store.transaction() as tx:
            return store.binding_of(tx, approval_id)

    def refused(self, code: str, call, *args, **kwargs) -> None:
        with self.assertRaises(ApprovalRefused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def set_aside(self, *damaged: str) -> None:
        """At their deadline the damaged rows leave the queue, every other row expires, and nothing is due again."""
        self.now = T0 + WINDOW
        with self.assertLogs("recursion_core.approvals.queue", "ERROR"):
            expired = {held["approval_id"] for held in self.queue.sweep()}
        states = dict(self.sql("SELECT approval_id, state FROM approvals_records"))
        self.assertEqual({key for key, state in states.items() if state == "unreadable"}, set(damaged))
        self.assertEqual(expired, {key for key, state in states.items() if state == "expired"})
        with self.store.transaction() as tx:
            self.assertEqual((store.due(tx, 2**60), store.next_deadline(tx)), ([], None))


class DamagedRows(OnAStore):
    def damage(self, approval_id: str) -> dict:
        """Texts JSON reads as an approval's record, though the core never wrote one of them."""
        held = json.loads(self.row(approval_id)["record"])
        whole = json.dumps(held)

        def with_input(text: str) -> str:
            return whole.replace('"input": {"a": 1}', '"input": {"a": %s}' % text)

        return {"half a surrogate pair": with_input('"\\ud800"'),
                "half a pair as a name": whole.replace('"a": 1', '"\\udfff": 1'),
                "not a number": with_input("NaN"), "infinity": with_input("-Infinity"),
                "past every float": with_input("1e999"), "nested past an effect": with_input("[" * 80 + "]" * 80),
                "a member twice": whole[:-1] + ', "state": "pending"}',
                "a member twice, deeper": whole.replace('"tool": "Bash"', '"tool": "Read", "tool": "Bash"')}

    def test_a_record_the_core_could_not_write_back_is_damage(self) -> None:
        for name, text in self.damage(self.ask()).items():
            with self.subTest(name):
                approval_id = self.ask()
                self.rewrite(approval_id, text.replace("apr-1", approval_id))
                self.assertEqual(json.loads(self.row(approval_id)["record"])["approval_id"], approval_id)
                self.refused("record_invalid", self.load, approval_id)

    def test_such_a_row_is_set_aside_and_holds_back_no_other_deadline(self) -> None:
        first, damaged, last = self.ask(), self.ask(), self.ask()
        self.rewrite(damaged, self.damage(damaged)["half a surrogate pair"])
        self.set_aside(damaged)
        self.assertEqual([self.row(key)["state"] for key in (first, last)], ["expired", "expired"])

    def test_such_a_row_stops_no_start(self) -> None:
        damaged = self.ask()
        self.rewrite(damaged, self.damage(damaged)["half a surrogate pair"])
        restarted = self.another()
        self.addCleanup(restarted.stop)
        with self.assertLogs("recursion_core.approvals.queue", "ERROR"):
            said = restarted.start(SimpleNamespace(store=self.store))
        self.assertEqual((said["code"], restarted.ready), ("started", True))
        self.assertEqual(self.row(damaged)["state"], "unreadable")

    def test_text_that_is_not_utf_8_is_one_damaged_row(self) -> None:
        damaged, whole = self.ask(), self.ask()
        self.sql("UPDATE approvals_records SET record = CAST(? AS TEXT) WHERE approval_id = ?", b'{"a":"\xff"}', damaged)
        self.refused("record_invalid", self.load, damaged)
        with self.assertLogs("recursion_core.approvals.store", "ERROR"):
            listed = self.queue.list_page({})["approvals"]
        self.assertEqual([item["approval_id"] for item in listed], [whole])
        self.set_aside(damaged)

    def test_a_refused_row_that_is_not_utf_8_keeps_its_veto(self) -> None:
        digest = self.load(self.ask())["digest"]
        self.sql("UPDATE approvals_records SET source = 'plugin_effect', state = 'vetoed', record = CAST(? AS TEXT)",
                 b'{"digest":"' + digest.encode() + b'","x":"\xff"}')
        with self.store.transaction() as tx:
            self.assertIs(store.vetoed(tx, digest), True)
            self.assertIs(store.vetoed(tx, "0" * 64), False)

    def test_a_consumed_approval_whose_record_is_put_back_is_not_carried_out_again(self) -> None:
        approval_id = self.ask()
        held, binding = self.approve(approval_id), self.binding(approval_id)
        before = self.row(approval_id)["record"]
        self.assertEqual(self.queue.consume(approval_id, 1, held["digest"], binding)["state"], "consumed")
        self.rewrite(approval_id, before)
        self.refused("record_invalid", self.queue.consume, approval_id, 1, held["digest"], binding)
        self.assertEqual(self.row(approval_id)["state"], "consumed")

    def test_a_row_whose_columns_say_another_thing_is_not_due_for_ever(self) -> None:
        resolved, moved, whole = self.ask(), self.ask(), self.ask()
        self.approve(resolved)
        self.sql("UPDATE approvals_records SET state = 'pending' WHERE approval_id = ?", resolved)
        self.sql("UPDATE approvals_records SET expires_ms = 5 WHERE approval_id = ?", moved)
        with self.store.transaction() as tx:
            self.assertEqual(store.due(tx, T0 * 1000), [moved])
        for approval_id in (resolved, moved):
            self.refused("record_invalid", self.load, approval_id)
        with self.assertLogs("recursion_core.approvals.queue", "ERROR"):
            self.assertEqual(self.queue.sweep(), [])
        with self.store.transaction() as tx:  # the next turn waits for a deadline that is still to come
            self.assertEqual(store.next_deadline(tx), (T0 + WINDOW) * 1000)
        self.set_aside(resolved, moved)
        self.assertEqual(self.row(whole)["state"], "expired")

    def test_a_deadline_column_that_is_no_whole_number_is_due_now(self) -> None:
        for damaged in ("junk", 1.5, b"\x01"):
            with self.subTest(damaged=damaged):
                self.now = float(T0)
                approval_id = self.ask()
                self.sql("UPDATE approvals_records SET expires_ms = ? WHERE approval_id = ?", damaged, approval_id)
                with self.store.transaction() as tx:
                    self.assertEqual(store.next_deadline(tx), 0)
                    self.assertEqual(store.due(tx, T0 * 1000), [approval_id])
                with self.assertLogs("recursion_core.approvals.queue", "ERROR"):
                    self.assertEqual(self.queue.sweep(), [])
                self.assertEqual(self.row(approval_id)["state"], "unreadable")

    def test_a_row_with_no_id_is_set_aside_once(self) -> None:
        approval_id = self.ask()
        self.sql("UPDATE approvals_records SET approval_id = NULL")
        self.set_aside(None)
        self.assertIsNone(self.load(approval_id))

    def test_a_row_set_aside_is_never_answered_again(self) -> None:
        approval_id = self.ask()
        with self.store.transaction() as tx:
            store.set_aside(tx, approval_id)
            self.refused("record_invalid", self.queue.open_in, tx, OWNER, {"approval_id": approval_id, "surface": "cli"})

    def test_a_binding_that_is_not_this_approvals_own_is_no_binding(self) -> None:
        approval_id, other = self.ask(), self.ask()
        whole = self.binding(approval_id)
        text = json.dumps(whole)
        for name, damaged in (("another approval", json.dumps({**whole, "approval_id": other})),
                              ("a member less", json.dumps({key: whole[key] for key in list(whole)[1:]})),
                              ("a member twice", text[:-1] + ', "engine_request_id": "toolu_2"}'),
                              ("half a surrogate pair", text.replace("toolu_1", "\\ud800"))):
            with self.subTest(name):
                self.sql("UPDATE approvals_bindings SET binding = ? WHERE approval_id = ?", damaged, approval_id)
                self.assertIsNone(self.binding(approval_id))
        self.assertEqual(self.binding(other)["approval_id"], other)
        told: list = []
        self.queue.subscribe_answered(lambda held, binding: told.append((held["approval_id"], binding)))
        self.sql("UPDATE approvals_bindings SET binding = ? WHERE approval_id = ?",
                 json.dumps({**whole, "approval_id": other}), approval_id)
        self.now = T0 + WINDOW
        self.queue.sweep()
        self.assertEqual(sorted(told, key=str), [(approval_id, None), (other, {**whole, "approval_id": other})])

    def test_an_end_is_declared_for_a_source_a_record_has(self) -> None:
        class Gate:
            """A weakly referenced declarer of an end."""

        gate = Gate()
        for source in ("plugin-effect", "", None, ["plugin_effect"], Word("plugin_effect")):
            with self.subTest(source=source):
                self.refused("source", store.declare_end, self.store, gate, source, 60)
        approval_id = self.ask()
        store.declare_end(self.store, gate, "engine_tool", 60)
        self.assertEqual(store.end_of(self.store, self.load(approval_id)), (T0 + 60) * 1000)

    def test_what_the_core_wrote_is_read_back_whole(self) -> None:
        nested: list = [1.5]
        while len(nested) < 63:
            nested.append([nested[-1]])
        for name, tool_input in (("nested", {"a": nested[58]}), ("text", {"\u00e9": "\U0001f600\x00\x7f", "n": -(2**53) + 1})):
            with self.subTest(name):
                approval_id = self.ask(input=tool_input)
                self.assertEqual(self.load(approval_id)["effect"]["input"], tool_input)
                held = self.approve(approval_id)
                done = self.queue.consume(approval_id, 1, held["digest"], self.binding(approval_id))
                self.assertEqual(done["state"], "consumed")
        asked = {"approval_id": "apr-deep", "source": "engine_tool", "session_id": None, "run_id": "r1", "turn_id": None,
                 "requested_at": timestamp_of(T0), "expires_at": timestamp_of(T0 + 1)}
        deepest = model.new_request(**asked, effect={**EFFECT, "input": {"a": nested[62]}})
        self.sql("INSERT INTO approvals_records VALUES (?, ?, ?, ?, ?, ?, ?)", "apr-deep", "pending", (T0 + 1) * 1000,
                 "run:r1", "engine_tool", 0, store.text_of(deepest))  # deeper than an event may be, and still a record
        self.assertEqual(self.load("apr-deep"), deepest)
        self.refused("too_deep", model.new_request, **asked, effect={**EFFECT, "input": {"a": [nested[62]]}})


class QueueAndModel(OnAStore):
    def test_a_list_takes_only_the_methods_parameters(self) -> None:
        for _ in range(3):
            self.ask()
        for detail, params in (("limit", {"limit": -2}), ("limit", {"limit": 0}), ("limit", {"limit": True}),
                               ("limit", {"limit": 1001}), ("after", {"after": 7}), ("state", {"state": "unreadable"}),
                               ("params", None), ("params", {Word("limit"): 1})):
            with self.subTest(params=params):
                self.assertEqual(self.queue.list_page(params), {"code": "request_invalid", "detail": detail})
        self.assertEqual(len(self.queue.list_page({"limit": 2})["approvals"]), 2)

    def test_a_wait_on_what_is_no_id_registers_nothing(self) -> None:
        for approval_id in (["apr-1"], {}, None, Word("apr-1"), Strict("apr-1")):
            with self.subTest(kind=type(approval_id).__name__):
                with mock.patch.object(self.store, "transaction", side_effect=AssertionError("read")):
                    self.refused("record_invalid", self.queue.wait, approval_id, 0)
                self.assertEqual((self.queue._done, self.queue._done_waiters), ({}, {}))

    def test_a_queue_with_no_store_refuses_a_wait_and_a_consumption(self) -> None:
        queue = ApprovalQueue()
        self.refused("store_absent", queue.wait, "apr-1", 0)
        self.refused("store_absent", queue.consume, "apr-1", 1, "0" * 64, None)

    def test_a_retry_pause_that_would_end_the_worker_is_refused(self) -> None:
        for pause in (NAN, INF, -1, -0.5, threading.TIMEOUT_MAX * 2, 10**400, True, "1", None):
            with self.subTest(pause=str(pause)[:12]):
                self.refused("timeout", ApprovalQueue, retry_seconds=pause)
        self.assertEqual([ApprovalQueue(retry_seconds=pause)._retry for pause in (0, 0.0, 5)], [0, 0.0, 5])

    def test_a_name_is_never_compared_before_it_is_held_to_plain_text(self) -> None:
        refusal = {"code": "request_invalid", "detail": "params"}
        whole = {"approval_id": self.ask(), "surface": "cli"}
        for strict in whole:
            params = {Strict(name) if name == strict else name: value for name, value in whole.items()}
            with self.subTest(name=strict), self.store.transaction() as tx:
                self.assertEqual(self.queue.open_in(tx, OWNER, params), refusal)
                self.assertEqual(self.queue.answer_in(tx, OWNER, params, self.fail), refusal)
        named = {Strict("command_id"): "command-1"}
        self.assertEqual(model.command_id_refusal(named), refusal)
        with self.assertRaises(NotAccepted):
            hooks.install_tenant(OWNER, named)

    def test_text_that_cannot_be_kept_is_refused_before_the_store(self) -> None:
        plugin = {"schema": "csl-effect/vNext", "kind": "note.post", "plugin_id": "notes", "run_id": "r1",
                  "connection": "c", "currency": "USD", "amount_minor": 0, "payload": {},
                  "scope": dict.fromkeys(("account", "venue", "contract_family", "adapter", "environment"), "x")}
        line = {"label": "why", "value": "because", "trust": "untrusted"}
        with mock.patch.object(self.store, "transaction", side_effect=AssertionError("written")):
            for name in ("label", "value"):
                with self.subTest(name):
                    self.refused("record_invalid", self.queue.request, "plugin_effect", plugin, run_id="r1",
                                 display=[{**line, name: HALF}])
            self.refused("binding_mismatch", self.queue.ask, EFFECT, {"engine_request_id": HALF})
        self.assertTrue(self.queue.request("plugin_effect", plugin, run_id="r1", display=[{**line, "value": "\u00e9"}]))
        held = self.load("apr-%d" % self.minted)
        for name, value in (("display[0].value", {"display": [{**line, "value": HALF}]}),
                            ("rendered[0].text", {"rendered": [{"text": HALF, "trust": "trusted"}]})):
            self.assertEqual(record.shape_problem({**held, **value}), name)

    def test_a_display_that_is_no_list_of_objects_is_a_typed_refusal(self) -> None:
        for display in (None, 7, "why", [["label", "why"]], [Uncopyable()], {"label": "why"}):
            with self.subTest(display=display):
                self.refused("display", model.new_request, approval_id="apr-1", source="engine_tool", effect=EFFECT,
                             session_id=None, run_id="r1", turn_id=None, requested_at=timestamp_of(T0),
                             expires_at=timestamp_of(T0 + 1), display=display)

    def test_a_change_to_what_cannot_be_copied_is_a_typed_refusal(self) -> None:
        held = self.load(self.ask())
        nested: list = []
        for _ in range(100_000):
            nested = [nested]
        try:
            for name, tool_input in (("uncopyable", Uncopyable()), ("too deep", {"a": nested})):
                with self.subTest(name):
                    self.refused("effect", model.change, held, effect={**EFFECT, "input": tool_input})
        finally:
            while nested:  # unnest by hand: no interpreter has to free it recursively
                nested = nested.pop()
        self.assertEqual(model.change(held, effect={**EFFECT, "input": {"a": 2}})["revision"], 2)


def _encoded(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class Registry(unittest.TestCase):
    HUMAN = "human:reviewer"
    UNSEEN = ("", " ", "a b", "id\u200b", "id\u202e", "id\n", "id\x00", "\u0456d", HALF, "x" * 257, Word("id"))

    def make(self, **kwargs) -> principal_registry.PrincipalRegistry:
        registry = principal_registry.PrincipalRegistry(**kwargs)
        registry.register_human(self.HUMAN, _encoded(b"h" * 32))
        return registry

    def sign_off(self, registry, nonce: str, **changed) -> dict:
        fields = {"principal_id": self.HUMAN, "card_digest": "sha256:" + "a" * 64, "decision": "approve",
                  "sig_b64u": _encoded(b"s" * 64), "nonce": nonce, "user_presence_attested": True, "now_ms": 100,
                  "verifier": lambda key, signature, message: True}
        return registry.verify_human_signoff(**{**fields, **changed})

    def refused(self, code: str, call, *args, **kwargs) -> None:
        with self.assertRaises(principal_registry.PrincipalRegistryError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def folder(self) -> Path:
        held = tempfile.TemporaryDirectory(prefix="approvals-ledger-")
        self.addCleanup(held.cleanup)
        return Path(held.name)

    def test_an_id_no_reader_can_tell_apart_is_not_pinned(self) -> None:
        registry = self.make()
        for text in self.UNSEEN:
            for field in ("key_id_override", "multisig_group"):
                with self.subTest(field=field, text=ascii(text)[:20]):
                    self.refused("E_PRINCIPAL_KEYSTORE_OVERLAP", registry.register_human, "human:other",
                                 _encoded(b"o" * 32), **{field: text})
        self.assertIsNone(registry.get_human("human:other"))
        pinned = registry.register_human("human:other", _encoded(b"o" * 32), key_id_override="id", multisig_group="g1")
        self.assertEqual((pinned.key_id, pinned.multisig_group), ("id", "g1"))

    def test_no_principal_is_pinned_under_the_id_of_anothers_key(self) -> None:
        agent, human = _encoded(b"a" * 32), _encoded(b"o" * 32)
        own = signing.key_id((b"a" * 32).hex())
        for first in ("agent", "human"):
            with self.subTest(first=first):
                registry = principal_registry.PrincipalRegistry()
                steps = [lambda: registry.register_agent("agent:a", agent, key_id_override="renamed"),
                         lambda: registry.register_human("human:o", human, key_id_override=own)]
                one, two = steps if first == "agent" else reversed(steps)
                pinned = one()
                self.refused("E_PRINCIPAL_KEYSTORE_OVERLAP", two)
                self.assertEqual(one(), pinned)
                self.assertEqual(len(registry.trusted_proposers()) + len(registry.trusted_approvers()), 1)

    def test_the_tables_of_principals_are_bounded(self) -> None:
        registry = self.make()
        with mock.patch.object(principal_registry, "_CAP", 2):
            registry.register_human("human:b", _encoded(b"b" * 32))
            self.refused("E_PRINCIPAL_KEYSTORE_OVERLAP", registry.register_human, "human:c", _encoded(b"c" * 32))
            self.assertEqual(registry.register_human("human:b", _encoded(b"b" * 32)).principal_id, "human:b")
        self.assertEqual(sorted(registry.trusted_approvers()), ["human:b", self.HUMAN])
        self.assertEqual(len(registry._pubkeys), 2)

    def test_a_sign_off_names_a_digest_a_reader_can_see(self) -> None:
        registry, asked = self.make(), []

        def verifier(*args) -> bool:
            asked.append(args)
            return True

        for text in self.UNSEEN:
            for field in ("card_digest", "params_digest"):
                with self.subTest(field=field, text=ascii(text)[:20]):
                    self.refused("E_CARD_AGENT_APPROVER", self.sign_off, registry, "n", verifier=verifier,
                                 **{field: text})
        self.assertEqual((asked, len(registry._consumed_signoffs)), ([], 0))
        self.assertEqual(self.sign_off(registry, "n", verifier=verifier)["decision"], "approve")

    def test_a_sign_off_asked_for_inside_a_sign_off_is_refused_and_never_hangs(self) -> None:
        for kind in ("memory", "ledger"):
            with self.subTest(kind):
                registry = self.make(replay_path=self.folder() / "ledger.json" if kind == "ledger" else None)
                nested: list = []

                def before_commit() -> str:
                    self.refused("E_CARD_AGENT_APPROVER", self.sign_off, registry, "inner")
                    nested.append("refused")
                    return "done"

                said = in_time(self, lambda: self.sign_off(registry, "outer", before_commit=before_commit))
                self.assertEqual((said["outcome"], nested), ("done", ["refused"]))
                self.assertEqual(len(registry._consumed_signoffs), 1)
                self.sign_off(registry, "inner")  # the refusal spent no nonce, and the lock is free
                self.refused("E_CARD_AGENT_APPROVER", self.sign_off, registry, "outer")

    def test_plane_b_is_told_once_the_locks_are_released(self) -> None:
        told: list = []

        def sink(event) -> None:
            told.append((event["detail"], registry._consume_lock.locked()))
            if len(told) == 1:  # a sink may ask the registry anything, another sign-off included
                self.refused("E_CARD_AGENT_APPROVER", self.sign_off, registry, "from the sink")

        registry = self.make(replay_path=self.folder() / "ledger.json", on_plane_b=sink)

        def tainted(path, state, latch, **kwargs) -> None:  # the ledger was replaced, and its sync failed
            path.write_bytes(b"{}")
            latch.taint(OSError(5, "io"))
            raise DurableIOError("io", code="E_DIO_TAINTED_EIO")

        with mock.patch.object(principal_registry, "publish_ledger", side_effect=tainted):
            raised = in_time(self, lambda: self.sign_off(registry, "one"))
        self.assertIsInstance(raised, principal_registry.PrincipalRegistryError)
        self.assertEqual(raised.detail, "indeterminate replay ledger persistence")
        self.assertEqual(told[0], ("indeterminate replay ledger persistence", False))
        self.assertEqual([held for _, held in told], [False] * len(told))

    def test_a_ledger_that_is_no_regular_file_spends_nothing(self) -> None:
        path = self.folder() / "ledger.json"
        registry = self.make(replay_path=path)
        real = os.lstat
        for name, kind in (("link", stat.S_IFLNK), ("pipe", stat.S_IFIFO), ("folder", stat.S_IFDIR)):

            def lstat(target, *args, kind=kind, **kwargs):
                if os.fspath(target) == str(path):
                    return SimpleNamespace(st_mode=kind | 0o600)
                return real(target, *args, **kwargs)

            with self.subTest(name), mock.patch.object(os, "lstat", lstat):
                self.refused("E_CARD_AGENT_APPROVER", self.sign_off, registry, "n")
                self.assertEqual((path.exists(), len(registry._consumed_signoffs)), (False, 0))
        self.assertEqual(self.sign_off(registry, "n")["decision"], "approve")
        self.refused("E_CARD_AGENT_APPROVER", self.sign_off, self.make(replay_path=path), "n")
        alias = path.with_name("alias.json")
        try:
            os.symlink(path.with_name("gone.json"), alias)
        except OSError:
            return  # this host lets no plain user make a link; the kinds above stand for it
        self.refused("E_CARD_AGENT_APPROVER", self.sign_off, self.make(replay_path=alias), "n")
        self.assertTrue(alias.is_symlink())


class Interrupting:
    """The audit queue, with the first put of a chosen item interrupted before or after the item is in."""

    def __init__(self, inner, chosen, *, after: bool) -> None:
        self.inner, self.chosen, self.after, self.done = inner, chosen, after, False
        self.get, self.empty = inner.get, inner.empty

    def put(self, item) -> None:
        first = not self.done and self.chosen(item)
        if first and not self.after:
            self.done = True
            raise KeyboardInterrupt
        self.inner.put(item)
        if first:
            self.done = True
            raise KeyboardInterrupt


class Soundgate(unittest.TestCase):
    EXEC = soundgate.EffectClass.PROCESS_EXEC

    def make(self, sink, **settings) -> soundgate.SoundgateBarrier:
        barrier = soundgate.SoundgateBarrier(soundgate.PrincipalKind.LOCAL_INTERACTIVE, sink,
                                             soundgate.SoundgatePolicy(**settings))
        self.addCleanup(barrier.retire, BOUND_S)
        return barrier

    def held_sink(self):
        entered, go, taken = threading.Event(), threading.Event(), []

        def sink(item) -> None:
            entered.set()
            go.wait(60)
            taken.append(item)

        return sink, entered, go, taken

    def interrupted(self, barrier, chosen, after: bool, call) -> None:
        barrier._queue = Interrupting(barrier._queue, chosen, after=after)
        with self.assertRaises(KeyboardInterrupt):
            call()
        self.assertTrue(barrier._queue.done)

    def waiting_caller(self, barrier, entered):
        """A caller held by the sink for longer than the test lasts, unless something wakes it."""
        said: list = []
        caller = threading.Thread(target=lambda: said.append(barrier.evaluate(self.EXEC, approved=True)), daemon=True)
        caller.start()
        self.assertTrue(entered.wait(BOUND_S))
        return caller, said

    def test_repeated_stops_do_not_grow_the_barrier(self) -> None:
        def broken(item) -> None:
            raise OSError("no disk")

        hung, _, go, _ = self.held_sink()
        for name, sink in (("hung", hung), ("refusing", broken)):
            with self.subTest(name):
                barrier = self.make(sink, max_pending_audit=4)
                self.addCleanup(go.set)
                seqs = []
                for _ in range(50):
                    stop = barrier.request_emergency_stop()
                    self.assertIs(stop.verdict, soundgate.Verdict.STOP_BYPASS)
                    seqs.append(stop.seq)
                state = barrier.snapshot()
                self.assertEqual(state.pending_stop_markers, tuple(seqs[:4]))
                self.assertEqual((state.stopped, state.dropped, state.last_seq), (True, 46, seqs[-1]))
                self.assertLessEqual(state.pending_audit, 4)
                self.assertEqual(seqs, sorted(set(seqs)))
                self.assertIs(barrier.evaluate(self.EXEC, approved=True).reason, soundgate.Reason.STOPPED)

    def test_an_interrupted_retirement_still_ends_the_audit_thread_and_wakes_its_callers(self) -> None:
        for after in (False, True):
            with self.subTest(after=after):
                sink, entered, go, taken = self.held_sink()
                barrier = self.make(sink, audit_timeout_s=60)
                self.addCleanup(go.set)
                caller, said = self.waiting_caller(barrier, entered)
                self.interrupted(barrier, lambda item: item is soundgate._RETIRE, after, barrier.retire)
                caller.join(BOUND_S)
                self.assertFalse(caller.is_alive(), "the retirement woke no caller")
                self.assertEqual((said[0].verdict, said[0].reason),
                                 (soundgate.Verdict.DENY, soundgate.Reason.RETIRED))
                go.set()
                barrier.retire(BOUND_S)
                self.assertFalse(barrier._worker.is_alive(), "the audit thread was never told to end")
                self.assertEqual([(item.kind, item.refers_to) for item in taken], [("decision", None), ("override", 1)])

    def test_an_interrupted_stop_still_wakes_its_callers_and_leaves_its_marker(self) -> None:
        for after in (False, True):
            with self.subTest(after=after):
                sink, entered, go, taken = self.held_sink()
                barrier = self.make(sink, audit_timeout_s=60)
                self.addCleanup(go.set)
                caller, said = self.waiting_caller(barrier, entered)
                self.interrupted(barrier, lambda item: item.record.kind == "stop", after, barrier.request_emergency_stop)
                self.assertEqual(barrier.snapshot().pending_stop_markers, (2,))
                caller.join(BOUND_S)
                self.assertFalse(caller.is_alive(), "the stop woke no caller")
                self.assertIs(said[0].reason, soundgate.Reason.STOPPED)
                go.set()
                barrier.retire(BOUND_S)
                self.assertEqual([item.kind for item in taken], ["decision", "stop", "override"])
                self.assertEqual(barrier.snapshot().pending_stop_markers, ())

    def test_an_effect_interrupted_as_it_is_recorded_is_never_left_allowed(self) -> None:
        for after in (False, True):
            with self.subTest(after=after):
                taken: list = []
                barrier = self.make(taken.append)
                self.interrupted(barrier, lambda item: item.record.kind == "decision", after,
                                 lambda: barrier.evaluate(self.EXEC, approved=True))
                self.assertEqual(barrier._waiting, set())
                self.assertIs(barrier.evaluate(self.EXEC, approved=True).verdict, soundgate.Verdict.ALLOW)
                barrier.retire(BOUND_S)
                self.assertEqual([(item.seq, item.verdict, item.refers_to) for item in taken],
                                 [(1, soundgate.Verdict.ALLOW, None), (2, soundgate.Verdict.DENY, 1),
                                  (3, soundgate.Verdict.ALLOW, None)])
                self.assertEqual(barrier.snapshot().pending_audit, 0)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402,F401

if __name__ == "__main__":
    unittest.main()
