"""A refused plugin effect stays refused when the stored row of the refusal is damaged.

``store.vetoed`` finds a refusal by the row's state (``vetoed`` or ``denied``) and by the digest its text names.
A row that matched both and no longer parses used to be skipped, so an approved sibling of the same effect could
be consumed. The controls hold what must not widen: a row that names another digest, a row that was not refused,
and a digest that only appears deeper in an intact record are still no veto.
"""

from __future__ import annotations

import json
import unittest

from recursion_core.approvals import store as rows
from recursion_core.approvals.tests.test_queue import needs_fakes
from recursion_core.approvals.tests.test_review11 import _note, _Shared
from recursion_core.plugin_security.tests.support import OPERATOR_TOKEN

OWNER = {"kind": "owner", "id": "local"}
# Each leaves the digest member's own text whole, and none of them parses.
DAMAGE = {
    "last byte lost": lambda text: text[:-1],
    "cut after the digest": lambda text: text[:text.index('"digest":"') + len('"digest":"') + 65],
    "first byte lost": lambda text: text[1:],
    "bytes after the end": lambda text: text + "}",
    "two records run together": lambda text: text + text,
    "raw control byte": lambda text: text.replace('"digest":"', '"x":"\x01","digest":"', 1),
    "missing value": lambda text: text.replace('"digest":"', '"x":,"digest":"', 1),
}


@needs_fakes
class DamagedRefusalTests(_Shared):
    def answer(self, approval_id: str, word: str) -> dict:
        with self.store.transaction() as tx:
            opened = self.queue.open_in(tx, OWNER, {"approval_id": approval_id, "surface": "cli"})
        self.assertEqual(opened["code"], "ok")
        after: list = []
        with self.store.transaction() as tx:
            answer = self.queue.answer_in(tx, OWNER, {
                "approval_id": approval_id, "surface": "cli", "answer": word,
                "expected_revision": opened["approval"]["revision"], "digest": opened["approval"]["digest"],
            }, after.append)
        for tell in after:
            tell()
        return answer

    def approved_and_refused(self, state: str, intent: str) -> tuple:
        """One effect asked for twice: the first approved, the second refused. ``(first, second, digest)``."""
        first, digest = self.gate.request(_note(intent))
        second, second_digest = self.gate.request(_note(intent))
        self.assertEqual(digest, second_digest)
        self.gate.decide(first, digest, OPERATOR_TOKEN, True)
        if state == "vetoed":
            self.gate.decide(second, digest, OPERATOR_TOKEN, False)
        else:
            self.assertEqual(self.answer(second, "deny")["code"], "ok")
        self.assertEqual(self.column("state", second), state)
        return first, second, digest

    def column(self, name: str, approval_id: str) -> str:
        with self.store.transaction() as tx:
            return tx.execute("SELECT " + name + " FROM approvals_records WHERE approval_id = ?",
                              (approval_id,))[0][0]

    def rewrite(self, approval_id: str, change, *, parses: bool = False) -> None:
        text = change(self.column("record", approval_id))
        if not parses:
            with self.assertRaises(ValueError):
                json.loads(text)
        with self.store.transaction() as tx:
            tx.execute("UPDATE approvals_records SET record = ? WHERE approval_id = ?", (text, approval_id))

    def is_veto(self, digest: str) -> bool:
        with self.store.transaction() as tx:
            return rows.vetoed(tx, digest)

    def test_a_damaged_refusal_is_still_a_veto(self) -> None:
        for state in ("vetoed", "denied"):
            for number, (label, change) in enumerate(DAMAGE.items()):
                with self.subTest(state=state, damage=label):
                    _, second, digest = self.approved_and_refused(state, "%s-%d" % (state, number))
                    self.assertIs(self.is_veto(digest), True)
                    self.rewrite(second, change)
                    self.assertIs(self.is_veto(digest), True)
                    self.assertTrue(self.gate.is_vetoed(digest))

    def test_no_consumer_carries_out_an_effect_whose_refusal_is_damaged(self) -> None:
        for consumer in ("queue", "gate"):
            for state in ("vetoed", "denied"):
                for number, (label, change) in enumerate(DAMAGE.items()):
                    with self.subTest(consumer=consumer, state=state, damage=label):
                        intent = "%s-%s-%d" % (consumer, state, number)
                        first, second, _ = self.approved_and_refused(state, intent)
                        self.rewrite(second, change)
                        self.assertEqual(self.consume_through(consumer, first, intent),
                                         ("refused", "approval_vetoed"))
                        self.assertEqual(self.held(first)["state"], "approved")  # nothing was carried out

    def test_a_pending_sibling_of_a_damaged_refusal_cannot_be_approved(self) -> None:
        first, _ = self.gate.request(_note())
        second, digest = self.gate.request(_note())
        self.gate.decide(second, digest, OPERATOR_TOKEN, False)
        self.rewrite(second, DAMAGE["last byte lost"])
        answer = self.answer(first, "approve")
        self.assertEqual((answer["code"], answer.get("detail")), ("conflict", "approval_vetoed"))
        self.assertEqual(self.held(first)["state"], "pending")

    def test_a_damaged_row_ahead_of_an_intact_refusal_changes_nothing(self) -> None:
        first, second, digest = self.approved_and_refused("vetoed", "both")
        with self.store.transaction() as tx:
            tx.execute("INSERT INTO approvals_records SELECT 'a-damaged-copy', state, expires_ms, log_id, source, "
                       "shown, substr(record, 1, length(record) - 1) FROM approvals_records WHERE approval_id = ?",
                       (second,))
        self.assertIs(self.is_veto(digest), True)
        self.assertEqual(self.consume_through("queue", first, "both"), ("refused", "approval_vetoed"))

    # -- controls: what must stay (these also pass without the change) -----------------------------------------
    def test_damage_to_the_refusal_of_another_effect_vetoes_nothing(self) -> None:
        for consumer in ("queue", "gate"):
            with self.subTest(consumer=consumer):
                _, other, _ = self.approved_and_refused("vetoed", "other-" + consumer)
                self.rewrite(other, DAMAGE["last byte lost"])
                mine, digest = self.approved("mine-" + consumer)
                self.assertIs(self.is_veto(digest), False)
                self.assertEqual(self.consume_through(consumer, mine, "mine-" + consumer)[0], "ok")
                self.assertEqual(self.held(mine)["state"], "consumed")

    def test_damage_to_a_row_that_was_never_refused_vetoes_nothing(self) -> None:
        first, digest = self.approved("twice")
        second, _ = self.approved("twice")
        self.rewrite(second, DAMAGE["last byte lost"])
        self.assertIs(self.is_veto(digest), False)
        self.assertEqual(self.consume_through("queue", first, "twice")[0], "ok")

    def test_an_intact_refusal_that_names_the_digest_deeper_is_no_veto(self) -> None:
        _, other, _ = self.approved_and_refused("vetoed", "outer")
        mine, digest = self.approved("inner")

        def nest(text: str) -> str:
            return json.dumps(dict(json.loads(text), nested={"digest": digest}), separators=(",", ":"))

        self.rewrite(other, nest, parses=True)
        self.assertIs(self.is_veto(digest), False)
        self.assertEqual(self.consume_through("queue", mine, "inner")[0], "ok")


if __name__ == "__main__":
    unittest.main()
