"""Exact-type, numeric and damaged-row bounds of the approval core: record, model, store, registry, soundgate.

A value that only compares equal to the right one is not that value, a clock that is not a whole number ends
nothing, and a damaged row is refused by its typed code and never lifts a veto or hides the rows beside it.
"""

from __future__ import annotations

import json
import sqlite3
import unittest

from recursion_core.approvals import model, principal_registry, record, soundgate, store
from recursion_core.approvals.effect_card import _encode

OWNER = {"kind": "owner", "id": "local"}
ASKED, ENDS = "2026-01-01T00:00:00.000Z", "2026-01-01T00:05:00.000Z"
ASKED_MS = record.milliseconds(ASKED)
NAN, INF, HUGE = float("nan"), float("inf"), 10**400
DEEP = 200_000  # past every interpreter's JSON nesting limit
EFFECT = {"kind": "engine_tool", "engine": "claude", "session_id": None, "run_id": "r1", "tool": "Bash",
          "cwd": "/w", "input": {"a": 1}}


class EqualText(str):
    """Text that says it equals whatever it is compared with."""

    __hash__ = str.__hash__

    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False


class EqualDict(dict):
    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False


class EqualPrincipal:
    """Hashes and compares like REMOTE, so a dict keeps its own key and takes the new value."""

    def __hash__(self):
        return hash(soundgate.PrincipalKind.REMOTE)

    def __eq__(self, other):
        return other is soundgate.PrincipalKind.REMOTE


class Ledger:
    """The two calls of a store transaction this module needs, over the lane's own tables."""

    def __init__(self, case: unittest.TestCase) -> None:
        self.db = sqlite3.connect(":memory:")
        case.addCleanup(self.db.close)
        self.db.executescript(store.DDL)
        self.events: list = []

    def execute(self, sql, params=()):
        return self.db.execute(sql, params).fetchall()

    def append(self, event) -> None:
        self.events.append(event)


class Gate:
    """A weakly referenced declarer of an end."""


def pending(approval_id: str = "apr-1") -> dict:
    return model.new_request(approval_id=approval_id, source="engine_tool", effect=EFFECT, session_id=None,
                             run_id="r1", turn_id=None, requested_at=ASKED, expires_at=ENDS)


def answer(held: dict, **changed) -> tuple:
    params = {"approval_id": held["approval_id"], "surface": "cli", "expected_revision": held["revision"],
              "digest": held["digest"], "answer": "approve"}
    return model.answer_prompt(held, OWNER, {**params, **changed}, ASKED)


def opened() -> dict:
    return model.open_prompt(pending(), OWNER, {"approval_id": "apr-1", "surface": "cli"}, ASKED)[0]


def approved() -> dict:
    return answer(opened())[0]


def binding(**changed) -> dict:
    return {"approval_id": "apr-1", "run_id": "r1", "engine": "claude", "engine_request_id": "toolu_1",
            "bound_at": ASKED, **changed}


class Refusals(unittest.TestCase):
    def refused(self, code: str, call, *args, **kwargs) -> None:
        with self.assertRaises(model.ApprovalRefused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class ModelBounds(Refusals):
    def test_an_answer_takes_only_whole_fields(self) -> None:
        held = opened()
        for field, value in (("expected_revision", True), ("expected_revision", 1.0), ("digest", EqualText("x")),
                             ("surface", EqualText("page")), ("answer", EqualText("approve")), ("answer", "maybe")):
            with self.subTest(field=field, kind=type(value).__name__):
                after, said = answer(held, **{field: value})
                self.assertEqual(said, {"code": "request_invalid", "detail": field})
                self.assertEqual(after, held)
        self.assertEqual(answer(held)[1]["code"], "ok")
        self.assertEqual(answer(held, answer="deny")[0]["state"], "denied")

    def test_consume_takes_no_digest_that_only_compares_equal(self) -> None:
        held = approved()
        self.refused("approval_mismatch", model.consume, held, binding(), 1, EqualText("0" * 64), binding())

    def test_consume_takes_no_binding_that_only_compares_equal(self) -> None:
        held = approved()
        for name, spoof in (("dict", EqualDict(binding(engine_request_id="other"))),
                            ("member", binding(engine_request_id=EqualText("other")))):
            with self.subTest(name):
                self.refused("binding_mismatch", model.consume, held, binding(), 1, held["digest"], spoof)
        self.assertEqual(model.consume(held, binding(), 1, held["digest"], binding())["state"], "consumed")

    def test_only_an_exact_approver_is_in_scope(self) -> None:
        refusal = {"code": "scope_refused", "detail": "approve"}
        self.assertEqual(model.principal_refusal({"kind": EqualText("engine"), "id": "x"}), refusal)
        self.assertIsNone(model.principal_refusal(OWNER))

    def test_parameters_are_refused_and_never_raise(self) -> None:
        refusal = {"code": "request_invalid", "detail": "params"}
        self.assertEqual(model.list_params_refusal({"state": "pending", 1: 2}), refusal)
        whole = {"command_id": "command-1", "approval_id": "apr-1", "surface": "cli"}
        self.assertEqual(model.params_refusal("approval.open", {**whole, 1: 2}), refusal)
        self.assertIsNone(model.params_refusal("approval.open", whole))
        self.assertEqual(model.list_params_refusal({"state": EqualText("bogus")}),
                         {"code": "request_invalid", "detail": "state"})


class RecordBounds(Refusals):
    def test_a_word_that_only_compares_equal_leaves_the_shape(self) -> None:
        held = approved()
        self.assertIsNone(record.shape_problem(held))
        for name in ("source", "digest_form", "rendered_form", "state", "answer"):
            with self.subTest(name):
                self.assertEqual(record.shape_problem({**held, name: EqualText("bogus")}), name)
        line = {**held["rendered"][0], "trust": EqualText("bogus")}
        self.assertEqual(record.shape_problem({**held, "rendered": [line]}), "rendered[0].trust")
        seen = {**held["opened_by"][0], "surface": EqualText("bogus")}
        self.assertEqual(record.shape_problem({**held, "opened_by": [seen]}), "opened_by[0].surface")
        self.assertEqual(record.effect_problem("engine_tool", {**EFFECT, "kind": EqualText("bogus")}), "effect.kind")
        self.assertEqual(record.effect_problem(EqualText("bogus"), EFFECT), "source")
        summary = record.summary_of(held)
        for name in ("source", "state"):
            self.assertEqual(record.summary_problem({**summary, name: EqualText("bogus")}), name)

    def test_what_is_not_a_timestamp_is_refused_whatever_its_text_costs(self) -> None:
        nested: list = []
        for _ in range(DEEP):
            nested = [nested]
        try:
            for name, value in (("huge int", 10**5000), ("deep list", nested)):
                with self.subTest(name):
                    self.refused("timestamp", model.change, pending(), expires_at=value)
        finally:
            while nested:  # unnest by hand: no interpreter has to free it recursively
                nested = nested.pop()


class StoreBounds(Refusals):
    def setUp(self) -> None:
        self.tx = Ledger(self)
        self.held = approved()
        store.insert(self.tx, self.held, binding())

    def rewrite(self, text: str, approval_id: str = "apr-1", **columns) -> None:
        for name, value in {"record": text, **columns}.items():
            self.tx.execute("UPDATE approvals_records SET " + name + " = ? WHERE approval_id = ?",
                            (value, approval_id))

    def consume(self, now_ms):
        return store.consume_in(self.tx, self.held, binding(), 1, self.held["digest"], binding(), now_ms,
                                store=self.tx)

    def test_a_clock_that_is_no_whole_number_carries_nothing_out(self) -> None:
        for now in (NAN, -INF, INF, True, 1.5):
            with self.subTest(now=now):
                self.refused("timestamp", self.consume, now)
                self.assertEqual(store.load(self.tx, "apr-1")["state"], "approved")
        self.assertEqual(self.consume(HUGE)[0], "approval_expired")

    def test_an_end_is_a_whole_number_of_seconds(self) -> None:
        short, bad = Gate(), Gate()
        for seconds in (NAN, INF, -INF, True, 0, -5, 1.5, "5"):
            with self.subTest(seconds=seconds):
                self.refused("timeout", store.declare_end, self.tx, bad, "engine_tool", seconds)
        store.declare_end(self.tx, short, "engine_tool", 60)
        self.assertEqual(store.end_of(self.tx, self.held), ASKED_MS + 60_000)
        self.assertEqual(self.consume(ASKED_MS + 60_000)[0], "approval_expired")

    def test_a_row_nested_too_deep_is_damage(self) -> None:
        store.insert(self.tx, pending("apr-2"), None)
        self.rewrite("[" * DEEP)
        self.refused("record_invalid", store.load, self.tx, "apr-1")
        with self.assertLogs(store.__name__, "ERROR"):
            summaries, after = store.list_summaries(self.tx)
        self.assertEqual(([item["approval_id"] for item in summaries], after), (["apr-2"], None))

    def test_a_row_that_holds_another_approval_is_damage(self) -> None:
        store.insert(self.tx, pending("apr-2"), None)
        self.rewrite(json.dumps(self.held), "apr-2")
        self.refused("record_invalid", store.load, self.tx, "apr-2")
        with self.assertLogs(store.__name__, "ERROR"):
            summaries, _ = store.list_summaries(self.tx)
        self.assertEqual([item["approval_id"] for item in summaries], ["apr-1"])
        self.assertEqual(store.load(self.tx, "apr-1"), self.held)

    def test_a_damaged_binding_is_no_binding(self) -> None:
        for name, text in (("deep", "[" * DEEP), ("list", "[]"), ("text", '"x"')):
            with self.subTest(name):
                self.tx.execute("UPDATE approvals_bindings SET binding = ?", (text,))
                self.assertIsNone(store.binding_of(self.tx, "apr-1"))

    def test_damage_that_still_parses_or_nests_too_deep_never_lifts_a_veto(self) -> None:
        digest = self.held["digest"]
        named = '{"digest":"' + digest + '"'
        for name, text in (("deep", named + ',"x":' + "[" * DEEP), ("wrapped in a list", "[" + named + "}]"),
                           ("wrapped in an object", '{"record":' + named + "}}"),
                           ("digest not text", '{"digest":7,"record":' + named + "}}")):
            with self.subTest(name):
                self.rewrite(text, source="plugin_effect", state="vetoed")
                self.assertIs(store.vetoed(self.tx, digest), True)
        self.rewrite('{"digest":"' + "0" * 64 + '","nested":' + named + "}}")
        self.assertIs(store.vetoed(self.tx, digest), False)  # an intact refusal of another effect


class RegistryBounds(unittest.TestCase):
    KEY, SIGNATURE = _encode(b"\x01" * 32), _encode(b"\x02" * 64)

    def refused(self, code: str, call, *args, **kwargs) -> None:
        with self.assertRaises(principal_registry.PrincipalRegistryError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_a_key_algorithm_is_the_exact_word(self) -> None:
        registry = principal_registry.PrincipalRegistry()
        self.refused(principal_registry.E_PRINCIPAL_KEYSTORE_OVERLAP, registry.register_human, "human:a", self.KEY,
                     key_alg=EqualText("none"))
        self.assertEqual(registry.trusted_approvers(), {})

    def test_a_decision_is_the_exact_word(self) -> None:
        registry = principal_registry.PrincipalRegistry()
        registry.register_human("human:a", self.KEY)

        def sign_off(decision):
            return registry.verify_human_signoff(
                principal_id="human:a", card_digest="card", decision=decision, sig_b64u=self.SIGNATURE, nonce="n1",
                user_presence_attested=True, now_ms=5, verifier=lambda key, signature, message: True)

        self.refused(principal_registry.E_CARD_AGENT_APPROVER, sign_off, EqualText("bogus"))
        self.assertEqual(sign_off("deny")["decision"], "deny")  # the refusal did not spend the nonce


class SoundgateBounds(unittest.TestCase):
    def test_a_mode_is_set_only_for_a_principal_of_ours(self) -> None:
        policy = soundgate.SoundgatePolicy()
        for name, principal in (("equal", EqualPrincipal()), ("unhashable", [])):
            with self.subTest(name), self.assertRaises(soundgate.SoundgateConfigError):
                policy.with_mode(principal, soundgate.BarrierMode.PER_CALL)

    def test_retire_takes_any_number_as_its_longest_wait(self) -> None:
        for timeout in (INF, NAN, HUGE):
            with self.subTest(timeout=str(timeout)[:8]):
                taken: list = []
                barrier = soundgate.SoundgateBarrier(soundgate.PrincipalKind.LOCAL_INTERACTIVE, taken.append)
                barrier.evaluate(soundgate.EffectClass.READ_ONLY)
                barrier.retire(timeout)
                self.assertIs(barrier.snapshot().retired, True)
                barrier.retire(10)  # the audit thread ends whichever wait came first
                self.assertEqual(len(taken), 1)


if __name__ == "__main__":
    unittest.main()
