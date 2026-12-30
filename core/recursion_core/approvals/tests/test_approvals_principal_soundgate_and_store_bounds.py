"""Exact-type, numeric and damaged-row bounds of the approval core: record, model, store, registry, soundgate.

A value that only compares equal to the right one is not that value, a clock that is not a whole number ends
nothing, and a damaged row is refused by its typed code and never lifts a veto or hides the rows beside it.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import unittest

from recursion_core.approvals import model, principal_registry, record, soundgate, store
from recursion_core.approvals.effect_card import _encode
from recursion_core.approvals.queue import ApprovalQueue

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


class Word(str):
    """Text in every way but its type."""


class Strict(str):
    """Text that must never be compared."""

    __hash__ = str.__hash__

    def __eq__(self, other):
        raise RuntimeError("unexpected comparison")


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


    def test_a_prompt_opens_only_with_plain_text(self) -> None:
        held, whole = pending(), {"approval_id": "apr-1", "surface": "cli"}
        for detail, params in (("surface", {**whole, "surface": Word("cli")}),
                               ("approval_id", {**whole, "approval_id": Word("apr-1")}),
                               ("params", {"approval_id": "apr-1", Word("surface"): "cli"}),
                               ("surface", {"approval_id": "apr-1"}), ("command_id", None)):
            with self.subTest(detail=detail, params=params):
                after, said = model.open_prompt(held, OWNER, params, ASKED)
                self.assertEqual(said, {"code": "request_invalid", "detail": detail})
                self.assertEqual(after, held)
        after, said = model.open_prompt(held, OWNER, whole, ASKED)
        self.assertEqual(said["code"], "ok")
        self.assertIsNone(record.shape_problem(after))

    def test_a_name_that_is_not_plain_text_is_refused_before_it_is_compared(self) -> None:
        refusal, held = {"code": "request_invalid", "detail": "params"}, opened()
        opening = {"command_id": "command-01", "approval_id": "apr-1", "surface": "cli"}
        answering = {**opening, "expected_revision": 1, "digest": held["digest"], "answer": "approve"}
        for method, whole, transition in (("approval.open", opening, model.open_prompt),
                                          ("approval.answer", answering, model.answer_prompt)):
            for strict in whole:
                params = {Strict(name) if name == strict else name: value for name, value in whole.items()}
                with self.subTest(method=method, name=strict):
                    self.assertEqual(model.params_refusal(method, params), refusal)
                    self.assertEqual(transition(held, OWNER, params, ASKED), (held, refusal))
            self.assertIsNone(model.params_refusal(method, whole))
            self.assertEqual(transition(held, OWNER, whole, ASKED)[1]["code"], "ok")

    def test_a_transition_takes_only_an_approver_in_plain_text(self) -> None:
        held = opened()
        for principal in ({"kind": Word("owner"), "id": "local"}, {"kind": "owner", "id": Word("local")},
                          {Word("kind"): "owner", "id": "local"}):
            with self.subTest(principal=principal, names=[type(name).__name__ for name in principal]):
                refusal = {"code": "scope_refused", "detail": "approve"}
                self.assertEqual(model.principal_refusal(principal), refusal)
                opening = {"approval_id": "apr-1", "surface": "page"}
                self.assertEqual(model.open_prompt(held, principal, opening, ASKED), (held, refusal))
                answering = {**opening, "surface": "cli", "expected_revision": 1, "digest": held["digest"],
                             "answer": "approve"}
                self.assertEqual(model.answer_prompt(held, principal, answering, ASKED), (held, refusal))


class QueueBounds(Refusals):
    """The queue's own path, which no dispatcher checked first, refuses what params_refusal refuses."""

    def setUp(self) -> None:
        self.tx = Ledger(self)
        self.queue = ApprovalQueue(clock=lambda: ASKED_MS / 1000)
        self.after: list = []

    def text(self) -> str:
        return self.tx.execute("SELECT record FROM approvals_records")[0][0]

    def spoofs(self, whole: dict):
        """Each field in turn as a subclass of str: its name, and its value where that is text."""
        for name, value in whole.items():
            rest = {key: held for key, held in whole.items() if key != name}
            yield {**rest, Word(name): value}
            if type(value) is str:
                yield {**rest, name: Word(value)}

    def agrees(self, method: str, whole: dict, call) -> None:
        before = self.text()
        for params in self.spoofs(whole):
            refusal = model.params_refusal(method, {"command_id": "command-1", **params})
            with self.subTest(refusal=refusal):
                self.assertEqual(refusal["code"], "request_invalid")
                self.assertEqual(call(params), refusal)
                self.assertEqual((self.text(), len(self.tx.events), self.after), (before, 1, []))

    def test_open_in_refuses_what_the_method_refuses(self) -> None:
        store.insert(self.tx, pending(), binding())
        whole = {"approval_id": "apr-1", "surface": "cli"}
        self.agrees("approval.open", whole, lambda params: self.queue.open_in(self.tx, OWNER, params))
        self.assertEqual(self.queue.open_in(self.tx, OWNER, whole)["code"], "ok")
        self.assertEqual(len(store.load(self.tx, "apr-1")["opened_by"]), 1)

    def test_answer_in_refuses_what_the_method_refuses(self) -> None:
        held = opened()
        store.insert(self.tx, held, binding())
        whole = {"approval_id": "apr-1", "surface": "cli", "expected_revision": 1, "digest": held["digest"],
                 "answer": "approve"}

        def call(params):
            return self.queue.answer_in(self.tx, OWNER, params, self.after.append)

        self.agrees("approval.answer", whole, call)
        self.assertEqual(call(whole)["code"], "ok")
        self.assertEqual((store.load(self.tx, "apr-1")["state"], len(self.after)), ("approved", 1))


class RecordBounds(Refusals):
    def test_a_member_name_that_is_not_plain_text_leaves_the_shape(self) -> None:
        def renamed(value: dict, name: str) -> dict:
            return {Word(key) if key == name else key: item for key, item in value.items()}

        held = approved()
        self.assertEqual(record.shape_problem(renamed(held, "state")), "fields")
        self.assertEqual(record.shape_problem({**held, "answered_by": renamed(OWNER, "kind")}), "answered_by")
        self.assertEqual(record.effect_problem("engine_tool", renamed(EFFECT, "tool")), "effect")
        self.assertEqual(record.binding_problem(renamed(binding(), "engine")), "fields")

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

    def test_a_record_is_held_to_its_rows_key_and_not_to_what_the_caller_passed(self) -> None:
        store.insert(self.tx, pending("apr-2"), None)
        self.rewrite(json.dumps(self.held), "apr-2")
        for approval_id in ("apr-2", EqualText("apr-2"), EqualText("apr-1"), Word("apr-1"), b"apr-1"):
            with self.subTest(kind=type(approval_id).__name__, text=str(approval_id)):
                self.refused("record_invalid", store.load, self.tx, approval_id)
        self.assertEqual(store.load(self.tx, "apr-1"), self.held)
        self.assertIsNone(store.load(self.tx, "apr-3"))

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

    def test_a_digest_that_is_not_whole_never_clears_the_one_nested_under_it(self) -> None:
        digest = self.held["digest"]
        for name, own in (("empty", ""), ("cut short", digest[:-1]), ("cut to one", digest[:1]),
                          ("too long", digest + "0"), ("line end", "0" * 64 + "\n"), ("not hex", "g" * 64),
                          ("upper case", "A" * 64)):
            with self.subTest(name):
                self.rewrite(json.dumps({"digest": own, "record": {"digest": digest}}, separators=(",", ":")),
                             source="plugin_effect", state="vetoed")
                self.assertIs(store.vetoed(self.tx, digest), True)
        self.rewrite(json.dumps({"digest": "0" * 64, "record": {"digest": digest}}, separators=(",", ":")))
        self.assertIs(store.vetoed(self.tx, digest), False)  # an intact refusal of another effect

    def test_a_veto_is_found_whatever_the_spacing_of_its_text(self) -> None:
        digest = self.held["digest"]
        for name, text in (("after the colon", '{"digest": "%s"}'), ("around the colon", '{"digest" : "%s"}'),
                           ("line and tab", '{"digest":\n\t"%s"}'),
                           ("nested", '{"digest": "", "record": {"digest": "%s"}}'),
                           ("damaged", '{"digest": "%s", "x":'), ("past a NUL", '\x00{"digest":"%s"}')):
            for state in ("vetoed", "denied"):
                with self.subTest(name, state=state):
                    self.rewrite(text % digest, source="plugin_effect", state=state)
                    self.assertIs(store.vetoed(self.tx, digest), True)
                    self.assertIs(store.vetoed(self.tx, "0" * 64), False)
        self.rewrite('{"digest": "%s", "record": {"digest": "%s"}}' % ("0" * 64, digest))
        self.assertIs(store.vetoed(self.tx, digest), False)

    def refusals(self):
        """Beside the approved apr-1, apr-2: the same effect refused, in each refused state, and its text."""
        store.insert(self.tx, pending("apr-2"), None)
        denied = answer(model.open_prompt(pending("apr-2"), OWNER, {"approval_id": "apr-2", "surface": "cli"},
                                          ASKED)[0], answer="deny")[0]
        self.assertEqual((denied["state"], denied["digest"]), ("denied", self.held["digest"]))
        for state in ("denied", "vetoed"):
            yield state, denied, json.dumps(denied, separators=(",", ":"))

    def still_vetoed(self, text: str, state: str) -> None:
        self.rewrite(text, "apr-2", source="plugin_effect", state=state)
        self.assertIs(store.vetoed(self.tx, self.held["digest"]), True)
        self.assertEqual(self.consume(ASKED_MS), ("approval_vetoed", self.held))
        self.assertEqual(store.load(self.tx, "apr-1")["state"], "approved")

    def test_a_veto_whose_digest_is_written_with_escapes_is_still_a_veto(self) -> None:
        digest = self.held["digest"]
        one = digest[:15] + "\\u%04x" % ord(digest[15]) + digest[16:]
        every = "".join("\\u%04X" % ord(char) for char in digest)
        for state, denied, text in self.refusals():
            for name, escaped in (("one", one), ("every", every)):
                with self.subTest(name, state=state):
                    changed = text.replace(digest, escaped)
                    self.assertNotIn(digest, changed)
                    self.still_vetoed(changed, state)
                    self.assertEqual(store.load(self.tx, "apr-2"), denied)
                    self.still_vetoed(changed[:-1], state)  # cut short, so it no longer parses
                    self.still_vetoed(changed.replace('"digest"', '"\\u0064igest"'), state)

    def test_a_refusal_whose_digest_is_written_twice_is_still_a_veto(self) -> None:
        digest, other = self.held["digest"], "0" * 64
        escaped = digest[:15] + "\\u%04x" % ord(digest[15]) + digest[16:]
        for state, _, text in self.refusals():
            for name, first, again in (("last is another", digest, other), ("first is another", other, digest),
                                       ("escaped", escaped, other)):
                with self.subTest(name, state=state):
                    changed = text.replace(digest, first)[:-1] + ',"digest":"' + again + '"}'
                    self.assertEqual(json.loads(changed)["digest"], again)
                    self.still_vetoed(changed, state)
            with self.subTest("name escaped", state=state):
                self.still_vetoed(text[:-1] + ',"\\u0064igest":"' + other + '"}', state)

    def test_a_backslash_in_the_refusal_of_another_effect_vetoes_nothing(self) -> None:
        digest, other = self.held["digest"], "0" * 64
        escaped = "\\u%04x" % ord(digest[0]) + digest[1:]
        for name, text in (("line end", '{"digest":"%s","x":"a\\nb"}' % other),
                           ("damaged", '{"digest":"%s","x":"a\\nb' % other),
                           ("another written twice", '{"digest":"%s","digest":"%s","x":"\\\\"}' % (other, other)),
                           ("named deeper", '{"digest":"%s","x":{"digest":"%s"}}' % (other, escaped)),
                           ("bytes", b'{"digest":"%s","x":"\\n\xff"}' % other.encode())):
            for state in ("denied", "vetoed"):
                with self.subTest(name, state=state):
                    self.rewrite(text, source="plugin_effect", state=state)
                    self.assertIs(store.vetoed(self.tx, digest), False)
        self.assertIsNone(self.consume(ASKED_MS)[0])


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
        for timeout in (INF, HUGE, -INF, -1, 0.0):
            with self.subTest(timeout=str(timeout)[:8]):
                taken: list = []
                barrier = soundgate.SoundgateBarrier(soundgate.PrincipalKind.LOCAL_INTERACTIVE, taken.append)
                barrier.evaluate(soundgate.EffectClass.READ_ONLY)
                barrier.retire(timeout)
                self.assertIs(barrier.snapshot().retired, True)
                barrier.retire(10)  # the audit thread ends whichever wait came first
                self.assertEqual(len(taken), 1)

    def test_a_wait_that_is_no_number_is_refused_before_anything_is_changed(self) -> None:
        class Seconds(float):
            """A number in every way but its type."""

        entered, go, taken, said = threading.Event(), threading.Event(), [], []

        def sink(item) -> None:
            entered.set()
            go.wait(60)
            taken.append(item)

        barrier = soundgate.SoundgateBarrier(soundgate.PrincipalKind.LOCAL_INTERACTIVE, sink,
                                             soundgate.SoundgatePolicy(audit_timeout_s=soundgate.MAX_AUDIT_TIMEOUT_S))
        self.addCleanup(barrier.retire, 10)
        self.addCleanup(go.set)  # runs first: the audit thread is let go before the barrier is retired
        caller = threading.Thread(target=lambda: said.append(
            barrier.evaluate(soundgate.EffectClass.WORKSPACE_WRITE, approved=True)), daemon=True)
        caller.start()
        self.assertTrue(entered.wait(30))  # the sink holds the caller's record, so the caller is waiting on it
        (waiting,) = barrier._waiting
        before = barrier.snapshot()
        for timeout, refusal in (("1", TypeError), (True, TypeError), (object(), TypeError), (Seconds(1), TypeError),
                                 (NAN, ValueError)):
            with self.subTest(kind=type(timeout).__name__):
                with self.assertRaises(refusal):
                    barrier.retire(timeout)
                self.assertEqual(barrier.snapshot(), before)
                self.assertIs(waiting.done.is_set(), False)
                self.assertIsNone(waiting.override)
                self.assertTrue(barrier._queue.empty())
        go.set()
        caller.join(30)
        self.assertEqual([(item.verdict, item.reason) for item in said],
                         [(soundgate.Verdict.ALLOW, soundgate.Reason.APPROVED)])
        barrier.retire(10)
        self.assertEqual([item.kind for item in taken], ["decision"])
        with self.assertRaises(TypeError):
            barrier.retire("1")  # a barrier that has retired refuses it too


if __name__ == "__main__":
    unittest.main()
