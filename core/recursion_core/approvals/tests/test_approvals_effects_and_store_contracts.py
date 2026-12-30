"""Approval boundaries with fixed clocks, local SQLite and no background workers."""

import hashlib
import itertools
import json
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing, contextmanager
from pathlib import Path
from types import SimpleNamespace

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from recursion_core.approvals import effect_card, effects, model, store
from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.control.methods import METHODS
from recursion_core.control.scopes import Authorizer


ENGINE = dict(kind="engine_tool", engine="local", session_id="ses-x", run_id="r",
              tool="read", input={}, cwd=None)
PLUGIN = dict(schema="csl-effect/vNext", kind="file.read", plugin_id="test.files", run_id="r",
              connection="local", currency="USD", amount_minor=0, payload={},
              scope=dict(account="a", venue="v", contract_family="f", adapter="a", environment="test"))
OWNER = {"kind": "owner", "id": "local"}
START = "1970-01-01T00:00:00.000Z"
END = "1970-01-01T00:00:10.000Z"


def request(key="apr-a", effect=ENGINE, end=END):
    source = "engine_tool" if effect["kind"] == "engine_tool" else "plugin_effect"
    return model.new_request(approval_id=key, source=source, effect=effect, session_id=effect.get("session_id"),
                             run_id="r", turn_id=None, requested_at=START, expires_at=end)


class Contracts(unittest.TestCase):
    @contextmanager
    def refused(self, code, error=effects.EffectRefused):
        with self.assertRaises(error) as caught:
            yield
        self.assertEqual(caught.exception.code, code)


class EffectContracts(Contracts):
    def test_nested_keys_numbers_and_controls(self):
        for text, code in (
            (b"{}", "not_json"), ('{"x":"\x1f"}', "not_json"),
            (r'{"x":[{"a":1,"\u0061":2}]}', "duplicate_key"),
            (r'{"\udfff":0}', "lone_surrogate"), ('{"x":["\ud800"]}', "lone_surrogate"),
            ('{"n":-9007199254740992e0}', "integer_out_of_range"),
            ('{"n":9007199254740991.9}', "integer_out_of_range"),
        ):
            with self.subTest(text=text), self.refused(code):
                effects.read_call("read", text, None)
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token):
                with self.refused("not_a_number"):
                    effects.read_call("read", '{"x":[%s]}' % token, None)
                with self.refused("number_out_of_range"):
                    effects.bind("engine_tool", dict(ENGINE, input={"x": [float(token)]}))
                with self.refused("noncanonical_value"):
                    effects.bind("plugin_effect", dict(PLUGIN, payload={"x": [float(token)]}))
        call = effects.read_call("read", r'{"\ud800\udc00":[-0.0,9007199254740991e0]}', None)
        values = call["input"]["\U00010000"]
        self.assertEqual(values, [0, 2**53 - 1])
        self.assertEqual(list(map(type, values)), [int, int])

    def test_raw_and_kept_call_have_independent_utf8_byte_limits(self):
        # One two-byte character leaves the over-limit input within the character cap.
        raw = '{"x":"\xe9"}'.ljust(262143)
        self.assertEqual(effects.read_call("t", raw, None)["input"], {"x": "\xe9"})
        with self.refused("too_large"):
            effects.read_call("t", raw + " ", None)
        directory = "\xe9" + "x" * (262144 - len('{"cwd":"","input":{},"tool":"t"}') - 2)
        self.assertEqual(effects.read_call("t", "{}", directory)["cwd"], directory)
        with self.refused("too_large"):
            effects.read_call("t", "{}", directory + "x")

    def test_call_depth_includes_the_enclosing_call(self):
        def nested(n):
            return '{"k":' + "[" * n + "0" + "]" * n + "}"

        self.assertEqual(effects.text_of(effects.read_call("t", nested(62), None)["input"]), nested(62))
        with self.refused("too_deep"):
            effects.read_call("t", nested(63), None)

    def test_held_call_must_already_be_normalised_and_exactly_shaped(self):
        call = dict(tool="t", input={}, cwd=None)
        for change, code in (
            (dict(extra=None), "not_a_call"), (dict(input=[]), "not_a_call"),
            (dict(tool=False), "tool"), (dict(cwd=""), "cwd"), (dict(cwd=1), "cwd"),
            (dict(input={1: None}), "not_a_json_value"), (dict(input={"x": (-1,)}), "not_a_json_value"),
            (dict(input={"x": [-0.0]}), "not_normalised"), (dict(input={"x": [1.0]}), "not_normalised"),
        ):
            with self.subTest(change=change), self.refused(code):
                effects.check_call(dict(call, **change))

    def test_utf16_order_and_display_escaping_for_every_insertion_order(self):
        members = [("\ue000", 2), ("\U00010000", 1), ("a\n", "\x00\x7f\u202e")]
        canonical = ('{"cwd":null,"engine":"local","input":{"a\\n":"\\u0000\x7f\u202e",'
                     '"\U00010000":1,"\ue000":2},"kind":"engine_tool","run_id":"r",'
                     '"session_id":"ses-x","tool":"read"}').encode("utf-8")
        fields = [r'"a\n": "\u0000\u007f\u202e"', '"\U00010000": 1', r'"\ue000": 2']
        for order in itertools.permutations(members):
            with self.subTest(order=order):
                bound = effects.bind("engine_tool", dict(ENGINE, input=dict(order)))
                self.assertEqual(bound.canonical, canonical)
                self.assertEqual(bound.digest, hashlib.sha256(canonical).hexdigest())
                self.assertEqual(bound.rendered[7:], [dict(text=t, trust="untrusted") for t in fields])

    def test_last_line_fits_exactly_then_wrap_would_overflow(self):
        fields = {str(i): i for i in range(192)}
        fields["z"] = "\xe9" * 3993
        lines = effects.lines_of("engine_tool", dict(ENGINE, input=fields))
        self.assertEqual(len(lines), 200)
        self.assertEqual(lines[-1], dict(text='"z": "' + fields["z"] + '"', trust="untrusted"))
        fields["z"] += "!"
        with self.refused("too_many_lines"):
            effects.bind("engine_tool", dict(ENGINE, input=fields))
        del fields["0"]
        lines = effects.lines_of("engine_tool", dict(ENGINE, input=fields))
        self.assertEqual(lines[-2]["text"], '"z": "' + fields["z"])
        self.assertEqual(lines[-1], dict(text='  "', trust="untrusted"))

    def test_trusted_ids_and_tool_limits(self):
        valid = dict(ENGINE, engine="e" * 32, run_id="r" * 64, session_id="ses-" + "s" * 60,
                     tool="t" * 256)
        self.assertEqual(effects.bind("engine_tool", valid).effect, valid)
        for field in ("engine", "run_id", "session_id", "tool"):
            with self.subTest(field=field), self.refused("effect"):
                effects.bind("engine_tool", dict(valid, **{field: valid[field] + "x"}))
        for field in ("engine", "run_id", "session_id"):
            for char in ("\r", "\n", "\x00", "\x7f", "\u202e", "\ud800"):
                code = "lone_surrogate" if char == "\ud800" else "effect"
                with self.subTest(field=field, char=char), self.refused(code):
                    effects.bind("engine_tool", dict(ENGINE, **{field: ENGINE[field] + char}))


class RequestContracts(Contracts):
    def test_answer_grammar_and_refusal_precedence(self):
        params = dict(command_id="a" * 8, approval_id="apr-" + "x" * 60, surface="cli",
                      expected_revision=1, digest="a" * 64, answer="deny")

        def check(p):
            return model.params_refusal("approval.answer", p)

        self.assertIsNone(check(params))
        self.assertIsNone(check(dict(params, command_id=":" * 128, answer="approve")))
        invalid = dict(command_id=["a" * 7, "a" * 129, "abcdefgh\n"], approval_id=["apr-", "apr-" + "x" * 61],
                       surface=["CLI", "cli\x00"], expected_revision=[True, 0, -1, 1.0, float("nan")],
                       digest=["f" * 63, "f" * 65, "F" * 64, "f" * 63 + "\udfff"], answer=["yes", True])
        for field, values in invalid.items():
            rest = params.copy()
            del rest[field]
            expected = {"code": "request_invalid", "detail": field}
            self.assertEqual(check(rest), expected)
            for value in values:
                with self.subTest(field=field, value=value):
                    self.assertEqual(check(dict(rest, **{field: value})), expected)
        self.assertEqual(check(dict(params, z=1, b=2)), {"code": "request_invalid", "detail": "b"})
        self.assertEqual(check(dict(params, answer=None, digest=None, b=1)),
                         {"code": "request_invalid", "detail": "digest"})

    def test_list_bounds_and_cursor_grammar(self):
        for limit in (1, 1000):
            self.assertIsNone(model.list_params_refusal(dict(limit=limit, session_id="run:r", after="apr-z")))
        for field, bad in (("limit", [True, 1.0, 0, 1001]), ("state", ["unreadable", None]),
                           ("after", ["apr-", "apr-x\n"]), ("session_id", ["run:", "ses-x\ud800"])):
            for value in bad:
                with self.subTest(field=field, value=value):
                    self.assertEqual(model.list_params_refusal({field: value}),
                                     {"code": "request_invalid", "detail": field})

    def test_request_deadline_must_be_real_and_strictly_later(self):
        self.assertEqual(request(end="1970-01-01T00:00:00.001Z")["state"], "pending")
        for end in (START, "1969-12-31T23:59:59.999Z", "1970-02-29T00:00:00.000Z",
                    "1970-01-01T00:00:01.00Z", END + "\n", None):
            with self.subTest(end=end), self.refused("timestamp", model.ApprovalRefused):
                request(end=end)

    def test_scope_ceiling_and_live_device_grant(self):
        scopes = {"read", "approve"}
        credentials = SimpleNamespace(grant_scopes=lambda grant, kind, pid: frozenset(scopes))
        authorize = Authorizer(scope_of=lambda name: METHODS[name].scope, credentials=credentials)
        for kind in ("plugin", "agent", "session", "device"):
            peer = SimpleNamespace(kind=kind, id="peer", grant="g", in_run_unit=False)
            self.assertIsNone(authorize(peer, "approval.list", {}))
            for method in ("approval.open", "approval.answer"):
                expected = None if kind == "device" else ("scope_refused", "needs_approve")
                self.assertEqual(authorize(peer, method, {}), expected)
            if kind == "device":
                scopes.remove("approve")
                self.assertEqual(authorize(peer, "approval.answer", {}), ("scope_refused", "needs_approve"))
                self.assertIsNone(authorize(peer, "approval.list", {}))
                scopes.add("approve")


class Transaction(list):
    """Collect event envelopes and expose the store's materialized query results."""

    def __init__(self, db):
        super().__init__()
        self.db = db

    def execute(self, sql, params=()):
        return self.db.execute(sql, params).fetchall()


class StoreContracts(Contracts):
    def setUp(self):
        db = self.enterContext(closing(sqlite3.connect(":memory:")))
        db.executescript(store.DDL)
        self.tx = Transaction(db)
        self.now = 1
        self.queue = ApprovalQueue(clock=lambda: self.now)

    def answer(self, row, decision):
        params = dict(approval_id=row["approval_id"], surface="cli", command_id="cmd-open")
        opened = self.queue.open_in(self.tx, OWNER, params)
        self.assertEqual(opened["code"], "ok")
        params.update(command_id="cmd-answer", expected_revision=1, digest=row["digest"], answer=decision)
        callbacks = []
        result = self.queue.answer_in(self.tx, OWNER, params, callbacks.append)
        self.assertEqual(len(callbacks), 1)
        return result

    def consume(self, key, now, binding=None):
        row = store.load(self.tx, key)
        return store.consume_in(self.tx, row, store.binding_of(self.tx, key), 1, row["digest"],
                                binding, now, store=self.tx)

    def test_deadline_ties_visibility_and_keyset_pages(self):
        tx = self.tx
        for key in ("apr-c", "apr-a", "apr-d", "apr-b"):
            end = END if key == "apr-a" else "1970-01-01T00:00:09.999Z"
            row = request(key, PLUGIN if key == "apr-d" else ENGINE, end)
            store.insert(tx, row, None)
        for _ in range(2):
            store.mark_shown(tx, "apr-c")
        self.assertEqual(store.pending(tx), ["apr-b", "apr-c", "apr-d", "apr-a"])
        self.assertEqual(store.unshown(tx), ["apr-b", "apr-d", "apr-a"])
        self.assertEqual(store.next_deadline(tx), 9999)
        self.assertEqual(store.due(tx, 9998), [])
        self.assertEqual(store.due(tx, 9999), ["apr-b", "apr-c", "apr-d"])
        self.assertEqual(store.unresolved_engine(tx), ["apr-a", "apr-b", "apr-c"])
        self.assertEqual(self.answer(store.load(tx, "apr-b"), "deny")["approval"]["state"], "denied")
        self.assertEqual(store.unresolved_engine(tx), ["apr-a", "apr-c"])
        rows, cursor = store.list_summaries(tx, limit=2)
        self.assertEqual(([r["approval_id"] for r in rows], cursor), (["apr-a", "apr-b"], "apr-b"))
        self.assertEqual(set(rows[0]), {"approval_id", "session_id", "run_id", "turn_id", "source", "state",
                                        "requested_at", "expires_at", "revision"})
        tail, cursor = store.list_summaries(tx, after=cursor, limit=2)
        self.assertEqual(([r["approval_id"] for r in tail], cursor), (["apr-c", "apr-d"], None))
        page = store.list_summaries(tx, session_id="ses-x", state="pending", after="apr-a", limit=1)
        self.assertEqual(page, ([tail[0]], None))

    def test_corrupt_page_advances_and_quarantine_removes_all_pending_work(self):
        tx = self.tx
        self.assertIsNone(store.load(tx, "apr-a"))
        for key in ("apr-a", "apr-b"):
            store.insert(tx, request(key), None)
        for raw in ("{", "[]", json.dumps(dict(request(), revision=True))):
            tx.execute("UPDATE approvals_records SET record=? WHERE approval_id='apr-a'", (raw,))
            with self.subTest(raw=raw[:10]), self.refused("record_invalid", model.ApprovalRefused):
                store.load(tx, "apr-a")
        with self.assertLogs(store.__name__, "ERROR"):
            self.assertEqual(store.list_summaries(tx, limit=1), ([], "apr-a"))
        for key in ("apr-a", "apr-b"):
            store.set_aside(tx, key)
        self.assertEqual(store.list_summaries(tx), ([], None))
        self.assertEqual(store.pending(tx), [])
        self.assertEqual(store.unshown(tx), [])
        self.assertEqual(store.due(tx, 10000), [])
        self.assertIsNone(store.next_deadline(tx))
        self.assertEqual(store.unresolved_engine(tx), [])

    def test_open_and_answer_retries_do_not_rewrite_history(self):
        tx = self.tx
        for key, decision, state in (("apr-a", "approve", "approved"), ("apr-b", "deny", "denied"),
                                     ("apr-c", "approve", "expired")):
            row = request(key)
            store.insert(tx, row, None)
            self.now = 1
            params = dict(command_id="cmd-first", approval_id=key, surface="cli")
            opened = self.queue.open_in(tx, OWNER, params)["approval"]
            self.assertEqual(opened["opened_by"], [dict(principal=OWNER, surface="cli", revision=1,
                                                        at="1970-01-01T00:00:01.000Z")])
            self.now = 10 if state == "expired" else 9.999
            result = self.answer(row, decision)
            held = store.load(tx, key)
            self.assertEqual(held["opened_by"], opened["opened_by"])
            self.assertEqual(held["state"], state)
            conflict = dict(code="conflict", detail="already_resolved", approval_id=key)
            if state == "expired":
                self.assertEqual(result, conflict)
                self.assertEqual(held, dict(opened, state="expired"))
            else:
                self.assertEqual(result, dict(code="ok", approval=held))
                self.assertEqual(held, dict(opened, answer=decision, answered_by=OWNER, state=state,
                                            answered_at="1970-01-01T00:00:09.999Z"))
            params.update(command_id="cmd-retry", answer="deny" if decision == "approve" else "approve",
                          expected_revision=1, digest=row["digest"])
            writes = tx.db.total_changes
            self.assertEqual(self.queue.answer_in(tx, OWNER, params, self.fail), conflict)
            self.assertEqual(tx.db.total_changes, writes)
            self.assertEqual(store.load(tx, key), held)
            self.assertEqual(tx[-2]["payload"], row)
            self.assertEqual(tx[-1]["payload"], dict(approval_id=key, revision=1, state=state,
                                                      answer=held["answer"], answered_by=held["answered_by"]))
            if state != "approved":
                with self.refused("not_approved", model.ApprovalRefused):
                    self.consume(key, 10000)
        self.assertEqual([e["type"] for e in tx], ["approval.requested", "approval.answered"] * 3)

    def test_private_binding_rollback_reopen_and_single_use(self):
        row = request()
        binding = dict(approval_id="apr-a", run_id="r", engine="local", engine_request_id="private", bound_at=START)
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            path = Path(first) / "queue.db"
            with closing(sqlite3.connect(path)) as db:
                db.executescript(store.DDL)
                tx = Transaction(db)
                with self.assertRaises(sqlite3.IntegrityError), db:
                    store.insert(tx, row, binding)
                    store.insert(tx, row, binding)
                self.assertIsNone(store.load(tx, "apr-a"))
                self.assertIsNone(store.binding_of(tx, "apr-a"))
                self.tx = Transaction(db)
                with db:
                    store.insert(self.tx, row, binding)
                    self.answer(row, "approve")
                self.assertNotIn("private", json.dumps(self.tx))
            with closing(sqlite3.connect(Path(second) / "queue.db")) as other:
                other.executescript(store.DDL)
                self.assertIsNone(store.load(Transaction(other), "apr-a"))
            with closing(sqlite3.connect(path)) as db, db:
                self.tx = Transaction(db)
                self.assertEqual(store.binding_of(self.tx, "apr-a"), binding)
                with self.refused("binding_mismatch", model.ApprovalRefused):
                    self.consume("apr-a", 9999, dict(binding, engine_request_id="other"))
                self.assertEqual(store.unresolved_engine(self.tx), ["apr-a"])
                code, consumed = self.consume("apr-a", 9999, binding)
                self.assertEqual((code, consumed["state"]), (None, "consumed"))
                self.assertEqual(store.load(self.tx, "apr-a"), consumed)
                with self.refused("already_consumed", model.ApprovalRefused):
                    self.consume("apr-a", 10000, binding)
                self.assertEqual(store.unresolved_engine(self.tx), [])
                self.assertEqual(self.tx, [])
                store.retire_binding(self.tx, "apr-a")
                self.assertIsNone(store.binding_of(self.tx, "apr-a"))

    def test_shortest_live_end_is_local_and_expiry_precedes_veto(self):
        class Reader:
            pass

        tx = self.tx
        readers = [Reader() for _ in range(4)]
        for reader, seconds in zip(readers, (7, 3, 5)):
            store.declare_end(tx, reader, "plugin_effect", seconds)
        store.declare_end(object(), readers[3], "plugin_effect", 2)
        self.assertEqual(store.end_of(tx, request()), 10000)
        row = request(effect=PLUGIN)
        self.assertEqual(store.end_of(tx, row), 3000)
        store.insert(tx, row, None)
        approved = self.answer(row, "approve")["approval"]
        # The SQL prefilter also finds nested digests. Only a top-level match is a veto.
        decoy = request("apr-c", dict(PLUGIN, payload={"digest": row["digest"]}))
        store.insert(tx, decoy, None)
        self.answer(decoy, "deny")
        self.assertFalse(store.vetoed(tx, row["digest"]))
        denied = request("apr-b", PLUGIN)
        store.insert(tx, denied, None)
        self.answer(denied, "deny")
        self.assertFalse(store.vetoed(tx, row["digest"].upper()))
        self.assertEqual(self.consume("apr-a", 2999), ("approval_vetoed", approved))
        self.assertEqual(store.load(tx, "apr-a"), approved)
        self.assertEqual(len(tx), 6)
        expired = dict(approved, state="expired", answer=None, answered_at=None, answered_by=None)
        self.assertEqual(self.consume("apr-a", 3000), ("approval_expired", expired))
        self.assertEqual(store.load(tx, "apr-a"), expired)
        self.assertEqual(tx[1]["payload"]["answer"], "approve")
        self.assertEqual(tx[-1], dict(type="approval.answered", source="core", trust="trusted",
                                     session_id="run:r", run_id="r", turn_id=None,
                                     payload=dict(approval_id="apr-a", revision=1, state="expired",
                                                  answer=None, answered_by=None)))
        store.declare_end(tx, readers[1], "plugin_effect", 20)
        self.assertEqual(store.end_of(tx, row), 5000)
        with self.refused("not_approved", model.ApprovalRefused):
            self.consume("apr-a", 3001)
        self.assertEqual(len(tx), 7)


class CooldownContracts(Contracts):
    digest = "sha256:" + "a" * 58 + "123abc"

    def decide(self, gate, now, dwell=1, choice="approve", **kwargs):
        return gate.decide("human:a", self.digest, choice, now_ms=now, dwell_ms=dwell, card_digest="c", **kwargs)

    def test_window_and_both_dwell_clocks_at_the_boundary(self):
        for age, elapsed, claimed, throttled in (
            (300000, 9999, 10000, True), (300001, 9999, 10000, False),
            (300000, 10000, 9999, True), (300000, 10000, 10000, False),
        ):
            with self.subTest(age=age, elapsed=elapsed, claimed=claimed):
                gate = effect_card.SupervisoryHem05Gate()
                gate.record_visible("human:a", self.digest, now_ms=0, card_digest="c")
                for now in (1, 2):
                    self.assertEqual(self.decide(gate, now)["state"], "ARMED")
                gate.record_visible("human:a", self.digest, now_ms=1 + age - elapsed, card_digest="c")
                self.assertIs(self.decide(gate, 1 + age, claimed)["throttled"], throttled)

    def test_denial_preserves_cooldown_and_reread_until_valid_proof(self):
        gate = effect_card.SupervisoryHem05Gate()
        gate.record_visible("human:a", self.digest, now_ms=0, card_digest="c")
        for bad in (-1, True, 1.0, float("inf"), float("nan")):
            with self.subTest(dwell=bad), self.refused("E_HEM05_REREAD_REQUIRED", effect_card.EffectCardError):
                self.decide(gate, 1, bad)
        for now, state in enumerate(("ARMED", "ARMED", "COOLDOWN"), 1):
            self.assertEqual(self.decide(gate, now)["state"], state)
        proof = dict(reread_scrolled=True, typed_digest_suffix="123abc")
        for now, state in ((60002, "COOLDOWN"), (60003, "REREAD")):
            self.assertEqual(self.decide(gate, now, choice="deny"),
                             dict(decision="deny", state=state, throttled=False))
            code = "E_HEM05_SURGE_COOLDOWN" if state == "COOLDOWN" else "E_HEM05_REREAD_REQUIRED"
            with self.refused(code, effect_card.EffectCardError):
                self.decide(gate, now)
        with self.refused("E_CARD_DIGEST_MISMATCH", effect_card.EffectCardError):
            self.decide(gate, 60003, reread_scrolled=True, typed_digest_suffix="123abd")
        self.assertEqual(self.decide(gate, 60003, **proof), dict(decision="approve", state="ARMED", throttled=False))
        for now, state in enumerate(("ARMED", "ARMED", "COOLDOWN"), 60004):
            self.assertEqual(self.decide(gate, now)["state"], state)


if __name__ == "__main__":
    unittest.main()
