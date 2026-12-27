"""Defensive checks at the approval record, persistence and composition boundaries."""

import gc
import json
import sqlite3
import unittest
import weakref
from unittest.mock import Mock, patch

from recursion_core.approvals import hooks, model, record, store
from recursion_core.control.hooks import Hooks

AT = "2026-01-01T00:00:00.000Z"
END = "2026-01-01T00:05:00.000Z"
OWNER = {"kind": "owner", "id": "local"}
OPEN = {"approval_id": "apr-a", "surface": "cli"}
ENGINE = {"kind": "engine_tool", "engine": "local", "session_id": "ses-a", "run_id": "run-a",
          "tool": "read", "cwd": None, "input": {"n": 1}}
BINDING = {"approval_id": "apr-a", "run_id": "run-a", "engine": "local",
           "engine_request_id": "request-a", "bound_at": AT}


def request(key="apr-a", display=()):
    return model.new_request(approval_id=key, source="engine_tool", effect=ENGINE, session_id="ses-a",
                             run_id="run-a", turn_id=None, requested_at=AT, expires_at=END, display=display)


def approved():
    shown, _ = model.open_prompt(request(), OWNER, OPEN, AT)
    params = dict(OPEN, expected_revision=1, digest=shown["digest"], answer="approve")
    held, _ = model.answer_prompt(shown, OWNER, params, AT)
    return held


class RefusalTests(unittest.TestCase):
    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(model.ApprovalRefused) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class RecordTests(RefusalTests):
    def test_display_and_binding_require_unicode_scalars(self):
        line = {"label": "a", "value": "\U0001f642", "trust": "untrusted"}
        self.assertEqual(request(display=[line])["display"], [line])
        for bad in ("\ud800", "x\udfff"):
            for field in ("label", "value"):
                self.refused("record_invalid", request, display=[{**line, field: bad}])
            self.assertEqual(record.binding_problem(dict(BINDING, engine_request_id=bad)), "engine_request_id")
        self.assertIsNone(record.binding_problem(dict(BINDING, engine_request_id="\U0001f642")))

    def test_huge_timestamp_is_never_stringified(self):
        huge = 10**5000
        with self.assertRaises(record.TimestampRefused) as caught:
            record.milliseconds(huge)
        self.assertEqual(caught.exception.args, ("int",))
        self.refused("timestamp", model.change, request(), expires_at=huge)

    def test_engine_input_is_bounded_and_finite(self):
        nested = 0
        for _ in range(2000):
            nested = [nested]
        for value in (float("nan"), float("inf"), float("-inf"), nested):
            effect = dict(ENGINE, input={"a": [{"b": value}]})
            self.assertEqual(record.effect_problem("engine_tool", effect), "effect.input")


class Transaction(list):
    """Keep appended events alongside a real in-memory approvals database."""

    def __init__(self):
        super().__init__()
        self.db = sqlite3.connect(":memory:")
        self.db.executescript(store.DDL)

    def execute(self, sql, params=()):
        return self.db.execute(sql, params).fetchall()


class StoreTests(RefusalTests):
    def setUp(self):
        self.tx = Transaction()
        self.addCleanup(self.tx.db.close)

    def unreadable(self, key="apr-a"):
        self.refused("record_invalid", store.load, self.tx, key)
        with self.assertLogs(store.__name__, "ERROR"):
            self.assertEqual(store.list_summaries(self.tx), ([], None))

    def test_all_duplicate_columns_and_primary_key_must_agree(self):
        for column, value in (("approval_id", "apr-b"), ("state", "approved"), ("expires_ms", 0),
                              ("log_id", "ses-b"), ("source", "plugin_effect")):
            with self.subTest(column=column):
                store.insert(self.tx, request(), None)
                self.tx.execute("UPDATE approvals_records SET " + column + " = ?", (value,))
                self.unreadable(value if column == "approval_id" else "apr-a")
                self.tx.execute("DELETE FROM approvals_records")

    def test_set_aside_cannot_be_read_or_revived(self):
        store.insert(self.tx, request(), None)
        store.set_aside(self.tx, "apr-a")
        self.refused("record_invalid", store.load, self.tx, "apr-a")
        self.assertEqual(store.list_summaries(self.tx), ([], None))
        self.refused("record_invalid", store.save, self.tx, approved(), answered=True)
        self.assertEqual(len(self.tx), 1)

    def test_no_answer_event_for_missing_row(self):
        with self.assertRaises(model.ApprovalRefused):
            store.save(self.tx, approved(), answered=True)
        self.assertEqual(self.tx, [])

    def test_each_write_uses_one_private_snapshot(self):
        pending, answer = request(), approved()
        execute = self.tx.execute

        def mutate(sql, params):
            rows = execute(sql, params)
            if sql.startswith("INSERT"):
                pending["effect"]["input"]["n"] = 2
            if sql.startswith("UPDATE"):
                answer["answered_by"]["id"] = "changed"
            return rows

        with patch.object(self.tx, "execute", mutate):
            store.insert(self.tx, pending, None)
            store.save(self.tx, answer, answered=True)
        self.assertEqual(self.tx[0]["payload"], request())
        saved = store.load(self.tx, "apr-a")
        self.assertEqual(saved, approved())
        self.assertEqual(self.tx[1], store.answered_event(saved))
        store.answered_event(saved)["payload"]["answered_by"]["id"] = "elsewhere"
        self.assertEqual(saved["answered_by"], OWNER)

    def test_invalid_consume_snapshot_never_touches_transaction(self):
        tx = Mock()
        self.refused("record_invalid", store.consume_in, tx, {}, None, 1, "", None, 0, store=self.tx)
        self.assertEqual(tx.mock_calls, [])

    def consume(self, held):
        return store.consume_in(self.tx, held, BINDING, 1, held["digest"], BINDING,
                                record.milliseconds(AT), store=self.tx)

    def test_consumption_reloads_the_row_and_cannot_replay_a_snapshot(self):
        held = approved()
        store.insert(self.tx, request(), BINDING)
        self.refused("not_approved", self.consume, held)
        store.save(self.tx, held, answered=True)
        self.assertEqual(self.consume(held)[1]["state"], "consumed")
        self.refused("already_consumed", self.consume, held)
        self.assertEqual(store.load(self.tx, "apr-a")["state"], "consumed")
        self.assertEqual(len(self.tx), 2)

    def test_retired_binding_cannot_be_reused(self):
        held = approved()
        store.insert(self.tx, request(), BINDING)
        store.save(self.tx, held, answered=True)
        store.retire_binding(self.tx, "apr-a")
        self.refused("binding_mismatch", self.consume, held)
        self.assertEqual(store.load(self.tx, "apr-a"), held)

    def test_corrupt_json_and_deep_records_have_typed_outcomes(self):
        held = request()
        store.insert(self.tx, held, BINDING)
        text = json.dumps(held)
        invalid = ['1, "n": 1', "NaN", "Infinity", "-Infinity", "1e999", "-1e999"]
        invalid.extend("[" * n + "0" + "]" * n for n in (100, 2000))
        for value in invalid:
            with self.subTest(value=value[:15]):
                bad = text.replace('"n": 1', '"n": ' + value)
                self.tx.execute("UPDATE approvals_records SET record = ?", (bad,))
                self.unreadable()
                self.tx.execute("UPDATE approvals_bindings SET binding = ?", (bad,))
                self.assertIsNone(store.binding_of(self.tx, "apr-a"))
        duplicate = '{"engine": "other", ' + json.dumps(BINDING)[1:]
        self.tx.execute("UPDATE approvals_bindings SET binding = ?", (duplicate,))
        self.assertIsNone(store.binding_of(self.tx, "apr-a"))

    def test_finite_numbers_are_restored_and_restoration_errors_are_typed(self):
        held = request()
        store.insert(self.tx, held, None)
        held["effect"]["input"]["n"] = 1.0
        self.tx.execute("UPDATE approvals_records SET record = ?", (json.dumps(held),))
        self.assertIs(type(store.load(self.tx, "apr-a")["effect"]["input"]["n"]), int)
        with patch.object(store, "restored", side_effect=RecursionError):
            self.unreadable()

    def test_veto_is_structural_and_skips_unreadable_candidates(self):
        digest = "a" * 64
        sql = "INSERT INTO approvals_records VALUES (?, ?, 0, 'run:x', 'plugin_effect', 0, ?)"
        for i, bad in enumerate(("{", '{"inner":{"digest":"' + digest + '"}}',
                                 '{"digest":"' + digest + '","n":1e999}',
                                 '{"digest":"' + digest + '","n":' + "[" * 2000 + "]" * 2000 + "}")):
            self.tx.execute(sql, ("apr-bad%d" % i, "denied", bad))
        self.assertFalse(store.vetoed(self.tx, digest))
        for state in ("denied", "vetoed"):
            self.tx.execute(sql, ("apr-good", state, json.dumps({"digest": digest}, indent=2)))
            self.assertTrue(store.vetoed(self.tx, digest))
            self.tx.execute("DELETE FROM approvals_records WHERE approval_id = 'apr-good'")

    def test_veto_filters_unrelated_records_before_decoding(self):
        digest = "a" * 64
        sql = "INSERT INTO approvals_records VALUES (?, ?, 0, 'run:x', 'plugin_effect', 0, ?)"
        for state in ("denied", "vetoed"):
            self.tx.execute(sql, ("apr-" + state, state, json.dumps({"digest": "b" * 64})))
        with patch.object(store, "_decode_object", wraps=store._decode_object) as decode:
            self.assertFalse(store.vetoed(self.tx, digest))
            decode.assert_not_called()
            match = json.dumps({"digest": digest}, indent=2)
            self.tx.execute(sql, ("apr-match", "denied", match))
            self.assertTrue(store.vetoed(self.tx, digest))
            decode.assert_called_once_with(match)

    def test_malformed_keys_never_become_cursors_or_hide_valid_rows(self):
        for key in (None, "!", "!!", "apr-", "apr-a!", "apr-a+", "z"):
            self.tx.execute("INSERT INTO approvals_records VALUES (?, 'pending', 0, 'ses-a', 'engine_tool', 0, '{')",
                            (key,))
        for key in ("apr-a", "apr-b"):
            store.insert(self.tx, request(key), None)
        page, after = store.list_summaries(self.tx, limit=1)
        self.assertEqual([item["approval_id"] for item in page], ["apr-a"])
        self.assertEqual(after, "apr-a")
        self.assertIsNone(model.list_params_refusal({"after": after}))
        page, after = store.list_summaries(self.tx, limit=1, after=after)
        self.assertEqual([item["approval_id"] for item in page], ["apr-b"])
        self.assertIsNone(after)

    def test_due_handles_both_sqlite_integer_boundaries(self):
        for key, expiry in (("apr-a", -(2**63)), ("apr-b", 2**63 - 1)):
            self.tx.execute("INSERT INTO approvals_records VALUES (?, 'pending', ?, 'ses-a', 'engine_tool', 0, '{}')",
                            (key, expiry))
        self.assertEqual(store.due(self.tx, -(2**63) - 1), [])
        self.assertEqual(store.due(self.tx, -(2**63)), ["apr-a"])
        self.assertEqual(store.due(self.tx, 2**63 - 1), ["apr-a", "apr-b"])
        self.assertEqual(store.due(self.tx, 10**5000), ["apr-a", "apr-b"])
        for bad in (True, 1.0, None):
            self.refused("timestamp", store.due, self.tx, bad)


class LifetimeTests(unittest.TestCase):
    def test_equal_readers_have_independent_deadlines(self):
        db, held = object(), request()
        short, long = frozenset([1]), frozenset([1])
        self.assertIsNot(short, long)
        store.declare_end(db, short, held["source"], 1)
        store.declare_end(db, long, held["source"], 2)
        self.assertEqual(store.end_of(db, held), record.milliseconds(AT) + 1000)
        del short
        gc.collect()
        self.assertEqual(store.end_of(db, held), record.milliseconds(AT) + 2000)
        del long
        gc.collect()
        self.assertEqual(store.end_of(db, held), record.milliseconds(END))

    def test_queue_lives_with_hooks_even_with_a_back_reference(self):
        def compose():
            context = Hooks()
            hooks.register(context)
            context.freeze()
            queue = hooks.queue_of(context)
            queue.subscribe_requested(lambda _: hooks.queue_of(context))
            return context, weakref.ref(queue)

        context, queue_ref = compose()
        context_ref = weakref.ref(context)
        gc.collect()
        self.assertIs(hooks.queue_of(context), queue_ref())
        del context
        gc.collect()
        self.assertIsNone(context_ref())
        self.assertIsNone(queue_ref())
