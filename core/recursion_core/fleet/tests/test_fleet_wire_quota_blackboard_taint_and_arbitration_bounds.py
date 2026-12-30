"""Exact types, bounded resources and fail-closed edges of the five fleet modules.

Most tests here pass a value that the older guards took for a good one: an alias that hashes apart from its equal,
an int that converts to another number, a str where a collection belongs, or a NaN that no comparison catches.
Classes named ``...ContractTests`` pin invariants that already held, so that a guard cannot be bought with them.
"""

import hashlib
import json
import tempfile
import threading
import tracemalloc
import unittest
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest import mock

from recursion_core.approvals import effect_card
from recursion_core.fleet import arbitration as arb
from recursion_core.fleet import blackboard as bb
from recursion_core.fleet import quota_broker as quota
from recursion_core.fleet import taint_airlock as air
from recursion_core.fleet import wire_admission as wire
from recursion_core.fleet.tests.test_fleet_routes_type_boundary_contracts import equality_on_types
from recursion_core.fleet.tests.test_taint_airlock import human_principal, public_key
from recursion_core.plugin_security import signing

NAN, INF = float("nan"), float("inf")
WIDE = 2 ** 70           # over SQLite's 64-bit INTEGER
HUGE = 10 ** 5000        # over the 4300 digits that int-to-text conversion allows


class Alias(str):
    """Prints like the text it copies. A dict, a set and == do not find it there."""

    def __hash__(self):
        return 7

    def __eq__(self, other):
        return self is other

    def __ne__(self, other):
        return self is not other


class AnyEqual:
    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False

    __hash__ = object.__hash__


class Shifty(int):
    """Compares as its value and converts to zero."""

    def __int__(self):
        return 0


class ShortBytes(bytes):
    def __len__(self):
        return 1


class HidingList(list):
    def __iter__(self):
        return iter(())


class StubKey:
    """Signs without the optional cryptography wheel. Only ``verify`` below accepts the result."""

    def __init__(self, seed):
        self.raw = hashlib.sha256(seed).digest()

    def public_key(self):
        return self

    def public_bytes_raw(self):
        return self.raw

    def sign(self, message):
        return hashlib.sha512(self.raw + message).digest()

    @staticmethod
    def verify(hex_key, hex_signature, message):
        return hex_signature == hashlib.sha512(bytes.fromhex(hex_key) + message).hexdigest()


class Refusals(unittest.TestCase):
    error = None

    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(self.error) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def peak(self, limit, call):
        """Run ``call`` and hold its extra memory to ``limit`` bytes."""
        tracemalloc.start()
        try:
            call()
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, limit)


class WireFrameTests(Refusals):
    error = wire.WireAdmissionError

    def test_a_subclass_cannot_report_a_short_length(self):
        raw = json.dumps({"schema": wire.EFFECT_CARD_SCHEMA}).encode().ljust(wire.MAX_FRAME_BYTES + 1)
        lying = ShortBytes(raw)
        self.assertEqual(len(lying), 1)
        self.refused(wire.E_WIRE_ADMISSION, wire.admit_wire_frame, lying)
        self.refused(wire.E_WIRE_ADMISSION, lambda: list(wire.cli_frames([lying])))

    def test_oversized_text_is_refused_before_it_is_encoded(self):
        text = "\u00e9" * (8 * wire.MAX_FRAME_BYTES)
        self.peak(wire.MAX_FRAME_BYTES, lambda: self.refused(
            wire.E_WIRE_ADMISSION, lambda: list(wire.cli_frames([text]))))

    def test_an_exit_code_must_be_an_exact_zero(self):
        frame = {"stopReason": "end_turn"}
        self.assertTrue(wire.evaluate_terminal_invariant(frame, True, 0).ok)
        for code in (False, 0.0, None, Shifty(0), AnyEqual()):
            with self.subTest(code=repr(code)[:30]):
                self.refused(wire.E_WIRE_EXIT_AFTER_TERMINAL, wire.evaluate_terminal_invariant, frame, True, code)

    def test_a_command_is_a_list_of_exact_text(self):
        slot = wire.SpawnSlot("one")
        for argv in ("worker", b"worker", ["worker", 1], ["worker\0--safe"], ["worker", None], iter(["worker"]), ()):
            with self.subTest(argv=repr(argv)[:30]):
                self.refused(wire.E_WIRE_ADMISSION, wire.prepare_wire_spawn, argv, slot=slot)
        for argv in (["worker", ""], ("worker", "")):
            self.assertEqual(wire.prepare_wire_spawn(argv, slot=slot).argv, ("worker", ""))

    def test_a_probe_refuses_an_option_it_does_not_know(self):
        path, ran = Path(wire.__file__).resolve(), []
        # A pinned binary needs no override, so nothing further down would look at the extra option.
        pins = dict(pinned_fingerprints={wire.hash_binary_anchored(path)}, pinned_schema_epoch="e")
        with self.assertRaisesRegex(TypeError, "unknown_kw"):
            wire.probe_cli_binary(path, runner=lambda *args, **kwargs: ran.append(args), unknown_kw=1, **pins)
        with self.assertRaisesRegex(TypeError, "pinned_schema_epoch"):
            wire.probe_cli_binary("not opened", pinned_fingerprints=())
        self.assertEqual(ran, [])
        names = ("adapter_name", "runner", "handshake_fn", "timeout_s", "override_card", "override_approval",
                 "trusted_proposers", "trusted_approvers", "replay_ledger")
        options = {**pins, **{name: object() for name in names}}
        with mock.patch.object(wire, "_probe_anchored") as probe:
            wire.probe_cli_binary(path, **options)
        self.assertEqual(probe.call_args.kwargs, options)


class WireDecisionTests(Refusals):
    error = wire.WireAdmissionError
    record = {"schema": wire.SAVI_DECISION_SCHEMA, "gate": "g", "verdict": "PASS", "e_value_str": "40.0"}
    report = wire.ProbeReport("acp", "fixture", "0" * 64, "1", True, "e")

    def test_evidence_that_equals_everything_is_not_a_pass(self):
        self.assertTrue(wire.check_crossover(2, savi_record=self.record))
        for key in ("schema", "verdict"):
            with self.subTest(key=key):
                self.refused(wire.E_WIRE_CROSSOVER, wire.check_crossover, 2, savi_record={**self.record, key: AnyEqual()})

    def test_an_agent_count_without_a_json_number_is_refused(self):
        controller = wire.FleetAdmissionController()
        for count in (2 ** 53, HUGE):
            self.refused(wire.E_WIRE_CROSSOVER, controller.admit_turn, "acp", agent_count=count, savi_record=self.record)
        self.assertEqual(controller.inflight, 0)
        decision = controller.admit_turn("acp", agent_count=2 ** 53 - 1, savi_record=self.record)
        self.assertIs(controller.verify_admission(decision, "acp"), decision)

    def test_a_ticket_is_checked_against_an_exact_adapter_name(self):
        controller = wire.FleetAdmissionController()
        decision = controller.admit_turn("acp")
        for verify in (wire.verify_admission, controller.verify_admission):
            self.assertIs(verify(decision, "acp"), decision)
            for name in (AnyEqual(), None, "codex"):
                self.refused(wire.E_WIRE_NOT_ADMITTED, verify, decision, name)

    def test_a_fenced_agent_cannot_enter_under_an_alias(self):
        lock = air.TaintAirlock()
        lock._quarantined[1] = 1
        lock.record_context_read("agent:x", 1)
        controller = wire.FleetAdmissionController(airlock=lock)
        with self.assertRaises(air.TaintAirlockError):
            controller.admit_turn("acp", agent_id="agent:x")
        for agent in (Alias("agent:x"), 5, ["agent:x"], ""):
            with self.subTest(agent=repr(agent)):
                self.refused(wire.E_WIRE_ADMISSION, controller.admit_turn, "acp", agent_id=agent)
        self.assertEqual(controller.inflight, 0)

    def test_a_probe_report_needs_exact_fields(self):
        controller = wire.FleetAdmissionController()
        for changes in (dict(handshake_ok="false"), dict(handshake_ok=1), dict(schema_epoch=["e"]),
                        dict(schema_epoch=None), dict(adapter_name=AnyEqual())):
            with self.subTest(changes=repr(changes)[:40]):
                self.refused(wire.E_WIRE_ADMISSION, controller.admit_turn, "acp",
                             probe_report=replace(self.report, **changes))
        self.assertEqual(controller.admit_turn("acp", probe_report=self.report).schema_epoch, "e")

    def test_a_queued_request_is_never_confused_with_an_empty_queue(self):
        controller = wire.FleetAdmissionController()
        for bad in (None, "", 0, ["turn"], "x" * 4097):
            with self.subTest(bad=repr(bad)[:20]):
                self.refused(wire.E_WIRE_ADMISSION, controller.enqueue_turn, bad)
        self.assertEqual(controller.queued, 0)
        controller.enqueue_turn("x" * 4096)
        self.assertEqual(controller.dequeue_turn(), "x" * 4096)


class WireContractTests(Refusals):
    error = wire.WireAdmissionError

    def test_accepted_and_refused_frames(self):
        frame = {"schema": wire.CAUSAL_RING_SCHEMA}
        raw = json.dumps(frame).encode()
        for good in (raw, bytearray(raw)):
            self.assertEqual(wire.admit_wire_frame(good), frame)
        self.assertEqual(list(wire.cli_frames([raw, raw.decode(), frame])), [frame] * 3)
        limit = json.dumps(dict(frame, pad="")).encode()
        full = json.dumps(dict(frame, pad="x" * (wire.MAX_FRAME_BYTES - len(limit))))
        self.assertEqual(len(list(wire.cli_frames([full]))), 1)
        self.refused(wire.E_WIRE_ADMISSION, lambda: list(wire.cli_frames([full + " "])))
        deep = b'{"schema":"csl.effect-card/v1","x":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
        for bad in (raw.decode(), memoryview(raw), None, deep, b'{"schema":NaN}', b'{"schema":{}}',
                    b'{"schema":"csl.effect-card/v1","n":' + b"9" * 5000 + b"}",
                    b'{"schema":"csl.effect-card/v1","s":"\\ud800"}'):
            with self.subTest(bad=repr(bad)[:50]):
                self.refused(wire.E_WIRE_ADMISSION, wire.admit_wire_frame, bad)


class QuotaTests(Refusals):
    error = quota.QuotaBrokerError

    def setUp(self):
        self.now = 100.0
        self.broker = quota.QuotaBroker(clock=lambda: self.now)

    def test_an_alias_cannot_elect_a_second_writer(self):
        self.broker.begin_prefix_write("head")
        for key in (Alias("head"), None, 5, ["head"]):
            with self.subTest(key=repr(key)):
                self.refused(quota.E_QUOTA_PREFIX_FANOUT, self.broker.begin_prefix_write, key)
        self.assertEqual(list(self.broker._leaders), ["head"])

    def test_a_clock_rollback_does_not_refund_time(self):
        meter = quota.IdleSpendMeter(clock=lambda: self.now)
        self.now = 110.0
        meter.set_idle()
        self.now = 40.0
        meter.set_active()
        self.assertEqual(meter.idle_seconds, 10.0)
        self.now = 5.0
        meter.set_idle()
        self.assertEqual(meter.active_seconds, 0.0)
        self.now = 8.0
        meter.assert_idle_zero()
        self.assertEqual((meter.idle_seconds, meter.active_seconds), (13.0, 0.0))

    def test_credentials_have_exact_names(self):
        kind = quota.CredKind.COMMERCIAL_API
        self.broker.register_credential("key", kind)
        for bad in (Alias("key"), True, 5, b"key", ["key"], None, ""):
            with self.subTest(bad=repr(bad)):
                self.refused(quota.E_QUOTA_NO_CREDENTIAL, self.broker.register_credential, bad, kind)
                for call in (self.broker.state, self.broker.acquire_slot, self.broker.release_slot):
                    self.refused(quota.E_QUOTA_NO_CREDENTIAL, call, bad)
        self.assertEqual(self.broker.cwnd_sum(), 1)


class SecretTests(Refusals):
    error = quota.QuotaBrokerError
    secret = b"\xfb\xff token"

    def setUp(self):
        self.store = {}
        self.broker = quota.SecretBroker(self.store)

    def test_only_nonempty_bounded_bytes_are_stored(self):
        # bytes(5) is five zero bytes. The caller would sign with a key everyone knows.
        for bad in (5, True, b"", bytearray(), [1, 2], ShortBytes(b"abc"), b"x" * 65537):
            with self.subTest(bad=repr(bad)[:20]):
                self.refused(quota.E_QUOTA_NO_CREDENTIAL, self.broker.store_secret, "key", bad)
        self.assertEqual(self.store, {})
        for good in (b"x" * 65536, bytearray(b"key")):
            self.broker.store_secret("key", good)
            self.assertEqual(self.broker.with_secret("key", len), len(good))

    def test_decoded_text_is_still_the_secret(self):
        self.broker.store_secret("key", self.secret)
        for decode in (lambda s: s.decode("latin-1"), lambda s: s.decode("utf-8", "surrogateescape")):
            for wrap in (lambda text: text, lambda text: {"k": ["a " + text + " b"]}):
                self.refused(quota.E_QUOTA_POLICY_LOCKED, self.broker.with_secret, "key", lambda s: wrap(decode(s)))

    def test_opaque_results_are_refused(self):
        self.broker.store_secret("key", self.secret)
        for wrap in (lambda s: iter([s]), lambda s: (x for x in [s]), lambda s: {"a": s}.values(), lambda s: deque([s]),
                     lambda s: HidingList([s]), lambda s: lambda: s, lambda s: [0, {"a": deque([s])}]):
            self.refused(quota.E_QUOTA_POLICY_LOCKED, self.broker.with_secret, "key", wrap)
        for plain in (None, True, 7, 1.5, "ok", b"ok", {"a": [1, ("b", None)]}, {1, 2}):
            self.assertEqual(self.broker.with_secret("key", lambda _: plain), plain)

    def test_a_callback_can_wait_for_another_user_of_the_broker(self):
        self.broker.store_secret("key", self.secret)
        done = threading.Event()

        def other():
            self.broker.with_secret("key", len)
            done.set()

        def callback(_secret):
            worker = threading.Thread(target=other, daemon=True)
            worker.start()
            return done.wait(3)

        self.assertIs(self.broker.with_secret("key", callback), True)


class QuotaContractTests(unittest.TestCase):
    def test_threads_never_hold_more_slots_than_the_window(self):
        broker = quota.QuotaBroker(clock=lambda: 0.0)
        broker.register_credential("key", quota.CredKind.COMMERCIAL_API)
        for _ in range(6):   # 1, 2, 2.5, 2.9, 3.24...
            broker.acquire_slot("key")
            broker.record_success("key")
        window = broker.cwnd_sum()
        self.assertGreater(window, 1)
        start = threading.Barrier(8, timeout=10)

        def take(_index):
            start.wait()
            try:
                broker.acquire_slot("key")
                return 1
            except quota.QuotaBrokerError as exc:
                self.assertEqual(exc.code, quota.E_QUOTA_BACKPRESSURE)
                return 0

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(take, range(8))), window)
        self.assertEqual(broker.state("key").inflight, window)
        for _ in range(window + 3):
            broker.release_slot("key")
        self.assertEqual(broker.state("key").inflight, 0)


class BoardCase(Refusals):
    error = bb.BlackboardError

    def setUp(self):
        self.now = 10_000
        self.board = self.enterContext(bb.Blackboard(clock_ms=lambda: self.now))
        self.a = self.board.issue_lease("agent:a")
        self.b = self.board.issue_lease("agent:b")
        self.host = self.board.issue_lease("host:security")

    def fact(self, lease=None, body=None, **options):
        lease = lease or self.a
        return self.board.append("fact", lease.author, {} if body is None else body, lease=lease, **options)

    def rows(self):
        return [self.board.conn.execute(f"SELECT * FROM {table}").fetchall()
                for table in ("bb_entry", "bb_edge", "bb_taint", "bb_claim")]


class BlackboardValueTests(BoardCase):
    def test_labels_are_exact_and_never_convert_to_less(self):
        item = self.fact()
        before = self.rows()
        for bad in (Shifty(8), True, 8.0, "8", -1, 2 ** 63, HUGE, None):
            with self.subTest(bad=repr(bad)[:20] if bad != HUGE else "huge"):
                self.refused(bb.E_BB_SCHEMA, self.fact, taint_labels=bad)
                self.refused(bb.E_BB_SCHEMA, self.board.record_taint, item, bad, lease=self.a)
                self.refused(bb.E_BB_SCHEMA, self.board.record_agent_taint, "agent:a", bad)
        self.assertEqual((self.rows(), self.board.agent_taint("agent:a")), (before, 0))
        mask = air.UNTRUSTED_WEB | air.SECRET_ADJACENT
        self.assertEqual(self.board.effective_taint(self.fact(taint_labels=mask)), 9)
        self.assertEqual(self.board.effective_taint(self.fact(taint_labels=2 ** 63 - 1)), 2 ** 63 - 1)

    def test_numbers_are_exact_and_fit_the_table(self):
        board = self.board
        item = self.fact()
        epoch = board.claim("path", "agent:a", 50, lease=self.a)
        before = self.rows()
        for bad in (WIDE, -WIDE, HUGE, True, 1.0, "1", None):
            with self.subTest(bad=repr(bad)[:20] if bad != HUGE else "huge"):
                for call in (board.effective_taint, board.ancestors, board.descendants, board.read_since,
                             lambda value: board.read_since(limit=value),
                             lambda value: self.fact(parent_ids=(item, value)),
                             lambda value: board.record_taint(value, 1, lease=self.a),
                             lambda value: board.claim("other", "agent:a", value, lease=self.a),
                             lambda value: board.release_claim("path", "agent:a", value, lease=self.a)):
                    self.refused(bb.E_BB_SCHEMA, call, bad)
        self.refused(bb.E_BB_SCHEMA, board.read_since, limit=2.5)
        self.refused(bb.E_BB_SCHEMA, self.fact, parent_ids="1")
        self.assertEqual(self.rows(), before)
        self.assertFalse(board.conn.in_transaction)
        self.assertEqual(board.read_since(limit=0), [])
        self.assertEqual(len(board.read_since(limit=2 ** 53 - 1)), 2)
        self.assertEqual(board.release_claim("path", "agent:a", epoch, lease=self.a), epoch + 1)

    def test_a_tool_call_with_wide_numbers_is_a_typed_refusal(self):
        self.fact()

        def call(name, **args):
            headers = {"Mcp-Method": "tools/call", "Mcp-Name": name, "Mcp-Session-Id": "s"}
            body = {"method": "tools/call", "params": {"name": name, "arguments": args}}
            return self.board.handle_mcp_tool(headers, body, session_id="s", lease=self.a)

        self.assertEqual(call("bb.taint_query", entry_id=1), 0)
        for name, args in (("bb.taint_query", dict(entry_id=WIDE)), ("bb.read_since", dict(since_id=WIDE)),
                           ("bb.claim", dict(path_key="p", holder="agent:a", lease_ms=WIDE)),
                           ("bb.release", dict(path_key="p", holder="agent:a", claim_epoch=WIDE)),
                           ("bb.append", dict(entry_type="fact", author="agent:a", body={}, parent_ids=[WIDE])),
                           ("bb.append", dict(entry_type=[], author="agent:a", body={}))):
            with self.subTest(name=name, args=repr(args)[:60]):
                self.refused(bb.E_BB_SCHEMA, call, name, **args)
        self.assertEqual(len(self.board.read_since()), 1)

    def test_a_body_is_priced_before_it_is_encoded(self):
        text = "a" * 1000
        for body in ([text] * 20_000, {"k": (text,) * 20_000}):
            self.peak(4_000_000, lambda: self.refused(bb.E_BB_SCHEMA, self.fact, body=body))
        # Sixty levels of sharing are 2**60 values. This is only reached when a body is priced first.
        shared = [0]
        for _ in range(60):
            shared = [shared, shared]
        cyclic = []
        cyclic.append(cyclic)
        for body in (shared, cyclic, {"k": cyclic}, HidingList([1]), {1: 2}, {"n": NAN}, {"n": HUGE}, {"s": "\ud800"}, {1}):
            self.refused(bb.E_BB_SCHEMA, self.fact, body=body)
        self.assertEqual(self.board.read_since(), [])
        largest = {"x": "a" * (262_144 - 8)}   # {"x":"..."} adds eight bytes
        self.fact(body=largest)
        self.refused(bb.E_BB_SCHEMA, self.fact, body={"x": "a" * (262_144 - 7)})
        self.refused(bb.E_BB_SCHEMA, self.fact, body={"x": "\x01" * 60_000})   # six bytes each once escaped
        self.assertEqual([row["body"] for row in self.board.read_since()], [largest])

    def test_an_undecodable_path_can_be_claimed(self):
        name = b"caf\xe9".decode("utf-8", "surrogateescape")
        epoch = self.board.claim(name, "agent:a", 50, lease=self.a)
        self.refused(bb.E_BB_CLAIM_CONFLICT, self.board.claim, name, "agent:b", 50, lease=self.b)
        self.assertEqual(self.board.claim("caf\u00e9", "agent:b", 50, lease=self.b), 1)
        self.assertEqual(self.board.release_claim(name, "agent:a", epoch, lease=self.a), 2)
        for bad in ("", None, b"path", 1, Alias("path")):
            self.refused(bb.E_BB_SCHEMA, self.board.claim, bad, "agent:a", 50, lease=self.a)


class BlackboardAuthorityTests(BoardCase):
    def test_a_subclass_cannot_forge_a_lease(self):
        class Forged(bb.BBLease):
            def __eq__(self, other):
                return True

            def __ne__(self, other):
                return False

            __hash__ = object.__hash__

        fake = Forged("agent:a", self.board.epoch, 10 ** 12, "never issued")
        self.refused(bb.E_BB_LEASE, self.fact, fake)
        self.refused(bb.E_BB_LEASE, self.board.claim, "path", "agent:a", 50, lease=fake)
        host = Forged("host:x", self.board.epoch, 10 ** 12, "never issued")
        self.refused(bb.E_BB_LEASE, self.board.set_scalemas_ranking, ["agent:b"], host_lease=host)
        self.refused(bb.E_BB_LEASE, self.fact, replace(self.a, lease_id=["x"]))
        self.assertEqual(self.board.read_since(), [])

    def test_a_clock_rollback_cannot_revive_an_expired_lease(self):
        short = self.board.issue_lease("agent:short", ttl_ms=5)
        self.now += 5
        self.assertEqual(self.fact(short), 1)
        self.now += 1
        self.refused(bb.E_BB_LEASE, self.fact, short)
        self.now -= 6
        self.refused(bb.E_BB_LEASE, self.fact, short)
        self.assertEqual(self.fact(self.a), 2)

    def test_expired_leases_do_not_accumulate(self):
        for index in range(500):
            self.board.issue_lease(f"agent:{index % 5}", ttl_ms=1)
            self.now += 2
        self.assertLess(len(self.board._leases), 10)
        for lease in (self.a, self.b, self.host):   # the live ones survived the sweep
            self.fact(lease)

    def test_authors_are_exact_printable_text(self):
        for bad in ("agent:\ud800", "agent:a\0", "agent:a\nhost:security", Alias("agent:a"), b"agent:a", None, "root:a"):
            with self.subTest(bad=repr(bad)):
                self.refused(bb.E_BB_LEASE, self.board.issue_lease, bad)
        for ttl in (True, 1.0, 0, WIDE, HUGE):
            self.refused(bb.E_BB_LEASE, self.board.issue_lease, "agent:a", ttl)
        self.assertEqual(self.board.issue_lease("agent:caf\u00e9 1").author, "agent:caf\u00e9 1")

    def test_a_lone_name_is_not_a_list_of_names(self):
        self.board.claim("path", "agent:a", 50, lease=self.a)
        for bad in ("agent:a", b"agent:a", ["agent:a", 5], ["agent:a", None], [Alias("agent:a")], [""]):
            with self.subTest(bad=repr(bad)):
                self.refused(bb.E_BB_SCHEMA, self.board.fence_agents, bad)
                self.refused(bb.E_BB_SCHEMA, self.board.revoke_claims_for_holders, bad)
        self.refused(bb.E_BB_SCHEMA, self.board.set_scalemas_ranking, {"agent:a"}, host_lease=self.host)
        self.assertEqual(self.board._fenced, set())
        self.assertEqual(self.board.revoke_claims_for_holders(iter(["agent:a"])), 1)
        self.board.fence_agents(iter(["agent:a"]))
        self.refused(bb.E_BB_FENCED, self.fact)

    def test_a_reader_is_an_exact_name(self):
        item = self.fact(taint_labels=1)
        for bad in (Alias("agent:r"), 5, ["agent:r"], ""):
            with self.subTest(bad=repr(bad)):
                self.refused(bb.E_BB_SCHEMA, self.board.read_since, reader=bad)
        self.assertEqual((self.board.readers_of(item), self.board._agent_taint), ((), {}))
        self.board.read_since(reader="agent:r")
        self.assertEqual(self.board.agent_taint("agent:r"), 1)


class BlackboardContractTests(BoardCase):
    def test_a_returned_row_is_a_copy(self):
        body = {"list": [1], "map": {"k": "v"}}
        item = self.fact(body=body, taint_labels=4)
        body["list"].append(2)
        row, = self.board.read_since()
        row["body"]["map"]["k"] = "changed"
        row["taint_labels"] = 0
        again, = self.board.read_since()
        self.assertEqual((again["body"], again["taint_labels"]), ({"list": [1], "map": {"k": "v"}}, 4))
        self.assertEqual(self.board.effective_taint(item), 4)

    def test_one_of_many_threads_wins_a_claim(self):
        start = threading.Barrier(8, timeout=10)

        def compete(lease):
            start.wait()
            try:
                return self.board.claim("path", lease.author, 50, lease=lease)
            except bb.BlackboardError as exc:
                return exc.code

        leases = [self.a, self.b] * 4
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(compete, leases))
        self.assertCountEqual(results, [1] + [bb.E_BB_CLAIM_CONFLICT] * 7)
        self.assertEqual(len(self.board.read_since()), 1)

    def test_injected_tool_arguments_are_refused(self):
        self.fact()
        headers = {"Mcp-Method": "tools/call", "Mcp-Session-Id": "s"}
        claim = dict(path_key="p", holder="agent:a", lease_ms=5)
        for name, args in (("bb.read_since", dict(reader="agent:b")), ("bb.read_since", dict(lease=None)),
                           ("bb.claim", dict(claim, active_agents=1)), ("bb.claim", dict(claim, lease=None)),
                           ("bb.claim", dict(claim, selected_agents=["agent:a"]))):
            with self.subTest(name=name, args=args):
                body = {"method": "tools/call", "params": {"name": name, "arguments": args}}
                self.refused(bb.E_BB_SCHEMA, self.board.handle_mcp_tool, {**headers, "Mcp-Name": name}, body,
                             session_id="s", lease=self.a)
        self.assertEqual((self.board.readers_of(1), len(self.board.read_since())), ((), 1))


class TaintTests(BoardCase):
    def setUp(self):
        super().setUp()
        self.lock = air.TaintAirlock(clock_ms=lambda: self.now)

    def denied(self, agent, code=air.E_AIRLOCK_TAINTED_EGRESS, **options):
        with self.assertRaises(air.TaintAirlockError) as caught:
            self.lock.check_egress(agent, channel="tool", target_ref="sink", **options)
        self.assertEqual(caught.exception.code, code)

    def test_a_mask_that_converts_to_zero_is_refused(self):
        for bad in (Shifty(8), True, 8.0, "8", None):
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                self.lock.ingest_untrusted("agent:a", bad)
        self.assertEqual((self.lock._sticky, self.lock._discovered), ({}, {}))
        self.lock.ingest_untrusted("agent:a", air.SECRET_ADJACENT)
        self.assertIs(type(self.lock.agent_taint("agent:a")), int)
        self.denied("agent:a")

    def test_an_alias_does_not_leave_the_taint_or_the_fence_behind(self):
        self.lock.ingest_untrusted("agent:a", 1)
        for agent in (Alias("agent:a"), None, "", 5, b"agent:a", ["agent:a"]):
            with self.subTest(agent=repr(agent)):
                self.denied(agent)
                self.denied(agent, blackboard=self.board)
                with self.assertRaises(ValueError):
                    self.lock.ingest_untrusted(agent, 1)
                with self.assertRaises(ValueError):
                    self.lock.record_context_read(agent, 1)
        for agent in (Alias("agent:a"), None, ["agent:a"]):
            with self.assertRaises(air.TaintAirlockError) as caught:
                self.lock.check_turn(agent)
            self.assertEqual(caught.exception.code, air.E_AIRLOCK_FENCED)
        self.assertEqual((self.lock._sticky, self.lock._fenced, self.board._fenced), ({"agent:a": 1}, set(), set()))
        self.assertTrue(self.lock.check_egress("agent:b", channel="tool", target_ref="sink", blackboard=self.board))

    def test_a_reader_recorded_by_text_id_would_escape_quarantine(self):
        item = self.fact()
        for bad in (str(item), True, 1.0, None, [item]):
            with self.subTest(bad=repr(bad)):
                self.refused(bb.E_BB_SCHEMA, self.lock.record_context_read, "agent:b", bad, blackboard=self.board)
                with self.assertRaises(ValueError):
                    self.lock.record_context_read("agent:b", bad)
                if bad is not None:
                    with self.assertRaises(ValueError):
                        self.lock.ingest_untrusted("agent:b", 1, entry_id=bad)
        self.assertEqual((self.lock._contexts, self.lock._sticky), ({}, {}))
        self.lock.record_context_read("agent:b", item, blackboard=self.board)
        event = self.lock.quarantine_tainted_entry(self.board, item, labels=2, system_lease=self.host)
        self.assertEqual(event.fenced_agents, ("agent:b",))

    def test_supplied_contexts_hold_exact_ids(self):
        item = self.fact()
        before = self.rows()
        for contexts in ({"agent:b": str(item)}, {"agent:b": [str(item)]}, {"agent:b": [True]}, {5: [item]}):
            with self.subTest(contexts=contexts), self.assertRaises(ValueError):
                self.lock.quarantine_tainted_entry(self.board, item, labels=2, system_lease=self.host,
                                                   agent_contexts=contexts)
        self.assertEqual((self.rows(), self.lock._contexts, self.lock._fenced), (before, {}, set()))
        event = self.lock.quarantine_tainted_entry(self.board, item, labels=2, system_lease=self.host,
                                                   agent_contexts={"agent:b": iter([item]), "agent:c": ()})
        self.assertEqual(event.fenced_agents, ("agent:b",))

    def test_an_agent_cannot_quarantine_its_peers(self):
        item = self.fact()
        self.lock.record_context_read("agent:b", item, blackboard=self.board)
        self.board.claim("path", "agent:b", 50, lease=self.b)
        before = self.rows()
        self.refused(bb.E_BB_LEASE, self.lock.quarantine_tainted_entry, self.board, item, labels=1, system_lease=self.a)
        self.assertEqual(self.rows(), before)
        self.assertFalse(self.board.is_fenced("agent:b"))
        self.lock.quarantine_tainted_entry(self.board, item, labels=1, system_lease=self.board.issue_lease("human:owner"))
        self.assertTrue(self.board.is_fenced("agent:b"))

    def test_a_wide_lineage_id_is_a_typed_denial(self):
        for bad in (WIDE, HUGE, "1", True):
            self.denied("agent:b", blackboard=self.board, lineage_ids=(bad,))

    def test_a_card_lifetime_is_finite(self):
        for bad in (INF, NAN, True, 0, -1, "300000", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                air.TaintAirlock(card_ttl_ms=bad)

    def test_a_clock_rollback_does_not_make_an_older_card_fresh(self):
        # The signature primitive is a stub. The card, approval, ledger and clock checks are the real ones.
        self.enterContext(mock.patch.object(signing, "verify", StubKey.verify))
        agent, human = StubKey(b"agent"), StubKey(b"human")
        proposers = {"agent:wire": ("ed25519", public_key(agent))}
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.lock = air.TaintAirlock(clock_ms=lambda: self.now, trusted_proposers=proposers,
                                     trusted_approvers={"human:reviewer": ("ed25519", public_key(human))},
                                     replay_ledger=effect_card.ApprovalReplayGate(root / "ledger"))

        def evidence():
            raw = air.build_security_card("agent:a", channel="tool", target_ref="sink", signer=agent,
                                          issued_at_ms=self.now)
            card = effect_card.verify(effect_card.jcs_bytes(raw), trusted_proposers=proposers)
            return dict(security_card=card, approval=effect_card.sign_approval(
                card, human, approver=human_principal(human), issued_at_ms=self.now))

        self.lock.ingest_untrusted("agent:a", 1)
        self.now = 20_000
        stale = evidence()
        self.now = 21_000
        self.lock.ingest_untrusted("agent:a", 2)     # newer than the card
        self.denied("agent:a", **stale)
        self.now = 15_000                            # the clock steps back, and the source is read again
        self.lock.ingest_untrusted("agent:a", 8)
        self.now = 20_500
        self.denied("agent:a", **stale)
        self.now = 21_000
        self.assertTrue(self.lock.check_egress("agent:a", channel="tool", target_ref="sink", **evidence()))
        self.assertEqual(self.lock.agent_taint("agent:a"), 11)


def judge(index, **changes):
    history = tuple((row >> index) & 1 for row in range(64))
    return replace(arb.JudgeProfile(f"j{index}", 0.75, history), **changes)


class ArbitrationTests(Refusals):
    error = arb.ArbitrationError
    artifacts = {"a": "if not items: return 0", "b": "return items[0]"}
    panel = tuple(judge(index) for index in range(3))

    def score(self, **changes):
        vote = arb.PairwiseVote("j0", "a", "b", "b", "b", ("return",))
        return arb.score_pairwise(self.artifacts, self.panel, [replace(vote, **changes)])

    def test_a_quote_is_not_a_string_of_letters(self):
        self.assertEqual(self.score().winner_id, "b")
        # No artifact holds "motion", though each of its letters occurs in the pair.
        for spans in ("motion", "return"):
            result = self.score(quoted_spans=spans)
            self.assertEqual((result.winner_id, result.decisive, result.discarded_votes), (None, False, 1))
        self.assertEqual(self.score(quoted_spans=["return"]).winner_id, "b")

    def test_a_vote_for_neither_candidate_decides_nothing(self):
        for changes in (dict(winner_ab="z", winner_ba="z"), dict(winner_ab="z"), dict(winner_ba="z"),
                        dict(winner_ab=None, winner_ba=None)):
            with self.subTest(changes=changes):
                self.refused(arb.E_ARB_PANEL_INVALID, self.score, **changes)

    def test_panel_inputs_are_exact_and_bounded(self):
        for accuracy in (True, NAN, INF, HUGE, "0.9", None, Shifty(1)):
            with self.subTest(accuracy=repr(accuracy)[:20] if accuracy is not HUGE else "huge"):
                self.refused(arb.E_ARB_PANEL_INVALID, arb.judge_weight, accuracy)
        for tau in (True, NAN, HUGE, -0.1, "1"):
            self.refused(arb.E_ARB_PANEL_INVALID, arb.select_panel, self.panel, tau_mi=tau)
        # Each NaN is a distinct Counter key, so a judge that said nothing looks perfectly varied.
        silent = [judge(index, historical_verdicts=tuple(float("nan") for _ in range(64))) for index in range(3)]
        for bad in (silent, [*self.panel, judge(3, judge_id=["j3"])], [*self.panel, judge(3, historical_verdicts=([], 1))]):
            self.refused(arb.E_ARB_PANEL_INVALID, arb.select_panel, bad, tau_mi=100)
        pool = [judge(index % 6, judge_id=f"p{index:02}") for index in range(33)]
        self.refused(arb.E_ARB_PANEL_INVALID, arb.select_panel, pool)
        self.assertEqual([j.judge_id for j in arb.select_panel(pool[:32])], ["p00", "p01", "p02", "p03", "p04"])

    def test_a_reviewer_answer_is_validated(self):
        for review in (arb.OracleResult("r", "k", "false", True), arb.OracleResult("r", "k", True, 1),
                       arb.OracleResult("", "k", True, True), {"decisive": True, "winner_id": ["a"]}):
            with self.subTest(review=review):
                self.refused(arb.E_ARB_PANEL_INVALID, arb.arbitrate, "t", self.artifacts, reviewer=lambda *_: review)
        for flag in ("no", 1, None):
            result = arb.independent_review("t", "x", lambda *_: arb.ArbitrationResult(2, "b", flag, ()))
            self.assertEqual((result.decisive, result.winner_id), (False, None))
        for review, winner in ((arb.ArbitrationResult(2, "b", True, ()), "b"), ({"decisive": True}, "a"), (True, "a"),
                               (arb.OracleResult("r", "k", True, True), "a"), (arb.OracleResult("r", "k", False, True), None)):
            result = arb.independent_review("t", "x", lambda *_: review, candidate_id="a")
            self.assertEqual((result.stage, result.decisive, result.winner_id), (2, True, winner))


class SchedulerTests(Refusals):
    error = arb.ArbitrationError

    def test_a_nan_priority_does_not_buy_the_highest(self):
        scheduler = arb.FairArbitrationScheduler()
        scheduler.enqueue("agent:first", 7)
        for bad in (NAN, INF, True, 7.5, "9", None):
            with self.subTest(bad=bad):
                self.refused(arb.E_ARB_PANEL_INVALID, scheduler.enqueue, "agent:late", bad)
        for bad in (None, "", 5, Alias("agent:first"), ["agent:first"]):
            self.refused(arb.E_ARB_PANEL_INVALID, scheduler.enqueue, bad)
        self.assertEqual([scheduler.pop_next(), scheduler.pop_next()], ["agent:first", None])

    def test_a_rate_that_is_not_a_number_is_over_the_ceiling(self):
        scheduler = arb.FairArbitrationScheduler(clock=lambda: 100.0)
        for index in range(50):
            scheduler.record_alarm("agent:a", index)
        self.refused(arb.E_ARB_ALARM_CEILING, scheduler.check_alarm_rate, 1)
        for agents in (NAN, INF, True, 1e9, HUGE, "1", None):
            self.refused(arb.E_ARB_ALARM_CEILING, scheduler.check_alarm_rate, agents)
        for window in (NAN, INF, HUGE, True, "1", None):
            self.refused(arb.E_ARB_ALARM_CEILING, scheduler.check_alarm_rate, 1000, window)
        for instant in (NAN, INF, HUGE, True, "1", None):
            self.refused(arb.E_ARB_ALARM_CEILING, scheduler.record_alarm, "agent:a", instant)
        self.assertEqual(scheduler.check_alarm_rate(1000), 0.05)
        for now in (NAN, INF, -INF):
            broken = arb.FairArbitrationScheduler(clock=lambda: now)
            broken.record_alarm("agent:a", 1)
            self.refused(arb.E_ARB_ALARM_CEILING, broken.check_alarm_rate, 1)

    def test_alarm_history_is_bounded_and_admits_what_it_lost(self):
        scheduler = arb.FairArbitrationScheduler(clock=lambda: 70_000)
        for instant in range(70_000, 0, -1):   # newest first, so arrival order cannot decide what is kept
            scheduler.record_alarm("agent:a", instant)
        self.assertEqual(len(scheduler._alarms), 65_536)
        many = 10 ** 9
        self.assertEqual(scheduler.check_alarm_rate(many, 3600), 3600 / many)
        self.refused(arb.E_ARB_ALARM_CEILING, scheduler.check_alarm_rate, many, 69_000)

    def test_a_clock_can_call_back_into_the_scheduler(self):
        def clock():
            scheduler.record_alarm("agent:a", 1.0)
            return 2.0

        scheduler = arb.FairArbitrationScheduler(clock=clock)
        rates = []
        worker = threading.Thread(target=lambda: rates.append(scheduler.check_alarm_rate(1000)), daemon=True)
        worker.start()
        worker.join(5)
        self.assertEqual(rates, [0.001])


class SourceContractTests(unittest.TestCase):
    def test_no_module_compares_types_by_equality(self):
        for module in (wire, quota, bb, air, arb):
            with self.subTest(module=module.__name__):
                self.assertEqual(equality_on_types(Path(module.__file__).read_bytes().decode("ascii")), [])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
