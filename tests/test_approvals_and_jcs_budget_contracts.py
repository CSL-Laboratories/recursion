"""Wire, traversal and durable replay contracts for JCS and effect cards."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

CORE = Path(__file__).absolute().parents[1] / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))

from recursion_core.approvals import effect_card as cards
from recursion_core.plugin_security import _native_dispatch as dispatch
from recursion_core.plugin_security.canonical import CANONICAL_PROFILE_JCS, canonical, parse
from recursion_core.plugin_security.errors import Refused
from recursion_core.workspace._durable_io import DurableIOError

JCS = CANONICAL_PROFILE_JCS
MAX_BYTES = 262_144
MAX_NODES = 262_144
REPLAY = "E_CARD_APPROVAL_REPLAY"
CARD = "sha256:" + "a1" * 32
PERSON = "human:reviewer"
FIRST = (CARD, PERSON, "01" * 16)
SECOND = (CARD, PERSON, "02" * 16)


class JcsContracts(unittest.TestCase):
    def assertRefused(self, reason, operation, value):
        with self.assertRaises(Refused) as caught:
            operation(value, profile=JCS)
        self.assertEqual(caught.exception.code, "noncanonical_value")
        self.assertEqual(caught.exception.detail, reason)

    def test_utf16_order_is_recursive_and_independent_of_insertion(self):
        # D800 DC00, D83D DE00, D83D DE01 and DBFF DFFF all precede E000.
        keys = ["\r", "1", "\u20ac", "\ud7ff", "\U00010000", "\U0001f600",
                "\U0001f601", "\U0010ffff", "\ue000", "\ufb33"]
        expected = (
            '{"a":[{"\\r":0,"1":1,"\u20ac":2,"\ud7ff":3,"\U00010000":4,'
            '"\U0001f600":5,"\U0001f601":6,"\U0010ffff":7,"\ue000":8,"\ufb33":9},'
            '3,1],"z":true}'
        ).encode("utf-8")
        for order in (range(10), reversed(range(10)), (5, 1, 6, 9, 3, 7, 2, 8, 4, 0)):
            inner = {keys[i]: i for i in order}
            doc = {"z": True, "a": [inner, 3, 1]}
            with self.subTest(first_key=next(iter(inner))):
                self.assertEqual(canonical(doc, profile=JCS), expected)
                self.assertEqual(cards.jcs_bytes(doc), expected)
                self.assertEqual(parse(expected, profile=JCS), doc)
                self.assertEqual(cards.parse_strict_jcs(expected), doc)

    def test_escaped_pair_and_literal_scalar_have_identical_wire_bytes(self):
        raw = br'{"\ue000":2,"\ud83d\ude00":1,"a":"\ud83d\ude00"}'
        expected = '{"a":"\U0001f600","\U0001f600":1,"\ue000":2}'.encode("utf-8")
        doc = parse(raw, profile=JCS)
        self.assertEqual(doc, {"\ue000": 2, "\U0001f600": 1, "a": "\U0001f600"})
        self.assertEqual(canonical(doc, profile=JCS), expected)
        self.assertEqual(canonical(parse(expected, profile=JCS), profile=JCS), expected)

    def test_unpaired_surrogates_in_keys_and_values(self):
        for unit in ("\ud800", "\udfff"):
            for obj in ({unit: 1}, {"s": unit}):
                with self.subTest(obj=obj):
                    self.assertRefused("E_JCS_LONE_SURROGATE", canonical, obj)
                    self.assertRefused("E_JCS_LONE_SURROGATE", parse, json.dumps(obj).encode("ascii"))

    def test_zero_sign_and_decimal_exponent_boundaries(self):
        self.assertEqual(canonical(-0.0, profile=JCS), b"0")
        raw = b"[-0,-0.0,-0e5,1.0,1e-7,1e-6,1e20,1e21]"
        expected = b"[0,0,0,1,1e-7,0.000001,100000000000000000000,1e+21]"
        self.assertEqual(canonical(parse(raw, profile=JCS), profile=JCS), expected)
        # The card reader also rejects integral float tokens.
        with self.assertRaises(cards.EffectCardError) as caught:
            cards.parse_strict_jcs(b'{"n":-0.0}')
        self.assertEqual(caught.exception.code, "E_CARD_SCHEMA_VIOLATION")

    def test_nonfinite_inputs_and_overflow(self):
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e999"):
            with self.subTest(token=token):
                self.assertRefused("E_JCS_NONFINITE", canonical, {"x": [float(token)]})
                raw = b'{"x":[' + token + b"]}"
                self.assertRefused("E_JCS_NONFINITE", parse, raw)

    def test_duplicate_names_after_unescaping(self):
        for raw in (
            b'{"k":1,"k":1}',
            br'{"items":[{"a":1,"\u0061":2}]}',
            b'{"\xf0\x9f\x98\x80":1,"\\ud83d\\ude00":2}',
        ):
            with self.subTest(raw=raw):
                self.assertRefused("E_JCS_DUP_KEY", parse, raw)
                with self.assertRaises(cards.EffectCardError) as caught:
                    cards.parse_strict_jcs(raw)
                self.assertEqual(caught.exception.code, "E_CARD_DUP_KEY")
        # Equality is per object and does not normalize Unicode.
        raw = br'{"a":[{"a":1}],"\u00e9":2,"e\u0301":3}'
        self.assertEqual(parse(raw, profile=JCS), {"a": [{"a": 1}], "\u00e9": 2, "e\u0301": 3})

    def test_depth_counts_edges_to_the_leaf(self):
        for kind in ("array", "object", "mixed"):
            with self.subTest(kind=kind):
                doc, raw = 1, b"1"
                for level in range(64):
                    if kind == "array" or (kind == "mixed" and level % 2 == 0):
                        doc, raw = [doc], b"[" + raw + b"]"
                    else:
                        doc, raw = {"k": doc}, b'{"k":' + raw + b"}"
                self.assertEqual(canonical(doc, profile=JCS), raw)
                self.assertEqual(parse(raw, profile=JCS), doc)
                self.assertEqual(cards.jcs_bytes(doc), raw)
                if kind != "array":
                    self.assertEqual(cards.parse_strict_jcs(raw), doc)
                over, wire = {"k": doc}, b'{"k":' + raw + b"}"
                self.assertRefused("E_JCS_DEPTH", canonical, over)
                self.assertRefused("E_JCS_DEPTH", parse, wire)
                for fn, value in ((cards.jcs_bytes, over), (cards.parse_strict_jcs, wire)):
                    with self.assertRaises(cards.EffectCardError) as caught:
                        fn(value)
                    self.assertEqual(caught.exception.code, "E_CARD_SCHEMA_VIOLATION")

    def test_extreme_nesting_and_cycles_are_typed_refusals(self):
        self.assertRefused("E_JCS_DEPTH", parse, b"[" * 2048 + b"0" + b"]" * 2048)
        loop = []
        loop.append(loop)
        self.assertRefused("E_JCS_DEPTH", canonical, loop)
        leaf = {"a": 1}
        self.assertEqual(canonical([leaf, leaf], profile=JCS), b'[{"a":1},{"a":1}]')

    def test_parser_honors_smaller_limits_and_clamps_larger_ones(self):
        reader = dispatch.impl("jcs_parse_strict")
        error = dispatch.NativeDispatchError
        if dispatch.native_available():
            from csl_recursion_native import NativeContractError
            error = NativeContractError
        for requested, limit in ((0, 0), (3, 3), (100, 64)):
            with self.subTest(requested=requested):
                raw = b"[" * limit + b"0" + b"]" * limit
                self.assertEqual(reader(raw, profile=JCS, max_depth=requested), json.loads(raw))
                with self.assertRaises(error) as caught:
                    reader(b"[" + raw + b"]", profile=JCS, max_depth=requested)
                self.assertEqual(caught.exception.code, "E_JCS_DEPTH")

    def test_size_counts_utf8_octets_including_quotes(self):
        text = "\U0001f600" * ((MAX_BYTES - 2) // 4) + "ab"
        raw = b'"' + text.encode("utf-8") + b'"'
        self.assertEqual(len(raw), MAX_BYTES)
        self.assertEqual(canonical(text, profile=JCS), raw)
        self.assertEqual(parse(raw, profile=JCS), text)
        self.assertRefused("E_JCS_SIZE", canonical, text + "c")
        self.assertRefused("E_JCS_SIZE", parse, raw + b" ")

    def test_maximum_flat_array_in_the_wire_budget(self):
        # Root plus 131071 single-digit children takes 262143 bytes.
        values = [0] * 131_071
        raw = b"[0" + b",0" * 131_070 + b"]"
        self.assertEqual(canonical(values, profile=JCS), raw)
        self.assertEqual(parse(raw, profile=JCS), values)
        values.append(0)
        self.assertRefused("E_JCS_SIZE", canonical, values)
        self.assertRefused("E_JCS_SIZE", parse, raw[:-1] + b",0]")

    def test_last_node_is_validated_even_after_output_saturates(self):
        # The root consumes one unit. A fault at exactly N must still be seen.
        values = [0] * (MAX_NODES - 2) + [float("inf")]
        self.assertRefused("E_JCS_NONFINITE", canonical, values)

    @unittest.skipUnless(importlib.util.find_spec("csl_recursion_native") is not None
                         or os.environ.get("RECURSION_REQUIRE_NATIVE") == "1",
                         "independent node counter requires the native writer")
    def test_native_node_budget_independent_of_output_size(self):
        import csl_recursion_native as native

        # Both inputs exceed the byte cap. At N traversal completes and only
        # output is refused. At N+1 the writer must stop before visiting Inf.
        values = [0] * (MAX_NODES - 1)
        for last, reason, detail in (
            (0, "E_JCS_SIZE", "output"),
            (float("inf"), "E_JCS_NONFINITE", "float"),
        ):
            values[-1] = last
            with self.assertRaises(native.NativeContractError) as caught:
                native.jcs_canonicalize(values, profile=JCS)
            self.assertEqual((caught.exception.code, caught.exception.detail), (reason, detail))
        values.insert(0, 0)
        for last in (0, float("inf")):
            values[-1] = last
            with self.assertRaises(native.NativeContractError) as caught:
                native.jcs_canonicalize(values, profile=JCS)
            self.assertEqual(caught.exception.code, "E_JCS_SIZE")
            self.assertEqual(caught.exception.detail, "node budget")


def replay_key(identity):
    # The three inputs use only printable ASCII and require no JSON escapes.
    raw = json.dumps(identity, separators=(",", ":")).encode("ascii")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def run_workers(count, operation):
    """Surface worker exceptions and bound the whole group by one deadline."""
    results = [None] * count

    def worker(i):
        try:
            results[i] = operation(i)
        except BaseException as exc:
            results[i] = exc

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(count)]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + 6
    for thread in threads:
        thread.join(max(0, deadline - time.monotonic()))
    if any(thread.is_alive() for thread in threads):
        raise AssertionError("replay workers stalled")
    for outcome in results:
        if isinstance(outcome, BaseException):
            raise outcome
    return results


class ReplayContracts(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "replay.json"
        self.gate = cards.ApprovalReplayGate(self.path)
        subdir = self.root / "sub"
        subdir.mkdir()
        self.alias = subdir / ".." / self.path.name

    def assertLedger(self, *identities):
        entries = {replay_key(item): True for item in identities}
        self.assertEqual(len(entries), len(identities))
        state = json.loads(self.path.read_bytes())
        self.assertEqual(state, {"consumed": entries})
        for flag in state["consumed"].values():
            self.assertIs(flag, True)

    def assertReplay(self, gate, identity):
        prior = self.path.read_bytes()
        before, after = Mock(), Mock()
        with self.assertRaises(cards.EffectCardError) as caught:
            gate.consume(*identity, before_commit=before, after_commit=after)
        self.assertEqual(caught.exception.code, REPLAY)
        before.assert_not_called()
        after.assert_not_called()
        self.assertEqual(self.path.read_bytes(), prior)

    def test_identity_includes_card_principal_and_nonce(self):
        identities = (FIRST, SECOND, (CARD, "human:other", FIRST[2]),
                      ("sha256:" + "b2" * 32, PERSON, FIRST[2]))
        for index, identity in enumerate(identities):
            with self.subTest(identity=identity):
                self.assertIsNone(self.gate.consume(*identity))
                self.assertLedger(*identities[:index + 1])
                self.assertReplay(self.gate, identity)
        for identity in identities:
            self.assertReplay(cards.ApprovalReplayGate(self.path), identity)

    def test_signed_approval_binds_generated_nonce_and_survives_gate_restart(self):
        # Use a deterministic signature double so this also runs without the
        # optional signing backend. Verification still checks the signed bytes.
        def sign(message):
            return hashlib.sha512(message).digest()

        def verify_signature(key, signature, message):
            return signature == sign(message).hex()

        agent = dict(principal_kind="agent", principal_id="agent:writer",
                     key_alg="ed25519", pubkey_b64u="A" * 43)
        human = dict(principal_kind="human", principal_id=PERSON,
                     key_alg="ed25519", pubkey_b64u="B" * 42 + "A")
        unsigned = dict(
            schema=cards.CARD_SCHEMA, canon=JCS, card_id="1", issued_at_ms=10, proposer=agent,
            effect=dict(action="file.read", target=dict(kind="file", ref="notes.txt"),
                        params={}, call_digest=CARD, reversible=True),
            gate=dict(kind="filesystem", risk="low"),
            prose=dict(policy="redacted", line_count=0, digest=CARD),
            plan_assumptions=[],
            binding=dict(session_id="1", branch_id="2", epoch_id="3",
                         fork_nonce="aa" * 16, verdict_binding_digest=CARD),
        )
        self.enterContext(patch.object(cards.signing, "verify", verify_signature))
        card = cards.verify(cards.sign_card(unsigned, sign),
                            trusted_proposers={"agent:writer": ("ed25519", agent["pubkey_b64u"])})
        with patch.object(cards, "os", wraps=os) as source:
            source.urandom.side_effect = [bytes.fromhex(FIRST[2]), bytes.fromhex(SECOND[2])]
            approvals = [cards.sign_approval(card, sign, approver=human, issued_at_ms=20)
                         for _ in range(2)]
            self.assertEqual([args.args for args in source.urandom.call_args_list], [(16,), (16,)])
        self.assertEqual([json.loads(raw)["nonce"] for raw in approvals], [FIRST[2], SECOND[2]])

        def submit(raw):
            return cards.verify_approval(
                raw, card, now_ms=21, replay_ledger=cards.ApprovalReplayGate(self.path),
                trusted_approvers={PERSON: ("ed25519", human["pubkey_b64u"])},
            )

        self.assertEqual(submit(approvals[0]).nonce, FIRST[2])
        tampered = dict(json.loads(approvals[0]), nonce=SECOND[2])
        for raw, code in ((cards.jcs_bytes(tampered), "E_CARD_BAD_SIGNATURE"), (approvals[0], REPLAY)):
            with self.assertRaises(cards.EffectCardError) as caught:
                submit(raw)
            self.assertEqual(caught.exception.code, code)
            self.assertLedger((card.card_digest, PERSON, FIRST[2]))
        self.assertEqual(submit(approvals[1]).nonce, SECOND[2])
        self.assertLedger((card.card_digest, PERSON, FIRST[2]), (card.card_digest, PERSON, SECOND[2]))

    def test_restart_reads_disk_and_existing_gate_observes_new_entry(self):
        self.gate.consume(*FIRST)
        self.assertLedger(FIRST)
        child = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from recursion_core.approvals.effect_card import ApprovalReplayGate, EffectCardError
gate = ApprovalReplayGate(Path(sys.argv[2]))
try:
    gate.consume(*sys.argv[3:6])
except EffectCardError as exc:
    print(exc.code)
else:
    raise AssertionError("reused nonce accepted")
gate.consume(*sys.argv[6:9])
"""
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-X", f"utf8={sys.flags.utf8_mode}", "-c", child,
             str(CORE), str(self.path), *FIRST, *SECOND],
            capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), REPLAY.encode("ascii"))
        self.assertLedger(FIRST, SECOND)
        self.assertReplay(self.gate, SECOND)
        self.assertReplay(cards.ApprovalReplayGate(self.path), FIRST)

    def test_corrupt_bytes_and_invalid_entries_never_publish(self):
        self.gate.consume(*FIRST)
        self.assertLedger(FIRST)
        original = self.path.read_bytes()
        key = replay_key(FIRST).encode("ascii")
        entry = b'"' + key + b'":true'
        self.assertIn(entry, original)
        for label, data in (
            ("truncated", original[:-1]),
            ("encoding", b"\xff"),
            ("root type", b"[]"),
            ("map type", b'{"consumed":[]}'),
            ("extra field", original[:-1] + b',"extra":0}'),
            ("duplicate map", original[:-1] + b',"consumed":{}}'),
            ("duplicate key", original.replace(entry, entry + b"," + entry)),
            ("same length bad hex", original.replace(key, key[:-1] + b"g")),
            ("false", original.replace(b"true", b"false")),
            ("integer", original.replace(b"true", b"1")),
            ("nonfinite", original.replace(b"true", b"NaN")),
        ):
            self.assertNotEqual(data, original)
            self.path.write_bytes(data)
            for gate in (self.gate, cards.ApprovalReplayGate(self.path)):
                with self.subTest(label=label, cached=gate is self.gate):
                    before, after = Mock(), Mock()
                    with self.assertRaises(DurableIOError) as caught:
                        gate.consume(*SECOND, before_commit=before, after_commit=after)
                    self.assertEqual(caught.exception.code, "E_DIO_CHAIN_BREAK")
                    before.assert_not_called()
                    after.assert_not_called()
                    self.assertEqual(self.path.read_bytes(), data)
        self.path.write_bytes(original)
        self.assertReplay(self.gate, FIRST)
        self.gate.consume(*SECOND)
        self.assertLedger(FIRST, SECOND)

    def test_callbacks_straddle_publication_and_only_precommit_can_abort(self):
        def abort():
            raise RuntimeError("callback stopped")

        with self.assertRaisesRegex(RuntimeError, "callback stopped"):
            self.gate.consume(*FIRST, before_commit=abort)
        self.assertFalse(self.path.exists())

        def observe():
            self.assertLedger(FIRST)
            abort()

        with self.assertRaisesRegex(RuntimeError, "callback stopped"):
            self.gate.consume(*FIRST, after_commit=observe)
        self.assertReplay(cards.ApprovalReplayGate(self.path), FIRST)

    def test_failed_publication_neither_spends_nonce_nor_runs_after_commit(self):
        self.gate.consume(*FIRST)
        before = self.path.read_bytes()
        after = Mock()
        with patch.object(cards, "publish_ledger", side_effect=OSError("write failed")):
            with self.assertRaisesRegex(OSError, "write failed"):
                self.gate.consume(*SECOND, after_commit=after)
        after.assert_not_called()
        self.assertEqual(self.path.read_bytes(), before)
        self.assertReplay(self.gate, FIRST)
        self.gate.consume(*SECOND)
        self.assertLedger(FIRST, SECOND)

    def test_path_aliases_share_lock_and_history_but_other_ledgers_do_not(self):
        alias = cards.ApprovalReplayGate(self.alias)
        other = cards.ApprovalReplayGate(self.root / "other.json")
        self.assertIs(alias._lock, self.gate._lock)
        self.assertIsNot(other._lock, self.gate._lock)
        self.gate.consume(*FIRST)
        self.assertReplay(alias, FIRST)
        alias.consume(*SECOND)
        self.assertReplay(self.gate, SECOND)
        other.consume(*FIRST)
        self.assertEqual(json.loads(other._path.read_bytes()), {"consumed": {replay_key(FIRST): True}})
        self.assertLedger(FIRST, SECOND)

    @unittest.skipUnless(os.name == "posix", "requires unprivileged symbolic links")
    def test_writing_through_a_symlink_preserves_the_alias_and_target_history(self):
        self.gate.consume(*FIRST)
        link = self.root / "alias.json"
        link.symlink_to(self.path.name)
        alias = cards.ApprovalReplayGate(link)
        self.assertIs(alias._lock, self.gate._lock)
        self.assertReplay(alias, FIRST)
        alias.consume(*SECOND)
        self.assertTrue(link.is_symlink())
        self.assertLedger(FIRST, SECOND)
        self.assertReplay(self.gate, SECOND)

    def test_replay_and_fatigue_must_use_distinct_canonical_paths(self):
        def acquire(_):
            gov = cards.FatigueGovernor(self.alias)
            with cards._lock_ledgers((self.path, self.gate._latch, False),
                                     (self.alias, gov._latch, False)):
                self.fail("acquired the same ledger twice")

        # A regression could try to acquire a non-reentrant lock twice.
        with self.assertRaises(cards.EffectCardError) as caught:
            run_workers(1, acquire)
        self.assertEqual(caught.exception.code, REPLAY)
        self.assertEqual(caught.exception.detail, "separate replay ledger required")
        self.assertFalse(self.path.exists())

    def test_sixteen_simultaneous_consumers_have_one_durable_winner(self):
        self.assertSingleWinner([self.gate] * 16)

    def test_sixteen_independent_gates_racing_through_path_aliases(self):
        gates = [cards.ApprovalReplayGate(self.alias if i % 2 else self.path) for i in range(16)]
        self.assertSingleWinner(gates)

    def assertSingleWinner(self, gates):
        count = len(gates)
        start = threading.Barrier(count, timeout=5)
        commits = [0] * count

        def race(i):
            def committed():
                commits[i] += 1
                return "accepted"

            start.wait()
            try:
                return gates[i].consume(*FIRST, after_commit=committed)
            except cards.EffectCardError as exc:
                return exc.code

        results = run_workers(count, race)
        self.assertCountEqual(results, ["accepted"] + [REPLAY] * 15)
        self.assertEqual(commits, [int(outcome == "accepted") for outcome in results])
        self.assertLedger(FIRST)
        self.assertReplay(cards.ApprovalReplayGate(self.path), FIRST)
        self.gate.consume(*SECOND)
        self.assertLedger(FIRST, SECOND)


if __name__ == "__main__":
    unittest.main()
