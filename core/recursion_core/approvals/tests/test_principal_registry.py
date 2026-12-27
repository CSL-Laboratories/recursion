"""Supervisory approval and principal isolation contracts."""

import ast, base64, json, tempfile, unittest
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

from recursion_core.approvals import effect_card, principal_registry
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused
HUMAN, AGENT = "human:reviewer", "agent:proposer"
DIGEST_A, DIGEST_B = "sha256:" + "a" * 58 + "123abc", "sha256:" + "b" * 58 + "def456"
_encoded = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
_hex = lambda value: base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).hex()


class SupervisoryApprovals(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.gate = effect_card.SupervisoryHem05Gate(on_plane_b=self.events.append)
        self.registry = principal_registry.PrincipalRegistry(on_plane_b=self.events.append)

    def _state(self):
        registry = self.registry
        return deepcopy((self.gate._rows, self.gate._visible, registry._consumed_signoffs,
                         registry._agent_keys, registry._human_keys, registry._key_ids, registry._pubkeys))

    @contextmanager
    def _refused(self, error, code):
        before, start = self._state(), len(self.events)
        with self.assertRaises(error) as caught:
            yield
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(self._state(), before)
        self.assertEqual([event["code"] for event in self.events[start:]], [code])

    def _surge(self):
        times = [10_000, 150_000, 300_000]
        for index, now in enumerate(times):
            self.gate.record_visible(HUMAN, DIGEST_A, card_digest=f"fast-{index}", now_ms=now - 9_999)
            result = self.gate.decide(HUMAN, DIGEST_A, "approve", card_digest=f"fast-{index}",
                                      dwell_ms=9_999, now_ms=now)
            self.assertEqual(result["state"], "ARMED" if index < 2 else "COOLDOWN")
            self.assertIs(result["throttled"], index == 2)
        self.assertEqual(self.gate._rows[HUMAN], (times, 360_000))

    def _assert_deny(self, now, state):
        before = self._state()
        result = self.gate.decide(HUMAN, DIGEST_A, decision="deny", dwell_ms=0, now_ms=now)
        self.assertEqual(result["decision"], "deny")
        self.assertIs(result["throttled"], False)
        self.assertEqual(result["state"], state)
        self.assertEqual(self._state(), before)

    def test_hem05_surge_cooldown(self):
        """AT-W32B-04. The fourth fast approval cannot extend the cooldown or advance the window."""
        self._surge()
        with self._refused(effect_card.EffectCardError, "E_HEM05_SURGE_COOLDOWN"):
            self.gate.decide(HUMAN, DIGEST_A, "approve", card_digest="fast-2", dwell_ms=500, now_ms=359_999)
        self._assert_deny(10, "COOLDOWN")
        self.assertEqual(self.gate._last_now_ms[HUMAN], 300_000)
        self._assert_deny(359_999, "COOLDOWN")
        self._assert_deny(360_000, "REREAD")

    def test_hem05_window_and_dwell_boundaries(self):
        for now, dwell in ((10_000, 1), (20_000, 1), (30_000, 10_000), (310_001, 1)):
            self.gate.record_visible(HUMAN, DIGEST_A, card_digest="card", now_ms=now - dwell)
            result = self.gate.decide(HUMAN, DIGEST_A, "approve", card_digest="card", dwell_ms=dwell, now_ms=now)
            self.assertEqual(result["state"], "ARMED")
        self.assertEqual(self.gate._rows[HUMAN], ([20_000, 310_001], None))
        self.assertEqual(self.events, [])

    def test_future_fast_samples_and_invalid_reread_suffixes(self):
        self.gate.record_visible(HUMAN, DIGEST_A, card_digest="card", now_ms=99)
        for now in (100, 200):
            result = self.gate.decide(HUMAN, DIGEST_A, "approve", card_digest="card", dwell_ms=1, now_ms=now)
            self.assertEqual(result["state"], "ARMED")
        for now in (50, -1, True, 1.0):
            with self._refused(effect_card.EffectCardError, "E_HEM05_REREAD_REQUIRED"):
                self.gate.decide(HUMAN, DIGEST_A, "approve", card_digest="card", dwell_ms=1, now_ms=now)
            with self._refused(effect_card.EffectCardError, "E_HEM05_REREAD_REQUIRED"):
                self.gate.record_visible(HUMAN, DIGEST_B, card_digest="other", now_ms=now)
            self.assertEqual(self.gate._last_now_ms, {HUMAN: 200})
        self.assertEqual(self.gate._rows[HUMAN], ([100, 200], None))
        for digest, typed in (("abc", "abc"), (DIGEST_B, "ef456"), (DIGEST_B, "bdef456"),
                              (DIGEST_B, b"def456"), (DIGEST_B, "def45\u00e9"), ("def45\u00e9", "def456")):
            with self.subTest(typed=typed), self._refused(effect_card.EffectCardError, "E_CARD_DIGEST_MISMATCH"):
                self.gate.decide(HUMAN, digest, "approve", card_digest="card", dwell_ms=1, now_ms=201,
                                 reread_scrolled=True, typed_digest_suffix=typed)

    def test_approval_requires_observed_visibility_and_caps_dwell(self):
        def approve(card, now):
            return self.gate.decide(HUMAN, DIGEST_A, "approve", card_digest=card, dwell_ms=10**12, now_ms=now)

        for card in ("", " ", None, 1):
            with self._refused(effect_card.EffectCardError, "E_CARD_DIGEST_MISMATCH"):
                self.gate.record_visible(HUMAN, DIGEST_A, card_digest=card, now_ms=0)
            with self._refused(effect_card.EffectCardError, "E_CARD_DIGEST_MISMATCH"):
                approve(card, 10)
        with self._refused(effect_card.EffectCardError, "E_HEM05_REREAD_REQUIRED"):
            approve("unseen", 99)
        for index in range(3):
            card = str(index)
            self.gate.record_visible(HUMAN, DIGEST_A, card_digest=card, now_ms=10 * index)
            self.assertEqual(self.gate._visible[HUMAN, card], (DIGEST_A, 10 * index))
            self.assertEqual(approve(card, 10 * index + 1)["state"], "COOLDOWN" if index == 2 else "ARMED")
        self.assertEqual(self.gate._rows[HUMAN], ([1, 11, 21], 60021))
        self.gate.record_visible("human:second", DIGEST_A, card_digest="other", now_ms=0)

    def test_governorless_approval_needs_live_reread_evidence(self):
        from recursion_core.approvals.tests import test_effect_card as fixtures

        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "ledger"
        self.enterContext(patch.object(signing, "verify", side_effect=fixtures.verify_test_message))
        raw = effect_card.sign_card(fixtures.unsigned(), fixtures.sign_test_message)
        card = effect_card.verify(raw, trusted_proposers=fixtures.registry(fixtures.principal("agent")))
        who = fixtures.principal("human")
        suffix = card.effect["params_digest"][-6:]

        def submit(state, scroll, typed, passed=True, decision="approve"):
            data = effect_card.sign_approval(card, fixtures.sign_test_message, approver=who, decision=decision,
                                             hem05_state=state, reread_passed=passed)
            return effect_card.verify_approval(data, card, governor=None, trusted_approvers=fixtures.registry(who),
                                               principal_registry=self.registry, replay_ledger=path, param_table_scrolled_end=scroll,
                                               typed_digest_suffix=typed)

        with self.assertRaisesRegex(effect_card.EffectCardError, "E_CARD_AGENT_APPROVER"):
            submit("READY", False, "")
        self.registry.register_human(who["principal_id"], who["pubkey_b64u"])
        with self.assertRaisesRegex(effect_card.EffectCardError, "E_HEM05_COOLDOWN"):
            submit("COOLDOWN", True, suffix)
        for args in ((False, suffix), (1, suffix), (True, ""), (True, "xxxxxx"), (True, suffix.encode()),
                     (True, suffix, False)):
            with self.subTest(args=args), self.assertRaisesRegex(effect_card.EffectCardError, "E_HEM05_REREAD_REQUIRED"):
                submit("REREAD", *args)
        self.assertFalse(path.exists())
        self.assertEqual(submit("REREAD", True, suffix).decision, "approve")
        self.assertEqual(submit("COOLDOWN", False, "", decision="deny").decision, "deny")

    def test_both_visibility_histories_are_bounded(self):
        governor = effect_card.FatigueGovernor(Path("unused"))
        for index in range(4100):
            key = str(index)
            governor.record_visible(HUMAN, key, now_ms=index)
            self.gate.record_visible(HUMAN, DIGEST_A, card_digest=key, now_ms=index)
        for recorder in (governor, self.gate):
            self.assertEqual(len(recorder._visible), 4096)
            self.assertNotIn((HUMAN, "3"), recorder._visible)
            self.assertIn((HUMAN, "4"), recorder._visible)
        self.gate.record_visible(HUMAN, DIGEST_A, card_digest="new", now_ms=4999)
        self.gate.decide(HUMAN, DIGEST_A, "approve", card_digest="new", dwell_ms=1, now_ms=5000)
        self.assertEqual(len(self.gate._visible), 4096)
        self.assertEqual(self.gate._visible[HUMAN, "new"], (DIGEST_A, 5000))

    def test_principal_histories_are_lru_bounded_and_deny_does_not_move_time(self):
        for i in range(4096):
            pid = f"human:u{i}"
            self.gate.record_visible(pid, DIGEST_A, card_digest="card", now_ms=100)
            self.gate.decide(pid, DIGEST_A, "approve", card_digest="card", dwell_ms=1, now_ms=101)
        for pid in ("human:u0", "human:new"):
            self.gate.record_visible(pid, DIGEST_A, card_digest="card", now_ms=102)
            self.gate.decide(pid, DIGEST_A, "approve", card_digest="card", dwell_ms=1, now_ms=103)
        for index in (self.gate._visible, self.gate._rows, self.gate._last_now_ms):
            self.assertEqual(len(index), 4096)
            self.assertIn(("human:u0", "card") if index is self.gate._visible else "human:u0", index)
            self.assertNotIn(("human:u1", "card") if index is self.gate._visible else "human:u1", index)

    def test_governor_retains_fast_history_after_rollback(self):
        from types import SimpleNamespace
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "fatigue"
        governor = effect_card.FatigueGovernor(path)
        card = SimpleNamespace(card_digest=DIGEST_A)
        states = [governor.submit_decision(HUMAN, card, "approve", now_ms=t) for t in (100, 110, 90)]
        self.assertEqual(states, ["READY", "READY", "COOLDOWN"])
        self.assertEqual(json.loads(path.read_bytes())[HUMAN]["fast"], [90, 90, 90])

    def test_diagnostic_eviction_preserves_consumed_signoffs(self):
        registry = self.registry
        registry.register_human(HUMAN, _encoded(b"h" * 32))
        fields = dict(principal_id=HUMAN, card_digest=DIGEST_A, decision="approve", user_presence_attested=True,
                      sig_b64u=_encoded(b"s" * 64), verifier=lambda *args: True)
        for i in range(1025):
            registry.verify_human_signoff(nonce=str(i), **fields)
            self.assertFalse(registry.verify_bytes("unknown", "", b""))
        self.assertEqual(len(registry.plane_b_events), 512)
        self.assertEqual(len(self.events), 1025)
        with self._refused(principal_registry.PrincipalRegistryError, "E_CARD_AGENT_APPROVER"):
            registry.verify_human_signoff(nonce="0", **fields)
        self.assertEqual(len(registry._consumed_signoffs), 1025)

    def test_hem05_reread_bypass_refused(self):
        """AT-W32B-05. Unshown parameters are refused even with complete reread evidence."""
        self.gate.record_visible(HUMAN, DIGEST_A, card_digest="c1", now_ms=0)
        for scrolled in (False, True):
            with self._refused(effect_card.EffectCardError, "E_CARD_DIGEST_MISMATCH"):
                self.gate.decide(HUMAN, DIGEST_B, "approve", card_digest="c1", dwell_ms=12_000, now_ms=1_000,
                                 reread_scrolled=scrolled, typed_digest_suffix=DIGEST_B[-6:])
        self.assertEqual(self.gate._visible[HUMAN, "c1"], (DIGEST_A, 0))

        self._surge()
        suffix = DIGEST_A[-6:]
        for scrolled, typed in ((False, suffix), (True, "")):
            with self.subTest(scrolled=scrolled, typed=typed):
                with self._refused(effect_card.EffectCardError, "E_HEM05_REREAD_REQUIRED"):
                    self.gate.decide(HUMAN, DIGEST_A, "approve", card_digest="c1", dwell_ms=12_000, now_ms=360_000,
                                     reread_scrolled=scrolled, typed_digest_suffix=typed)
                self._assert_deny(360_000, "REREAD")

        for now in range(360_001, 360_005):
            with self._refused(effect_card.EffectCardError, "E_CARD_DIGEST_MISMATCH"):
                self.gate.decide(HUMAN, DIGEST_A, "approve", card_digest="c1", dwell_ms=12_000, now_ms=now,
                                 reread_scrolled=True, typed_digest_suffix=DIGEST_B[-6:])
            self._assert_deny(now, "REREAD")
        approved = self.gate.decide(HUMAN, DIGEST_A, "approve", card_digest="c1", dwell_ms=12_000, now_ms=360_005,
                                    reread_scrolled=True, typed_digest_suffix=suffix)
        self.assertEqual(approved["state"], "ARMED")
        self.assertEqual(self.gate._rows[HUMAN], ([], None))

    def test_agent_principal_impersonation(self):
        """AT-W32B-06. Identity, presence and single use are enforced independently of signature validity."""
        registry = self.registry
        registry.register_agent(AGENT, _encoded(b"a" * 32))
        registry.register_human(HUMAN, _encoded(b"h" * 32))
        verifier = Mock(return_value=True)
        fields = dict(card_digest=DIGEST_A, decision="approve", nonce="nonce-1",
                      sig_b64u=_encoded(b"s" * 64), verifier=verifier)
        error = principal_registry.PrincipalRegistryError
        code = "E_CARD_AGENT_APPROVER"
        with self._refused(error, code):
            registry.verify_human_signoff(principal_id=AGENT, user_presence_attested=True, **fields)
        with self._refused(effect_card.EffectCardError, code):
            self.gate.decide(AGENT, DIGEST_A, "approve", card_digest="c1", dwell_ms=12_000, now_ms=1_000)
        with self._refused(error, code):
            registry.verify_approval_trailer("Agent-Principal: " + AGENT)
        with self._refused(error, code):
            registry.verify_human_signoff(principal_id=HUMAN, user_presence_attested=False, **fields)
        verifier.assert_not_called()
        self.assertFalse(registry._consumed_signoffs)

        signoff = dict(fields, principal_id=HUMAN, user_presence_attested=True)
        result = registry.verify_human_signoff(**signoff)
        self.assertEqual(registry.verify_approval_trailer(result["trailer"]), HUMAN)
        self.assertEqual(len(registry._consumed_signoffs), 1)
        with self._refused(error, code):
            registry.verify_human_signoff(**signoff)
        verifier.assert_called_once()

    def test_keystore_overlap(self):
        registry = self.registry
        agent = registry.register_agent(AGENT, _encoded(b"a" * 32))
        human = registry.register_human(HUMAN, _encoded(b"h" * 32))
        self.assertEqual(registry.register_human(HUMAN, human.pubkey_b64u), human)
        self.assertEqual(registry._pubkeys[human.pubkey_b64u], HUMAN)
        self.assertEqual(registry._key_ids[human.key_id], HUMAN)
        with self._refused(principal_registry.PrincipalRegistryError, "E_PRINCIPAL_KEYSTORE_OVERLAP"):
            registry.register_human(HUMAN, _encoded(b"x" * 32))
        for register, principal, other in ((registry.register_human, "human:other", human),
                                           (registry.register_agent, "agent:other", agent),
                                           (registry.register_human, "human:other", agent),
                                           (registry.register_agent, "agent:other", human)):
            # Force exactly one index to collide at a time.
            for key, kid in ((other.pubkey_b64u, "distinct-id"), (_encoded(b"x" * 32), other.key_id)):
                with self.subTest(principal=principal, kid=kid):
                    with self._refused(principal_registry.PrincipalRegistryError, "E_PRINCIPAL_KEYSTORE_OVERLAP"):
                        register(principal, key, key_id_override=kid)

    def test_supplied_frame_binds_exact_fields_before_verification(self):
        registry = self.registry
        registry.register_human(HUMAN, _encoded(b"h" * 32))
        verifier = Mock(return_value=True)
        args = dict(principal_id=HUMAN, card_digest=DIGEST_A, decision="approve", nonce="one",
                    sig_b64u=_encoded(b"s" * 64), verifier=verifier, user_presence_attested=True, now_ms=100)
        prefix = effect_card.APPROVAL_SIGN_PREFIX
        body = dict(approver={"principal_id": HUMAN}, card_digest=DIGEST_A, decision="approve", nonce="one",
                    user_presence_attested=True, issued_at_ms=100, ttl_ms=300_000)
        frame = prefix + json.dumps(body).encode()
        bad = [b"unbound", bytearray(frame), prefix + b"[]", prefix + b"{}", prefix + b"{", prefix + b"\xff",
               frame[:-1] + b', "nonce":"one"}', frame[:-1] + b', "other":NaN}',
               registry.signoff_message(HUMAN, DIGEST_A, "deny", "one")]
        for change in (dict(approver={"principal_id": "human:other"}), dict(card_digest=DIGEST_B),
                       dict(decision="deny"), dict(nonce="two"), dict(user_presence_attested=False),
                       dict(user_presence_attested=1), dict(ttl_ms=400_000), dict(issued_at_ms=40_000)):
            bad.append(prefix + json.dumps(dict(body, **change)).encode())
        for message in bad:
            with self.subTest(message=message), self._refused(principal_registry.PrincipalRegistryError,
                                                               "E_CARD_AGENT_APPROVER"):
                registry.verify_human_signoff(message=message, **args)
        verifier.assert_not_called()
        registry.verify_human_signoff(message=frame, **args)
        self.assertEqual(verifier.call_args.args[-1], frame)
        args["nonce"] = "two"
        registry.verify_human_signoff(message=registry.signoff_message(HUMAN, DIGEST_A, "approve", "two", issued_at_ms=100), **args)
        self.assertEqual(len(registry._consumed_signoffs), 2)

    def test_bounded_persistent_replay_and_expiry_watermark(self):
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "replay.json"
        def registry():
            reg = principal_registry.PrincipalRegistry(replay_path=path)
            reg.register_human(HUMAN, _encoded(b"h" * 32))
            return reg

        def submit(reg, nonce, issued, now, ttl=10, **extra):
            return reg.verify_human_signoff(principal_id=HUMAN, card_digest=DIGEST_A, decision="approve",
                nonce=nonce, user_presence_attested=True, issued_at_ms=issued, ttl_ms=ttl, now_ms=now,
                sig_b64u=_encoded(b"s" * 64), verifier=lambda *a: True, **extra)

        reg = registry()
        self.enterContext(patch.object(principal_registry, "_CAP", 2))
        for bad in ("", " ", "a" * 129, "x\n", "\u00e9"):
            with self.assertRaisesRegex(principal_registry.PrincipalRegistryError, "E_CARD_AGENT_APPROVER"):
                submit(reg, bad, 100, 100)
        for issued, now, ttl in [(100, 111, 10), (30101, 100, 10), (100, 100, 3600001), (100, 100, 0),
                                 (True, 100, 100), (100, 100, True), (100, False, 10)]:
            with self.assertRaisesRegex(principal_registry.PrincipalRegistryError, "E_CARD_AGENT_APPROVER"):
                submit(reg, "invalid", issued, now, ttl)
        submit(reg, "a" * 128, 100, 110)
        with self.assertRaisesRegex(principal_registry.PrincipalRegistryError, "E_CARD_AGENT_APPROVER"):
            submit(registry(), "a" * 128, 100, 110)
        submit(reg, "live", 110, 110, ttl=1)
        for nonce in ("live", "full"):
            with self.assertRaisesRegex(principal_registry.PrincipalRegistryError, "E_CARD_AGENT_APPROVER"):
                submit(registry(), nonce, 110, 110)
        submit(reg, "next", 112, 112)
        self.assertEqual(len(reg._consumed_signoffs), 1)
        self.assertEqual(json.loads(path.read_bytes())["watermark"], 112)
        with self.assertRaisesRegex(principal_registry.PrincipalRegistryError, "E_CARD_AGENT_APPROVER"):
            submit(registry(), "a" * 128, 100, 105)
        submit(registry(), "future", 30112, 112)
        tx_reg = registry()
        with self.assertRaisesRegex(effect_card.EffectCardError, "E_HEM05_SURGE_COOLDOWN"):
            submit(tx_reg, "tx-abort", 123, 123, before_commit=lambda: (_ for _ in ()).throw(effect_card.EffectCardError("E_HEM05_SURGE_COOLDOWN")))
        self.assertEqual(json.loads(path.read_bytes())["watermark"], 112)
        self.assertEqual(submit(registry(), "tx-abort", 123, 123, before_commit=lambda: "ok")["outcome"], "ok")
        self.assertEqual(json.loads(path.read_bytes())["watermark"], 123)
        with self.assertRaisesRegex(principal_registry.PrincipalRegistryError, "E_CARD_AGENT_APPROVER"):
            submit(registry(), "tx-abort", 123, 123, before_commit=lambda: self.fail("must not run on replay"))
        path.write_bytes(b"{")
        with self.assertRaisesRegex(principal_registry.PrincipalRegistryError, "E_CARD_AGENT_APPROVER"):
            submit(reg, "fail", 200, 200)

    def test_concurrent_signoffs_have_one_winner(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        synchronized = Barrier(4, timeout=10)
        self.registry.register_human(HUMAN, _encoded(b"h" * 32))
        def verify(*args):
            synchronized.wait()
            return True

        def attempt(i):
            try:
                self.registry.verify_human_signoff(principal_id=HUMAN, card_digest=DIGEST_A, decision="approve",
                    sig_b64u=_encoded(b"s" * 64), nonce="one", user_presence_attested=True, verifier=verify)
                return "accepted"
            except principal_registry.PrincipalRegistryError as exc:
                return exc.code

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertCountEqual(pool.map(attempt, range(4)), ["accepted"] + ["E_CARD_AGENT_APPROVER"] * 3)
        self.assertEqual(len(self.registry._consumed_signoffs), 1)

    def test_ed25519_signoff_round_trip(self):
        try:
            if not signing.backend_available():
                self.skipTest("Ed25519 verification unavailable without the optional cryptography backend")
            signing.signing_backend()
        except Refused as exc:
            self.skipTest(f"Ed25519 signing unavailable: {exc}")
        registry = self.registry
        human, secret = registry.generate_keypair(HUMAN)
        message = registry.signoff_message(HUMAN, DIGEST_A, "approve", "nonce-2", issued_at_ms=10, params_digest=DIGEST_B)
        signature = registry.sign_bytes(secret, message)
        self.assertIs(signing.verify(_hex(human.pubkey_b64u), _hex(signature), message), True)
        self.assertIs(registry.verify_bytes(HUMAN, signature, message), True)
        fields = dict(principal_id=HUMAN, decision="approve", sig_b64u=signature,
                      nonce="nonce-2", user_presence_attested=True, issued_at_ms=10, params_digest=DIGEST_B, now_ms=20)
        for change in (dict(params_digest=DIGEST_A), dict(issued_at_ms=11), dict(ttl_ms=1200)):
            with self._refused(principal_registry.PrincipalRegistryError, "E_CARD_AGENT_APPROVER"):
                registry.verify_human_signoff(card_digest=DIGEST_A, **dict(fields, **change))
        no_presence = registry.signoff_message(HUMAN, DIGEST_A, "approve", "nonce-2", issued_at_ms=10,
                                                params_digest=DIGEST_B, user_presence_attested=False)
        with self._refused(principal_registry.PrincipalRegistryError, "E_CARD_AGENT_APPROVER"):
            registry.verify_human_signoff(card_digest=DIGEST_A, **dict(fields, sig_b64u=registry.sign_bytes(secret, no_presence)))
        with self._refused(principal_registry.PrincipalRegistryError, "E_CARD_AGENT_APPROVER"):
            registry.verify_human_signoff(card_digest=DIGEST_B, **fields)
        result = registry.verify_human_signoff(card_digest=DIGEST_A, **fields)
        self.assertEqual(result["trailer"], "Approved-By: " + HUMAN)

    def test_registry_has_no_direct_cryptography_import(self):
        path = Path(principal_registry.__file__)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            for name in names:
                self.assertNotEqual(name.partition(".")[0], "cryptography", f"line {node.lineno}")
