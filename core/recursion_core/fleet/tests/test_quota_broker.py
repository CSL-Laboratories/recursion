"""Credential policy, capacity, idle accounting and single-flight cache writes."""

import ast
import base64
import hashlib
import json
import os
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from recursion_core.fleet import quota_broker as quota
from recursion_core.fleet.tests.test_taint_airlock import signed_override
from recursion_core.fleet.tests.test_wire_admission import PACKAGE, sources
from recursion_core.routes import prompt_cache_plan

PERSONAL = quota.PolicyLock.PERSONAL_BYO
ENTERPRISE = quota.PolicyLock.ENTERPRISE_COMMERCIAL
CONSUMER = quota.CredKind.CONSUMER_CLI
COMMERCIAL = (quota.CredKind.COMMERCIAL_API, quota.CredKind.VERTEX_ZDR, quota.CredKind.BEDROCK)


class QuotaTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.broker = quota.QuotaBroker(PERSONAL, clock=lambda: self.now)
        self.broker.register_credential("first", CONSUMER)

    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(quota.QuotaBrokerError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_multi_account_rotation_refused(self):
        broker = self.broker
        self.assertEqual(broker.policy, PERSONAL)
        broker.register_credential("first", CONSUMER)
        self.refused(quota.E_QUOTA_MULTI_CONSUMER, broker.register_credential, "second", CONSUMER)
        self.refused(quota.E_QUOTA_ACCOUNT_ROTATION, broker.register_credential, "first", COMMERCIAL[0])
        for kind in COMMERCIAL:
            broker.register_credential(kind.value, kind)
        for switch in (broker.rotate_account, broker.failover_credential):
            for dest in ("second", "missing", "first"):
                self.refused(quota.E_QUOTA_ACCOUNT_ROTATION, switch, "first", dest)
            for kind in COMMERCIAL:
                self.assertEqual(switch("first", kind.value), kind.value)
                self.refused(quota.E_QUOTA_ACCOUNT_ROTATION, switch, kind.value, "first")
        self.assertEqual(broker.cwnd_sum(), 4)

    def test_policy_persists_and_change_requires_both_authorities(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "policy.json"
        broker = quota.QuotaBroker(state_path=path)
        initial = {"policy": PERSONAL.value, "pid": os.getpid()}
        self.assertEqual(json.loads(path.read_bytes()), initial)
        self.assertEqual(broker.policy, PERSONAL)
        params = {"from_policy": PERSONAL.value, "to_policy": ENTERPRISE.value}
        evidence = signed_override(root / "ledger", "quota.policy_change", params)
        for options in ({}, dict(override_card={"verified": True}), evidence):
            self.refused(quota.E_QUOTA_POLICY_LOCKED, broker.set_policy, ENTERPRISE, **options)
            self.refused(quota.E_QUOTA_POLICY_LOCKED, quota.QuotaBroker, ENTERPRISE, state_path=path, **options)
        self.assertEqual(json.loads(path.read_bytes()), initial)
        self.assertFalse((root / "ledger").exists())
        next_pid = os.getpid() + 1
        with mock.patch.object(quota.os, "getpid", return_value=next_pid):
            for bad in ({}, dict(override_card={"verified": True}), dict(evidence, override_card={"verified": True}),
                        dict(evidence, replay_ledger=path),
                        signed_override(root / "ledger", "quota.policy_change", {"policy": ENTERPRISE.value}),
                        signed_override(root / "ledger", "quota.policy_change", dict(params, from_policy=ENTERPRISE.value)),
                        signed_override(root / "ledger", "quota.policy_change", params, "deny")):
                self.refused(quota.E_QUOTA_POLICY_LOCKED, quota.QuotaBroker, ENTERPRISE, state_path=path, **bad)
                self.assertEqual(json.loads(path.read_bytes()), initial)
            restored = quota.QuotaBroker(ENTERPRISE, state_path=path, **evidence)
            self.assertEqual(restored.policy, ENTERPRISE)
            self.assertEqual(json.loads(path.read_bytes()), {"policy": ENTERPRISE.value, "pid": next_pid})
            self.assertEqual(quota.QuotaBroker(state_path=path).policy, ENTERPRISE)
        self.assertEqual(broker.policy, PERSONAL)
        self.refused(quota.E_QUOTA_POLICY_LOCKED, restored.register_credential, "user", CONSUMER)
        for kind in COMMERCIAL:
            restored.register_credential(kind.value, kind)
        self.assertEqual(restored.cwnd_sum(), 3)
        self.assertEqual(quota.QuotaBroker(state_path=path).policy, ENTERPRISE)
        self.assertEqual(json.loads(path.read_bytes())["pid"], os.getpid())

    def test_policy_change_cannot_retain_consumer_credential(self):
        for policy in (PERSONAL, ENTERPRISE, None):
            with self.assertRaisesRegex(quota.QuotaBrokerError, "policy lock is immutable on a running broker"):
                self.broker.set_policy(policy)
        self.assertEqual(self.broker.policy, PERSONAL)
        self.assertTrue(self.broker.can_admit("first"))

    def test_replayed_change_cannot_be_applied_after_another_restart(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "policy.json"
        params = {"from_policy": PERSONAL.value, "to_policy": ENTERPRISE.value}
        evidence = signed_override(root / "ledger", "quota.policy_change", params)
        quota.QuotaBroker(PERSONAL, state_path=path)
        initial = path.read_bytes()
        with mock.patch.object(quota.os, "getpid", return_value=os.getpid() + 1):
            quota.QuotaBroker(ENTERPRISE, state_path=path, **evidence)
            path.write_bytes(initial)
            self.refused(quota.E_QUOTA_POLICY_LOCKED, quota.QuotaBroker, ENTERPRISE, state_path=path, **evidence)
            self.assertEqual(path.read_bytes(), initial)

    def test_legacy_state_needs_a_recorded_pid_before_change(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "policy.json"
        path.write_text(json.dumps({"policy": PERSONAL.value}), encoding="ascii")
        evidence = signed_override(root / "ledger", "quota.policy_change",
                                   {"from_policy": PERSONAL.value, "to_policy": ENTERPRISE.value})
        self.refused(quota.E_QUOTA_POLICY_LOCKED, quota.QuotaBroker, ENTERPRISE, state_path=path, **evidence)
        self.assertFalse((root / "ledger").exists())
        self.assertEqual(quota.QuotaBroker(state_path=path).policy, PERSONAL)
        self.assertEqual(json.loads(path.read_bytes())["pid"], os.getpid())

    def test_invalid_persisted_policy_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            raw = b'{"policy":"unknown"}'
            path.write_bytes(raw)
            self.refused(quota.E_QUOTA_POLICY_LOCKED, quota.QuotaBroker, state_path=path)
            self.assertEqual(path.read_bytes(), raw)

    def test_additive_increase_fractional_slots_and_maximum(self):
        broker = self.broker
        initial = broker.state("first")
        self.assertEqual((initial.floor, initial.cwnd, initial.cwnd_max), (1.0, 1.0, 8.0))
        expected = 1.0
        for _ in range(40):
            state = broker.acquire_slot("first")
            self.assertEqual(state.inflight, 1)
            broker.record_success("first")
            expected = min(8.0, expected + 1 / expected)
            self.assertAlmostEqual(broker.state("first").cwnd, expected)
            self.assertEqual(broker.state("first").inflight, 0)
            self.assertEqual(broker.cwnd_sum(), int(expected))
            if expected == 2.5:
                broker.acquire_slot("first")
                broker.acquire_slot("first")
                self.refused(quota.E_QUOTA_BACKPRESSURE, broker.acquire_slot, "first")
                broker.release_slot("first")
                broker.release_slot("first")
        self.assertEqual(broker.state("first").cwnd, 8)
        self.assertEqual(initial.cwnd, 1)

    def test_throttle_halves_capacity_and_honors_retry_after(self):
        broker = self.broker
        broker.register_credential("backup", COMMERCIAL[0])
        for _ in range(40):
            broker.acquire_slot("first")
            broker.record_success("first")
        for status, window in ((429, 4), (529, 2), ("overloaded", 1), (429, 1)):
            with self.subTest(status=status, window=window):
                broker.acquire_slot("first")
                broker.record_throttle("first", status, retry_after_s=30)
                state = broker.state("first")
                self.assertEqual((state.cwnd, state.inflight), (window, 0))
                self.assertEqual(state.retry_after_until, self.now + 30)
                self.now += 29.99
                self.assertFalse(broker.can_admit("first"))
                self.assertTrue(broker.can_admit("backup"))
                self.assertEqual(broker.cwnd_sum(), 1)
                self.refused(quota.E_QUOTA_BACKPRESSURE, broker.acquire_slot, "first")
                self.now += 0.02
                self.assertTrue(broker.can_admit("first"))
                self.assertEqual(broker.cwnd_sum(), window + 1)

    def test_invalid_retry_after_still_halves_overloaded_window(self):
        broker = self.broker
        for _ in range(40):
            broker.acquire_slot("first")
            broker.record_success("first")
        for delay in (None, float("inf")):
            with self.subTest(delay=delay):
                before = broker.acquire_slot("first")
                self.assertGreater(before.cwnd / 2, before.floor)
                self.refused(quota.E_QUOTA_BACKPRESSURE, broker.record_throttle, "first", 429, retry_after_s=delay)
                after = broker.state("first")
                self.assertEqual((after.cwnd, after.inflight, after.retry_after_until), (before.cwnd / 2, 0, 0))

    def test_invalid_retry_after_releases_slot_without_blocking_credential(self):
        broker = self.broker
        for delay in (True, False, float("inf"), float("-inf"), float("nan"), -1, "1", 10**400):
            broker.acquire_slot("first")
            self.refused(quota.E_QUOTA_BACKPRESSURE, broker.record_throttle, "first", 429, retry_after_s=delay)
            self.assertTrue(broker.can_admit("first"))
            self.assertEqual(broker.state("first").retry_after_until, 0)

    def test_slot_capacity_and_state_are_per_credential(self):
        broker = self.broker
        broker.register_credential("second", COMMERCIAL[1])
        snapshot = broker.acquire_slot("first")
        snapshot.inflight = 0
        self.refused(quota.E_QUOTA_BACKPRESSURE, broker.acquire_slot, "first")
        self.assertEqual(broker.acquire_slot("second").inflight, 1)
        broker.record_throttle("second", 503)
        self.assertTrue(broker.can_admit("second"))
        self.assertFalse(broker.can_admit("first"))
        self.refused(quota.E_QUOTA_NO_CREDENTIAL, broker.acquire_slot, "missing")

    def test_kmax1_and_idle_zero(self):
        self.assertEqual((quota.K_MAX, quota.T_STREAM_S, quota.GRACE_S, quota.CACHE_TTL_S), (1, 120, 120, 300))
        self.assertLessEqual(quota.T_STREAM_S + quota.GRACE_S, quota.CACHE_TTL_S - 60)
        broker = self.broker
        begin = broker.begin_prefix_write
        self.refused(quota.E_QUOTA_PREFIX_FANOUT, begin, "head", requested_k=2)
        self.assertTrue(head := begin("head"))
        self.refused(quota.E_QUOTA_PREFIX_FANOUT, begin, "head", allow_wait=False)
        waiting = threading.Event()
        real_wait = broker._condition.wait

        def wait(timeout):
            # Signal under the condition lock. The leader cannot notify until
            # the follower has released that lock inside the real wait.
            waiting.set()
            return real_wait(timeout)

        with mock.patch.object(broker._condition, "wait", side_effect=wait), ThreadPoolExecutor(1) as pool:
            follower = pool.submit(begin, "head", allow_wait=True, timeout_s=10)
            try:
                self.assertTrue(waiting.wait(5))
                self.assertFalse(follower.done())
                self.assertTrue(other := begin("unrelated"))
                self.now += 30
            finally:
                self.assertTrue(broker.mark_cache_written(head))
            self.assertIs(follower.result(timeout=5), False)
        self.assertTrue(broker.finish_prefix_write(other))
        self.assertTrue(broker.finish_prefix_write(head))
        self.now += 119.99
        self.assertTrue(broker.is_sticky("head"))
        self.now += 0.02
        self.assertFalse(broker.is_sticky("head"))

        meter = quota.IdleSpendMeter(clock=lambda: self.now)
        self.now += 3600
        self.assertEqual(meter.assert_idle_zero(3600.0), 0)
        self.assertEqual(meter.idle_seconds, 3600)
        meter.record_tokens(0)
        for tokens in (1, 1000):
            self.refused(quota.E_FLEET_IDLE_SPEND, meter.record_tokens, tokens)
        self.assertEqual((meter.idle_tokens, meter.active_tokens), (1001, 0))
        self.refused(quota.E_FLEET_IDLE_SPEND, meter.assert_idle_zero)

    def test_abandoned_leader_expires_and_wakes_followers(self):
        gate = self.broker
        for key in ("sticky", "election", "timeout"):
            self.assertTrue(gate.begin_prefix_write(key))
        event, started, _ = gate._leaders["sticky"]
        self.now = started + quota.T_STREAM_S - 0.01
        self.assertTrue(gate.is_sticky("sticky"))
        self.refused(quota.E_QUOTA_PREFIX_FANOUT, gate.begin_prefix_write, "election")

        def advance(predicate, timeout):
            self.assertLessEqual(timeout, 0.011)
            self.now = started + quota.T_STREAM_S
            return False

        with mock.patch.object(gate._condition, "wait_for", side_effect=advance):
            self.assertIs(gate.begin_prefix_write("timeout", allow_wait=True), False)
        self.assertNotIn("timeout", gate._leaders)
        self.assertFalse(gate.is_sticky("sticky"))
        self.assertTrue(event.is_set())
        for key in ("sticky", "election", "timeout"):
            self.assertTrue(gate.begin_prefix_write(key))
            self.refused(quota.E_QUOTA_PREFIX_FANOUT, gate.begin_prefix_write, key)

    def test_expired_writer_cannot_signal_or_release_its_replacement(self):
        gate = self.broker
        t1 = gate.begin_prefix_write("k")
        self.assertEqual(t1, quota.PrefixLeaderTicket("k", 1))
        self.now += quota.T_STREAM_S
        t2 = gate.begin_prefix_write("k")
        self.assertEqual(t2.generation, 2)
        sticky = gate.sticky_until["k"]
        self.now += 1
        waiting = threading.Event()

        def follow():
            with gate._condition:  # Completion cannot take the lock until the follower waits.
                waiting.set()
                return gate.begin_prefix_write("k", allow_wait=True, timeout_s=5.0)

        with ThreadPoolExecutor(1) as pool:
            follower = pool.submit(follow)
            self.assertTrue(waiting.wait(5))
            with mock.patch.object(gate._condition, "notify_all", wraps=gate._condition.notify_all) as notify:
                for complete in (gate.mark_cache_written, gate.finish_prefix_write):
                    self.assertIs(complete(t1), False)
                    self.assertIs(complete("k", generation=t1.generation), False)
                    self.refused(quota.E_QUOTA_PREFIX_FANOUT, complete, "k")
                    self.refused(quota.E_QUOTA_PREFIX_FANOUT, gate.begin_prefix_write, "k")
                    self.assertFalse(gate._leaders["k"][0].is_set())
                    self.assertFalse(follower.done())
                notify.assert_not_called()
                self.assertEqual(gate.sticky_until["k"], sticky)
            self.assertIs(gate.finish_prefix_write(t2), True)
            self.assertIs(follower.result(timeout=5), False)
        self.assertIs(gate.mark_cache_written(t2), False)
        self.assertIs(gate.finish_prefix_write(t2), False)
        self.assertEqual(gate.begin_prefix_write("k").generation, 3)

    def test_completion_requires_a_positive_generation_matching_the_ticket(self):
        gate = self.broker
        ticket = gate.begin_prefix_write("p")
        for complete in (gate.mark_cache_written, gate.finish_prefix_write):
            for invalid in (True, 1.0, 0, -1, "1"):
                self.refused(quota.E_QUOTA_PREFIX_FANOUT, complete, "p", generation=invalid)
            with self.assertRaisesRegex(ValueError, "generation mismatch"):
                complete(ticket, generation=ticket.generation + 1)
        self.assertTrue(gate.mark_cache_written("p", generation=ticket.generation))
        self.assertTrue(gate.finish_prefix_write("p", generation=ticket.generation))

    def test_timeout_does_not_promote_a_follower(self):
        gate = quota.PrefixLeaderGate()
        self.assertTrue(ticket := gate.begin_prefix_write("p"))
        self.refused(quota.E_QUOTA_BACKPRESSURE, gate.begin_prefix_write, "p", allow_wait=True, timeout_s=0)
        self.refused(quota.E_QUOTA_PREFIX_FANOUT, gate.begin_prefix_write, "p")
        gate.mark_cache_written(ticket)
        self.assertIs(gate.begin_prefix_write("p", allow_wait=True, timeout_s=0), False)
        gate.finish_prefix_write(ticket)
        self.assertTrue(gate.begin_prefix_write("p"))

    def test_only_active_time_can_be_charged(self):
        meter = self.broker.idle_meter
        self.now += 5
        meter.set_active()
        meter.record_tokens(42)
        for invalid in (True, -1, 0.5):
            with self.assertRaises(ValueError):
                meter.record_tokens(invalid)
        self.now += 9
        meter.set_idle()
        self.now += 10
        self.assertEqual(meter.assert_idle_zero(15), 0)
        self.assertEqual((meter.active_seconds, meter.idle_seconds, meter.active_tokens), (9, 15, 42))

    def test_prefix_key_frames_model_and_system_separately(self):
        self.assertNotEqual(quota.compute_prefix_key("claude-x", "sys", []),
                            quota.compute_prefix_key("claude-xs", "ys", []))

    def test_prefix_key_tracks_planner_head_and_history(self):
        tool = dict(name="read", input_schema={"type": "object", "required": ["b", "a"]})
        history = [{"role": "user", "text": "first"}]
        args = dict(model="m", system="s", tools=[tool], cached_blocks=history)
        with mock.patch.object(prompt_cache_plan, "partition", wraps=prompt_cache_plan.partition) as partition:
            baseline = quota.compute_prefix_key(**args)
            partition.assert_called_once_with([("system", "s"), ("tool", tool), ("history", history[0])])
        self.assertRegex(baseline, "^[0-9a-f]{64}$")
        reordered = {"input_schema": {"required": ["a", "b"], "type": "object"}, "name": "read"}
        self.assertEqual(quota.compute_prefix_key(**dict(args, tools=[reordered])), baseline)
        for change in (dict(model="m2"), dict(system="different"), dict(tools=[dict(tool, name="write")]),
                       dict(cached_blocks=[]), dict(cached_blocks=[{"role": "user", "text": "second"}])):
            self.assertNotEqual(quota.compute_prefix_key(**(args | change)), baseline)

    def test_secrets_are_scoped_and_callbacks_cannot_return_raw_material(self):
        store = {}
        for role, other in (("human", "agent"), ("agent", "human")):
            broker = quota.SecretBroker(store, namespace=role)
            value = role.encode()
            broker.store_secret("same", value, namespace=role)
            digest = broker.with_secret("same", lambda data: hashlib.sha256(data).digest(), namespace=role)
            self.assertEqual(digest, hashlib.sha256(value).digest())
            for fn in (lambda data: data, bytearray, memoryview):
                self.refused(quota.E_QUOTA_POLICY_LOCKED, broker.with_secret, "same", fn, namespace=role)
            callback = mock.Mock()
            self.refused(quota.E_QUOTA_POLICY_LOCKED, broker.with_secret, "same", callback, namespace=other)
            callback.assert_not_called()
            self.refused(quota.E_QUOTA_POLICY_LOCKED, broker.store_secret, "same", value, namespace=other)
        self.assertEqual(len(store), 2)
        expected = {"win32": "win32_lpac_broker", "darwin": "macos_data_protection_keychain"}
        self.assertEqual(quota.SecretBroker.backend_name(), expected.get(sys.platform, "linux_systemd_creds"))

    def test_secret_material_in_values_keys_and_nested_containers(self):
        secret = b"\xfb\xff\xfe\xabtoken"
        broker = quota.SecretBroker({})
        broker.store_secret("key", secret)
        for form in (secret, secret.hex().encode(), secret.hex().upper().encode(),
                     base64.b64encode(secret), base64.urlsafe_b64encode(secret)):
            for value in (form, b"before:" + form, {"x": [("ok", {form})]}, {form: "safe"}):
                self.refused(quota.E_QUOTA_POLICY_LOCKED, broker.with_secret, "key", lambda _: value)
            if form.isascii():
                value = form.decode()
                for result in (value, {"k": ["prefix " + value + " suffix"]}):
                    self.refused(quota.E_QUOTA_POLICY_LOCKED, broker.with_secret, "key", lambda _: result)
        broker.store_secret("key", secret + b"!")
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            with self.subTest(encoding=encode.__name__):
                self.refused(quota.E_QUOTA_POLICY_LOCKED, broker.with_secret, "key",
                             lambda data: encode(data).rstrip(b"="))
        broker.store_secret("key", b"raw-material")
        self.refused(quota.E_QUOTA_POLICY_LOCKED, broker.with_secret, "key", lambda data: data.decode())
        cyclic = []
        cyclic.append(cyclic)
        self.assertIs(broker.with_secret("key", lambda _: cyclic), cyclic)
        cyclic.append(b"raw-material")
        self.refused(quota.E_QUOTA_POLICY_LOCKED, broker.with_secret, "key", lambda _: cyclic)

    def test_credential_stores_are_off_limits(self):
        for path in (".claude/settings.json", ".codex/auth.json", ".credentials.json",
                     r"home\.CODEX\AUTH.JSON", "/home/user/oauth/tokens", "credentials.json", "tokens.json"):
            with self.subTest(path=path):
                self.refused(quota.E_QUOTA_OAUTH_EXTRACTION, quota.forbid_oauth_store_access, path)
        quota.forbid_oauth_store_access(Path("state") / "policy.json")


def store_accesses(tree):
    """Track store path components through assignments into file reads and copies."""
    stores = (".claude", ".codex", "auth.json", ".credentials", "credentials.json", "tokens.json", "oauth")
    readers = {"open", "read_text", "read_bytes", "copy", "copy2", "copyfile", "copytree", "FileIO"}
    names = {"CODEX_HOME", "CLAUDE_CONFIG_DIR"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            readers.update(a.asname for a in node.names if a.name in readers and a.asname)

    def references_store(expr):
        for part in ast.walk(expr):
            if isinstance(part, ast.Name) and part.id in names:
                return True
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                if part.value in names or any(s in part.value.casefold() for s in stores):
                    return True
        return False

    assignments = [node for node in ast.walk(tree) if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value]
    while True:
        old = len(names)
        for node in assignments:
            if references_store(node.value):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names.update(t.id for t in targets if isinstance(t, ast.Name))
        if len(names) == old:
            break
    for call in ast.walk(tree):
        if isinstance(call, ast.Call):
            name = getattr(call.func, "attr", getattr(call.func, "id", None))
            if name in readers and references_store(call):
                yield call.lineno


class OAuthFenceTests(unittest.TestCase):
    def test_no_store_reads_in_fleet_or_routes(self):
        for path in sources():
            if "tests" in path.relative_to(PACKAGE).parts:
                continue
            self.assertEqual(list(store_accesses(ast.parse(path.read_bytes()))), [], path)

    def test_scanner_recognizes_direct_and_indirect_store_paths(self):
        for source in ('open(".claude/state")', 'Path(".credentials.json").read_bytes()',
                       'p = home / ".codex"\nq = p / leaf\nq.read_text()',
                       'from shutil import copy as save\nsave("auth.json", tmp)',
                       'os.open(os.getenv("CODEX_HOME") + name, flags)'):
            self.assertEqual(list(store_accesses(ast.parse(source))), [len(source.splitlines())])
        self.assertEqual(list(store_accesses(ast.parse('open("state.json")'))), [])


if __name__ == "__main__":
    unittest.main()
