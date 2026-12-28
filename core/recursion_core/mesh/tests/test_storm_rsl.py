"""Offline STORM, RSL and action cache acceptance tests."""

import json
import subprocess
from hashlib import sha256
import unittest
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, call, patch

from recursion_core.mesh import (
    E_CACHE_POISON_REFUSED,
    E_MESH_OFFLINE_EGRESS,
    E_RSL_FENCE_STALE,
    E_STORM_MERGE_TREE_CONFLICT,
    MeshError,
)
from recursion_core.mesh.storm_rsl import (
    ALLOWED_INVARIANTS,
    ActionCacheStore,
    InMemoryEtcdCas,
    RslEntry,
    RslRefFence,
    StormCoordinator,
    probe_storm_engines,
    rsl_entry_digest,
    rsl_fence_check,
    validate_storm_contract,
    verify_rsl_chain_offline,
)


ROOT = Path(__file__).resolve().parents[4]

# The pair and independent expected digests in csl-ring-verus/src/rsl_fence.rs.
GOLDEN_RSL_GENESIS_DIGEST_HEX = "2143cfe6f34d6df3e6ec71249fbabe04434634a20c0e094b59ea0c4ac85b66c3"
GOLDEN_RSL_STEP2_DIGEST_HEX = "49f45d0897e44be5c0dd3c5eb09369a04c83fb5315b7e59ac0b9d3b9d757c1e8"
GENESIS = RslEntry(
    seq=1, epoch=7, ref_name_hash=b"\x11" * 32, target_oid=b"\x21" * 32, prev_digest=bytes(32),
)
STEP2 = replace(
    GENESIS, seq=2, epoch=8, target_oid=b"\x22" * 32,
    prev_digest=bytes.fromhex(GOLDEN_RSL_GENESIS_DIGEST_HEX),
)


class StormRslTests(unittest.TestCase):
    def setUp(self):
        self.events = []

    @contextmanager
    def _refused(self, event, code):
        start = len(self.events)
        with self.assertRaises(MeshError) as raised:
            yield
        self.assertEqual(raised.exception.code, code)
        self.assertEqual(len(self.events), start + 1)
        record = self.events[-1]
        self.assertEqual(record["event"], event)
        self.assertEqual(record["code"], code)
        self.assertIs(record["ok"], False)

    def test_rsl_epoch_rollback(self):
        """AT-W32C-07. A refusal changes neither the local chain nor the CAS store."""
        self.assertEqual(rsl_entry_digest(GENESIS).hex(), GOLDEN_RSL_GENESIS_DIGEST_HEX)
        self.assertEqual(rsl_entry_digest(STEP2).hex(), GOLDEN_RSL_STEP2_DIGEST_HEX)
        self.assertEqual(rsl_fence_check(GENESIS, STEP2).hex(), GOLDEN_RSL_STEP2_DIGEST_HEX)

        ref = "refs/heads/main"
        first = replace(GENESIS, ref_name_hash=sha256(ref.encode()).digest())
        second = replace(STEP2, ref_name_hash=first.ref_name_hash, prev_digest=rsl_entry_digest(first))
        cas_store = InMemoryEtcdCas()
        fence = RslRefFence(cas_store, plane_b_sink=self.events.append)
        first_rev, first_digest = fence.append_ref_update(ref, seen_rev=0, next_entry=first)
        self.assertEqual((first_rev, first_digest), (1, rsl_entry_digest(first)))
        self.assertEqual(cas_store.read(ref), (first_rev, first_digest))
        revision, digest = fence.append_ref_update(ref, seen_rev=first_rev, next_entry=second)
        self.assertEqual((revision, digest), (2, rsl_entry_digest(second)))
        self.assertEqual(cas_store.read(ref), (revision, digest))
        self.assertEqual(fence.rsl_entries, (first, second))

        # Change one condition per attempt, keeping a valid predecessor for sequence tests.
        next_entry = replace(second, seq=3, target_oid=b"\x23" * 32, prev_digest=digest)
        for case, candidate, seen_rev, mtls_verified in (
            ("rollback", replace(next_entry, epoch=second.epoch - 1), revision, True),
            ("stale", replace(next_entry, seq=second.seq - 1), revision, True),
            ("repeated sequence", replace(next_entry, seq=second.seq), revision, True),
            ("replayed entry", second, revision, True),
            ("gap", replace(next_entry, seq=second.seq + 2), revision, True),
            ("tampered link", replace(next_entry, prev_digest=bytes(32)), revision, True),
            ("other ref", replace(next_entry, ref_name_hash=b"\x12" * 32), revision, True),
            ("stale CAS", next_entry, revision - 1, True),
            ("unverified transport", next_entry, revision, False),
        ):
            with self.subTest(case=case):
                entries_before = fence.rsl_entries
                # read(ref) alone would miss writes to another key or a consumed revision.
                refs_before = cas_store._refs.copy()
                revision_before = cas_store._revision
                with self._refused("rsl_append", E_RSL_FENCE_STALE):
                    fence.append_ref_update(ref, seen_rev, candidate, mtls_verified=mtls_verified)
                self.assertEqual(fence.rsl_entries, entries_before)
                self.assertIs(fence.cas_store, cas_store)
                self.assertEqual(cas_store._refs, refs_before)
                self.assertEqual(cas_store._revision, revision_before)
                self.assertIs(cas_store.mtls_verified, True)
                self.assertEqual(cas_store.read(ref), (revision, digest))

        # The same epoch and the original revision are still valid after all refusals.
        self.assertEqual(fence.append_ref_update(ref, revision, next_entry),
                         (revision + 1, rsl_entry_digest(next_entry)))
        self.assertEqual(fence.rsl_entries, (first, second, next_entry))

    def test_fence_snapshot_binding_and_value_cas(self):
        store = InMemoryEtcdCas()
        ref = "refs/heads/main"
        first = replace(GENESIS, ref_name_hash=sha256(ref.encode()).digest())
        digest = rsl_entry_digest(first)
        second = replace(STEP2, ref_name_hash=first.ref_name_hash, prev_digest=digest)
        for entries in ([second], [first, STEP2], [first, first]):
            with self.assertRaises(MeshError) as raised:
                RslRefFence(store, entries)
            self.assertEqual(raised.exception.code, E_RSL_FENCE_STALE)
        for key in ("", 1, "other"):
            with self.assertRaises(MeshError):
                RslRefFence(store, [first], ref_key=key)
        entries = [first]
        fence = RslRefFence(store, entries, self.events, ref_key=ref)
        entries.clear()
        self.assertEqual(fence.rsl_entries, (first,))
        with self.assertRaises(AttributeError):
            fence.rsl_entries.append(second)
        self.assertIs(store.compare_and_swap(ref, 0, digest, bytes(32)), False)
        self.assertEqual(store.compare_and_swap(ref, 0, bytes(32)), 1)
        self.assertIs(store.compare_and_swap(ref, 1, digest, digest), False)
        with self._refused("rsl_append", E_RSL_FENCE_STALE):
            fence.append_ref_update(ref, 1, second)
        self.assertEqual(fence.rsl_entries, (first,))
        self.assertEqual(store.read(ref), (1, bytes(32)))
        self.assertEqual(store.compare_and_swap(ref, 1, digest, bytes(32)), 2)
        self.assertEqual(fence.append_ref_update(ref, 2, second)[0], 3)
        other = Mock(mtls_verified=True)
        other.read.return_value = (1, bytes(32))
        with self._refused("rsl_append", E_RSL_FENCE_STALE):
            RslRefFence(other, [first], self.events).append_ref_update(ref, 1, second)
        other.compare_and_swap.assert_not_called()
        fence = RslRefFence(InMemoryEtcdCas(), plane_b_sink=self.events)
        for key in ("other", "", None, 12):
            with self._refused("rsl_append", E_RSL_FENCE_STALE):
                fence.append_ref_update(key, 0, first)
        fence.append_ref_update(ref, 0, first)
        snapshot = fence.rsl_entries
        with self._refused("rsl_append", E_RSL_FENCE_STALE):
            fence.append_ref_update("other", 1, second)
        fence.append_ref_update(ref, 1, second)
        self.assertEqual(snapshot, (first,))

    def test_value_changes_between_read_and_transaction(self):
        class RacingStore(InMemoryEtcdCas):
            def compare_and_swap(store, ref_key, seen_rev, value, expected_prev_value=None):
                if seen_rev:
                    self.assertEqual(expected_prev_value, rsl_entry_digest(first))
                    with store._lock:
                        store._refs[ref_key] = (seen_rev, bytes(32))
                return super().compare_and_swap(ref_key, seen_rev, value, expected_prev_value)

        ref = "refs/heads/topic"
        first = replace(GENESIS, ref_name_hash=sha256(ref.encode()).digest())
        second = replace(STEP2, ref_name_hash=first.ref_name_hash, prev_digest=rsl_entry_digest(first))
        store = RacingStore()
        fence = RslRefFence(store, plane_b_sink=self.events)
        fence.append_ref_update(ref, 0, first)
        with self._refused("rsl_append", E_RSL_FENCE_STALE):
            fence.append_ref_update(ref, 1, second)
        self.assertEqual(store.read(ref), (1, bytes(32)))
        self.assertEqual(fence.rsl_entries, (first,))

    def test_sequence_boundaries(self):
        zero = replace(GENESIS, seq=0)
        with self._refused("rsl_fence", E_RSL_FENCE_STALE):
            rsl_fence_check(zero, replace(GENESIS, prev_digest=rsl_entry_digest(zero)), plane_b_sink=self.events)
        prev = replace(GENESIS, seq=2**64 - 2)
        top = replace(prev, seq=prev.seq + 1, prev_digest=rsl_entry_digest(prev))
        self.assertEqual(rsl_fence_check(prev, top), rsl_entry_digest(top))
        with self._refused("rsl_fence", E_RSL_FENCE_STALE):
            rsl_fence_check(top, zero, plane_b_sink=self.events)

    def test_action_cache_trusted_main_ro(self):
        """AT-W32C-08. Only the trusted build may create or replace cache bytes."""
        cache = ActionCacheStore()
        content = b"\x00trusted artifact\xff"
        cache.put("build", content, caller_ref="trusted-main", plane_b_sink=self.events.append)
        self.assertIs(self.events[-1]["ok"], True)
        self.assertEqual(cache.get("build", caller_ref="trusted-main"), content)
        before = cache._values.copy()
        for ref in ("pr-123", "refs/pull/42/merge", "feature/x"):
            with self.subTest(reader=ref):
                self.assertEqual(cache.get("build", caller_ref=ref), content)
            for key in ("build", "new"):
                with self.subTest(writer=ref, key=key):
                    with self._refused("action_cache_put", E_CACHE_POISON_REFUSED):
                        cache.put(key, b"replacement", caller_ref=ref, plane_b_sink=self.events.append)
                    self.assertEqual(cache._values, before)
                    self.assertEqual(cache.get("build", caller_ref=ref), content)
                    self.assertIsNone(cache.get("new", caller_ref=ref))

    def _check_contract_schema(self, contract):
        schema = json.loads((ROOT / "schemas/control/v2/storm-contract.v1.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(schema["type"], "object")
        self.assertIs(schema["additionalProperties"], False)
        self.assertCountEqual(schema["required"], contract.keys())
        props = schema["properties"]
        self.assertEqual(props.keys(), contract.keys())
        self.assertEqual(validate_storm_contract(contract), contract)
        for field in schema["required"]:
            with self.subTest(missing=field), self.assertRaises(ValueError):
                validate_storm_contract({k: v for k, v in contract.items() if k != field})
        with self.assertRaises(ValueError):
            validate_storm_contract({**contract, "extra": True})

        for name in ("contract_id", "agent_principal", "base_commit"):
            with self.subTest(field=name):
                pattern = props[name]["pattern"]
                self.assertRegex(contract[name], pattern)
                self.assertNotRegex("!", pattern)
                with self.assertRaises(ValueError):
                    validate_storm_contract({**contract, name: "!"})

        # Exercise both sides of the schema bounds against the runtime validator.
        for name in ("paths", "symbols"):
            rule = props[name]
            minimum, maximum = rule.get("minItems", 0), rule["maxItems"]
            width = rule["items"]["maxLength"]
            for values in (["x"] * minimum, ["x"] * maximum, ["x" * width]):
                with self.subTest(field=name, count=len(values)):
                    self.assertEqual(validate_storm_contract({**contract, name: values})[name], values)
            invalid = [[""], ["x" * (width + 1)], ["x"] * (maximum + 1)]
            if minimum:
                invalid.append([])
            for values in invalid:
                with self.subTest(field=name, invalid=values), self.assertRaises(ValueError):
                    validate_storm_contract({**contract, name: values})

        invariants = props["invariants"]
        self.assertIs(invariants["uniqueItems"], True)
        self.assertCountEqual(invariants["items"]["enum"], ALLOWED_INVARIANTS)
        for invalid in (["unknown"], ["api_stable", "api_stable"]):
            with self.subTest(invariants=invalid), self.assertRaises(ValueError):
                validate_storm_contract({**contract, "invariants": invalid})
        expiry = props["expires_at_ms"]
        for value in (expiry["minimum"], expiry["maximum"]):
            valid = {**contract, "expires_at_ms": value}
            self.assertEqual(validate_storm_contract(valid), valid)
        for value in (expiry["minimum"] - 1, expiry["maximum"] + 1):
            with self.subTest(expiry=value), self.assertRaises(ValueError):
                validate_storm_contract({**contract, "expires_at_ms": value})

    def test_storm_contract_overlap_and_merge_tree_conflict(self):
        first = {
            "contract_id": "sc_" + "1" * 16,
            "agent_principal": "agent:one",
            "base_commit": "a" * 40,
            "paths": ["shared.py", "one.py"],
            "symbols": ["shared", "one"],
            "invariants": ["api_stable", "no_new_deps"],
            "expires_at_ms": 2000,
        }
        second = {
            **first,
            "contract_id": "sc_" + "2" * 16,
            "agent_principal": "agent:two",
            "paths": ["two.py", "shared.py"],
            "symbols": ["two", "shared"],
        }
        self._check_contract_schema(first)
        storm = StormCoordinator()
        with patch.dict("os.environ", WAVE3B_CONTRACT_OVERLAY="1"):
            initial = storm.declare_contract(first, now_ms=1000, plane_b_sink=self.events.append)
            self.assertIs(initial["accepted"], True)
            self.assertIs(initial["overlap"], False)
            self.assertIsNone(initial["conflict_overlap_decision"])
            self.assertEqual(self.events, [])
            before = storm._active.copy()
            for expiry in (999, 1000):
                expired = storm.declare_contract(dict(second, expires_at_ms=expiry), now_ms=1000,
                                                 plane_b_sink=self.events)
                self.assertEqual(expired, {"accepted": False, "expired": True, "overlap": False,
                                           "conflict_overlap_decision": None})
                self.assertEqual(storm._active, before)
                self.assertEqual(self.events, [])
            result = storm.declare_contract(second, now_ms=1001, plane_b_sink=self.events.append)

        self.assertIs(result["accepted"], True)
        self.assertIs(result["overlap"], True)
        decision = result["conflict_overlap_decision"]
        self.assertIs(decision["overlay"], True)
        self.assertEqual(decision, {
            "schema": "csl.conflict-overlap-decision/v1",
            "contract_id": second["contract_id"],
            "overlapping_contracts": [first["contract_id"]],
            "overlapping_paths": ["shared.py"],
            "overlapping_symbols": ["shared"],
            "overlay": True,
        })
        self.assertEqual(self.events, [{
            "event": "storm_overlap", "code": "", "ok": True, "conflict_overlap_decision": decision,
        }])
        with self.assertRaises(ValueError):
            storm.acquire_hard_lock("shared.py")

        oids = (first["base_commit"], "b" * 40, "c" * 40)
        tree = "d" * 40
        clean = Mock(return_value=(0, tree + "\n"))
        merged = storm.preflight_merge_tree(*oids, merge_tree_runner=clean, plane_b_sink=self.events.append)
        self.assertEqual(merged, tree)
        clean.assert_called_once_with(*oids)
        for conflict in ((1, tree), (0, tree + "\nCONFLICT (content)"), (0, tree, "CONFLICT")):
            with self.subTest(conflict=conflict):
                runner = Mock(return_value=conflict)
                with self._refused("storm_merge_tree", E_STORM_MERGE_TREE_CONFLICT):
                    storm.preflight_merge_tree(
                        *oids, merge_tree_runner=runner, plane_b_sink=self.events.append,
                    )
                runner.assert_called_once_with(*oids)

    def test_merge_tree_validates_ids_and_bounds_git(self):
        storm = StormCoordinator()
        oids = ["a" * 64, "b" * 64, "c" * 64]
        runner = Mock()
        for i in range(3):
            for bad in ("HEAD~1", "--help", "a" * 41, "A" * 40, None, "c" * 64 + "\n"):
                args = oids.copy()
                args[i] = bad
                with self._refused("storm_merge_tree", E_STORM_MERGE_TREE_CONFLICT):
                    storm.preflight_merge_tree(*args, merge_tree_runner=runner, plane_b_sink=self.events)
        runner.assert_not_called()
        with patch("subprocess.run", return_value=(0, oids[0] + "\n")) as run:
            for opts, timeout in (({}, 30.0), ({"timeout_s": 2}, 2)):
                self.assertEqual(storm.preflight_merge_tree(*oids, **opts), oids[0])
                self.assertEqual(run.call_args.args[0],
                                 ["git", "merge-tree", "--write-tree", "--merge-base=" + oids[0], "--", *oids[1:]])
                self.assertEqual(run.call_args.kwargs["timeout"], timeout)
            for error in (subprocess.TimeoutExpired("git", 2), OSError()):
                run.side_effect = error
                with self._refused("storm_merge_tree", E_STORM_MERGE_TREE_CONFLICT):
                    storm.preflight_merge_tree(*oids, plane_b_sink=self.events)
        for out in ("HEAD", "x" * 64, " " + oids[0], oids[0] + " ", oids[0] + "\nextra"):
            with self._refused("storm_merge_tree", E_STORM_MERGE_TREE_CONFLICT):
                storm.preflight_merge_tree(*oids, merge_tree_runner=Mock(return_value=(0, out)),
                                           plane_b_sink=self.events)

    def test_offline_rsl_verify_refuses_egress(self):
        chain = [GENESIS, STEP2]
        digest = verify_rsl_chain_offline(chain, egress_guard=lambda: False, plane_b_sink=self.events.append)
        self.assertEqual(digest.hex(), GOLDEN_RSL_STEP2_DIGEST_HEX)
        self.assertEqual(self.events, [])
        with self._refused("rsl_verify", E_MESH_OFFLINE_EGRESS):
            verify_rsl_chain_offline(chain, egress_guard=lambda: True, plane_b_sink=self.events.append)

        available = {"git": "git", "etcdctl": "etcdctl"}
        which = Mock(side_effect=available.get)
        with (
            patch("shutil.which", side_effect=AssertionError("unexpected PATH lookup")),
            patch("subprocess.run", side_effect=AssertionError("unexpected engine invocation")),
        ):
            self.assertEqual(probe_storm_engines(which=which),
                             {"git": True, "gittuf": False, "etcdctl": True})
            self.assertCountEqual(which.call_args_list, [call("git"), call("gittuf"), call("etcdctl")])
            available.clear()
            self.assertEqual(probe_storm_engines(which=which),
                             {"git": False, "gittuf": False, "etcdctl": False})


if __name__ == "__main__":
    unittest.main()
