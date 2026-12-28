#!/usr/bin/env python3
"""Closed-schema, tree-bound, and single-pass validation tests for v3 planning."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "scripts" / "tests" / "v3" / "planning" / "fixtures"
CANONICAL_PATH = ROOT / "scripts" / "v3" / "planning" / "validation" / "canonical.py"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.v3.planning.validation import canonical  # noqa: E402
from scripts.v3.planning.validation.canonical import (  # noqa: E402
    M1AError,
    decode,
    digest,
    seal,
    validate_authority_attestation,
    validate_command_envelope,
    validate_domain_record,
    validate_event_envelope,
    validate_genesis,
    validate_policy_fixture,
    validate_projection,
    validate_receipt,
)


class _LyingAscii(str):
    def isascii(self) -> bool:
        return True


def _load_fixtures() -> dict[str, dict]:
    bundles = {}
    for path in sorted(FIXTURE_DIR.glob("F-M1A-*.json")):
        bundles[path.name] = json.loads(path.read_text(encoding="utf-8"))
    return bundles


def _find_command(bundles: dict[str, dict], command_type: str) -> dict:
    for bundle in bundles.values():
        for case in bundle["cases"]:
            for cmd in case["initial_commands"] + case["commands"]:
                if cmd["command_type"] == command_type:
                    return copy.deepcopy(cmd)
    raise AssertionError(f"command_type {command_type} not found in fixtures")


def _find_receipt(bundles: dict[str, dict], disposition: str, *, with_witness: bool) -> dict:
    for bundle in bundles.values():
        for case in bundle["cases"]:
            for receipt in case["initial_receipts"] + case["expected_receipts"]:
                if receipt["disposition"] == disposition and (receipt["witness"] is not None) is with_witness:
                    return copy.deepcopy(receipt)
    raise AssertionError(f"receipt {disposition} with_witness={with_witness} not found")


def _reseal_command(command: dict) -> dict:
    updated = copy.deepcopy(command)
    updated["payload_digest"] = digest(updated["payload"])
    updated["candidate_digest"] = updated["payload_digest"]
    return seal(updated)


def _deep_list(levels: int = 2000) -> list:
    node: list = []
    for _ in range(levels):
        node = [node]
    return node


def _cyclic_dict() -> dict:
    node: dict = {}
    node["self"] = node
    return node


_VALID_OBJECT_REF = {
    "object_type": "task-node",
    "id": "TASK-SAMPLE-01",
    "version": 1,
    "content_digest": "a" * 64,
}
_VALID_LEASE_REF = {
    "lease_id": "LEASE-SAMPLE-01",
    "lease_epoch": 1,
    "content_digest": "b" * 64,
}


class CompositeCommandClosedSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundles = _load_fixtures()

    def _assert_ref_field_enforced(self, command_type: str, field: str, wrong_ref: dict) -> None:
        valid_cmd = _find_command(self.bundles, command_type)
        validate_command_envelope(valid_cmd)
        decode(json.dumps(valid_cmd, separators=(",", ":")))

        invalid_values = [
            "not-a-ref",
            42,
            None,
            [],
            {},
            {"arbitrary": "value"},
            wrong_ref,
        ]
        for bad in invalid_values:
            with self.subTest(command_type=command_type, field=field, bad=bad):
                mutated = copy.deepcopy(valid_cmd)
                mutated["payload"][field] = copy.deepcopy(bad)
                sealed = _reseal_command(mutated)
                with self.assertRaises(M1AError):
                    validate_command_envelope(sealed)
                with self.assertRaises(M1AError):
                    decode(json.dumps(sealed, separators=(",", ":")))

    def test_replace_work_lease_enforces_old_lease_ref(self) -> None:
        self._assert_ref_field_enforced("replace-work-lease", "old_lease_ref", _VALID_OBJECT_REF)

    def test_replace_executive_lease_enforces_old_lease_ref(self) -> None:
        self._assert_ref_field_enforced("replace-executive-lease", "old_lease_ref", _VALID_OBJECT_REF)

    def test_derive_work_packet_enforces_task_and_budget_refs(self) -> None:
        self._assert_ref_field_enforced("derive-work-packet", "task_ref", _VALID_LEASE_REF)
        self._assert_ref_field_enforced("derive-work-packet", "budget_reservation_ref", _VALID_LEASE_REF)

    def test_replace_route_enforces_old_route_and_checkpoint_refs(self) -> None:
        self._assert_ref_field_enforced("replace-route", "old_route_ref", _VALID_LEASE_REF)
        self._assert_ref_field_enforced("replace-route", "checkpoint_ref", _VALID_LEASE_REF)


class ReceiptWitnessClosedSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundles = _load_fixtures()
        cls.refused_none = _find_receipt(cls.bundles, "refused", with_witness=False)
        cls.refused_witness = _find_receipt(cls.bundles, "refused", with_witness=True)
        cls.conflict_none = _find_receipt(cls.bundles, "conflict", with_witness=False)

    def test_valid_refused_and_conflict_witnesses_pass(self) -> None:
        validate_receipt(self.refused_none)
        validate_receipt(self.refused_witness)
        validate_receipt(self.conflict_none)
        conflict_with_witness = copy.deepcopy(self.conflict_none)
        conflict_with_witness["witness"] = copy.deepcopy(self.refused_witness["witness"])
        validate_receipt(seal(conflict_with_witness))

    def test_refused_and_conflict_reject_non_witness_values(self) -> None:
        bad_version_witness = copy.deepcopy(self.refused_witness["witness"])
        bad_version_witness["witness_schema_version"] = "m1a-error-witness-2"
        invalid_witnesses = [
            "bogus-string",
            7,
            [],
            {},
            {"arbitrary": "payload"},
            _VALID_OBJECT_REF,
            _VALID_LEASE_REF,
            bad_version_witness,
        ]
        for label, base in (("refused", self.refused_none), ("conflict", self.conflict_none)):
            for bad in invalid_witnesses:
                with self.subTest(disposition=label, bad=bad):
                    mutated = copy.deepcopy(base)
                    mutated["witness"] = copy.deepcopy(bad)
                    with self.assertRaises(M1AError):
                        validate_receipt(seal(mutated))

    def test_unsealed_invalid_witness_reports_schema_error(self) -> None:
        mutated = copy.deepcopy(self.refused_none)
        mutated["witness"] = {"arbitrary": "payload"}
        with self.assertRaises(M1AError) as ctx:
            validate_receipt(mutated)
        self.assertEqual(ctx.exception.code, "E-SCHEMA-UNKNOWN-FIELD")


class ValidatorTreeBoundTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundles = _load_fixtures()
        happy = cls.bundles["F-M1A-001.json"]["cases"][0]
        cls.genesis = copy.deepcopy(happy["genesis"])
        cls.authority = copy.deepcopy(happy["authority_fixtures"][0])
        cls.policy = copy.deepcopy(happy["policy_fixtures"][0])
        cls.command = copy.deepcopy(happy["commands"][0])
        cls.event = copy.deepcopy(happy["expected_events"][0])
        cls.record = copy.deepcopy(happy["expected_events"][0]["primary_record"])
        cls.receipt = _find_receipt(cls.bundles, "refused", with_witness=False)
        cls.projection = copy.deepcopy(happy["expected_final_state"])

    def _entry_targets(self):
        return (
            ("genesis", validate_genesis, self.genesis, "current_pause_policy_ref"),
            ("authority", validate_authority_attestation, self.authority, "authority_policy_ref"),
            ("policy", validate_policy_fixture, self.policy, "allowed_roles"),
            ("command", validate_command_envelope, self.command, "payload"),
            ("event", validate_event_envelope, self.event, "primary_record"),
            ("domain_record", validate_domain_record, self.record, "payload"),
            ("receipt", validate_receipt, self.receipt, "witness"),
            ("projection", validate_projection, self.projection, "records"),
        )

    def test_all_validators_refuse_deep_nesting_and_cycles_with_m1a_error(self) -> None:
        for label, validator, template, field in self._entry_targets():
            for kind, payload in (("deep", _deep_list(2000)), ("cycle", _cyclic_dict())):
                with self.subTest(validator=label, kind=kind):
                    mutated = copy.deepcopy(template)
                    if label == "domain_record":
                        mutated["payload"]["intent_text"] = payload
                    else:
                        mutated[field] = payload
                    with self.assertRaises(M1AError) as ctx:
                        validator(mutated)
                    self.assertEqual(ctx.exception.code, "E-SCHEMA-BOUND")

    def test_all_validators_refuse_lone_surrogates_with_m1a_error(self) -> None:
        surrogate_payloads = (
            ("str_value", "bad\ud800text"),
            ("dict_key", {"bad\ud800key": "x"}),
            ("lying_subclass", _LyingAscii("bad\ud800text")),
        )
        for label, validator, template, field in self._entry_targets():
            for kind, payload in surrogate_payloads:
                with self.subTest(validator=label, kind=kind):
                    mutated = copy.deepcopy(template)
                    if label == "domain_record":
                        mutated["payload"]["intent_text"] = payload
                    else:
                        mutated[field] = payload
                    with self.assertRaises(M1AError) as ctx:
                        validator(mutated)
                    self.assertEqual(ctx.exception.code, "E-SCHEMA-INVALID")

    def test_direct_resource_path_helper_refuses_surrogate_with_m1a_error(self) -> None:
        with self.assertRaises(M1AError) as ctx:
            canonical._validate_resource_path("\ud800")
        self.assertEqual(ctx.exception.code, "E-SCHEMA-INVALID")

    def test_check_tree_depth_boundary_and_lying_bool_list(self) -> None:
        class _FalseList(list):
            def __bool__(self) -> bool:
                return False

        at_limit: list = []
        for _ in range(canonical.MAX_DEPTH):
            at_limit = [at_limit]
        canonical._check_tree(at_limit)

        over_limit: list = [0]
        for _ in range(canonical.MAX_DEPTH):
            over_limit = [over_limit]
        with self.assertRaises(M1AError) as ctx:
            canonical._check_tree(over_limit)
        self.assertEqual(ctx.exception.code, "E-SCHEMA-BOUND")

        lying = _FalseList(["bad\ud800text"])
        with self.assertRaises(M1AError) as ctx:
            canonical._check_tree(lying)
        self.assertEqual(ctx.exception.code, "E-SCHEMA-INVALID")

    def test_array_validator_preserves_order_before_duplicate_precedence(self) -> None:
        with self.assertRaises(M1AError) as ctx:
            canonical._validate_id_set(["B-1", "B-1", "A-1"], "ids")
        self.assertEqual(ctx.exception.code, "E-SCHEMA-INVALID")
        with self.assertRaises(M1AError) as ctx:
            canonical._validate_id_set(["A-1", "A-1"], "ids")
        self.assertEqual(ctx.exception.code, "E-SCHEMA-DUPLICATE")

    def test_all_validators_bound_version_fields_before_formatting(self) -> None:
        version_targets = (
            ("genesis", validate_genesis, self.genesis, "genesis_schema_version"),
            ("authority", validate_authority_attestation, self.authority, "attestation_schema_version"),
            ("policy", validate_policy_fixture, self.policy, "policy_schema_version"),
            ("command", validate_command_envelope, self.command, "command_schema_version"),
            ("event", validate_event_envelope, self.event, "event_schema_version"),
            ("domain_record", validate_domain_record, self.record, "schema_version"),
            ("receipt", validate_receipt, self.receipt, "receipt_schema_version"),
            ("projection", validate_projection, self.projection, "projection_schema_version"),
        )
        deep_version = _deep_list(20_000)
        huge_int = 10 ** 5000
        for label, validator, template, field in version_targets:
            for kind, bad in (("deep_list", deep_version), ("huge_int", huge_int)):
                with self.subTest(validator=label, kind=kind):
                    mutated = copy.deepcopy(template)
                    mutated[field] = bad
                    with self.assertRaises(M1AError) as ctx:
                        validator(mutated)
                    self.assertEqual(ctx.exception.code, "E-SCHEMA-BOUND")

    def test_subclass_containers_and_scalars_cannot_bypass_fast_paths(self) -> None:
        class _OneList(list):
            def __len__(self) -> int:
                return 1

        class _SwappedGetItemList(list):
            def __getitem__(self, index):
                return sorted(self)[index]

        class _UnhashableStr(str):
            __hash__ = None

        class _ShortDict(dict):
            def __len__(self) -> int:
                return super().__len__() + 1

        class _LooseInt(int):
            def __le__(self, other) -> bool:
                return True

        class _LyingAbsInt(int):
            def __abs__(self) -> int:
                return 0

        class _BadLeInt(int):
            def __le__(self, other) -> bool:
                raise TypeError("comparison refused")

        with self.subTest(case="one_list_duplicate"):
            dup_auth = copy.deepcopy(self.authority)
            dup_auth["allowed_command_types"] = _OneList(["apply-pause", "apply-pause"])
            with self.assertRaises(M1AError) as ctx:
                validate_authority_attestation(dup_auth)
            self.assertEqual(ctx.exception.code, "E-SCHEMA-DUPLICATE")

        with self.subTest(case="swapped_getitem_order"):
            swapped_auth = copy.deepcopy(self.authority)
            swapped_auth["allowed_command_types"] = _SwappedGetItemList(["reserve-budget", "apply-pause"])
            with self.assertRaises(M1AError) as ctx:
                validate_authority_attestation(swapped_auth)
            self.assertEqual(ctx.exception.code, "E-SCHEMA-INVALID")

        with self.subTest(case="singleton_unhashable_str"):
            with self.assertRaises(M1AError) as ctx:
                canonical._validate_id_set([_UnhashableStr("A-1")], "ids")
            self.assertEqual(ctx.exception.code, "E-SCHEMA-INVALID")

        with self.subTest(case="short_dict_missing_field"):
            short_genesis = _ShortDict(copy.deepcopy(self.genesis))
            del short_genesis["current_pause_epoch"]
            with self.assertRaises(M1AError) as ctx:
                validate_genesis(short_genesis)
            self.assertEqual(ctx.exception.code, "E-SCHEMA-MISSING-FIELD")

        for bad_int in (_LooseInt(2 ** 53), _LyingAbsInt(2 ** 53)):
            with self.subTest(bad_int=type(bad_int).__name__):
                with self.assertRaises(M1AError) as ctx:
                    canonical._check_tree(bad_int)
                self.assertEqual(ctx.exception.code, "E-SCHEMA-BOUND")

        with self.subTest(case="bad_le_int_in_stream_id"):
            bad_stream_genesis = copy.deepcopy(self.genesis)
            bad_stream_genesis["stream_id"] = _BadLeInt(5)
            with self.assertRaises(M1AError) as ctx:
                validate_genesis(bad_stream_genesis)
            self.assertEqual(ctx.exception.code, "E-SCHEMA-INVALID")


class ProjectionSinglePassAndImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.bundles = _load_fixtures()
        cls.projections = [
            copy.deepcopy(case["expected_final_state"])
            for bundle in cls.bundles.values()
            for case in bundle["cases"]
        ]

    def test_validate_projection_validates_each_domain_record_exactly_once(self) -> None:
        total_records = sum(len(proj["records"]) for proj in self.projections)
        self.assertGreater(total_records, 300)
        orig = canonical.validate_domain_record
        calls = 0

        def counted(record):
            nonlocal calls
            calls += 1
            return orig(record)

        with mock.patch.object(canonical, "validate_domain_record", side_effect=counted):
            for proj in self.projections:
                validate_projection(proj)
        self.assertEqual(calls, total_records)

    def test_validate_projection_still_refuses_tampered_record_digest(self) -> None:
        proj = copy.deepcopy(self.projections[0])
        self.assertTrue(proj["records"])
        proj["records"][0]["content_digest"] = "0" * 64
        sealed = seal(proj)
        with self.assertRaises(M1AError) as ctx:
            validate_projection(sealed)
        self.assertEqual(ctx.exception.code, "E-DIGEST-MISMATCH")

    def test_direct_file_load_matches_package_exports(self) -> None:
        spec = importlib.util.spec_from_file_location("v3_canonical_direct_load", CANONICAL_PATH)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        direct = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(direct)
        for name in (
            "M1AError",
            "strict_loads",
            "decode",
            "canonical_bytes",
            "digest",
            "seal",
            "validate_domain_record",
            "validate_event_envelope",
            "validate_command_envelope",
            "validate_receipt",
            "validate_projection",
            "validate_genesis",
            "validate_authority_attestation",
            "validate_policy_fixture",
        ):
            self.assertTrue(hasattr(direct, name), name)
            self.assertTrue(hasattr(canonical, name), name)


if __name__ == "__main__":
    unittest.main()
