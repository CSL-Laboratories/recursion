"""Seeded cross-checks for plugin profiles, workspace snapshots and TBW1 turns."""

from __future__ import annotations

import hashlib
import json
import math
import random
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, fields
from pathlib import Path

CORE = str(Path(__file__).absolute().parents[1] / "core")
if CORE not in sys.path:
    sys.path.insert(0, CORE)

from recursion_core.events import turn_codec as wire
from recursion_core.plugin_security.canonical import (
    CANONICAL_PROFILE_JCS as JCS,
    CANONICAL_PROFILE_V0 as V0,
    canonical,
    parse,
)
from recursion_core.plugin_security.errors import Refused
from recursion_core.workspace import _types as ws
from recursion_core.workspace._flight_schema import _parse_ambient
from recursion_core.workspace._flight_store import (
    _deserialize_bundle_envelope,
    _serialize_bundle_envelope,
)
from recursion_core.workspace._persistence import compute_touched_tree_digest


LIMIT = (1 << 53) - 1
ASCII = ("", "a", "aa", "\x00", "\n", "\x1f", '"', "\\", "\x7f", r"\u007f")
TEXT = ASCII + ("\xe9", "e\u0301", "\u2028", "\ud7ff", "\ue000", "\uffff", "\U0001f600")


def _tree(rng, alphabet, depth=4):
    """Generate nested data with exact numbers and unambiguous JSON string keys."""
    kind = rng.randrange(5) if depth else 0
    if kind == 0:
        return rng.choice((None, True, False, rng.choice(alphabet), rng.randint(-LIMIT, LIMIT)))
    if kind == 1:
        return [_tree(rng, alphabet, depth - 1) for _ in range(rng.randrange(4))]
    keys = rng.sample(alphabet, rng.randrange(4))
    return {key: _tree(rng, alphabet, depth - 1) for key in keys}


def _ordered(value, key):
    if isinstance(value, dict):
        return {k: _ordered(value[k], key) for k in sorted(value, key=key)}
    if isinstance(value, list):
        return [_ordered(v, key) for v in value]
    return value


def _compact(value, *, ascii_only=True):
    return json.dumps(value, ensure_ascii=ascii_only, allow_nan=False, separators=(",", ":"))


def _record(payload, seq=1):
    return dict(seq=seq, turn_id=f"turn-{seq}", kind="turn", at="2024-02-29T12:00:00.123Z",
                payload=payload, refs={})


class CanonicalProperties(unittest.TestCase):
    def assertEncoding(self, value, profile, expected):
        raw = canonical(value, profile=profile)
        self.assertIs(type(raw), bytes)
        self.assertEqual(raw, expected)
        loaded = json.loads(raw)
        self.assertEqual(loaded, value)
        self.assertEqual(canonical(loaded, profile=profile), raw)
        parsed = parse(raw, profile=profile)
        # Plain equality would conflate True, 1 and 1.0.
        self.assertEqual(_compact(_ordered(parsed, None)), _compact(_ordered(loaded, None)))
        self.assertEqual(canonical(parsed, profile=profile), raw)

    def assertRefused(self, operation, value, profile, detail=None):
        with self.assertRaises(Refused) as caught:
            operation(value, profile=profile)
        self.assertEqual(caught.exception.code, "noncanonical_value")
        if detail is not None:
            self.assertEqual(caught.exception.detail, detail)

    def test_nested_utf16_order_against_workspace_code_points(self):
        rng = random.Random(0x8785)
        for case in range(64):
            with self.subTest(case=case):
                lead = rng.choice(TEXT)
                # Force a different order even when keys start with the same emoji.
                chars = ["\ud7ff", "\U00010000", "\U0001f600", "\U0010ffff", "\ue000", "\uffff",
                         chr(rng.randrange(0x10001, 0x1f600)), chr(rng.randrange(0xe001, 0xffff))]
                keys = [lead + c for c in chars]
                rng.shuffle(keys)
                inner = {k: [i, _tree(rng, TEXT, 2)] for i, k in enumerate(keys)}
                value = {keys[0]: [inner], keys[1]: "e\u0301", "": "\xe9"}
                ordered = _ordered(value, lambda s: s.encode("utf-16-be"))
                expected = _compact(ordered, ascii_only=False).encode("utf-8")
                self.assertEncoding(value, JCS, expected)
                self.assertEqual(canonical(_ordered(value, None), profile=JCS), expected)
                self.assertNotEqual(list(ordered[keys[0]][0]), sorted(keys))
                ascii_bytes = _compact(_ordered(value, None)).encode("ascii")
                self.assertEqual(ws.canonical_json(value).encode("ascii"), ascii_bytes)
                self.assertEqual(wire.canonical(value), ascii_bytes)
                self.assertRefused(canonical, value, V0)

    def test_v0_subset_survives_workspace_and_event_serialization(self):
        rng = random.Random(0xC510)
        for case in range(96):
            with self.subTest(case=case):
                if case % 2:
                    value = {"z": [_tree(rng, ASCII), case], "a": [r"\u007f", "\x7f", False, None]}
                else:
                    value = {"z": [_tree(rng, ASCII[:8]), case], "a": [True, -LIMIT, LIMIT]}
                ordered = _ordered(value, None)
                raw = _compact(ordered, ascii_only=False).encode("ascii")
                self.assertEncoding(value, V0, raw)
                self.assertEqual(canonical(value), raw)
                self.assertEqual(canonical(value, profile=JCS), raw)
                event = wire.canonical(value)
                self.assertEqual(event, _compact(ordered).encode("ascii"))
                self.assertEqual(event, ws.canonical_json(value).encode("ascii"))
                if case % 2:
                    self.assertNotEqual(event, raw)
                    self.assertRefused(parse, event, V0, "not in canonical form")
                else:
                    self.assertEqual(event, raw)
                    self.assertEqual(parse(event), value)
                self.assertRefused(parse, _compact(value, ascii_only=False).encode("ascii"), V0,
                                   "not in canonical form")
                self.assertEqual(canonical(parse(event, profile=JCS)), raw)
                self.assertEqual(canonical(ws.clone_json_value(value)), raw)

    def test_exact_integer_and_float_pairs(self):
        rng = random.Random(0x53)
        samples = [-LIMIT, -1, 0, 1, LIMIT] + [rng.randint(-LIMIT, LIMIT) for _ in range(64)]
        for n in samples:
            with self.subTest(n=n):
                digits = str(n).encode("ascii")
                self.assertEncoding(n, V0, digits)
                self.assertEncoding([n, float(n)], JCS, b"[" + digits + b"," + digits + b"]")
                self.assertRefused(canonical, [float(n)], V0)
                self.assertRefused(parse, digits + b".0", V0)
                self.assertEqual(wire.canonical([n, float(n)]), b"[" + digits + b"," + digits + b".0]")

    def test_binary64_spelling_and_signed_zero(self):
        for number, token in (
            (-0.0, b"0"), (0.0, b"0"), (math.nextafter(0.0, 1.0), b"5e-324"),
            (1e-7, b"1e-7"), (-1e-6, b"-0.000001"), (1e21, b"1e+21"),
            (math.nextafter(1.0, 0.0), b"0.9999999999999999"),
            (math.nextafter(1.0, 2.0), b"1.0000000000000002"),
            (sys.float_info.max, b"1.7976931348623157e+308"),
        ):
            with self.subTest(number=number):
                self.assertEncoding({"x": [number]}, JCS, b'{"x":[' + token + b"]}")
                self.assertRefused(canonical, number, V0)
        self.assertEqual(ws.canonical_json([-0.0, 0, 0.0]), "[-0.0,0,0.0]")
        self.assertEqual(wire.canonical(ws.clone_json_value([-0.0])), b"[-0.0]")

    def test_seeded_fractional_values_keep_all_bits(self):
        rng = random.Random(0xF10A7)
        for case in range(80):
            with self.subTest(case=case):
                # Odd numerators below 2**53 give exact, non-integral binary fractions.
                numerator = rng.randrange(1, 2**53, 2)
                number = math.ldexp(numerator, -rng.randint(1, 1022))
                if case % 2:
                    number = -number
                mixed = {"n": [number, -0.0, case], "data": _tree(rng, TEXT)}
                raw = canonical(mixed, profile=JCS)
                for decoded in (json.loads(raw), parse(raw, profile=JCS)):
                    self.assertEqual(decoded["n"][0].hex(), number.hex())
                    self.assertIs(type(decoded["n"][1]), int)
                    self.assertEqual(decoded["n"][1:], [0, case])
                    self.assertEqual(decoded["data"], mixed["data"])
                    self.assertEqual(canonical(decoded, profile=JCS), raw)
                self.assertRefused(canonical, number, V0)

    def test_large_integer_tokens_and_integral_floats(self):
        # JCS emits decimal digits for these binary64 values. The plugin reader
        # bounds integer tokens, so retain binary64 on this round trip.
        for n in (2**53, -(2**53), 10**20, -(10**20)):
            with self.subTest(n=n):
                raw = str(n).encode("ascii")
                for profile in (JCS, V0):
                    self.assertRefused(canonical, n, profile)
                    self.assertRefused(parse, raw, profile)
                self.assertEqual(canonical(float(n), profile=JCS), raw)
                self.assertEqual(canonical(json.loads(raw, parse_int=float), profile=JCS), raw)
                self.assertRefused(canonical, float(n), V0)

    def test_nested_bad_values_and_non_string_keys(self):
        for bad, reason in (
            (math.nan, "NONFINITE"), (math.inf, "NONFINITE"), (-math.inf, "NONFINITE"),
            ("x\ud800", "LONE_SURROGATE"), ({"\udfff": 1}, "LONE_SURROGATE"),
            ({1: "a"}, "ID_NOT_STRING"), ({False: 2}, "ID_NOT_STRING"), ({None: 0}, "ID_NOT_STRING"),
        ):
            with self.subTest(bad=bad):
                value = {"outer": [0, {"inner": bad}]}
                self.assertRefused(canonical, value, JCS, "E_JCS_" + reason)
                self.assertRefused(canonical, value, V0)
                if reason == "NONFINITE":
                    for encode in (ws.canonical_json, ws.clone_json_value, wire.canonical):
                        with self.assertRaises(ValueError):
                            encode(value)

    def test_strict_readers_reject_malformed_nested_data(self):
        for raw in (b'{"x":[NaN]}', b'[Infinity]', b'[-Infinity]', b'[1e309]',
                    br'["\udfff"]', br'{"\ud800":0}', br'[{"a":1,"\u0061":2}]'):
            for profile in (V0, JCS):
                with self.subTest(raw=raw, profile=profile):
                    self.assertRefused(parse, raw, profile)

    def test_profile_depth_applies_to_both_directions(self):
        for profile, limit in ((JCS, 64), (V0, 32)):
            with self.subTest(profile=profile):
                value = 1
                for i in range(limit):
                    value = [value] if i % 2 else {"x": value}
                self.assertEncoding(value, profile, wire.canonical(value))
                self.assertRefused(canonical, [value], profile)
                self.assertRefused(parse, wire.canonical([value]), profile)


class WorkspaceProperties(unittest.TestCase):
    def test_frozen_models_share_only_immutable_defaults(self):
        for model in (ws.AmbientBoundary, ws.EvidenceProvenance, ws.PromotionPolicy):
            left, right = model(), model()
            for field in fields(model):
                with self.subTest(model=model.__name__, field=field.name):
                    value = getattr(left, field.name)
                    other = getattr(right, field.name)
                    self.assertEqual(value, other)
                    if value is other:
                        self.assertIn(type(value), (tuple, str, float, bool, int, type(None)))
                        if type(value) is tuple:
                            self.assertEqual(value, ())
                    with self.assertRaises(FrozenInstanceError):
                        setattr(left, field.name, other)

    def test_ambient_normalization_digest_and_schema_round_trip(self):
        rng = random.Random(0xABCD)
        for case in range(48):
            with self.subTest(case=case):
                names = ["read", "write", "\U0001f680", "\ue001", f"task-{case}"]
                rng.shuffle(names)
                flags = {k: bool(rng.getrandbits(1)) for k in names}
                env = {"LANG": rng.choice(names), "APP_TOKEN": f"sample-{case}"}
                data = dict(permissions=names + names[:2], feature_flags=flags,
                            env_boundary=env, target_constraints={"target": names[0]})
                ambient = ws.AmbientBoundary.create(**data)
                expected = dict(data, permissions=sorted(names))
                self.assertEqual(ambient.to_dict(), expected)
                self.assertEqual(ambient.feature_flags, tuple(sorted(flags.items())))
                digest = hashlib.sha256(wire.canonical(expected)).hexdigest()
                self.assertEqual(ambient.digest(), digest)
                for raw in (wire.canonical(expected), canonical(expected, profile=JCS)):
                    restored, error = _parse_ambient(json.loads(raw))
                    self.assertIsNone(error)
                    self.assertEqual(restored, ambient)
                    self.assertEqual(restored.digest(), digest)
                    self.assertEqual(ws.AmbientBoundary.create(**restored.to_dict()), ambient)
                hidden = ambient.to_dict(redact_env_secrets=True)
                self.assertEqual(hidden, dict(expected, env_boundary=dict(env, APP_TOKEN="<redacted>")))
                flags.clear()
                env.clear()
                data["permissions"].clear()
                hidden["permissions"].clear()
                hidden["target_constraints"].clear()
                self.assertEqual(ambient.digest(), digest)

    def test_default_exports_and_updates_are_isolated(self):
        left, right = ws.AmbientBoundary(), ws.AmbientBoundary()
        empty = dict(permissions=[], feature_flags={}, env_boundary={}, target_constraints={})
        exported = left.to_dict()
        exported["permissions"].append("read")
        for field in ("feature_flags", "env_boundary", "target_constraints"):
            exported[field]["a"] = True
        self.assertEqual(left.to_dict(), empty)
        self.assertEqual(right.to_dict(), empty)
        first = left.with_updates(permissions=["read"], feature_flags={"b": True},
                                  env_boundary={"LANG": "C"}, target_constraints={"os": "any"})
        second = first.with_updates(permissions=["write"], feature_flags={"a": True, "b": False},
                                    env_boundary={"LANG": "en"})
        self.assertEqual(second.to_dict(), dict(permissions=["write"], feature_flags={"a": True, "b": False},
                                                env_boundary={"LANG": "en"}, target_constraints={"os": "any"}))
        self.assertEqual(first.to_dict(), dict(permissions=["read"], feature_flags={"b": True},
                                               env_boundary={"LANG": "C"}, target_constraints={"os": "any"}))
        self.assertEqual(left.to_dict(), empty)
        self.assertEqual(right.to_dict(), empty)
        with self.assertRaises(FrozenInstanceError):
            first.permissions = ()

    def test_ambient_reader_rejects_types_before_coercion(self):
        bad_fields = {
            "permissions": ("read", [1], [False], ["\ud800"]),
            "feature_flags": ([], {1: False}, {"a": 1}, {"a": "false"}),
            "env_boundary": (True, {"a": None}, {3: "v"}),
            "target_constraints": (42, {"a": []}, {"a": "\udfff"}),
        }
        for field, values in bad_fields.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    raw = ws.AmbientBoundary().to_dict()
                    raw[field] = value
                    self.assertEqual(_parse_ambient(raw), (None, {
                        "code": "request_invalid", "detail": "ambient_" + field,
                    }))

    def test_policy_rate_excludes_booleans_nonfinite_and_outside_endpoints(self):
        for bad in (True, False, None, "0.5", [], math.nan, math.inf, -math.inf,
                    math.nextafter(0.0, -1.0), math.nextafter(1.0, 2.0)):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "hard_pass_sample_rate"):
                ws.PromotionPolicy(hard_pass_sample_rate=bad)
        for rate in (0, 0.5, 1):
            policy = ws.PromotionPolicy(hard_pass_sample_rate=rate)
            self.assertEqual(policy.hard_pass_sample_rate, rate)
            with self.assertRaises(FrozenInstanceError):
                policy.hard_pass_sample_rate = 0.25

    def test_step_export_splits_shared_children_across_clone_depths(self):
        for depth in (0, 29, 30, 31, 32, 33, 40):
            with self.subTest(depth=depth):
                shared = {"v": [True, -0.0, "\U00010000"]}
                branch = (shared, shared)
                for _ in range(depth):
                    branch = [branch]
                step = ws.ToolStep(1, "turn-1", "read", None, {"a": branch}, "ok")
                original = wire.canonical(step.args)
                one, two = step.to_dict(), step.to_dict()
                self.assertEqual(one["args"], json.loads(original))
                self.assertEqual(wire.canonical(one["args"]), original)
                pair = one["args"]["a"]
                for _ in range(depth):
                    pair = pair[0]
                self.assertIs(type(pair), list)
                pair[0]["v"].clear()
                self.assertEqual(pair[1]["v"], [True, -0.0, "\U00010000"])
                self.assertEqual(wire.canonical(two["args"]), original)
                self.assertEqual(wire.canonical(step.args), original)
                shared["v"].append(None)
                self.assertEqual(wire.canonical(two["args"]), original)
                with self.assertRaises(AttributeError):
                    step.output = "edited"

    def test_seeded_steps_survive_turn_frame_chain(self):
        rng = random.Random(0x7B01)
        previous = wire.GENESIS
        for seq in range(1, 41):
            with self.subTest(seq=seq):
                args = {"data": _tree(rng, TEXT), "ratio": rng.random(), "zero": -0.0}
                output = f"{seq}\r\n\U0001f600" + rng.choice(TEXT)
                step = ws.ToolStep(seq, f"turn-{seq}", "probe", None, args, output, exit_code=seq % 2)
                record = _record(step.to_turn_payload("run"), seq)
                frame = wire.encode_frame(record, previous)
                decoded = wire.decode_frame(frame, previous)
                self.assertEqual(decoded, record)
                self.assertEqual(wire.encode_frame(decoded, previous), frame)
                payload = decoded["payload"]
                self.assertEqual(payload["args_json"].encode("ascii"), wire.canonical(args))
                self.assertEqual(json.loads(payload["args_json"]), step.to_dict()["args"])
                self.assertEqual(payload["output"], output)
                self.assertEqual(payload["output_sha256"], hashlib.sha256(output.encode("utf-8")).hexdigest())
                self.assertEqual(payload["step_index"], seq)
                self.assertEqual(payload["exit_code"], seq % 2)
                previous = hashlib.sha256(frame).digest()

    def test_turn_fields_are_checked_on_encode(self):
        for field, bad, reason in (
            ("seq", True, "seq_not_an_int"), ("seq", 1.0, "seq_not_an_int"),
            ("turn_id", 1, "turn_id_invalid"), ("payload", [], "payload_not_an_object"),
            ("payload", {"args": [{0: "a"}]}, "key_not_text"),
            ("payload", {"args": [math.inf]}, "float_not_finite"),
        ):
            with self.subTest(field=field, bad=bad):
                with self.assertRaises(wire.TurnFrameError) as caught:
                    wire.encode_frame(dict(_record({}), **{field: bad}), wire.GENESIS)
                self.assertEqual(caught.exception.reason, reason)

    def test_detached_bundle_round_trip_and_copy_on_update(self):
        rng = random.Random(0xB17E)
        options = dict(hmac_key=bytes(range(32)), source="local", recorded_seq=7,
                       recorded_at=123.25, promoted=True, promotion_reason="sample")
        for case in range(16):
            with self.subTest(case=case):
                blob = rng.randbytes(case + 1)
                sha = hashlib.sha256(blob).hexdigest()
                blobs = {sha: blob}
                before, after = {"/a": None}, {"/a": sha}
                pre = compute_touched_tree_digest(before, blobs)
                post = compute_touched_tree_digest(after, blobs)
                boundary = ws.BoundarySnapshot(pre, post, pre, post, 0, 1, 1, (), ("/a",),
                                               {}, before, after, blobs)
                ambient = ws.AmbientBoundary.create(permissions=["write"], env_boundary={"LANG": "en"})
                step = ws.ToolStep(1, "turn-1", "vfs.write", "/a", {"data": [_tree(rng, TEXT)]},
                                   "done \u2603", post_blob_sha256=sha)
                bundle = ws.FlightBundle(ws.BUNDLE_SCHEMA, f"run-{case}", "pass", True, ambient,
                                         boundary, (step,), assistant_claim="done", partial_workspace=True)
                seqs = [1, 2, 3]
                updated = bundle.with_persisted_seqs(seqs)
                seqs.clear()
                self.assertEqual(bundle.persisted_turn_seqs, ())
                self.assertEqual(updated.persisted_turn_seqs, (1, 2, 3))
                with self.assertRaises(FrozenInstanceError):
                    bundle.steps = ()
                raw = _serialize_bundle_envelope("sample", updated, **options)
                self.assertEqual(raw, wire.canonical(json.loads(raw)) + b"\n")
                restored, rubric, meta = _deserialize_bundle_envelope("sample", raw, hmac_key=options["hmac_key"])
                self.assertIsNone(rubric)
                self.assertEqual(meta["recorded_seq"], 7)
                self.assertEqual(restored, updated)
                self.assertEqual(_serialize_bundle_envelope("sample", restored, **options), raw)
                restored.steps[0].args["data"].clear()
                restored.boundary.content_blobs.clear()
                self.assertEqual(_serialize_bundle_envelope("sample", updated, **options), raw)


class ConcurrentProperties(unittest.TestCase):
    def test_shared_inputs_produce_independent_exports_and_stable_bytes(self):
        workers = 8
        start = threading.Barrier(workers, timeout=30)
        rng = random.Random(0x314)
        ambient = ws.AmbientBoundary.create(permissions=["read"], feature_flags={"fast": True})
        steps = []
        for index in range(workers):
            args = {"tree": _tree(rng, ASCII), "items": [index, "\x7f"]}
            steps.append(ws.ToolStep(index, f"turn-{index}", "read", None, args, "\U0001f600"))
        baseline = [step.to_dict() for step in steps]
        expected = [canonical(doc["args"]) for doc in baseline]
        self.assertEqual(len(set(expected)), workers)

        def exercise(worker):
            start.wait()
            rows = []
            for offset in range(32):
                index = (worker + offset) % workers
                step = steps[index]
                doc = step.to_dict()
                boundary = ambient.to_dict()
                doc["args"]["items"].append(worker)
                boundary["permissions"].append(str(worker))
                raw = canonical(step.args)
                jcs = canonical(step.to_dict(), profile=JCS)
                rows.append((index, raw, parse(raw), parse(jcs, profile=JCS), doc["args"]["items"],
                             boundary["permissions"], ws.canonical_json(step.args)))
            return rows

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(exercise, i) for i in range(workers)]
            for worker, future in enumerate(futures):
                rows = future.result(timeout=60)
                self.assertEqual(len(rows), 32)
                for index, raw, parsed, doc, items, permissions, text in rows:
                    with self.subTest(worker=worker, index=index):
                        self.assertEqual(raw, expected[index])
                        self.assertEqual(parsed, baseline[index]["args"])
                        self.assertEqual(doc, baseline[index])
                        self.assertEqual(items, [index, "\x7f", worker])
                        self.assertEqual(permissions, ["read", str(worker)])
                        self.assertEqual(text.encode("ascii"), wire.canonical(parsed))
        self.assertEqual([step.to_dict() for step in steps], baseline)
        self.assertEqual(ambient.permissions, ("read",))


if __name__ == "__main__":
    unittest.main()
