"""Exact types and bounds at the authority, breaker, canonical and signature-policy entry points.

Each test drives a public entry point with a value that answers comparisons itself, aliases another
key, or stands for far more work than its size. The signature verdict is simulated (no key and no
``cryptography`` here), so nothing in this file is evidence that a signature verifies.
"""

from __future__ import annotations

import enum
import importlib
import os
import subprocess
import sys
import threading
import unittest
from itertools import islice
from pathlib import Path
from unittest import mock

from recursion_core.plugin_security import _signature_policy as policy
from recursion_core.control import recovery
from recursion_core.plugin_security import approval, authority, breaker
from recursion_core.plugin_security.canonical import (
    CANONICAL_PROFILE_JCS, CANONICAL_PROFILE_V0, MAX_INT, canonical, check_value, parse,
)
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.tests.support import effect, profile, scope_of, temp_dir

# The package exports a function named ``canonical`` over the submodule attribute.
canonical_module = importlib.import_module("recursion_core.plugin_security.canonical")
CORE = Path(__file__).resolve().parents[3]
CONN, RUN, PLUGIN = "conn-a", "7", "demo.plugin"


class AgreesText(str):
    """A ``str`` that says it equals everything, as a plugin's own class can."""

    __hash__ = str.__hash__

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False


class AgreesDict(dict):
    __eq__, __ne__ = AgreesText.__eq__, AgreesText.__ne__


class AlwaysInRange(float):
    """A ``float`` that passes any range check."""

    def __gt__(self, other: object) -> bool:
        return True

    __le__ = __lt__ = __ge__ = __gt__


class HashesApart(str):
    """Equal to its text, and in no set that holds it."""

    def __hash__(self) -> int:
        return hash(("apart", str(self)))


REFUSED_REASONS = ("signer_key_revoked", "signer_key_id_collision")


class Simulated:
    """Stands in for the installer's key: a public half in the right form, and a verdict that is not real."""

    public = "11" * 32

    def sign(self, message: bytes) -> str:
        return "22" * 64


class _Base(unittest.TestCase):
    def refused(self, code: str, call, *args, **kwargs) -> Refused:
        with self.assertRaises(Refused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception


class AuthorityTests(_Base):
    def setUp(self) -> None:
        for name, answer in (("parse_public_key", None), ("key_id", "ed25519:simulated"), ("verify", True)):
            patcher = mock.patch.object(authority, name, return_value=answer)
            patcher.start()
            self.addCleanup(patcher.stop)
        path = os.path.join(temp_dir(self), "ledger.sqlite3")
        authority.create_ledger(path, Simulated.public)
        self.clock = lambda: 1_000
        self.auth = authority.Authority(Simulated.public, path, lambda: self.clock())
        self.addCleanup(self.auth.close)
        self.envelope = profile(Simulated())
        self.keys = 0

    def charge(self, envelope=None, **changes) -> dict:
        self.keys += 1
        body = self.envelope["profile"]
        call = dict(plugin_id=PLUGIN, artifact_sha256=body["artifact_sha256"], scope=scope_of(),
                    kind="order.submit", provider=body["provider"], model_version=body["model_version"],
                    currency="USD", amount_minor=1, idempotency_key=f"key-{self.keys}")
        return self.auth.charge(envelope or self.envelope, **{**call, **changes})

    def test_a_str_subclass_cannot_claim_the_signed_value(self) -> None:
        for field, code in (("plugin_id", "profile_plugin_mismatch"), ("artifact_sha256", "profile_plugin_mismatch"),
                            ("provider", "profile_model_mismatch"), ("model_version", "profile_model_mismatch"),
                            ("kind", "profile_action_not_permitted"), ("currency", "profile_currency_mismatch")):
            with self.subTest(field=field):
                self.refused(code, self.charge, **{field: AgreesText("not-what-was-signed")})
        self.assertEqual(self.charge()["spent_minor"], 1)  # none of them was charged

    def test_a_scope_cannot_claim_the_signed_scope(self) -> None:
        live = scope_of()
        for name, scope in (("dict subclass", AgreesDict(live, environment="live")),
                            ("member", {**live, "environment": AgreesText("live")}),
                            ("list", list(live.items())), ("none", None)):
            with self.subTest(scope=name):
                self.refused("profile_scope_mismatch", self.charge, scope=scope)
        self.assertEqual(self.charge()["spent_minor"], 1)

    def test_a_signed_null_does_not_match_a_missing_value(self) -> None:
        for field in ("plugin_id", "artifact_sha256"):
            with self.subTest(field=field):
                envelope = profile(Simulated(), profile_id=f"null-{field[:6]}")
                envelope["profile"][field] = None
                self.refused("profile_plugin_mismatch", self.charge, envelope, **{field: None})

    def test_a_clock_that_raises_is_clock_invalid(self) -> None:
        for name, clock in (("inf", lambda: int(float("inf"))), ("nan", lambda: int(float("nan")))):
            with self.subTest(clock=name):
                self.clock = clock
                self.refused("clock_invalid", self.charge)

    def test_the_envelope_is_read_from_a_private_copy(self) -> None:
        real, envelope = authority.canonical, dict(self.envelope)

        def racing(value: object) -> bytes:
            envelope.pop("signature", None)  # what another thread can do while the profile is encoded
            return real(value)

        with mock.patch.object(authority, "canonical", racing):
            self.assertEqual(self.charge(envelope)["spent_minor"], 1)


class BreakerTests(_Base):
    def setUp(self) -> None:
        self.path = os.path.join(temp_dir(self), "breaker.sqlite3")
        breaker.create_breaker_store(self.path)
        self.now = 1_000.0
        self.breaker = self.open()
        self.breaker.bind_run(RUN, CONN, PLUGIN, "prov", "model-1")

    def open(self, **changes) -> breaker.ConnectionBreaker:
        opened = breaker.ConnectionBreaker(self.path, clock=lambda: self.now, **changes)
        self.addCleanup(opened.close)
        return opened

    def test_check_takes_only_exact_ids(self) -> None:
        check = self.breaker.check
        self.refused("run_not_owned", check, RUN, CONN, AgreesText("other.plugin"))
        self.breaker.report(CONN, "plan_limit")
        self.refused("run_connection_mismatch", check, RUN, AgreesText("conn-healthy"), PLUGIN)
        self.refused("connection_tripped", check, RUN, CONN, PLUGIN)

    def test_check_refuses_a_run_id_sqlite_would_convert_or_reject(self) -> None:
        for name, run_id in (("int alias", 7), ("subclass", AgreesText(RUN)), ("huge int", 10**400), ("list", [RUN]),
                             ("surrogate", "\ud800")):
            with self.subTest(run_id=name):
                self.refused("run_unknown", self.breaker.check, run_id, CONN, PLUGIN)
        self.assertEqual(self.breaker.check(RUN, CONN, PLUGIN), {"provider": "prov", "model_version": "model-1"})

    def test_tripped_answers_any_text_and_refuses_anything_else(self) -> None:
        self.breaker.report(CONN, "plan_limit")
        self.breaker.report("7", "plan_limit")
        for name, connection in (("int alias", 7), ("none", None), ("bytes", b"7"), ("huge int", 10**400), ("list", [])):
            with self.subTest(connection=name):
                self.refused("invalid_connection", self.breaker.tripped, connection)
        for connection in ("conn-b", "", CONN + " ", CONN + "\x00", "\ud800"):
            with self.subTest(connection=ascii(connection)):
                self.assertIs(self.breaker.tripped(connection), False)
        self.assertIs(self.breaker.tripped(CONN), True)

    def test_the_connection_refusal_has_a_recovery_row(self) -> None:
        code = self.refused("invalid_connection", self.breaker.tripped, 7).code
        row = recovery.lookup(code)
        self.assertEqual((row["code"], row["audience_hint"]), (code, recovery.OPERATOR))
        self.assertIn("connection id", row["summary"])

    def test_a_lease_length_cannot_answer_its_own_range_check(self) -> None:
        for name, bad in (("nan", AlwaysInRange("nan")), ("negative", AlwaysInRange(-5.0)), ("zero", AlwaysInRange(0))):
            with self.subTest(lease=name), self.assertRaises(ValueError):
                self.open(probe_lease_seconds=bad)
        self.open(probe_lease_seconds=5)
        self.open(probe_lease_seconds=0.5)

    def test_a_lease_that_rounds_away_is_not_handed_out(self) -> None:
        self.breaker.report(CONN, "plan_limit")
        for now, seconds in ((1_000.0, 1e-300), (1e300, 300.0)):
            with self.subTest(now=now, seconds=seconds):
                self.now = now
                opened = self.open(probe_lease_seconds=seconds)
                with self.assertRaises(ValueError):
                    opened.begin_probe(CONN)
        self.now = 1_000.0
        lease = self.breaker.begin_probe(CONN)  # the refused probes left no claim behind
        self.assertIs(self.breaker.reset_after_probe(CONN, lease, True), True)


# Run in a child with a timeout: before the bound, neither call returned.
_FANOUT = """
import sys
from recursion_core.plugin_security import approval
from recursion_core.plugin_security.canonical import canonical
from recursion_core.plugin_security.errors import Refused
def fan(node, wrap):
    for _ in range(28): node = wrap(node)
    return node
effect = dict(schema="csl-effect/vNext", payload={"p": fan([], lambda n: [n, n])})
for call, value in ((canonical, fan([], lambda n: [n, n])), (canonical, fan((), lambda n: (n, n))),
                    (canonical, fan({}, lambda n: {"a": n, "b": n})), (approval.check_effect, effect)):
    try: call(value)
    except Refused as refusal: print(refusal.code)
"""


class CanonicalTests(_Base):
    def test_shared_containers_cannot_multiply_the_work(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(CORE)}
        try:
            done = subprocess.run([sys.executable, "-B", "-c", _FANOUT], env=env, capture_output=True, text=True,
                                  timeout=25, check=False)
        except subprocess.TimeoutExpired:
            self.fail("a 28-level value with shared members was walked in full")
        self.assertEqual(done.stdout.split(), ["noncanonical_value"] * 3 + ["effect_noncanonical"], done.stderr)

    def test_ordinary_sharing_and_large_flat_values_are_still_written(self) -> None:
        shared = {"k": [1, "x"]}
        self.assertEqual(canonical([shared, shared]), b'[{"k":[1,"x"]},{"k":[1,"x"]}]')
        flat = list(range(100_000))
        self.assertEqual(parse(canonical(flat)), flat)
        self.assertEqual(canonical({"b": MAX_INT, "a": (True, None)}), b'{"a":[true,null],"b":9007199254740991}')

    def test_a_metaclass_cannot_replace_the_refusal(self) -> None:
        class Hostile(type):
            @property
            def __name__(cls) -> str:
                raise KeyError("name")

        class Value(metaclass=Hostile):
            pass

        self.assertEqual(self.refused("noncanonical_value", canonical, Value()).detail, "Value")
        self.assertEqual(self.refused("noncanonical_value", canonical, {"a": [Value()]}).detail, "Value")
        self.refused("effect_noncanonical", approval.check_effect, effect(payload={"a": Value()}))

    def test_a_profile_name_is_an_exact_str(self) -> None:
        class Form(str, enum.Enum):
            V0 = CANONICAL_PROFILE_V0

        for name, form in (("agrees", AgreesText(CANONICAL_PROFILE_JCS)), ("enum", Form.V0)):
            with self.subTest(profile=name):
                self.assertEqual(self.refused("noncanonical_value", canonical, 1, profile=form).detail, "E_JCS_PROFILE")
                self.assertEqual(self.refused("noncanonical_value", parse, b"1", profile=form).detail, "E_JCS_PROFILE")
        self.assertEqual(canonical(1, profile=CANONICAL_PROFILE_V0), b"1")


def flat(count: int) -> bytes:
    return b"[" + b",".join([b"0"] * count) + b"]"


def fan(levels: int) -> list:
    """Few containers that stand for ``2 ** levels`` leaves."""
    node: list = []
    for _ in range(levels):
        node = [node, node]
    return node


def in_thread(call) -> None:
    """Run ``call`` to its end in a second thread, so the change lands at one known point of the first."""
    thread = threading.Thread(target=call)
    thread.start()
    thread.join(10)
    if thread.is_alive():
        raise AssertionError("the second thread did not finish")


class ItemLimitTests(_Base):
    """``canonical``, ``check_value`` and ``parse`` stop at the same item."""

    def too_many(self, call, *args) -> None:
        self.assertEqual(self.refused("noncanonical_value", call, *args).detail, "too many items")

    def test_parse_and_canonical_agree_at_the_real_limit(self) -> None:
        limit = canonical_module._MAX_ITEMS
        self.assertEqual(limit, 1_048_576)
        raw = flat(limit)
        value = parse(raw)
        self.assertEqual(len(value), limit)
        self.assertEqual(canonical(value), raw)
        value.append(0)
        self.too_many(canonical, value)
        self.too_many(parse, flat(limit + 1))

    def test_every_shape_is_counted_the_same_way(self) -> None:
        shared = [1, 2]
        for name, at, over in (
                ("list", [0] * 8, [0] * 9),
                ("dict", {str(n): n for n in range(8)}, {str(n): n for n in range(9)}),
                ("nested", {"a": [1, 2, {"b": None}], "c": [[]]}, {"a": [1, 2, {"b": None}], "c": [[0, 0]]}),
                ("shared", [shared, shared, 0, 0], [shared, shared, shared]),
                ("tuple", ((1, 2, 3), (4, 5, 6)), ((1, 2, 3), (4, 5, 6, 7)))):
            with self.subTest(shape=name):
                raw = canonical(over)  # written under the real limit, so ``parse`` meets it whole
                with mock.patch.object(canonical_module, "_MAX_ITEMS", 8):
                    check_value(at)
                    self.assertEqual(canonical(parse(canonical(at))), canonical(at))
                    for call, value in ((check_value, over), (canonical, over), (parse, raw)):
                        self.too_many(call, value)

    def test_the_callers_containers_are_read_once(self) -> None:
        live, real = {"a": [1.5]}, canonical_module._snapshot
        def snapshot(value, depth=0, left=None):
            if depth:
                return real(value, depth, left)
            in_thread(lambda: live.update(a=[1]))  # 1.5 is refused if anything read ``live`` before this
            copied = real(value)
            in_thread(lambda: live.update(a=fan(12), b=2.5))  # and this if anything reads it afterwards
            return copied

        with (mock.patch.object(canonical_module, "_MAX_ITEMS", 8),
              mock.patch.object(canonical_module, "_snapshot", snapshot)):
            self.assertEqual(canonical(live), b'{"a":[1]}')
        self.assertIn("b", live)

    def test_a_container_replaced_before_the_copy_is_still_counted(self) -> None:
        live, real, visited = {"a": [1]}, canonical_module._snapshot, []

        def snapshot(value, depth=0, left=None):
            if not visited:
                in_thread(lambda: live.update(a=fan(12)))
            visited.append(depth)
            return real(value, depth, left)

        with (mock.patch.object(canonical_module, "_MAX_ITEMS", 8),
              mock.patch.object(canonical_module, "_snapshot", snapshot)):
            self.too_many(canonical, live)
        self.assertGreater(len(visited), 1)
        self.assertLessEqual(len(visited), 8 + 1)  # the value itself, then at most one visit for each item

    def test_a_value_that_grows_while_it_is_checked_is_refused_at_the_limit(self) -> None:
        for call in (check_value, canonical):
            live, real, visited = [[0], 0], check_value, []

            def growing(value, depth=0):
                visited.append(depth)
                if len(visited) < 200:  # without a limit the walk would end only here
                    in_thread(lambda: live.append(0))
                return real(value, depth)

            with (self.subTest(call=call.__name__), mock.patch.object(canonical_module, "_MAX_ITEMS", 8),
                  mock.patch.object(canonical_module, "check_value", growing)):
                self.too_many(call, live)
                self.assertGreater(len(visited), 1)
                self.assertLessEqual(len(visited), 8 + 1)

    def test_a_dict_that_grows_after_the_size_check_is_copied_only_up_to_the_limit(self) -> None:
        live, real, sizes, copied = {str(n): n for n in range(8)}, canonical_module._take, [], []

        def size(value) -> int:
            count = len(value)
            if value is live and not sizes:  # the answer is 8, and the dict holds 16 by the time it is used
                sizes.append(count)
                in_thread(lambda: live.update({str(n): n for n in range(8, 16)}))
            return count

        def taking(entries, stop):
            for entry in islice(entries, stop):
                copied.append(entry)
                yield entry

        def take(value, left) -> None:
            self.assertLessEqual(len(value), 8)
            real(value, left)

        with (mock.patch.object(canonical_module, "_MAX_ITEMS", 8),
              mock.patch.object(canonical_module, "len", size, create=True),
              mock.patch.object(canonical_module, "islice", taking, create=True),
              mock.patch.object(canonical_module, "_take", take)):
            self.too_many(canonical, live)
        self.assertEqual((sizes, len(live), len(copied)), ([8], 16, 8))

    def test_a_dict_that_grows_during_the_copy_is_refused(self) -> None:
        for at in (4, 8):  # between two members, and between the last one and the look past the limit
            live, copied = {str(n): n for n in range(8)}, []

            def growing(entries, stop):
                for entry in islice(entries, stop):
                    copied.append(entry)
                    yield entry
                    if len(copied) == at:
                        in_thread(lambda: live.update({str(n): n for n in range(8, 16)}))

            with (self.subTest(at=at), mock.patch.object(canonical_module, "_MAX_ITEMS", 8),
                  mock.patch.object(canonical_module, "islice", growing, create=True)):
                self.assertEqual(self.refused("noncanonical_value", canonical, live).detail,
                                 "changed or unencodable value")
                self.assertEqual((len(copied), len(live)), (at, 16))


class SignaturePolicyTests(_Base):
    def enforce(self, mode: str, present: object, trust: object, reason: object) -> None:
        policy.enforce_signature_policy(policy=mode, signature_present=present, trust_state=trust, reason=reason)

    def test_a_reason_with_its_own_hash_does_not_slip_past_the_revoked_set(self) -> None:
        for reason in REFUSED_REASONS:
            with self.subTest(reason=reason):
                self.refused("signature_invalid", self.enforce, policy.ALLOW_MISSING, False, "unsigned",
                             HashesApart(reason))

    def test_a_revoked_or_colliding_key_is_refused_even_when_called_signed(self) -> None:
        for reason in REFUSED_REASONS:
            with self.subTest(reason=reason):
                self.refused("signature_invalid", self.enforce, policy.REQUIRE_SIGNED, True, "signed", reason)

    def test_a_malformed_verdict_is_refused(self) -> None:
        for args in ((True, AgreesText("unsigned"), "signature_invalid"), (0, "unsigned", "signature_invalid"),
                     (False, "unsigned", ["signer_key_revoked"])):
            with self.subTest(verdict=args):
                self.refused("signature_invalid", self.enforce, policy.ALLOW_MISSING, *args)
        self.refused("signature_missing", self.enforce, policy.REQUIRE_SIGNED, False, "unsigned", "signature_missing")
        self.enforce(policy.ALLOW_MISSING, False, "unsigned", "signature_missing")
        self.enforce(policy.REQUIRE_SIGNED, True, "signed", "signature_valid_trusted_key")

    def test_signature_bytes_are_the_bytes_that_were_read(self) -> None:
        class Other(bytes):
            def __bytes__(self) -> bytes:
                return b"ab" * 64
        class Claims:
            __class__ = bytes
        for name, raw in (("subclass", Other(b"what the file held")), ("claims", Claims())):
            with self.subTest(raw=name):
                self.refused("signature_invalid", policy.decode_signature_bytes, raw)
        self.assertEqual(policy.decode_signature_bytes(bytearray(b"ab\r\n")), "ab")
        self.assertIsNone(policy.decode_signature_bytes(None))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402,F401
if __name__ == "__main__":
    unittest.main()
