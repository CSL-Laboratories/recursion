"""The 60-second step-up (lane REMOTE): single use, no extension, live admission, and a relay key's rights.

The clock is moved by hand; the factor check is an HMAC that stands in for the hardware key's signature.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import io
import math
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import remote
from recursion_core.control_transport.framing import encode_frame
from recursion_core.remote import codec, relay
from recursion_core.remote import stepup_seam as seam
from recursion_core.remote.device_state import DeviceBook
from recursion_core.remote.pairing import (DANGEROUS_ASSERTION_TTL_S, DEVICE_SCOPES, PAIRING_MAX_AGE_S,
                                           PAIRING_UNUSED_AGE_S, PairingGrant, PairingRefused)
from recursion_core.remote.rights import FULL_RIGHTS, METHOD_RIGHTS, NEEDS_ALL
from recursion_core.remote.stepup_seam import StepUpAssertion, StepUpVerifier, attenuate_relay_principal, frame_digest

CORE = Path(__file__).resolve().parents[3]
KEY = b"the hardware key of this test"
START = 1000.0
THREADS = 16


def control(method: str, **params) -> dict:
    return {"op": "control", "method": method, "params": params}


RUN = control("run.start", prompt="build")
STOP = control("run.stop", run_id="r1")
ANSWER = control("approval.answer", approval_id="a1")
DAY = 86400


def check_factor(assertion: StepUpAssertion, signed: bytes) -> bool:
    return hmac.compare_digest(hmac.new(KEY, signed, hashlib.sha256).digest(), assertion.signature)


def signed(frame: dict = RUN, **changes) -> StepUpAssertion:
    values = {"device_id": "dev_one", "action": "run", "card_digest": frame_digest(frame), "nonce": "0" * 32,
              "hardware_factor": "fido2", "issued_at": START, **changes}
    blank = StepUpAssertion(**values, signature=b"-")
    return dataclasses.replace(blank, signature=hmac.new(KEY, blank.signed_bytes(), hashlib.sha256).digest())


class StepUpCase(unittest.TestCase):
    def setUp(self) -> None:
        self.now = START
        self.book = DeviceBook(clock=lambda: self.now)
        self.records = {name: self.book.add(PairingGrant("offer", name, "phone", DEVICE_SCOPES, START),
                                            expires_at=START + 5000) for name in ("dev_one", "dev_two")}
        self.verifier = StepUpVerifier(self.book, clock=lambda: self.now)

    def refused(self, code: str, call, *args, **kwargs) -> None:
        with self.assertRaises(PairingRefused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def verify(self, assertion=None, *, check=check_factor):
        return self.verifier.verify(signed() if assertion is None else assertion, check_factor=check)

    def attenuate(self, frame: dict, receipt=None, *, device: str = "dev_one", key=DEVICE_SCOPES):
        return attenuate_relay_principal(device_record=self.records[device], relay_key_rights=key, frame=frame,
                                         stepup_receipt=receipt)


class VerifierTests(StepUpCase):
    def test_an_assertion_is_taken_once_for_every_factor_and_both_actions(self) -> None:
        for index, factor in enumerate(seam.HARDWARE_FACTORS):
            for action in ("run", "approve"):
                with self.subTest(factor=factor, action=action):
                    assertion = signed(nonce=f"{index}{len(action)}".zfill(32), hardware_factor=factor, action=action)
                    receipt = self.verify(assertion)
                    self.assertEqual((receipt.device_id, receipt.action, receipt.hardware_factor),
                                     ("dev_one", action, factor))
                    self.assertEqual(receipt.expires_at, START + 60.0)
                    self.refused("assertion_replayed", self.verify, assertion)

    def test_a_nonce_is_used_up_for_every_device_and_card(self) -> None:
        self.verify()
        self.refused("assertion_replayed", self.verify, signed(STOP))
        self.refused("assertion_replayed", self.verify, signed(device_id="dev_two"))

    def test_the_window_is_half_open_and_no_setting_extends_it(self) -> None:
        self.assertEqual((DANGEROUS_ASSERTION_TTL_S, self.verifier.ttl_s), (60.0, 60.0))
        for ttl in (60.001, 61, 0, -1, math.nan, math.inf, True, "60", None, 10 ** 400):
            with self.subTest(ttl=ttl):
                self.refused("setting_invalid", StepUpVerifier, self.book, ttl_s=ttl)
        self.refused("setting_invalid", StepUpVerifier, object())
        for clock in (None, START, "now"):
            with self.subTest(clock=clock):
                self.refused("setting_invalid", StepUpVerifier, self.book, clock=clock)
        self.now = math.nextafter(START + 60.0, 0)
        self.verify()
        self.now = START + 60.0
        self.refused("assertion_expired", self.verify, signed(nonce="2" * 32))
        short = StepUpVerifier(self.book, clock=lambda: self.now, ttl_s=5)
        self.refused("assertion_expired", short.verify, signed(nonce="1" * 32), check_factor=check_factor)

    def test_a_clock_that_went_back_or_gives_no_time_is_refused(self) -> None:
        self.refused("assertion_expired", self.verify, signed(issued_at=START + 0.001))
        broken = StepUpVerifier(self.book, clock=lambda: math.nan)
        self.refused("bad_clock", broken.verify, signed(), check_factor=check_factor)

    def test_a_clock_that_goes_back_revives_no_expired_receipt_or_assertion(self) -> None:
        receipt, unsubmitted = self.verify(), signed(nonce="1" * 32)
        self.now = START + 60
        self.verify(signed(nonce="2" * 32, issued_at=self.now))  # the verifier reads the later time; evicts nothing
        self.assertIn(receipt.nonce, self.verifier._used)
        check = mock.Mock(return_value=True)
        for self.now in (START + 59, START + 1, START):
            with self.subTest(now=self.now):
                self.assertEqual(self.attenuate(RUN, receipt).stepup_refused, "assertion_expired")
                self.refused("assertion_expired", self.verify, unsubmitted, check=check)
        check.assert_not_called()

    def test_a_time_read_only_by_a_refusal_also_counts(self) -> None:
        receipt, unsubmitted = self.verify(), signed(nonce="1" * 32)
        self.now = START + 60
        self.assertEqual(self.attenuate(RUN, receipt).stepup_refused, "assertion_expired")
        self.now = START + 1
        self.assertEqual(self.attenuate(RUN, receipt).stepup_refused, "assertion_expired")
        self.refused("assertion_expired", self.verify, unsubmitted)
        self.verify(signed(nonce="2" * 32, issued_at=self.now))  # 59 s old at the latest time read: still live

    def test_malformed_fields_never_reach_the_factor_check(self) -> None:
        class Sly(str):
            pass

        check = mock.Mock(return_value=True)
        digest = frame_digest(RUN)
        cases = [("assertion_invalid", {"card_digest": value}) for value in
                 ("", digest[7:], digest.upper(), digest + "\n", Sly(digest), None)]
        cases += [("assertion_invalid", {"nonce": value}) for value in
                  ("", "0" * 31, "0" * 33, "g" * 32, "A" * 32, b"0" * 32, 0)]
        cases += [("hardware_factor_refused", {"hardware_factor": value}) for value in
                  ("totp", "sms", "", "FIDO2", None, ["fido2"], Sly("fido2"))]
        cases += [("assertion_invalid", {"issued_at": value}) for value in (math.nan, math.inf, True, "1", 10 ** 400)]
        cases += [("assertion_invalid", {"device_id": value}) for value in ("", "a b", 7)]
        cases += [("assertion_invalid", {"signature": value}) for value in (b"", "text", b"x" * 16385)]
        cases += [("action_not_dangerous", {"action": "read"}), ("action_not_dangerous", {"action": "run.start"}),
                  ("action_invalid", {"action": None}), ("action_invalid", {"action": Sly("run")})]
        for code, change in cases:
            with self.subTest(change=str(change)[:80]):
                self.refused(code, self.verify, dataclasses.replace(signed(), **change), check=check)
        self.refused("assertion_invalid", self.verify, {"action": "run"}, check=check)
        check.assert_not_called()

    def test_manage_accept_risk_and_policy_widen_are_refused_with_a_valid_signature(self) -> None:
        check = mock.Mock(return_value=True)
        for action in ("manage", "accept_risk", "accept_risk.some_row", "policy.widen", "policy.widen.net"):
            with self.subTest(action=action):
                self.refused("scope_refused", self.verify, signed(action=action), check=check)
        check.assert_not_called()

    def test_only_true_from_the_factor_check_passes_and_a_refusal_uses_up_nothing(self) -> None:
        for answer in (False, None, 1, "yes"):
            with self.subTest(answer=answer):
                self.refused("assertion_unverified", self.verify, check=lambda *_, value=answer: value)
        self.refused("assertion_unverified", self.verify, check=mock.Mock(side_effect=OSError("token removed")))
        for change in ({"device_id": "dev_two"}, {"action": "approve"}, {"nonce": "1" * 32}, {"issued_at": START - 1},
                       {"card_digest": frame_digest(STOP)}, {"hardware_factor": "piv"}):
            with self.subTest(change=change):
                self.refused("assertion_unverified", self.verify, dataclasses.replace(signed(), **change))
        self.verify()

    def test_unknown_revoked_and_expired_devices_are_refused_at_once(self) -> None:
        check = mock.Mock(return_value=True)
        self.refused("device_unknown", self.verify, signed(device_id="dev_none"), check=check)
        self.book.revoke("dev_one")
        self.refused("device_revoked", self.verify, check=check)
        self.now = START + 5000
        self.refused("device_expired", self.verify, signed(device_id="dev_two", issued_at=self.now), check=check)
        check.assert_not_called()

    def test_what_changes_during_the_factor_check_is_decided_again(self) -> None:
        def late(*args) -> bool:
            self.now = START + 60
            return check_factor(*args)

        def replay(*args) -> bool:
            self.verify()
            return check_factor(*args)

        def revoke(*args) -> bool:
            self.book.revoke("dev_two")
            return check_factor(*args)

        self.refused("assertion_replayed", self.verify, check=replay)
        self.refused("device_revoked", self.verify, signed(nonce="1" * 32, device_id="dev_two"), check=revoke)
        self.refused("assertion_expired", self.verify, signed(nonce="2" * 32), check=late)

    def test_a_full_cache_refuses_and_never_forgets_a_live_nonce(self) -> None:
        self.assertEqual(seam._MAX_RETAINED_ASSERTIONS, 4096)
        first, later = signed(), signed(nonce="2" * 32, issued_at=START + 30)
        with mock.patch.object(seam, "_MAX_RETAINED_ASSERTIONS", 2):
            self.verify(first)
            self.now = START + 30
            self.verify(later)
            self.refused("assertion_busy", self.verify, signed(nonce="3" * 32, issued_at=self.now))
            self.refused("assertion_replayed", self.verify, first)
            self.now = START + 60
            self.verify(signed(nonce="4" * 32, issued_at=self.now))  # the first one expired and made room
            self.refused("assertion_replayed", self.verify, later)
            self.assertEqual(len(self.verifier._used), 2)
            # Its nonce is forgotten, so it must stay refused when the clock goes back into its window.
            self.now = START + 1
            self.refused("assertion_expired", self.verify, first)

    def race(self, call) -> list[str]:
        """Start ``call`` on every thread at once; the sorted outcomes, "ok" or the refusal's code."""
        barrier, outcomes = threading.Barrier(THREADS), []

        def work() -> None:
            try:
                barrier.wait(30)
                call()
                outcomes.append("ok")
            except PairingRefused as exc:
                outcomes.append(exc.code)

        threads = [threading.Thread(target=work) for _ in range(THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(len(outcomes), THREADS)
        return sorted(outcomes)

    def test_a_concurrent_replay_admits_exactly_one_thread(self) -> None:
        for turn in range(20):
            assertion, inside = signed(nonce=f"{turn:032x}"), threading.Barrier(THREADS)

            def check(*args, inside=inside) -> bool:
                inside.wait(30)  # every thread has passed the first replay check before any of them goes on
                return check_factor(*args)

            self.assertEqual(self.race(lambda: self.verify(assertion, check=check)),
                             ["assertion_replayed"] * (THREADS - 1) + ["ok"])

    def test_a_receipt_shared_by_threads_covers_exactly_one_frame(self) -> None:
        receipt, answers = self.verify(), []
        self.race(lambda: answers.append(self.attenuate(RUN, receipt)))
        self.assertEqual(sorted(str(answer.stepup_refused) for answer in answers),
                         ["None"] + ["assertion_replayed"] * (THREADS - 1))
        self.assertEqual(sum(answer.allowed for answer in answers), 1)


class AttenuationTests(StepUpCase):
    def test_the_standing_rights_are_the_intersection_without_manage(self) -> None:
        for key, scopes in ((DEVICE_SCOPES, {"read", "run.stop"}), (("read",), {"read"}), (FULL_RIGHTS, {"read"}),
                            (("approve",), set())):
            with self.subTest(key=key):
                principal = self.attenuate(RUN, key=key)
                self.assertEqual(principal.scopes, scopes)
                self.assertEqual((principal.allowed, principal.missing), (False, ("run.start", "run")))
        forged = dataclasses.replace(self.records["dev_one"], scopes=(*FULL_RIGHTS, "workspace.publish"))
        principal = attenuate_relay_principal(device_record=forged, frame=control("config.set"),
                                              relay_key_rights=(*FULL_RIGHTS, "workspace.publish"))
        self.assertEqual(principal.scopes, {"read", "run", "approve"})
        self.assertEqual(principal.missing, ("config.set", NEEDS_ALL))

    def test_a_principal_is_never_the_owner(self) -> None:
        principal = self.attenuate(STOP)
        self.assertIs(principal.never_owner, True)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            principal.never_owner = False  # type: ignore[misc]
        with self.assertRaises((TypeError, ValueError)):
            dataclasses.replace(principal, never_owner=False)

    def test_a_receipt_adds_one_method_for_one_frame_once(self) -> None:
        receipt = self.verify()
        principal = self.attenuate(RUN, receipt)
        self.assertEqual((principal.allowed, principal.stepup_method), (True, "run.start"))
        self.assertEqual(principal.scopes, {"read", "run.stop"})
        again = self.attenuate(RUN, receipt)
        self.assertEqual((again.allowed, again.stepup_refused), (False, "assertion_replayed"))

    def test_a_receipt_that_does_not_match_adds_nothing_and_is_not_spent(self) -> None:
        receipt = self.verify()
        for frame, device in ((control("run.start", prompt="other"), "dev_one"), (control("session.start"), "dev_one"),
                              (RUN, "dev_two")):
            with self.subTest(frame=frame, device=device):
                principal = self.attenuate(frame, receipt, device=device)
                self.assertEqual((principal.allowed, principal.stepup_refused), (False, "assertion_mismatch"))
        answer = control("approval.answer", approval_id="a1")
        wrong = self.verify(signed(answer, nonce="1" * 32, action="run"))
        self.assertEqual(self.attenuate(answer, wrong).stepup_refused, "assertion_wrong_action")
        for forged in (dataclasses.replace(receipt), dataclasses.replace(receipt, _issuer=object()), object()):
            self.assertEqual(self.attenuate(RUN, forged).stepup_refused, "assertion_invalid")
        self.assertTrue(self.attenuate(RUN, receipt).allowed)

    def test_no_receipt_reaches_a_manage_method_or_a_name_outside_the_table(self) -> None:
        methods = [name for name, right in METHOD_RIGHTS.items() if right == "manage"]
        for index, method in enumerate([*methods, "policy.widen", "accept_risk.set"]):
            with self.subTest(method=method):
                frame = control(method)
                principal = self.attenuate(frame, self.verify(signed(frame, nonce=f"{index:032x}")), key=FULL_RIGHTS)
                self.assertEqual((principal.allowed, principal.stepup_refused), (False, "scope_refused"))

    def test_a_receipt_ends_with_its_window_and_with_its_device_but_stop_stays(self) -> None:
        receipt = self.verify()
        self.now = START + 60
        self.assertEqual(self.attenuate(RUN, receipt).stepup_refused, "assertion_expired")
        self.assertTrue(self.attenuate(STOP, receipt).allowed)
        fresh = self.verify(signed(nonce="1" * 32, issued_at=self.now))
        self.book.revoke("dev_one")  # the caller still holds the record from before the revocation
        self.assertEqual(self.attenuate(RUN, fresh).stepup_refused, "device_revoked")
        revoked = dataclasses.replace(self.records["dev_one"], revoked_at=self.now)
        self.refused("device_revoked", attenuate_relay_principal, device_record=revoked, relay_key_rights=("read",),
                     frame=STOP)

    def test_a_frame_has_one_digest_and_only_plain_json_has_one(self) -> None:
        self.assertEqual(frame_digest({"a": 1, "b": [2]}), frame_digest({"b": [2], "a": 1}))
        self.assertEqual(len({frame_digest({"a": value}) for value in (1, 1.0, True, "1")}), 4)
        for frame in ({"a": (1,)}, {1: "a"}, {"a": math.nan}, {"a": b"x"}, [1], None):
            with self.subTest(frame=frame):
                self.refused("frame_invalid", frame_digest, frame)
        with mock.patch.object(seam, "_canonical") as encode:
            self.refused("frame_invalid", frame_digest, type("Sly", (dict,), {})(RUN))
        encode.assert_not_called()


class RelayStepUpTests(StepUpCase):
    """The live relay with a verifier: frames in on a stream, the daemon's client at the other end.

    The relay's POSIX checks are stood in for, so every test runs on every host."""

    def setUp(self) -> None:
        super().setUp()
        for name, value in (("require_unix_transport", lambda: None), ("refuse_remote_bind", lambda path: path),
                            ("check_socket_directory", lambda *_, **__: None)):
            patcher = mock.patch.object(relay, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.sent, self.events = [], []
        self.door = self.make()

    def make(self, **options) -> relay.Relay:
        def request(frame: dict) -> dict:
            self.sent.append(frame)
            return {"ok": True, "result": {"code": "ok"}}

        options = {"device_id": "dev_one", "stepup_verifier": self.verifier, "stepup_check": check_factor, **options}
        return relay.Relay("/run/recursion/control.sock", environ={}, uid=0, cap_scope="session", record_max=0,
                           connect=lambda path, timeout_s: mock.Mock(request=request), record=self.events.append,
                           **options)

    def ask(self, *frames: dict) -> list[dict]:
        out = io.BytesIO()
        code = self.door.serve(io.BytesIO(b"".join(encode_frame(frame) for frame in frames)), out)
        self.assertEqual(code, relay.EXIT_OK)
        out.seek(0)
        return [codec.read_message(out) for _ in frames]

    @staticmethod
    def step_up(assertion: StepUpAssertion, **changes) -> dict:
        fields = {name: getattr(assertion, name) for name in
                  ("action", "card_digest", "nonce", "hardware_factor", "issued_at")}
        return {"op": "relay_stepup", "id": 7,
                "assertion": {**fields, "signature": assertion.signature.hex(), **changes}}

    def assert_refused(self, reply: dict, detail: str) -> None:
        error = reply["error"]
        self.assertEqual((error["code"], error["layer"], error["delivered"], error["detail"]),
                         ("scope_refused", "relay", False, detail))

    def test_a_protected_frame_is_forwarded_only_with_its_step_up_and_once(self) -> None:
        (bare,) = self.ask(RUN)
        self.assert_refused(bare, "stepup:needs_run")
        self.assertEqual((bare["error"]["method"], bare["error"]["needs"]), ("run.start", "run"))
        self.assertEqual(self.sent, [])
        # The refusal is the challenge: it gives the verifier's time for the device to sign.
        assertion = signed(issued_at=float(bare["error"]["issued_at"]))
        taken, other, allowed, again = self.ask(self.step_up(assertion), control("run.start", prompt="other"), RUN, RUN)
        self.assertEqual(taken, {"ok": True, "op": "relay_stepup", "id": 7})
        self.assert_refused(other, "stepup:assertion_mismatch")
        self.assertEqual(allowed, {"ok": True, "result": {"code": "ok"}})
        self.assert_refused(again, "stepup:assertion_replayed")
        self.assertEqual(self.sent, [RUN])  # the frame itself, unchanged, one time
        self.assertEqual([event["stepup"] for event in self.events],
                         ["needs_run", "assertion_mismatch", "assertion_replayed"])

    def test_a_bad_step_up_is_refused_and_opens_nothing(self) -> None:
        good = signed()
        for message, code in ((self.step_up(good, signature="00"), "assertion_unverified"),
                              (self.step_up(signed(device_id="dev_two")), "assertion_unverified"),
                              (self.step_up(signed(action="manage")), "scope_refused"),
                              (self.step_up(good, signature="zz"), "assertion_invalid"),
                              (self.step_up(good, issued_at="now"), "assertion_invalid"),
                              (self.step_up(signed(issued_at=START - 60)), "assertion_expired"),
                              ({"op": "relay_stepup"}, "assertion_invalid"),
                              ({"op": "relay_stepup", "assertion": [1]}, "assertion_invalid")):
            with self.subTest(code=code, message=str(message)[:80]):
                taken, run = self.ask(message, RUN)
                self.assert_refused(taken, f"stepup:{code}")
                self.assert_refused(run, "stepup:needs_run")
        self.assertEqual(self.sent, [])

    def test_the_principal_is_attenuated_and_follows_the_live_book(self) -> None:
        listing, publish = control("run.list"), control("workspace.publish")
        self.door = self.make(rights=["read"])  # the device holds Stop, this key of it does not
        replies = self.ask(listing, {"op": "ping"}, STOP, publish, control("config.set"))
        self.assertEqual([reply["ok"] for reply in replies], [True, True, False, False, False])
        for reply, detail in zip(replies[2:], ("needs_run", "needs_manage", "method_not_in_table")):
            self.assert_refused(reply, f"stepup:{detail}")
        self.door = self.make()
        self.assertTrue(self.ask(self.step_up(signed()), STOP)[1]["ok"])  # a Stop never spends the step-up
        self.assertEqual(self.sent, [listing, {"op": "ping"}, STOP])
        self.book.revoke("dev_one")
        for reply in self.ask(RUN, listing, STOP):
            self.assert_refused(reply, "stepup:device_revoked")
        self.door = self.make(device_id="dev_two")
        self.now = START + 5000
        self.assert_refused(self.ask(listing)[0], "stepup:device_expired")
        self.door = self.make(device_id="dev_none")
        self.assert_refused(self.ask(listing)[0], "stepup:device_unknown")
        self.assertEqual(len(self.sent), 3)

    def pair_for_the_longest(self, scopes=DEVICE_SCOPES) -> None:
        self.book = DeviceBook(clock=lambda: self.now)
        self.book.add(PairingGrant("offer", "dev_one", "phone", scopes, START),
                      expires_at=START + PAIRING_MAX_AGE_S)
        self.verifier = StepUpVerifier(self.book, clock=lambda: self.now)

    def last_accepted(self) -> float | None:
        return self.book._devices["dev_one"].last_accepted_at

    def fresh_step_up(self, frame: dict, action: str) -> dict:
        nonce = hashlib.sha256(f"{self.now}:{action}".encode("ascii")).hexdigest()[:32]
        return self.step_up(signed(frame, action=action, nonce=nonce, issued_at=self.now))

    def use_only_step_ups(self, *days: int) -> None:
        """On each day, on new connections, a ``run`` and an ``approve`` request, each with its own step-up."""
        for day in days:
            for frame, action in ((RUN, "run"), (ANSWER, "approve")):
                with self.subTest(day=day, action=action):
                    self.now = START + day * DAY + (action == "approve")
                    before = self.last_accepted()
                    self.door = self.make()
                    bare, taken = self.ask(frame, self.fresh_step_up(frame, action))
                    self.assert_refused(bare, f"stepup:needs_{action}")
                    self.assertEqual((taken["ok"], self.last_accepted()), (True, before))  # no accepted request yet
                    self.assertEqual(self.ask(frame), [{"ok": True, "result": {"code": "ok"}}])
                    self.assertEqual(self.last_accepted(), self.now)
                    self.assertEqual(self.book._devices["dev_one"].scopes, DEVICE_SCOPES)

    def assert_expires_at(self, end: float) -> None:
        """A step-up taken in the last second before ``end`` is refused at ``end``, and so is a new one."""
        sent = len(self.sent)
        self.now = end - 1
        self.door = self.make()
        self.assertTrue(self.ask(self.fresh_step_up(RUN, "run"))[0]["ok"])
        self.now = end
        for frame in (RUN, self.fresh_step_up(RUN, "run")):
            self.assert_refused(self.ask(frame)[0], "stepup:device_expired")
        self.assertEqual(len(self.sent), sent)

    def test_a_device_that_sends_only_stepped_up_requests_stays_paired(self) -> None:
        self.pair_for_the_longest()
        self.assertEqual(PAIRING_UNUSED_AGE_S, 7 * DAY)
        self.use_only_step_ups(*range(7))
        self.now = START + 7 * DAY  # the unused bound, had nothing since the pairing been accepted
        self.door = self.make()
        self.assertTrue(all(reply["ok"] for reply in self.ask(self.fresh_step_up(RUN, "run"), RUN)))
        self.assertEqual(self.last_accepted(), self.now)
        self.assertEqual(self.sent, [RUN, ANSWER] * 7 + [RUN])
        self.assert_expires_at(START + 14 * DAY)  # seven idle days still end it

    def test_stepped_up_use_never_extends_the_hard_cap(self) -> None:
        self.pair_for_the_longest()
        self.use_only_step_ups(0, 6, 12, 18, 24, 29)
        self.assert_expires_at(START + PAIRING_MAX_AGE_S)

    def test_only_an_accepted_step_up_renews_the_unused_time(self) -> None:
        self.pair_for_the_longest(("read",))
        self.door = self.make(rights=["run.stop"])  # the device and this key of it share no standing right
        bad, run, taken, other = self.ask(self.step_up(signed(), signature="00"), RUN, self.step_up(signed()), ANSWER)
        for reply, detail in ((bad, "assertion_unverified"), (run, "needs_run"), (other, "assertion_mismatch")):
            self.assert_refused(reply, f"stepup:{detail}")
        self.assertEqual((taken["ok"], self.last_accepted()), (True, None))
        self.assertTrue(self.ask(RUN)[0]["ok"])
        self.assertEqual(self.last_accepted(), START)
        self.now = START + 1
        self.assert_refused(self.ask(RUN)[0], "stepup:assertion_replayed")
        self.assertEqual((self.last_accepted(), self.sent), (START, [RUN]))

    def test_a_device_revoked_as_its_step_up_is_spent_sends_nothing(self) -> None:
        def revoked_after(**given):
            principal = attenuate_relay_principal(**given)
            self.assertEqual(principal.stepup_method, "run.start")
            self.book.revoke("dev_one")
            return principal

        self.assertTrue(self.ask(self.step_up(signed()))[0]["ok"])
        with mock.patch.object(seam, "attenuate_relay_principal", side_effect=revoked_after):
            self.assert_refused(self.ask(RUN)[0], "stepup:device_revoked")
        self.assertEqual((self.last_accepted(), self.sent), (None, []))

    def test_a_step_up_that_cannot_be_decided_sends_nothing(self) -> None:
        with mock.patch.object(seam, "attenuate_relay_principal", side_effect=OSError("gone")):
            self.assert_refused(self.ask(control("run.list"))[0], "stepup:OSError")
        self.assertEqual(self.sent, [])

    def test_the_settings_are_checked_and_without_a_verifier_nothing_changes(self) -> None:
        for change in ({"device_id": None}, {"stepup_check": None}, {"stepup_verifier": object()},
                       {"stepup_verifier": None}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.make(**change)
        self.door = self.make(stepup_verifier=None, stepup_check=None)
        taken, run, listing = self.ask(self.step_up(signed()), RUN, control("run.list"))
        self.assertEqual((taken["error"]["code"], run["error"]["detail"]), ("unknown_relay_op", "needs_run"))
        self.assertTrue(listing["ok"])
        self.assertEqual(self.sent, [control("run.list")])


class ExportTests(unittest.TestCase):
    def fresh(self, code: str) -> str:
        """What ``code`` prints in an interpreter that has imported nothing of the package yet."""
        done = subprocess.run([sys.executable, "-I", "-B", "-c", "import sys; sys.path.insert(0, sys.argv[1]); " + code,
                               str(CORE)], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.strip()

    def test_the_module_itself_is_exported_to_a_fresh_interpreter(self) -> None:
        name = "recursion_core.remote.stepup_seam"
        self.assertEqual(self.fresh("import recursion_core.remote as r; print(r.stepup_seam.__name__)"), name)
        self.assertEqual(self.fresh("from recursion_core.remote import stepup_seam as s; print(s.__name__)"), name)
        self.assertEqual(self.fresh("from recursion_core.remote import *; import recursion_core.remote as r; "
                                    "print(stepup_seam.__name__, [n for n in r.__all__ if n not in globals()])"),
                         name + " []")

    def test_the_package_exports_the_seam_and_loads_it_only_on_use(self) -> None:
        for name in remote.__all__:
            self.assertIs(getattr(remote, name), seam if name == "stepup_seam" else getattr(seam, name))
        with self.assertRaises(AttributeError):
            remote.no_such_name
        code = ("import recursion_core.remote as r; "
                "lazy = [m for m in sys.modules if m.startswith('recursion_core.remote.')]; "
                "r.StepUpVerifier; bad = [m for m in ('broker', 'hand_frames', 'ssh_transport') "
                "if 'recursion_core.remote.' + m in sys.modules]; print(lazy, bad)")
        self.assertEqual(self.fresh(code), "[] []")

    def test_the_relay_loads_the_seam_only_when_it_is_given_a_verifier(self) -> None:
        code = "import recursion_core.remote.relay; print('recursion_core.remote.stepup_seam' in sys.modules)"
        self.assertEqual(self.fresh(code), "False")


if __name__ == "__main__":
    unittest.main()
