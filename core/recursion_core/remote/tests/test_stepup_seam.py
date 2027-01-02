"""The 60-second step-up (lane REMOTE): single use, no extension, live admission, and a relay key's rights.

The clock is moved by hand; the factor check is an HMAC that stands in for the hardware key's signature.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import math
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import remote
from recursion_core.remote import stepup_seam as seam
from recursion_core.remote.device_state import DeviceBook
from recursion_core.remote.pairing import DANGEROUS_ASSERTION_TTL_S, DEVICE_SCOPES, PairingGrant, PairingRefused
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


if __name__ == "__main__":
    unittest.main()
