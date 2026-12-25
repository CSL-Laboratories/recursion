"""Conservation, signature, atomic target checks and desktop plane integration."""
from __future__ import annotations

import ast
import errno
import hmac
import inspect
import json
import os
import random
import tempfile
import threading
import unittest
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from pathlib import Path
from unittest import mock

from recursion_core.hostos import computer_use as desktop
from recursion_core.hostos import cua_escrow as e
from recursion_core.hostos import cua_plane as plane
from recursion_core.plugin_security import signing

S = e.EscrowState
FIXTURE_KEY = "a1" * 32
ARGS = {"x": 120, "y": 175, "button": "left", "clicks": 1}
BOX = {"x": 100, "y": 160, "w": 120, "h": 40}
TARGET = e.TargetBinding(
    pid=31,
    proc_start_time="start-01",
    image_sha256="ab" * 32,
    signer_id="publisher",
    hwnd_or_window_id="window1",
    chromium_frame_token="f0" * 16,
    dom_backend_node_id="node1",
    ax_role="button",
    ax_name_digest="d1" * 32,
    bbox_dev_px=BOX,
    dpi_scale_milli=1000,
    crop_digest={"alg": "sha256", "hex": "c3" * 32},
    ssim_mask_ref="mask1",
)


def token(key="cap1", **kwargs):
    raw = e.CapabilityToken(
        cap_id=key, action="click", target=TARGET, params_digest=e.params_digest(ARGS),
        effect_card_digest="ef" * 32, issued_epoch="e1", issued_at_ms=1000, signer_pubkey_hex=FIXTURE_KEY,
    )
    return replace(raw, **kwargs)


def live(**changes):
    return asdict(TARGET) | {
        "os": "win32", "topmost_window_id": "window1",
        "win_verify_trust_ok": True, "cert_padding_check_enabled": 1,
    } | changes


def sign(message):
    return hmac.digest(b"hermetic-test-key", message, "sha256")


def verify(key, signature, message):
    return key == FIXTURE_KEY and hmac.compare_digest(signature, sign(message).hex())


def signed(key="cap1", **kwargs):
    return e.sign_token(asdict(token(key, **kwargs)), sign)


class Checks(unittest.TestCase):
    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(e.EscrowError) as raised:
            fn(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)
        return raised.exception


class ConservationTests(Checks):
    def test_randomized_dual_conservation(self):
        rng = random.Random(20261224)
        transitions = Counter()
        for seq in range(500):
            ledger = e.EscrowLedger()
            states = {}
            issued = avail = 0
            for step in range(64):
                before = avail
                active = [key for key, state in states.items() if state in (S.RESERVED, S.TRANSIT, S.QUARANTINED)]
                if (not avail and not active) or rng.randrange(10) == 0:
                    n = rng.randint(1, 5)
                    self.assertEqual(ledger.mint(n), n)
                    issued += n
                    avail += n
                    transitions["mint"] += 1
                elif avail and (not active or rng.randrange(3) == 0):
                    key = f"cap-{seq}-{step}"
                    self.assertIs(ledger.bind(key), S.RESERVED)
                    states[key] = S.RESERVED
                    avail -= 1
                    transitions["bind"] += 1
                else:
                    key = rng.choice(active)
                    state = states[key]
                    if state == S.QUARANTINED:
                        states[key] = S.FORFEITED
                        self.assertIs(ledger.forfeit(key, "review-reject"), states[key])
                        transitions["review-reject"] += 1
                    elif rng.randrange(4) == 0:
                        reason = rng.choice(["ttl", "sigkill"])
                        states[key] = S.FORFEITED
                        self.assertIs(ledger.forfeit(key, reason), states[key])
                        transitions[reason] += 1
                    elif state == S.RESERVED:
                        states[key] = S.TRANSIT
                        self.assertIs(ledger.dispatch(key), states[key])
                        transitions["dispatch"] += 1
                    elif rng.randrange(2):
                        states[key] = S.COMMITTED
                        self.assertIs(ledger.commit(key), states[key])
                        transitions["commit"] += 1
                    else:
                        states[key] = S.QUARANTINED
                        self.assertIs(ledger.quarantine(key, "mismatch"), states[key])
                        transitions["quarantine"] += 1
                    self.assertEqual(before, ledger.counts()["avail"])
                    self.assertIs(ledger.state_of(key), states[key])
                ledger.assert_conserved()
                counts = ledger.counts()
                actual = Counter(states.values())
                self.assertEqual(counts["avail"], avail)
                self.assertEqual(counts["issued"], issued)
                self.assertEqual(sum(counts[s.value.lower()] for s in S), issued)
                self.assertTrue(all(value >= 0 for value in counts.values()))
                for bucket in S:
                    if bucket is not S.AVAIL:
                        self.assertEqual(counts[bucket.value.lower()], actual[bucket])
        self.assertEqual(set(transitions), {"mint", "bind", "dispatch", "commit", "quarantine",
                                             "ttl", "sigkill", "review-reject"})

    def test_rejected_transitions_are_atomic(self):
        ledger = e.EscrowLedger()
        for wrong in (True, 0, -1, 1.0):
            self.refused("E_CUA_INVALID_TRANSITION", ledger.mint, wrong)
        self.refused("E_CUA_NO_AVAIL", ledger.bind, "a")
        self.refused("E_CUA_UNKNOWN_CAP_ID", ledger.state_of, "a")
        ledger.mint(2)
        ledger.bind("a")
        initial = ledger.counts()
        self.refused("E_CUA_DUP_CAP_ID", ledger.bind, "a")
        self.refused("E_CUA_INVALID_TRANSITION", ledger.commit, "a")
        self.refused("E_CUA_INVALID_TRANSITION", ledger.quarantine, "a", "reason")
        self.refused("E_CUA_REFUND_FORBIDDEN", ledger.refund, "a")
        self.assertEqual(ledger.counts(), initial)
        ledger.dispatch("a")
        ledger.commit("a")
        final = ledger.counts()
        self.refused("E_CUA_INVALID_TRANSITION", ledger.dispatch, "a")
        self.refused("E_CUA_INVALID_TRANSITION", ledger.forfeit, "a", "late")
        self.assertEqual(ledger.counts(), final)
        ledger.assert_conserved()

    def test_count_and_map_corruption(self):
        ledger = e.EscrowLedger()
        ledger.mint(1)
        ledger.bind("a")
        ledger._states["a"] = S.COMMITTED
        self.refused("E_CUA_CONSERVATION_VIOLATION", ledger.assert_conserved)
        ledger._states["a"] = S.RESERVED
        ledger._counts["avail"] = -1
        self.refused("E_CUA_CONSERVATION_VIOLATION", ledger.assert_conserved)

    def test_concurrent_bind_single_spend(self):
        ledger = e.EscrowLedger()
        ledger.mint(50)

        def spend(i):
            key = str(i)
            try:
                ledger.bind(key)
            except e.EscrowError as exc:
                self.assertEqual(exc.code, "E_CUA_NO_AVAIL")
                return False
            ledger.dispatch(key)
            ledger.commit(key)
            return True

        with ThreadPoolExecutor(8) as executor:
            self.assertEqual(sum(executor.map(spend, range(100))), 50)
        self.assertEqual((ledger.issued, ledger.committed), (50, 50))
        self.assertEqual((ledger.avail, ledger.reserved, ledger.transit, ledger.quarantined, ledger.forfeited),
                         (0, 0, 0, 0, 0))
        ledger.assert_conserved()

    def test_journal_resume_forfeits_uncertain_delivery(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state"
            ledger = e.EscrowLedger(path)
            ledger.mint(3)
            ledger.bind("busy")
            ledger.bind("waiting")
            ledger.dispatch("busy")
            recovered = e.EscrowLedger(path)
            self.assertIs(recovered.state_of("busy"), S.FORFEITED)
            self.assertIs(recovered.state_of("waiting"), S.RESERVED)
            self.assertEqual(recovered.counts()["avail"], 1)
            self.assertEqual(e.EscrowLedger(path).counts(), recovered.counts())
            self.assertEqual(list(path.parent.iterdir()), [path])
            path.write_bytes(b"{}")
            self.refused("E_CUA_JOURNAL_TAINTED", e.EscrowLedger, path)

    def test_failed_fsync_cannot_dispatch_or_reuse_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "journal"
            ledger = e.EscrowLedger(path)
            ledger.mint(1)
            ledger.bind("cap1")
            executor = mock.Mock()
            actuator = plane.ActuatorProcess(ledger, executor, verifier=verify, clock_ms=lambda: 1001)
            with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "io")):
                self.refused("E_CUA_JOURNAL_TAINTED", actuator.actuate, signed(), live(), ARGS)
            self.refused("E_CUA_JOURNAL_TAINTED", actuator.actuate, signed(), live(), ARGS)
            self.assertIs(ledger.state_of("cap1"), S.RESERVED)
            executor.assert_not_called()
            ledger.assert_conserved()

    def test_replace_errors_do_not_all_taint(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = e.EscrowLedger(Path(tmp) / "journal")
            for number in (errno.ENOENT, errno.EXDEV):
                with mock.patch.object(os, "replace", side_effect=OSError(number, "replace")):
                    with self.assertRaises(OSError):
                        ledger.mint(1)
                self.assertFalse(ledger._latch.tainted)
                self.assertEqual(ledger.issued, 0)
            self.assertEqual(ledger.mint(1), 1)

    def test_durable_io_taint_code(self):
        class DurableIOError(Exception):
            pass

        dio = mock.Mock(DurableIOError=DurableIOError)
        failure = DurableIOError()
        dio.replace_atomic.side_effect = failure
        with tempfile.TemporaryDirectory() as tmp, mock.patch("importlib.import_module", return_value=dio):
            ledger = e.EscrowLedger(Path(tmp) / "journal")
            failure.code = "E_DIO_REPLACE_NONRETRYABLE"
            with self.assertRaises(DurableIOError):
                ledger.mint(1)
            self.assertFalse(ledger._latch.tainted)
            failure.code = "E_DIO_TAINTED_EIO"
            self.refused("E_CUA_JOURNAL_TAINTED", ledger.mint, 1)
            self.assertTrue(ledger._latch.tainted)

    def test_windows_replace_retry_is_bounded(self):
        for number in (5, 32):
            failure = PermissionError("locked")
            failure.winerror = number
            with mock.patch.object(os, "name", "nt"), mock.patch.object(e.time, "sleep"), \
                    mock.patch.object(os, "replace", side_effect=[failure, None]) as move:
                e._replace_with_retry("a", "b")
                self.assertEqual(move.call_count, 2)
                move.reset_mock()
                move.side_effect = failure
                with self.assertRaises(PermissionError):
                    e._replace_with_retry("a", "b")
                self.assertEqual(move.call_count, 5)

    def test_terminal_taint_latch(self):
        windows_io = OSError("device failure")
        windows_io.winerror = 1117
        failures = [OSError(errno.EIO, "io"), OSError(errno.ENOSPC, "disk"), windows_io]
        if hasattr(errno, "EDQUOT"):
            failures.append(OSError(errno.EDQUOT, "quota"))
        for failure in failures:
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "ledger"
                ledger = e.EscrowLedger(path)
                ledger.mint(1)
                before = path.read_bytes()
                with mock.patch.object(os, "replace", side_effect=failure):
                    self.refused("E_CUA_JOURNAL_TAINTED", ledger.bind, "a")
                self.refused("E_CUA_JOURNAL_TAINTED", ledger.mint, 1)
                self.refused("E_CUA_JOURNAL_TAINTED", ledger.bind, "b")
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(ledger.counts()["avail"], 1)
                self.assertEqual(list(path.parent.iterdir()), [path])


class SignatureTests(Checks):
    def assert_untrusted(self, cap, pins):
        code = "E_CUA_UNTRUSTED_ISSUER"
        ledger = e.EscrowLedger()
        ledger.mint(1)
        ledger.bind(cap.cap_id)
        backend = desktop.HeadlessDesktopBackend()
        self.refused(code, e.verify_token_signature, cap, trusted_issuer_pubkeys=pins)
        actuator = plane.ActuatorProcess(ledger, backend.execute, trusted_issuer_pubkeys=pins)
        self.refused(code, actuator.actuate, cap, live(), ARGS)
        driver = desktop.ComputerUseDriver(backend, escrow_ledger=ledger, trusted_issuer_pubkeys=pins)
        for call in (driver.execute_mutating, driver.run_mutating_unlocked):
            if pins:
                self.refused(code, call, "click", ARGS, escrow_token=cap, live_snapshot=live())
            else:
                with self.assertRaises(desktop.ComputerUseError) as error:
                    call("click", ARGS, escrow_token=cap, live_snapshot=live())
                self.assertEqual((error.exception.code, error.exception.reason), ("scope_refused", code))
        self.assertIs(ledger.state_of(cap.cap_id), S.RESERVED)
        self.assertFalse(backend.audit_log())

    def test_hermetic_untrusted_issuer(self):
        cap = signed(issued_at_ms=e.clock_ms())
        for pins in (None, [], ["ba" * 32], [signing.key_id("ba" * 32)]):
            self.assert_untrusted(cap, pins)
        verifier = mock.Mock(return_value=True)
        for pins in ([], ["ba" * 32], FIXTURE_KEY, FIXTURE_KEY.encode(), [FIXTURE_KEY.upper()],
                     ["ed25519:" + "0" * 33], ["ab"], [None]):
            self.refused("E_CUA_UNTRUSTED_ISSUER", e.verify_token_signature, cap,
                         verifier=verifier, trusted_issuer_pubkeys=pins)
        verifier.assert_not_called()
        self.assertTrue(e.verify_token_signature(cap, verifier=verify, trusted_issuer_pubkeys=[FIXTURE_KEY]))

    def test_no_signature_switch(self):
        for call in (plane.ActuatorProcess.actuate, desktop.ComputerUseDriver.execute_mutating,
                     desktop.ComputerUseDriver.run_mutating_unlocked):
            self.assertFalse({"verify_sig", "verify_signature"} & inspect.signature(call).parameters.keys())

    def test_hermetic_signatures_and_domain(self):
        from recursion_core.plugin_security.canonical import canonical
        cap = signed()
        raw = asdict(cap)
        del raw["signature_hex"]
        message = b"csl.cua-cap.v1\0" + canonical(raw)
        self.assertEqual(cap.signature_hex, sign(message).hex())
        self.assertTrue(e.verify_token_signature(cap, verifier=verify))
        for changed in (
            replace(cap, ttl_ms=100), replace(cap, reversible=True), replace(cap, action="drag"),
            replace(cap, signer_pubkey_hex="other"), replace(cap, effect_card_digest="different"),
            replace(cap, target=replace(TARGET, pid=2)), replace(cap, params_digest="different"),
        ):
            self.refused("E_CUA_BAD_SIGNATURE", e.verify_token_signature, changed, verifier=verify)

    def test_real_ed25519(self):
        if not signing.backend_available():
            self.skipTest("optional signing backend unavailable")
        private, _ = signing.signing_backend()
        key = private.generate()
        cap = e.sign_token(token(issued_at_ms=e.clock_ms()), key)
        rogue = e.sign_token(token(issued_at_ms=e.clock_ms()), private.generate())
        self.assertEqual(len(cap.signature_hex), 128)
        self.assertEqual(len(cap.signer_pubkey_hex), 64)
        self.assertTrue(e.verify_token_signature(rogue, trusted_issuer_pubkeys=[rogue.signer_pubkey_hex]))
        self.assert_untrusted(rogue, None)
        for pin in (cap.signer_pubkey_hex, signing.key_id(cap.signer_pubkey_hex)):
            self.assertTrue(e.verify_token_signature(cap, trusted_issuer_pubkeys=[pin]))
            self.assert_untrusted(rogue, [pin])
            for bad in (replace(cap, cap_id="tampered"), replace(cap, signature_hex="00" * 64)):
                self.refused("E_CUA_BAD_SIGNATURE", e.verify_token_signature, bad, trusted_issuer_pubkeys=[pin])
            ledger = e.EscrowLedger()
            ledger.mint(1)
            ledger.bind(cap.cap_id)
            driver = desktop.ComputerUseDriver(desktop.HeadlessDesktopBackend(), escrow_ledger=ledger,
                                               trusted_issuer_pubkeys=iter([pin]))
            driver.execute_mutating("click", ARGS, escrow_token=cap, live_snapshot=live())
            self.assertIs(ledger.state_of(cap.cap_id), S.COMMITTED)

    def test_missing_crypto_fails_closed(self):
        with mock.patch.object(signing, "backend_available", return_value=False):
            self.refused("E_CUA_CRYPTO_UNAVAILABLE", e.verify_token_signature, signed(),
                         trusted_issuer_pubkeys=[FIXTURE_KEY])
            self.assertTrue(e.verify_token_signature(signed(), verifier=verify))

    def test_ml_dsa_routes_through_verification_seam(self):
        cap = token(signer_pubkey_hex="00" * 1952, signature_hex="00" * 3309)
        check = mock.Mock(return_value=False)
        with mock.patch.object(signing, "mldsa65_verifier", return_value=check):
            self.refused("E_CUA_BAD_SIGNATURE", e.verify_token_signature, cap,
                         trusted_issuer_pubkeys=[cap.signer_pubkey_hex])
        self.assertEqual(check.call_args.args[:2], (bytes(1952), bytes(3309)))

    def test_schema(self):
        for invalid in (0, -1, False, True, 1.0, "1000", None):
            self.refused("E_CUA_SCHEMA_INVALID", e.parse_token, token(issued_at_ms=invalid))
        raw = asdict(token())
        del raw["issued_at_ms"]
        self.refused("E_CUA_SCHEMA_INVALID", e.parse_token, raw)
        for change in ({"schema": "other"}, {"ttl_ms": False}, {"ttl_ms": 0}, {"issued_at_ms": -1},
                       {"reversible": 1}, {"target": {}}, {"action": ""}, {"extra": True}):
            with self.subTest(change=change):
                self.refused("E_CUA_SCHEMA_INVALID", e.sign_token, asdict(token()) | change, sign)

    def test_phash_pdq_injection_refused(self):
        """AT-W30B-04. Reject mixed-case fields, including nested containers."""
        for key in ("pHash", "PdQ", "PhotoDNA", "neuralHash", "extra_PDq_digest"):
            with self.subTest(key=key):
                raw = asdict(token())
                raw["target"]["extra"] = [{"nested": {key: "bits"}}]
                self.refused("E_CUA_CLIENT_HASH", e.sign_token, raw, sign)
                self.refused("E_CUA_CLIENT_HASH", e.verify_five_layers, token(),
                             live(other=[{key: True}]), clock_ms=lambda: 1000)
                self.refused("E_CUA_PERCEPTUAL_ONLY", e.verify_five_layers, token(),
                             live(crop_digest={key: "bits"}), clock_ms=lambda: 1000)
                self.refused("E_CUA_PERCEPTUAL_ONLY", e.verify_five_layers, token(),
                             live(crop_digest={"alg": key, "hex": "00"}), clock_ms=lambda: 1000)


class ActuationTests(Checks):
    def setUp(self):
        self.executor = mock.Mock(return_value={"ok": True})
        self.ledger = e.EscrowLedger()
        self.ledger.mint(100)
        self.actuator = plane.ActuatorProcess(self.ledger, self.executor, verifier=verify, clock_ms=lambda: 1001)

    def check_failure(self, code, layer=None, **changes):
        key = f"slot-{self.ledger.counts()['avail']}"
        self.ledger.bind(key)
        failure = self.refused(code, self.actuator.actuate, signed(key), live(**changes), ARGS)
        self.assertEqual(failure.layer, layer)
        if layer:
            self.assertEqual(failure.modality_code, f"E_CUA_MODALITY_MISMATCH(L{layer})")
        self.assertIs(self.ledger.state_of(key), S.QUARANTINED)
        self.executor.assert_not_called()
        self.ledger.assert_conserved()

    def test_atkscopes_dom_mismatch(self):
        """AT-W30B-05. Every independent mismatch quarantines without desktop input."""
        for field, value in (
            ("pid", 32), ("pid", True), ("proc_start_time", "reused"), ("signer_id", "other"),
            ("image_sha256", "00" * 32), ("win_verify_trust_ok", False),
            ("cert_padding_check_enabled", 0), ("cert_padding_check_enabled", None),
        ):
            with self.subTest(field=field):
                self.check_failure("E_CUA_L1_IDENTITY", 1, **{field: value})
        self.check_failure("E_CUA_L2_ZORDER", 2, topmost_window_id="overlay")
        for value in ("", "ff", "A" * 32, "x" * 32, "f0" * 15 + "ff", None):
            self.check_failure("E_CUA_L2_FRAME_TOKEN", 2, chromium_frame_token=value)
        for field in ("dom_backend_node_id", "ax_role", "ax_name_digest"):
            self.check_failure("E_CUA_L3_TREE", 3, **{field: "other"})
        for field in BOX:
            for delta in (-3, 3):
                self.check_failure("E_CUA_L4_BBOX", 4, bbox_dev_px=BOX | {field: BOX[field] + delta})
        for dpi in (0, 2000, None, True):
            self.check_failure("E_CUA_L4_BBOX", 4, dpi_scale_milli=dpi)
        self.check_failure("E_CUA_L4_BBOX", 4, bbox_dev_px={"x": 1})
        for score, fraction, mask in (
            (0.969, 0.0001, "mask1"), (1, 0.0004, "mask1"), (1, 0, "wrong"),
            (float("nan"), 0, "mask1"), (1, -0.1, "mask1"), (True, 0, "mask1"),
        ):
            self.check_failure("E_CUA_L5_PIXELS", 5, crop_digest={"alg": "sha256", "hex": "00" * 32},
                               masked_ssim=score, global_changed_fraction=fraction, ssim_mask_ref=mask)
        self.check_failure("E_CUA_CLIENT_HASH", None, metadata={"PdQ": 1})

    def test_budget_checked_on_both_sides_of_every_layer(self):
        for tick in range(1, 11):
            now = mock.Mock(side_effect=[1000] * tick + [1151])
            self.actuator = plane.ActuatorProcess(self.ledger, self.executor, verifier=verify, clock_ms=now)
            self.check_failure("E_CUA_CHECK_BUDGET")
            self.assertEqual(now.call_count, tick + 1)
        clock = mock.Mock(side_effect=[1000] + [1150] * 10)
        e.verify_five_layers(token(), live(), clock_ms=clock)

    def test_os_trust_variants(self):
        for name, field in (("linux", "wp_security_context_ok"), ("darwin", "seccode_valid")):
            e.verify_five_layers(token(), live(os=name, **{field: True}), clock_ms=lambda: 1000)
            self.check_failure("E_CUA_L1_IDENTITY", 1, os=name, **{field: False})
        data = live(os_trust_verified=True, enable_cert_padding_check=True)
        del data["win_verify_trust_ok"], data["cert_padding_check_enabled"]
        e.verify_five_layers(token(), data, clock_ms=lambda: 1000)
        del data["enable_cert_padding_check"]
        self.refused("E_CUA_L1_IDENTITY", e.verify_five_layers, token(), data, clock_ms=lambda: 1000)

    def test_dpi_and_pixels_edges(self):
        for delta in (-2, 2):
            data = live(bbox_dev_px={k: v + delta for k, v in BOX.items()})
            e.verify_five_layers(token(), data, clock_ms=lambda: 1000)
        data = live(dpi_scale_milli=2000, bbox_dev_px={k: v * 2 for k, v in BOX.items()})
        e.verify_five_layers(token(), data, clock_ms=lambda: 1000)
        data = live(crop_digest={"alg": "blake3", "hex": "00" * 32},
                    masked_ssim=0.97, global_changed_fraction=0.0003999)
        e.verify_five_layers(token(), data, clock_ms=lambda: 1000)
        e.verify_five_layers(token(), live(masked_ssim=0, global_changed_fraction=1), clock_ms=lambda: 1000)

    def test_ttl_boundary_and_expiry(self):
        self.ledger.bind("cap1")
        cap = signed(ttl_ms=1)
        self.assertEqual(self.actuator.actuate(cap, live(), ARGS), {"ok": True})
        self.assertIs(self.ledger.state_of("cap1"), S.COMMITTED)
        self.ledger.bind("late")
        cap = signed("late", issued_at_ms=999, ttl_ms=1)
        self.refused("E_CUA_TOKEN_EXPIRED", self.actuator.actuate, cap, live(), ARGS)
        self.assertIs(self.ledger.state_of("late"), S.FORFEITED)
        self.executor.assert_called_once_with("click", ARGS)
        self.assertEqual(self.ledger.counts()["avail"], 98)

    def test_sigkill_and_executor_crash_are_terminal(self):
        for key in ("before", "during", "execute"):
            self.ledger.bind(key)
        self.ledger.dispatch("during")
        for key in ("before", "during"):
            self.assertIs(self.actuator.on_actuator_crash(key), S.FORFEITED)
        self.executor.side_effect = BrokenPipeError
        with self.assertRaises(BrokenPipeError):
            self.actuator.actuate(signed("execute"), live(), ARGS)
        self.assertIs(self.ledger.state_of("execute"), S.FORFEITED)
        self.assertEqual(self.ledger.counts()["avail"], 97)
        self.assertEqual(self.ledger.counts()["forfeited"], 3)
        self.refused("E_CUA_REFUND_FORBIDDEN", self.ledger.refund, "execute")
        self.ledger.assert_conserved()

    def test_signature_and_healing_precede_dispatch(self):
        self.ledger.bind("cap1")
        self.refused("E_CUA_BAD_SIGNATURE", self.actuator.actuate, token(), live(), ARGS)
        self.refused("E_CUA_HEALING_DISABLED", self.actuator.actuate, signed(), live(), ARGS,
                     healing_requested=True)
        self.assertIs(self.ledger.state_of("cap1"), S.RESERVED)
        self.assertTrue(e.enforce_healing_policy(token()))
        self.assertFalse(e.enforce_healing_policy(token(reversible=True), healing_requested=True))
        self.executor.assert_not_called()
        self.actuator.actuate(signed(reversible=True), live(), ARGS, healing_requested=True)
        self.assertIs(self.ledger.state_of("cap1"), S.COMMITTED)

    def test_missing_or_unsupported_pixel_proof(self):
        for proof in (None, {}, {"alg": "sha256"}, {"alg": "md5", "hex": "ab" * 16}):
            with self.subTest(proof=proof):
                self.check_failure("E_CUA_L5_PIXELS", 5, crop_digest=proof)

    def test_snapshot_is_consistent_through_final_layer(self):
        first = live()
        entered = threading.Event()
        resume = threading.Event()

        def pause_identity(target, snapshot):
            entered.set()
            self.assertTrue(resume.wait(5))
            self.assertEqual(snapshot["pid"], TARGET.pid)

        with mock.patch.object(e, "_identity", pause_identity), ThreadPoolExecutor(1) as pool:
            future = pool.submit(e.verify_five_layers, token(), first, clock_ms=lambda: 1000, budget_ms=5000)
            try:
                self.assertTrue(entered.wait(5))
                first["pid"] = 999
                first["bbox_dev_px"]["x"] = 1000
                first["crop_digest"]["hex"] = "00" * 32
            finally:
                resume.set()
            future.result()

    def test_parameter_binding(self):
        self.ledger.bind("cap1")
        self.refused("E_CUA_BAD_SIGNATURE", self.actuator.actuate, signed(), live(), ARGS | {"x": 1})
        self.executor.assert_not_called()
        self.assertIs(self.ledger.state_of("cap1"), S.QUARANTINED)

    def test_single_execution_under_replay(self):
        self.ledger.bind("cap1")
        cap = signed()

        def attempt(_):
            try:
                self.actuator.actuate(cap, live(), ARGS)
            except e.EscrowError as exc:
                self.assertEqual(exc.code, "E_CUA_INVALID_TRANSITION")
                return False
            return True

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(20))), 1)
        self.executor.assert_called_once()
        self.assertEqual(self.ledger.counts()["committed"], 1)


class PlaneIntegrationTests(Checks):
    def test_bypass_without_token(self):
        """AT-W30B-06. No direct path around escrow in either driver API."""
        for config in ({"require_escrow": True}, {"escrow_ledger": e.EscrowLedger()},
                       {"trusted_issuer_pubkeys": [FIXTURE_KEY]}, {"token_verifier": verify},
                       {"actuator_plane": plane.ActuatorProcess(e.EscrowLedger(), mock.Mock())}):
            backend = desktop.HeadlessDesktopBackend()
            driver = desktop.ComputerUseDriver(backend, **config)
            for fn in (driver.execute_mutating, driver.run_mutating_unlocked):
                for options in ({}, {"escrow_token": token()}, {"live_snapshot": live()}):
                    with self.assertRaises(desktop.ComputerUseError) as exc:
                        fn("click", ARGS, **options)
                    self.assertEqual(exc.exception.code, "scope_refused")
                    self.assertEqual(exc.exception.reason, "E_CUA_NO_ESCROW_TOKEN")
                with self.assertRaises(desktop.ComputerUseError) as exc:
                    fn("move", {"x": 1, "y": 1}, escrow_token=signed(), live_snapshot=live())
                self.assertEqual(exc.exception.reason, "E_CUA_TOKEN_ACTION_MISMATCH")
            self.assertFalse(backend.audit_log())

    def test_driver_end_to_end(self):
        ledger = e.EscrowLedger()
        budget = desktop.ActionBudget(max_steps=4)
        observer = desktop.HeadlessDesktopBackend(secret_value="sensitive-fixture")
        executor = desktop.HeadlessDesktopBackend()
        observer_plane = plane.PerceptionProcess(observer)
        actuator = plane.ActuatorProcess(ledger, executor.execute, clock_ms=lambda: 1000, verifier=verify)
        driver = desktop.ComputerUseDriver(
            executor, allow_observe=True, budget=budget, require_escrow=True,
            perception_plane=observer_plane, actuator_plane=actuator, escrow_ledger=ledger,
        )
        self.assertTrue(driver.require_escrow)
        self.assertIs(driver.escrow_ledger, ledger)
        self.assertIs(driver.perception_plane, observer_plane)
        self.assertIs(driver.actuator_plane, actuator)
        with mock.patch.object(executor, "observe", side_effect=AssertionError):
            tree, _ = driver.observe("accessibility_tree", driver.normalize("accessibility_tree", {}))
            frame, _ = driver.observe("screenshot", driver.normalize("screenshot", {}))
        self.assertNotIn("sensitive-fixture", json.dumps(tree))
        self.assertIn("[REDACTED]", json.dumps(tree))
        self.assertGreater(frame["bytes_len"], 0)
        self.assertEqual(budget.mint_escrow(ledger), 2)
        ledger.bind("cap1")
        result, usage = driver.execute_mutating("click", ARGS, escrow_token=signed(), live_snapshot=live())
        self.assertEqual(result["submit_clicks"], 1)
        self.assertEqual(usage["steps_used"], 3)
        self.assertIs(ledger.state_of("cap1"), S.COMMITTED)
        self.assertEqual(len(executor.audit_log()), 1)
        self.assertFalse(observer.audit_log())

    def test_ephemeral_actuator_and_legacy_driver(self):
        backend = desktop.HeadlessDesktopBackend()
        legacy = desktop.ComputerUseDriver(backend)
        self.assertEqual(legacy.execute_mutating("click", ARGS)[0]["submit_clicks"], 1)
        ledger = e.EscrowLedger()
        driver = desktop.ComputerUseDriver(backend, escrow_ledger=ledger, token_verifier=verify)
        driver.budget.mint_escrow(ledger, 1)
        ledger.bind("cap1")
        result = driver.run_mutating_unlocked("click", ARGS, escrow_token=signed(issued_at_ms=e.clock_ms()),
                                              live_snapshot=live())
        self.assertEqual(result["submit_clicks"], 2)
        self.assertIs(ledger.state_of("cap1"), S.COMMITTED)

    def test_budget_mint_limits(self):
        budget = desktop.ActionBudget(max_steps=3)
        ledger = e.EscrowLedger()
        budget.consume()
        for wrong in (0, 3, -1, 1.0, False):
            with self.assertRaises(desktop.ComputerUseError) as exc:
                budget.mint_escrow(ledger, wrong)
            self.assertEqual(exc.exception.reason, "step_budget_exceeded")
        self.assertEqual(budget.mint_escrow(ledger), 2)
        self.assertEqual(ledger.counts()["issued"], 2)

    def test_concurrent_escrow_allocations_are_bounded(self):
        budget = desktop.ActionBudget(max_steps=5)
        ledger = e.EscrowLedger()

        def request(_):
            try:
                return budget.mint_escrow(ledger, 1)
            except desktop.ComputerUseError as exc:
                self.assertEqual(exc.reason, "step_budget_exceeded")
                return 0

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(request, range(50))), 5)
        self.assertEqual(ledger.counts()["issued"], 5)

    def test_readonly_plane(self):
        observer = mock.Mock()
        read = mock.Mock()
        perception = plane.PerceptionProcess(observer, cdp_reader=read)
        perception.capture_frame()
        perception.read_accessibility_tree(max_nodes=4)
        self.assertEqual(observer.observe.call_args_list, [
            mock.call("screenshot", {}), mock.call("accessibility_tree", {"max_nodes": 4}),
        ])
        for method in ("DOMSnapshot.captureSnapshot", "DOM.describeNode", "Page.captureScreenshot"):
            perception.cdp_read(method, {})
        self.assertEqual(read.call_count, 3)
        for method in ("Input.dispatchKeyEvent", "Runtime.evaluate", "Page.navigate", "DOM.setAttributeValue"):
            self.refused("E_CUA_PERCEPTION_READONLY", perception.cdp_read, method, {})
        self.refused("E_CUA_PERCEPTION_READONLY", perception.observe, "click", {})
        self.assertEqual(read.call_count, 3)
        observer.execute.assert_not_called()

    def test_screenshot_bound_through_plane(self):
        obs = mock.Mock()
        obs.observe.return_value = {"data_base64": "", "bytes_len": desktop.MAX_SCREENSHOT_BYTES + 1}
        driver = desktop.ComputerUseDriver(desktop.HeadlessDesktopBackend(), allow_observe=True,
                                            perception_plane=plane.PerceptionProcess(obs))
        with self.assertRaises(desktop.ComputerUseError) as exc:
            driver.observe("screenshot", {})
        self.assertEqual(exc.exception.reason, "screenshot_too_large")

    def test_downscale_area(self):
        self.assertEqual(e.downscale_box_gray(bytes([0, 30, 60]), 3, 1, 2, 1), bytes([10, 50]))
        self.assertEqual(e.downscale_box_gray(bytes([0, 255, 255, 0]), 2, 2, 1, 1), b"\x80")
        self.assertEqual(e.downscale_box_gray(bytes([90] * 35), 5, 7, 4, 3), bytes([90] * 12))
        for method in ("box", "inter_area", "area"):
            self.assertEqual(e.validate_downscale_method(method), method)
        for method in ("nearest", "bilinear", "bicubic", "lanczos"):
            self.refused("E_CUA_DOWNSCALE_METHOD", e.validate_downscale_method, method)
        self.refused("E_CUA_SCHEMA_INVALID", e.downscale_box_gray, b"\x00", 1, 1, 2, 2)

    def test_source_boundaries(self):
        for module in (e, plane):
            text = Path(module.__file__).read_text(encoding="ascii")
            for word in ("CreateDesktopW", "pHash", "PDQ", "PhotoDNA", "NeuralHash", "imagehash",
                         "pdqhash", "CGVirtualDisplay", "CGEventPostToPid", "CaMeL-CUA"):
                self.assertNotIn(word.casefold(), text.casefold())
            tree = ast.parse(text)
            for stmt in tree.body:
                if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                    names = [a.name for a in stmt.names] + [getattr(stmt, "module", "")]
                    for name in names:
                        for forbidden in ("subprocess", "ctypes", "cryptography", "win32._api", "signing"):
                            self.assertNotIn(forbidden, name)
                if isinstance(stmt, ast.ClassDef) and stmt.name == "PerceptionProcess":
                    methods = {n.name for n in stmt.body if isinstance(n, ast.FunctionDef)}
                    self.assertEqual(methods, {"__init__", "capture_frame", "read_accessibility_tree",
                                               "cdp_read", "observe"})
                    for node in ast.walk(stmt):
                        if isinstance(node, ast.Attribute):
                            self.assertNotIn(node.attr, {"execute", "actuate", "SendInput", "click", "key_press"})


if __name__ == "__main__":
    unittest.main()
