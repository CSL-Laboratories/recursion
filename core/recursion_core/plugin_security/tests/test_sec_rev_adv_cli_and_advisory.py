"""SEC-REV-ADV: IR-1 operator revocation CLI, OD28/R2 signed advisory verifier, and UNCERTAIN_IN_FLIGHT holds."""

from __future__ import annotations

import hashlib
import io
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.plugin_security import Refused, TrustStore, parse_manifest
from recursion_core.plugin_security import advisory_verifier as adv
from recursion_core.plugin_security import revocation_cli as revcli
from recursion_core.plugin_security.signing import key_id
from recursion_core.plugin_security.manifest import create_revocation_store
from recursion_core.plugin_security.tests.support import Key, manifest_bytes, needs_crypto

SCHEMA_PATH = Path(__file__).resolve().parents[4] / "schemas" / "advisory" / "v1" / "advisory_manifest.v1.json"


def _sample_manifest(pub_hex: str, sig_hex: str, *, seq: int = 1,
                     effective: str = "2027-01-10T00:00:00.000Z",
                     envelope_exp: str = "2027-06-10T00:00:00.000Z") -> dict:
    base = {
        "schema_version": "advisory_manifest.v1",
        "manifest_sequence": seq,
        "published_at_utc": "2026-12-10T00:00:00.000Z",
        "effective_until_utc": effective,
        "envelope_expires_at_utc": envelope_exp,
        "signing_key_id": key_id(pub_hex),
        "revoked_key_ids": [],
        "models": [{
            "provider_id": "anthropic",
            "model_id": "claude-sonnet",
            "input_usd_per_mtok_micros": 3000000,
            "output_usd_per_mtok_micros": 15000000,
            "cache_read_usd_per_mtok_micros": 300000,
            "cache_write_usd_per_mtok_micros": 3750000,
            "long_context_threshold_tokens": 200000,
            "long_context_multiplier_bps": 20000,
            "tool_call_surcharge_micros": 1000,
        }],
    }
    raw = adv.advisory_payload_bytes(base)
    base["payload_sha256_hex"] = hashlib.sha256(raw).hexdigest()
    base["signature_hex"] = sig_hex
    return base


class SecRevCliTests(unittest.TestCase):
    def test_revoke_cli_persists_wal_full_and_blocks_trust_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store_path = os.path.join(td, "revoked.sqlite3")
            create_revocation_store(store_path)
            dev_hex = (bytes([0x66]) * 32).hex()
            kid = key_id(dev_hex)

            out = io.StringIO()
            rc = revcli.main(["revoke", "--store", store_path, "--public-key", dev_hex], out=out)
            self.assertEqual(rc, 0)
            res = json.loads(out.getvalue())
            self.assertEqual((res["action"], res["key_id"], res["generation"], res["revoked"]),
                             ("revoke", kid, 1, True))

            # Immediate durable block on fresh TrustStore check (restart simulation).
            fresh = TrustStore({"dev": dev_hex}, revocation_store=store_path, read_only=True)
            manifest = parse_manifest(manifest_bytes(dev_hex))
            self.assertEqual(fresh.classify(manifest, "00" * 64), ("unsigned", None, "signer_key_revoked"))

            # Repeat revoke bumps generation monotonically.
            out2 = io.StringIO()
            self.assertEqual(revcli.main(["revoke", "--store", store_path, kid], out=out2), 0)
            self.assertEqual(json.loads(out2.getvalue())["generation"], 2)

            # list and check are read-only and report generation 2.
            out_list = io.StringIO()
            self.assertEqual(revcli.main(["list", "--store", store_path], out=out_list), 0)
            self.assertEqual(json.loads(out_list.getvalue())["revoked"], [{"generation": 2, "key_id": kid}])
            out_chk = io.StringIO()
            self.assertEqual(revcli.main(["check", "--store", store_path, kid], out=out_chk), 0)
            self.assertEqual(json.loads(out_chk.getvalue())["generation"], 2)

            # unrevoke-audit refuses without --operator-ack, succeeds with ack, and NEVER clears store!
            out_noack = io.StringIO()
            self.assertEqual(
                revcli.main(["unrevoke-audit", "--store", store_path, kid, "--reason", "rotated key"], out=out_noack),
                1,
            )
            self.assertEqual(json.loads(out_noack.getvalue())["code"], "operator_ack_required")

            out_ack = io.StringIO()
            self.assertEqual(
                revcli.main(["unrevoke-audit", "--store", store_path, kid, "--reason", "rotated key", "--operator-ack"],
                            out=out_ack),
                0,
            )
            packet = json.loads(out_ack.getvalue())
            self.assertTrue(packet["store_unchanged"])
            self.assertTrue(packet["revocation_remains_active"])
            self.assertEqual(packet["order_after_revocation_generation"], 2)
            self.assertEqual(len(packet["audit_sha256"]), 64)
            # Store still holds generation 2.
            still = TrustStore({"dev": dev_hex}, revocation_store=store_path, read_only=True)
            self.assertEqual(still.generation(kid), 2)

    def test_revoke_cli_refuses_missing_store_without_creating_it(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = os.path.join(td, "revoked.sqlite3")
            out = io.StringIO()
            rc = revcli.main(["revoke", "--store", missing, "ed25519:" + "a" * 32], out=out)
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out.getvalue())["code"], "revocation_store_missing")
            self.assertFalse(os.path.exists(missing))


class SecAdvisoryTwoClockTests(unittest.TestCase):
    def test_two_clock_fresh_warn_stale_and_envelope_expiry(self) -> None:
        pub = (bytes([0x77]) * 32).hex()
        m = _sample_manifest(pub, "ab" * 64, effective="2027-01-10T00:00:00.000Z",
                             envelope_exp="2027-01-20T00:00:00.000Z")
        trusted = {"root": pub}
        eff = adv.parse_utc_ms("2027-01-10T00:00:00.000Z")
        with mock.patch.object(adv, "verify", return_value=True):
            # 10 days before effective_until -> FRESH 10000 bps
            v_fresh = adv.verify_advisory_manifest(m, trusted_signing_keys=trusted, now_ms=eff - 10 * adv.DAY_MS)
            self.assertEqual((v_fresh.state, v_fresh.buffer_multiplier_bps, v_fresh.diagnostic),
                             ("FRESH", 10000, "PRICING_FRESH"))
            # 3 days before effective_until -> WARN_BUFFERED 12500 bps pre-expiry
            v_warn_pre = adv.verify_advisory_manifest(m, trusted_signing_keys=trusted, now_ms=eff - 3 * adv.DAY_MS)
            self.assertEqual((v_warn_pre.state, v_warn_pre.buffer_multiplier_bps, v_warn_pre.diagnostic),
                             ("WARN_BUFFERED", 12500, "PRICING_EXPIRY_WARNING"))
            # 5 days after effective_until (envelope still valid until +10d) -> WARN_BUFFERED post-expiry
            v_warn_post = adv.verify_advisory_manifest(m, trusted_signing_keys=trusted, now_ms=eff + 5 * adv.DAY_MS)
            self.assertEqual((v_warn_post.state, v_warn_post.buffer_multiplier_bps, v_warn_post.diagnostic),
                             ("WARN_BUFFERED", 12500, "PRICING_STALE_BUFFERED"))
            # 11 days after effective_until (past envelope_expires_at_utc +10d!) -> Clock 1 wins: INDETERMINATE!
            v_env_exp = adv.verify_advisory_manifest(m, trusted_signing_keys=trusted, now_ms=eff + 11 * adv.DAY_MS)
            self.assertEqual((v_env_exp.state, v_env_exp.crypto_valid, v_env_exp.diagnostic),
                             ("INDETERMINATE", False, "ENVELOPE_EXPIRED"))

            # With longer envelope expiry (+90d), +31 days past effective_until -> STALE_BLOCKED
            m_long = _sample_manifest(pub, "ab" * 64, effective="2027-01-10T00:00:00.000Z",
                                      envelope_exp="2027-06-10T00:00:00.000Z")
            v_stale = adv.verify_advisory_manifest(m_long, trusted_signing_keys=trusted, now_ms=eff + 31 * adv.DAY_MS)
            self.assertEqual((v_stale.state, v_stale.metered_allowed), ("STALE_BLOCKED", False))
            # Metered route blocked, flat-rate subscription still allowed with 0 hold.
            with self.assertRaises(Refused) as caught:
                adv.reserve_estimate_micros(input_tokens=1000, output_tokens=500, model_row=m_long["models"][0],
                                            verdict=v_stale, route_billing_class="metered_api")
            self.assertEqual(caught.exception.code, "advisory_stale_blocked")
            self.assertEqual(
                adv.reserve_estimate_micros(input_tokens=1000, output_tokens=500, model_row=m_long["models"][0],
                                            verdict=v_stale, route_billing_class="flat_rate_subscription"),
                0,
            )
            # Bool-in-int rejected strictly.
            with self.assertRaises(Refused) as bool_exc:
                adv.reserve_estimate_micros(input_tokens=True, output_tokens=10, model_row=m_long["models"][0],
                                            verdict=v_fresh)
            self.assertEqual(bool_exc.exception.code, "invalid_integer")
            # Rollback and equivocation fail closed as INDETERMINATE.
            v_rb = adv.verify_advisory_manifest(m_long, trusted_signing_keys=trusted, now_ms=eff - 10 * adv.DAY_MS,
                                                min_sequence=2)
            self.assertEqual(v_rb.state, "INDETERMINATE")
            v_eq = adv.verify_advisory_manifest(m_long, trusted_signing_keys=trusted, now_ms=eff - 10 * adv.DAY_MS,
                                                last_sequence=1, last_payload_sha256_hex="0" * 64)
            self.assertEqual(v_eq.state, "INDETERMINATE")

    @needs_crypto
    def test_real_ed25519_verify_and_tamper_fail_closed(self) -> None:
        signer = Key()
        draft = _sample_manifest(signer.public, "00" * 64)
        raw = adv.advisory_payload_bytes(draft)
        draft["signature_hex"] = signer.sign(adv.ADVISORY_DOMAIN_PREFIX + raw)
        now = adv.parse_utc_ms("2026-12-15T00:00:00.000Z")
        ok = adv.verify_advisory_manifest(draft, trusted_signing_keys={"root": signer.public}, now_ms=now)
        self.assertEqual((ok.state, ok.crypto_valid), ("FRESH", True))
        # Tamper price and re-digest without valid signature -> INDETERMINATE
        tampered = json.loads(json.dumps(draft))
        tampered["models"][0]["input_usd_per_mtok_micros"] = 1
        tampered["payload_sha256_hex"] = hashlib.sha256(adv.advisory_payload_bytes(tampered)).hexdigest()
        bad = adv.verify_advisory_manifest(tampered, trusted_signing_keys={"root": signer.public}, now_ms=now)
        self.assertEqual((bad.state, bad.crypto_valid, bad.metered_allowed), ("INDETERMINATE", False, False))

    def test_advisory_schema_file_present_and_closed(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["$id"], "advisory_manifest.v1.json")
        self.assertIs(schema["additionalProperties"], False)
        self.assertIn("envelope_expires_at_utc", schema["required"])


class SecUncertainHoldStoreTests(unittest.TestCase):
    def test_the_ledger_asks_the_wal_reset_rule_before_it_opens_a_file(self) -> None:
        from recursion_core.events import db as events_db
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "holds.sqlite3")
            with mock.patch.object(events_db, "sqlite_wal_refusal", return_value="an SQLite with the WAL-reset bug",
                                   create=True):
                with self.assertRaises(Refused) as refused:
                    adv.UncertainHoldStore(db_path)
            self.assertEqual("store_sqlite_wal_bug", refused.exception.code)
            self.assertFalse(os.path.exists(db_path))
            with mock.patch.object(events_db, "sqlite_wal_refusal", return_value=None, create=True):
                store = adv.UncertainHoldStore(db_path)
            store.close()
            self.assertTrue(os.path.exists(db_path))

    def test_crash_recovery_retains_uncertain_in_flight_and_blocks_agent_release(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "holds.sqlite3")
            store = adv.UncertainHoldStore(db_path)
            store.reserve("r-1", 500_000, cap_micros=1_000_000, now_ms=1000)
            store.close()  # simulate crash before settlement

            reopened = adv.UncertainHoldStore(db_path)
            promoted = reopened.reconcile_on_startup(now_ms=2000)
            self.assertEqual(promoted, ["r-1"])
            # 100% retained across restart and after +365 days elapsed.
            self.assertEqual(reopened.active_held_micros(), 500_000)
            with self.assertRaises(Refused) as cap_exc:
                reopened.reserve("r-2", 600_000, cap_micros=1_000_000, now_ms=2000 + 365 * adv.DAY_MS)
            self.assertEqual(cap_exc.exception.code, "reservation_refused")
            # Cannot release as definitely-not-sent once UNCERTAIN_IN_FLIGHT.
            with self.assertRaises(Refused) as dns_exc:
                reopened.release_definitely_not_sent("r-1", now_ms=3000)
            self.assertEqual(dns_exc.exception.code, "invalid_hold_transition")
            # Agent cannot release Tier-0 hold.
            with self.assertRaises(Refused) as ag_exc:
                reopened.reconcile_not_billed("r-1", now_ms=3000, authority_ref="auto", principal_kind="agent")
            self.assertEqual(ag_exc.exception.code, "tier0_billing_policy_immutable_to_agent")
            # Human operator authoritative release succeeds and audit hash chain verifies.
            rel = reopened.reconcile_not_billed("r-1", now_ms=4000, authority_ref="inv-404-not-billed",
                                                principal_kind="human_operator")
            self.assertEqual(rel["status"], "RELEASED")
            self.assertEqual(reopened.active_held_micros(), 0)
            self.assertTrue(reopened.verify_audit_chain())
            reopened.close()

    def test_concurrent_barrier_reservations_never_exceed_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "concurrent_holds.sqlite3")
            store = adv.UncertainHoldStore(db_path)
            try:
                barrier = threading.Barrier(8)
                results: list[str] = []
                lock = threading.Lock()

                def worker(idx: int) -> None:
                    barrier.wait()
                    try:
                        store.reserve(f"w-{idx}", 300_000, cap_micros=1_000_000, now_ms=1000 + idx)
                        outcome = "OK"
                    except Refused as exc:
                        outcome = exc.code
                    with lock:
                        results.append(outcome)

                threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                self.assertEqual(results.count("OK"), 3)
                self.assertEqual(results.count("reservation_refused"), 5)
                self.assertEqual(store.active_held_micros(), 900_000)
                self.assertTrue(store.verify_audit_chain())
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
