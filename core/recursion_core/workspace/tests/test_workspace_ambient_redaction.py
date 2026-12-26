"""Regression tests for workspace ambient secret redaction and ZDR export digest consistency."""
from __future__ import annotations

import json
import time
import unittest
from dataclasses import replace

from recursion_core.workspace._flight_schema import _is_sensitive_key_or_value, _redact_ambient
from recursion_core.workspace._persistence import export_zdr_bundle
from recursion_core.workspace._types import AmbientBoundary, BoundarySnapshot, FlightBundle


class TestWorkspaceAmbientRedaction(unittest.TestCase):
    def test_ambient_and_flight_redact_secret_keys_and_values(self) -> None:
        """Sensitive keys and credential-shaped values under benign keys must be redacted."""
        secret_values = {
            "APP_ENDPOINT": "sk-" + "ant-api03-" + "A" * 44,
            "CONFIG_BLOB": "sk-" + "proj-" + "B" * 40,
            "NOTES": "gh" + "p_" + "C" * 36,
            "CUSTOM_ENV": "github_" + "pat_11AAAAAAA0123456789abcdef_" + "B" * 20,
            "TARGET_URL": "AK" + "IAIOSFODNN7EXAMPLE",
            "ALT_URL": "AS" + "IAIOSFODNN7EXAMPLE",
            "JWT_BLOB": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.abcdefghijklmnop",
            "PEM_BLOB": "-----BEGIN RSA " + "PRIVATE KEY-----\nexample\n-----END RSA PRIVATE KEY-----",
            "SSH_BLOB": "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nexample\n-----END OPENSSH PRIVATE KEY-----",
            "EXTRA_HDR": "Authorization: Bearer mysecretlowertoken",
            "COOKIE_HDR": "Cookie: session=mysecretcookieval",
            "QUERY_URL": "https://api.example.com/v1?api_key=mysecretvalue&mode=fast",
            "CONN_INFO": "postgres://admin:SuperSecretPass@db.internal:5432/prod",
            "DATABASE_URL": "postgres://db.internal/prod",
            "DB_URL": "sqlite:///local.db",
            "PGPASS": "inline-pass",
            "SESSION_ID": "sess-9999999",
            "COOKIE": "sid=abc",
            "JWT": "raw-token-val",
            "BEARER": "raw-bearer-val",
            "PRIVATE_CERT": "raw-cert-val",
        }
        benign_values = {
            "REGION": "us-east",
            "APP_ENV": "production",
            "SAFE_URL": "https://api.example.com/v1/health",
            "TARGET_NODE": "/configs/node-prod.json",
        }
        all_env = {**secret_values, **benign_values}
        ambient = AmbientBoundary.create(env_boundary=all_env, target_constraints=all_env)

        d = ambient.to_dict(redact_env_secrets=True)
        for k in secret_values:
            self.assertEqual(d["env_boundary"][k], "<redacted>", f"to_dict leaked env key {k}")
        for k, v in benign_values.items():
            self.assertEqual(d["env_boundary"][k], v, f"to_dict over-redacted benign key {k}")

        red = _redact_ambient(ambient)
        for k in secret_values:
            self.assertEqual(red.env_dict()[k], "<redacted>", f"_redact_ambient leaked env {k}")
            self.assertEqual(red.constraints_dict()[k], "<redacted>", f"_redact_ambient leaked constraint {k}")
        for k, v in benign_values.items():
            self.assertEqual(red.env_dict()[k], v, f"_redact_ambient over-redacted benign env {k}")
            self.assertEqual(red.constraints_dict()[k], v, f"_redact_ambient over-redacted benign constraint {k}")

    def test_credentials_under_benign_keys(self) -> None:
        values = (
            "redis://:" + "hunter2@cache:6379/0",
            "postgres://user:" + "p:a:ss@db/one",
            "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\nexample\n-----END PGP PRIVATE KEY BLOCK-----",
            "sk_" + "live_" + "x" * 24,
            "sk_" + "test_" + "y" * 24,
            "npm" + "_" + "z" * 36,
            "AI" + "za" + "A" * 24,
            "xo" + "xb-" + "b" * 16,
            "gl" + "pat-" + "c" * 16,
            "hf" + "_" + "d" * 24,
            "https://hooks." + "slack.com/services/T000/B000/" + "a" * 24,
            "token=" + "abc",
            "path;ToKeN=" + "abc",
            "notoken=,token=" + "abc",
            "metadata:Bearer\t" + "abc-_~+/=",
            "nonbearer Bearer " + "abcdef",
            "send bEaReR " + "abc123",
            "info\r\n\tProxy-Authorization \t: Basic\tabc",
            "info\n  Set-Cookie \t: id=1",
            "Bearer\nsecretvalue12345",
            "Bearer\xa0secretvalue12345",
            "Bearer\x0bsecretvalue",
            "Basic\x0csecretvalue",
            "Bearer\r\nabcdef",
        )
        for value in values:
            with self.subTest(value=value):
                data = {"APP": value}
                ambient = AmbientBoundary.create(env_boundary=data, target_constraints=data)
                redacted = ambient.to_dict(redact_env_secrets=True)
                self.assertEqual(redacted["env_boundary"], {"APP": "<redacted>"})
                self.assertEqual(redacted["target_constraints"], {"APP": "<redacted>"})
                self.assertEqual(redacted, _redact_ambient(ambient).to_dict())
        for value in ("redis://cache:6379/0", "redis://:@cache", "notoken=abc", "nonbearer abc123",
                      "app token=ab", "Cookie:\nexample", "-----BEGIN PGP PUBLIC KEY BLOCK-----"):
            with self.subTest(value=value):
                self.assertFalse(_is_sensitive_key_or_value("APP", value))

    def _assert_fast_rejection(self, value):
        # Use the fastest of five independent scans to exclude scheduler stalls.
        samples = []
        for _ in range(5):
            start = time.perf_counter_ns()
            found = _is_sensitive_key_or_value("APP", value)
            samples.append(time.perf_counter_ns() - start)
            self.assertFalse(found)
        self.assertLess(min(samples), 10_000_000, samples)

    def test_newline_runs_under_ten_ms(self) -> None:
        for value in ("\n" * 32_000, "\n " * 16_000, "\r\n\t" * 10_666,
                      "\n" * 100_000, "\n " * 50_000):
            with self.subTest(prefix=value[:3], length=len(value)):
                self._assert_fast_rejection(value)
        # Keep the whitespace inside the value and force the header scan.
        self._assert_fast_rejection("note\n" + "\n \t" * 10_666 + "Basic")
        self._assert_fast_rejection("note\n" + "\n " * 49_990 + "Cookie:")
        self._assert_fast_rejection("Bearer" + "\n \t" * 33_333)
        self._assert_fast_rejection("Basic" + "\r\n\xa0" * 33_333)
        for value in ("Bearer" + "\n" * 100_000 + "secret", "Basic" + "\r\n\xa0" * 33_333 + "secret"):
            samples = []
            for _ in range(5):
                start = time.perf_counter_ns()
                found = _is_sensitive_key_or_value("APP", value)
                samples.append(time.perf_counter_ns() - start)
                self.assertTrue(found)
            self.assertLess(min(samples), 100_000_000, samples)

    def test_credential_near_misses_under_ten_ms(self) -> None:
        for value in (
            "a" * 100_000,
            "://" + "a" * 50_000 + ":" + "b" * 50_000,
            "://" + ":" * 99_995 + "/@",
            "-----BEGIN PGP PRIVATE KEY BLOC-" * 1_000,
            ("sk_" + "live_") * 12_500,
            ("sk_" + "test_") * 12_500,
            ("npm" + "_") * 25_000,
            ("hooks." + "slack.com/service") * 4_300,
            "token=; " * 12_500,
            "note: Bearer " + "\t" * 99_980 + "!",
            "note " + "Bearer ; " * 4_000,
            "Proxy-Authorization:" + "\t" * 99_970 + "!",
        ):
            with self.subTest(prefix=value[:24], length=len(value)):
                self._assert_fast_rejection(value)

    def test_export_zdr_bundle_redacted_ambient_digest_consistent(self) -> None:
        """export_zdr_bundle(redact_env_secrets=True) digest must match the emitted redacted boundary."""
        ambient = AmbientBoundary.create(
            env_boundary={"API_KEY": "sk-" + "ant-api03-SECRETVALUE1234567890", "REGION": "us-east"},
            target_constraints={"API_KEY": "constraint-one", "endpoint": "postgres://user:one@db/app",
                                "target": "/configs/node-prod.json"},
        )
        zero = "0" * 64
        boundary = BoundarySnapshot(
            pre_state_hash=zero,
            post_state_hash=zero,
            boundary_pre_hash=zero,
            boundary_post_hash=zero,
            pre_generation=0,
            post_generation=0,
            total_workspace_files=0,
            read_set=(),
            write_set=(),
            read_pre_values={},
            write_pre_values={},
            write_post_values={},
            dir_listings=(),
            content_blobs={},
        )
        bundle = FlightBundle(
            schema="causal_flight_bundle.v1",
            run_id="run-redaction-check",
            outcome="pass",
            hard_task=False,
            ambient_boundary=ambient,
            boundary=boundary,
            steps=(),
            assistant_claim="ok",
            cot_trace="ok",
        )
        exported = export_zdr_bundle(bundle, redact_env_secrets=True)
        restored = AmbientBoundary.create(**exported["ambient_boundary"])
        self.assertEqual(restored.constraints_dict(), {
            "API_KEY": "<redacted>", "endpoint": "<redacted>", "target": "/configs/node-prod.json",
        })
        self.assertEqual(restored, _redact_ambient(ambient))
        self.assertNotIn("constraint-one", json.dumps(exported))
        self.assertNotIn("user:one", json.dumps(exported))
        self.assertEqual(exported["ambient_digest"], restored.digest())
        self.assertNotEqual(exported["ambient_digest"], ambient.digest())
        for update in ({"API_KEY": "constraint-two"}, {"endpoint": "postgres://user:two@db/app"}):
            changed = ambient.with_updates(target_constraints=update)
            self.assertNotEqual(changed.digest(), ambient.digest())
            rotated = replace(bundle, ambient_boundary=changed)
            self.assertEqual(export_zdr_bundle(rotated, redact_env_secrets=True), exported)
        raw = export_zdr_bundle(bundle, redact_env_secrets=False)
        self.assertEqual(raw["ambient_boundary"], ambient.to_dict())
        self.assertEqual(raw["ambient_digest"], ambient.digest())


if __name__ == "__main__":
    unittest.main()
