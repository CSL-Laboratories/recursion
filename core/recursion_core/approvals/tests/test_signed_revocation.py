"""Signed approvals and the monotonic revocation store they are checked against (``signed_revocation``).

Held here: the canonical payload (exact RFC 8785 bytes, printable ASCII, an exact member set, Gregorian timestamps);
the domain tag and the nonce bound by the signature; exclusive expiry, bounded skew and lifetime, an aware clock;
unknown keys, algorithm downgrades and every backend answer but ``True`` refused; ``S >= L``, non-canonical and
small-order Ed25519 points refused before the backend is asked, even when a lax backend would accept them (shown
with a small RFC 8032 implementation that lives in this file only); revoked keys and approvals refused, and the
store read only once a signature holds. For the store: a STRICT WAL database with its pragmas read back; no
database created by ``open`` when it went missing; a rewritten, truncated, re-hashed or rolled back chain
refused, an epoch pin honoured, a database ahead of its anchor taken; symbolic links, junctions and hard links
refused; one folder walk per open and a constant check per call (799-F1); Windows paths with no drive refused
(799-F3); eight threads revoking and verifying at once with no resurrected approval and no step back. The SQLite
connection is released at once on every path (a refused ``initialize`` or ``open``, and ``shutdown`` while a
reference is still held) with no ResourceWarning and no collector run; a folder sync whose fsync fails still
releases its descriptor; a second open is refused before it connects; ``audit`` refuses and latches a dropped
trigger or a bad anchor; ``point_problem`` refuses anything but 32 bytes; superscript device names are refused.
Last, a physical cut of each guarded line in a copy of the module turns its witness test red in a child
interpreter, and the byte-exact original turns it green again.
"""

from __future__ import annotations

import gc
import hashlib
import hmac
import json
import ntpath
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import warnings
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest import mock

from recursion_core.approvals import signed_revocation as sr
from recursion_core.approvals.signed_revocation import (
    APPROVAL_DOMAIN, APPROVAL_REASONS, ED25519, ED25519_L, ED25519_P, HYBRID_ED25519_MLDSA65, MAX_PAYLOAD_BYTES,
    NATIVE_NT, SMALL_ORDER_Y, STORE_REASONS, ApprovalVerifier, RevocationStore, RevocationStoreRefused,
    SignedApproval, SignedApprovalConfigError, SignedApprovalRefused, StoreHead, TrustedKey, build_payload,
    canonical_bytes, path_refusal, point_problem, signing_message, utc_stamp,
)

T0 = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)
ISSUED = "2026-12-13T11:59:00Z"
EXPIRES = "2026-12-13T12:09:00Z"
DIGEST = hashlib.sha256(b"the resource an approval names").hexdigest()
NONCE = "a1" * 16
RFC8032_SECRET = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
RFC8032_PUBLIC = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
RFC8032_SIGNATURE = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
    "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
MAC_PUBLIC = hashlib.sha256(b"stand-in key").digest()[:31] + b"\x11"
IDENTITY_ENCODING = (1).to_bytes(32, "little")
CUT_MARK = "SIGNED_REVOCATION_CUT "
# A child interpreter: load a copy of the module (cut or restored) in the module's place, then run one test of
# this file against it, and print its counts on one line.
CUT_RUNNER = (
    "import importlib.util, json, sys, unittest\n"
    "core, module_path, tests_path, test_name = sys.argv[1:5]\n"
    "sys.path.insert(0, core)\n"
    "import recursion_core.approvals as package\n"
    "name = 'recursion_core.approvals.signed_revocation'\n"
    "spec = importlib.util.spec_from_file_location(name, module_path)\n"
    "module = importlib.util.module_from_spec(spec)\n"
    "sys.modules[name] = module\n"
    "spec.loader.exec_module(module)\n"
    "package.signed_revocation = module\n"
    "spec = importlib.util.spec_from_file_location('signed_revocation_witness', tests_path)\n"
    "tests = importlib.util.module_from_spec(spec)\n"
    "sys.modules[spec.name] = tests\n"
    "spec.loader.exec_module(tests)\n"
    "suite = unittest.defaultTestLoader.loadTestsFromName(test_name, tests)\n"
    "result = unittest.TextTestRunner(stream=sys.stderr, verbosity=0).run(suite)\n"
    "counts = {'run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),\n"
    "          'skipped': len(result.skipped)}\n"
    "print('" + CUT_MARK + "' + json.dumps(counts, sort_keys=True))\n"
)
# (label, text of the module that occurs once, the cut, the witness test): each is a single guarded line.
CUTS = (
    ("M1-s-below-l", 'if int.from_bytes(signature[32:64], "little") >= ED25519_L:',
     'if int.from_bytes(signature[32:64], "little") >= 2 * ED25519_L:',
     "VerifierTests.test_s_at_or_above_l_refused"),
    ("M2-r-small-order", "        if r_problem is not None:", "        if False:",
     "VerifierTests.test_small_order_r_refused_before_backend"),
    ("M3-missing-store", "        if db_stat is None:", "        if False:",
     "StoreTests.test_open_never_creates_a_missing_database"),
    ("M4-chain-hash", "revoked_at, r_prev) != r_hash:", "revoked_at, r_prev) == r_hash and False:",
     "StoreTests.test_tampered_entry_detected_at_open"),
    ("M5-rolled-back", '        if anchor["seq"] > self._head.seq:\n            raise RevocationStoreRefused(',
     "        if False:\n            raise RevocationStoreRefused(", "StoreTests.test_truncated_chain_refused"),
    ("M6-expiry", "        if now_s >= expires_s:", "        if now_s > expires_s:",
     "VerifierTests.test_expiry_is_exclusive"),
    ("M7-799-F3-no-drive", "        if path[:1] in (", "        if False and path[:1] in (",
     "PathShapeTests.test_windows_rules_refuse_paths_with_no_drive"),
    ("M8-799-F1-one-walk", "            self._quick_check()", "            self._walk_all()",
     "StoreTests.test_folder_walk_happens_once_per_open"),
    ("M9-hard-link", "    if found.st_nlink != 1:", "    if found.st_nlink > 2:",
     "StoreTests.test_hard_links_refused"),
    ("M10-domain", '    if fields["domain"] != APPROVAL_DOMAIN:', "    if False:",
     "VerifierTests.test_domain_separation"),
    ("M11-key-revoked", "        if key_revoked:", "        if False:", "VerifierTests.test_revoked_key_refused"),
    ("M12-build-release", "        db.close()  # now,", "        db.in_transaction  # now,",
     "ReleaseAndAuditTests.test_failed_initialize_releases_its_connection_and_leaves_no_files"),
    ("M13-shutdown-release", "db.close()  # even while", "db.in_transaction  # even while",
     "ReleaseAndAuditTests.test_shutdown_releases_the_connection_while_a_reference_is_held"),
    ("M14-fsync-descriptor", "            os.close(descriptor)", "            int(descriptor)",
     "ReleaseAndAuditTests.test_folder_sync_releases_its_descriptor_when_fsync_fails"),
    ("M15-audit-schema", "before it\n        try:\n            self._check_shape()",
     "before it\n        try:\n            pass",
     "ReleaseAndAuditTests.test_audit_refuses_a_dropped_trigger_and_latches"),
    ("M16-audit-anchor", '        if reached != (anchor["epoch"], anchor["head"]):', "        if False:",
     "ReleaseAndAuditTests.test_audit_refuses_a_bad_anchor_and_latches"),
    ("M17-point-length", "    if type(encoding) is not bytes or len(encoding) != 32:", "    if False:",
     "Ed25519Reference.test_point_problem_refuses_anything_but_32_bytes"),
    ("M18-busy-before-connect",
     "if db_stat is not None and _OPEN_STORES.get((db_stat.st_dev, db_stat.st_ino)) is not None:", "if False:",
     "ReleaseAndAuditTests.test_second_open_is_refused_before_it_connects"),
    ("M19-superscript-devices", 'for n in (*range(1, 10), "\\u00b9", "\\u00b2", "\\u00b3")])',
     "for n in range(1, 10)])", "PathShapeTests.test_windows_superscript_device_names_refused"),
)


class Ed25519Reference(unittest.TestCase):
    """A small RFC 8032 Ed25519 for these tests only: the module does no signature arithmetic of its own.

    ``lax_verify`` is deliberately lax (no ``S < L`` check, no small-order screen, cofactorless), so a test can show
    that the module's own screens are what refuse a malleable or a torsion signature.
    """

    P = ED25519_P
    D = -121665 * pow(121666, ED25519_P - 2, ED25519_P) % ED25519_P
    SQRT_M1 = pow(2, (ED25519_P - 1) // 4, ED25519_P)
    ZERO = (0, 1, 1, 0)

    @classmethod
    def add(cls, a, b):
        p = cls.P
        first = (a[1] - a[0]) * (b[1] - b[0]) % p
        second = (a[1] + a[0]) * (b[1] + b[0]) % p
        cross = 2 * a[3] * b[3] * cls.D % p
        depth = 2 * a[2] * b[2] % p
        e, f, g, h = second - first, depth - cross, depth + cross, second + first
        return e * f % p, g * h % p, f * g % p, e * h % p

    @classmethod
    def mul(cls, scalar, point):
        total = cls.ZERO
        while scalar > 0:
            if scalar & 1:
                total = cls.add(total, point)
            point = cls.add(point, point)
            scalar >>= 1
        return total

    @classmethod
    def same(cls, a, b):
        return (a[0] * b[2] - b[0] * a[2]) % cls.P == 0 and (a[1] * b[2] - b[1] * a[2]) % cls.P == 0

    @classmethod
    def x_of(cls, y, sign):
        p = cls.P
        if y >= p:
            return None
        x2 = (y * y - 1) * pow(cls.D * y * y + 1, p - 2, p) % p
        if x2 == 0:
            return None if sign else 0
        x = pow(x2, (p + 3) // 8, p)
        if (x * x - x2) % p:
            x = x * cls.SQRT_M1 % p
        if (x * x - x2) % p:
            return None
        return p - x if (x & 1) != sign else x

    @classmethod
    def base(cls):
        y = 4 * pow(5, cls.P - 2, cls.P) % cls.P
        x = cls.x_of(y, 0)
        return x, y, 1, x * y % cls.P

    @classmethod
    def encode(cls, point):
        inverse = pow(point[2], cls.P - 2, cls.P)
        x, y = point[0] * inverse % cls.P, point[1] * inverse % cls.P
        return (y | ((x & 1) << 255)).to_bytes(32, "little")

    @classmethod
    def decode(cls, data):
        y = int.from_bytes(data, "little")
        x = cls.x_of(y & ((1 << 255) - 1), y >> 255)
        return None if x is None else (x, y & ((1 << 255) - 1), 1, x * (y & ((1 << 255) - 1)) % cls.P)

    @classmethod
    def expand(cls, secret):
        digest = hashlib.sha512(secret).digest()
        scalar = int.from_bytes(digest[:32], "little") & ((1 << 254) - 8) | (1 << 254)
        return scalar, digest[32:]

    @classmethod
    def public_key(cls, secret):
        return cls.encode(cls.mul(cls.expand(secret)[0], cls.base()))

    @classmethod
    def sign(cls, secret, message):
        scalar, seed = cls.expand(secret)
        public = cls.encode(cls.mul(scalar, cls.base()))
        r = int.from_bytes(hashlib.sha512(seed + message).digest(), "little") % ED25519_L
        big_r = cls.encode(cls.mul(r, cls.base()))
        h = int.from_bytes(hashlib.sha512(big_r + public + message).digest(), "little") % ED25519_L
        return big_r + ((r + h * scalar) % ED25519_L).to_bytes(32, "little")

    @classmethod
    def lax_verify(cls, public, message, signature):
        if len(public) != 32 or len(signature) != 64:
            return False
        point_a, point_r = cls.decode(public), cls.decode(signature[:32])
        if point_a is None or point_r is None:
            return False
        s = int.from_bytes(signature[32:], "little")
        h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % ED25519_L
        return cls.same(cls.mul(s, cls.base()), cls.add(point_r, cls.mul(h, point_a)))

    def test_rfc8032_test_1_signs_and_verifies(self):
        self.assertEqual(RFC8032_PUBLIC, self.public_key(RFC8032_SECRET))
        self.assertEqual(RFC8032_SIGNATURE, self.sign(RFC8032_SECRET, b""))
        self.assertTrue(self.lax_verify(RFC8032_PUBLIC, b"", RFC8032_SIGNATURE))
        self.assertFalse(self.lax_verify(RFC8032_PUBLIC, b"\x00", RFC8032_SIGNATURE))

    def test_small_order_set_is_exactly_the_8_torsion_subgroup(self):
        points = {}
        for y in SMALL_ORDER_Y:
            for sign in (0, 1):
                encoding = (y | (sign << 255)).to_bytes(32, "little")
                point = self.decode(encoding)
                if point is not None:
                    points[encoding] = point
                    self.assertTrue(self.same(self.ZERO, self.mul(8, point)), encoding.hex())
                    self.assertEqual("small_order", point_problem(encoding))
        self.assertEqual(8, len(points))
        generator = next(point for point in points.values() if not self.same(self.ZERO, self.mul(4, point)))
        subgroup = {self.encode(self.mul(k, generator)) for k in range(8)}
        self.assertEqual(set(points), subgroup)
        self.assertIsNone(point_problem(self.encode(self.base())))
        self.assertIsNone(point_problem(RFC8032_PUBLIC))
        self.assertEqual("noncanonical", point_problem(ED25519_P.to_bytes(32, "little")))
        self.assertEqual("noncanonical", point_problem((ED25519_P + 18).to_bytes(32, "little")))

    def test_point_problem_refuses_anything_but_32_bytes(self):
        self.assertEqual("noncanonical", point_problem(b""))
        self.assertEqual("noncanonical", point_problem(b"\x05"))
        self.assertEqual("noncanonical", point_problem(b"\x05" * 33))
        self.assertEqual("noncanonical", point_problem(bytes(31)))
        self.assertEqual("noncanonical", point_problem(bytearray(RFC8032_PUBLIC)))
        self.assertEqual("noncanonical", point_problem("not-bytes"))
        self.assertEqual("noncanonical", point_problem(None))
        self.assertIsNone(point_problem(RFC8032_PUBLIC))


class Harness(unittest.TestCase):
    """A scratch folder per test, a fast stand-in backend, keys, payloads and stores."""

    class MacBackend:
        """A stand-in for the host's backend: a "signature" is an HMAC of the message under the public key, shaped
        so the module's Ed25519 screens pass (``S < L``; ``R`` canonical and far from every small-order y)."""

        def __init__(self, accept_all: bool = False) -> None:
            self.accept_all = accept_all
            self.calls = 0
            self.lock = threading.Lock()

        def verify(self, alg, public_key, message, signature):
            with self.lock:
                self.calls += 1
            if self.accept_all:
                return True
            return hmac.compare_digest(signature, Harness.mac_sign(public_key, message, len(signature)))

    class RefBackend:
        """The host backend over ``Ed25519Reference.lax_verify``."""

        def __init__(self) -> None:
            self.calls = 0

        def verify(self, alg, public_key, message, signature):
            self.calls += 1
            return alg == ED25519 and Ed25519Reference.lax_verify(public_key, message, signature)

    class Answering:
        """A backend that answers one set value, or raises it."""

        def __init__(self, answer) -> None:
            self.answer = answer

        def verify(self, alg, public_key, message, signature):
            if isinstance(self.answer, BaseException):
                raise self.answer
            return self.answer

    @staticmethod
    def mac_sign(public_key, message, size=64):
        stream = b""
        counter = 0
        while len(stream) < size:
            stream += hmac.new(public_key, counter.to_bytes(4, "big") + message, hashlib.sha512).digest()
            counter += 1
        out = bytearray(stream[:size])
        out[31] = (out[31] & 0x3F) | 0x20
        out[63] &= 0x0F
        return bytes(out)

    def setUp(self) -> None:
        self.root = os.path.realpath(tempfile.mkdtemp(None, "signed-revocation-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.now = T0
        self.stores = []
        self.addCleanup(self.shut_all)

    def shut_all(self) -> None:
        for store in self.stores:
            store.shutdown()

    def clock(self):
        return self.now

    def paths(self, name="store"):
        folder = os.path.join(self.root, name)
        os.makedirs(folder, exist_ok=True)
        return os.path.join(folder, "revocations.sqlite3"), os.path.join(folder, "revocations.anchor")

    def new_store(self, name="store"):
        store = RevocationStore.initialize(*self.paths(name), clock=self.clock)
        self.stores.append(store)
        return store

    def open_store(self, name="store", **options):
        store = RevocationStore.open(*self.paths(name), clock=self.clock, **options)
        self.stores.append(store)
        return store

    def payload(self, **changes):
        fields = {"approval_id": "appr-1", "key_id": "mac-1", "alg": ED25519, "subject": "deploy the release",
                  "action": "repo.push", "resource_digest": DIGEST, "nonce": NONCE, "issued_at": ISSUED,
                  "expires_at": EXPIRES}
        fields.update(changes)
        return build_payload(**fields)

    def fields(self, **changes):
        found = json.loads(self.payload())
        found.update(changes)
        return found

    def mac_envelope(self, payload=None, **changes):
        payload = self.payload(**changes) if payload is None else payload
        return SignedApproval(payload, self.mac_sign(MAC_PUBLIC, signing_message(payload)))

    def mac_verifier(self, store, backend=None, **options):
        backend = backend if backend is not None else self.MacBackend()
        keys = [TrustedKey("mac-1", ED25519, MAC_PUBLIC)]
        return ApprovalVerifier(keys, backend, store, clock=self.clock, **options), backend

    def reason(self, call, *args, **kwargs):
        with self.assertRaises((SignedApprovalRefused, RevocationStoreRefused)) as caught:
            call(*args, **kwargs)
        found = caught.exception.reason
        self.assertIn(found, APPROVAL_REASONS | STORE_REASONS)
        return found

    def raw_sql(self, db_path, *statements):
        raw = sqlite3.connect(db_path, isolation_level=None)
        try:
            for statement in statements:
                raw.execute(statement)
        finally:
            raw.close()

    def schema_sql(self, name):
        return next(sql for _, found, sql in sr._SCHEMA if found == name)


class CanonicalPayloadTests(Harness):
    def test_build_payload_is_canonical_sorted_printable_ascii(self):
        payload = self.payload()
        self.assertEqual(payload, canonical_bytes(json.loads(payload)))
        self.assertEqual(list(json.loads(payload)), sorted(json.loads(payload)))
        self.assertEqual(b'{"action":"repo.push","alg":"ed25519","approval_id":"appr-1",', payload[:61])
        self.assertTrue(payload.isascii())
        self.assertEqual(APPROVAL_DOMAIN.encode("ascii") + b"\x00" + payload, signing_message(payload))

    def test_non_canonical_bytes_refused(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        good = self.payload()
        text = good.decode("ascii")
        cases = {
            "payload_not_canonical": [good.replace(b",", b", ", 1), json.dumps(json.loads(good)).encode("ascii"),
                                      good.replace(b"repo.push", b"repo\\u002epush"),
                                      good.replace(b"deploy the release", b"deploy\\/the release")],
            "payload_not_json": [b'{"action":"x",' + good[1:],
                                 good.replace(b'"schema_version":1', b'"schema_version":1.0'),
                                 good.replace(b'"schema_version":1', b'"schema_version":1e0'),
                                 good.replace(b'"schema_version":1', b'"schema_version":NaN'), good[:-1]],
            "payload_not_ascii": [good + b"\n", b"\xef\xbb\xbf" + good,
                                  text.replace("deploy", "d\u00e9ploy").encode("utf-8")],
            "payload_too_large": [good[:-1] + b',"z":"' + b"x" * MAX_PAYLOAD_BYTES + b'"}'],
            "payload_not_object": [b"[" + good + b"]", b"1"],
            "payload_shape": [good.replace(b"deploy", b"d\\u00e9ploy"), good.replace(b"deploy", b"deploy\\n")],
        }
        for expected, payloads in cases.items():
            for payload in payloads:
                with self.subTest(expected=expected, payload=payload[:40]):
                    self.assertEqual(expected, self.reason(verifier.verify, self.mac_envelope(payload)))
        self.assertEqual(0, backend.calls)

    def test_exact_member_set_and_exact_types(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        cases = [
            ("payload_shape", self.fields(extra="1")),
            ("payload_shape", {k: v for k, v in self.fields().items() if k != "nonce"}),
            ("payload_shape", self.fields(schema_version="1")),
            ("payload_shape", self.fields(schema_version=True)),
            ("schema_version", self.fields(schema_version=2)),
            ("alg_unsupported", self.fields(alg="rsa-pss")),
            ("payload_shape", self.fields(nonce="A1" * 16)),
            ("payload_shape", self.fields(nonce="a1" * 15)),
            ("payload_shape", self.fields(nonce="a1" * 33)),
            ("payload_shape", self.fields(nonce="a" * 33)),
            ("payload_shape", self.fields(resource_digest=DIGEST.upper())),
            ("payload_shape", self.fields(approval_id="Appr-1")),
            ("payload_shape", self.fields(action="Repo.push")),
            ("payload_shape", self.fields(subject="")),
            ("payload_shape", self.fields(subject="x" * 257)),
            ("payload_shape", self.fields(subject=7)),
        ]
        for expected, fields in cases:
            with self.subTest(expected=expected, fields=sorted(fields.items())[:2]):
                self.assertEqual(expected, self.reason(verifier.verify, self.mac_envelope(canonical_bytes(fields))))
        self.assertEqual("payload_shape", self.reason(self.payload, nonce="short"))
        self.assertEqual(0, backend.calls)

    def test_timestamps_are_gregorian_exact_utc(self):
        for stamp in ("2023-02-29T00:00:00Z", "2100-02-29T00:00:00Z", "2026-04-31T00:00:00Z", "2026-13-01T00:00:00Z",
                      "2026-12-13T24:00:00Z", "2026-12-13T23:59:60Z", "2026-12-13T12:00:00+00:00",
                      "2026-12-13T12:00:00z", "2026-12-13 12:00:00Z", "1969-12-31T23:59:59Z",
                      "2026-12-13T12:00:00.5Z", "26-12-13T12:00:00Z"):
            with self.subTest(stamp=stamp):
                self.assertEqual("timestamp_invalid", self.reason(self.payload, issued_at=stamp))
        for stamp in ("2024-02-29T00:00:00Z", "2000-02-29T00:00:00Z", "1970-01-01T00:00:00Z"):
            self.assertIn(stamp.encode("ascii"), self.payload(issued_at=stamp))
        self.assertEqual("2026-12-13T12:00:00Z", utc_stamp(datetime(2026, 12, 13, 13, 0, 0, 900000,
                                                                     tzinfo=timezone(timedelta(hours=1)))))
        self.assertEqual("clock_invalid", self.reason(utc_stamp, datetime(2026, 12, 13, 12, 0, 0)))


class VerifierTests(Harness):
    def ref_setup(self):
        store = self.new_store()
        backend = self.RefBackend()
        verifier = ApprovalVerifier([TrustedKey("rfc-1", ED25519, RFC8032_PUBLIC)], backend, store,
                                    clock=self.clock)
        payload = self.payload(key_id="rfc-1")
        return store, backend, verifier, payload, Ed25519Reference.sign(RFC8032_SECRET, signing_message(payload))

    def test_valid_ed25519_approval_verifies(self):
        store, backend, verifier, payload, signature = self.ref_setup()
        found = verifier.verify(SignedApproval(payload, signature))
        self.assertEqual(("appr-1", "rfc-1", ED25519, "deploy the release", "repo.push", DIGEST, NONCE),
                         (found.approval_id, found.key_id, found.alg, found.subject, found.action,
                          found.resource_digest, found.nonce))
        self.assertEqual((ISSUED, EXPIRES, 0), (found.issued_at, found.expires_at, found.store_seq))
        self.assertEqual(hashlib.sha256(payload).hexdigest(), found.payload_sha256)
        self.assertEqual(1, backend.calls)

    def test_tampered_payload_or_signature_refused(self):
        store, backend, verifier, payload, signature = self.ref_setup()
        other = self.payload(key_id="rfc-1", subject="deploy another release")
        self.assertEqual("signature_invalid", self.reason(verifier.verify, SignedApproval(other, signature)))
        flipped = signature[:40] + bytes([signature[40] ^ 1]) + signature[41:]
        self.assertEqual("signature_invalid", self.reason(verifier.verify, SignedApproval(payload, flipped)))
        moved = bytes([signature[0] ^ 1]) + signature[1:]
        self.assertIn(self.reason(verifier.verify, SignedApproval(payload, moved)),
                      {"signature_invalid", "signature_noncanonical"})

    def test_domain_separation(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        wrong_field = canonical_bytes(self.fields(domain="recursion.approval.other.v1"))
        self.assertEqual("domain_mismatch", self.reason(verifier.verify, self.mac_envelope(wrong_field)))
        payload = self.payload()
        for message in (b"recursion.approval.other.v1\x00" + payload, payload, APPROVAL_DOMAIN.encode() + payload):
            envelope = SignedApproval(payload, self.mac_sign(MAC_PUBLIC, message))
            self.assertEqual("signature_invalid", self.reason(verifier.verify, envelope))
        self.assertEqual("appr-1", verifier.verify(self.mac_envelope(payload)).approval_id)

    def test_nonce_is_bound_by_the_signature(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        envelope = self.mac_envelope()
        swapped = SignedApproval(self.payload(nonce="b2" * 16), envelope.signature)
        self.assertEqual("signature_invalid", self.reason(verifier.verify, swapped))
        self.assertEqual(NONCE, verifier.verify(envelope).nonce)

    def test_expiry_is_exclusive(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        envelope = self.mac_envelope()
        self.now = datetime(2026, 12, 13, 12, 8, 59, 999999, tzinfo=timezone.utc)
        self.assertEqual("appr-1", verifier.verify(envelope).approval_id)
        self.now = datetime(2026, 12, 13, 12, 9, 0, tzinfo=timezone.utc)
        self.assertEqual("expired", self.reason(verifier.verify, envelope))

    def test_issue_skew_and_lifetime_bounds(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        self.assertEqual("not_yet_valid", self.reason(
            verifier.verify, self.mac_envelope(issued_at="2026-12-13T12:00:31Z")))
        self.assertEqual("appr-1", verifier.verify(self.mac_envelope(issued_at="2026-12-13T12:00:30Z")).approval_id)
        self.assertEqual("lifetime_invalid", self.reason(
            verifier.verify, self.mac_envelope(issued_at="2026-12-13T11:59:00Z", expires_at="2026-12-13T12:59:01Z")))
        self.assertEqual("lifetime_invalid", self.reason(
            verifier.verify, self.mac_envelope(issued_at="2026-12-13T12:00:00Z", expires_at="2026-12-13T12:00:00Z")))
        tight, _ = self.mac_verifier(store, max_skew_s=0, max_lifetime_s=60)
        self.assertEqual("not_yet_valid", self.reason(
            tight.verify, self.mac_envelope(issued_at="2026-12-13T12:00:01Z", expires_at="2026-12-13T12:00:30Z")))
        self.assertEqual("lifetime_invalid", self.reason(tight.verify, self.mac_envelope()))

    def test_clock_must_be_aware(self):
        store = self.new_store()
        envelope = self.mac_envelope()
        for clock in (lambda: datetime(2026, 12, 13, 12, 0, 0), lambda: "2026-12-13T12:00:00Z",
                      lambda: 1, lambda: (_ for _ in ()).throw(OSError("no time"))):
            verifier = ApprovalVerifier([TrustedKey("mac-1", ED25519, MAC_PUBLIC)], self.MacBackend(), store,
                                        clock=clock)
            self.assertEqual("clock_invalid", self.reason(verifier.verify, envelope))
        east = timezone(timedelta(hours=9))
        verifier = ApprovalVerifier([TrustedKey("mac-1", ED25519, MAC_PUBLIC)], self.MacBackend(), store,
                                    clock=lambda: datetime(2026, 12, 13, 21, 0, 0, tzinfo=east))
        self.assertEqual("appr-1", verifier.verify(envelope).approval_id)

    def test_unknown_key_and_algorithm_downgrade_refused(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        self.assertEqual("key_unknown", self.reason(verifier.verify, self.mac_envelope(key_id="other-1")))
        self.assertEqual("alg_mismatch", self.reason(verifier.verify, self.mac_envelope(alg=HYBRID_ED25519_MLDSA65)))
        self.assertEqual(0, backend.calls)

    def test_s_at_or_above_l_refused(self):
        store, backend, verifier, payload, signature = self.ref_setup()
        s = int.from_bytes(signature[32:], "little")
        twin = signature[:32] + (s + ED25519_L).to_bytes(32, "little")
        self.assertTrue(Ed25519Reference.lax_verify(RFC8032_PUBLIC, signing_message(payload), twin))
        self.assertEqual("signature_noncanonical", self.reason(verifier.verify, SignedApproval(payload, twin)))
        at_l = signature[:32] + ED25519_L.to_bytes(32, "little")
        self.assertEqual("signature_noncanonical", self.reason(verifier.verify, SignedApproval(payload, at_l)))
        self.assertEqual(0, backend.calls)
        self.assertEqual("appr-1", verifier.verify(SignedApproval(payload, signature)).approval_id)

    def test_small_order_r_refused_before_backend(self):
        store = self.new_store()
        backend = self.MacBackend(accept_all=True)
        verifier, _ = self.mac_verifier(store, backend)
        payload = self.payload()
        for y in sorted(SMALL_ORDER_Y):
            with self.subTest(y=y % 1000):
                envelope = SignedApproval(payload, y.to_bytes(32, "little") + bytes(32))
                self.assertEqual("signature_small_order", self.reason(verifier.verify, envelope))
        envelope = SignedApproval(payload, ED25519_P.to_bytes(32, "little") + bytes(32))
        self.assertEqual("signature_noncanonical", self.reason(verifier.verify, envelope))
        self.assertEqual(0, backend.calls)

    def test_keys_are_screened_when_listed(self):
        store = self.new_store()
        self.assertTrue(Ed25519Reference.lax_verify(IDENTITY_ENCODING, b"any message", IDENTITY_ENCODING + bytes(32)))
        bad_keys = [TrustedKey("id-1", ED25519, IDENTITY_ENCODING),
                    TrustedKey("id-1", ED25519, ED25519_P.to_bytes(32, "little")),
                    TrustedKey("id-1", ED25519, MAC_PUBLIC[:31]), TrustedKey("Id-1", ED25519, MAC_PUBLIC),
                    TrustedKey("id-1", "rsa-pss", MAC_PUBLIC), ("id-1", ED25519, MAC_PUBLIC)]
        for key in bad_keys:
            with self.subTest(key=repr(key)[:50]):
                with self.assertRaises(SignedApprovalConfigError):
                    ApprovalVerifier([key], self.MacBackend(), store)
        good = TrustedKey("mac-1", ED25519, MAC_PUBLIC)
        for args, options in ((([good, good], self.MacBackend(), store), {}), (([good], object(), store), {}),
                              (([good], self.MacBackend(), None), {}),
                              (([good], self.MacBackend(), store), {"max_skew_s": 301}),
                              (([good], self.MacBackend(), store), {"max_lifetime_s": 0}),
                              (([good], self.MacBackend(), store), {"max_skew_s": True})):
            with self.subTest(options=options):
                with self.assertRaises(SignedApprovalConfigError):
                    ApprovalVerifier(*args, **options)

    def test_backend_answers_other_than_true_refused(self):
        store = self.new_store()
        envelope = self.mac_envelope()
        for answer, expected in ((1, "signature_invalid"), ("True", "signature_invalid"), (None, "signature_invalid"),
                                 (False, "signature_invalid"), (RuntimeError("down"), "backend_error")):
            with self.subTest(answer=repr(answer)):
                verifier, _ = self.mac_verifier(store, self.Answering(answer))
                self.assertEqual(expected, self.reason(verifier.verify, envelope))

    def test_envelope_types_and_signature_length(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        envelope = self.mac_envelope()
        for bad in (SignedApproval(envelope.payload.decode("ascii"), envelope.signature),
                    SignedApproval(envelope.payload, bytearray(envelope.signature)),
                    (envelope.payload, envelope.signature)):
            self.assertEqual("payload_shape", self.reason(verifier.verify, bad))
        for size in (0, 63, 65):
            short = SignedApproval(envelope.payload, (envelope.signature * 2)[:size])
            self.assertEqual("signature_length", self.reason(verifier.verify, short))
        self.assertEqual(0, backend.calls)

    def test_revoked_approval_refused(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        envelope = self.mac_envelope()
        self.assertEqual(0, verifier.verify(envelope).store_seq)
        entry = store.revoke_approval("appr-1")
        self.assertEqual((1, "approval", "appr-1"), (entry.seq, entry.kind, entry.target))
        self.assertEqual("approval_revoked", self.reason(verifier.verify, envelope))
        self.assertEqual(1, verifier.verify(self.mac_envelope(approval_id="appr-2")).store_seq)

    def test_revoked_key_refused(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        store.revoke_key("mac-1")
        self.assertEqual("key_revoked", self.reason(verifier.verify, self.mac_envelope()))
        self.assertEqual("key_revoked", self.reason(verifier.verify, self.mac_envelope(approval_id="appr-9")))

    def test_store_read_only_after_the_signature_holds(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        store.revoke_approval("appr-1")
        before = store.path_checks()
        forged = SignedApproval(self.payload(), bytes(31) + b"\x30" + bytes(32))
        self.assertEqual("signature_invalid", self.reason(verifier.verify, forged))
        self.assertEqual(before, store.path_checks())
        self.assertEqual("approval_revoked", self.reason(verifier.verify, self.mac_envelope()))

    def test_hybrid_sizes_and_its_ed25519_part_screened(self):
        store = self.new_store()
        public = MAC_PUBLIC + hashlib.sha256(b"pq part").digest() * 61
        backend = self.MacBackend()
        verifier = ApprovalVerifier([TrustedKey("hy-1", HYBRID_ED25519_MLDSA65, public)], backend, store,
                                    clock=self.clock)
        payload = self.payload(key_id="hy-1", alg=HYBRID_ED25519_MLDSA65)
        signature = self.mac_sign(public, signing_message(payload), 64 + 3309)
        self.assertEqual("hy-1", verifier.verify(SignedApproval(payload, signature)).key_id)
        self.assertEqual("signature_length", self.reason(verifier.verify, SignedApproval(payload, signature[:-1])))
        high = signature[:32] + ED25519_L.to_bytes(32, "little") + signature[64:]
        self.assertEqual("signature_noncanonical", self.reason(verifier.verify, SignedApproval(payload, high)))
        self.assertEqual("alg_mismatch", self.reason(verifier.verify, self.mac_envelope(key_id="hy-1")))
        with self.assertRaises(SignedApprovalConfigError):
            ApprovalVerifier([TrustedKey("hy-1", HYBRID_ED25519_MLDSA65, MAC_PUBLIC)], backend, store)

    def test_store_refusal_surfaces_as_revocation_unavailable(self):
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        store.shutdown()
        self.assertEqual("revocation_unavailable", self.reason(verifier.verify, self.mac_envelope()))


class PathShapeTests(unittest.TestCase):
    def test_windows_rules_refuse_paths_with_no_drive(self):
        for path in (r"\rev.sqlite3", "/rev.sqlite3", r"\\server\share\rev.sqlite3", r"\\?\C:\data\rev.sqlite3",
                     r"\\.\C:\data\rev.sqlite3", "//server/share/rev.sqlite3"):
            with self.subTest(path=path):
                self.assertEqual("path_no_drive", path_refusal(path, nt=True))

    def test_windows_rules_other_shapes(self):
        cases = {
            "path_not_absolute": ["C:rev.sqlite3", "rev.sqlite3", r"data\rev.sqlite3"],
            "path_not_normal": [r"C:\data\..\rev.sqlite3", "C:/data/rev.sqlite3", r"C:\data\.\rev.sqlite3",
                                r"C:\data\\rev.sqlite3", "C:\\data\\"],
            "path_alias": [r"C:\data\rev.sqlite3:stream", r"C:\data\rev.sqlite3.", r"C:\data \rev.sqlite3",
                           r"C:\data\re?v.sqlite3", r"C:\data\rev*.sqlite3"],
            "path_reserved": [r"C:\data\CON", r"C:\data\nul.txt", r"C:\data\com1.sqlite3", r"C:\LPT9\rev.sqlite3"],
            "path_invalid": ["", "C:\\data\\a\x00b", "C:\\data\\a\nb", "C:\\" + "a" * 5000, None, b"C:\\data"],
        }
        for expected, paths in cases.items():
            for path in paths:
                with self.subTest(path=path):
                    self.assertEqual(expected, path_refusal(path, nt=True))
        for path in (r"C:\data\rev.sqlite3", r"c:\data\store\rev.sqlite3", r"D:\a b\rev.v1.sqlite3"):
            self.assertIsNone(path_refusal(path, nt=True))

    def test_windows_superscript_device_names_refused(self):
        isreserved = getattr(ntpath, "isreserved", None)  # from 3.13 on, the standard library's own rule
        for name in ("COM\u00b9", "com\u00b2.sqlite3", "Lpt\u00b3", "LPT\u00b9.db", "lpt\u00b2 .v1.db",
                     "Com\u00b3\\rev.sqlite3"):
            path = "C:\\data\\" + name
            with self.subTest(path=path):
                self.assertEqual("path_reserved", path_refusal(path, nt=True))
                self.assertTrue(isreserved is None or isreserved(path))
        for name in ("com\u00b9x.db", "com\u2074.db", "lpt0.db", "rev\u00b9.db"):
            path = "C:\\data\\" + name
            with self.subTest(path=path):
                self.assertIsNone(path_refusal(path, nt=True))
                self.assertTrue(isreserved is None or not isreserved(path))

    def test_posix_rules(self):
        cases = {"path_not_absolute": ["srv/rev.sqlite3", "//srv/rev.sqlite3", r"C:\data\rev.sqlite3"],
                 "path_not_normal": ["/srv/../rev.sqlite3", "/srv/./rev.sqlite3", "/srv//rev.sqlite3", "/srv/rev/"],
                 "path_invalid": ["", "/srv/a\x00b"]}
        for expected, paths in cases.items():
            for path in paths:
                with self.subTest(path=path):
                    self.assertEqual(expected, path_refusal(path, nt=False))
        self.assertIsNone(path_refusal("/srv/store/rev.sqlite3", nt=False))

    def test_native_flag_and_a_store_path_with_no_drive(self):
        self.assertEqual(sys.platform == "win32" and os.name == "nt" and os.path is ntpath, NATIVE_NT)
        expected = "path_no_drive" if NATIVE_NT else "path_not_absolute"
        for call in (RevocationStore.open, RevocationStore.initialize):
            with self.assertRaises(RevocationStoreRefused) as caught:
                call(r"\rev.sqlite3", r"\rev.anchor")
            self.assertEqual(expected, caught.exception.reason)
        with self.assertRaises(TypeError):
            RevocationStore()


class StoreTests(Harness):
    def test_initialize_builds_a_strict_wal_store(self):
        store = self.new_store()
        db, anchor = self.paths()
        self.assertEqual(StoreHead(0, 0, store.head().head), store.head())
        sidecars = {"revocations.sqlite3-wal", "revocations.sqlite3-shm"}
        found = set(os.listdir(os.path.dirname(db))) - sidecars
        self.assertEqual({"revocations.sqlite3", "revocations.anchor"}, found)
        for name, value, wanted in sr._PRAGMAS:
            self.assertEqual(wanted, store._db.execute(f"PRAGMA {name}").fetchone()[0], name)
        tables = dict(store._db.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table'"))
        self.assertTrue(all(sql.endswith(") STRICT") for sql in tables.values()), tables)
        self.assertEqual(1, os.lstat(db).st_nlink)
        with open(anchor, "rb") as handle:
            found = json.loads(handle.read())
        self.assertEqual((0, 0, store.head().head), (found["epoch"], found["seq"], found["head"]))

    def test_initialize_refuses_existing_files(self):
        self.new_store()
        db, anchor = self.paths()
        self.assertEqual("store_exists", self.reason(RevocationStore.initialize, db, anchor))
        db2, anchor2 = self.paths("second")
        with open(db2 + "-wal", "wb"):
            pass
        self.assertEqual("store_exists", self.reason(RevocationStore.initialize, db2, anchor2))
        self.assertEqual("path_invalid", self.reason(RevocationStore.initialize, db2, db2 + "-wal"))
        self.assertEqual(["revocations.sqlite3-wal"], os.listdir(os.path.dirname(db2)))

    def test_open_never_creates_a_missing_database(self):
        store = self.new_store()
        store.shutdown()
        db, anchor = self.paths()
        for path in (db, db + "-wal", db + "-shm"):
            if os.path.exists(path):
                os.remove(path)
        self.assertEqual("store_missing", self.reason(RevocationStore.open, db, anchor))
        self.assertFalse(os.path.exists(db))
        os.remove(anchor)
        self.assertEqual("store_absent", self.reason(RevocationStore.open, db, anchor))
        self.assertEqual([], os.listdir(os.path.dirname(db)))

    def test_anchor_missing_refused(self):
        store = self.new_store()
        store.shutdown()
        db, anchor = self.paths()
        os.remove(anchor)
        self.assertEqual("anchor_missing", self.reason(RevocationStore.open, db, anchor))

    def test_database_removed_while_open_is_refused(self):
        store = self.new_store()
        db, anchor = self.paths()
        try:
            os.remove(db)
        except PermissionError:
            self.assertTrue(NATIVE_NT, "only a Windows host keeps an open file from being removed")
            self.assertEqual(0, store.head().seq)
            store.shutdown()
            os.remove(db)
        else:
            self.assertEqual("store_missing", self.reason(store.status, "mac-1", "appr-1"))
            self.assertEqual("store_missing", self.reason(store.head))
            store.shutdown()
        self.assertEqual("store_missing", self.reason(RevocationStore.open, db, anchor))
        self.assertFalse(os.path.exists(db))

    def test_store_or_anchor_of_another_store_refused(self):
        first = self.new_store()
        first.revoke_approval("appr-1")
        second = self.new_store("other")
        first.shutdown()
        second.shutdown()
        db, anchor = self.paths()
        db2, anchor2 = self.paths("other")
        shutil.copyfile(anchor, anchor + ".keep")
        shutil.copyfile(anchor2, anchor)
        self.assertEqual("anchor_mismatch", self.reason(RevocationStore.open, db, anchor))
        os.replace(anchor + ".keep", anchor)
        shutil.copyfile(db2, db)
        self.assertEqual("anchor_mismatch", self.reason(RevocationStore.open, db, anchor))

    def test_tampered_entry_detected_at_open(self):
        store = self.new_store()
        for name in ("appr-1", "appr-2", "appr-3"):
            store.revoke_approval(name)
        store.shutdown()
        db, anchor = self.paths()
        self.raw_sql(db, "DROP TRIGGER revocations_no_update",
                     "UPDATE revocations SET target = 'appr-9' WHERE seq = 2",
                     self.schema_sql("revocations_no_update"))
        self.assertEqual("chain_broken", self.reason(RevocationStore.open, db, anchor))

    def test_schema_change_refused(self):
        store = self.new_store()
        store.shutdown()
        db, anchor = self.paths()
        self.raw_sql(db, "DROP TRIGGER revocations_no_delete")
        self.assertEqual("store_schema", self.reason(RevocationStore.open, db, anchor))

    def test_truncated_chain_refused(self):
        store = self.new_store()
        store.revoke_approval("appr-1")
        store.revoke_approval("appr-2")
        store.shutdown()
        db, anchor = self.paths()
        self.raw_sql(db, "DROP TRIGGER revocations_no_delete", "DELETE FROM revocations WHERE seq = 2",
                     self.schema_sql("revocations_no_delete"))
        self.assertEqual("store_rolled_back", self.reason(RevocationStore.open, db, anchor))

    def test_rewritten_head_with_a_recomputed_hash_refused(self):
        store = self.new_store()
        entry = store.revoke_approval("appr-1")
        store_id = store._store_id
        store.shutdown()
        db, anchor = self.paths()
        rehashed = sr._entry_hash(store_id, 1, 0, "approval", "appr-7", entry.revoked_at, entry.prev)
        self.raw_sql(db, "DROP TRIGGER revocations_no_update",
                     f"UPDATE revocations SET target = 'appr-7', hash = '{rehashed}' WHERE seq = 1",
                     self.schema_sql("revocations_no_update"))
        self.assertEqual("chain_mismatch", self.reason(RevocationStore.open, db, anchor))

    def test_rolled_back_copy_and_epoch_pin_refused(self):
        store = self.new_store()
        store.shutdown()
        db, anchor = self.paths()
        shutil.copyfile(db, db + ".old")
        shutil.copyfile(anchor, anchor + ".old")
        store = self.open_store()
        self.assertEqual((1, 1, "epoch", "1"), (lambda e: (e.seq, e.epoch, e.kind, e.target))(store.advance_epoch()))
        self.assertEqual(1, store.revoke_approval("appr-1").epoch)
        store.shutdown()
        shutil.copyfile(db + ".old", db)
        self.assertEqual("store_rolled_back", self.reason(RevocationStore.open, db, anchor))
        shutil.copyfile(anchor + ".old", anchor)
        self.assertEqual("epoch_rolled_back", self.reason(RevocationStore.open, db, anchor, min_epoch=1))
        self.assertEqual(0, self.open_store().head().epoch)

    def test_database_ahead_of_its_anchor_is_taken_and_the_anchor_moves_up(self):
        store = self.new_store()
        store.shutdown()
        db, anchor = self.paths()
        shutil.copyfile(anchor, anchor + ".old")
        store = self.open_store()
        store.revoke_approval("appr-1")
        head = store.head()
        store.shutdown()
        os.replace(anchor + ".old", anchor)
        self.assertEqual(head, self.open_store().head())
        with open(anchor, "rb") as handle:
            self.assertEqual((1, head.head), (lambda a: (a["seq"], a["head"]))(json.loads(handle.read())))

    def test_anchor_tampered_or_malformed_refused(self):
        store = self.new_store()
        store.revoke_approval("appr-1")
        store.shutdown()
        db, anchor = self.paths()
        with open(anchor, "rb") as handle:
            good = json.loads(handle.read())
        variants = {
            "chain_mismatch": canonical_bytes(dict(good, head="0" * 64)),
            "anchor_invalid": [json.dumps(good).encode("ascii"), canonical_bytes(dict(good, extra=1)),
                               canonical_bytes(dict(good, seq=-1)), canonical_bytes(dict(good, schema_version=2)),
                               canonical_bytes(dict(good, head="X" * 64)), b" " * 2000, b""],
        }
        for expected, payloads in variants.items():
            for raw in payloads if isinstance(payloads, list) else [payloads]:
                with self.subTest(expected=expected, raw=raw[:30]):
                    with open(anchor, "wb") as handle:
                        handle.write(raw)
                    self.assertEqual(expected, self.reason(RevocationStore.open, db, anchor))

    def test_entries_are_append_only(self):
        store = self.new_store()
        store.revoke_approval("appr-1")
        db, anchor = self.paths()
        for statement in ("UPDATE revocations SET target = 'appr-2' WHERE seq = 1", "DELETE FROM revocations",
                          "UPDATE store_meta SET value = '2'", "DELETE FROM store_meta"):
            with self.subTest(statement=statement):
                with self.assertRaises(sqlite3.DatabaseError):
                    self.raw_sql(db, statement)
        self.assertEqual(1, store.audit().seq)

    def test_links_and_junctions_refused(self):
        store = self.new_store()
        store.shutdown()
        db, anchor = self.paths()
        folder = os.path.dirname(db)
        linked = os.path.join(self.root, "linked")
        try:
            os.symlink(folder, linked, target_is_directory=True)
            made = "symlink"
        except OSError:
            self.assertTrue(NATIVE_NT, "a POSIX host makes symbolic links")
            import _winapi
            _winapi.CreateJunction(folder, linked)
            made = "junction"
        self.addCleanup(lambda: os.path.lexists(linked) and (os.rmdir if NATIVE_NT else os.remove)(linked))
        via = (os.path.join(linked, "revocations.sqlite3"), os.path.join(linked, "revocations.anchor"))
        self.assertEqual("path_linked", self.reason(RevocationStore.open, *via))
        if made == "symlink":
            plain = os.path.join(self.root, "plain")
            os.mkdir(plain)
            os.symlink(db, os.path.join(plain, "revocations.sqlite3"))
            shutil.copyfile(anchor, os.path.join(plain, "revocations.anchor"))
            self.assertEqual("path_linked", self.reason(RevocationStore.open, *self.paths("plain")))
        self.assertEqual(0, self.open_store().head().seq)

    def test_hard_links_refused(self):
        store = self.new_store()
        store.shutdown()
        db, anchor = self.paths()
        twin = os.path.join(self.root, "twin.sqlite3")
        os.link(db, twin)
        self.assertEqual("path_hard_linked", self.reason(RevocationStore.open, db, anchor))
        os.remove(twin)
        os.link(anchor, twin)
        self.assertEqual("path_hard_linked", self.reason(RevocationStore.open, db, anchor))
        os.remove(twin)
        store = self.open_store()
        try:
            os.link(db, twin)
        except PermissionError:
            self.assertTrue(NATIVE_NT, "only a Windows host refuses to link an open file")
        else:
            self.assertEqual("path_hard_linked", self.reason(store.head))

    def test_folder_walk_happens_once_per_open(self):
        store = self.new_store()
        self.assertEqual((1, 0), store.path_checks())
        for _ in range(20):
            store.status("mac-1", "appr-1")
        store.revoke_approval("appr-1")
        store.revoke_key("mac-9")
        store.head()
        self.assertEqual((1, 23), store.path_checks())

    def test_second_open_in_one_process_refused_until_shutdown(self):
        store = self.new_store()
        self.assertEqual("store_busy", self.reason(RevocationStore.open, *self.paths()))
        store.shutdown()
        self.assertEqual(0, self.open_store().head().seq)

    def test_revocations_are_idempotent_and_targets_checked(self):
        store = self.new_store()
        first = store.revoke_approval("appr-1")
        self.assertEqual(first, store.revoke_approval("appr-1"))
        self.assertEqual(1, store.head().seq)
        for bad in ("Appr-1", "", "a" * 65, 7, None):
            with self.subTest(target=bad):
                self.assertEqual("target_invalid", self.reason(store.revoke_approval, bad))
                self.assertEqual("target_invalid", self.reason(store.revoke_key, bad))
        self.assertEqual(("key", 0), (lambda e: (e.kind, e.epoch))(store.revoke_key("mac-1")))
        self.assertEqual(("epoch", "1", 1), (lambda e: (e.kind, e.target, e.epoch))(store.advance_epoch()))
        self.assertEqual((True, True), store.status("mac-1", "appr-1")[:2])
        self.assertEqual((False, False), store.status("mac-2", "appr-2")[:2])

    def test_shutdown_releases_the_database(self):
        store = self.new_store()
        store.revoke_approval("appr-1")
        store.shutdown()
        store.shutdown()
        self.assertEqual("store_shut_down", self.reason(store.status, "mac-1", "appr-1"))
        db, anchor = self.paths()
        self.assertFalse(os.path.exists(db + "-wal"))
        os.replace(db, db + ".moved")
        os.replace(db + ".moved", db)
        naive = self.open_store()
        naive._clock = lambda: datetime(2026, 12, 13)
        self.assertEqual("clock_invalid", self.reason(naive.revoke_approval, "appr-2"))
        self.assertEqual(1, naive.head().seq)

    def test_audit_finds_a_rewrite_made_while_open(self):
        store = self.new_store()
        store.revoke_approval("appr-1")
        store.revoke_approval("appr-2")
        self.assertEqual(2, store.audit().seq)
        db, anchor = self.paths()
        self.raw_sql(db, "DROP TRIGGER revocations_no_update",
                     "UPDATE revocations SET target = 'appr-8' WHERE seq = 1",
                     self.schema_sql("revocations_no_update"))
        self.assertEqual("chain_broken", self.reason(store.audit))
        self.assertEqual("chain_broken", self.reason(store.status, "mac-1", "appr-1"))

    def test_clock_of_the_store_must_be_aware(self):
        db, anchor = self.paths()
        self.assertEqual("clock_invalid", self.reason(RevocationStore.initialize, db, anchor,
                                                      clock=lambda: datetime(2026, 12, 13)))
        self.assertEqual([], os.listdir(os.path.dirname(db)))
        self.assertEqual("epoch_invalid", self.reason(RevocationStore.open, db, anchor, min_epoch=-1))


class ReleaseAndAuditTests(Harness):
    """The connection is released at once on every path, a folder sync never leaks its descriptor, a second open
    is refused before it connects, and ``audit`` repeats the checks of open and latches what it refuses."""

    def failing_pragmas(self):
        """``_PRAGMAS`` with a last value SQLite never reports, so building or opening a store is refused."""

        return mock.patch.object(sr, "_PRAGMAS", sr._PRAGMAS[:-1] + (("trusted_schema", "OFF", 1),))

    def refused(self, call, *args, **kwargs):
        """The refusal ``call`` raises, with its traceback still alive (``assertRaises`` would clear its frames)."""

        try:
            call(*args, **kwargs)
        except RevocationStoreRefused as error:
            return error
        self.fail("no refusal")

    def connection_in(self, error):
        """The connection ``_apply_pragmas`` held when it refused, read from the live traceback."""

        frame = error.__traceback__
        while frame is not None and frame.tb_frame.f_code.co_name != "_apply_pragmas":
            frame = frame.tb_next
        self.assertIsNotNone(frame, "the refusal did not come from _apply_pragmas")
        return frame.tb_frame.f_locals["db"]

    def run_with_global_filters(self, witness):
        """One test of this file in a child interpreter whose warning filters are global to the process."""

        core = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(sr.__file__))))
        scratch = os.path.realpath(tempfile.mkdtemp(None, "signed-revocation-filters-"))
        self.addCleanup(shutil.rmtree, scratch, True)
        flags = ["-X", "gil=0"] if getattr(sys, "_is_gil_enabled", lambda: True)() is False else []
        env = dict(os.environ, TMP=scratch, TEMP=scratch, TMPDIR=scratch)
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-X", "utf8", *flags, "-X", "context_aware_warnings=0", "-c",
             CUT_RUNNER, core, os.path.abspath(sr.__file__), os.path.abspath(__file__), witness],
            capture_output=True, text=True, timeout=240, cwd=scratch, env=env, check=False)
        lines = [line for line in proc.stdout.splitlines() if line.startswith(CUT_MARK)]
        if not lines:
            return {"exit": proc.returncode, "stderr": proc.stderr[-1500:]}
        return json.loads(lines[-1][len(CUT_MARK):])

    def test_initialize_under_recorded_warnings_is_quiet_and_leaves_no_temp_files(self):
        db, anchor = self.paths()
        gc.collect()  # earlier garbage is finalized before any warning is recorded
        with warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            store = RevocationStore.initialize(db, anchor, clock=self.clock)
            store.revoke_approval("appr-1")
            store.shutdown()
            gc.collect()  # a connection left to its finalizer would surface here as a ResourceWarning
        self.assertEqual([], [str(item.message) for item in seen if issubclass(item.category, ResourceWarning)])
        self.assertEqual([], [name for name in os.listdir(os.path.dirname(db)) if ".init-" in name])
        self.assertEqual(1, self.open_store().head().seq)
        if getattr(sys.flags, "context_aware_warnings", 0):
            # Filters are local to the thread here; the runtime's other mode keeps them global, where a recorded
            # warning holds a finalized connection alive and a Windows host refuses the rename. Run it there too.
            self.assertEqual({"errors": 0, "failures": 0, "run": 1, "skipped": 0}, self.run_with_global_filters(
                "ReleaseAndAuditTests.test_initialize_under_recorded_warnings_is_quiet_and_leaves_no_temp_files"))

    def test_failed_initialize_releases_its_connection_and_leaves_no_files(self):
        db, anchor = self.paths()
        with self.failing_pragmas():
            error = self.refused(RevocationStore.initialize, db, anchor, clock=self.clock)
        self.assertEqual("store_pragma", error.reason)
        held = self.connection_in(error)
        with self.assertRaises(sqlite3.ProgrammingError):
            held.execute("SELECT 1")
        self.assertEqual([], os.listdir(os.path.dirname(db)))
        self.assertEqual(0, self.new_store().head().seq)

    def test_failed_open_releases_its_connection_at_once(self):
        store = self.new_store()
        store.shutdown()
        db, anchor = self.paths()
        with self.failing_pragmas():
            error = self.refused(RevocationStore.open, db, anchor, clock=self.clock)
        self.assertEqual("store_pragma", error.reason)
        held = self.connection_in(error)
        with self.assertRaises(sqlite3.ProgrammingError):
            held.execute("SELECT 1")
        os.replace(db, db + ".moved")  # a Windows host refuses this while any handle on the file is open
        os.replace(db + ".moved", db)
        self.assertEqual(0, self.open_store().head().seq)

    def test_shutdown_releases_the_connection_while_a_reference_is_held(self):
        store = self.new_store()
        store.revoke_approval("appr-1")
        held = store._db
        starts = []

        def watch(phase, info):
            if phase == "start":
                starts.append(info.get("generation"))

        enabled = gc.isenabled()
        gc.disable()  # from here only a collection that is asked for can start
        gc.callbacks.append(watch)
        try:
            store.shutdown()
        finally:
            gc.callbacks.remove(watch)
            if enabled:
                gc.enable()
        self.assertEqual([], starts)
        with self.assertRaises(sqlite3.ProgrammingError):
            held.execute("SELECT 1")
        db, anchor = self.paths()
        self.assertFalse(os.path.exists(db + "-wal"))
        os.replace(db, db + ".moved")  # a Windows host refuses this while any handle on the file is open
        os.replace(db + ".moved", db)
        self.assertEqual(1, self.open_store().head().seq)

    def test_folder_sync_releases_its_descriptor_when_fsync_fails(self):
        plain = os.path.join(self.root, "plain.bin")
        with open(plain, "wb"):
            pass
        real_open, real_close = os.open, os.close
        opened, released = [], []

        def open_plain(path, flags, *args, **kwargs):
            descriptor = real_open(plain, os.O_RDONLY)
            opened.append(descriptor)
            return descriptor

        def failing_fsync(descriptor):
            raise OSError(5, "simulated input/output error")

        def counting_release(descriptor):
            released.append(descriptor)
            real_close(descriptor)

        with mock.patch.object(sr.os, "open", open_plain), mock.patch.object(sr.os, "fsync", failing_fsync), \
                mock.patch.object(sr.os, "close", counting_release):
            sr._sync_directory(self.root)
        self.assertEqual(1, len(opened))
        self.assertEqual(opened, released)
        sr._sync_directory(self.root)  # unpatched: a real folder, synced where the host allows it, never raises
        os.remove(plain)

    def test_second_open_is_refused_before_it_connects(self):
        store = self.new_store()
        real_connect, calls = sr._connect, []

        def counting_connect(path):
            calls.append(path)
            return real_connect(path)

        with mock.patch.object(sr, "_connect", counting_connect):
            self.assertEqual("store_busy", self.reason(RevocationStore.open, *self.paths()))
        self.assertEqual([], calls)
        self.assertEqual(0, store.head().seq)

    def test_audit_refuses_a_dropped_trigger_and_latches(self):
        store = self.new_store()
        store.revoke_approval("appr-1")
        self.assertEqual(1, store.audit().seq)
        self.raw_sql(self.paths()[0], "DROP TRIGGER revocations_no_delete")
        self.assertEqual("store_schema", self.reason(store.audit))
        self.assertEqual("store_schema", self.reason(store.status, "mac-1", "appr-1"))

    def test_audit_refuses_a_bad_anchor_and_latches(self):
        self.new_store("other").shutdown()
        with open(self.paths("other")[1], "rb") as handle:
            swapped = handle.read()
        cases = (("chain_mismatch", lambda good: canonical_bytes(dict(good, head="0" * 64))),
                 ("chain_mismatch", lambda good: canonical_bytes(dict(good, epoch=good["epoch"] + 1))),
                 ("store_rolled_back", lambda good: canonical_bytes(dict(good, seq=good["seq"] + 5))),
                 ("anchor_mismatch", lambda good: canonical_bytes(dict(good, store_id="f" * 32))),
                 ("anchor_mismatch", lambda good: swapped),
                 ("anchor_invalid", lambda good: b"{}"))
        for number, (expected, change) in enumerate(cases):
            with self.subTest(case=number, expected=expected):
                store = self.new_store(f"case-{number}")
                store.revoke_approval("appr-1")
                self.assertEqual(1, store.audit().seq)
                anchor = self.paths(f"case-{number}")[1]
                with open(anchor, "rb") as handle:
                    good = json.loads(handle.read())
                with open(anchor, "wb") as handle:
                    handle.write(change(good))
                self.assertEqual(expected, self.reason(store.audit))
                self.assertEqual(expected, self.reason(store.status, "mac-1", "appr-1"))


class ConcurrencyTests(Harness):
    def test_eight_threads_revoke_and_verify_without_races(self):
        if sys._xoptions.get("gil") == "0":
            self.assertFalse(sys._is_gil_enabled())
        store = self.new_store()
        verifier, backend = self.mac_verifier(store)
        ids = [f"appr-{n}" for n in range(40)]
        envelopes = {name: self.mac_envelope(approval_id=name) for name in ids}
        barrier = threading.Barrier(8)
        problems = []

        def revoker(n):
            barrier.wait(30)
            for name in ids[n * 10:(n + 1) * 10]:
                if store.revoke_approval(name).target != name:
                    problems.append(("entry", name))
                store.revoke_approval("shared-1")

        def checker(n):
            barrier.wait(30)
            refused, last_seq = set(), -1
            for _ in range(12):
                for name in ids:
                    try:
                        found = verifier.verify(envelopes[name])
                    except SignedApprovalRefused as error:
                        if error.reason != "approval_revoked":
                            problems.append(("reason", error.reason))
                        refused.add(name)
                        continue
                    if name in refused:
                        problems.append(("revived", name))
                    if found.store_seq < last_seq:
                        problems.append(("went back", found.store_seq, last_seq))
                    last_seq = found.store_seq

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(revoker, n) for n in range(4)] + [pool.submit(checker, n) for n in range(4)]
            for future in futures:
                future.result(timeout=300)
        self.assertEqual([], problems)
        head = store.head()
        self.assertEqual(41, head.seq)
        self.assertEqual(head, store.audit())
        for name in ids:
            self.assertEqual("approval_revoked", self.reason(verifier.verify, envelopes[name]))
        with open(self.paths()[1], "rb") as handle:
            self.assertEqual((41, head.head), (lambda a: (a["seq"], a["head"]))(json.loads(handle.read())))
        store.shutdown()
        self.assertEqual(head, self.open_store().head())


class CheckCTests(unittest.TestCase):
    def test_each_cut_names_one_line_of_the_module_once(self):
        with open(sr.__file__, "rb") as handle:
            text = handle.read().decode("ascii")
        newline = "\r\n" if "\r\n" in text else "\n"  # a checkout may write CRLF
        self.assertGreaterEqual(len(CUTS), 5)
        self.assertEqual(len(CUTS), len({label for label, *_ in CUTS}))
        for label, original, cut, witness in CUTS:
            with self.subTest(cut=label):
                self.assertEqual(1, text.count(original.replace("\n", newline)))
                self.assertNotEqual(original, cut)
                self.assertEqual(original.count("\n"), cut.count("\n"))
                self.assertTrue(callable(getattr(globals()[witness.split(".")[0]], witness.split(".")[1])))

    def test_physical_cuts_go_red_and_the_restored_bytes_go_green(self):
        with open(sr.__file__, "rb") as handle:
            original = handle.read()
        digest = hashlib.sha256(original).hexdigest()
        newline = "\r\n" if b"\r\n" in original else "\n"  # a checkout may write CRLF
        core = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(sr.__file__))))
        tests_path = os.path.abspath(__file__)
        scratch = os.path.realpath(tempfile.mkdtemp(None, "signed-revocation-cuts-"))
        self.addCleanup(shutil.rmtree, scratch, True)
        flags = ["-X", "gil=0"] if getattr(sys, "_is_gil_enabled", lambda: True)() is False else []
        env = dict(os.environ, TMP=scratch, TEMP=scratch, TMPDIR=scratch)  # what a red child leaves stays in scratch

        def run(module_path, witness):
            proc = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-X", "utf8", *flags, "-c", CUT_RUNNER, core, module_path,
                 tests_path, witness], capture_output=True, text=True, timeout=240, cwd=scratch, env=env, check=False)
            lines = [line for line in proc.stdout.splitlines() if line.startswith(CUT_MARK)]
            if not lines:
                return {"exit": proc.returncode, "stderr": proc.stderr[-1500:]}
            return json.loads(lines[-1][len(CUT_MARK):])

        def cut(item):
            label, old, new, witness = item
            folder = os.path.join(scratch, label)
            os.mkdir(folder)
            target = os.path.join(folder, "signed_revocation.py")
            with open(target, "wb") as handle:
                handle.write(original.decode("ascii").replace(old.replace("\n", newline),
                                                              new.replace("\n", newline), 1).encode("ascii"))
            red = run(target, witness)
            with open(target, "wb") as handle:
                handle.write(original)
            with open(target, "rb") as handle:
                restored = hashlib.sha256(handle.read()).hexdigest()
            return label, red, restored, run(target, witness)

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(cut, CUTS))
        for label, red, restored, green in results:
            with self.subTest(cut=label):
                self.assertEqual((1, 0, 0), (red.get("run"), red.get("errors"), red.get("skipped")), red)
                self.assertGreaterEqual(red.get("failures", 0), 1, red)
                self.assertEqual(digest, restored)
                self.assertEqual({"errors": 0, "failures": 0, "run": 1, "skipped": 0}, green)


if __name__ == "__main__":
    unittest.main()
