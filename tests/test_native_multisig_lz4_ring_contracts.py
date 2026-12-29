"""Offline contracts for TBW1 blocks, policy-bound quorums and CSLRING2."""

import os
import random
import struct
import sys
import threading
import time
import unittest
from base64 import urlsafe_b64decode
from concurrent.futures import Future
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from importlib.util import find_spec
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

CORE = str(Path(__file__).absolute().parents[1] / "core")
if CORE not in sys.path:
    sys.path.insert(0, CORE)

from recursion_core import _native
from recursion_core.events import _lz4_native as lz4, turn_codec as codec
from recursion_core.mesh import hw_dsse_multisig as dsse
from recursion_core.plugin_host import _ring_host_bridge as bridge, shm_ring as wire
from recursion_core.plugin_security import _native_dispatch as nd, signing

MIB = 1 << 20
WORKERS = 8


def parallel(job):
    """Start all workers together and surface worker failures on the test thread."""
    gate = threading.Barrier(WORKERS, timeout=5)
    results = [Future() for _ in range(WORKERS)]

    def run(i):
        try:
            gate.wait()
            results[i].set_result(job(i))
        except BaseException as exc:
            results[i].set_exception(exc)

    threads = [threading.Thread(target=run, args=(i,), daemon=True) for i in range(WORKERS)]
    deadline = time.monotonic() + 8
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(max(0, deadline - time.monotonic()))
    if any(t.is_alive() for t in threads):
        raise AssertionError("worker deadline exceeded")
    # A failed job can strand earlier peers at a later barrier.
    for result in results:
        error = result.exception()
        if error is not None and not isinstance(error, threading.BrokenBarrierError):
            result.result()
    return [r.result() for r in results]


class Contract(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, RECURSION_NATIVE="auto", RECURSION_NATIVE_SHADOW="0"))

    def rejects(self, error, code, fn, *args, **kwargs):
        with self.assertRaises(error) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class Lz4Tests(Contract):
    def frame_error(self, reason, fn, *args):
        with self.assertRaises(codec.TurnFrameError) as caught:
            fn(*args)
        self.assertEqual(caught.exception.reason, reason)

    def test_cross_decode_matrix(self):
        self.assertEqual(lz4.NATIVE_MAX_BYTES, MIB)
        noise = random.Random(701).randbytes(65537)
        blocks = [bytes([i]) * 65536 for i in range(4)]
        stream = b"".join(blocks)
        cases = [b"", b"\xff", noise, stream, b"abc" * 8192]
        cases += [b"x" * n for n in (12, 13, 15, 270, 65535, 65536, MIB - 1, MIB, MIB + 1)]

        # Exercise the bounded ABI on machines without the optional extension too.
        def literals(data, *, max_out):
            self.assertEqual(max_out, MIB)
            if len(data) < 15:
                return bytes([len(data) << 4]) + data
            count, tail = divmod(len(data) - 15, 255)
            if len(data) + count + 2 > max_out:
                raise nd.NativeDispatchError("E_LZ4_BOUND")
            return b"\xf0" + b"\xff" * count + bytes([tail]) + data

        ops = {"lz4_compress_bounded": Mock(wraps=literals), "lz4_decompress_bounded": Mock(wraps=nd._decompress)}
        for raw in cases:
            n = len(raw)
            with self.subTest(n=n):
                os.environ["RECURSION_NATIVE"] = "0"
                pure = lz4.compress_frame_lz4(raw)
                if raw == noise:
                    self.assertGreater(len(pure), n)
                if n == MIB:
                    self.assertLess(len(pure), n // 100)
                os.environ["RECURSION_NATIVE"] = "auto"
                auto = lz4.compress_frame_lz4(memoryview(raw))
                self.assertIs(type(auto), bytes)
                self.assertEqual(lz4.decompress_frame_lz4(pure, n), raw)
                self.assertEqual(codec.lz4_block_decompress(auto, n), raw)
                self.assertEqual(lz4.decompress_frame_lz4(bytearray(auto), n), raw)
                with patch.object(nd, "impl", ops.__getitem__):
                    alt = lz4.compress_frame_lz4(raw)
                    self.assertEqual(codec.lz4_block_decompress(alt, n), raw)
                    self.assertEqual(lz4.decompress_frame_lz4(pure, n), raw)
        self.assertEqual(ops["lz4_compress_bounded"].call_count, len(cases) - 2)
        self.assertEqual(ops["lz4_decompress_bounded"].call_count, len(cases) - 1)
        # A stream of independent blocks has a separate length for each block.
        encoded = [(lz4.compress_frame_lz4(b), len(b)) for b in blocks]
        self.assertEqual(b"".join(lz4.decompress_frame_lz4(*b) for b in encoded), stream)

    def test_availability_and_strict_mode(self):
        raw, body = b"x", b"\x10x"
        if nd.native_available():
            os.environ["RECURSION_NATIVE"] = "1"
            self.assertIsNot(nd.impl("lz4_compress_bounded"), nd._compress)
            self.assertIsNot(nd.impl("lz4_decompress_bounded"), nd._decompress)
            self.assertEqual(lz4.decompress_frame_lz4(lz4.compress_frame_lz4(raw), 1), raw)
        with patch.object(_native, "probe", return_value=None):
            os.environ["RECURSION_NATIVE"] = "auto"
            self.assertEqual(lz4.compress_frame_lz4(raw), body)
            self.assertEqual(lz4.decompress_frame_lz4(body, 1), raw)
            os.environ["RECURSION_NATIVE"] = "1"
            for fn, args in ((lz4.compress_frame_lz4, (raw,)), (lz4.decompress_frame_lz4, (body, 1))):
                self.rejects(nd.NativeDispatchError, "E_NATIVE_REQUIRED", fn, *args)

    def test_bounded_dispatch_and_bypass(self):
        # A distinct legal literal block proves the selected encoder actually ran.
        raw = b"x" * 20
        literal = b"\xf0\x05" + raw
        enc, dec = Mock(return_value=literal), Mock(wraps=nd._decompress)
        ops = {"lz4_compress_bounded": enc, "lz4_decompress_bounded": dec}
        with patch.object(nd, "impl", ops.__getitem__):
            self.assertNotEqual(literal, codec.lz4_block_compress(raw))
            self.assertEqual(lz4.compress_frame_lz4(bytearray(raw)), literal)
            self.assertEqual(lz4.decompress_frame_lz4(literal, len(raw)), raw)
            enc.assert_called_once_with(raw, max_out=MIB)
            dec.assert_called_once_with(literal, expected_len=20, max_out=MIB)
            enc.side_effect = dec.side_effect = nd.NativeDispatchError("E_LZ4_BOUND")
            big = b"a" * MIB
            body = lz4.compress_frame_lz4(big)
            self.assertEqual(lz4.decompress_frame_lz4(body, MIB), big)
            enc.assert_called_with(big, max_out=MIB)
            dec.assert_called_with(body, expected_len=MIB, max_out=MIB)
        with patch.object(lz4, "_dispatch_module", side_effect=AssertionError("unexpected dispatch")):
            self.assertEqual(lz4.compress_frame_lz4(b""), b"\0")
            big += b"a"
            self.assertEqual(lz4.decompress_frame_lz4(lz4.compress_frame_lz4(big), len(big)), big)
            self.frame_error("lz4_overrun", lz4.decompress_frame_lz4, b"\x10" + big, 0)
            os.environ["RECURSION_NATIVE"] = "0"
            self.assertEqual(lz4.decompress_frame_lz4(lz4.compress_frame_lz4(raw), 20), raw)

    def test_refusals_and_invalid_backend_results(self):
        op = Mock()
        decode = lz4.decompress_frame_lz4
        with patch.object(nd, "impl", return_value=op):
            for code in ("E_LZ4_CORRUPT", "E_LZ4_RATIO", "E_LZ4_LEN"):
                op.side_effect = nd.NativeDispatchError(code)
                self.frame_error("lz4_bad_offset", decode, b"\0\0\0", 4)
                reason = "lz4_size_mismatch" if code == "E_LZ4_LEN" else "lz4_corrupt"
                self.frame_error(reason, decode, b"\x10x", 1)
            op.side_effect = nd.NativeDispatchError("E_NATIVE_CONTRACT")
            self.rejects(nd.NativeDispatchError, "E_NATIVE_CONTRACT", decode, b"\x10x", 1)
            op.side_effect = None
            for result in (b"", bytearray(b"x")):
                op.return_value = result
                self.frame_error("lz4_size_mismatch", decode, b"\x10x", 1)
                self.rejects(nd.NativeDispatchError, "E_LZ4_CORRUPT", lz4.compress_frame_lz4, b"x")

    def test_bad_blocks(self):
        cases = [(b"", 0, "truncated"), (b"\xf0\xff", 32, "truncated"),
                 (b"\x20x", 2, "overrun"), (b"\x10x\x01", 5, "truncated"),
                 (b"\x10x\0\0", 5, "bad_offset"), (b"\x10x\x02\0", 5, "bad_offset"),
                 (b"\x1fx\x01\0\xff", 300, "truncated"), (b"\x10x\x01\0", 4, "overrun"),
                 (b"\x10x", 2, "size_mismatch"), (b"\x10x", MIB, "size_mismatch"),
                 (b"\x10x", MIB + 1, "size_mismatch")]
        for mode in ("0", "auto"):
            os.environ["RECURSION_NATIVE"] = mode
            for body, size, reason in cases:
                with self.subTest(mode=mode, body=body, size=size):
                    self.frame_error("lz4_" + reason, lz4.decompress_frame_lz4, body, size)

    def test_tbw1_crc_and_size_gate(self):
        record = dict(seq=1, kind="turn", turn_id="turn-a", at="2026-01-01T00:00:00.000Z",
                      payload={"x": "A" * 100}, refs={})
        frame = bytearray(codec.encode_frame(record, codec.GENESIS, codec.CODEC_LZ4))
        self.assertEqual(codec.decode_frame(frame, codec.GENESIS), record)
        self.frame_error("frame_truncated", codec.decode_frame, frame[:44], codec.GENESIS)
        frame[-1] ^= 1
        self.frame_error("crc_mismatch", codec.decode_frame, frame, codec.GENESIS)
        with patch.object(codec, "_decompress", side_effect=AssertionError("decoder reached")):
            for size in (16 * MIB + 1, 0xFFFFFFFF):
                struct.pack_into("<I", frame, 5, size)
                self.frame_error("frame_too_large", codec.decode_frame, frame, codec.GENESIS)

    def test_concurrent_round_trips(self):
        phase = threading.Barrier(WORKERS, timeout=5)

        def worker(i):
            saved = []
            for j in range(24):
                raw = bytes([i, j]) * (512 + j) + random.Random(i * 100 + j).randbytes(128)
                body = lz4.compress_frame_lz4(raw)
                phase.wait()
                out = lz4.decompress_frame_lz4(body, len(raw))
                self.assertIs(type(body), bytes)
                self.assertIs(type(out), bytes)
                self.assertEqual(out, raw)
                saved.append((raw, body, out))
            return saved

        for mode in ("0", "auto"):
            os.environ["RECURSION_NATIVE"] = mode
            for batch in parallel(worker):
                self.assertEqual(len(batch), 24)
                for raw, body, out in batch:
                    self.assertEqual(out, raw)
                    self.assertEqual(codec.lz4_block_decompress(body, len(raw)), raw)


# Ed25519 known answers generated with Node crypto.sign over these exact bytes.
PAE = (b'DSSEv1 24 csl.dsse.policy-bound.v1 144 {"m":2,"n":3,"policy_rsl_entry":"'
       + b"7" * 64 + b'","principals":["human:a","human:b","human:c"]}'
       b'DSSEv1 16 application/json 11 {"epoch":7}')
PAE_THREE = PAE.replace(b'"m":2', b'"m":3')
# Each row contains the public key and signatures for thresholds two and three.
VECTORS = (
    ("RHb9ZYQNktyEG3udXlSoMbUw6N_YfezRFxhKN6IKykM",
     "IXdAw6RNT0-vliGLNOEG93ngdKUfY0GujwQ1p_cBr2yg-JHzB_vLqziwm-z945WbtOPbmMWJqL_FhswlkKwNDg",
     "bmlnjm22SfePd2WZz0KR6RQSM8jffzzQSQgWW4fdkvKpXsXHfBNPj0jVqAAf1EYzJ43XulBm25bTbnOAkZI8Cg"),
    ("tGENvs6dSD7cNRypvjCEc8JjcxbJIIU9vmWwYWl8IGg",
     "st5-JIh1nwCRN6xc3gBEaplgZyA_KQiysTpKQnSxVMYurYXeG28Piid254R-9eKM0gcNGa0HSFxv1s8IAIiaAw",
     "75PCCiEky9z5GrMHjYctHqclzVa13QeqsfEZ0ALc5dlePYlJPmW0vRsb_uxPbCBUIqX2mSRcKlmiOmbE3GWpDA"),
    ("sg5OOPZDN93JZVrXe2JuOfbuIMYgwSS4zbXmfs5r2Q0",
     "aKL4MYAKD5qvQ09uwRvljXpi7pmYsVcjXvDW8nNNsI77cftzhxdCds493cC1ODzbaH8IZD8RrcqZ4sZPo8cJDg",
     "sfaqYF7pkQagjm119JOJLrA8GWI44ECF90NXBGWH2yNNLfm8Bs-tgvGcFEfF1iz1Z8ebgm45H-AGdrAIgNTPCQ"),
)
UNMET = "E_MULTISIG_THRESHOLD_UNMET"
DUPLICATE = "E_DSSE_DUPLICATE_PRINCIPAL"
UNTRUSTED = "E_DSSE_KEY_NOT_HW_ATTESTED"


class QuorumTests(Contract):
    def setUp(self):
        super().setUp()
        names = ("human:a", "human:b", "human:c")
        pins, sigs = [], []
        for name, (pub, sig, _) in zip(names, VECTORS):
            key = "piv-key-" + name[-1]
            pins.append(dsse.PinnedHardwareKey(name, key, pub, "a" * 64, "", "", authenticator="piv"))
            sigs.append(dict(principal=name, keyid=key, alg="ed25519", authenticator="piv", sig_b64=sig))
        self.record = dsse.PolicyRslRecord("7" * 64, 2, 3, names, tuple(pins))
        self.sigs = sigs
        self.env = dict(payloadType="application/json", payload_jcs_b64="eyJlcG9jaCI6N30",
                        policy=dict(principals=list(names), policy_rsl_entry="7" * 64, n=3, m=2),
                        signatures=sigs[:2])
        self.verifier = None
        if nd.impl("ed25519_verify_strict") is nd._ed25519 and not signing.backend_available():
            # No optional library. Accept only the exact key, signature and message triples.
            valid = frozenset((urlsafe_b64decode(k + "="), urlsafe_b64decode(sig + "=="), msg)
                              for k, two, three in VECTORS for sig, msg in ((two, PAE), (three, PAE_THREE)))
            self.verifier = lambda key, sig, msg: (key, sig, msg) in valid

    def verify(self, env, record=None):
        return dsse.verify_dsse_multisig(env, {"7" * 64: record or self.record}, ed25519_verify=self.verifier)

    def test_real_ed25519_verification(self):
        if find_spec("cryptography") is None:
            self.skipTest("cryptography unavailable for real Ed25519 verification")
        os.environ["RECURSION_NATIVE"] = "0"
        store = {"7" * 64: self.record}
        receipt = dsse.verify_dsse_multisig(self.env, store)
        self.assertEqual(receipt.verified_principals, ("human:a", "human:b"))
        changed = dict(self.env, payload_jcs_b64=dsse.b64url_encode_nopad(b'{"epoch":8}'))
        self.rejects(dsse.MeshError, UNMET, dsse.verify_dsse_multisig, changed, store)

    def test_policy_and_payload_pae(self):
        self.assertEqual(dsse.dsse_pae("", b""), b"DSSEv1 0  0 ")
        self.assertEqual(dsse.dsse_pae("a \u03bb", b"\0 \xff"), b"DSSEv1 4 a \xce\xbb 3 \0 \xff")
        for policy in (self.record, self.env["policy"]):
            self.assertEqual(dsse.dsse_policy_pae("application/json", b'{"epoch":7}', policy), PAE)
        # Even a matching new signed policy requires fresh assertions.
        changed = dict(self.env, policy=dict(self.env["policy"], m=3), signatures=self.sigs)
        self.rejects(dsse.MeshError, UNMET, self.verify, changed, replace(self.record, m=3))

    def test_threshold_and_receipt_order(self):
        for indices in ((0, 1), (2, 0), (1, 2, 0)):
            sigs = [self.sigs[i] for i in indices]
            r = self.verify(dict(self.env, signatures=sigs))
            self.assertIsInstance(r, dsse.QuorumVerifyReceipt)
            self.assertEqual((r.m, r.n, r.policy_rsl_entry), (2, 3, "7" * 64))
            self.assertEqual(r.verified_principals, tuple(s["principal"] for s in sigs))
            self.assertEqual(r.verified_keyids, tuple(s["keyid"] for s in sigs))
            self.assertEqual(r.pae_sha256_hex, sha256(PAE).hexdigest())
        self.rejects(dsse.MeshError, UNMET, self.verify, dict(self.env, signatures=self.sigs[:1]))
        self.rejects(dsse.MeshError, UNMET, self.verify, self.env, replace(self.record, signature_verified=False))

    def test_unanimous_policy_requires_third_signer(self):
        sigs = [dict(s, sig_b64=v[2]) for s, v in zip(self.sigs, VECTORS)]
        record = replace(self.record, m=3)
        env = dict(self.env, policy=dict(self.env["policy"], m=3), signatures=sigs)
        receipt = self.verify(env, record)
        self.assertEqual(receipt.verified_principals, record.principals)
        self.assertEqual(receipt.pae_sha256_hex, sha256(PAE_THREE).hexdigest())
        self.rejects(dsse.MeshError, UNMET, self.verify, dict(env, signatures=sigs[:2]), record)

    def test_distinct_principal_key_id_and_key_material(self):
        a, b, c = self.record.pinned_keys
        first, second, _ = self.sigs
        self.rejects(dsse.MeshError, DUPLICATE, self.verify, dict(self.env, signatures=[first, first]))
        for field in ("principal", "keyid"):
            change = {field: getattr(a, field)}
            record = replace(self.record, pinned_keys=(a, replace(b, **change), c))
            env = dict(self.env, signatures=[first, dict(second, **change)])
            self.rejects(dsse.MeshError, DUPLICATE, self.verify, env, record)
        same_key = replace(b, ed25519_pubkey_b64=a.ed25519_pubkey_b64)
        alias = dict(second, sig_b64=first["sig_b64"])
        self.rejects(dsse.MeshError, DUPLICATE, self.verify, dict(self.env, signatures=[first, alias]),
                     replace(self.record, pinned_keys=(a, same_key, c)))
        self.rejects(dsse.MeshError, UNTRUSTED, self.verify, self.env, replace(self.record, pinned_keys=(a, b, a)))

    def test_signature_payload_and_pin_binding(self):
        a, b, c = self.sigs
        swapped = [dict(a, sig_b64=b["sig_b64"]), dict(b, sig_b64=a["sig_b64"])]
        for env in (dict(self.env, signatures=swapped), dict(self.env, payloadType="text/plain"),
                    dict(self.env, payload_jcs_b64=dsse.b64url_encode_nopad(b'{"epoch":8}'))):
            self.rejects(dsse.MeshError, UNMET, self.verify, env)
        self.rejects(dsse.MeshError, "E_DSSE_JCS_CANONICAL_MISMATCH", self.verify,
                     dict(self.env, payload_jcs_b64=dsse.b64url_encode_nopad(b'{"epoch": 7}')))
        unknown = dict(c, keyid="piv-key-unknown")
        for sigs in ([a, unknown], [a, b, unknown]):
            self.rejects(dsse.MeshError, UNTRUSTED, self.verify, dict(self.env, signatures=sigs))
        valid = self.verify(dict(self.env, signatures=[swapped[0], b, c]))
        self.assertEqual(valid.verified_principals, ("human:b", "human:c"))

    def test_concurrent_shared_envelopes(self):
        a, b, c = self.sigs
        cases = [(self.env, ("human:a", "human:b")),
                 (dict(self.env, signatures=[a, dict(b, sig_b64=c["sig_b64"])]), UNMET),
                 (dict(self.env, signatures=[c, b]), ("human:c", "human:b")),
                 (dict(self.env, signatures=[a, a]), DUPLICATE)]
        before = deepcopy(cases)

        def worker(i):
            for j in range(24):
                env, expected = cases[(i + j) % len(cases)]
                if isinstance(expected, str):
                    self.rejects(dsse.MeshError, expected, self.verify, env)
                else:
                    self.assertEqual(self.verify(env).verified_principals, expected)

        parallel(worker)
        self.assertEqual(cases, before)


REFUSED = "E_RING_LEASE_REFUSED"
BridgeError = bridge.RingHostBridgeError


class RingTests(Contract):
    def setUp(self):
        super().setUp()
        self.host = SimpleNamespace(plugin_id="plugin.test")
        self.buf = bytearray(4096 + 4 * MIB)
        self.actions = []
        self.addCleanup(bridge.detach, self.host)

    def acquire(self, plugin_id, *, epoch):
        self.assertEqual((plugin_id, epoch), ("plugin.test", 7))
        self.actions.append("acquire")
        return SimpleNamespace(plugin_id=plugin_id, epoch=epoch, live=True, token="test",
                               release=lambda: self.actions.append("release"),
                               revoke=lambda: self.actions.append("revoke"))

    def attach(self, **options):
        return bridge.attach(self.host, buf=self.buf, epoch=7, lease_provider=self.acquire, **options)

    def fenced(self, att, reason):
        self.assertEqual((att.state, att.reason, att.revoked, att.lease), ("FENCED", reason, True, None))
        self.assertEqual(self.actions, ["acquire", "revoke"])
        self.rejects(BridgeError, REFUSED, att.push, 1, b"x")
        self.rejects(BridgeError, REFUSED, att.pop)
        self.rejects(BridgeError, REFUSED, att.pop_lease)
        att.fence("again")
        bridge.detach(self.host)
        bridge.detach(self.host)
        self.assertIsNone(self.host._ring_bridge)
        self.assertEqual(att.state, "DETACHED")
        self.assertEqual(self.actions, ["acquire", "revoke"])

    def test_wire_image_and_resume(self):
        a = self.attach()
        self.assertIs(self.host._ring_bridge, a)
        self.assertEqual((a.state, a.epoch, a.descriptor["schema"]), ("ATTACHED", 7, "csl.causal-ring/v2"))
        self.assertIsNone(a.pop())
        src = bytearray(b"abc")
        self.assertEqual(a.push(wire.KIND_V1_FRAME, src), 0)
        src[0] = 0
        self.assertEqual(a.push(wire.KIND_CONTROL, b""), 1)
        self.assertEqual(self.buf[:8], b"CSLRING2")
        header = struct.pack("<IHHQQII", 3, 1, 0, 0, 7, 0x54F085CC, 0)
        self.assertEqual(self.buf[4096:4160], header + b"abc" + bytes(29))
        item = a.pop()
        self.assertIsInstance(item, wire.RingRecord)
        self.assertEqual(item, (b"abc", 0, 7, 1))
        self.assertEqual(item.payload, b"abc")
        bridge.detach(self.host)
        self.rejects(BridgeError, REFUSED, a.pop)
        b = self.attach(descriptor=a.descriptor)
        bridge.detach(self.host, expected=a)
        self.assertIs(self.host._ring_bridge, b)
        self.assertEqual(b.pop(), (b"", 1, 7, 2))
        self.assertEqual(b.push(1, b"next"), 2)
        self.assertEqual(b.pop(), (b"next", 2, 7, 1))
        self.assertIsNone(b.pop())
        self.assertEqual(self.actions, ["acquire", "release", "acquire"])

    def test_bad_kind_then_maximum_and_oversize(self):
        a = self.attach()
        for kind in (True, -1, 0, 3, 65535, 65536):
            self.rejects(wire.ShmRingError, "E_RING_BAD_KIND", a.push, kind, b"x")
        self.assertIsNone(a.pop())
        self.assertEqual(a.push(2, bytes(MIB)), 0)
        self.assertEqual(a.pop(), (bytes(MIB), 0, 7, 2))
        # Element count fits while the underlying byte count exceeds the limit.
        payload = memoryview(bytes(MIB + 4)).cast("I")
        self.rejects(BridgeError, "E_RING_FRAME_OVERSIZE", a.push, 2, payload)
        self.fenced(a, "oversize")

    def test_full_ring_and_wrap_padding(self):
        a = self.attach()
        blocks = [bytes([i]) * (MIB - 32 - (64 if i == 0 else 0)) for i in range(4)]
        for i, block in enumerate(blocks):
            self.assertEqual(a.push(1, block), i)
        self.assertIsNone(a.push(2, b"w" * 33))
        self.assertEqual(a.pop(), (blocks[0], 0, 7, 1))
        self.assertEqual(a.push(2, b"w" * 33), 5)
        self.assertEqual(struct.unpack_from("<IHHQQ", self.buf, len(self.buf) - 64), (32, 65535, 0, 4, 7))
        for i in range(1, 4):
            self.assertEqual(a.pop(), (blocks[i], i, 7, 1))
        self.assertEqual(a.pop(), (b"w" * 33, 5, 7, 2))
        self.assertIsNone(a.pop())

    def test_corrupt_payload(self):
        a = self.attach()
        self.assertEqual(a.push(1, b"abc"), 0)
        self.buf[4096 + 32] ^= 1
        self.rejects(BridgeError, "E_RING_FRAME_CRC", a.pop)
        self.fenced(a, "crc_tamper")

    def test_valid_crc_wrong_sequence(self):
        a = self.attach()
        self.assertEqual(a.push(1, b"abc"), 0)
        header = struct.pack("<IHHQQ", 3, 1, 0, 9, 7)
        self.buf[4096:4120] = header
        struct.pack_into("<I", self.buf, 4120, wire.crc32c_masked(header + b"abc"))
        if a.ring.mode == wire.ExecutionMode.PY_VALIDATED:
            self.rejects(BridgeError, "E_RING_FRAME_CRC", a.pop)
            self.fenced(a, "crc_tamper")
        else:
            self.rejects(wire.ShmRingError, "E_RING_FRAME_CORRUPT", a.pop)
            self.fenced(a, "E_RING_FRAME_CORRUPT")

    def test_write_commit_rollback(self):
        a = self.attach()
        self.assertEqual(a.push(2, b"x", commit_tuple=(4, 2)), 0)
        self.assertEqual(a.push(2, b"y", commit_tuple=(4, 3)), 1)
        self.rejects(wire.ShmRingError, "E_RING_ROLLBACK", a.push, 2, b"z", commit_tuple=(5, 2))
        self.fenced(a, "E_RING_ROLLBACK")

    def test_read_commit_replay(self):
        a = self.attach()
        self.assertEqual(a.push(2, b"x"), 0)
        self.assertEqual(a.push(2, b"y"), 1)
        self.assertEqual(a.pop(commit_tuple=(4, 2)), (b"x", 0, 7, 2))
        self.rejects(wire.ShmRingError, "E_RING_ROLLBACK", a.pop, commit_tuple=(4, 2))
        self.fenced(a, "E_RING_ROLLBACK")

    def test_binding_and_fallback(self):
        for epoch in (True, 0, -1, 1 << 64):
            with self.subTest(epoch=epoch):
                lease = SimpleNamespace(plugin_id=self.host.plugin_id, epoch=epoch, live=True,
                                        token="test", release=Mock())
                # Prevent Mock from inventing an acquire method in place of the callable.
                provider = Mock(spec_set=(), return_value=lease)
                try:
                    self.rejects(BridgeError, REFUSED, bridge.attach, self.host,
                                 epoch=epoch, lease_provider=provider)
                finally:
                    provider.assert_not_called()
        binder = Mock(return_value=False)
        a = self.attach(seam_binder=binder, fallback_to_pipe=True)
        binder.assert_called_once_with(child_spec=None, ring_fd=None, lease_token="test")
        self.assertEqual((a.state, a.fallback_transport, a.reason), ("DETACHED", "CSLIPC01", REFUSED))
        self.assertEqual(self.actions, ["acquire", "release"])
        self.rejects(BridgeError, REFUSED, a.push, 1, b"x")
        b = self.attach()
        self.rejects(BridgeError, REFUSED, self.attach)
        b.lease.live = False
        self.rejects(BridgeError, REFUSED, b.pop)
        self.assertEqual((b.state, b.reason), ("FENCED", "lease_expired_or_epoch_changed"))
        self.assertEqual(self.actions, ["acquire", "release", "acquire", "revoke"])

    def test_detach_releases_outstanding_pin_once(self):
        a = self.attach()
        self.assertEqual(a.push(1, b"held"), 0)
        if a.ring.mode == wire.ExecutionMode.PY_VALIDATED:
            self.rejects(wire.ShmRingError, "E_LEASE_STALE_EPOCH", a.pop_lease)
            self.assertEqual(a.pop(), (b"held", 0, 7, 1))
        else:
            pin = a.pop_lease()
            self.assertTrue(pin.data.readonly)
            self.assertEqual((bytes(pin.data), pin.seq, pin.epoch, pin.kind), (b"held", 0, 7, 1))
            self.assertEqual(a.ring.pins_live, 1)
            bridge.detach(self.host)
            self.assertIsNone(pin.data)
            pin.release()
            self.assertEqual((a.ring.pins_issued, a.ring.pins_released), (1, 1))
        bridge.detach(self.host)
        a.detach()
        self.assertEqual((a.state, a.lease, self.host._ring_bridge), ("DETACHED", None, None))
        self.assertEqual(self.actions, ["acquire", "release"])

    def test_detach_during_io(self):
        def check():
            if getattr(self.host, "_ring_bridge", None) is not None:
                bridge.detach(self.host)
            return True

        a = self.attach(seal_checker=check)
        self.rejects(BridgeError, REFUSED, a.push, 1, b"pending")
        self.assertEqual((a.state, self.host._ring_bridge, a.lease), ("DETACHED", None, None))
        self.assertEqual(self.actions, ["acquire", "release"])

    def test_concurrent_io(self):
        a = self.attach()

        def worker(i):
            rows = []
            for j in range(32):
                raw = bytes([i, j]) * (j + 1)
                kind = 1 + j % 2
                seq = a.push(kind, raw)
                rows.append(((raw, seq, 7, kind), a.pop()))
            return rows

        rows = [row for batch in parallel(worker) for row in batch]
        sent, received = zip(*rows)
        self.assertEqual(sorted(r[1] for r in sent), list(range(WORKERS * 32)))
        self.assertCountEqual(sent, received)
        self.assertIsNone(a.pop())
        parallel(lambda _: bridge.detach(self.host))
        self.assertEqual(self.actions, ["acquire", "release"])
        self.assertEqual((self.host._ring_bridge, a.state), (None, "DETACHED"))
        self.rejects(BridgeError, REFUSED, a.pop)

    def test_concurrent_io_and_detach(self):
        a = self.attach()
        release_entered = threading.Event()
        allow_release = threading.Event()
        returned = threading.Event()
        ready = threading.Barrier(WORKERS - 1, timeout=3)
        release = a.lease.release
        live = Mock(return_value=True)

        def blocked_release():
            # Even an I/O call that blocks later must not inspect this lease.
            a.lease.live = live
            release_entered.set()
            self.assertTrue(allow_release.wait(5), "release timed out")
            release()

        callback = Mock(side_effect=blocked_release)
        a.lease.release = callback

        def worker(i):
            if i == 0:
                bridge.detach(self.host)
                return
            self.assertTrue(release_entered.wait(3), "detach did not reach release")
            if i == 1:
                try:
                    ready.wait()
                    self.assertFalse(returned.wait(0.15), "detach or I/O returned during release")
                finally:
                    allow_release.set()
                return

            # Race a second detach and both I/O paths against the held release.
            ready.wait()
            try:
                if i == 2:
                    bridge.detach(self.host)
                elif i % 2:
                    self.rejects(BridgeError, REFUSED, a.push, 1, b"pending")
                else:
                    self.rejects(BridgeError, REFUSED, a.pop)
                self.assertTrue(allow_release.is_set(), "returned before release was allowed")
            finally:
                returned.set()

        parallel(worker)
        callback.assert_called_once_with()
        live.assert_not_called()
        self.assertEqual(self.actions, ["acquire", "release"])
        self.assertEqual((self.host._ring_bridge, a.state), (None, "DETACHED"))
        self.rejects(BridgeError, REFUSED, a.pop)


if __name__ == "__main__":
    unittest.main()
