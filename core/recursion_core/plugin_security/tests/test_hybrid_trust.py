"""Hybrid Ed25519 + ML-DSA-65 plugin trust (``hybrid_trust.py``).

The product module verifies only. The pure signers below are test-only, built from the module's own
verified primitives, and every key comes from a public seed in this file: none is real. Answers checked
against outside sources: RFC 8032 section 7.1 (all five vectors), an OpenSSL 3.5 ML-DSA-65 key and
deterministic signature (SHA-256 of each, seed bytes 0..31), and, where pyca ``cryptography`` with ML-DSA
is installed, live agreement in both directions through the product's ``signing`` seam.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import subprocess
import sys
import sysconfig
import threading
import unittest
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from hashlib import sha256, sha512, shake_256
from pathlib import Path

from recursion_core.plugin_security import hybrid_trust as ht
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused

HERE = Path(os.path.abspath(__file__))
CORE = HERE.parents[3]
MODULE = HERE.parents[1] / "hybrid_trust.py"
T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
LOG_ID = "recursion.example-log"


def ts(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


class EvilStr(str):
    def __eq__(self, other):
        return True

    __hash__ = str.__hash__


class EvilInt(int):
    def __lt__(self, other):
        return False

    def __le__(self, other):
        return True


class EvilBytes(bytes):
    def __eq__(self, other):
        return True

    __hash__ = bytes.__hash__


class EvilDatetime(datetime):
    pass


# ---------------------------------------------------------------------------------------------------------
# Test-only signers.

_Q, _GAMMA1, _GAMMA2, _BETA, _OMEGA = 8380417, 1 << 19, (8380417 - 1) // 32, 196, 55


def _ed_expand(seed: bytes) -> tuple[int, bytes]:
    digest = sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    return scalar, digest[32:]


def ed_public(seed: bytes) -> bytes:
    return ht._ed_encode(ht._ed_multiply(_ed_expand(seed)[0]))


def ed_sign(seed: bytes, message: bytes) -> bytes:
    scalar, nonce_key = _ed_expand(seed)
    public = ht._ed_encode(ht._ed_multiply(scalar))
    r = ht._ed_scalar(nonce_key + message)
    encoded_r = ht._ed_encode(ht._ed_multiply(r))
    k = ht._ed_scalar(encoded_r + public + message)
    return encoded_r + ((r + k * scalar) % ht._L).to_bytes(32, "little")


def _small(seed: bytes) -> list:
    poly = []
    for octet in ht._xof_stream(shake_256(seed), 272):
        for digit in (octet & 15, octet >> 4):
            if digit <= 8:
                poly.append(4 - digit)
                if len(poly) == 256:
                    return poly


def _product(c_hat, vector_hat) -> list:
    return [[ht._center(x) for x in ht._intt([a * b for a, b in zip(c_hat, p)])] for p in vector_hat]


def _low(x: int) -> int:
    return ht._center(x - ht._high_bits(x) * 2 * _GAMMA2)


def _hint_bytes(r, ct0) -> bytes | None:
    positions = bytearray()
    ends = bytearray()
    for row, offsets in zip(r, ct0):
        positions.extend(i for i, (x, d) in enumerate(zip(row, offsets)) if ht._high_bits(x) != ht._high_bits(x + d))
        if len(positions) > _OMEGA:
            return None
        ends.append(len(positions))
    return bytes(positions).ljust(_OMEGA, b"\x00") + bytes(ends)


class MLKey:
    """FIPS 204 ML-DSA-65 KeyGen (Algorithm 6) and deterministic or hedged Sign (Algorithm 7)."""

    def __init__(self, seed: bytes) -> None:
        material = shake_256(seed + bytes((6, 5))).digest(128)
        self.rho, rho_prime, self.k = material[:32], material[32:96], material[96:]
        small = [_small(rho_prime + i.to_bytes(2, "little")) for i in range(11)]
        self.s1_hat = [ht._ntt(p) for p in small[:5]]
        self.s2_hat = [ht._ntt(p) for p in small[5:]]
        rows = ht._matvec(ht._expand_a(self.rho), self.s1_hat)
        t = [[(x + y) % _Q for x, y in zip(ht._intt(row), e)] for row, e in zip(rows, small[5:])]
        t1 = [[(x + (1 << 12) - 1) >> 13 for x in p] for p in t]
        t0 = [[x - (y << 13) for x, y in zip(a, b)] for a, b in zip(t, t1)]
        self.public = self.rho + ht._encode_polys(t1, 10)
        self.tr = shake_256(self.public).digest(64)
        self.t0_hat = [ht._ntt(p) for p in t0]
        self.secret_size = len(self.rho + self.k + self.tr + ht._encode_polys(small, 4, 4)
                               + ht._encode_polys(t0, 13, 1 << 12))

    def sign(self, message: bytes, rnd: bytes = bytes(32)) -> bytes:
        mu = ht._mu(self.tr, message)
        mask_seed = shake_256(self.k + rnd + mu).digest(64)
        matrix = ht._expand_a(self.rho)
        for kappa in range(0, (1 << 16) - 4, 5):
            mask = b"".join(shake_256(mask_seed + i.to_bytes(2, "little")).digest(640) for i in range(kappa, kappa + 5))
            y = ht._decode_polys(mask, 20, _GAMMA1)
            w = [ht._intt(row) for row in ht._matvec(matrix, [ht._ntt(p) for p in y])]
            c = shake_256(mu + ht._encode_polys([[ht._high_bits(x) for x in p] for p in w], 4)).digest(48)
            c_hat = ht._ntt(ht._sample_in_ball(c))
            z = [[x + u for x, u in zip(a, b)] for a, b in zip(y, _product(c_hat, self.s1_hat))]
            if any(abs(x) >= _GAMMA1 - _BETA for p in z for x in p):
                continue
            r = [[x - u for x, u in zip(a, b)] for a, b in zip(w, _product(c_hat, self.s2_hat))]
            if any(abs(_low(x)) >= _GAMMA2 - _BETA for p in r for x in p):
                continue
            ct0 = _product(c_hat, self.t0_hat)
            if any(abs(x) >= _GAMMA2 for p in ct0 for x in p):
                continue
            hints = _hint_bytes(r, ct0)
            if hints is not None:
                return c + ht._encode_polys(z, 20, _GAMMA1) + hints
        raise AssertionError("rejection limit")


class Signer:
    def __init__(self, label: str) -> None:
        self.ed_seed = sha256(b"hybrid-trust-test-ed25519/" + label.encode()).digest()
        self.ml = MLKey(sha256(b"hybrid-trust-test-mldsa65/" + label.encode()).digest())
        self.key = ht.HybridKey(ed_public(self.ed_seed), self.ml.public)

    def parts(self, purpose: str, payload: bytes, key: ht.HybridKey | None = None) -> tuple[bytes, bytes]:
        message = ht.signing_input(purpose, key or self.key, payload)
        return ed_sign(self.ed_seed, message), self.ml.sign(message)

    def sign(self, purpose: str, payload: bytes) -> bytes:
        return ht.hybrid_envelope(self.key, *self.parts(purpose, payload))


def flip(envelope: bytes, field: str, at: int = 9) -> bytes:
    obj = json.loads(envelope)
    text = obj[field]
    obj[field] = text[:at] + ("1" if text[at] == "0" else "0") + text[at + 1:]
    return ht.encode(obj)


def relabel(envelope: bytes, **changes) -> bytes:
    obj = json.loads(envelope)
    for name, value in changes.items():
        if value is None:
            del obj[name]
        else:
            obj[name] = value
    return ht.encode(obj)


class Clock:
    def __init__(self, now: datetime = T0) -> None:
        self._now = now
        self._lock = threading.Lock()

    def __call__(self) -> datetime:
        with self._lock:
            return self._now

    def set(self, now: datetime) -> None:
        with self._lock:
            self._now = now


class World:
    """Seven roles, eight signed manifests (seven logged), two witnessed heads and a set of revocation lists."""

    def __init__(self) -> None:
        self.publisher = Signer("publisher")
        self.revoker = Signer("revoker")
        self.witnesses = [Signer(f"witness-{i}") for i in range(3)]
        self.outsider = Signer("outsider")
        self.policy = ht.TrustPolicy(LOG_ID, (self.publisher.key,), self.revoker.key,
                                     tuple(w.key for w in self.witnesses), 2, 3600)
        self.artifacts = [b"plugin body %d\n" % i for i in range(8)]
        self.manifests = [ht.encode({"artifact_sha256": sha256(art).hexdigest(), "plugin_id": f"example.plugin-{i}",
                                     "profile": ht.PROFILE, "publisher": self.publisher.key.key_id,
                                     "version": f"1.{i}.0"}) for i, art in enumerate(self.artifacts)]
        self.envelopes = [self.publisher.sign("manifest", m) for m in self.manifests]
        self.leaves = tuple(ht.log_leaf(m, e) for m, e in zip(self.manifests, self.envelopes))[:7]
        self.cp5 = self.checkpoint(self.leaves[:5], T0 - timedelta(seconds=300))
        self.cp7 = self.checkpoint(self.leaves, T0 - timedelta(seconds=200))
        fork = (*self.leaves[:6], b"a different seventh leaf")
        self.cp7_fork = self.checkpoint(fork, T0 - timedelta(seconds=200))
        self.cos5 = tuple(w.sign("checkpoint", self.cp5) for w in self.witnesses)
        self.cos7 = tuple(w.sign("checkpoint", self.cp7) for w in self.witnesses)
        self.cos7_fork = tuple(w.sign("checkpoint", self.cp7_fork) for w in self.witnesses[:2])
        pub, w = self.publisher.key, [s.key for s in self.witnesses]
        art0 = "artifact:" + sha256(self.artifacts[0]).hexdigest()
        self.rev = {
            "e1": self.revocations(1, [], 600),
            "e2_pub_ed": self.revocations(2, [pub.ed25519_id], 500),
            "e2_pub_ml": self.revocations(2, [pub.mldsa65_id], 500),
            "e2_art0": self.revocations(2, [art0], 500),
            "e2_w2": self.revocations(2, [w[2].ed25519_id], 500),
            "e3_w12": self.revocations(3, [w[1].ed25519_id, w[2].ed25519_id], 400),
            "e3_empty": self.revocations(3, [], 400),
        }

    @staticmethod
    def checkpoint(leaves: tuple, issued: datetime) -> bytes:
        return ht.encode({"issued_at": ts(issued), "log_id": LOG_ID, "profile": ht.PROFILE,
                          "root": ht.merkle_root(leaves).hex(), "size": len(leaves)})

    def revocations(self, epoch: int, revoked: list, age_s: int) -> tuple[bytes, bytes]:
        body = ht.encode({"epoch": epoch, "issued_at": ts(T0 - timedelta(seconds=age_s)), "log_id": LOG_ID,
                          "profile": ht.PROFILE, "revoked": sorted(revoked)})
        return body, self.revoker.sign("revocations", body)

    def domain(self, clock: Clock | None = None, *, revocations: str | None = "e1", head: int | None = 7,
               witnesses: tuple = (0, 1)) -> ht.TrustDomain:
        domain = ht.TrustDomain(self.policy, clock=clock or Clock())
        if revocations is not None:
            domain.observe_revocations(*self.rev[revocations])
        if head == 5:
            domain.observe_checkpoint(self.cp5, tuple(self.cos5[i] for i in witnesses))
        elif head == 7:
            domain.observe_checkpoint(self.cp7, tuple(self.cos7[i] for i in witnesses))
        return domain

    def admit(self, domain: ht.TrustDomain, i: int = 0, size: int = 7, *, envelope: bytes | None = None,
              artifact: bytes | None = None) -> ht.Admission:
        path = ht.inclusion_proof(self.leaves[:size], i)
        return domain.admit(self.manifests[i], self.artifacts[i] if artifact is None else artifact,
                            self.envelopes[i] if envelope is None else envelope, i, path)


@lru_cache(maxsize=None)
def world() -> World:
    return World()


def _python_cmd() -> list[str]:
    cmd = [sys.executable, "-B", "-X", "utf8"]
    if sysconfig.get_config_var("Py_GIL_DISABLED"):
        cmd += ["-X", "gil=0"]
    return cmd


def _run_py(code: str) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(CORE) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    done = subprocess.run([*_python_cmd(), "-c", code], env=env, capture_output=True, text=True, timeout=120,
                          check=False)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout.strip().splitlines()[-1])


def _pyca_mldsa65() -> bool:
    try:
        signing.mldsa65_verifier()
    except Refused:
        return False
    return True


# ---------------------------------------------------------------------------------------------------------


class WireTests(unittest.TestCase):
    def test_del_refused_raw_and_escaped_in_keys_and_values(self) -> None:
        for value in ({"a": "x\x7f"}, {"\x7f": 1}, ["\x7f"], {"a": [{"b": "\x7f"}]}):
            with self.subTest(value=value), self.assertRaises(Refused):
                ht.encode(value)
        for raw in (b'{"a":"\\u007f"}', b'{"\\u007f":1}', b'["\\u007f"]', b'{"a":"\x7f"}', b'{"a":"\\u007F"}'):
            with self.subTest(raw=raw), self.assertRaises(Refused):
                ht.decode(raw)
        self.assertEqual(ht.decode(b'{"a":"~ \\u001f"}'), {"a": "~ \x1f"})

    def test_canonical_bytes_only_and_exact_types(self) -> None:
        self.assertEqual(ht.encode({"b": 1, "a": [True, None, "x"]}), b'{"a":[true,null,"x"],"b":1}')
        for raw in (b'{"b":1,"a":2}', b'{"a": 1}', b'{"a":1.0}', b'{"a":1,"a":1}', b'{"a":-0}', b"\xef\xbb\xbf{}",
                    bytearray(b"{}"), EvilBytes(b"{}"), "{}", b"[" * 40 + b"]" * 40, b'{"a":9007199254740992}'):
            with self.subTest(raw=raw), self.assertRaises(Refused):
                ht.decode(raw)
        for value in ({"a": EvilStr("x")}, {EvilStr("a"): 1}, {"a": EvilInt(1)}, {"a": 1.5}, {"a": 2 ** 53},
                      {1: "a"}, {"a": b"x"}):
            with self.subTest(value=value), self.assertRaises(Refused):
                ht.encode(value)

    def test_timestamps_strict_rfc3339_utc(self) -> None:
        good = {"2026-12-01T12:00:00Z": T0, "2024-02-29T00:00:00Z": None, "2000-02-29T23:59:59Z": None,
                "0001-01-01T00:00:00Z": None, "9999-12-31T23:59:59Z": None}
        for text, expected in good.items():
            with self.subTest(text=text):
                parsed = ht.parse_timestamp(text)
                self.assertIs(parsed.tzinfo, timezone.utc)
                if expected is not None:
                    self.assertEqual(parsed, expected)
        bad = ("2026-12-01T24:00:00Z", "2026-12-01T12:00:60Z", "0000-01-01T00:00:00Z", "2026-02-29T00:00:00Z",
               "1900-02-29T00:00:00Z", "2026-04-31T00:00:00Z", "2026-13-01T00:00:00Z", "2026-12-01t12:00:00Z",
               "2026-12-01T12:00:00z", "2026-12-01T12:00:00+00:00", "2026-12-01T12:00:00.5Z",
               "2026-12-01 12:00:00Z", " 2026-12-01T12:00:00Z", "\uff12026-12-01T12:00:00Z",
               "2026-12-01T12:00:00Z ", "", EvilStr("2026-12-01T12:00:00Z"), 1, None)
        for text in bad:
            with self.subTest(text=text), self.assertRaises(Refused):
                ht.parse_timestamp(text)

    def test_timestamp_trailing_newline(self) -> None:
        for text in ("2026-12-01T12:00:00Z\n", "2026-12-01T12:00:00Zjunk"):
            with self.subTest(text=text), self.assertRaises(Refused):
                ht.parse_timestamp(text)


RFC8032 = (  # RFC 8032 section 7.1: secret seed, public key, message, signature.
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b"
     "d25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c"
     "387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc659"
     "4a7c15e9716ed28dc027beceea1ec40a"),
    ("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
     "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
     "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1"
     "e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d"
     "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a"
     "7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e"
     "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc10"
     "3b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1"
     "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d"
     "502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270"
     "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089b"
     "eccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba"
     "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969b"
     "e3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7"
     "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988d"
     "cda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df"
     "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7"
     "984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4"
     "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac09"
     "43bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f"
     "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f161"
     "0e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d"
     "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8ca"
     "c60c905c15fc910840b94c00a0b9d0",
     "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b"
     "5e8fcd4f681e30a6ac00a9704a188a03"),
    ("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd"
     "454d4423643ce80e2a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e030"
     "3dca179c138ac17ad9bef1177331a704"),
)


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_section_7_1_all_five(self) -> None:
        for size, vector in zip((0, 1, 2, 1023, 64), RFC8032, strict=True):
            seed, public, message, signature = map(bytes.fromhex, vector)
            with self.subTest(message_bytes=size):
                self.assertEqual(len(message), size)
                self.assertEqual(ed_public(seed), public)
                self.assertEqual(ed_sign(seed, message), signature)
                self.assertIs(ht.ed25519_verify(public, message, signature), True)
                self.assertIs(ht.ed25519_verify(public, message + b"!", signature), False)

    def test_s_must_be_below_the_group_order(self) -> None:
        _, public, message, signature = map(bytes.fromhex, RFC8032[1])
        s = int.from_bytes(signature[32:], "little")
        self.assertIs(ht.ed25519_verify(public, message, signature[:32] + (s + ht._L).to_bytes(32, "little")), False)
        self.assertIs(ht.ed25519_verify(public, message, signature[:32] + ht._L.to_bytes(32, "little")), False)

    def test_lengths_types_and_identity(self) -> None:
        _, public, message, signature = map(bytes.fromhex, RFC8032[1])
        for args in ((public[1:], message, signature), (public, message, signature[:-1]),
                     (bytearray(public), message, signature), (public, bytearray(message), signature),
                     (EvilBytes(public), message, signature), (public, message, None),
                     (ht._ENCODED_IDENTITY, message, ht._ENCODED_IDENTITY + bytes(32)),
                     (public, message, ht._ENCODED_IDENTITY + signature[32:])):
            with self.subTest(args=[type(a).__name__ for a in args]):
                self.assertIs(ht.ed25519_verify(*args), False)

    def test_small_order_and_noncanonical_keys_refused(self) -> None:
        _, public, message, signature = map(bytes.fromhex, RFC8032[0])
        p = ht._P
        y8 = 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7
        for y in (0, 1, p - 1, y8, p - y8, p, p + 1, 2 ** 255 - 1):
            for sign in (0, 1):
                encoded = (y | sign << 255).to_bytes(32, "little")
                with self.subTest(y=y, sign=sign):
                    self.assertIs(ht.ed25519_verify(encoded, message, signature), False)
                    with self.assertRaises(Refused):
                        ht.HybridKey(encoded, bytes(ht.MLDSA65_PUBLIC_BYTES))

    def test_mixed_order_key_refused_although_the_equation_holds(self) -> None:
        seed = sha256(b"mixed-order").digest()
        scalar, _ = _ed_expand(seed)
        order_two = (0, ht._P - 1, 1, 0)  # (0, -1)
        mixed = ht._ed_encode(ht._ed_add(ht._ed_multiply(scalar), order_two))
        table = ht._ed_doublings(ht._ed_decode(mixed), ht._L.bit_length())
        for i in range(256):
            message = b"mixed %d" % i
            r = ht._ed_scalar(b"nonce" + message)
            encoded_r = ht._ed_encode(ht._ed_multiply(r))
            k = ht._ed_scalar(encoded_r + mixed + message)
            s = (r + k * scalar) % ht._L
            # The uncofactored equation alone accepts this pair; only the subgroup check refuses it.
            if ht._ed_encode(ht._ed_add(ht._ed_multiply(s), ht._ed_multiply(-k % ht._L, table))) == encoded_r:
                break
        else:
            self.fail("no message satisfied the equation")
        self.assertIs(ht.ed25519_verify(mixed, message, encoded_r + s.to_bytes(32, "little")), False)
        with self.assertRaises(Refused):
            ht.HybridKey(mixed, bytes(ht.MLDSA65_PUBLIC_BYTES))


# OpenSSL 3.5 ML-DSA-65 from seed bytes 0..31: SHA-256 of the raw public key and of the deterministic
# (empty context) signature over KAT_MESSAGE.
KAT_SEED = bytes(range(32))
KAT_MESSAGE = b'recursion.plugin.hybrid/v1\x00csl-cj/v0\x00{"kat":1}'
KAT_PUBLIC_SHA256 = "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"
KAT_SIGNATURE_SHA256 = "38030a770ba7533b1966d092e469b7f84abfebbd9996ad32a2865b28488f1232"


@lru_cache(maxsize=None)
def kat() -> tuple[MLKey, bytes]:
    key = MLKey(KAT_SEED)
    return key, key.sign(KAT_MESSAGE)


class MLDSA65Tests(unittest.TestCase):
    def test_fips204_sizes_and_openssl_answer(self) -> None:
        key, signature = kat()
        self.assertEqual((len(key.public), key.secret_size, len(signature)), (1952, 4032, 3309))
        self.assertEqual(sha256(key.public).hexdigest(), KAT_PUBLIC_SHA256)
        self.assertEqual(sha256(signature).hexdigest(), KAT_SIGNATURE_SHA256)
        self.assertIs(ht.mldsa65_verify(key.public, KAT_MESSAGE, signature), True)

    def test_mutations_refused(self) -> None:
        key, signature = kat()
        self.assertIs(ht.mldsa65_verify(key.public, KAT_MESSAGE + b"x", signature), False)
        for at in (0, 47, 48, 1500, 3247, 3300, 3308):
            bad = bytearray(signature)
            bad[at] ^= 1
            with self.subTest(at=at):
                self.assertIs(ht.mldsa65_verify(key.public, KAT_MESSAGE, bytes(bad)), False)
        bad_key = bytearray(key.public)
        bad_key[40] ^= 1
        self.assertIs(ht.mldsa65_verify(bytes(bad_key), KAT_MESSAGE, signature), False)
        for args in ((key.public[:-1], KAT_MESSAGE, signature), (key.public, KAT_MESSAGE, signature + b"\x00"),
                     (bytearray(key.public), KAT_MESSAGE, signature), (key.public, "text", signature),
                     (EvilBytes(key.public), KAT_MESSAGE, signature)):
            with self.subTest(args=[type(a).__name__ for a in args]):
                self.assertIs(ht.mldsa65_verify(*args), False)

    def test_strict_hint_decoding(self) -> None:
        key, signature = kat()
        hints = bytearray(signature[-61:])
        count = hints[-1]
        start = 0
        for end in hints[_OMEGA:]:
            if end - start >= 2:
                break
            start = end
        else:
            self.skipTest("no row with two hints")
        repeated = bytearray(hints)
        repeated[start + 1] = repeated[start]
        cases = [repeated]
        over = bytearray(hints)
        over[-1] = _OMEGA + 1
        cases.append(over)
        if count < _OMEGA:
            padded = bytearray(hints)
            padded[_OMEGA - 1] = 1
            cases.append(padded)
        for case in cases:
            with self.subTest(case=bytes(case[-8:]).hex()):
                self.assertIsNone(ht._hint_decode(bytes(case)))
                self.assertIs(ht.mldsa65_verify(key.public, KAT_MESSAGE, signature[:-61] + bytes(case)), False)

    def test_response_norm_bound(self) -> None:
        key, signature = kat()
        z = ht._decode_polys(signature[48:-61], 20, _GAMMA1)
        z[0][0] = _GAMMA1 - _BETA
        self.assertIs(ht.mldsa65_verify(key.public, KAT_MESSAGE, signature[:48] + ht._encode_polys(z, 20, _GAMMA1)
                                        + signature[-61:]), False)

    @unittest.skipUnless(importlib.util.find_spec("cryptography") is not None and _pyca_mldsa65(),
                         "needs cryptography with ML-DSA-65")
    def test_pyca_agrees_both_directions(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

        key, signature = kat()
        check = signing.mldsa65_verifier()
        self.assertIs(check(key.public, signature, KAT_MESSAGE), True)
        self.assertIs(check(key.public, signature, KAT_MESSAGE + b"x"), False)
        private = MLDSA65PrivateKey.generate()
        public = private.public_key().public_bytes_raw()
        for message in (b"", b"m" * 65536):
            theirs = private.sign(message)
            self.assertIs(ht.mldsa65_verify(public, message, theirs), True)
            self.assertIs(ht.mldsa65_verify(public, message + b"x", theirs), False)


class HybridTests(unittest.TestCase):
    def setUp(self) -> None:
        self.w = world()
        self.signer = self.w.publisher
        self.payload = self.w.manifests[0]
        self.envelope = self.w.envelopes[0]

    def test_both_signatures_required(self) -> None:
        key = self.signer.key
        self.assertIs(ht.verify_hybrid(key, "manifest", self.payload, self.envelope), True)
        self.assertIs(ht.verify_hybrid(key, "manifest", self.payload + b" ", self.envelope), False)

    def test_classical_only_refused(self) -> None:
        self.assertIs(ht.verify_hybrid(self.signer.key, "manifest", self.payload,
                                       flip(self.envelope, "mldsa65")), False)

    def test_pq_only_refused(self) -> None:
        self.assertIs(ht.verify_hybrid(self.signer.key, "manifest", self.payload,
                                       flip(self.envelope, "ed25519")), False)

    def test_downgraded_or_relabelled_envelopes_refused(self) -> None:
        key = self.signer.key
        cases = {
            "classical only": relabel(self.envelope, algorithm="Ed25519", mldsa65=None),
            "pq only": relabel(self.envelope, algorithm="ML-DSA-65", ed25519=None),
            "slh suite": relabel(self.envelope, algorithm="Ed25519+SLH-DSA-SHA2-128s"),
            "empty pq": relabel(self.envelope, mldsa65=""),
            "short pq": relabel(self.envelope, mldsa65=json.loads(self.envelope)["mldsa65"][:-2]),
            "upper hex": relabel(self.envelope, ed25519=json.loads(self.envelope)["ed25519"].upper()),
            "other profile": relabel(self.envelope, profile="rfc8785/v1"),
            "extra field": relabel(self.envelope, note="x"),
            "foreign key id": relabel(self.envelope, key_id=self.w.outsider.key.key_id),
        }
        for label, raw in cases.items():
            with self.subTest(label):
                self.assertIs(ht.verify_hybrid(key, "manifest", self.payload, raw), False)
        for raw in (b"", b"{}", self.envelope + b" ", bytearray(self.envelope), EvilBytes(self.envelope)):
            self.assertIs(ht.verify_hybrid(key, "manifest", self.payload, raw), False)

    def test_purpose_domains_separate(self) -> None:
        # The same signer, the same bytes: a manifest signature is not a checkpoint signature.
        self.assertIs(ht.verify_hybrid(self.signer.key, "checkpoint", self.payload, self.envelope), False)
        self.assertIs(ht.verify_hybrid(self.signer.key, "revocations", self.payload, self.envelope), False)
        with self.assertRaises(Refused):
            ht.verify_hybrid(self.signer.key, "other", self.payload, self.envelope)
        with self.assertRaises(Refused):
            ht.verify_hybrid(self.signer.key, EvilStr("manifest"), self.payload, self.envelope)

    def test_spliced_pairs_refused(self) -> None:
        a, b = self.w.publisher, self.w.outsider
        spliced = ht.HybridKey(a.key.ed25519, b.key.mldsa65)
        # Each part signs as the pair it belongs to; under the spliced pair both parts must fail.
        ed_part, _ = a.parts("manifest", self.payload)
        _, ml_part = b.parts("manifest", self.payload)
        self.assertIs(ht.verify_hybrid(spliced, "manifest", self.payload,
                                       ht.hybrid_envelope(spliced, ed_part, ml_part)), False)
        # Two genuine pairs cannot be recombined either way.
        self.assertIs(ht.verify_hybrid(b.key, "manifest", self.payload, relabel(self.envelope, key_id=b.key.key_id)),
                      False)

    def test_backend_set_is_exact(self) -> None:
        class Yes(ht.ReferenceBackend):
            __slots__ = ()

            def ed25519(self, *args):
                return True

            def mldsa65(self, *args):
                return True

        forged = flip(flip(self.envelope, "ed25519"), "mldsa65")
        for backend in (Yes(), object(), None, ht.ReferenceBackend):
            with self.subTest(backend=type(backend).__name__):
                with self.assertRaises(Refused) as caught:
                    ht.verify_hybrid(self.signer.key, "manifest", self.payload, forged, backend=backend)
                self.assertEqual(caught.exception.code, "hybrid_backend_refused")
        with self.assertRaises(Refused):
            ht.TrustDomain(self.w.policy, backend=Yes())

    def test_key_parts_checked(self) -> None:
        good = self.signer.key
        for args in ((good.ed25519[1:], good.mldsa65), (good.ed25519, good.mldsa65[1:]),
                     (bytearray(good.ed25519), good.mldsa65), (good.ed25519, EvilBytes(good.mldsa65))):
            with self.subTest(lengths=[len(a) for a in args]), self.assertRaises(Refused):
                ht.HybridKey(*args)

    @unittest.skipUnless(importlib.util.find_spec("cryptography") is not None and _pyca_mldsa65(),
                         "needs cryptography with ML-DSA-65")
    def test_cryptography_backend_agrees(self) -> None:
        key = self.signer.key
        for backend in (ht.REFERENCE, ht.CRYPTOGRAPHY):
            with self.subTest(backend=type(backend).__name__):
                self.assertIs(ht.verify_hybrid(key, "manifest", self.payload, self.envelope, backend=backend), True)
                for field in ("ed25519", "mldsa65"):
                    self.assertIs(ht.verify_hybrid(key, "manifest", self.payload, flip(self.envelope, field),
                                                   backend=backend), False)
        domain = ht.TrustDomain(self.w.policy, clock=Clock(), backend=ht.CRYPTOGRAPHY)
        domain.observe_revocations(*self.w.rev["e1"])
        domain.observe_checkpoint(self.w.cp7, self.w.cos7[:2])
        self.assertEqual(self.w.admit(domain).plugin_id, "example.plugin-0")


class LazyImportTests(unittest.TestCase):
    def test_no_cryptography_import_anywhere_in_the_module(self) -> None:
        tree = ast.parse(MODULE.read_text(encoding="utf-8"))
        names = [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names]
        names += [node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        self.assertEqual([n for n in names if n.split(".")[0] == "cryptography"], [])

    def test_import_and_reference_verification_load_no_cryptography(self) -> None:
        data = _run_py(
            "import json, sys\n"
            "from recursion_core.plugin_security import hybrid_trust as ht\n"
            "key = ht.HybridKey(bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'),"
            " bytes(1952))\n"
            "env = ht.hybrid_envelope(key, bytes(64), bytes(3309))\n"
            "ok = ht.verify_hybrid(key, 'manifest', b'{}', env)\n"
            "mods = sorted(m for m in sys.modules if m.split('.')[0] == 'cryptography')\n"
            "print(json.dumps({'ok': ok, 'mods': mods}))\n")
        self.assertEqual(data, {"ok": False, "mods": []})

    def test_missing_cryptography_refuses_typed_and_never_falls_back(self) -> None:
        data = _run_py(
            "import json, sys\n"
            "sys.modules['cryptography'] = None\n"
            "from recursion_core.plugin_security import hybrid_trust as ht\n"
            "from recursion_core.plugin_security.errors import Refused\n"
            "key = ht.HybridKey(bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'),"
            " bytes(1952))\n"
            "env = ht.hybrid_envelope(key, bytes(64), bytes(3309))\n"
            "try:\n"
            "    out = ht.verify_hybrid(key, 'manifest', b'{}', env, backend=ht.CRYPTOGRAPHY)\n"
            "except Refused as exc:\n"
            "    out = exc.code\n"
            "print(json.dumps({'out': out}))\n")
        self.assertEqual(data, {"out": "signature_backend_unavailable"})


class MerkleTests(unittest.TestCase):
    leaves = tuple(b"leaf %d" % i for i in range(33))

    def test_odd_node_rises_and_is_never_duplicated(self) -> None:
        a, b, c = self.leaves[:3]
        h = ht._leaf_hash
        self.assertEqual(ht.merkle_root((a, b, c)), ht._node_hash(ht._node_hash(h(a), h(b)), h(c)))
        self.assertNotEqual(ht.merkle_root((a, b, c)), ht.merkle_root((a, b, c, c)))
        self.assertEqual(ht.merkle_root(()), sha256(b"").digest())
        self.assertEqual(ht.merkle_root((a,)), sha256(b"\x00" + a).digest())

    def test_inclusion_all_sizes_and_indices(self) -> None:
        for size in range(1, 34):
            leaves = self.leaves[:size]
            root = ht.merkle_root(leaves)
            for index in range(size):
                path = ht.inclusion_proof(leaves, index)
                self.assertIs(ht.verify_inclusion(leaves[index], index, size, path, root), True)
                if size > 1:
                    self.assertIs(ht.verify_inclusion(leaves[index], (index + 1) % size, size, path, root), False)
                self.assertIs(ht.verify_inclusion(leaves[index], index, size, path + (root,), root), False)

    def test_wrong_sibling(self) -> None:
        leaves = self.leaves[:7]
        root = ht.merkle_root(leaves)
        path = ht.inclusion_proof(leaves, 6)
        for at in range(len(path)):
            bad = path[:at] + (sha256(path[at]).digest(),) + path[at + 1:]
            with self.subTest(at=at):
                self.assertIs(ht.verify_inclusion(leaves[6], 6, 7, bad, root), False)
        self.assertIs(ht.verify_inclusion(b"forged", 6, 7, path, root), False)

    def test_inclusion_input_types(self) -> None:
        leaves = self.leaves[:5]
        root, path = ht.merkle_root(leaves), ht.inclusion_proof(leaves, 2)
        for args in ((leaves[2], EvilInt(2), 5, path, root), (leaves[2], 2, EvilInt(5), path, root),
                     (leaves[2], True, 5, path, root), (bytearray(leaves[2]), 2, 5, path, root),
                     (leaves[2], 2, 5, list(path), root), (leaves[2], 2, 5, path, root[:31]),
                     (leaves[2], 5, 5, path, root), (leaves[2], -1, 5, path, root), (leaves[2], 2, 0, (), root)):
            self.assertIs(ht.verify_inclusion(*args), False)

    def test_consistency_all_pairs(self) -> None:
        for second in range(1, 34):
            leaves = self.leaves[:second]
            second_root = ht.merkle_root(leaves)
            for first in range(1, second + 1):
                first_root = ht.merkle_root(leaves[:first])
                proof = ht.consistency_proof(leaves, first)
                self.assertIs(ht.verify_consistency(first, second, first_root, second_root, proof), True)
                if first < second:
                    self.assertIs(ht.verify_consistency(first, second, first_root, second_root, ()), False)
                    self.assertIs(ht.verify_consistency(first, second, second_root, first_root, proof), False)
                    self.assertIs(ht.verify_consistency(first, second, first_root, second_root, proof[:-1]), False)
                    for at in range(len(proof)):
                        bad = proof[:at] + (sha256(proof[at]).digest(),) + proof[at + 1:]
                        self.assertIs(ht.verify_consistency(first, second, first_root, second_root, bad), False)

    def test_consistency_binds_the_old_root(self) -> None:
        leaves = self.leaves[:7]
        for first in (3, 5, 6):
            proof = ht.consistency_proof(leaves, first)
            wrong = ht.merkle_root(self.leaves[1:first + 1])
            with self.subTest(first=first):
                self.assertIs(ht.verify_consistency(first, 7, wrong, ht.merkle_root(leaves), proof), False)

    def test_consistency_shapes(self) -> None:
        leaves = self.leaves[:8]
        root4, root8 = ht.merkle_root(leaves[:4]), ht.merkle_root(leaves)
        self.assertEqual(ht.consistency_proof(leaves, 8), ())
        self.assertIs(ht.verify_consistency(8, 8, root8, root8, ()), True)
        self.assertIs(ht.verify_consistency(8, 8, root8, root4, ()), False)
        self.assertIs(ht.verify_consistency(4, 8, root4, root8, ht.consistency_proof(leaves, 4)), True)
        self.assertIs(ht.verify_consistency(8, 4, root8, root4, ht.consistency_proof(leaves, 4)), False)
        self.assertIs(ht.verify_consistency(0, 8, root4, root8, ()), False)
        self.assertIs(ht.verify_consistency(EvilInt(4), 8, root4, root8, ht.consistency_proof(leaves, 4)), False)


class PolicyTests(unittest.TestCase):
    def test_policy_shape(self) -> None:
        w = world()
        keys = tuple(s.key for s in w.witnesses)
        good = dict(log_id=LOG_ID, publishers=(w.publisher.key,), revoker=w.revoker.key, witnesses=keys, quorum=2,
                    max_age_s=3600)
        self.assertEqual(ht.TrustPolicy(**good).quorum, 2)
        spliced = ht.HybridKey(w.publisher.key.ed25519, w.outsider.key.mldsa65)
        for change in ({"quorum": 1}, {"quorum": 4}, {"quorum": EvilInt(2)}, {"quorum": True},
                       {"witnesses": keys[:1]}, {"witnesses": list(keys)}, {"log_id": EvilStr(LOG_ID)},
                       {"log_id": "Bad Log"}, {"max_age_s": 0}, {"publishers": ()},
                       {"revoker": w.publisher.key}, {"witnesses": (keys[0], keys[1], spliced)},
                       {"publishers": (w.publisher.key, keys[0])}):
            with self.subTest(change=sorted(change)), self.assertRaises(Refused):
                ht.TrustPolicy(**{**good, **change})


class DomainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.w = world()

    def code(self, call, *args, **kwargs) -> str:
        with self.assertRaises(Refused) as caught:
            call(*args, **kwargs)
        return caught.exception.code

    def test_admit_happy_path(self) -> None:
        domain = self.w.domain()
        got = self.w.admit(domain, 3)
        self.assertEqual((got.plugin_id, got.version, got.tree_size, got.revocation_epoch),
                         ("example.plugin-3", "1.3.0", 7, 1))
        self.assertEqual(got.publisher, self.w.publisher.key.key_id)
        self.assertEqual(domain.state, (7, 1))

    def test_witness_quorum_two_of_three(self) -> None:
        for chosen in ((0, 1), (1, 2), (0, 2), (0, 1, 2)):
            self.assertEqual(self.w.domain(witnesses=chosen).state, (7, 1))
        domain = self.w.domain(head=None)
        self.assertEqual(self.code(domain.observe_checkpoint, self.w.cp7, self.w.cos7[:1]), "checkpoint_quorum")

    def test_witness_set_exact(self) -> None:
        domain = self.w.domain(head=None)
        cp, cos = self.w.cp7, self.w.cos7
        outsider = self.w.outsider.sign("checkpoint", cp)
        self.assertEqual(self.code(domain.observe_checkpoint, cp, (cos[0], outsider)), "checkpoint_unknown_witness")
        self.assertEqual(self.code(domain.observe_checkpoint, cp, (cos[0], cos[0])), "checkpoint_duplicate_witness")
        self.assertEqual(self.code(domain.observe_checkpoint, cp, (cos[0], cos[1], flip(cos[2], "mldsa65"))),
                         "checkpoint_signature_invalid")
        self.assertEqual(self.code(domain.observe_checkpoint, cp, (cos[0], self.w.cos5[1])),
                         "checkpoint_signature_invalid")
        for bad in ((), [cos[0], cos[1]], (cos[0], bytearray(cos[1])), cos * 6):
            self.assertIn(self.code(domain.observe_checkpoint, cp, bad),
                          ("checkpoint_invalid", "checkpoint_signature_invalid"))
        self.assertEqual(domain.state, (None, 1))

    def test_revoked_witness_does_not_count(self) -> None:
        # Signed by all three, one later revoked: the two unrevoked still make the quorum.
        domain = self.w.domain(witnesses=(0, 1, 2))
        domain.observe_revocations(*self.w.rev["e2_w2"])
        self.assertEqual(self.w.admit(domain).revocation_epoch, 2)
        # A head signed by one good and one revoked witness never forms.
        fresh = self.w.domain(revocations="e2_w2", head=None)
        self.assertEqual(self.code(fresh.observe_checkpoint, self.w.cp7, (self.w.cos7[0], self.w.cos7[2])),
                         "checkpoint_quorum")

    def test_head_falls_below_quorum_after_revocation(self) -> None:
        domain = self.w.domain(witnesses=(0, 1, 2))
        domain.observe_revocations(*self.w.rev["e2_w2"])
        domain.observe_revocations(*self.w.rev["e3_w12"])
        self.assertEqual(self.code(self.w.admit, domain), "checkpoint_quorum_revoked")

    def test_tree_head_moves_forward_only_with_consistency(self) -> None:
        domain = self.w.domain(head=5)
        self.assertEqual(self.w.admit(domain, 4, size=5).tree_size, 5)
        self.assertEqual(self.code(self.w.admit, domain, 6, size=7), "inclusion_invalid")
        self.assertEqual(self.code(domain.observe_checkpoint, self.w.cp7, self.w.cos7[:2]), "checkpoint_inconsistent")
        bad = tuple(sha256(h).digest() for h in ht.consistency_proof(self.w.leaves, 5))
        self.assertEqual(self.code(domain.observe_checkpoint, self.w.cp7, self.w.cos7[:2], bad),
                         "checkpoint_inconsistent")
        self.assertEqual(domain.observe_checkpoint(self.w.cp7, self.w.cos7[:2],
                                                   ht.consistency_proof(self.w.leaves, 5)), 7)
        self.assertEqual(self.w.admit(domain, 6).tree_size, 7)
        self.assertEqual(self.code(domain.observe_checkpoint, self.w.cp5, self.w.cos5[:2]), "checkpoint_rollback")
        self.assertEqual(self.code(domain.observe_checkpoint, self.w.cp7_fork, self.w.cos7_fork),
                         "checkpoint_inconsistent")
        self.assertEqual(domain.observe_checkpoint(self.w.cp7, self.w.cos7[1:]), 7)

    def test_unlogged_or_tampered_manifests_refused(self) -> None:
        domain = self.w.domain()
        w = self.w
        path = ht.inclusion_proof(w.leaves, 0)
        self.assertEqual(self.code(domain.admit, w.manifests[7], w.artifacts[7], w.envelopes[7], 0, path),
                         "inclusion_invalid")
        self.assertEqual(self.code(w.admit, domain, 1, envelope=w.envelopes[2]), "manifest_signature_invalid")
        self.assertEqual(self.code(w.admit, domain, 1, envelope=flip(w.envelopes[1], "mldsa65")),
                         "manifest_signature_invalid")
        self.assertEqual(self.code(w.admit, domain, 1, artifact=w.artifacts[2]), "artifact_mismatch")
        self.assertEqual(self.code(w.admit, domain, 1, artifact=bytearray(w.artifacts[1])), "artifact_mismatch")
        other = ht.encode({**json.loads(w.manifests[1]), "publisher": w.outsider.key.key_id})
        self.assertEqual(self.code(domain.admit, other, w.artifacts[1], w.outsider.sign("manifest", other), 1, path),
                         "manifest_publisher_unknown")
        for change in ({"version": "1.0"}, {"plugin_id": "Bad"}, {"profile": "rfc8785/v1"}, {"extra": 1}):
            raw = ht.encode({**json.loads(w.manifests[1]), **change})
            self.assertEqual(self.code(domain.admit, raw, w.artifacts[1], w.envelopes[1], 1, path), "manifest_invalid")

    def test_admission_needs_fresh_revocations_and_a_head(self) -> None:
        self.assertEqual(self.code(self.w.admit, self.w.domain(revocations=None)), "revocations_missing")
        self.assertEqual(self.code(self.w.admit, self.w.domain(head=None)), "checkpoint_missing")
        clock = Clock()
        domain = self.w.domain(clock)
        issued = T0 - timedelta(seconds=600)
        clock.set(issued + timedelta(seconds=3600))
        self.assertEqual(self.w.admit(domain).revocation_epoch, 1)
        clock.set(issued + timedelta(seconds=3600, microseconds=1))
        self.assertEqual(self.code(self.w.admit, domain), "revocations_not_fresh")

    def test_post_revocation_denials(self) -> None:
        for name, code, index in (("e2_pub_ed", "revoked_publisher", 1), ("e2_pub_ml", "revoked_publisher", 1),
                                  ("e2_art0", "revoked_artifact", 0)):
            with self.subTest(name):
                domain = self.w.domain()
                self.assertEqual(self.w.admit(domain, index).revocation_epoch, 1)
                domain.observe_revocations(*self.w.rev[name])
                self.assertEqual(self.code(self.w.admit, domain, index), code)
        domain = self.w.domain()
        domain.observe_revocations(*self.w.rev["e2_art0"])
        self.assertEqual(self.w.admit(domain, 1).revocation_epoch, 2)

    def test_revocation_ratchet_refuses_replay(self) -> None:
        domain = self.w.domain()
        self.assertEqual(domain.observe_revocations(*self.w.rev["e2_pub_ed"]), 2)
        self.assertEqual(self.code(domain.observe_revocations, *self.w.rev["e1"]), "revocations_rollback")
        self.assertEqual(domain.state, (7, 2))

    def test_revocation_ratchet_equivocation_and_shrinking(self) -> None:
        domain = self.w.domain()
        domain.observe_revocations(*self.w.rev["e2_pub_ed"])
        self.assertEqual(domain.observe_revocations(*self.w.rev["e2_pub_ed"]), 2)
        self.assertEqual(self.code(domain.observe_revocations, *self.w.rev["e2_pub_ml"]), "revocations_equivocation")
        self.assertEqual(self.code(domain.observe_revocations, *self.w.rev["e3_empty"]), "revocations_shrank")
        self.assertEqual(self.code(self.w.admit, domain, 1), "revoked_publisher")

    def test_revocation_lists_authenticated_and_fresh(self) -> None:
        domain = self.w.domain(revocations=None)
        body, envelope = self.w.rev["e1"]
        self.assertEqual(self.code(domain.observe_revocations, body, flip(envelope, "ed25519")),
                         "revocations_signature_invalid")
        forged = self.w.outsider.sign("revocations", body)
        self.assertEqual(self.code(domain.observe_revocations, body, forged), "revocations_signature_invalid")
        unsorted = ht.encode({**json.loads(body), "revoked": ["ed25519:" + "b" * 64, "ed25519:" + "a" * 64]})
        self.assertEqual(self.code(domain.observe_revocations, unsorted, envelope), "revocations_invalid")
        for change in ({"epoch": 0}, {"log_id": "other.log"}, {"revoked": ["key:" + "a" * 64]}):
            raw = ht.encode({**json.loads(body), **change})
            with self.subTest(change=sorted(change)), self.assertRaises(Refused):
                domain.observe_revocations(raw, envelope)
        late = self.w.domain(Clock(T0 - timedelta(seconds=601)), revocations=None, head=None)
        self.assertEqual(self.code(late.observe_revocations, body, envelope), "revocations_not_fresh")
        stale = self.w.domain(Clock(T0 + timedelta(seconds=3001)), revocations=None, head=None)
        self.assertEqual(self.code(stale.observe_revocations, body, envelope), "revocations_not_fresh")

    def test_clock_must_be_aware_utc_and_monotonic(self) -> None:
        clock = Clock()
        domain = self.w.domain(clock)
        clock.set(T0 - timedelta(seconds=1))
        self.assertEqual(self.code(self.w.admit, domain), "trust_clock_invalid")
        for value in (T0.replace(tzinfo=None), T0.astimezone(timezone(timedelta(hours=1))),
                      EvilDatetime(2026, 12, 1, 12, tzinfo=timezone.utc), "2026-12-01T12:00:00Z"):
            with self.subTest(value=repr(value)):
                bad = ht.TrustDomain(self.w.policy, clock=lambda value=value: value)
                self.assertEqual(self.code(bad.observe_revocations, *self.w.rev["e1"]), "trust_clock_invalid")
        future = self.w.domain(Clock(T0 - timedelta(seconds=250)), revocations=None, head=None)
        self.assertEqual(self.code(future.observe_checkpoint, self.w.cp7, self.w.cos7[:2]), "checkpoint_from_future")


class StressTests(unittest.TestCase):
    def test_sixteen_threads_zero_forgeries_and_every_post_revocation_call_denied(self) -> None:
        w = world()
        domain = w.domain()
        workers = 16
        forgeries = (
            dict(envelope=flip(w.envelopes[1], "mldsa65")),
            dict(envelope=flip(w.envelopes[1], "ed25519")),
            dict(envelope=w.envelopes[2]),
            dict(artifact=w.artifacts[2]),
        )
        barrier = threading.Barrier(workers)
        lock = threading.Lock()
        tally = {"valid": 0, "forged": 0, "forged_trials": 0, "denied_after": 0, "admitted_after": 0,
                 "raced_admitted_epochs": set(), "errors": []}

        def worker(n: int) -> None:
            try:
                barrier.wait()
                admitted = w.admit(domain, 1)
                forged = 0
                for case in forgeries:
                    try:
                        w.admit(domain, 1, **case)
                        forged += 1
                    except Refused:
                        pass
                barrier.wait()
                # Race the revocation update against admissions, then require denial afterwards.
                if n == 0:
                    domain.observe_revocations(*w.rev["e2_pub_ed"])
                else:
                    try:
                        got = w.admit(domain, 1)
                        with lock:
                            tally["raced_admitted_epochs"].add(got.revocation_epoch)
                    except Refused as exc:
                        if exc.code != "revoked_publisher":
                            raise
                barrier.wait()
                try:
                    w.admit(domain, 1)
                    after = "admitted_after"
                except Refused as exc:
                    after = "denied_after" if exc.code == "revoked_publisher" else "admitted_after"
                with lock:
                    tally["valid"] += admitted.revocation_epoch == 1
                    tally["forged"] += forged
                    tally["forged_trials"] += len(forgeries)
                    tally[after] += 1
            except BaseException as exc:  # noqa: BLE001 - reported below
                with lock:
                    tally["errors"].append(repr(exc))
                barrier.abort()

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=600)
        self.assertEqual(tally["errors"], [])
        self.assertEqual(tally["valid"], workers)
        self.assertEqual((tally["forged"], tally["forged_trials"]), (0, 4 * workers))
        self.assertEqual((tally["denied_after"], tally["admitted_after"]), (workers, 0))
        self.assertLessEqual(tally["raced_admitted_epochs"], {1})
        self.assertEqual(domain.state, (7, 2))


if __name__ == "__main__":
    unittest.main()
