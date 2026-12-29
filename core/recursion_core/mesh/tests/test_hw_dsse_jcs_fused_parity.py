"""Parity, fail-shut, concurrency, and hygiene tests for fused DSSE JCS verification."""
from __future__ import annotations

import ast
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import threading
import time
import types
import unittest
from copy import deepcopy
from unittest.mock import Mock, patch

from recursion_core import _native
from recursion_core.mesh import E_DSSE_JCS_CANONICAL_MISMATCH, MeshError, hw_dsse_multisig as dsse
from recursion_core.mesh.hw_dsse_multisig import b64url_encode_nopad as b64
from recursion_core.mesh.tests import test_hw_dsse_multisig as vec
from recursion_core.plugin_security import _native_dispatch as nd, signing

REPO_ROOT = pathlib.Path(__file__).resolve().parents[4]
PROD_REL = "core/recursion_core/mesh/hw_dsse_multisig.py"
TEST_REL = "core/recursion_core/mesh/tests/test_hw_dsse_jcs_fused_parity.py"
_VALID_ED25519 = vec.GOLDEN_VALID_TRIPLES | frozenset({(signing._KAT_KEY, signing._KAT_SIG, b"")})


class _ContractValueError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


class _BytesSub(bytes):
    pass


def _make_fused_module(
    *, calls=None, profiles=None, include_fused=True, fused_fn=None, parse_fn=None, canon_fn=None,
    ed25519_fn=None, version=None, poisoned=False,
) -> types.ModuleType:
    mod = types.ModuleType(_native.MODULE)
    mod.BUILD_TAG = _native.build_tag()
    mod.NATIVE_VERSION = version or f"csl-native/{nd._effective_root_version()}/{_native.build_tag()}"
    mod.is_fork_poisoned = lambda: poisoned

    def _parse(data, *, profile=nd.RFC, max_bytes=262144, max_depth=64):
        if calls is not None: calls.append("jcs_parse_strict")
        return parse_fn(data, profile=profile) if parse_fn is not None else nd._parse(data, profile=profile, max_bytes=max_bytes, max_depth=max_depth)

    def _canon(obj, *, profile=nd.RFC):
        if calls is not None: calls.append("jcs_canonicalize")
        return canon_fn(obj, profile=profile) if canon_fn is not None else nd._canonicalize(obj, profile=profile)

    def _fused(data, profile=nd.RFC):
        if calls is not None: calls.append("jcs_verify_and_hash")
        if profiles is not None: profiles.append(profile)
        if fused_fn is not None: return fused_fn(data, profile=profile)
        canon = nd._canonicalize(nd._parse(data, profile=profile), profile=profile)
        return canon, nd._blake3_256(canon)

    def _ed(pub, msg, sig):
        if calls is not None: calls.append("ed25519_verify_strict")
        return ed25519_fn(pub, msg, sig) if ed25519_fn is not None else (pub, sig, msg) in _VALID_ED25519

    mod.jcs_parse_strict, mod.jcs_canonicalize, mod.ed25519_verify_strict = _parse, _canon, _ed
    mod.blake3_hash = lambda data, **_kw: nd._blake3_256(data)
    if include_fused: mod.jcs_verify_and_hash = _fused
    return mod


def _quorum_store():
    env, rec = vec._quorum()
    return env, rec, {rec.policy_rsl_entry: rec}


def _verify_cb(pub: bytes, sig: bytes, msg: bytes) -> bool:
    return (pub, sig, msg) in vec.GOLDEN_VALID_TRIPLES


class HwDsseJcsFusedParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved = (
            nd._CACHE, nd._GIL_REENABLED, nd._GIL_LATCH_FN, nd._SHADOW_DISABLED,
            nd._LAST_SHADOW_DIVERGENCE, dict(nd._DIAGNOSTICS), dsse._NATIVE_CACHE,
            signing._resolved, dict(signing._VERIFY_CACHE),
        )
        self._reset_dispatch()
        self.addCleanup(self._restore_dispatch)

    def _reset_dispatch(self) -> None:
        nd._CACHE, nd._GIL_REENABLED, nd._GIL_LATCH_FN = (None,) * 4, False, None
        nd._SHADOW_DISABLED, nd._LAST_SHADOW_DIVERGENCE = False, None
        nd._DIAGNOSTICS.clear()
        dsse._NATIVE_CACHE = ()
        signing._resolved = None
        signing._VERIFY_CACHE.clear()

    def _restore_dispatch(self) -> None:
        (nd._CACHE, nd._GIL_REENABLED, nd._GIL_LATCH_FN, nd._SHADOW_DISABLED,
         nd._LAST_SHADOW_DIVERGENCE, diag, dsse._NATIVE_CACHE,
         signing._resolved, vcache) = self._saved
        nd._DIAGNOSTICS.clear()
        nd._DIAGNOSTICS.update(diag)
        signing._VERIFY_CACHE.clear()
        signing._VERIFY_CACHE.update(vcache)

    def test_fused_native_invoked_without_parse_or_canonicalize(self) -> None:
        env, rec, store = _quorum_store()
        for mode, shadow in (("auto", "0"), ("1", "0"), ("auto", "1"), ("1", "1")):
            calls, profiles = [], []
            mod = _make_fused_module(calls=calls, profiles=profiles)
            with (self.subTest(mode=mode, shadow=shadow), patch.object(_native, "probe", return_value=mod),
                  patch.dict(sys.modules, {"blake3": None}),
                  patch.dict(os.environ, {_native.SWITCH: mode, "RECURSION_NATIVE_SHADOW": shadow}, clear=False)):
                self._reset_dispatch()
                receipt = dsse.verify_dsse_multisig(deepcopy(env), store)
                digest = dsse._pae_digest(deepcopy(env))
                self.assertEqual((receipt.pae_sha256_hex, digest.hex()), (vec.GOLDEN_PAE_SHA256_HEX, vec.GOLDEN_PAE_SHA256_HEX))
                self.assertEqual(receipt.verified_principals, rec.principals[:3])
                self.assertEqual(receipt.verified_keyids, tuple(pin.keyid for pin in rec.pinned_keys))
                self.assertEqual((calls.count("jcs_verify_and_hash"), calls.count("jcs_parse_strict"),
                                  calls.count("jcs_canonicalize")), (2, 0, 0))
                self.assertGreaterEqual(calls.count("ed25519_verify_strict"), 3)
                self.assertEqual(profiles, [nd.RFC, nd.RFC])
                self.assertFalse(nd._SHADOW_DISABLED)

        calls, profiles = [], []
        mod = _make_fused_module(calls=calls, profiles=profiles)
        with (patch.object(dsse, "_engine", return_value=mod),
              patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
            self._reset_dispatch()
            receipt = dsse.verify_dsse_multisig(deepcopy(env), store)
            self.assertEqual(receipt.pae_sha256_hex, vec.GOLDEN_PAE_SHA256_HEX)
            self.assertEqual((calls.count("jcs_verify_and_hash"), calls.count("jcs_parse_strict"),
                              calls.count("jcs_canonicalize"), profiles), (1, 0, 0, [nd.RFC]))

    def test_pure_fallback_single_probe_zero_blake3_and_partial_mock_compat(self) -> None:
        env, rec, store = _quorum_store()
        calls: list[str] = []
        healthy = _make_fused_module(calls=calls)

        def fail_blake3(*_a, **_kw):
            raise AssertionError("pure path must not compute unused BLAKE3 digest")

        for label, mode, probed, patch_engine, max_probes in (
            ("switch_zero_with_native", "0", healthy, False, 0),
            ("auto_native_absent", "auto", None, False, 1),
            ("patched_engine_none", "1", healthy, True, 0),
        ):
            calls.clear()
            with (self.subTest(case=label), patch.object(_native, "probe", return_value=probed),
                  patch.dict(sys.modules, {"blake3": None}),
                  patch.object(nd, "_blake3_256", side_effect=fail_blake3),
                  patch.object(nd, "_hash", side_effect=fail_blake3),
                  patch.object(nd, "_probe_for", wraps=nd._probe_for) as pf_spy,
                  patch.object(nd, "_probe_checked", wraps=nd._probe_checked) as pc_spy,
                  patch.dict(os.environ, {_native.SWITCH: mode, "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
                self._reset_dispatch()
                ctx = patch.object(dsse, "_engine", return_value=None) if patch_engine else patch.dict(os.environ, {})
                with ctx:
                    self.assertEqual(dsse._pae_digest(deepcopy(env)).hex(), vec.GOLDEN_PAE_SHA256_HEX)
                    self.assertEqual((pf_spy.call_count, pc_spy.call_count), (max_probes, 0))
                    receipt = dsse.verify_dsse_multisig(deepcopy(env), store, ed25519_verify=_verify_cb)
                    self.assertEqual((receipt.pae_sha256_hex, receipt.verified_principals, calls),
                                     (vec.GOLDEN_PAE_SHA256_HEX, rec.principals[:3], []))

        for mode in ("auto", "1"):
            for assign_none in (False, True):
                calls = []
                partial = _make_fused_module(calls=calls, include_fused=False)
                if assign_none: partial.jcs_verify_and_hash = None
                with (self.subTest(mode=mode, assign_none=assign_none), patch.object(_native, "probe", return_value=partial),
                      patch.dict(sys.modules, {"blake3": None}),
                      patch.object(nd, "_blake3_256", side_effect=fail_blake3),
                      patch.object(nd, "_hash", side_effect=fail_blake3),
                      patch.dict(os.environ, {_native.SWITCH: mode, "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
                    self._reset_dispatch()
                    receipt = dsse.verify_dsse_multisig(deepcopy(env), store)
                    self.assertEqual((receipt.pae_sha256_hex, calls.count("jcs_parse_strict"),
                                      calls.count("jcs_canonicalize")), (vec.GOLDEN_PAE_SHA256_HEX, 1, 1))

        legacy = Mock()
        legacy.jcs_parse_strict = Mock(side_effect=nd._parse)
        legacy.jcs_canonicalize = Mock(side_effect=nd._canonicalize)
        legacy.ed25519_verify_strict = Mock(side_effect=lambda p, m, s: _verify_cb(p, s, m))
        with (patch.object(_native, "probe", return_value=legacy), patch.dict(sys.modules, {"blake3": None}),
              patch.object(nd, "_blake3_256", side_effect=fail_blake3),
              patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
            self._reset_dispatch()
            self.assertEqual(dsse.verify_dsse_multisig(deepcopy(env), store).pae_sha256_hex, vec.GOLDEN_PAE_SHA256_HEX)
            self.assertNotIn("jcs_verify_and_hash", legacy._mock_children)
            legacy.jcs_parse_strict.assert_called_once()
            legacy.jcs_canonicalize.assert_called_once()

    def test_adversarial_jcs_refusal_parity_pure_fused_and_shadow(self) -> None:
        env, _rec, store = _quorum_store()
        valid_payloads = (
            vec.PAYLOAD, b"1e+21", b'{"v":1e+21}',
            '{"\U00010000":2,"\ue000":1}'.encode("utf-8"), b"[" * 64 + b"[]" + b"]" * 64,
        )
        for raw in valid_payloads:
            cand = dict(env, payload_jcs_b64=b64(raw))
            want = hashlib.sha256(dsse.dsse_policy_pae(vec.PAYLOAD_TYPE, raw, env["policy"])).digest()
            for mode, shadow in (("0", "0"), ("1", "0"), ("1", "1")):
                calls: list[str] = []
                mod = _make_fused_module(calls=calls)
                with (self.subTest(valid=raw[:24], mode=mode, shadow=shadow), patch.object(_native, "probe", return_value=mod),
                      patch.dict(sys.modules, {"blake3": None}),
                      patch.dict(os.environ, {_native.SWITCH: mode, "RECURSION_NATIVE_SHADOW": shadow}, clear=False)):
                    self._reset_dispatch()
                    self.assertEqual(dsse._pae_digest(cand), want)
                    self.assertEqual((calls.count("jcs_verify_and_hash"), calls.count("jcs_parse_strict"),
                                      calls.count("jcs_canonicalize"), nd._SHADOW_DISABLED), (int(mode == "1"), 0, 0, False))

        bad_payloads = (
            b'{"b":1,"a":2}', '{"\ue000":1,"\U00010000":2}'.encode("utf-8"), vec.PAYLOAD + b" ", b" " + vec.PAYLOAD,
            b"1e21", b"1E+21", b"1e+021", b"1.0", b"-0", b'{"v":1,"v":2}', b"\xef\xbb\xbf" + vec.PAYLOAD,
            b'"\\ud800"', b'"\xff"', b"9007199254740992", b"-9007199254740992", b"1e999", b"NaN", b"Infinity",
            b"[" * 65 + b"0" + b"]" * 65, b'{"a":', b"[" + b"0," * 131072 + b"0]",
        )
        for raw in bad_payloads:
            cand = dict(env, payload_jcs_b64=b64(raw))
            for mode, shadow in (("0", "0"), ("1", "0"), ("1", "1")):
                calls = []
                mod = _make_fused_module(calls=calls)
                with (self.subTest(bad=raw[:24], mode=mode, shadow=shadow), patch.object(_native, "probe", return_value=mod),
                      patch.dict(sys.modules, {"blake3": None}),
                      patch.dict(os.environ, {_native.SWITCH: mode, "RECURSION_NATIVE_SHADOW": shadow}, clear=False)):
                    self._reset_dispatch()
                    with self.assertRaises(MeshError) as raised:
                        dsse._pae_digest(cand)
                    self.assertEqual(raised.exception.code, E_DSSE_JCS_CANONICAL_MISMATCH)
                    self.assertEqual((calls.count("jcs_verify_and_hash"), calls.count("jcs_parse_strict"),
                                      calls.count("jcs_canonicalize"), nd._SHADOW_DISABLED), (int(mode == "1"), 0, 0, False))
                    if len(cand["payload_jcs_b64"]) <= 262144:
                        with self.assertRaises(MeshError) as full_err:
                            dsse.verify_dsse_multisig(deepcopy(cand), store, ed25519_verify=_verify_cb)
                        self.assertEqual(full_err.exception.code, E_DSSE_JCS_CANONICAL_MISMATCH)

        alloc_calls: list[str] = []
        alloc_mod = _make_fused_module(
            calls=alloc_calls,
            fused_fn=lambda _d, profile=nd.RFC: (_ for _ in ()).throw(_ContractValueError("E_ALLOC_BOUND", "oom")),
        )
        with (patch.object(_native, "probe", return_value=alloc_mod),
              patch.dict(os.environ, {_native.SWITCH: "1", "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
            self._reset_dispatch()
            with self.assertRaises(MeshError) as raised:
                dsse.verify_dsse_multisig(deepcopy(env), store)
            self.assertEqual((raised.exception.code, alloc_calls), (E_DSSE_JCS_CANONICAL_MISMATCH, ["jcs_verify_and_hash"]))

    def test_fused_native_security_faults_and_contract_validation(self) -> None:
        env, _rec, store = _quorum_store()
        with (patch.object(_native, "probe", return_value=None),
              patch.dict(os.environ, {_native.SWITCH: "1", "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
            self._reset_dispatch()
            events: list[dict] = []
            with self.assertRaises(nd.NativeDispatchError) as err:
                dsse.verify_dsse_multisig(deepcopy(env), store, plane_b_sink=events.append)
            self.assertEqual((err.exception.code, events[-1]["code"]), ("E_NATIVE_REQUIRED", "E_NATIVE_REQUIRED"))

        skew_mod = _make_fused_module(version=f"csl-native/9.9.9/{_native.build_tag()}")
        poison_mod = _make_fused_module(poisoned=True)
        for mod, code in ((skew_mod, nd.E_NATIVE_VERSION_SKEW), (poison_mod, "E_NATIVE_FORK_POISONED")):
            with (self.subTest(latch=code), patch.object(_native, "probe", return_value=mod),
                  patch.dict(os.environ, {_native.SWITCH: "1", "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
                self._reset_dispatch()
                events = []
                with self.assertRaises(nd.NativeDispatchError) as err:
                    dsse.verify_dsse_multisig(deepcopy(env), store, plane_b_sink=events.append)
                self.assertEqual((err.exception.code, events[-1]["code"]), (code, code))

        fork_mod = _make_fused_module(
            fused_fn=lambda _d, profile=nd.RFC: (_ for _ in ()).throw(_ContractValueError("E_NATIVE_FORK_POISONED", "forked")),
        )
        with (patch.object(_native, "probe", return_value=fork_mod),
              patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
            self._reset_dispatch()
            events = []
            with self.assertRaises(_ContractValueError) as err:
                dsse.verify_dsse_multisig(deepcopy(env), store, plane_b_sink=events.append)
            self.assertEqual((err.exception.code, events[-1]["code"]), ("E_NATIVE_FORK_POISONED", "E_NATIVE_FORK_POISONED"))

        # Unexpected non-JCS fused exceptions normalize to E_NATIVE_CONTRACT (shadow=0) or shadow divergence (shadow=1).
        for exc_obj in (RuntimeError("boom"), OSError("io"), TypeError("bad arg"), ValueError("unexpected"), KeyError("k")):
            err_mod = _make_fused_module(fused_fn=lambda _d, profile=nd.RFC, e=exc_obj: (_ for _ in ()).throw(e))
            for shadow, want_code in (("0", "E_NATIVE_CONTRACT"), ("1", nd.E_NATIVE_SHADOW_DIVERGENCE)):
                with (self.subTest(exc=type(exc_obj).__name__, shadow=shadow), patch.object(_native, "probe", return_value=err_mod),
                      patch.dict(sys.modules, {"blake3": None}),
                      patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": shadow}, clear=False)):
                    self._reset_dispatch()
                    events = []
                    with self.assertRaises(nd.NativeDispatchError) as err:
                        dsse.verify_dsse_multisig(deepcopy(env), store, plane_b_sink=events.append)
                    self.assertEqual((err.exception.code, events[-1]["code"], events[-1]["ok"]), (want_code, want_code, False))
        pat_err_mod = _make_fused_module(fused_fn=lambda _d, profile=nd.RFC: (_ for _ in ()).throw(RuntimeError("patched boom")))
        with (patch.object(dsse, "_engine", return_value=pat_err_mod),
              patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
            self._reset_dispatch()
            events = []
            with self.assertRaises(nd.NativeDispatchError) as err:
                dsse.verify_dsse_multisig(deepcopy(env), store, plane_b_sink=events.append)
            self.assertEqual((err.exception.code, events[-1]["code"], events[-1]["ok"]), ("E_NATIVE_CONTRACT", "E_NATIVE_CONTRACT", False))

        for label, bad_ret in (
            ("tampered_canon", lambda _d, profile=nd.RFC: (b'{"tampered":true}', nd._blake3_256(vec.PAYLOAD))),
            ("tampered_digest", lambda _d, profile=nd.RFC: (vec.PAYLOAD, bytes(32))),
        ):
            div_mod = _make_fused_module(fused_fn=bad_ret)
            with (self.subTest(case=label), patch.object(_native, "probe", return_value=div_mod),
                  patch.dict(sys.modules, {"blake3": None}),
                  patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": "1"}, clear=False)):
                self._reset_dispatch()
                events = []
                with self.assertRaises(nd.NativeDispatchError) as err:
                    dsse.verify_dsse_multisig(deepcopy(env), store, plane_b_sink=events.append)
                self.assertEqual((err.exception.code, nd._SHADOW_DISABLED, events[-1]["code"]),
                                 (nd.E_NATIVE_SHADOW_DIVERGENCE, True, nd.E_NATIVE_SHADOW_DIVERGENCE))

        bad_shapes = (
            None, vec.PAYLOAD, (vec.PAYLOAD,), (vec.PAYLOAD, b"\x00" * 31), (vec.PAYLOAD, b"\x00" * 33),
            ("not-bytes", b"\x00" * 32), (vec.PAYLOAD, "not-bytes"), [vec.PAYLOAD, b"\x00" * 32],
            (_BytesSub(vec.PAYLOAD), b"\x00" * 32), (vec.PAYLOAD, _BytesSub(b"\x00" * 32)),
        )
        for bad_out in bad_shapes:
            bad_mod = _make_fused_module(fused_fn=lambda _d, profile=nd.RFC, out=bad_out: out)
            with (self.subTest(shape=type(bad_out).__name__), patch.object(_native, "probe", return_value=bad_mod),
                  patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
                self._reset_dispatch()
                events = []
                with self.assertRaises(nd.NativeDispatchError) as err:
                    dsse.verify_dsse_multisig(deepcopy(env), store, plane_b_sink=events.append)
                self.assertEqual((err.exception.code, events[-1]["code"]), ("E_NATIVE_CONTRACT", "E_NATIVE_CONTRACT"))

    def test_concurrent_fused_dispatch_and_switch_flips(self) -> None:
        env, _rec, store = _quorum_store()
        counter_lock, counts = threading.Lock(), {"fused": 0, "parse": 0, "canon": 0}
        orig_blake3, orig_probe_for, orig_parse = nd._blake3_256, nd._probe_for, nd._parse

        def _counted_fused(data, profile=nd.RFC):
            with counter_lock: counts["fused"] += 1
            canon = nd._canonicalize(orig_parse(data, profile=profile), profile=profile)
            return canon, orig_blake3(canon)

        def _counted_parse(data, profile=nd.RFC):
            with counter_lock: counts["parse"] += 1
            return orig_parse(data, profile=profile)

        def _counted_canon(obj, profile=nd.RFC):
            with counter_lock: counts["canon"] += 1
            return nd._canonicalize(obj, profile=profile)

        mod = _make_fused_module(fused_fn=_counted_fused, parse_fn=_counted_parse, canon_fn=_counted_canon)

        # Shadow auto->0 flip immediately after admission rechecks mode and runs ordinary pure JCS with 0 BLAKE3 calls.
        flipped = [False]

        def flip_after_probe(mode, raw):
            res = orig_probe_for(mode, raw)
            if not flipped[0] and res is mod:
                flipped[0] = True
                os.environ[_native.SWITCH] = "0"
            return res

        with (patch.object(_native, "probe", return_value=mod), patch.dict(sys.modules, {"blake3": None}),
              patch.object(nd, "_probe_for", side_effect=flip_after_probe),
              patch.object(nd, "_blake3_256", wraps=orig_blake3) as b3_spy,
              patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": "1"}, clear=False)):
            self._reset_dispatch()
            self.assertEqual(dsse.verify_dsse_multisig(deepcopy(env), store, ed25519_verify=_verify_cb).pae_sha256_hex,
                             vec.GOLDEN_PAE_SHA256_HEX)
            self.assertEqual((flipped[0], counts["fused"], b3_spy.call_count), (True, 0, 0))
            self.assertEqual(dsse.verify_dsse_multisig(deepcopy(env), store, ed25519_verify=_verify_cb).pae_sha256_hex,
                             vec.GOLDEN_PAE_SHA256_HEX)
            self.assertEqual((counts["fused"], b3_spy.call_count), (0, 0))

        # Synchronized multi-threaded rounds ("auto" then "1") prove exact non-vacuous fused call count and 0 pure BLAKE3.
        n_workers, iters = 8, 12
        for mode in ("auto", "1"):
            counts.update(fused=0, parse=0, canon=0)
            barrier, errors = threading.Barrier(n_workers), []

            def worker() -> None:
                try:
                    barrier.wait(timeout=10.0)
                    for _ in range(iters):
                        if dsse.verify_dsse_multisig(deepcopy(env), store, ed25519_verify=_verify_cb).pae_sha256_hex != vec.GOLDEN_PAE_SHA256_HEX:
                            raise AssertionError("digest mismatch")
                except BaseException as exc:
                    errors.append(exc)

            with (self.subTest(phase=mode), patch.object(_native, "probe", return_value=mod),
                  patch.dict(sys.modules, {"blake3": None}),
                  patch.object(nd, "_blake3_256", side_effect=AssertionError("unused pure BLAKE3")),
                  patch.dict(os.environ, {_native.SWITCH: mode, "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
                self._reset_dispatch()
                threads = [threading.Thread(target=worker) for _ in range(n_workers)]
                for t in threads: t.start()
                for t in threads: t.join(timeout=30.0); self.assertFalse(t.is_alive())
                self.assertEqual((errors, counts["fused"], counts["parse"], counts["canon"]), ([], n_workers * iters, 0, 0))

        # Non-vacuous concurrent "0" <-> "auto" switch stress: daemon flippers, guaranteed shutdown, both modes observed.
        stop, env_lock, errors, flip_errors = threading.Event(), threading.Lock(), [], []
        flip_count = [0]
        counts.update(fused=0, parse=0, canon=0, pure=0)
        start_gate = threading.Barrier(8)

        def _spy_pure_parse(data, *, profile=nd.RFC, max_bytes=262144, max_depth=64):
            with counter_lock: counts["pure"] += 1
            return orig_parse(data, profile=profile, max_bytes=max_bytes, max_depth=max_depth)

        def flipper(tid: int) -> None:
            i = tid
            try:
                start_gate.wait(timeout=10.0)
                while not stop.is_set():
                    with env_lock:
                        os.environ[_native.SWITCH] = "0" if (i & 1) else "auto"
                        flip_count[0] += 1
                    i += 1
                    time.sleep(0)
            except BaseException as exc:
                flip_errors.append(exc)

        def stress_worker() -> None:
            try:
                start_gate.wait(timeout=10.0)
                for step in range(400):
                    if dsse._pae_digest(deepcopy(env)).hex() != vec.GOLDEN_PAE_SHA256_HEX:
                        raise AssertionError("digest mismatch")
                    if step >= 39 and counts["fused"] > 0 and counts["pure"] > 0:
                        break
            except BaseException as exc:
                errors.append(exc)

        with (patch.object(_native, "probe", return_value=mod), patch.dict(sys.modules, {"blake3": None}),
              patch.object(nd, "_parse", side_effect=_spy_pure_parse),
              patch.object(nd, "_blake3_256", side_effect=AssertionError("unused pure BLAKE3")),
              patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": "0"}, clear=False)):
            self._reset_dispatch()
            flips = [threading.Thread(target=flipper, args=(i,), daemon=True) for i in range(2)]
            workers = [threading.Thread(target=stress_worker) for _ in range(6)]
            for t in flips + workers: t.start()
            try:
                for t in workers:
                    t.join(timeout=30.0)
                    self.assertFalse(t.is_alive())
            finally:
                stop.set()
                for t in flips:
                    t.join(timeout=15.0)
                    self.assertFalse(t.is_alive())
            self.assertEqual((errors, flip_errors), ([], []))
            self.assertGreater(flip_count[0], 0)
            self.assertGreater(counts["fused"], 0)
            self.assertGreater(counts["pure"], 0)

    @unittest.skipUnless(
        nd.native_available() or os.environ.get("RECURSION_REQUIRE_NATIVE") == "1",
        "admitted native wheel required",
    )
    def test_live_compiled_native_extension_fused_parity(self) -> None:
        ext = _native.probe()
        self.assertIsNotNone(ext)
        env, _rec, store = _quorum_store()
        big_raw = json.dumps(
            {"entries": [{"i": i, "k": f"item-{i:04d}"} for i in range(1200)]},
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        big_env = dict(env, payload_jcs_b64=b64(big_raw))

        with (patch.object(ext, "jcs_verify_and_hash", wraps=ext.jcs_verify_and_hash) as spy,
              patch.object(ext, "jcs_parse_strict", wraps=ext.jcs_parse_strict) as parse_spy,
              patch.object(ext, "jcs_canonicalize", wraps=ext.jcs_canonicalize) as canon_spy):
            for shadow in ("0", "1"):
                with patch.dict(os.environ, {_native.SWITCH: "1", "RECURSION_NATIVE_SHADOW": shadow}, clear=False):
                    self._reset_dispatch()
                    self.assertEqual(dsse.verify_dsse_multisig(deepcopy(env), store).pae_sha256_hex, vec.GOLDEN_PAE_SHA256_HEX)
                    big_native = dsse._pae_digest(big_env)
                    exp_native = dsse._pae_digest(dict(env, payload_jcs_b64=b64(b"1e+21")))
                    for bad in (b'{"b":1,"a":2}', b'{"v":1,"v":2}', b"1e21"):
                        with self.assertRaises(MeshError) as raised:
                            dsse._pae_digest(dict(env, payload_jcs_b64=b64(bad)))
                        self.assertEqual(raised.exception.code, E_DSSE_JCS_CANONICAL_MISMATCH)
                with patch.dict(os.environ, {_native.SWITCH: "0", "RECURSION_NATIVE_SHADOW": "0"}, clear=False):
                    self._reset_dispatch()
                    self.assertEqual(big_native, dsse._pae_digest(big_env))
                    self.assertEqual(exp_native, dsse._pae_digest(dict(env, payload_jcs_b64=b64(b"1e+21"))))
            self.assertEqual((spy.call_count, parse_spy.call_count, canon_spy.call_count), (12, 0, 0))

    def test_hygiene_and_w32c_loc_budget(self) -> None:
        for rel, code_cap, raw_cap in ((PROD_REL, 350, 500), (TEST_REL, 550, 550)):
            raw = (REPO_ROOT / rel).read_bytes()
            norm = raw.replace(b"\r\n", b"\n") if os.name == "nt" else raw
            self.assertNotIn(b"\r", norm, rel)
            self.assertTrue(norm.endswith(b"\n"), rel)
            self.assertTrue(all(b == 10 or 32 <= b <= 126 for b in norm), rel)
            lines = norm.splitlines()
            self.assertTrue(all(not line.endswith((b" ", b"\t")) for line in lines), rel)
            code = sum(bool(s.strip()) and not s.lstrip().startswith(b"#") for s in lines)
            self.assertLessEqual(code, code_cap, f"{rel}: code={code} > {code_cap}")
            self.assertLessEqual(len(lines), raw_cap, f"{rel}: raw={len(lines)} > {raw_cap}")
            if (REPO_ROOT / ".git").exists():
                probe = subprocess.run(["git", "show", f"HEAD:{rel}"], cwd=str(REPO_ROOT), capture_output=True, timeout=15)
                self.assertEqual(probe.returncode, 0, f"git show HEAD:{rel} failed: {probe.stderr.decode('utf-8', 'replace')}")
                blob = probe.stdout
                self.assertNotIn(b"\r", blob, rel)
                self.assertTrue(blob.endswith(b"\n"), rel)
                self.assertTrue(all(b == 10 or 32 <= b <= 126 for b in blob), rel)
                self.assertTrue(all(not line.endswith((b" ", b"\t")) for line in blob.splitlines()), rel)

        tree = ast.parse((REPO_ROOT / PROD_REL).read_text(encoding="utf-8"))
        select_refs = [
            node.lineno for node in ast.walk(tree)
            if (isinstance(node, ast.Name) and node.id == "_select")
            or (isinstance(node, ast.Attribute) and node.attr == "_select")
        ]
        self.assertEqual(select_refs, [])


if __name__ == "__main__":
    unittest.main()
