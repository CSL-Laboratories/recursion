"""Admission latch and strict-dispatch contracts for mesh crypto modules."""
from __future__ import annotations

import ast
import importlib, importlib.abc, importlib.machinery
import json
import os
import pathlib
import subprocess
import sys
import threading
import types
import unittest
from copy import deepcopy
from unittest.mock import patch

from recursion_core import _native
from recursion_core.mesh import (
    E_MULTISIG_BACKEND_UNAVAILABLE,
    E_MULTISIG_THRESHOLD_UNMET,
    MeshError,
    hw_dsse_multisig as dsse,
    two_store_sync as sync,
)
from recursion_core.mesh.hw_dsse_multisig import b64url_encode_nopad as b64
from recursion_core.mesh.tests import test_hw_dsse_multisig as vec
from recursion_core.plugin_security import _native_dispatch as nd

CORE_DIR = pathlib.Path(__file__).resolve().parents[3]


class _ContractValueError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _valid_version() -> str:
    return f"csl-native/{nd._effective_root_version()}/{_native.build_tag()}"


def _make_native_module(
    *,
    version: str | None = None,
    build_tag: str | None = None,
    poisoned: bool = False,
    calls: list[str] | None = None,
    jcs_parse_fn=None,
    jcs_canon_fn=None,
    ed25519_fn=None,
    blake3_fn=None,
) -> types.ModuleType:
    mod = types.ModuleType(_native.MODULE)
    mod.BUILD_TAG = _native.build_tag() if build_tag is None else build_tag
    mod.NATIVE_VERSION = _valid_version() if version is None else version
    mod.is_fork_poisoned = lambda: poisoned

    def _parse(data, *, profile=nd.RFC, max_bytes=262144, max_depth=64):
        if calls is not None:
            calls.append("jcs_parse_strict")
        if jcs_parse_fn is not None:
            return jcs_parse_fn(data, profile=profile)
        return nd._parse(data, profile=profile, max_bytes=max_bytes, max_depth=max_depth)

    def _canon(obj, *, profile=nd.RFC):
        if calls is not None:
            calls.append("jcs_canonicalize")
        if jcs_canon_fn is not None:
            return jcs_canon_fn(obj, profile=profile)
        return nd._canonicalize(obj, profile=profile)

    def _ed(pub, msg, sig):
        if calls is not None:
            calls.append("ed25519_verify_strict")
        if ed25519_fn is not None:
            return ed25519_fn(pub, msg, sig)
        return True

    def _b3(data, *, key=None, derive_context=None, out_len=32):
        if calls is not None:
            calls.append("blake3_hash")
        if blake3_fn is not None:
            return blake3_fn(data)
        return bytes(out_len)

    mod.jcs_parse_strict = _parse
    mod.jcs_canonicalize = _canon
    mod.ed25519_verify_strict = _ed
    mod.blake3_hash = _b3
    return mod


def _zero_sig_envelope():
    env, rec = vec._quorum()
    for sig in env["signatures"]:
        sig["sig_b64"] = b64(bytes(64))
    return env, {rec.policy_rsl_entry: rec}


class MeshNativeDispatchAdmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved = (
            nd._CACHE,
            nd._GIL_REENABLED,
            nd._GIL_LATCH_FN,
            nd._SHADOW_DISABLED,
            nd._LAST_SHADOW_DIVERGENCE,
            dict(nd._DIAGNOSTICS),
            dsse._NATIVE_CACHE,
            sync._HASH_CACHE,
        )
        self._reset_dispatch()
        self.addCleanup(self._restore_dispatch)

    def _reset_dispatch(self) -> None:
        nd._CACHE = (None,) * 4
        nd._GIL_REENABLED = False
        nd._GIL_LATCH_FN = None
        nd._SHADOW_DISABLED = False
        nd._LAST_SHADOW_DIVERGENCE = None
        nd._DIAGNOSTICS.clear()
        dsse._NATIVE_CACHE = ()
        sync._HASH_CACHE = ()

    def _restore_dispatch(self) -> None:
        (
            nd._CACHE,
            nd._GIL_REENABLED,
            nd._GIL_LATCH_FN,
            nd._SHADOW_DISABLED,
            nd._LAST_SHADOW_DIVERGENCE,
            diag,
            dsse._NATIVE_CACHE,
            sync._HASH_CACHE,
        ) = self._saved
        nd._DIAGNOSTICS.clear()
        nd._DIAGNOSTICS.update(diag)

    def _assert_zero_sig_rejected_by_pure(self, env, store) -> None:
        with self.assertRaises(MeshError) as raised:
            dsse.verify_dsse_multisig(deepcopy(env), store)
        self.assertIn(raised.exception.code, (E_MULTISIG_THRESHOLD_UNMET, E_MULTISIG_BACKEND_UNAVAILABLE))

    def _assert_strict_latch(self, expected_code: str, env, store) -> None:
        events: list[dict] = []
        with self.assertRaises(nd.NativeDispatchError) as dsse_err:
            dsse.verify_dsse_multisig(deepcopy(env), store, plane_b_sink=events.append)
        self.assertEqual(dsse_err.exception.code, expected_code)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event"], "dsse_multisig")
        self.assertEqual(events[0]["code"], expected_code)
        self.assertIs(events[0]["ok"], False)

        with self.assertRaises(nd.NativeDispatchError) as sync_err:
            sync.merkle_root_keys([b"\x11" * 32])
        self.assertEqual(sync_err.exception.code, expected_code)
        with self.assertRaises(nd.NativeDispatchError) as chk_err:
            sync.iblt_key_checksum(b"\x11" * 32)
        self.assertEqual(chk_err.exception.code, expected_code)

    def test_version_skew_latch_enforced_across_dsse_and_sync(self) -> None:
        calls: list[str] = []
        bad_ver = f"csl-native/9.9.9/{_native.build_tag()}"
        fake = _make_native_module(version=bad_ver, calls=calls)
        env, store = _zero_sig_envelope()
        golden_root = sync._subtree(
            memoryview(b"csl.merkle.leaf.v1\x00" + (b"\x11" * 32)), 0, True
        )

        with patch.object(_native, "probe", return_value=fake):
            with patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False):
                self._reset_dispatch()
                self._assert_zero_sig_rejected_by_pure(env, store)
                self.assertEqual(sync.merkle_root_keys([b"\x11" * 32]), golden_root)
                self.assertEqual(calls, [])
                self.assertIn(nd.E_NATIVE_VERSION_SKEW, nd._DIAGNOSTICS)

            with patch.dict(os.environ, {_native.SWITCH: "1"}, clear=False):
                self._reset_dispatch()
                self._assert_strict_latch(nd.E_NATIVE_VERSION_SKEW, env, store)
                self.assertEqual(calls, [])

    def test_gil_reenabled_latch_enforced_across_dsse_and_sync(self) -> None:
        calls: list[str] = []
        fake = _make_native_module(calls=calls)
        env, store = _zero_sig_envelope()
        golden_empty = sync._subtree(memoryview(b"csl.merkle.empty.v1\x00"), 0, True)

        with (
            patch.object(_native, "probe", return_value=fake),
            patch.object(_native, "free_threaded_build", return_value=True),
            patch.object(sys, "_is_gil_enabled", return_value=True, create=True),
        ):
            with patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False):
                self._reset_dispatch()
                self._assert_zero_sig_rejected_by_pure(env, store)
                self.assertEqual(sync.merkle_root_keys([]), golden_empty)
                self.assertEqual(calls, [])
                self.assertTrue(nd._GIL_REENABLED)

            with patch.dict(os.environ, {_native.SWITCH: "1"}, clear=False):
                self._reset_dispatch()
                self._assert_strict_latch(nd.E_FT_GIL_REENABLED, env, store)
                self.assertEqual(calls, [])

    def test_fork_poisoned_latch_and_midcall_contract_error_never_masked(self) -> None:
        calls: list[str] = []
        poisoned = _make_native_module(poisoned=True, calls=calls)
        env, store = _zero_sig_envelope()
        golden_empty = sync._subtree(memoryview(b"csl.merkle.empty.v1\x00"), 0, True)

        with patch.object(_native, "probe", return_value=poisoned):
            with patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False):
                self._reset_dispatch()
                self._assert_zero_sig_rejected_by_pure(env, store)
                self.assertEqual(sync.merkle_root_keys([]), golden_empty)
                self.assertEqual(calls, [])
                self.assertIn("E_NATIVE_FORK_POISONED", nd._DIAGNOSTICS)

            with patch.dict(os.environ, {_native.SWITCH: "1"}, clear=False):
                self._reset_dispatch()
                self._assert_strict_latch("E_NATIVE_FORK_POISONED", env, store)
                self.assertEqual(calls, [])

        # Mid-call Rust NativeContractError (ValueError subclass) must never be masked as JCS or backend error.
        def raise_poison_jcs(*_a, **_kw):
            raise _ContractValueError("E_NATIVE_FORK_POISONED", "forked")

        mid_jcs = _make_native_module(jcs_parse_fn=raise_poison_jcs)
        with (
            patch.object(_native, "probe", return_value=mid_jcs),
            patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": "0"}, clear=False),
        ):
            self._reset_dispatch()
            events: list[dict] = []
            with self.assertRaises(_ContractValueError) as err:
                dsse.verify_dsse_multisig(deepcopy(env), store, plane_b_sink=events.append)
            self.assertEqual(err.exception.code, "E_NATIVE_FORK_POISONED")
            self.assertEqual(events[-1]["code"], "E_NATIVE_FORK_POISONED")

        def raise_poison_ed(*_a, **_kw):
            raise _ContractValueError("E_NATIVE_FORK_POISONED", "Ed25519")

        mid_ed = _make_native_module(ed25519_fn=raise_poison_ed)
        with (
            patch.object(_native, "probe", return_value=mid_ed),
            patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": "0"}, clear=False),
        ):
            self._reset_dispatch()
            events = []
            with self.assertRaises(_ContractValueError) as err:
                dsse.verify_dsse_multisig(deepcopy(env), store, plane_b_sink=events.append)
            self.assertEqual(err.exception.code, "E_NATIVE_FORK_POISONED")
            self.assertEqual(events[-1]["code"], "E_NATIVE_FORK_POISONED")

    def test_shadow_disabled_latch_and_live_shadow_divergence(self) -> None:
        calls: list[str] = []
        healthy = _make_native_module(calls=calls)
        env, store = _zero_sig_envelope()
        golden_empty = sync._subtree(memoryview(b"csl.merkle.empty.v1\x00"), 0, True)

        with patch.object(_native, "probe", return_value=healthy):
            with patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False):
                self._reset_dispatch()
                nd._SHADOW_DISABLED = True
                self._assert_zero_sig_rejected_by_pure(env, store)
                self.assertEqual(sync.merkle_root_keys([]), golden_empty)
                self.assertEqual(calls, [])

            with patch.dict(os.environ, {_native.SWITCH: "1"}, clear=False):
                self._reset_dispatch()
                nd._SHADOW_DISABLED = True
                self._assert_strict_latch(nd.E_NATIVE_SHADOW_DIVERGENCE, env, store)
                self.assertEqual(calls, [])

        # Live RECURSION_NATIVE_SHADOW=1 divergence in jcs_canonicalize latches _SHADOW_DISABLED and escapes unmasked.
        diverging = _make_native_module(jcs_canon_fn=lambda _obj, profile=nd.RFC: b'{"tampered":true}')
        with (
            patch.object(_native, "probe", return_value=diverging),
            patch.dict(os.environ, {_native.SWITCH: "auto", "RECURSION_NATIVE_SHADOW": "1"}, clear=False),
        ):
            self._reset_dispatch()
            events: list[dict] = []
            with self.assertRaises(nd.NativeDispatchError) as err:
                dsse.verify_dsse_multisig(deepcopy(env), store, plane_b_sink=events.append)
            self.assertEqual(err.exception.code, nd.E_NATIVE_SHADOW_DIVERGENCE)
            self.assertTrue(nd._SHADOW_DISABLED)
            self.assertEqual(events[-1]["code"], nd.E_NATIVE_SHADOW_DIVERGENCE)

    def test_switch_zero_pure_fallback_and_switch_one_strict_required(self) -> None:
        calls: list[str] = []
        healthy = _make_native_module(calls=calls)
        env, store = _zero_sig_envelope()
        golden_empty = sync._subtree(memoryview(b"csl.merkle.empty.v1\x00"), 0, True)

        with (
            patch.object(_native, "probe", return_value=healthy),
            patch.dict(os.environ, {_native.SWITCH: "0"}, clear=False),
        ):
            self._reset_dispatch()
            self._assert_zero_sig_rejected_by_pure(env, store)
            self.assertEqual(sync.merkle_root_keys([]), golden_empty)
            self.assertEqual(calls, [])

        with (
            patch.object(_native, "probe", return_value=None),
            patch.dict(os.environ, {_native.SWITCH: "1"}, clear=False),
        ):
            self._reset_dispatch()
            self._assert_strict_latch("E_NATIVE_REQUIRED", env, store)

    def test_hash_cache_memoizes_pure_and_native_paths_without_redispatching(self) -> None:
        keys = [i.to_bytes(32, "big") for i in range(1, 9)]
        golden = sync._subtree(memoryview(b"csl.merkle.empty.v1\x00"), 0, True)

        # Pure fallback path (no native, no pip blake3): nd._select runs once, then _HASH_CACHE serves all hashes.
        with (
            patch.dict(sys.modules, {_native.MODULE: None}),
            patch.object(_native, "probe", return_value=None) as probe_mock,
            patch.object(nd, "_select", wraps=nd._select) as select_spy,
            patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False),
        ):
            self._reset_dispatch()
            self.assertEqual(sync.merkle_root_keys([]), golden)
            self.assertTrue(sync._HASH_CACHE)
            root1 = sync.merkle_root_keys(keys)
            root2 = sync.merkle_root_keys(keys)
            chk = sync.iblt_key_checksum(keys[0])
            self.assertEqual(root1, root2)
            self.assertIsInstance(chk, int)
            self.assertEqual(select_spy.call_count, 1)
            self.assertEqual(probe_mock.call_count, 1)

        # Healthy native path: nd._select runs once, then cached native callable handles every subsequent hash.
        calls: list[str] = []
        healthy = _make_native_module(
            calls=calls,
            blake3_fn=lambda data: sync._subtree(memoryview(data), 0, True),
        )
        with (
            patch.object(_native, "probe", return_value=healthy) as probe_mock,
            patch.object(nd, "_select", wraps=nd._select) as select_spy,
            patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False),
        ):
            self._reset_dispatch()
            self.assertEqual(sync.merkle_root_keys(keys), root1)
            self.assertEqual(select_spy.call_count, 1)
            self.assertEqual(probe_mock.call_count, 1)
            self.assertGreater(len(calls), 10)

    def test_hash_cache_invalidates_on_fork_poison_env_latch_and_blake3_changes(self) -> None:
        golden_empty = sync._subtree(memoryview(b"csl.merkle.empty.v1\x00"), 0, True)
        poison_flag = {"poisoned": False}
        native_calls: list[str] = []
        mod = _make_native_module(
            calls=native_calls,
            blake3_fn=lambda data: b"\x77" * 32,
        )
        mod.is_fork_poisoned = lambda: poison_flag["poisoned"]

        # Mid-cache fork poison on the same cached handle invalidates immediately in both auto and strict modes.
        with (
            patch.object(_native, "probe", return_value=mod),
            patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False),
        ):
            self._reset_dispatch()
            self.assertEqual(sync.merkle_root_keys([]), b"\x77" * 32)
            self.assertEqual(len(native_calls), 1)
            poison_flag["poisoned"] = True
            self.assertEqual(sync.merkle_root_keys([]), golden_empty)
            self.assertEqual(len(native_calls), 1)
            self.assertIn("E_NATIVE_FORK_POISONED", nd._DIAGNOSTICS)

        poison_flag["poisoned"] = False
        native_calls.clear()
        with (
            patch.object(_native, "probe", return_value=mod),
            patch.dict(os.environ, {_native.SWITCH: "1"}, clear=False),
        ):
            self._reset_dispatch()
            self.assertEqual(sync.merkle_root_keys([]), b"\x77" * 32)
            self.assertEqual(len(native_calls), 1)
            poison_flag["poisoned"] = True
            with self.assertRaises(nd.NativeDispatchError) as err:
                sync.merkle_root_keys([])
            self.assertEqual(err.exception.code, "E_NATIVE_FORK_POISONED")
            self.assertEqual(len(native_calls), 1)

        # Mid-cache env transitions (auto -> 0 -> 1) and replacement os.environ mapping invalidate cleanly.
        poison_flag["poisoned"] = False
        native_calls.clear()
        with patch.object(_native, "probe", return_value=mod):
            self._reset_dispatch()
            with patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False):
                self.assertEqual(sync.merkle_root_keys([]), b"\x77" * 32)
                self.assertEqual(len(native_calls), 1)
                os.environ[_native.SWITCH] = "0"
                self.assertEqual(sync.merkle_root_keys([]), golden_empty)
                self.assertEqual(len(native_calls), 1)
                nd._SHADOW_DISABLED = True
                os.environ[_native.SWITCH] = "1"
                with self.assertRaises(nd.NativeDispatchError) as err:
                    sync.merkle_root_keys([])
                self.assertEqual(err.exception.code, nd.E_NATIVE_SHADOW_DIVERGENCE)
            with patch.object(os, "environ", {_native.SWITCH: "0"}):
                self.assertEqual(sync.merkle_root_keys([]), golden_empty)
                self.assertEqual(len(native_calls), 1)

        # Mid-cache GIL re-enablement on a cached healthy handle invalidates without manual cache reset.
        native_calls.clear()
        with (
            patch.object(_native, "probe", return_value=mod),
            patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False),
        ):
            self._reset_dispatch()
            self.assertEqual(sync.merkle_root_keys([]), b"\x77" * 32)
            self.assertEqual(len(native_calls), 1)
            with (
                patch.object(_native, "free_threaded_build", return_value=True),
                patch.object(sys, "_is_gil_enabled", return_value=True, create=True),
            ):
                self.assertEqual(sync.merkle_root_keys([]), golden_empty)
                self.assertEqual(len(native_calls), 1)
                self.assertTrue(nd._GIL_REENABLED)

        # Optional blake3 module in sys.modules is cached on fallback and invalidated when removed.
        b3_calls: list[bytes] = []
        fake_b3 = types.ModuleType("blake3")

        class _FakeB3:
            def __init__(self, data: bytes) -> None:
                b3_calls.append(data)

            def digest(self) -> bytes:
                return b"\x55" * 32

        fake_b3.blake3 = _FakeB3
        with (
            patch.object(_native, "probe", return_value=None),
            patch.dict(os.environ, {_native.SWITCH: "0"}, clear=False),
            patch.dict(sys.modules, {"blake3": fake_b3}),
        ):
            self._reset_dispatch()
            self.assertEqual(sync.merkle_root_keys([]), b"\x55" * 32)
            self.assertEqual(sync.merkle_root_keys([]), b"\x55" * 32)
            self.assertEqual(len(b3_calls), 2)
        with (
            patch.object(_native, "probe", return_value=None),
            patch.dict(os.environ, {_native.SWITCH: "0"}, clear=False),
        ):
            self.assertEqual(sync.merkle_root_keys([]), golden_empty)
            self.assertEqual(len(b3_calls), 2)

    def test_mid_fill_latch_flip_never_poisons_hash_cache(self) -> None:
        golden = sync._subtree(memoryview(b"csl.merkle.empty.v1\x00"), 0, True)
        native_digest = b"\x77" * 32
        mod = _make_native_module(blake3_fn=lambda _data: native_digest)
        real_select = nd._select

        for latch_attr in ("_SHADOW_DISABLED", "_GIL_REENABLED"):
            with self.subTest(latch=latch_attr):
                tripped = [False]

                def racing_select(mode=None, raw=None):
                    res = real_select(mode, raw)
                    if not tripped[0]:
                        tripped[0] = True
                        setattr(nd, latch_attr, True)
                        if latch_attr == "_GIL_REENABLED":
                            nd._GIL_LATCH_FN = nd._REAL_GIL
                    return res

                with (
                    patch.object(_native, "probe", return_value=mod),
                    patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False),
                    patch.object(nd, "_select", side_effect=racing_select),
                ):
                    self._reset_dispatch()
                    pid = os.getpid()
                    first = sync._hash_engine(None, True, pid)(b"csl.merkle.empty.v1\x00")
                    self.assertEqual(first, native_digest)
                    second = sync._hash_engine(None, True, pid)(b"csl.merkle.empty.v1\x00")
                    self.assertEqual(second, golden)

    def test_aba_env_flip_during_fill_never_poisons_hash_cache(self) -> None:
        msg = b"csl.merkle.empty.v1\x00"
        native_digest = b"\x77" * 32
        mod = _make_native_module(blake3_fn=lambda _data: native_digest)
        fake_b3 = types.ModuleType("blake3")
        fake_b3.blake3 = lambda _data: types.SimpleNamespace(digest=lambda: b"\x42" * 32)
        real_select = nd._select

        def _aba_select(restore: str):
            def _shim(mode=None, raw=None):
                os.environ[_native.SWITCH] = "0"
                try:
                    return real_select(mode, raw)
                finally:
                    os.environ[_native.SWITCH] = restore
            return _shim

        for start_env in ("auto", "1"):
            with (
                self.subTest(case="healthy_native", start_env=start_env),
                patch.object(_native, "probe", return_value=mod),
                patch.dict(os.environ, {_native.SWITCH: start_env}, clear=False),
                patch.object(nd, "_select", side_effect=_aba_select(start_env)),
            ):
                self._reset_dispatch()
                first = sync._blake3_hash(msg)
                second = sync._blake3_hash(msg)
                sync._HASH_CACHE = ()
                fresh = sync._blake3_hash(msg)
                self.assertEqual((first, second, fresh), (native_digest, native_digest, native_digest))

        strict_cases = (
            ("strict_absent", None, False, None, "E_NATIVE_REQUIRED"),
            ("strict_shadow_no_b3", mod, True, None, nd.E_NATIVE_SHADOW_DIVERGENCE),
            ("strict_shadow_with_b3", mod, True, fake_b3, nd.E_NATIVE_SHADOW_DIVERGENCE),
        )
        for label, probed, shadow_latch, b3_mod, expected_code in strict_cases:
            with self.subTest(case=label):
                mod_patch = patch.dict(sys.modules, {"blake3": b3_mod}) if b3_mod is not None else patch.dict(sys.modules, {})
                with (
                    patch.object(_native, "probe", return_value=probed),
                    patch.dict(os.environ, {_native.SWITCH: "1"}, clear=False),
                    patch.object(nd, "_select", side_effect=_aba_select("1")),
                    mod_patch,
                ):
                    self._reset_dispatch()
                    if shadow_latch:
                        nd._SHADOW_DISABLED = True
                    with self.assertRaises(nd.NativeDispatchError) as first_err:
                        sync._blake3_hash(msg)
                    self.assertEqual(first_err.exception.code, expected_code)
                    self.assertEqual(sync._HASH_CACHE, ())
                    with self.assertRaises(nd.NativeDispatchError) as next_err:
                        sync._blake3_hash(msg)
                    self.assertEqual(next_err.exception.code, expected_code)

        # Dispatch must not re-read os.environ via nd._raw_and_mode during fill.
        real_raw_and_mode = nd._raw_and_mode
        auto_fired = [False]

        def _flip_and_restore_auto():
            if not auto_fired[0]:
                auto_fired[0] = True
                os.environ[_native.SWITCH] = "0"
                try:
                    return real_raw_and_mode()
                finally:
                    os.environ[_native.SWITCH] = "auto"
            return real_raw_and_mode()

        with (
            self.subTest(case="raw_and_mode_auto_present"),
            patch.object(_native, "probe", return_value=mod),
            patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False),
            patch.object(nd, "_raw_and_mode", side_effect=_flip_and_restore_auto),
        ):
            self._reset_dispatch()
            first = sync._blake3_hash(msg)
            second = sync._blake3_hash(msg)
            sync._HASH_CACHE = ()
            fresh = sync._blake3_hash(msg)
            self.assertEqual(second, fresh)
            self.assertEqual((first, second, fresh), (native_digest, native_digest, native_digest))

        class _RestoringBlake3Module(types.ModuleType):
            def __getattr__(self, attr: str):
                if attr == "blake3":
                    os.environ[_native.SWITCH] = "1"
                    return lambda _data: types.SimpleNamespace(digest=lambda: b"\x42" * 32)
                raise AttributeError(attr)

        for label, probed, shadow_latch, expected_code in (
            ("raw_and_mode_strict_absent_with_b3", None, False, "E_NATIVE_REQUIRED"),
            ("raw_and_mode_strict_shadow_with_b3", mod, True, nd.E_NATIVE_SHADOW_DIVERGENCE),
        ):
            strict_fired = [False]

            def _flip_to_zero_once(fired=strict_fired):
                if not fired[0]:
                    fired[0] = True
                    os.environ[_native.SWITCH] = "0"
                return real_raw_and_mode()

            with (
                self.subTest(case=label),
                patch.object(_native, "probe", return_value=probed),
                patch.dict(os.environ, {_native.SWITCH: "1"}, clear=False),
                patch.object(nd, "_raw_and_mode", side_effect=_flip_to_zero_once),
                patch.dict(sys.modules, {"blake3": _RestoringBlake3Module("blake3")}),
            ):
                self._reset_dispatch()
                if shadow_latch:
                    nd._SHADOW_DISABLED = True
                with self.assertRaises(nd.NativeDispatchError) as first_err:
                    sync._blake3_hash(msg)
                self.assertEqual(first_err.exception.code, expected_code)
                self.assertEqual(sync._HASH_CACHE, ())
                with self.assertRaises(nd.NativeDispatchError) as next_err:
                    sync._blake3_hash(msg)
                self.assertEqual(next_err.exception.code, expected_code)

    def test_concurrent_env_flip_stress_no_spurious_native_required(self) -> None:
        golden = sync._subtree(memoryview(b"csl.merkle.empty.v1\x00"), 0, True)
        native_digest = b"\x66" * 32
        mod = _make_native_module(blake3_fn=lambda _data: native_digest)
        env_lock = threading.Lock()
        stop = threading.Event()
        errors: list[BaseException] = []
        valid = {golden, native_digest}

        def flipper(tid: int) -> None:
            modes = ("0", "1", "auto", None)
            i = tid
            while not stop.is_set():
                val = modes[i & 3]
                with env_lock:
                    if val is None:
                        os.environ.pop(_native.SWITCH, None)
                    else:
                        os.environ[_native.SWITCH] = val
                i += 1

        def hasher() -> None:
            try:
                for _ in range(5000):
                    got = sync._blake3_hash(b"csl.merkle.empty.v1\x00")
                    if got not in valid:
                        raise AssertionError(f"unexpected digest {got!r}")
            except BaseException as exc:
                errors.append(exc)

        with (
            patch.object(_native, "probe", return_value=mod),
            patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False),
        ):
            self._reset_dispatch()
            flippers = [threading.Thread(target=flipper, args=(i,)) for i in range(4)]
            hashers = [threading.Thread(target=hasher) for _ in range(12)]
            for t in flippers + hashers:
                t.start()
            for t in hashers:
                t.join(timeout=60)
                self.assertFalse(t.is_alive())
            stop.set()
            for t in flippers:
                t.join(timeout=15)
                self.assertFalse(t.is_alive())
            self.assertEqual(errors, [])
            with env_lock:
                os.environ[_native.SWITCH] = "0"
            self.assertEqual(sync._blake3_hash(b"csl.merkle.empty.v1\x00"), golden)
            with env_lock:
                os.environ[_native.SWITCH] = "1"
            self.assertEqual(sync._blake3_hash(b"csl.merkle.empty.v1\x00"), native_digest)

    def test_cold_imports_do_not_load_native_or_cryptography(self) -> None:
        script = (
            f"import json, sys\n"
            f"sys.path.insert(0, {str(CORE_DIR)!r})\n"
            "import recursion_core.mesh.hw_dsse_multisig\n"
            "import recursion_core.mesh.two_store_sync\n"
            "print(json.dumps({\n"
            "    'native': 'csl_recursion_native' in sys.modules,\n"
            "    'cryptography': 'cryptography' in sys.modules,\n"
            "}))\n"
        )
        done = subprocess.run(
            [sys.executable, "-S", "-B", "-c", script],
            capture_output=True,
            text=True,
            cwd=str(CORE_DIR),
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout.strip().splitlines()[-1]), {"native": False, "cryptography": False})

    def test_probe_for_boundary_and_mesh_no_direct_select(self) -> None:
        # Mesh crypto modules must enter admission via _probe_for / _probe_checked / impl, never _select.
        for rel in ("recursion_core/mesh/two_store_sync.py", "recursion_core/mesh/hw_dsse_multisig.py"):
            tree = ast.parse((CORE_DIR / rel).read_text(encoding="utf-8"))
            hits = [
                node.lineno
                for node in ast.walk(tree)
                if (isinstance(node, ast.Name) and node.id == "_select")
                or (isinstance(node, ast.Attribute) and node.attr == "_select")
            ]
            self.assertEqual(hits, [], rel)

        mod = _make_native_module()
        with (
            patch.object(_native, "probe", return_value=mod),
            patch.object(nd, "_raw_and_mode", side_effect=AssertionError("must not re-read env")),
        ):
            self._reset_dispatch()
            self.assertIs(nd._probe_for("auto", "auto"), mod)
            self.assertIs(nd._probe_for("1", "1"), mod)
            self.assertIsNone(nd._probe_for("0", "0"))

        with (
            patch.object(_native, "probe", return_value=None),
            patch.object(nd, "_raw_and_mode", side_effect=AssertionError("must not re-read env")),
        ):
            self._reset_dispatch()
            self.assertIsNone(nd._probe_for("1", "1"))
            self.assertIsNone(nd._probe_for("auto", "auto"))

        with (
            patch.object(_native, "probe", return_value=mod),
            patch.object(_native, "free_threaded_build", return_value=True),
            patch.object(sys, "_is_gil_enabled", return_value=True, create=True),
            patch.object(nd, "_raw_and_mode", side_effect=AssertionError("must not re-read env")),
        ):
            self._reset_dispatch()
            self.assertIsNone(nd._probe_for("auto", "auto"))
            with self.assertRaises(nd.NativeDispatchError) as err:
                nd._probe_for("1", "1")
            self.assertEqual(err.exception.code, nd.E_FT_GIL_REENABLED)

    def test_real_probe_aba_reload_and_cache_soundness(self) -> None:
        msg, golden, dig = b"csl.merkle.empty.v1\x00", sync._subtree(memoryview(b"csl.merkle.empty.v1\x00"), 0, True), b"\x88" * 32
        mod, mod2, real_select, absent = _make_native_module(blake3_fn=lambda _d: dig), _make_native_module(blake3_fn=lambda _d: b"\x99" * 32), nd._select, object()
        def _restore(prev): sys.modules.pop(_native.MODULE, None) if prev is absent else sys.modules.__setitem__(_native.MODULE, prev)
        def _once_zero(fn, restore):
            done = [False]
            def _w(*a, **kw):
                if done[0]: return fn(*a, **kw)
                done[0] = True; os.environ[_native.SWITCH] = "0"
                try: return fn(*a, **kw)
                finally: os.environ[_native.SWITCH] = restore
            return _w
        for reloaded in (False, True):
            if reloaded: importlib.reload(_native)
            for env_v in ("1", "auto"):
                with self.subTest(case="real_aba", reloaded=reloaded, env=env_v), patch.dict(sys.modules, {_native.MODULE: mod}), patch.dict(os.environ, {_native.SWITCH: env_v}, clear=False), patch.object(nd, "_select", side_effect=_once_zero(real_select, env_v)):
                    self._reset_dispatch(); self.assertEqual((sync._blake3_hash(msg), sync._blake3_hash(msg), nd._probe_checked()), (dig, dig, mod))
        class _Finder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
            def __init__(self, fail: bool = False): self.fail = fail
            def find_spec(self, fullname, path, target=None):
                if fullname != _native.MODULE: return None
                if self.fail: raise RuntimeError("finder boom")
                return importlib.machinery.ModuleSpec(fullname, self)
            def create_module(self, spec): return mod
            def exec_module(self, module): pass
        orig_entry, finder, cur_real_probe = sys.modules.get(_native.MODULE, absent), _Finder(), _native.probe
        sys.meta_path.insert(0, finder)
        try:
            for env_v in ("1", "auto"):
                with self.subTest(case="cold_wrapped", env=env_v), patch.dict(os.environ, {_native.SWITCH: env_v}, clear=False), patch.object(_native, "probe", side_effect=_once_zero(cur_real_probe, env_v)):
                    sys.modules.pop(_native.MODULE, None); self._reset_dispatch()
                    if env_v == "1":
                        with self.assertRaises(nd.NativeDispatchError) as err: sync._blake3_hash(msg)
                        self.assertEqual(err.exception.code, "E_NATIVE_REQUIRED")
                    else: self.assertEqual(sync._blake3_hash(msg), golden)
                    self.assertEqual((sync._blake3_hash(msg), sync._blake3_hash(msg)), (dig, dig))
                with self.subTest(case="tombstone_removed", env=env_v), patch.dict(os.environ, {_native.SWITCH: env_v}, clear=False):
                    sys.modules[_native.MODULE] = None; self._reset_dispatch()
                    if env_v == "1":
                        with self.assertRaises(nd.NativeDispatchError): sync._blake3_hash(msg)
                    else: self.assertEqual(sync._blake3_hash(msg), golden)
                    sys.modules.pop(_native.MODULE, None); self.assertEqual((sync._blake3_hash(msg), sync._blake3_hash(msg)), (dig, dig))
            with patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False):
                self._reset_dispatch(); sys.modules[_native.MODULE] = None
                with patch.object(_native, "probe", return_value=None): self.assertEqual(sync._blake3_hash(msg), golden)
                sys.modules.pop(_native.MODULE, None); sync._HASH_CACHE = ()
                with patch.object(_native, "probe", side_effect=_once_zero(cur_real_probe, "auto")): self.assertEqual((sync._blake3_hash(msg), sync._blake3_hash(msg)), (golden, dig))
            finder.fail = True; sys.modules.pop(_native.MODULE, None); self._reset_dispatch()
            with patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False), patch.object(_native, "probe", return_value=None): self.assertEqual((sync._blake3_hash(msg), nd._CACHE), (golden, (None,) * 4))
        finally: sys.meta_path.remove(finder); _restore(orig_entry)
        self.assertIs(sys.modules.get(_native.MODULE, absent), orig_entry)
        orig_e2 = sys.modules.get(_native.MODULE, absent)
        try:
            with patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False), patch.object(_native.importlib, "import_module", return_value=mod):
                sys.modules.pop(_native.MODULE, None); self._reset_dispatch(); fl_p = [False]
                with patch.object(_native, "probe", side_effect=lambda: mod if fl_p[0] else (fl_p.__setitem__(0, True), None)[1]): self.assertEqual((sync._blake3_hash(msg), sync._blake3_hash(msg)), (golden, dig))
        finally: _restore(orig_e2)
        for src in ("def probe(): return None", "def probe(*a, **k): return None"):
            ns = {"__name__": _native.__name__}; exec(compile(src, _native.__file__, "exec"), ns); self.assertFalse(nd._is_real_probe(ns["probe"]))
        with patch.object(_native, "__file__", None): self.assertFalse(nd._is_real_probe(_native.probe))
        rc = subprocess.run([sys.executable, "-S", "-B", "-c", f"import importlib,sys;sys.path.insert(0,{str(CORE_DIR)!r});from recursion_core import _native;c=[];_native.probe=lambda:(c.append(1),None)[1];from recursion_core.plugin_security import _native_dispatch as d;d=importlib.reload(d);assert not d._is_real_probe(_native.probe);d._select('auto','auto');assert c==[1]"], capture_output=True, text=True, cwd=str(CORE_DIR), timeout=60); self.assertEqual(rc.returncode, 0, rc.stderr)
        for label, init_m, probed_m, swap_m in (("load_miss", None, None, mod), ("swap_admit", mod, mod, mod2)):
            orig_admit, swapped = nd._admit_probed, [False]
            def _mut(m, mode=None, tgt=swap_m, fl=swapped):
                if not fl[0]: fl[0] = True; sys.modules[_native.MODULE] = tgt
                return orig_admit(m, mode)
            with self.subTest(case=label), patch.dict(sys.modules, {}), patch.object(_native, "probe", return_value=probed_m), patch.object(nd, "_admit_probed", side_effect=_mut):
                _restore(absent if init_m is None else init_m); self._reset_dispatch(); nd._select("auto", "auto"); self.assertEqual(nd._CACHE, (None,) * 4)
        no_b3 = _make_native_module(); delattr(no_b3, "blake3_hash")
        for label, loaded_m in (("missing_blake3", no_b3), ("mismatched_tag", _make_native_module(build_tag="cp000"))):
            with self.subTest(case=label), patch.dict(sys.modules, {_native.MODULE: loaded_m}), patch.dict(os.environ, {_native.SWITCH: "auto"}, clear=False), patch.object(nd, "_select", wraps=nd._select) as spy:
                self._reset_dispatch(); self.assertEqual((sync._blake3_hash(msg), sync._blake3_hash(msg), sync._blake3_hash(msg), spy.call_count), (golden, golden, golden, 1))


if __name__ == "__main__":
    unittest.main()
