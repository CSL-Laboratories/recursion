"""Ed25519 verification behind one seam, the backend chosen by ``crypto.verifier_backend`` (D43).

Verification only here; the one signing capability this module hands out (``signing_backend``) is
``cryptography``'s, never a hand-rolled one. Keys and signatures travel as lowercase hex.

Nothing imports ``cryptography`` until the first ``backend_available``, ``unavailable_reason``,
``backend_report``, ``verify``, ``signing_backend`` or ``mldsa65_verifier`` call: importing this module,
``recursion_core.plugin_security``, the daemon's plugin host or any command costs no ``cryptography``
import (cold-import check: ``tests/test_lazy_backend.py``). The first call resolves the backend once,
runs the known-answer self-test through this same seam, and keeps the result for the life of the
process. Resolution also runs one negative ML-DSA-65 check, so every submodule the Ed25519 and
ML-DSA-65 verify paths load is loaded at resolution, never later inside a plugin load window.

Backends:

* ``auto`` (the default) and ``cryptography``: pyca ``cryptography``. Missing, every verification
  refuses (``signature_backend_unavailable``), exactly as before D43. ``auto`` never falls back to
  the pure verifier: a fallback would be a silent change of what verified.
* ``stdlib_ed25519_verify_only``: ``_ed25519_strict`` (pure Python, verify only). Refused
  (``verifier_backend_not_gated``) while ``_ed25519_strict.GATED`` is False or while that module is
  not in the build. Signing is refused (``signing_refused_verify_only_backend``) whether or not
  ``cryptography`` is importable.

Both backends see the same strict pre-checks (``_strict_ok``): S < L, and A and R canonical and not of
small order. pyca ``cryptography`` 48.0.1 alone accepts the identity key with R the identity and S 0
for every message; the pre-checks refuse it on every backend, so the verdicts agree.
"""

from __future__ import annotations

import hashlib
import os
import re
import sys
import threading
from dataclasses import dataclass

from .errors import Refused

__all__ = ["AUTO", "BACKENDS", "CRYPTOGRAPHY", "STDLIB", "backend_available", "backend_report", "configure",
           "key_id", "mldsa65_verifier", "parse_public_key", "signing_backend", "unavailable_reason", "verify"]

AUTO, CRYPTOGRAPHY, STDLIB = "auto", "cryptography", "stdlib_ed25519_verify_only"
BACKENDS = (AUTO, CRYPTOGRAPHY, STDLIB)
# Typed refusals.
UNAVAILABLE = "signature_backend_unavailable"
NOT_GATED = "verifier_backend_not_gated"
SELF_TEST_FAILED = "verifier_self_test_failed"
UNKNOWN = "verifier_backend_unknown"
ALREADY_RESOLVED = "verifier_backend_already_resolved"
SIGNING_UNAVAILABLE = "signing_backend_unavailable"
SIGNING_VERIFY_ONLY = "signing_refused_verify_only_backend"
PQC_UNAVAILABLE = "pqc_backend_unavailable"
PQC_VERIFY_ONLY = "pqc_refused_verify_only_backend"

_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_MASK255 = (1 << 255) - 1
_Y8 = 0x7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7
# The y of every point of order 1, 2, 4 or 8. Any encoding whose y is here is of small order.
_SMALL_ORDER_Y = frozenset({0, 1, _P - 1, _Y8, _P - _Y8})
# RFC 8032 section 7.1, test 1.
_KAT_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
_KAT_SIG = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
_FORGERY_KEY = (1).to_bytes(32, "little")
_FORGERY_SIG = (1).to_bytes(32, "little") + bytes(32)
# ML-DSA-65 sizes (FIPS 204): an all-zero key and signature must never verify.
_MLDSA65_KEY_BYTES, _MLDSA65_SIG_BYTES = 1952, 3309


@dataclass(frozen=True)
class _Resolved:
    name: str
    verify: object            # callable(raw_key, raw_sig, message) -> bool, or None
    refusal: str | None       # the typed refusal when verify is None
    detail: str
    signing: tuple | None     # (Ed25519PrivateKey, serialization) or None
    signing_refusal: str | None
    mldsa65: object           # callable(raw_key, raw_sig, message) -> bool, or None
    mldsa65_refusal: str | None
    version: str | None


_lock = threading.Lock()
if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_lock._at_fork_reinit)
_building = threading.local()
_chosen = AUTO
_resolved: _Resolved | None = None
_KEY_ID_CACHE: dict[str, str] = {}
_VERIFY_CACHE: dict[tuple[object, bytes, bytes, bytes], bool] = {}
_CACHE_MAX = 64
_VERIFY_CACHE_MAX_MSG = 65536


def configure(name: object) -> None:
    """Choose the backend before its first use. A name that resolves to the backend already in force is a
    no-op (``auto`` and ``cryptography`` are one backend today, section 3.2 of the D43 spec; revisit when
    a backend joins ``auto``). Any other name after resolution refuses, as a running process never changes
    what verified."""
    global _chosen
    if type(name) is not str or name not in BACKENDS:
        raise Refused(UNKNOWN)
    with _lock:
        if _resolved is not None and (_resolved.name == STDLIB) != (name == STDLIB):
            raise Refused(ALREADY_RESOLVED)
        if _resolved is None:
            _chosen = name


def _load_cryptography():
    """pyca ``cryptography``, imported here and nowhere else in the product; None when it cannot be imported."""
    try:
        from cryptography import __version__ as version
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    except ImportError:
        return None
    try:  # FIPS 204 ML-DSA from cryptography 48; absent in 43 to 47, reported, never required here
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    except ImportError:
        MLDSA65PublicKey = None

    def check(raw_key, raw_sig, message):
        try:
            Ed25519PublicKey.from_public_bytes(raw_key).verify(raw_sig, message)
        except (InvalidSignature, ValueError):
            return False
        except ImportError:  # cryptography made unimportable after resolution: refused, typed
            raise Refused(UNAVAILABLE) from None
        return True

    def check_mldsa65(raw_key, raw_sig, message):
        try:  # no FIPS 204 context string: the envelope's domain separator is inside the message
            MLDSA65PublicKey.from_public_bytes(raw_key).verify(raw_sig, message)
        except (InvalidSignature, ValueError):
            return False
        except ImportError:  # pyca imports on every ML-DSA call; made unimportable later, it is refused, typed
            raise Refused(PQC_UNAVAILABLE) from None
        return True

    return check, (Ed25519PrivateKey, serialization), check_mldsa65 if MLDSA65PublicKey is not None else None, version


def _strict_ok(raw_key: bytes, raw_sig: bytes) -> bool:
    if int.from_bytes(raw_sig[32:], "little") >= _L:
        return False
    for encoded in (raw_key, raw_sig[:32]):
        y = int.from_bytes(encoded, "little") & _MASK255
        if y >= _P or y in _SMALL_ORDER_Y:
            return False
    return True


def _self_test(check, reraise=()) -> bool:
    try:
        return (_strict_ok(_KAT_KEY, _KAT_SIG) and check(_KAT_KEY, _KAT_SIG, b"") is True
                and check(_KAT_KEY, _KAT_SIG, b"x") is False and not _strict_ok(_FORGERY_KEY, _FORGERY_SIG))
    except reraise: raise
    except Exception:  # a backend that raises on the known answer has failed it
        return False


def _mldsa65_self_test(check_mldsa65, reraise=()) -> bool:
    """A negative known answer: zero bytes never verify. It also loads, now, the submodules pyca imports
    on its first ML-DSA-65 use. No private key is made or held."""
    try:
        return check_mldsa65(bytes(_MLDSA65_KEY_BYTES), bytes(_MLDSA65_SIG_BYTES), b"") is False
    except reraise: raise
    except Exception:
        return False


def _run_native_self_test(oracle, fn, test_fn, err_type):
    # Shadow comparisons must use the tested Python backend without re-entering _resolve's lock.
    _building.oracle = oracle
    try: return test_fn(fn, (err_type,))
    finally: _building.oracle = None


def _raise_mldsa_refusal(refusal: str | None) -> None:
    if refusal == "E_NATIVE_UNAVAILABLE":
        from . import _native_dispatch as nd
        raise nd.NativeDispatchError(nd.E_NATIVE_UNAVAILABLE, "mldsa65_verify")
    raise Refused(refusal)


def _oracle(ml):
    """The tested Python backend, never the accelerated wrapper, for shadow verification."""
    if (pending := getattr(_building, "oracle", None)) is not None:
        if (fn := pending[1 if ml else 0]) is None: raise Refused(PQC_UNAVAILABLE if ml else UNAVAILABLE)
        return fn
    found = _resolve()
    check = found.mldsa65 if ml else found.verify
    if check is None:
        if ml: _raise_mldsa_refusal(found.mldsa65_refusal)
        raise Refused(found.refusal or UNAVAILABLE)
    return getattr(check, "_python_check", check)


def _native_verifier(nd, operation, fallback):
    def verify_native(raw_key, raw_sig, message):
        if operation == "ed25519_verify_strict" and not _strict_ok(raw_key, raw_sig): return False
        raw, mode = nd._raw_and_mode()
        if mode == "0" or (mode != "1" and getattr(sys, "_is_gil_enabled", None) is not nd._REAL_GIL):
            return fallback(raw_key, raw_sig, message)
        # The public pyca backend also accepts messages larger than the native input cap.
        if mode == "auto" and len(message) > nd._FRAME + 64: return fallback(raw_key, raw_sig, message)
        fn = nd._native_or_none(operation, mode, raw)
        if fn is None: return fallback(raw_key, raw_sig, message)
        try: return fn(raw_key, message, raw_sig)
        except nd.NativeDispatchError: raise
        except Exception as exc:
            if str(getattr(exc, "code", "")).startswith("E_SIG_"): return False
            raise
    verify_native._python_check = fallback
    return verify_native


def _build(name: str) -> _Resolved:
    if name == STDLIB:  # a verify-only install: cryptography is not imported, even where it is installed
        try:
            from . import _ed25519_strict as pure
        except ImportError:  # the seam ships before the module (PR-1): a typed refusal, never an untyped error
            return _Resolved(name, None, NOT_GATED, "the pure verifier is not in this build",
                             None, SIGNING_VERIFY_ONLY, None, PQC_VERIFY_ONLY, None)
        if not pure.GATED:
            return _Resolved(name, None, NOT_GATED, "the pure verifier has not passed its Wycheproof gate",
                             None, SIGNING_VERIFY_ONLY, None, PQC_VERIFY_ONLY, None)
        if not _self_test(pure.verify):
            return _Resolved(name, None, SELF_TEST_FAILED, "the pure verifier failed its known-answer test",
                             None, SIGNING_VERIFY_ONLY, None, PQC_VERIFY_ONLY, None)
        return _Resolved(name, pure.verify, None, "stdlib strict Ed25519, verify only", None, SIGNING_VERIFY_ONLY,
                         None, PQC_VERIFY_ONLY, None)
    loaded = _load_cryptography()
    if loaded is None:
        return _Resolved(name, None, UNAVAILABLE, "cryptography missing", None, SIGNING_UNAVAILABLE,
                         None, PQC_UNAVAILABLE, None)
    check, signing, mldsa65, version = loaded
    if not _self_test(check):
        return _Resolved(name, None, SELF_TEST_FAILED, f"cryptography {version} failed the known-answer test",
                         None, SELF_TEST_FAILED, None, SELF_TEST_FAILED, version)
    reason = PQC_UNAVAILABLE if mldsa65 is None else None
    if mldsa65 is not None and not _mldsa65_self_test(mldsa65):
        mldsa65, reason = None, SELF_TEST_FAILED
    detail = f"cryptography {version}"
    from . import _native_dispatch as nd
    sel = nd.MODE_PY if getattr(sys, "_is_gil_enabled", None) is not nd._REAL_GIL and nd.dispatch_mode() != "1" else nd.active_mode()
    if sel in (nd.MODE_NATIVE_ACCEL, nd.MODE_NATIVE_STRICT):
        module = nd._probe_checked()
        oracle = check, mldsa65
        if nd._has_static(module, "ed25519_verify_strict"):
            native_check = _native_verifier(nd, "ed25519_verify_strict", check)
            if not _run_native_self_test(oracle, native_check, _self_test, nd.NativeDispatchError):
                return _Resolved(name, None, SELF_TEST_FAILED, "native csl_recursion_native failed the known-answer test",
                                 None, SELF_TEST_FAILED, None, SELF_TEST_FAILED, version)
            check = native_check
            native_ver = module.NATIVE_VERSION if nd._has_static(module, "NATIVE_VERSION") else ""
            detail = f"cryptography {version} (+native csl_recursion_native {native_ver})"
        elif sel == nd.MODE_NATIVE_STRICT and nd._is_lockstep_module(module):
            raise nd.NativeDispatchError(nd.E_NATIVE_UNAVAILABLE, "ed25519_verify_strict")
        if mldsa65 is not None:
            if nd._has_static(module, "mldsa65_verify"):
                native_mldsa = _native_verifier(nd, "mldsa65_verify", mldsa65)
                if _run_native_self_test(oracle, native_mldsa, _mldsa65_self_test, nd.NativeDispatchError): mldsa65 = native_mldsa
                else: mldsa65, reason = None, SELF_TEST_FAILED
            elif sel == nd.MODE_NATIVE_STRICT and nd._is_lockstep_module(module):
                mldsa65, reason = None, nd.E_NATIVE_UNAVAILABLE
    return _Resolved(name, check, None, detail, signing, None, mldsa65, reason, version)


def _resolve() -> _Resolved:
    global _resolved
    found = _resolved
    if found is None:
        with _lock:
            if _resolved is None:
                _resolved = _build(_chosen)
            found = _resolved
    return found


def backend_available() -> bool:
    """Whether Ed25519 verification is available under the chosen backend (resolves it on first call)."""
    if (pending := getattr(_building, "oracle", None)) is not None: return pending[0] is not None
    return _resolve().verify is not None


def unavailable_reason() -> str | None:
    """The typed refusal when verification is refused for a reason other than a missing cryptography, else None."""
    found = _resolve()
    return found.refusal if found.verify is None and found.refusal != UNAVAILABLE else None


def backend_report() -> dict:
    """What the chosen backend can do, for a doctor row or a log line: plain JSON, no key bytes."""
    found = _resolve()
    return {"setting": found.name,
            "ed25519_verify": found.detail if found.verify is not None else f"unavailable: {found.refusal}",
            "signing": "cryptography" if found.signing is not None else f"refused: {found.signing_refusal}",
            "mldsa65_verify": ("cryptography" if found.mldsa65 is not None
                               else f"unavailable: {found.mldsa65_refusal}"
                               + (" (needs cryptography>=48)" if found.mldsa65_refusal == PQC_UNAVAILABLE else ""))}


def signing_backend() -> tuple:
    """``(Ed25519PrivateKey, serialization)`` from pyca ``cryptography``, or a typed refusal."""
    found = _resolve()
    if found.signing is None:
        raise Refused(found.signing_refusal)
    return found.signing


def mldsa65_verifier():
    """``callable(raw_key, raw_sig, message) -> bool`` over cryptography's ML-DSA-65 (FIPS 204), or a typed
    refusal: never a quiet fallback to Ed25519 alone."""
    if (pending := getattr(_building, "oracle", None)) is not None:
        if pending[1] is None: raise Refused(PQC_UNAVAILABLE)
        return pending[1]
    found = _resolve()
    if found.mldsa65 is None:
        _raise_mldsa_refusal(found.mldsa65_refusal)
    return found.mldsa65


def parse_public_key(hex_key: object) -> bytes:
    """Return the 32 raw key bytes, or refuse a malformed key."""
    if type(hex_key) is not str or not _HEX64.fullmatch(hex_key):
        raise Refused("malformed_public_key")
    return bytes.fromhex(hex_key)


def key_id(hex_key: str) -> str:
    """Stable identifier of a public key: ``ed25519:`` plus the first 32 hex of its SHA-256."""
    if type(hex_key) is str:
        cached = _KEY_ID_CACHE.get(hex_key)
        if cached is not None:
            return cached
    kid = "ed25519:" + hashlib.sha256(parse_public_key(hex_key)).hexdigest()[:32]
    with _lock:
        if hex_key not in _KEY_ID_CACHE and len(_KEY_ID_CACHE) >= _CACHE_MAX:
            _KEY_ID_CACHE.pop(next(iter(_KEY_ID_CACHE)))
        _KEY_ID_CACHE[hex_key] = kid
    return kid


def verify(hex_key: str, hex_signature: object, message: bytes) -> bool:
    """True only for a well-formed, strict signature that verifies; False for every bad signature.

    A missing or refused backend refuses instead of answering, because "unknown" must not read as
    either valid or merely unsigned. A message that is not bytes raises ``TypeError``, as pyca does,
    on every backend: never a verdict on a non-message. So does a subclass, whose own ``__bytes__``
    could hand the verifier other bytes than the ones it holds.
    """
    raw_key = parse_public_key(hex_key)
    kind = type(message)
    if not (kind is bytes or kind is bytearray or kind is memoryview):
        raise TypeError("message must be bytes")
    if type(hex_signature) is not str or not _HEX128.fullmatch(hex_signature):
        return False
    found = _resolve()
    if found.verify is None:
        raise Refused(found.refusal)
    raw_sig = bytes.fromhex(hex_signature)
    if not _strict_ok(raw_key, raw_sig):
        return False
    msg_bytes = bytes(message)
    cacheable = not hasattr(found.verify, "_python_check") and len(msg_bytes) <= _VERIFY_CACHE_MAX_MSG and (
        found.name == STDLIB or sys.modules.get("cryptography") is not None
    )
    if cacheable:
        cache_key = (found.verify, raw_key, raw_sig, msg_bytes)
        if _VERIFY_CACHE.get(cache_key) is True:
            return True
    ok = found.verify(raw_key, raw_sig, msg_bytes) is True  # a backend's truthy non-answer is not a yes
    if ok and cacheable:
        with _lock:
            if cache_key not in _VERIFY_CACHE and len(_VERIFY_CACHE) >= _CACHE_MAX:
                _VERIFY_CACHE.pop(next(iter(_VERIFY_CACHE)))
            _VERIFY_CACHE[cache_key] = True
    return ok
