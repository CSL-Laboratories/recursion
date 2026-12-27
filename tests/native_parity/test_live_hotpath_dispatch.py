"""Live hot paths and wheel-independent admission contracts for W3.2a."""

import array, itertools, json, os, subprocess, sys, threading, tomllib, unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CORE = REPO / "core"
if str(CORE) not in sys.path: sys.path.insert(0, str(CORE))

from concurrent.futures import ThreadPoolExecutor
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock, patch

import recursion_core
from recursion_core import _native
from recursion_core.plugin_host import shm_ring as wire
from recursion_core.plugin_security import _native_dispatch as dispatch, canonical, parse, signing
from recursion_core.plugin_security.errors import Refused

RFC, V0 = "rfc8785/v1", "csl-cj/v0"
SIZE = wire.DATA_OFF + wire.MIN_DATA_LEN
KEY, SIG = signing._KAT_KEY, signing._KAT_SIG


def switches(mode, shadow="0"):
    return patch.dict(os.environ, RECURSION_NATIVE=mode, RECURSION_NATIVE_SHADOW=shadow)


def assert_retired_push_refused(case, ring):
    for _ in range(2): ring.advance_cons_epoch()
    ring.retire(ring.prod_epoch)
    head_before = ring.head
    with case.assertRaises(wire.ShmRingError) as caught: ring.push(wire.KIND_CONTROL, b"stale")
    case.assertEqual((caught.exception.code, ring.head), ("E_RING_STALE_EPOCH", head_before))


def extension(**overrides):
    tag = _native.build_tag()
    mod = ModuleType(_native.MODULE)
    mod.BUILD_TAG, mod.NATIVE_VERSION = tag, f"csl-native/0.1.0-beta.1/{tag}"
    mod.is_fork_poisoned = lambda: False
    mod.crc32c_masked = Mock(side_effect=dispatch._crc)
    mod.jcs_canonicalize = Mock(side_effect=dispatch._canonicalize)
    mod.jcs_parse_strict = Mock(side_effect=dispatch._parse)
    mod.ed25519_verify_strict = Mock(side_effect=lambda k, m, s: (k, s, m) == (KEY, SIG, b""))
    mod.mldsa65_verify = Mock(return_value=False)
    vars(mod).update(overrides)
    return mod


def python_backend():
    # Pure callables have no _python_check wrapper attribute.
    check = Mock(spec=(), side_effect=lambda k, s, m: (k, s, m) == (KEY, SIG, b""))
    return check, (object, object), Mock(spec=(), return_value=False), "48.test"


class ContractError(ValueError):
    def __init__(self, reason):
        self.code = reason
        super().__init__(reason)


class DispatchContracts(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.multiple(dispatch, _GIL_REENABLED=False, _SHADOW_DISABLED=False,
                                         _LAST_SHADOW_DIVERGENCE=None, _DIAGNOSTICS={}, _CACHE=(None,) * 4))
        self.enterContext(patch.multiple(signing, _resolved=None, _chosen=signing.AUTO, _VERIFY_CACHE={}))
        self.enterContext(patch.dict(sys.modules, {_native.MODULE: None}))
        self.enterContext(switches("auto"))

    def refused(self, reason, fn, *args, **kwargs):
        with self.assertRaises(dispatch.NativeDispatchError) as caught: fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, reason)
        return caught.exception

    def test_mode_matrix(self):
        for mode, shadow, present in itertools.product(("0", "auto", "1"), ("0", "1"), (False, True)):
            mod = extension() if present else None
            with (self.subTest(mode=mode, shadow=shadow, present=present), switches(mode, shadow),
                  patch.object(_native, "probe", return_value=mod) as probe):
                if mode == "1" and not present:
                    self.refused(dispatch.E_NATIVE_UNAVAILABLE, dispatch.resolve)
                    self.refused("E_NATIVE_REQUIRED", dispatch.impl, "crc32c_masked")
                    self.assertFalse(dispatch.native_available())
                    probe.assert_called_once()
                    continue
                enabled = mode != "0" and present
                expected = dispatch.MODE_NATIVE_STRICT if mode == "1" else dispatch.MODE_NATIVE_ACCEL
                self.assertEqual(dispatch.resolve(), expected if enabled else dispatch.MODE_PY)
                self.assertEqual(dispatch.native_available(), enabled)
                report = json.loads(json.dumps(dispatch.dispatch_report()))
                self.assertEqual((report["switch"], report["native_available"]), (mode, enabled))
                self.assertEqual(dispatch.impl("crc32c_masked")(b"x"), dispatch._crc(b"x"))
                if present: self.assertEqual(mod.crc32c_masked.call_count, int(enabled))
                self.assertEqual(probe.call_count, int(mode != "0"))

    def test_shadow_crc_legacy_mock(self):
        with switches("1", "1"), patch.dict(os.environ, RECURSION_REQUIRE_NATIVE="1"), patch.object(_native, "probe") as probe:
            probe.return_value.crc32c_masked.return_value = 99
            self.assertEqual(wire.crc32c_masked(b"x"), 99)
            probe.return_value.crc32c_masked.assert_called_once_with(b"x")
            self.assertNotIn("NATIVE_VERSION", vars(probe.return_value))
            self.assertTrue({"NATIVE_VERSION", "BUILD_TAG", "is_fork_poisoned"}.isdisjoint(probe.return_value._mock_children))

    def test_version_skew_guard(self):
        """AT-W32A-02."""
        root = tomllib.loads((REPO / "pyproject.toml").read_text("utf-8"))["project"]["version"]
        cargo = tomllib.loads((REPO / "native/Cargo.toml").read_text("ascii"))["workspace"]["package"]["version"]
        self.assertEqual(dispatch.EXPECTED_ROOT_VERSION, root)
        self.assertIsNotNone(dispatch._semver_key(root))
        self.assertEqual(dispatch._semver_key(root), dispatch._semver_key(cargo))
        with patch.object(recursion_core, "__version__", "0+unknown"):
            self.assertFalse(dispatch._version_skew(extension()))
        with patch.object(recursion_core, "__version__", "0.1.0"):
            self.assertTrue(dispatch._version_skew(extension()))
        tag = _native.build_tag()
        for mod in (extension(NATIVE_VERSION=f"csl-native/0.2.0/{tag}"), extension(BUILD_TAG="other"),
                    extension(NATIVE_VERSION="bad"), extension(NATIVE_VERSION=f"csl-native/v1/{tag}"),
                    extension(NATIVE_VERSION="csl-native/0.1.0b1/other"), ModuleType(_native.MODULE),
                    SimpleNamespace(NATIVE_VERSION=None, BUILD_TAG=tag)):
            with (self.subTest(version=getattr(mod, "NATIVE_VERSION", None)),
                  patch.object(_native, "probe", return_value=mod), patch.object(dispatch, "_DIAGNOSTICS", {})):
                self.assertEqual(dispatch.resolve(), dispatch.MODE_PY)
                self.assertEqual(dispatch.impl("crc32c_masked")(b""), 0xA282EAD8)
                self.assertIn(dispatch.E_NATIVE_VERSION_SKEW, dispatch.dispatch_report()["diagnostics"])
                with switches("1"):
                    self.refused(dispatch.E_NATIVE_VERSION_SKEW, dispatch.resolve)
                    self.refused(dispatch.E_NATIVE_VERSION_SKEW, canonical, {})
        with patch.dict(sys.modules, {_native.MODULE: extension(BUILD_TAG="cp000")}), switches("1"):
            self.refused(dispatch.E_NATIVE_VERSION_SKEW, dispatch.resolve)

    def test_shadow_divergence_disables_native(self):
        """AT-W32A-01. Compare independent successful verdicts as well as different failures."""
        cases = (("jcs_canonicalize", (1,), b"2"), ("ed25519_verify_strict", (KEY, b"", SIG), False),
                 ("crc32c_masked", (b"body",), -1), ("jcs_verify_and_hash", (b"1",), (b"1", bytes(32))))
        for name, args, wrong in cases:
            fn = Mock(return_value=wrong)
            mod = extension(**{name: fn}, blake3_hash=Mock(side_effect=ValueError("unavailable")))
            if name == "jcs_verify_and_hash": del mod.blake3_hash
            with (self.subTest(operation=name), switches("auto", "1"), patch.object(_native, "probe", return_value=mod),
                  patch.object(dispatch, "_SHADOW_DISABLED", False), patch.object(signing, "_resolved", None),
                  patch.object(signing, "_load_cryptography", return_value=python_backend())):
                impl = dispatch.impl(name)
                exc = self.refused(dispatch.E_NATIVE_SHADOW_DIVERGENCE, impl, *args)
                self.assertEqual(set(exc.payload), {"name", "input_digest_blake3_hex16", "py_code", "native_code"})
                self.assertEqual(exc.payload["name"], name)
                if name == "crc32c_masked":
                    self.assertEqual(exc.payload["input_digest_blake3_hex16"], dispatch._blake3_256(args[0])[:8].hex())
                self.assertRegex(exc.payload["input_digest_blake3_hex16"], "^[a-f0-9]{16}$")
                self.assertIsNone(exc.payload["py_code"])
                self.assertIsNone(exc.payload["native_code"])
                self.assertFalse(dispatch.native_available())
                self.assertTrue(dispatch.dispatch_report()["shadow_disabled"])
                self.assertEqual(dispatch.dispatch_report()["last_shadow_divergence"], exc.payload)
                self.assertEqual(dispatch.resolve(), dispatch.MODE_PY)
                self.assertIs(dispatch.impl("crc32c_masked"), dispatch._crc)
                with switches("1", "1"): self.refused(dispatch.E_NATIVE_SHADOW_DIVERGENCE, impl, *args)
                fn.assert_called_once()
        with switches("auto", "1"), patch.object(_native, "probe", return_value=extension(jcs_parse_strict=lambda b: 0)):
            exc = self.refused(dispatch.E_NATIVE_SHADOW_DIVERGENCE, dispatch.impl("jcs_parse_strict"), b"[")
            self.assertEqual(exc.payload["py_code"], "E_JCS_SYNTAX")

    def test_gil_reenable_tripwire(self):
        """AT-W32A-03. A cache hit must still notice a transition."""
        with (patch.object(_native, "free_threaded_build", return_value=True),
              patch.object(sys, "_is_gil_enabled", return_value=False, create=True) as gil,
              patch.object(_native, "probe", return_value=extension()) as probe):
            self.assertEqual(dispatch.resolve(), dispatch.MODE_NATIVE_ACCEL)
            gil.return_value = True
            with self.assertLogs(dispatch.__name__, level="ERROR") as logs:
                self.refused(dispatch.E_FT_GIL_REENABLED, dispatch.resolve)
                gil.return_value = False
                self.refused(dispatch.E_FT_GIL_REENABLED, dispatch.resolve)
                with switches("1"): self.refused(dispatch.E_FT_GIL_REENABLED, dispatch.impl, "jcs_canonicalize")
            self.assertEqual((len(logs.records), dispatch.native_available()), (1, False))
            probe.assert_called_once()
        with (patch.object(_native, "probe", return_value=extension()),
              patch.object(sys, "_is_gil_enabled", side_effect=[False, True], create=True) as probe_gil):
            self.assertEqual(parse(b'{"a":1}'), {"a": 1})
            probe_gil.assert_not_called()
        if _native.free_threaded_build():
            self.assertFalse(sys._is_gil_enabled())
            script = """
import sys
sys.path.insert(0, sys.argv[1])
from recursion_core.plugin_security import _native_dispatch as d
assert sys._is_gil_enabled()
try: d.resolve()
except d.NativeDispatchError as e: assert e.code == d.E_FT_GIL_REENABLED
else: raise AssertionError("GIL enabled")
assert d.dispatch_report()["gil_reenabled"] and not d.native_available()
"""
            subprocess.run([sys.executable, "-X", "gil=1", "-B", "-c", script, str(CORE)],
                           capture_output=True, check=True, timeout=30)

    def test_fork_poisoned_handle_refused(self):
        """AT-W32A-10. Re-probe on a child PID and on a poisoned cached handle."""
        poisoned = Mock(return_value=False)
        mod = extension(is_fork_poisoned=poisoned)
        with patch.object(_native, "probe", return_value=mod) as probe, patch.object(os, "getpid", return_value=41) as pid:
            self.assertTrue(dispatch.native_available())
            self.assertTrue(dispatch.native_available())
            self.assertEqual(probe.call_count, 1)
            pid.return_value = 42
            self.assertTrue(dispatch.native_available())
            self.assertEqual(probe.call_count, 2)
            poisoned.return_value = True
            self.assertEqual(dispatch.resolve(), dispatch.MODE_PY)
            self.assertEqual(probe.call_count, 3)
            self.assertTrue(dispatch.dispatch_report()["fork_poisoned"])
            self.assertEqual(wire.crc32c_masked(b"x"), dispatch._crc(b"x"))
            mod.crc32c_masked.assert_not_called()
            with switches("1"):
                self.refused("E_NATIVE_FORK_POISONED", dispatch.resolve)
                self.refused("E_NATIVE_FORK_POISONED", dispatch.impl, "spsc_ring")

    def test_cold_import(self):
        script = """
import sys
sys.path.insert(0, sys.argv[1])
import recursion_core.plugin_security.canonical, recursion_core.plugin_security.signing, recursion_core.plugin_security._native_dispatch
assert not {"cryptography", "csl_recursion_native"}.intersection(sys.modules)
"""
        subprocess.run([sys.executable, "-X", "utf8", "-B", "-c", script, str(CORE)], check=True, timeout=30)

    def test_canonical_live_routes_and_refusals(self):
        for obj, key in ((sys.modules[canonical.__module__], "check_value"), (json, "dumps"), (json, "loads")):
            # Constant native answers let the wrapper observe only the Python path.
            mod = extension(jcs_canonicalize=Mock(return_value=b"0"), jcs_parse_strict=Mock(return_value=0))
            with (self.subTest(wrapper=key), patch.object(obj, key, wraps=getattr(obj, key)) as wrapped,
                  patch.object(_native, "probe", return_value=mod)):
                with switches("auto", "0"):
                    self.assertEqual(parse(canonical(0)), 0)
                    wrapped.assert_called()
                    mod.jcs_canonicalize.assert_not_called()
                    mod.jcs_parse_strict.assert_not_called()
                wrapped.reset_mock()
                with switches("auto", "1"):
                    self.assertEqual(parse(canonical(0)), 0)
                    wrapped.assert_called()
                    mod.jcs_canonicalize.assert_called_once_with(0, profile=V0)
                    mod.jcs_parse_strict.assert_called_once_with(b"0", profile=V0)
                with switches("1", "0"), patch.object(_native, "probe", return_value=None):
                    self.refused("E_NATIVE_REQUIRED", canonical, 0)
                    self.refused("E_NATIVE_REQUIRED", parse, b"0")
        mod = extension()
        with patch.object(_native, "probe", return_value=mod), switches("auto", "1"):
            self.assertEqual(canonical({"b": 1, "a": 0}), b'{"a":0,"b":1}')
            self.assertEqual(parse(b'{"a":true}'), {"a": True})
            mod.jcs_canonicalize.assert_called_once_with({"b": 1, "a": 0}, profile=V0)
            mod.jcs_parse_strict.assert_called_once_with(b'{"a":true}', profile=V0)
            for fn, arg, reason in ((parse, b'{"x":0,"x":1}', "duplicate key"), (parse, b" 0", "not in canonical form"),
                                    (canonical, {1: ""}, "key"), (canonical, 2 ** 53, "integer out of range"),
                                    (canonical, 0.5, "float"), (canonical, "\u00e9", "non-ASCII text")):
                with self.assertRaises(Refused) as caught: fn(arg)
                self.assertEqual((caught.exception.code, caught.exception.detail), ("noncanonical_value", reason))
            mod.jcs_canonicalize = Mock(return_value=b"wrong")
            with patch.object(json, "dumps", wraps=json.dumps), patch.object(dispatch, "_SHADOW_DISABLED", False):
                self.refused(dispatch.E_NATIVE_SHADOW_DIVERGENCE, canonical, 1)
            self.refused(dispatch.E_NATIVE_SHADOW_DIVERGENCE, canonical, 1)
        with switches("0"):
            self.assertEqual(canonical(1.25, profile=RFC), b"1.25")
            self.assertEqual(parse(b' {"b":1} ', profile=RFC), {"b": 1})

    def assert_native_self_tests(self, mod):
        self.assertEqual((mod.ed25519_verify_strict.call_count, mod.mldsa65_verify.call_count), (2, 1))
        for fn in (mod.ed25519_verify_strict, mod.mldsa65_verify): fn.reset_mock()

    def test_native_signing_self_tests_and_shadow_resolution(self):
        mod, resolve = extension(), signing._resolve
        with patch.object(_native, "probe", return_value=mod), patch.object(signing, "_load_cryptography", return_value=python_backend()):
            with patch.object(mod, "ed25519_verify_strict", return_value=False):
                failed = signing._build(signing.AUTO)
                self.assertEqual((failed.refusal, failed.verify), (signing.SELF_TEST_FAILED, None))
            # Call the real resolver once, failing immediately if a shadow callback tries to reacquire its lock.
            with switches("1", "1"), patch.object(signing, "_resolve", side_effect=AssertionError("recursive resolution")):
                self.assertIsNotNone(resolve().verify)
                self.assert_native_self_tests(mod)

    def test_signing_native_verdict_is_final(self):
        mod, loaded = extension(), python_backend()
        with patch.object(_native, "probe", return_value=mod), patch.object(signing, "_load_cryptography", return_value=loaded):
            report = signing.backend_report()
            self.assertTrue(report["ed25519_verify"].startswith("cryptography 48.test (+native csl_recursion_native "))
            self.assertEqual((report["signing"], report["mldsa65_verify"]), ("cryptography", "cryptography"))
            self.assert_native_self_tests(mod)
            loaded[0].reset_mock()
            self.assertTrue(signing.verify(KEY.hex(), SIG.hex(), b""))
            mod.ed25519_verify_strict.configure_mock(side_effect=None, return_value=False)
            self.assertFalse(signing.verify(KEY.hex(), SIG.hex(), b""))
            mod.ed25519_verify_strict.side_effect = ContractError("E_SIG_SMALL_ORDER")
            self.assertFalse(signing.verify(KEY.hex(), SIG.hex(), b""))
            self.assertFalse(signing.verify(signing._FORGERY_KEY.hex(), signing._FORGERY_SIG.hex(), b""))
            self.assertEqual(mod.ed25519_verify_strict.call_count, 3)
            loaded[0].assert_not_called()
            self.assertFalse(signing.mldsa65_verifier()(bytes(1952), bytes(3309), b"message"))
            mod.mldsa65_verify.assert_called_once_with(bytes(1952), b"message", bytes(3309))
            with switches("auto", "1"):
                mod.ed25519_verify_strict.side_effect = None
                self.refused(dispatch.E_NATIVE_SHADOW_DIVERGENCE, signing.verify, KEY.hex(), SIG.hex(), b"")

    def test_large_messages_keep_the_python_contract_in_auto(self):
        mod, loaded = extension(), python_backend()
        with patch.object(_native, "probe", return_value=mod), patch.object(signing, "_load_cryptography", return_value=loaded):
            self.assertTrue(signing.backend_available())
            self.assert_native_self_tests(mod)
            message = bytes(wire.MAX_FRAME_BYTES + 65)
            self.assertFalse(signing.verify(KEY.hex(), SIG.hex(), message))
            loaded[0].assert_called_with(KEY, SIG, message)
            mod.ed25519_verify_strict.assert_not_called()

    def test_d43_missing_or_failed_backend(self):
        mod = extension()
        with patch.object(_native, "probe", return_value=mod) as probe:
            with patch.object(signing, "_load_cryptography", return_value=None):
                self.assertEqual(signing._build(signing.AUTO).refusal, signing.UNAVAILABLE)
                probe.assert_not_called()
                with switches("1", "1"):
                    self.assertFalse(signing.backend_available())
                    with self.assertRaises(Refused) as caught: signing.verify(KEY.hex(), SIG.hex(), b"")
                    self.assertEqual(caught.exception.code, signing.UNAVAILABLE)
                    with self.assertRaises(Refused): signing.signing_backend()
                    with self.assertRaises(Refused): signing.mldsa65_verifier()
                    probe.assert_not_called()
                    self.assertTrue(dispatch.impl("ed25519_verify_strict")(KEY, b"", SIG))
            with patch.object(signing, "_load_cryptography", return_value=python_backend()):
                with patch.object(signing, "_self_test", return_value=False):
                    self.assertEqual(signing._build(signing.AUTO).refusal, signing.SELF_TEST_FAILED)
                with patch.object(signing, "_mldsa65_self_test", return_value=False):
                    self.assertEqual(signing._build(signing.AUTO).mldsa65_refusal, signing.SELF_TEST_FAILED)
                mod.mldsa65_verify.assert_not_called()

    def test_ring_tamper_and_oversize(self):
        """AT-W32A-09."""
        from recursion_core.plugin_host import _ring_host_bridge as bridge

        for code in ("E_RING_FRAME_CRC", "E_RING_FRAME_OVERSIZE"):
            host = SimpleNamespace(plugin_id="test.plugin")
            buf = bytearray(SIZE)
            lease = SimpleNamespace(live=True, epoch=1, revoke=Mock())
            with self.subTest(code=code):
                endpoint = bridge.attach(host, buf=buf, lease_provider=lambda *a, **kw: lease)
                try:
                    self.assertIsNotNone(endpoint.ring)
                    with self.assertRaises(bridge.RingHostBridgeError) as caught:
                        if code == "E_RING_FRAME_CRC":
                            endpoint.push(wire.KIND_CONTROL, b"frame")
                            buf[wire.DATA_OFF + 24] ^= 1
                            endpoint.pop()
                        else:
                            endpoint.push(wire.KIND_CONTROL, bytes(wire.MAX_FRAME_BYTES + 1))
                    self.assertEqual(caught.exception.code, code)
                    self.assertEqual(endpoint.state, "FENCED")
                    lease.revoke.assert_called_once()
                    self.assertEqual(int.from_bytes(buf[128:136], "little"), 0)
                    with self.assertRaises(bridge.RingHostBridgeError): endpoint.pop()
                finally:
                    endpoint.detach()

    def test_push_many_and_pop_many(self):
        ring = wire.ShmRing.create(bytearray(SIZE))
        self.addCleanup(ring.close)
        frames = [(2, b"a"), (1, b"b"), (2, b"c")]
        self.assertEqual(ring.push_many(iter(frames)), [0, 1, 2])
        self.assertEqual(ring.pop_many(0), [])
        self.assertEqual(ring.pop_many(2), [wire.RingRecord(b"a", 0, 1, 2), wire.RingRecord(b"b", 1, 1, 1)])
        self.assertEqual(ring.pop_many(), [wire.RingRecord(b"c", 2, 1, 2)])
        self.assertEqual(ring.pop_many(), [])
        block = bytes(wire.MAX_FRAME_BYTES - 32)
        fresh = wire.ShmRing.create(bytearray(SIZE))
        self.addCleanup(fresh.close)
        items = iter([(1, block)] * 5 + [(2, b"after")])
        self.assertEqual(fresh.push_many(items), [0, 1, 2, 3])
        self.assertEqual(next(items), (2, b"after"))
        self.assertEqual([item.seq for item in fresh.pop_many()], list(range(4)))

    def test_native_lease_release_and_seal_drift(self):
        class Lease(bytearray):
            seq, epoch, kind = 7, 1, 2
            released = False

            def release(self):
                self.clear()  # No exported memoryview can survive release.
                self.released = True

        def pop_lease(seal_checker=None):
            # Like the binding, check the private read before issuing a pin.
            try:
                wire._check_seals(seal_checker)
            except BaseException:
                ring._words[26] = wire.STATE_DEAD
                raise
            return Lease(b"x")

        native = Mock()
        native.pop_lease.side_effect = pop_lease
        mod = extension(NativeSpscRing=SimpleNamespace(attach=lambda *a: native))
        with patch.object(_native, "probe", return_value=mod):
            ring = wire.ShmRing.create(bytearray(SIZE))
            self.addCleanup(ring.close)
            with patch.object(ring, "_lock", None), patch.object(ring, "_fast", True):
                pins = [ring.pop_lease() for _ in range(100)]
                self.assertEqual((pins[0].seq, pins[0].epoch, pins[0].kind), (7, 1, 2))
                self.assertIsInstance(pins[0], wire.RingLease)
                self.assertIsInstance(pins[0], wire._NativeRingLease)
                self.assertTrue(pins[0].data.readonly)
                with pins[0].data[:] as exported:
                    with self.assertRaises(BufferError): pins[0].release()
                    self.assertEqual(bytes(exported), b"x")
                    self.assertEqual(bytes(pins[0].data), b"x")
                    self.assertTrue(pins[0].data.readonly)
                    self.assertEqual(ring.pins_released, 0)
                with ThreadPoolExecutor(max_workers=8) as pool:
                    list(pool.map(lambda pin: pin.release(), pins * 2))
            self.assertEqual((ring.pins_issued, ring.pins_released), (100, 100))
            ring.seal_checker = Mock(side_effect=[True, True])
            with ring.pop_lease() as pin:
                raw_lease = pin._native
                self.assertEqual(bytes(pin.data), b"x")
            native.pop_lease.assert_called_with(ring.seal_checker)
            self.assertEqual(ring.seal_checker.call_count, 2)
            self.assertTrue(raw_lease.released)
            self.assertIsNone(pin._native)
            self.assertEqual((pin.seq, pin.epoch, pin.kind), (7, 1, 2))

            ring.seal_checker = Mock(side_effect=[True, False])
            with self.assertRaisesRegex(wire.ShmRingError, "E_RING_SEAL_DRIFT"):
                ring.pop_lease(commit_tuple=(1, 1))
            native.pop_lease.assert_called_with(ring.seal_checker)
            self.assertEqual(ring.seal_checker.call_count, 2)
            self.assertEqual((ring.run_state, ring.tail, ring.cons_seq), (wire.STATE_DEAD, 0, 0))
            self.assertIsNone(ring._read_commit)
            self.assertEqual((ring.pins_issued, ring.pins_released), (101, 101))

    def test_post_read_checker_errors_preserved(self):
        def try_pop(seal_checker=None):
            try:
                wire._check_seals(seal_checker)
            except BaseException:
                ring._words[26] = wire.STATE_DEAD
                raise
            return 0, 1, 2, b"ok"

        native = Mock()
        native.try_pop.side_effect = try_pop
        mod = extension(NativeSpscRing=SimpleNamespace(attach=lambda *a: native))
        for backend in (None, mod):
            for failure in (KeyboardInterrupt(), ContractError("checker")):
                with self.subTest(native=backend is mod, error=type(failure)), patch.object(_native, "probe", return_value=backend):
                    ring = wire.ShmRing.create(bytearray(SIZE))
                    self.addCleanup(ring.close)
                    ring.push(2, b"ok")
                    ring.seal_checker = Mock(side_effect=[True, failure])
                    with self.assertRaises(type(failure)) as caught: ring.pop()
                    if backend is mod: native.try_pop.assert_called_with(ring.seal_checker)
                    self.assertIs(caught.exception, failure)
                    self.assertEqual(ring.seal_checker.call_count, 2)
                    self.assertEqual((ring.run_state, ring.tail, ring.cons_seq), (wire.STATE_DEAD, 0, 0))

    def test_native_lease_construction_cleanup(self):
        native = Mock()
        mod = extension(NativeSpscRing=SimpleNamespace(attach=lambda *a: native))
        with patch.object(_native, "probe", return_value=mod):
            ring = wire.ShmRing.create(bytearray(SIZE))
        self.addCleanup(ring.close)
        for fast in (False, True):
            for cleanup in (None, BufferError()):
                item = native.pop_lease.return_value = Mock()
                item.release.side_effect = cleanup
                failure = KeyboardInterrupt()
                with (self.subTest(fast=fast, cleanup=cleanup), patch.object(ring, "_fast", fast),
                      patch.object(wire, "memoryview", side_effect=failure, create=True)):
                    with self.assertRaises(KeyboardInterrupt) as caught: ring.pop_lease()
                    self.assertIs(caught.exception, failure)
                    item.release.assert_called_once_with()
                    if cleanup is not None:
                        self.assertEqual(failure.__notes__, ["Native lease cleanup failed: BufferError"])
                    self.assertEqual((ring.pins_issued, ring.pins_released), (0, 0))

        # A failed wrapper can retain its argument in the traceback. Drop the export before unpinning.
        class Pin(bytearray):
            seq, epoch, kind = 7, 1, 2

        item = native.pop_lease.return_value = Pin(b"x")
        item.release = Mock(side_effect=item.clear)
        with patch.object(wire, "RingLease", side_effect=RuntimeError("wrapper")):
            with self.assertRaisesRegex(RuntimeError, "wrapper"): ring.pop_lease()
        item.release.assert_called_once_with()
        self.assertEqual(item, b"")
        self.assertEqual((ring.pins_issued, ring.pins_released), (0, 0))

    def test_native_ring_fork_error_translation(self):
        native = Mock()
        native.try_push.side_effect = native.try_pop.side_effect = ContractError("E_NATIVE_FORK_POISONED")
        mod = extension(NativeSpscRing=SimpleNamespace(attach=lambda *a: native))
        with patch.object(_native, "probe", return_value=mod):
            ring = wire.ShmRing.create(bytearray(SIZE))
            self.addCleanup(ring.close)
            with self.assertRaisesRegex(wire.ShmRingError, "E_NATIVE_FORK_POISONED"): ring.push(1, b"")
            with self.assertRaisesRegex(wire.ShmRingError, "E_NATIVE_FORK_POISONED"): ring.pop()

    def test_ring_codecs(self):
        raw = b"csl" * 4000
        mod = extension(lz4_compress_bounded=Mock(side_effect=dispatch._compress),
                        lz4_decompress_bounded=Mock(side_effect=dispatch._decompress))
        with patch.object(_native, "probe", return_value=mod):
            for mode in ("0", "auto", "1"):
                with switches(mode, "1"):
                    block = wire.lz4_compress_bounded(raw, max_out=len(raw))
                    self.assertEqual(wire.lz4_decompress_bounded(block, expected_len=len(raw)), raw)
            self.assertEqual(mod.lz4_compress_bounded.call_count, 2)
            self.assertEqual(mod.lz4_decompress_bounded.call_count, 2)
            mod.MAX_FRAME_BYTES = 1
            with self.assertRaisesRegex(wire.ShmRingError, "E_LZ4_BOUND"): wire.lz4_compress_bounded(raw)
        with patch.object(wire, "_nd", None):
            block = wire.lz4_compress_bounded(raw)
            self.assertEqual(wire.lz4_decompress_bounded(block, expected_len=len(raw)), raw)
            self.assertEqual(wire.crc32c_masked(raw), dispatch._crc(raw))

    def test_fused_python_oracle(self):
        self.assertEqual(dispatch._blake3_256(b"").hex(),
                         "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        self.assertEqual(dispatch._blake3_256(b"abc").hex(),
                         "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
        # Official incremental test input crosses the first tree boundary.
        self.assertEqual(dispatch._blake3_256(bytes(i % 251 for i in range(1025))).hex(),
                         "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444")
        with switches("0"), patch.dict(sys.modules, {"blake3": None}):
            fused = dispatch.impl("jcs_verify_and_hash")
            want = b'{"a":1,"z":"\x7f"}'
            self.assertEqual(fused(b' { "z":"\\u007f", "a":1.0 } '), (want, dispatch._blake3_256(want)))
            self.assertEqual(fused(memoryview(want), V0), fused(want, profile=V0))
            self.refused("E_JCS_NONCANONICAL", fused, b" 0", profile=V0)
            self.refused("E_JCS_DUP_KEY", fused, b'{"a":1,"a":2}')

    def test_immutable_input_source_contract(self):
        src = (REPO / "native/crates/csl-recursion-native/src/py_crypto.rs").read_text("ascii")
        guard = src.split("impl<'py> InputRef", 1)[1].split("#[pyfunction]", 1)[0]
        self.assertIn("cast_exact::<PyBytes>()", guard)
        self.assertIn("Self::Borrowed(bytes.clone())", guard)
        self.assertIn("bounded_input(obj, cap, code).map(Self::Owned)", guard)
        self.assertNotIn("unsafe", guard)
        self.assertNotIn("to_vec", guard)

    def test_v0_size_parity_and_shadow_snapshot(self):
        value, raw = "a" * 262143, b'"' + b"a" * 262143 + b'"'
        mod = extension()
        for mode, shadow in (("0", "0"), ("1", "1")):
            with (self.subTest(mode=mode), switches(mode, shadow),
                  patch.object(_native, "probe", return_value=mod)):
                self.assertEqual(canonical(value), raw)
                self.assertEqual(parse(raw), value)
                with self.assertRaises(Refused) as caught: canonical(value, profile=RFC)
                self.assertEqual((caught.exception.code, caught.exception.detail), ("noncanonical_value", "E_JCS_SIZE"))
                self.assertFalse(dispatch._SHADOW_DISABLED)
                self.assertIsNone(dispatch._LAST_SHADOW_DIVERGENCE)
        mod.jcs_canonicalize.assert_any_call(value, profile=V0)
        mod.jcs_parse_strict.assert_called_once_with(raw, profile=V0)
        def mutating_parse(data, profile=RFC):
            out = dispatch._parse(data, profile=profile)
            buf[0] = ord("1")
            return out
        for buf in (bytearray(b"0"), array.array("B", b"0")):
            mod = extension(jcs_parse_strict=mutating_parse)
            with (self.subTest(buffer=type(buf)), switches("auto", "1"), patch.object(_native, "probe", return_value=mod),
                  patch.object(dispatch, "_SHADOW_DISABLED", False)):
                self.assertEqual(dispatch.impl("jcs_parse_strict")(buf), 0)
                self.assertFalse(dispatch._SHADOW_DISABLED)

    def test_pure_push_refuses_retired_producer_epoch(self):
        with switches("0"):
            ring = wire.ShmRing.create(bytearray(SIZE))
            self.addCleanup(ring.close)
            assert_retired_push_refused(self, ring)

    def test_native_push_refuses_retired_producer_epoch(self):
        for fast in (False, True):
            with self.subTest(fast=fast):
                buf = bytearray(SIZE)
                with switches("0"):
                    producer = wire.ShmRing.create(buf, role="producer")
                self.addCleanup(producer.close)
                native = Mock()
                native.retire.side_effect = producer.retire  # Publish retirement to the same buffer.
                mod = extension(NativeSpscRing=SimpleNamespace(attach=lambda *a: native))
                with switches("1"), patch.object(_native, "probe", return_value=mod):
                    ring = wire.ShmRing.attach(buf, role="both")
                    self.addCleanup(ring.close)
                    self.assertIs(ring._native, native)
                    ring._fast = fast
                    assert_retired_push_refused(self, ring)
                    native.try_push.assert_not_called()

    def test_fast_consumer_cannot_push(self):
        native = Mock()
        mod = extension(NativeSpscRing=SimpleNamespace(attach=lambda *a: native))
        with switches("1"), patch.object(_native, "probe", return_value=mod):
            ring = wire.ShmRing.create(bytearray(SIZE), role="consumer")
            self.addCleanup(ring.close)
            ring._fast = True
            with self.assertRaisesRegex(wire.ShmRingError, "E_RING_FRAME_CORRUPT"): ring.push(wire.KIND_CONTROL, b"wrong role")
            native.try_push.assert_not_called()

    def test_ring_close_calls_native_close_and_snapshot_avoids_typeerror(self):
        native = Mock()
        native.try_push.side_effect = ContractError("E_RING_FRAME_CORRUPT")
        native.try_pop.side_effect = ContractError("E_RING_FRAME_CORRUPT")
        mod = extension(NativeSpscRing=SimpleNamespace(attach=lambda *a: native))
        with patch.object(_native, "probe", return_value=mod):
            ring = wire.ShmRing.create(bytearray(SIZE))
            ring.close()
            native.close.assert_called_once_with()
            with self.assertRaisesRegex(wire.ShmRingError, "E_RING_FRAME_CORRUPT"): ring.push(wire.KIND_CONTROL, b"x")
            with self.assertRaisesRegex(wire.ShmRingError, "E_RING_FRAME_CORRUPT"): ring.pop()


@unittest.skipUnless(dispatch.native_available() or os.environ.get("RECURSION_REQUIRE_NATIVE") == "1",
                     "admitted native wheel required")
class LiveWheel(unittest.TestCase):
    def setUp(self):
        self.enterContext(switches("1"))
        self.native = _native.probe()
        self.assertIsNotNone(self.native)
        self.assertEqual(dispatch.resolve(), dispatch.MODE_NATIVE_STRICT)

    def test_live_push_refuses_retired_producer_epoch(self):
        ring = wire.ShmRing.create(bytearray(SIZE))
        self.addCleanup(ring.close)
        self.assertEqual(ring.mode, wire.ExecutionMode.NATIVE)
        self.assertIs(ring._fast, True)
        assert_retired_push_refused(self, ring)

    def test_zero_copy_pybytes_vs_mutable_toctou(self):
        """AT-W32A-13. Each result must be a complete snapshot, including during resize."""
        ext = self.native
        if _native.free_threaded_build(): self.assertFalse(sys._is_gil_enabled())
        raw = b"x" * 8192
        for use_view in (True, False):
            buf = bytearray(raw)
            data = memoryview(buf) if use_view else buf
            variants = {bytes([c]) + raw[1:] + suffix for c in (120, 121) for suffix in (b"", b"z")}
            hashes = {ext.blake3_hash(v) for v in variants}
            checksums = {dispatch._crc(v) for v in variants}
            blocks = {ext.lz4_compress_bounded(v, max_out=16384) for v in variants}
            started, stop = threading.Event(), threading.Event()

            def mutate():
                while not stop.is_set():
                    data[0] ^= 1
                    if len(buf) == len(raw):
                        try: buf.append(122)
                        except BufferError: pass
                    if len(buf) > len(raw):
                        try: buf.pop()
                        except BufferError: pass
                    started.set()

            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(mutate)
                try:
                    self.assertTrue(started.wait(10))
                    for _ in range(100):
                        self.assertIn(ext.blake3_hash(data), hashes)
                        self.assertIn(ext.crc32c_masked(data), checksums)
                        self.assertIn(ext.lz4_compress_bounded(data, max_out=16384), blocks)
                finally:
                    stop.set()
                    future.result(timeout=10)
                    if use_view: data.release()
            buf.clear()
        card = b'{"body":"' + b"x" * 4190 + b'"}'
        expected = card, dispatch._blake3_256(card)
        for source in (card, bytearray(card), memoryview(card)):
            self.assertEqual(ext.jcs_verify_and_hash(source, V0), expected)
            self.assertEqual(ext.jcs_verify_and_hash(data=source, profile=RFC), expected)
        with (switches("1", "1"), patch.object(dispatch, "_SHADOW_DISABLED", False), patch.object(dispatch, "_CACHE", (None,) * 4),
              patch.object(dispatch, "_DIAGNOSTICS", {}), patch.object(dispatch, "_LAST_SHADOW_DIVERGENCE", None),
              patch.object(ext, "jcs_verify_and_hash", return_value=(card, bytes(32)))):
            with self.assertRaisesRegex(dispatch.NativeDispatchError, dispatch.E_NATIVE_SHADOW_DIVERGENCE):
                dispatch.impl("jcs_verify_and_hash")(card)

    def test_live_jcs_roundtrip_and_fallback(self):
        ext = self.native
        fixtures = [b'{"a":[],"b":[true,false,null,0,-42,{"a":1}]}', b' [1.0,-0,1.5e2] ', b'{"z":0,"a":1}',
                    b'"\\u007F"', b'{"\\u0001":0,"\\n":1}', b'{"\\n":0,"\\u0001":1}', b'"\\u000a"',
                    b'{"a\\"":0,"a\\\\":1}', b'{"a\\\\":0,"a\\"":1}', b'"\\/"', b'"\x7f"', b'1.5',
                    '{"\ue000":1,"\U00010000":2}'.encode(), b'["' + b'x' * 20000 + b'"]']
        for raw in fixtures:
            with self.subTest(size=len(raw), prefix=raw[:30]):
                canon, digest = ext.jcs_verify_and_hash(raw)
                self.assertEqual(canon, dispatch._canonicalize(dispatch._parse(raw)))
                self.assertEqual(digest, dispatch._blake3_256(canon))
                self.assertEqual(ext.jcs_canonicalize(ext.jcs_parse_strict(raw)), canon)
        for raw, profile, reason in ((b'{"x":0,"x":1}', RFC, "DUP_KEY"), (b"01", RFC, "SYNTAX"),
                                     (b'{"z":1,"a":0}', V0, "NONCANONICAL"), (b"0", None, "PROFILE"),
                                     (b'"\xff"', RFC, "SYNTAX"), (b"0", "bad", "PROFILE"),
                                     (b"[" * 65 + b"1" + b"]" * 65, RFC, "DEPTH"),
                                     (b"[" * 65 + b"1e999" + b"]" * 65, RFC, "NONFINITE"),
                                     (b'{"x":1,"x":1e999}', RFC, "NONFINITE"),
                                     (b"0" * 262145, RFC, "SIZE"), (b"9007199254740992", RFC, "INT_RANGE")):
            with self.assertRaisesRegex(ext.NativeContractError, "E_JCS_" + reason):
                ext.jcs_verify_and_hash(raw, profile=profile)

    def test_live_batch_and_gil(self):
        ring = wire.ShmRing.create(bytearray(SIZE))
        self.addCleanup(ring.close)
        self.assertEqual(ring.mode, wire.ExecutionMode.NATIVE)
        self.assertEqual(ring.push_many((2, bytes([i])) for i in range(70)), list(range(70)))
        self.assertEqual([v.seq for v in ring.pop_many()], list(range(64)))
        self.assertEqual([v.seq for v in ring.pop_many()], list(range(64, 70)))
        if _native.free_threaded_build(): self.assertFalse(sys._is_gil_enabled())


if __name__ == "__main__":
    unittest.main()
