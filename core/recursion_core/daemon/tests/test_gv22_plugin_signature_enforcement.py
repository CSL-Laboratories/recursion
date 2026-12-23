"""Stage-2 GV-22 Track 1 (P1-2): cross-OS Ed25519 signature execution enforcement tests."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.daemon import Daemon, Registry, _crossos_plugins as xplug
from recursion_core.daemon import _win32_qos, control_adapter, launcher
from recursion_core.daemon._local_endpoint import is_native_win32
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.daemon.plugins import PluginHost
from recursion_core.daemon.tests import plugin_fixture as fx
from recursion_core.daemon.tests.test_gv13a_win32_and_plugins_rex import (
    _SIGNED_PLUGIN_SRC, _write_protected_file, _write_signed_config,
)
from recursion_core.events import db as events_db
from recursion_core.gui.client import o7_command
from recursion_core.hostos.persistence import persistence_for
from recursion_core.plugin_security import (
    CoreHealth, Grant, PluginLoader, Refused, ReservedEffects, TrustStore, canonical, signing,
)
from recursion_core.plugin_security import _signature_policy as sigpol
from recursion_core.plugin_security import manifest as manifest_module
from recursion_core.plugin_security.signing import key_id
from recursion_core.plugin_security.install import InstallRefused
from recursion_core.plugin_security.tests import test_plugin_cli_install as cli
from recursion_core.plugin_security.tests.support import FakeGilProbe, Key

_LINUX = sys.platform.startswith("linux")
_TOOL = "plugin_demo_signed_double"
_READ = "operator.positions.inspect"


def _active(host) -> list:
    loader = getattr(host, "loader", None)
    return list(loader.active_plugins()) if loader is not None else []


def _plugin_rows(listed: dict) -> list[dict]:
    return [r for r in listed["routes"] if str(r.get("id", "")).startswith("plugin:")]


def _marker_src(marker: Path) -> str:
    return f"with open({str(marker)!r}, 'w', encoding='ascii') as _f:\n    _f.write('ran')\n" + _SIGNED_PLUGIN_SRC


def _signed_v1(key: Key, src: bytes, plugin_id: str = "demo.unit") -> tuple[bytes, str, str]:
    digest = hashlib.sha256(src).hexdigest()
    raw = canonical({
        "schema": "csl-plugin-manifest/1", "plugin_id": plugin_id, "version": "1.0.0",
        "runtime": "python-sandboxed/1", "interface": "csl-plugin-api/1",
        "artifact_sha256": digest, "dependency_lock_sha256": None, "install_scripts": [],
        "developer_key": key.public, "permissions": ["read", "tool"],
        "network_destinations": [], "credential_refs": [], "files": {"plugin.py": digest},
    })
    return raw, key.sign(raw), digest


def _flip_hex(sig_hex: str) -> str:
    return ("00" if sig_hex.startswith("ff") else "ff") + sig_hex[2:]


def _tamper_sig(cfg: dict[str, Path]) -> None:
    sig_hex = cfg["sig_path"].read_text(encoding="ascii").strip()
    _write_protected_file(cfg["pkg_dir"], "manifest.sig", (_flip_hex(sig_hex) + "\n").encode("ascii"))


def _write_install_json(cfg: dict[str, Path], payload: dict) -> None:
    _write_protected_file(cfg["plugins_root"], "install.json", json.dumps(payload, sort_keys=True).encode("utf-8"))


class SignaturePolicyUnitTests(unittest.TestCase):
    """Cross-OS unit proofs for _signature_policy and PluginLoader.signature_policy."""

    def test_policy_validation_fails_closed_on_unknown_or_non_str(self) -> None:
        for ok in (sigpol.CLASSIFY_ONLY, sigpol.ALLOW_MISSING, sigpol.REQUIRE_SIGNED):
            self.assertEqual(sigpol.validate_signature_policy(ok), ok)
        for bad in ("", "strict", "allow", None, 123, True, False):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    sigpol.validate_signature_policy(bad)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    PluginLoader(TrustStore({}), {}, ReservedEffects(), CoreHealth(), FakeGilProbe(),
                                 signature_policy=bad)  # type: ignore[arg-type]

    def test_decode_signature_bytes_strict_contract(self) -> None:
        self.assertIsNone(sigpol.decode_signature_bytes(None))
        hex_sig = "ab" * 64
        self.assertEqual(sigpol.decode_signature_bytes(hex_sig.encode("ascii")), hex_sig)
        self.assertEqual(sigpol.decode_signature_bytes((hex_sig + "\n").encode("ascii")), hex_sig)
        self.assertEqual(sigpol.decode_signature_bytes((hex_sig + "\r\n").encode("ascii")), hex_sig)
        # Only one trailing LF/CRLF is stripped; extra whitespace or newlines stay for verifier rejection.
        self.assertEqual(sigpol.decode_signature_bytes((hex_sig + "\n\n").encode("ascii")), hex_sig + "\n")
        self.assertEqual(sigpol.decode_signature_bytes((" " + hex_sig + "\n").encode("ascii")), " " + hex_sig)
        self.assertEqual(sigpol.decode_signature_bytes((hex_sig + "\r").encode("ascii")), hex_sig + "\r")
        for bad in (b"", b"\n", b"\r\n", b"   ", b"\t \n", b"\xff\xfe\n", b"ab\x80cd\n", "not-bytes"):
            with self.subTest(bad=bad):
                with self.assertRaises(Refused) as err:
                    sigpol.decode_signature_bytes(bad, label="pkg")  # type: ignore[arg-type]
                self.assertEqual(err.exception.code, "signature_invalid")
                self.assertTrue(err.exception.detail.startswith("pkg: "))

    def test_enforce_signature_policy_matrix(self) -> None:
        reasons = ("signature_invalid", "signer_not_on_trusted_list", "signer_key_revoked", "signer_key_id_collision")
        for present in (False, True):
            for reason in (*reasons, "signature_valid_trusted_key"):
                sigpol.enforce_signature_policy(policy=sigpol.CLASSIFY_ONLY, signature_present=present,
                                                trust_state="unsigned", reason=reason)
        with self.assertRaises(Refused) as miss:
            sigpol.enforce_signature_policy(policy=sigpol.REQUIRE_SIGNED, signature_present=False,
                                            trust_state="unsigned", reason="signature_invalid", label="p")
        self.assertEqual((miss.exception.code, miss.exception.detail), ("signature_missing", "p: manifest.sig is required"))
        for reason in (*reasons, "unknown_reason"):
            with self.assertRaises(Refused) as err:
                sigpol.enforce_signature_policy(policy=sigpol.REQUIRE_SIGNED, signature_present=True,
                                                trust_state="unsigned", reason=reason)
            self.assertEqual((err.exception.code, err.exception.detail), ("signature_invalid", reason))
        sigpol.enforce_signature_policy(policy=sigpol.REQUIRE_SIGNED, signature_present=True,
                                        trust_state="signed", reason="signature_valid_trusted_key")
        for reason in ("signature_invalid", "signer_not_on_trusted_list"):
            sigpol.enforce_signature_policy(policy=sigpol.ALLOW_MISSING, signature_present=False,
                                            trust_state="unsigned", reason=reason)
        for present, check_reasons in ((False, ("signer_key_revoked", "signer_key_id_collision")), (True, reasons)):
            for reason in check_reasons:
                with self.assertRaises(Refused) as err:
                    sigpol.enforce_signature_policy(policy=sigpol.ALLOW_MISSING, signature_present=present,
                                                    trust_state="unsigned", reason=reason)
                self.assertEqual((err.exception.code, err.exception.detail), ("signature_invalid", reason))

    def test_doctor_preserves_multi_finding_report_under_require_signed(self) -> None:
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        key = Key()
        raw, _sig, _digest = _signed_v1(key, b"X = 1\n")
        loader = PluginLoader(TrustStore({"dev": key.public}), {}, ReservedEffects(), CoreHealth(),
                              FakeGilProbe([False]), signature_policy=sigpol.REQUIRE_SIGNED)
        codes = [f["code"] for f in loader.doctor(raw, None, b"X = 1\n")]
        for expected in ("manifest_ok", "signature_invalid", "no_dependency_lock", "effective_permissions"):
            self.assertIn(expected, codes)
        self.assertNotIn("signature_missing", codes)

    def test_revocation_after_cached_verification_prevents_activation(self) -> None:
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        tmp = Path(tempfile.mkdtemp(prefix="gv22-cache-rev-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for via_loader in (True, False):
            for policy in (sigpol.REQUIRE_SIGNED, sigpol.ALLOW_MISSING):
                with self.subTest(via_loader=via_loader, policy=policy):
                    marker = tmp / f"ran_{int(via_loader)}_{policy}.marker"
                    src = _marker_src(marker).encode("utf-8")
                    key = Key()
                    raw, sig, digest = _signed_v1(key, src)
                    dev_kid = key_id(key.public)
                    trust = TrustStore({"dev": key.public})
                    loader = PluginLoader(
                        trust, {"demo.unit": Grant("demo.unit", digest, dev_kid, ("read", "tool"))},
                        ReservedEffects(), CoreHealth(), FakeGilProbe([False]), signature_policy=policy,
                    )
                    self.assertEqual(loader.verify_signed_manifest(raw, sig)[1], "signed")
                    with self.assertRaises(Refused) as rev_err:
                        (loader.revoke_key if via_loader else trust.revoke)(dev_kid)
                    self.assertEqual(rev_err.exception.code, "revocation_not_durable")
                    with self.assertRaises(Refused) as err:
                        loader.load(raw, sig, src)
                    self.assertEqual((err.exception.code, err.exception.detail),
                                     ("signature_invalid", "signer_key_revoked"))
                    self.assertFalse(marker.exists())
                    self.assertEqual(loader.active_plugins(), ())

    def test_signature_refusal_preserves_gil_gate_and_cause_chain(self) -> None:
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        tmp = Path(tempfile.mkdtemp(prefix="gv22-gil-cause-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        marker = tmp / "gil_ran.marker"
        src = _marker_src(marker).encode("utf-8")
        key = Key()
        raw, sig, _digest = _signed_v1(key, src)
        health = CoreHealth()
        loader = PluginLoader(TrustStore({"dev": key.public}), {}, ReservedEffects(), health,
                              FakeGilProbe([True]), signature_policy=sigpol.REQUIRE_SIGNED)
        with self.assertRaises(Refused) as err:
            loader.load(raw, _flip_hex(sig), src)
        self.assertEqual(err.exception.code, "core_poisoned_gil_enabled")
        self.assertIsInstance(err.exception.__cause__, Refused)
        self.assertEqual(err.exception.__cause__.code, "signature_invalid")
        self.assertTrue(str(health.poisoned or "").startswith("gil_enabled_after_load:"))
        self.assertFalse(marker.exists())
        self.assertEqual(loader.active_plugins(), ())

    def test_revoked_and_collision_without_signature_refused_under_allow_missing(self) -> None:
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        tmp = Path(tempfile.mkdtemp(prefix="gv22-allow-miss-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        trusted, other = Key(), Key()
        trusted_kid = key_id(trusted.public)
        m1 = tmp / "rev_nosig.marker"
        src1 = _marker_src(m1).encode("utf-8")
        raw1, _sig1, digest1 = _signed_v1(trusted, src1, plugin_id="demo.rev")
        loader1 = PluginLoader(
            TrustStore({"dev": trusted.public}, revoked_key_ids=frozenset({trusted_kid})),
            {"demo.rev": Grant("demo.rev", digest1, None, ("read",), True, developer_key_id=trusted_kid)},
            ReservedEffects(), CoreHealth(), FakeGilProbe([False]), signature_policy=sigpol.ALLOW_MISSING,
        )
        with self.assertRaises(Refused) as err1:
            loader1.load(raw1, None, src1)
        self.assertEqual((err1.exception.code, err1.exception.detail), ("signature_invalid", "signer_key_revoked"))
        self.assertFalse(m1.exists())
        m2 = tmp / "col_nosig.marker"
        src2 = _marker_src(m2).encode("utf-8")
        raw2, _sig2, digest2 = _signed_v1(other, src2, plugin_id="demo.col")
        real_kid = manifest_module.key_id
        loader2 = PluginLoader(
            TrustStore({"dev": trusted.public}),
            {"demo.col": Grant("demo.col", digest2, None, ("read",), developer_key_id=key_id(other.public))},
            ReservedEffects(), CoreHealth(), FakeGilProbe([False]), signature_policy=sigpol.ALLOW_MISSING,
        )
        with mock.patch.object(manifest_module, "key_id",
                               side_effect=lambda hk: trusted_kid if hk == other.public else real_kid(hk)):
            with self.assertRaises(Refused) as err2:
                loader2.load(raw2, None, src2)
        self.assertEqual((err2.exception.code, err2.exception.detail), ("signature_invalid", "signer_key_id_collision"))
        self.assertFalse(m2.exists())

    def test_poisoned_loader_never_reports_previous_candidate_findings(self) -> None:  # P2-04
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        key = Key()
        raw_a, sig_a, _ = _signed_v1(key, b"A = 1\n", plugin_id="aaa.first")
        raw_b, sig_b, _ = _signed_v1(key, b"B = 1\n", plugin_id="bbb.second")
        loader = PluginLoader(TrustStore({"dev": key.public}), {}, ReservedEffects(), CoreHealth(),
                              FakeGilProbe([True]), signature_policy=sigpol.REQUIRE_SIGNED)
        self.assertRaises(Refused, loader.load, raw_a, _flip_hex(sig_a), b"A = 1\n")
        self.assertIn("manifest_ok", [f["code"] for f in loader.last_findings])
        with self.assertRaises(Refused) as err:
            loader.load(raw_b, sig_b, b"B = 1\n")
        self.assertEqual((err.exception.code, loader.last_findings), ("core_poisoned_restart_required", ()))

    def test_refuse_invalid_signature_runs_health_and_gil_gates(self) -> None:  # P2-05
        def make(states):
            health = CoreHealth()
            return health, PluginLoader(TrustStore({}), {}, ReservedEffects(), health, FakeGilProbe(states))
        health, loader = make([False])
        loader.last_findings = ({"code": "manifest_ok", "detail": "stale"},)
        with self.assertRaises(Refused) as err:
            loader.refuse_invalid_signature("signature_invalid", "signature is empty")
        self.assertEqual((err.exception.code, err.exception.detail), ("signature_invalid", "signature is empty"))
        self.assertEqual((loader.last_findings, health.poisoned), ((), None))
        health, loader = make([True])
        with self.assertRaises(Refused) as err:
            loader.refuse_invalid_signature("signature_invalid", "signature is not ASCII")
        self.assertEqual((err.exception.code, err.exception.detail), ("core_poisoned_gil_enabled", "refused_load"))
        self.assertEqual((err.exception.__cause__.code, err.exception.__cause__.detail), ("signature_invalid", "signature is not ASCII"))
        self.assertEqual((health.poisoned, [f["code"] for f in loader.last_findings]),
                         ("gil_enabled_after_load:refused_load", ["gil_enabled_after_load"]))


class CrossOSComposedSignatureEnforcementTests(unittest.TestCase):
    """Cross-OS compose_local_runtime signature enforcement tests (Windows Win32 + Linux)."""

    def setUp(self) -> None:
        if os.name == "nt" and not is_native_win32():
            self.skipTest("simulated windows lacks native Win32 kernel ACL backend")
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest("host SQLite triggers intentional WAL bug refusal")
        tmp = tempfile.mkdtemp(prefix="gv22-xsig-", dir="/tmp" if sys.platform == "darwin" else None)
        self.addCleanup(shutil.rmtree, tmp, True)
        self.root = Path(tmp)
        if os.name != "nt":
            os.chmod(self.root, 0o700)

    def _compose(self, cfg_dir: Path, *, tag: str = "", plugin_dirs: tuple[Path, ...] = (),
                 plugin_options: dict | None = None):
        opts = {"gil_probe": FakeGilProbe([False])}
        if plugin_options is not None:
            opts.update(plugin_options)
        return compose_local_runtime(
            self.root / f"state{tag}", self.root / f"runtime{tag}",
            config_dir=cfg_dir, plugin_dirs=plugin_dirs, plugin_options=opts,
        )

    def _assert_refused(self, rt, marker: Path, expected_code: str, *, detail_substr: str = "") -> None:
        plugins_reg = mcp_hooks.provider_of(rt.hooks).runtime.plugins
        self.assertIsInstance(rt.plugins, PluginHost if _LINUX else xplug.CrossOSPluginLoaderHost)
        self.assertIs(plugins_reg.plugin_host, rt.plugins)
        self.assertFalse(marker.exists(), "refused plugin code executed")
        self.assertEqual(_active(rt.plugins), [])
        self.assertEqual(rt.plugins.loader.permissions("demo_signed"), ())
        self.assertIsNone(rt.plugins.health.poisoned)
        self.assertFalse(plugins_reg.has_unmanaged_tools())
        with rt.checked_api() as api:
            inv = api.call("plugin.list", {})
            refused = [p for p in inv["plugins"] if p["state"] == "refused"]
            self.assertTrue(refused, inv)
            self.assertFalse(any(p["state"] == "loaded" for p in inv["plugins"]), inv)
            self.assertEqual([p["code"] for p in refused], [expected_code], refused)
            if detail_substr:
                self.assertTrue(any(detail_substr in str(p.get("detail", "")) for p in refused), refused)
            rows = _plugin_rows(api.call("route.list", {}))
            self.assertTrue(rows and not any(r["configured"] for r in rows), rows)
            self.assertTrue(any(f"refused: {expected_code}" in r["blocker"] for r in rows), rows)
            listed = api.call("ext.tools.list", {})
            self.assertEqual((listed["code"], listed["plugin_tools"]), ("ok", []), listed)
            call_res = api.call("ext.plugin.call", {"mcp_name": _TOOL, "arguments": {"n": 2}})
            self.assertEqual(call_res["code"], "scope_refused", call_res)
            cm = api.call("ext.codemode.run", {"source": "result = inputs['a'] + 1", "inputs": {"a": 41}, "grants": "kv.a"})
            self.assertEqual((cm["code"], cm["result"]), ("ok", 42), cm)

    def test_trusted_signed_plugin_still_activates(self) -> None:
        marker = self.root / "trusted.marker"
        cfg = _write_signed_config(self.root / "cfg_ok", src=_marker_src(marker))
        with self._compose(cfg["config_dir"], tag="_ok") as rt:
            self.assertTrue(marker.exists())
            loaded = {p.plugin_id: p for p in _active(rt.plugins)}
            self.assertEqual(set(loaded), {"demo_signed"})
            self.assertEqual((loaded["demo_signed"].trust, loaded["demo_signed"].package_verified), ("signed", True))
            self.assertEqual(loaded["demo_signed"].permissions, ("read", "tool"))
            self.assertIsNone(rt.plugins.health.poisoned)
            with rt.checked_api() as api:
                res = api.call("ext.plugin.call", {"mcp_name": _TOOL, "arguments": {"n": 21}})
                self.assertEqual((res["code"], res["result"]), ("ok", {"v": 42}), res)
        self.assertEqual(_win32_qos._GC_ACTIVE, 0)

    def test_composed_runtime_refuses_missing_signature(self) -> None:
        marker = self.root / "missing.marker"
        cfg = _write_signed_config(self.root / "cfg_miss", src=_marker_src(marker))
        cfg["sig_path"].unlink()
        with self._compose(cfg["config_dir"], tag="_miss") as rt:
            self._assert_refused(rt, marker, "signature_missing")
        self.assertFalse(marker.exists())

    def test_non_ascii_signature_is_typed_refusal(self) -> None:
        marker = self.root / "nonascii.marker"
        cfg = _write_signed_config(self.root / "cfg_nonascii", src=_marker_src(marker))
        _write_protected_file(cfg["pkg_dir"], "manifest.sig", b"\xff\xfe\x80\x81\n")
        with self._compose(cfg["config_dir"], tag="_nonascii") as rt:
            self._assert_refused(rt, marker, "signature_invalid", detail_substr="not ASCII")
        self.assertFalse(marker.exists())

    def test_empty_signature_is_not_absence(self) -> None:
        marker = self.root / "empty.marker"
        cfg = _write_signed_config(self.root / "cfg_empty", src=_marker_src(marker))
        _write_protected_file(cfg["pkg_dir"], "manifest.sig", b"")
        with self._compose(cfg["config_dir"], tag="_empty") as rt:
            self._assert_refused(rt, marker, "signature_invalid", detail_substr="empty")
        self.assertFalse(marker.exists())

    def test_whitespace_only_signature_is_not_absence(self) -> None:
        for idx, raw_bytes in enumerate((b"   ", b"\n", b"\r\n", b"\t  \n")):
            with self.subTest(raw_bytes=raw_bytes):
                marker = self.root / f"ws_{idx}.marker"
                cfg = _write_signed_config(self.root / f"cfg_ws_{idx}", src=_marker_src(marker))
                _write_protected_file(cfg["pkg_dir"], "manifest.sig", raw_bytes)
                with self._compose(cfg["config_dir"], tag=f"_ws_{idx}") as rt:
                    self._assert_refused(rt, marker, "signature_invalid", detail_substr="empty")
                self.assertFalse(marker.exists())

    def test_supported_signature_line_endings(self) -> None:
        for idx, suffix in enumerate((b"", b"\n", b"\r\n")):
            with self.subTest(suffix=suffix):
                marker = self.root / f"eol_{idx}.marker"
                cfg = _write_signed_config(self.root / f"cfg_eol_{idx}", src=_marker_src(marker))
                sig_hex = cfg["sig_path"].read_text(encoding="ascii").strip().encode("ascii")
                _write_protected_file(cfg["pkg_dir"], "manifest.sig", sig_hex + suffix)
                with self._compose(cfg["config_dir"], tag=f"_eol_{idx}") as rt:
                    self.assertTrue(marker.exists())
                    self.assertEqual([p.plugin_id for p in _active(rt.plugins)], ["demo_signed"])
                    with rt.checked_api() as api:
                        res = api.call("ext.plugin.call", {"mcp_name": _TOOL, "arguments": {"n": 5}})
                        self.assertEqual((res["code"], res["result"]), ("ok", {"v": 10}), res)

    def test_invalid_signature_encodings_refuse(self) -> None:
        other = Key()
        variants = (
            ("leading_space", lambda s, _m: b" " + s + b"\n"),
            ("trailing_space", lambda s, _m: s + b" \n"),
            ("double_lf", lambda s, _m: s + b"\n\n"),
            ("bare_cr", lambda s, _m: s + b"\r"),
            ("uppercase", lambda s, _m: s.upper() + b"\n"),
            ("truncated", lambda s, _m: s[:-2] + b"\n"),
            ("wrong_key", lambda _s, m: other.sign(m).encode("ascii") + b"\n"),
        )
        for idx, (name, make_sig) in enumerate(variants):
            with self.subTest(variant=name):
                marker = self.root / f"enc_{idx}.marker"
                cfg = _write_signed_config(self.root / f"cfg_enc_{idx}", src=_marker_src(marker))
                sig_hex = cfg["sig_path"].read_text(encoding="ascii").strip().encode("ascii")
                _write_protected_file(cfg["pkg_dir"], "manifest.sig", make_sig(sig_hex, cfg["manifest_path"].read_bytes()))
                with self._compose(cfg["config_dir"], tag=f"_enc_{idx}") as rt:
                    self._assert_refused(rt, marker, "signature_invalid", detail_substr="signature_invalid")
                self.assertFalse(marker.exists())

    def test_untrusted_signer_never_activates(self) -> None:
        marker = self.root / "untrusted.marker"
        cfg = _write_signed_config(self.root / "cfg_untrusted", src=_marker_src(marker))
        install = json.loads(cfg["install_path"].read_text(encoding="utf-8"))
        install["trusted_keys"] = {}
        _write_install_json(cfg, install)
        with self._compose(cfg["config_dir"], tag="_untrusted") as rt:
            self._assert_refused(rt, marker, "signature_invalid", detail_substr="signer_not_on_trusted_list")
        self.assertFalse(marker.exists())

    def test_key_id_collision_never_activates(self) -> None:
        marker = self.root / "collision.marker"
        cfg = _write_signed_config(self.root / "cfg_col", src=_marker_src(marker))
        manifest_obj = json.loads(cfg["manifest_path"].read_bytes().decode("utf-8"))
        dev_pub = manifest_obj["developer_key"]
        other_pub = Key().public
        other_kid = key_id(other_pub)
        install = json.loads(cfg["install_path"].read_text(encoding="utf-8"))
        install["trusted_keys"] = {"dev": other_pub}
        _write_install_json(cfg, install)
        real_kid = manifest_module.key_id
        with mock.patch.object(manifest_module, "key_id",
                               side_effect=lambda hk: other_kid if hk == dev_pub else real_kid(hk)):
            with self._compose(cfg["config_dir"], tag="_col") as rt:
                self._assert_refused(rt, marker, "signature_invalid", detail_substr="signer_key_id_collision")
        self.assertFalse(marker.exists())

    def test_revoked_signer_never_activates(self) -> None:
        marker = self.root / "revoked.marker"
        cfg = _write_signed_config(self.root / "cfg_rev", src=_marker_src(marker))
        state_dir = self.root / "state_rev"
        eff_state = state_dir
        if is_native_win32():
            state_dir.mkdir(parents=True, exist_ok=True)
            eff_state = Path(persistence_for("win32").verify_state_root(str(state_dir), create=True, repair=True).path)
        dev_kid = key_id(json.loads(cfg["manifest_path"].read_bytes().decode("utf-8"))["developer_key"])
        ts = TrustStore({}, revocation_store=xplug.open_crossos_revocation_store(eff_state, cfg["config_dir"]))
        ts.revoke(dev_kid)
        ts.close()
        with compose_local_runtime(state_dir, self.root / "runtime_rev", config_dir=cfg["config_dir"],
                                   plugin_options={"gil_probe": FakeGilProbe([False])}) as rt:
            self._assert_refused(rt, marker, "signature_invalid", detail_substr="signer_key_revoked")
        self.assertFalse(marker.exists())

    def test_manual_grant_cannot_override_signature_refusal(self) -> None:
        for idx, drop_sig in enumerate((False, True)):
            with self.subTest(drop_sig=drop_sig):
                marker = self.root / f"manual_{idx}.marker"
                cfg = _write_signed_config(self.root / f"cfg_manual_{idx}", src=_marker_src(marker))
                manifest_obj = json.loads(cfg["manifest_path"].read_bytes().decode("utf-8"))
                dev_kid = key_id(manifest_obj["developer_key"])
                install = json.loads(cfg["install_path"].read_text(encoding="utf-8"))
                install["grants"] = [{"plugin_id": "demo_signed", "artifact_sha256": manifest_obj["artifact_sha256"],
                                      "signer_key_id": None, "developer_key_id": dev_kid, "permissions": ["read", "tool"],
                                      "unsigned_order_acknowledged": True}]
                _write_install_json(cfg, install)
                if drop_sig:
                    cfg["sig_path"].unlink()
                    expected = "signature_missing"
                else:
                    _tamper_sig(cfg)
                    expected = "signature_invalid"
                with self._compose(cfg["config_dir"], tag=f"_manual_{idx}") as rt:
                    self._assert_refused(rt, marker, expected)
                self.assertFalse(marker.exists())

    def test_verified_registry_label_cannot_override_signature_refusal(self) -> None:
        marker = self.root / "label.marker"
        cfg = _write_signed_config(self.root / "cfg_label", src=_marker_src(marker))
        manifest_digest = hashlib.sha256(cfg["manifest_path"].read_bytes()).hexdigest()
        install = json.loads(cfg["install_path"].read_text(encoding="utf-8"))
        install["registry_labels"] = {manifest_digest: "verified"}
        _write_install_json(cfg, install)
        _tamper_sig(cfg)
        with self._compose(cfg["config_dir"], tag="_label") as rt:
            self._assert_refused(rt, marker, "signature_invalid")
            with rt.checked_api() as api:
                rows = _plugin_rows(api.call("route.list", {}))
                self.assertTrue(all("a label, not a gate" in r["blocker"] for r in rows), rows)
        self.assertFalse(marker.exists())

    def test_composed_policy_cannot_be_disabled_by_plugin_options(self) -> None:
        for idx, mode in enumerate(("missing", "invalid")):
            with self.subTest(mode=mode):
                marker = self.root / f"opt_{idx}.marker"
                cfg = _write_signed_config(self.root / f"cfg_opt_{idx}", src=_marker_src(marker))
                if mode == "missing":
                    cfg["sig_path"].unlink()
                    expected = "signature_missing"
                else:
                    _tamper_sig(cfg)
                    expected = "signature_invalid"
                with self._compose(cfg["config_dir"], tag=f"_opt_{idx}",
                                   plugin_options={"require_signed": False}) as rt:
                    self._assert_refused(rt, marker, expected)
                self.assertFalse(marker.exists())

    def test_refused_plugin_does_not_poison_healthy_core(self) -> None:
        marker = self.root / "healthy.marker"
        cfg = _write_signed_config(self.root / "cfg_healthy", src=_marker_src(marker))
        cfg["sig_path"].unlink()
        with self._compose(cfg["config_dir"], tag="_healthy") as rt:
            self.assertIsNone(rt.plugins.health.poisoned)
            self._assert_refused(rt, marker, "signature_missing")

    def test_signature_refusal_preserves_gil_gate(self) -> None:
        marker = self.root / "gil.marker"
        cfg = _write_signed_config(self.root / "cfg_gil", src=_marker_src(marker))
        _tamper_sig(cfg)
        with self._compose(cfg["config_dir"], tag="_gil", plugin_options={"gil_probe": FakeGilProbe([True])}) as rt:
            self.assertFalse(marker.exists())
            self.assertEqual(_active(rt.plugins), [])
            self.assertTrue(str(rt.plugins.health.poisoned or "").startswith("gil_enabled_after_load:"),
                            rt.plugins.health.poisoned)
            self.assertTrue(any(r.get("state") == "refused" and r.get("code") == "core_poisoned_gil_enabled"
                                for r in rt.plugins.records), rt.plugins.records)
        self.assertFalse(marker.exists())

    def test_signature_refusal_inventory_and_routes_agree(self) -> None:
        marker = self.root / "agree.marker"
        cfg = _write_signed_config(self.root / "cfg_agree", src=_marker_src(marker))
        _tamper_sig(cfg)
        with self._compose(cfg["config_dir"], tag="_agree") as rt:
            self._assert_refused(rt, marker, "signature_invalid", detail_substr="signature_invalid")

    def test_refused_load_releases_resources(self) -> None:
        for idx, kind in enumerate(("missing", "invalid", "nonascii")):
            sub = Path(tempfile.mkdtemp(prefix=f"gv22-res-{idx}-", dir="/tmp" if sys.platform == "darwin" else None))
            if os.name != "nt":
                os.chmod(sub, 0o700)
            try:
                marker = sub / "ran.marker"
                cfg = _write_signed_config(sub / "cfg", src=_marker_src(marker))
                if kind == "missing":
                    cfg["sig_path"].unlink()
                elif kind == "invalid":
                    _tamper_sig(cfg)
                else:
                    _write_protected_file(cfg["pkg_dir"], "manifest.sig", b"\xff\xfe\n")
                with compose_local_runtime(sub / "state", sub / "runtime", config_dir=cfg["config_dir"],
                                           plugin_options={"gil_probe": FakeGilProbe([False])}) as rt:
                    self.assertEqual(_active(rt.plugins), [])
                    self.assertFalse(marker.exists())
                shutil.rmtree(sub)
                self.assertFalse(sub.exists())
            finally:
                shutil.rmtree(sub, ignore_errors=True)
        self.assertEqual(_win32_qos._GC_ACTIVE, 0)


class _IdleUnitManager(launcher.EngineUnitManager):
    def owned_units(self): return set()
    def observe(self, unit): return "gone"
    def processes_gone(self, unit): return True


@unittest.skipUnless(_LINUX, "Linux-only: direct PluginHost and compose_control")
class LinuxPluginHostSignatureEnforcementTests(unittest.TestCase):
    """Linux-specific tests for direct PluginHost, compose_control, explicit plugin_dirs, and isolation."""

    def setUp(self) -> None:
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest("host SQLite triggers intentional WAL bug refusal")
        self.tmp = Path(tempfile.mkdtemp(prefix="gv22-linux-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.chmod(self.tmp, 0o700)
        self.config = self.tmp / "config" / "recursion"
        self.plugins = self.config / "plugins"
        self.state = self.tmp / "state"
        self.key = Key()

    def _host(self, **options) -> PluginHost:
        options.setdefault("gil_probe", FakeGilProbe([False]))
        fx.ensure_revocation_store(self.state)
        host = PluginHost(self.config, self.state, **options)
        self.addCleanup(host.close)
        return host

    def test_direct_host_preserves_genuinely_unsigned_plugin(self) -> None:
        fx.write_install(self.config, grants=[fx.grant_for(fx.OPERATOR_SOURCE, permissions=("read", "panel"))])
        fx.write_plugin(self.plugins / "unsigned", fx.OPERATOR_SOURCE)
        host = self._host()
        record, = host.records
        self.assertEqual((record["state"], record["trust"], record["permissions"]), ("loaded", "unsigned", ["read", "panel"]))
        self.assertEqual(record["provides"], ["panels", "operator_reads"])
        status, _body = host.operator(o7_command(_READ, "gui", False))
        self.assertEqual(status, 200)

    def test_direct_host_refuses_present_invalid_signature(self) -> None:
        for idx, raw_sig in enumerate((("00" * 64 + "\n").encode("ascii"), b"", b"  \n", b"\xff\xfe\n")):
            with self.subTest(idx=idx, raw_sig=raw_sig):
                sub = self.tmp / f"direct_{idx}"
                cfg, st = sub / "config" / "recursion", sub / "state"
                marker = sub / "ran.marker"
                src = f"open({str(marker)!r}, 'w').close()\n".encode() + fx.OPERATOR_SOURCE
                fx.write_install(cfg, trusted={"dev": self.key.public},
                                 grants=[fx.grant_for(src, key=self.key, permissions=("read", "panel"))])
                fx.write_plugin(cfg / "plugins" / "fixture", src, key=self.key)
                sig_path = cfg / "plugins" / "fixture" / "manifest.sig"
                sig_path.write_bytes(raw_sig)
                os.chmod(sig_path, 0o600)
                fx.ensure_revocation_store(st)
                with self.assertLogs("recursion_core.daemon.plugins", "ERROR"):
                    host = PluginHost(cfg, st, gil_probe=FakeGilProbe([False]))
                self.addCleanup(host.close)
                record, = host.records
                self.assertEqual((record["state"], record["code"]), ("refused", "signature_invalid"))
                self.assertEqual(host.loader.active_plugins(), ())
                self.assertEqual(host.registries, ())
                self.assertEqual(host.operator(o7_command(_READ, "gui", False))[0], 503)
                self.assertFalse(marker.exists())

    def test_direct_host_rejects_non_bool_require_signed(self) -> None:
        for bad in ("yes", "no", 1, 0, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    PluginHost(self.config, self.state, gil_probe=FakeGilProbe([False]), require_signed=bad)

    def test_revoked_developer_without_signature_is_refused_by_operator_host(self) -> None:
        marker = self.tmp / "rev_nosig.marker"
        src = f"open({str(marker)!r}, 'w').close()\n".encode() + fx.OPERATOR_SOURCE
        dev_kid = key_id(self.key.public)
        fx.write_install(self.config, trusted={"dev": self.key.public}, grants=[{
            "plugin_id": "fixture.operator", "artifact_sha256": hashlib.sha256(src).hexdigest(),
            "signer_key_id": None, "developer_key_id": dev_kid, "permissions": ["read", "panel"]}])
        fx.write_plugin(self.plugins / "fixture", src, key=self.key, signature=None)
        self.assertFalse((self.plugins / "fixture" / "manifest.sig").exists())
        rev_path = fx.ensure_revocation_store(self.state)
        ts = TrustStore({}, revocation_store=str(rev_path))
        ts.revoke(dev_kid)
        ts.close()
        with self.assertLogs("recursion_core.daemon.plugins", "ERROR"):
            host = self._host()
        record, = host.records
        self.assertEqual((record["state"], record["code"], record["detail"]),
                         ("refused", "signature_invalid", "signer_key_revoked"))
        self.assertEqual(host.loader.active_plugins(), ())
        self.assertFalse(marker.exists())

    def test_compose_control_refuses_present_invalid_signature(self) -> None:
        marker = self.tmp / "ctrl_ran.marker"
        src = f"open({str(marker)!r}, 'w').close()\n".encode() + fx.OPERATOR_SOURCE
        fx.write_install(self.config, trusted={"dev": self.key.public},
                         grants=[fx.grant_for(src, key=self.key, permissions=("read", "panel"))])
        fx.write_plugin(self.plugins / "fixture", src, key=self.key, signature="00" * 64)
        fx.ensure_revocation_store(self.state)
        runtime_dir = self.tmp / "rt"
        runtime_dir.mkdir(mode=0o700)
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.tmp), "LANG": "C.UTF-8",
               "XDG_RUNTIME_DIR": str(runtime_dir), "XDG_CONFIG_HOME": str(self.tmp / "config")}
        daemon = Daemon(Registry(self.state), _IdleUnitManager(), boot_id=lambda: "gv22-boot")
        self.addCleanup(daemon.close)
        with self.assertLogs("recursion_core.daemon.plugins", "ERROR"):
            composed = control_adapter.compose_control(daemon, self.state, environ=env, routes={},
                                                       plugin_options={"gil_probe": FakeGilProbe([False])})
        self.addCleanup(composed.close)
        record, = composed.plugins.records
        self.assertEqual((record["state"], record["code"], record["detail"]),
                         ("refused", "signature_invalid", "signature_invalid"))
        self.assertEqual(composed.plugins.loader.active_plugins(), ())
        self.assertFalse(marker.exists())

    def test_explicit_plugin_directory_obeys_composed_policy(self) -> None:
        for idx, with_bad_sig in enumerate((False, True)):
            with self.subTest(with_bad_sig=with_bad_sig):
                sub = self.tmp / f"explicit_{idx}"
                cfg, extra = sub / "cfg", sub / "extra_plug"
                marker = sub / "ran.marker"
                src = _marker_src(marker).encode("utf-8")
                fx.write_install(cfg, trusted={"dev": self.key.public},
                                 grants=[fx.grant_for(src, key=self.key, plugin_id="demo_signed",
                                                      permissions=("read", "panel"))])
                fx.write_plugin(extra, src, key=self.key, plugin_id="demo_signed", permissions=("read", "panel"),
                                signature="00" * 64 if with_bad_sig else None)
                expected = "signature_invalid" if with_bad_sig else "signature_missing"
                with compose_local_runtime(sub / "state", sub / "runtime", config_dir=cfg, plugin_dirs=(extra,),
                                           plugin_options={"gil_probe": FakeGilProbe([False])}) as rt:
                    self.assertFalse(marker.exists())
                    self.assertEqual(_active(rt.plugins), [])
                    record, = rt.plugins.records
                    self.assertEqual((record["state"], record["code"]), ("refused", expected))

    def test_refused_signature_does_not_reuse_previous_findings(self) -> None:
        good_src = b"GOOD = 1\n"
        bad_marker = self.tmp / "stale.marker"
        bad_src = f"open({str(bad_marker)!r}, 'w').close()\n".encode() + b"BAD = 1\n"
        fx.write_install(self.config, trusted={"dev": self.key.public}, grants=[
            fx.grant_for(good_src, key=self.key, plugin_id="aaa.good", permissions=("read",)),
            fx.grant_for(bad_src, key=self.key, plugin_id="bbb.bad", permissions=("read",)),
        ])
        fx.write_plugin(self.plugins / "aaa_good", good_src, key=self.key, plugin_id="aaa.good", permissions=("read",))
        fx.write_plugin(self.plugins / "bbb_bad", bad_src, key=self.key, plugin_id="bbb.bad", permissions=("read",))
        sig_path = self.plugins / "bbb_bad" / "manifest.sig"
        sig_path.write_bytes(b"\xff\xfe\n")
        os.chmod(sig_path, 0o600)
        with self.assertLogs("recursion_core.daemon.plugins", "ERROR"):
            host = self._host()
        first, second = host.records
        self.assertEqual((first["state"], first["plugin_id"]), ("loaded", "aaa.good"))
        self.assertEqual((second["state"], second["code"], second["plugin_id"]), ("refused", "signature_invalid", None))
        self.assertFalse(any(f.get("detail") == "aaa.good" for f in second["findings"]), second["findings"])
        self.assertFalse(any(f.get("code") == "manifest_ok" for f in second["findings"]), second["findings"])
        self.assertFalse(bad_marker.exists())

    def test_mixed_plugins_follow_documented_failure_isolation(self) -> None:
        bad_marker = self.tmp / "mixed_bad.marker"
        bad_src = f"open({str(bad_marker)!r}, 'w').close()\n".encode() + b"BAD = 1\n"
        good_src = fx.OPERATOR_SOURCE
        fx.write_install(self.config, trusted={"dev": self.key.public}, grants=[
            fx.grant_for(bad_src, key=self.key, plugin_id="aaa.bad", permissions=("read",)),
            fx.grant_for(good_src, key=self.key, plugin_id="zzz.good", permissions=("read", "panel")),
        ])
        fx.write_plugin(self.plugins / "aaa_bad", bad_src, key=self.key, plugin_id="aaa.bad",
                        permissions=("read",), signature="00" * 64)
        fx.write_plugin(self.plugins / "zzz_good", good_src, key=self.key, plugin_id="zzz.good",
                        permissions=("read", "panel"))
        with self.assertLogs("recursion_core.daemon.plugins", "ERROR"):
            host = self._host(require_signed=True)
        bad_rec, good_rec = host.records
        self.assertEqual((bad_rec["state"], bad_rec["code"], bad_rec["plugin_id"]), ("refused", "signature_invalid", "aaa.bad"))
        self.assertEqual((good_rec["state"], good_rec["trust"], good_rec["plugin_id"]), ("loaded", "signed", "zzz.good"))
        self.assertFalse(bad_marker.exists())
        self.assertEqual(host.operator(o7_command(_READ, "gui", False))[0], 200)

    def test_linux_refused_load_releases_directory_descriptors(self) -> None:
        fx.write_install(self.config, trusted={"dev": self.key.public})
        fx.write_plugin(self.plugins / "bad", fx.OPERATOR_SOURCE, key=self.key, signature="00" * 64)
        fx.ensure_revocation_store(self.state)
        with self.assertLogs("recursion_core.daemon.plugins", "ERROR"):
            host = PluginHost(self.config, self.state, gil_probe=FakeGilProbe([False]), require_signed=True)
        fds = [d.fd for d in host._opened.values() if d is not None]
        self.assertTrue(fds)
        host.close()
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def _two(self, first: bytes, second: bytes, states: list, bad_sig: bytes | None = None) -> PluginHost:
        fx.write_install(self.config, trusted={"dev": self.key.public}, grants=[
            fx.grant_for(src, key=self.key, plugin_id=pid, permissions=("read",))
            for pid, src in (("aaa.first", first), ("bbb.second", second))])
        for pid, src in (("aaa.first", first), ("bbb.second", second)):
            fx.write_plugin(self.plugins / pid.replace(".", "_"), src, key=self.key, plugin_id=pid, permissions=("read",))
        if bad_sig is not None:
            (self.plugins / "bbb_second" / "manifest.sig").write_bytes(bad_sig)
        with self.assertLogs("recursion_core.daemon.plugins", "ERROR"):
            return self._host(gil_probe=FakeGilProbe(states))

    def test_poisoned_core_refusal_carries_no_earlier_candidate_findings(self) -> None:  # P2-04
        host = self._two(b"A = 1\n", b"B = 1\n", [True])
        first, second = host.records
        self.assertEqual((first["code"], first["plugin_id"]), ("core_poisoned_gil_enabled", "aaa.first"))
        self.assertEqual((second["code"], second["plugin_id"]), ("core_poisoned_restart_required", None))
        self.assertFalse([f for f in second["findings"] if f.get("detail") == "aaa.first"
                          or f.get("code") == "manifest_ok"], second["findings"])

    def test_undecodable_signature_goes_through_gil_gate(self) -> None:  # P2-05
        for idx, bad_sig in enumerate((b"\xff\xfe\n", b"")):
            with self.subTest(bad_sig=bad_sig):
                self.config, self.plugins = self.tmp / f"gil{idx}", self.tmp / f"gil{idx}" / "plugins"
                host = self._two(b"A = 1\n", b"B = 1\n", [False, True], bad_sig)
                first, second = host.records
                self.assertEqual((first["state"], second["code"]), ("loaded", "core_poisoned_gil_enabled"))
                self.assertEqual(host.health.poisoned, "gil_enabled_after_load:refused_load")
                self.assertIn("gil_enabled_after_load", [f.get("code") for f in second["findings"]])
                self.assertEqual((host.loader._active, host.loader.active_plugins()), ({}, ()))


@unittest.skipUnless(_LINUX, "Linux-only: install writes an owner-only profile")
class RegistrySignatureStrictDecodeTests(cli.ProfileCase):  # P2-06
    def test_whitespace_wrapped_signature_is_malformed_and_installs_nothing(self) -> None:
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        key = Key()
        for wrap in (lambda s: b" " + s + b"\n", lambda s: s + b" \n", lambda s: s + b"\n\n", lambda s: s + b"\t\n"):
            with self.subTest(sig=wrap(b"<hex>")):
                shutil.rmtree(self.registry, ignore_errors=True)
                self.write_registry(key=key, signature="real")
                sig_path = self.registry / "registry" / "fixture.unsigned" / "1.0.0" / "manifest.sig"
                sig_path.write_bytes(wrap(sig_path.read_bytes().strip()))
                self.assertEqual(self.codes_of(self.registry), ["signature_malformed"])
                with self.assertRaises(InstallRefused) as err:
                    self.install()
                self.assertEqual(err.exception.code, "signature_malformed")
                self.assertFalse(any((self.config / name).exists() for name in ("plugins", "plugin-generations")))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
