"""Stage-2 GV-13a Track 1 verification: Win32 fast endpoint verify, CrossOS signed plugins, MCP/loader Rex."""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import statistics
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.control.mcp import framing, server
from recursion_core.control.mcp._ext_plugins import PluginToolRegistry
from recursion_core.control.mcp.framing import Frame, FrameWriter
from recursion_core.control.mcp.replies import ReplyQueue
from recursion_core.control_transport.errors import InsecureSocketPath
from recursion_core.daemon import _crossos_plugins as xplug
from recursion_core.daemon import _local_endpoint as ep_mod
from recursion_core.daemon import _local_endpoint_win32 as ep_w32
from recursion_core.daemon._local_transport import LocalControlServer, check_local_endpoint
from recursion_core.daemon.launcher import PlatformUnsupported
from recursion_core.daemon.plugins import PluginHost
from recursion_core.events import db as events_db
from recursion_core.plugin_host import polyglot_abi
from recursion_core.plugin_security import (
    ApprovalGate,
    ConnectionBreaker,
    CoreHealth,
    Refused as SecurityRefused,
    canonical,
    create_breaker_store,
    loader as sec_loader,
    signing,
)
from recursion_core.plugin_security.signing import key_id
from recursion_core.plugin_security.tests.support import FakeGilProbe

_NATIVE_WIN32 = ep_mod.is_native_win32()
_FREE_THREADED = hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled()

_SIGNED_PLUGIN_SRC = (
    "EXECUTED = True\n\n"
    "def double(args):\n"
    "    return {'v': int(args['n']) * 2}\n\n"
    "def mcp_tools():\n"
    "    return [{\n"
    "        'name': 'double',\n"
    "        'handler': double,\n"
    "        'needs': ('plugin.tool',),\n"
    "        'inputSchema': {\n"
    "            'type': 'object',\n"
    "            'properties': {'n': {'type': 'integer'}},\n"
    "            'required': ['n'],\n"
    "            'additionalProperties': False,\n"
    "        },\n"
    "    }]\n"
)


def _write_protected_file(directory: Path, name: str, payload: bytes) -> Path:
    if _NATIVE_WIN32:
        ep_mod.win32_write_endpoint(str(directory), name, payload)
        return directory / name
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    target = directory / name
    target.write_bytes(payload)
    os.chmod(target, 0o600)
    return target


def _write_signed_config(root: Path, *, plugin_id: str = "demo_signed", src: str = _SIGNED_PLUGIN_SRC) -> dict[str, Path]:
    plugins_root = root / "plugins"
    pkg_dir = plugins_root / plugin_id
    if _NATIVE_WIN32:
        root.mkdir(parents=True, exist_ok=True)
        for d in (plugins_root, pkg_dir):
            real, h, _sid, _sddl, _nat = ep_mod.win32_open_verified_dir(str(d), create=True, repair=True)
            real.release_handle(h)
    else:
        for d in (root, plugins_root, pkg_dir):
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
    priv_cls, ser = signing.signing_backend()
    priv = priv_cls.generate()
    pub_hex = priv.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
    dev_kid = key_id(pub_hex)
    artifact = src.encode("utf-8")
    digest = hashlib.sha256(artifact).hexdigest()
    manifest_bytes = canonical({
        "schema": "csl-plugin-manifest/1",
        "plugin_id": plugin_id,
        "version": "1.0.0",
        "runtime": "python-sandboxed/1",
        "interface": "csl-plugin-api/1",
        "artifact_sha256": digest,
        "dependency_lock_sha256": None,
        "install_scripts": [],
        "developer_key": pub_hex,
        "permissions": ["read", "tool"],
        "network_destinations": [],
        "credential_refs": [],
        "files": {"plugin.py": digest},
    })
    sig_hex = priv.sign(manifest_bytes).hex()
    art_path = _write_protected_file(pkg_dir, "plugin.py", artifact)
    man_path = _write_protected_file(pkg_dir, "manifest.json", manifest_bytes)
    sig_path = _write_protected_file(pkg_dir, "manifest.sig", (sig_hex + "\n").encode("ascii"))
    install_payload = json.dumps({
        "trusted_keys": {"dev": pub_hex},
        "grants": [{
            "plugin_id": plugin_id,
            "artifact_sha256": digest,
            "signer_key_id": dev_kid,
            "permissions": ["read", "tool"],
        }],
    }, sort_keys=True).encode("utf-8")
    install_path = _write_protected_file(plugins_root, "install.json", install_payload)
    return {
        "config_dir": root, "plugins_root": plugins_root, "pkg_dir": pkg_dir,
        "manifest_path": man_path, "sig_path": sig_path, "artifact_path": art_path, "install_path": install_path,
    }


def _widen_win32_dacl(target_path: str, sid: str) -> None:
    import ctypes
    from recursion_core.win32 import _api as wapi

    sd = wapi._sddl_to_sd(f"D:P(A;;FA;;;{sid})(A;;FR;;;WD)")
    try:
        present = ctypes.c_int(0)
        dacl = ctypes.c_void_p()
        defaulted = ctypes.c_int(0)
        ok = wapi._advapi32.GetSecurityDescriptorDacl(
            sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted),
        )
        assert ok
        err = wapi._advapi32.SetNamedSecurityInfoW(
            target_path, 1, 0x00000004 | 0x80000000, None, None, dacl, None,
        )
        assert err == 0, f"SetNamedSecurityInfoW failed: {err}"
    finally:
        wapi._kernel32.LocalFree(sd)


@unittest.skipUnless(_NATIVE_WIN32, "native Win32 fast verified endpoint checks")
class TestWin32FastVerifiedEndpoint(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gv13a-w32-")
        self.addCleanup(self._tmp.cleanup)

    def test_fast_path_matches_slow_walk_and_meets_latency_target(self) -> None:
        rt_dir = os.path.join(self._tmp.name, "rt")
        with LocalControlServer(rt_dir, lambda m, c: {"ok": True}, transport="loopback_auth") as srv:
            ep = srv.endpoint_path
            fast_res = ep_w32.fast_win32_read_verified_endpoint(
                os.path.dirname(ep), os.path.basename(ep), ep_mod.parse_endpoint_payload, ep_mod.MAX_ENDPOINT_FILE_BYTES,
            )
            self.assertIsNotNone(fast_res)
            with mock.patch.object(ep_mod, "fast_win32_read_verified_endpoint", return_value=None):
                slow_res = ep_mod.win32_read_verified_endpoint(ep)
            self.assertEqual(fast_res, slow_res)

            st = os.stat(ep)
            self.assertEqual(fast_res[1], (st.st_dev, st.st_ino))

            for _ in range(10):
                check_local_endpoint(ep)
            samples_ms: list[float] = []
            for _ in range(80):
                t0 = time.perf_counter()
                info = check_local_endpoint(ep)
                samples_ms.append((time.perf_counter() - t0) * 1000.0)
                self.assertEqual(info["endpoint_identity"], (st.st_dev, st.st_ino))
            p50 = statistics.median(samples_ms)
            p95 = sorted(samples_ms)[int(0.95 * len(samples_ms)) - 1]
            self.assertLess(p50, 1.25, f"check_local_endpoint median {p50:.3f}ms >= 1.25ms")
            print(json.dumps({"probe": "gv13a_win32_check_local_endpoint", "p50_ms": round(p50, 4), "p95_ms": round(p95, 4), "samples": len(samples_ms)}, sort_keys=True), flush=True)

    def test_short_path_matches_real_8dot3_and_refuses_tilde_junction_or_rewrite(self) -> None:
        import _winapi

        api_inst = ep_w32._get_native_api()
        with mock.patch.object(api_inst, "long_path_name", return_value=r"C:\Users\runneradmin"):
            self.assertTrue(ep_w32._final_path_matches(api_inst, r"C:\Users\RUNNER~1\Temp\rt", r"\\?\C:\Users\runneradmin\Temp\rt"))
            self.assertFalse(ep_w32._final_path_matches(api_inst, r"C:\Users\RUNNER~1\junc\rt", r"\\?\C:\Users\runneradmin\real\rt"))
        with mock.patch.object(api_inst, "long_path_name", return_value=r"C:\Evil\runneradmin"):
            self.assertFalse(ep_w32._final_path_matches(api_inst, r"C:\Users\RUNNER~1\Temp\rt", r"\\?\C:\Evil\runneradmin\Temp\rt"))
        tgt = os.path.join(self._tmp.name, "long_target_dir")
        os.mkdir(tgt)
        rt_dir = os.path.join(tgt, "rt")
        junc = os.path.join(self._tmp.name, "FOO~1")
        _winapi.CreateJunction(tgt, junc)
        self.addCleanup(lambda: os.path.exists(junc) and os.rmdir(junc))
        with LocalControlServer(rt_dir, lambda m, c: {"ok": True}, transport="loopback_auth") as srv:
            junc_rt = os.path.join(junc, "rt")
            self.assertIsNone(ep_w32.fast_win32_read_verified_endpoint(junc_rt, os.path.basename(srv.endpoint_path), ep_mod.parse_endpoint_payload, ep_mod.MAX_ENDPOINT_FILE_BYTES))
            with self.assertRaises(InsecureSocketPath) as ctx:
                check_local_endpoint(os.path.join(junc_rt, os.path.basename(srv.endpoint_path)))
            self.assertIn("reparse_point", str(ctx.exception))

    def test_junction_ancestor_and_leaf_falls_back_and_refuses_reparse_point(self) -> None:
        import _winapi

        real_parent = os.path.join(self._tmp.name, "real_parent")
        os.mkdir(real_parent)
        rt_dir = os.path.join(real_parent, "rt")
        junc_parent = os.path.join(self._tmp.name, "junc_parent")
        _winapi.CreateJunction(real_parent, junc_parent)
        self.addCleanup(lambda: os.path.exists(junc_parent) and os.rmdir(junc_parent))

        with LocalControlServer(rt_dir, lambda m, c: {"ok": True}, transport="loopback_auth") as srv:
            via_junc_dir = os.path.join(junc_parent, "rt")
            via_junc_ep = os.path.join(via_junc_dir, os.path.basename(srv.endpoint_path))
            # Fast reader detects final_path_dos mismatch and returns None for handle-walk fallback.
            self.assertIsNone(ep_w32.fast_win32_read_verified_endpoint(
                via_junc_dir, os.path.basename(srv.endpoint_path),
                ep_mod.parse_endpoint_payload, ep_mod.MAX_ENDPOINT_FILE_BYTES,
            ))
            with self.assertRaises(InsecureSocketPath) as ctx:
                check_local_endpoint(via_junc_ep)
            self.assertIn("reparse_point", str(ctx.exception))

    def test_refuses_hard_link_oversized_wrong_dacl_wrong_owner_and_reparse_file(self) -> None:
        from recursion_core.win32 import _api as wapi

        real = wapi.Api()
        sid = real.current_user_sid()

        # 1. Hard-linked endpoint file refused immediately (nNumberOfLinks == 2).
        rt_hl = os.path.join(self._tmp.name, "rt_hl")
        with LocalControlServer(rt_hl, lambda m, c: {"ok": True}, transport="loopback_auth") as srv:
            link_path = os.path.join(rt_hl, "hardlink.tmp")
            os.link(srv.endpoint_path, link_path)
            self.addCleanup(lambda: os.path.exists(link_path) and os.unlink(link_path))
            with self.assertRaises(InsecureSocketPath) as hl_ctx:
                check_local_endpoint(srv.endpoint_path)
            self.assertEqual(str(hl_ctx.exception), "hard_linked")
            os.unlink(link_path)
            # Once unlinked back to 1 link, read succeeds again.
            self.assertEqual(check_local_endpoint(srv.endpoint_path)["transport"], "loopback_auth")

        # 2. Oversized endpoint file (> MAX_ENDPOINT_FILE_BYTES) refused.
        rt_big = os.path.join(self._tmp.name, "rt_big")
        oversized = b"{" + b" " * (ep_mod.MAX_ENDPOINT_FILE_BYTES + 10) + b"}"
        ep_mod.win32_write_endpoint(rt_big, ep_mod.ENDPOINT_FILE, oversized)
        with self.assertRaises(InsecureSocketPath) as big_ctx:
            check_local_endpoint(os.path.join(rt_big, ep_mod.ENDPOINT_FILE))
        self.assertIn("size limit", str(big_ctx.exception))

        # 3. Live kernel DACL widening on file AND directory refuses immediately despite warm SD cache!
        rt_dacl = os.path.join(self._tmp.name, "rt_dacl")
        with LocalControlServer(rt_dacl, lambda m, c: {"ok": True}, transport="loopback_auth") as srv:
            # Warm the SD & DACL caches first.
            self.assertEqual(check_local_endpoint(srv.endpoint_path)["transport"], "loopback_auth")
            _widen_win32_dacl(srv.endpoint_path, sid)
            with self.assertRaises(InsecureSocketPath) as fdacl_ctx:
                check_local_endpoint(srv.endpoint_path)
            self.assertEqual(str(fdacl_ctx.exception), "dacl_refused")

            # Now widen directory DACL too.
            _widen_win32_dacl(rt_dacl, sid)
            with self.assertRaises(InsecureSocketPath) as ddacl_ctx:
                check_local_endpoint(srv.endpoint_path)
            self.assertEqual(str(ddacl_ctx.exception), "win32_dir_refused:dacl_refused")

        # 4. Foreign owner, reparse-point file, and non-local volume refusals on fast path.
        rt_mock = os.path.join(self._tmp.name, "rt_mock")
        with LocalControlServer(rt_mock, lambda m, c: {"ok": True}, transport="loopback_auth") as srv:
            api_inst = ep_w32._get_native_api()
            with mock.patch.object(api_inst, "read_security_cached", return_value=("S-1-5-21-1-2-3-9999", f"D:P(A;;FA;;;{sid})")):
                with self.assertRaises(InsecureSocketPath) as own_ctx:
                    check_local_endpoint(srv.endpoint_path)
                self.assertEqual(str(own_ctx.exception), "owner_mismatch")

            with mock.patch.object(api_inst, "file_info_with_id", return_value=(False, True, 1, (1, 2))):
                with self.assertRaises(InsecureSocketPath) as rp_ctx:
                    check_local_endpoint(srv.endpoint_path)
                self.assertEqual(str(rp_ctx.exception), "reparse_point")

            with mock.patch.object(api_inst, "local_volume", return_value=False):
                with self.assertRaises(InsecureSocketPath) as vol_ctx:
                    check_local_endpoint(srv.endpoint_path)
                self.assertEqual(str(vol_ctx.exception), "volume_not_local")

    def test_concurrent_fast_verified_reads_thread_safe(self) -> None:
        rt_dir = os.path.join(self._tmp.name, "rt_mt")
        with LocalControlServer(rt_dir, lambda m, c: {"ok": True}, transport="loopback_auth") as srv:
            ep = srv.endpoint_path
            errors: list[BaseException] = []
            barrier = threading.Barrier(8)

            def worker() -> None:
                try:
                    barrier.wait(5.0)
                    for _ in range(25):
                        doc = check_local_endpoint(ep)
                        if doc["transport"] != "loopback_auth":
                            raise AssertionError(doc)
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=worker, daemon=True) for _ in range(8)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(10.0)
                self.assertFalse(th.is_alive())
            self.assertEqual(errors, [])


class TestCrossOSPluginLoaderHost(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gv13a-xplug-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        if os.name != "nt":
            os.chmod(self.root, 0o700)

    def test_entry_523_contract_unchanged_on_non_linux(self) -> None:
        if not sys.platform.startswith("linux"):
            self.assertIsNone(xplug.build_crossos_plugin_host(self.root / "state", config_dir=self.root / "cfg"))
        if os.name == "nt":
            with self.assertRaises(PlatformUnsupported):
                PluginHost(self.root / "cfg", self.root / "state")
            if not _NATIVE_WIN32 and signing.backend_available():
                with self.assertRaises(SecurityRefused) as sim_err:
                    xplug.load_crossos_signed_plugins(self.root / "cfg", require_free_threaded=False)
                self.assertEqual(sim_err.exception.code, "platform_unsupported")

    def test_load_crossos_signed_plugins_live_or_gil_refusal(self) -> None:
        if os.name == "nt" and not _NATIVE_WIN32:
            self.skipTest("simulated windows lacks native Win32 kernel ACL backend")
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest("host SQLite triggers intentional WAL bug refusal")
        cfg = _write_signed_config(self.root / "cfg")
        registry = PluginToolRegistry(require_free_threaded=True)
        gate = ApprovalGate(draw=lambda _a, _d, _r: None, authenticate=lambda c: "op" if c == "s" else None, clock=lambda: 100)
        breaker_path = os.path.join(self._tmp.name, "breaker.sqlite3")
        create_breaker_store(breaker_path)
        breaker = ConnectionBreaker(breaker_path)
        self.addCleanup(breaker.close)

        if _FREE_THREADED:
            host, loaded_by_id, added = xplug.load_crossos_signed_plugins(
                cfg["config_dir"], registry=registry, gate=gate, breaker=breaker, require_free_threaded=True,
            )
            self.assertIsInstance(host, xplug.CrossOSPluginLoaderHost)
            self.assertEqual(added, 1)
            self.assertEqual(set(loaded_by_id), {"demo_signed"})
            loaded = loaded_by_id["demo_signed"]
            self.assertEqual((loaded.trust, loaded.package_verified), ("signed", True))
            self.assertFalse(registry.has_unmanaged_tools())
            ans = registry.call({"mcp_name": "plugin_demo_signed_double", "arguments": {"n": 21}})
            self.assertEqual((ans["code"], ans["result"]), ("ok", {"v": 42}))

            # _guarded serializes concurrent plugin calls and poisons CoreHealth if GIL flips on.
            active_now = 0
            peak_active = 0
            count_lock = threading.Lock()
            entered = threading.Event()
            release = threading.Event()

            def _slow_call(idx: int) -> int:
                nonlocal active_now, peak_active
                with count_lock:
                    active_now += 1
                    peak_active = max(peak_active, active_now)
                if idx == 0:
                    entered.set()
                    release.wait(2.0)
                with count_lock:
                    active_now -= 1
                return idx

            t1 = threading.Thread(target=host._guarded, args=(_slow_call, 0))
            t2 = threading.Thread(target=host._guarded, args=(_slow_call, 1))
            t1.start()
            self.assertTrue(entered.wait(2.0))
            t2.start()
            time.sleep(0.02)
            self.assertEqual(peak_active, 1)
            release.set()
            t1.join(5.0)
            t2.join(5.0)
            self.assertEqual(peak_active, 1)

            fake_gil = FakeGilProbe([True])
            guarded_host = xplug.CrossOSPluginLoaderHost(host.loader, CoreHealth(), fake_gil, gate=gate)
            self.assertEqual(guarded_host._guarded(lambda x: x + 1, 5), 6)
            self.assertEqual(guarded_host.health.poisoned, "gil_enabled_after_plugin_call")
            with self.assertRaises(SecurityRefused) as poisoned_err:
                guarded_host._guarded(lambda x: x + 1, 5)
            self.assertEqual(poisoned_err.exception.code, "core_poisoned_restart_required")
        else:
            with self.assertRaises(SecurityRefused) as err:
                xplug.load_crossos_signed_plugins(
                    cfg["config_dir"], registry=registry, gate=gate, breaker=breaker, require_free_threaded=True,
                )
            self.assertEqual(err.exception.code, "core_poisoned_gil_enabled")
            self.assertEqual(registry.tool_descriptors(), ())

    def test_tampered_and_missing_signature_refused_before_exec(self) -> None:
        if os.name == "nt" and not _NATIVE_WIN32:
            self.skipTest("simulated windows lacks native Win32 kernel ACL backend")
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        marker_file = self.root / "ran.marker"
        src = f"open({str(marker_file)!r}, 'w').write('ran')\n" + _SIGNED_PLUGIN_SRC
        cfg = _write_signed_config(self.root / "cfg_tamper", src=src)
        sig_text = cfg["sig_path"].read_text(encoding="ascii").strip()
        flipped = ("00" if sig_text.startswith("ff") else "ff") + sig_text[2:]
        _write_protected_file(cfg["pkg_dir"], "manifest.sig", (flipped + "\n").encode("ascii"))

        fake_probe = FakeGilProbe([False])
        with mock.patch.object(xplug, "GilProbe", return_value=fake_probe):
            with self.assertRaises(SecurityRefused) as err:
                xplug.load_crossos_signed_plugins(cfg["config_dir"])
            self.assertEqual(err.exception.code, "signature_invalid")
            self.assertFalse(marker_file.exists())

            cfg["sig_path"].unlink()
            with self.assertRaises(SecurityRefused) as err2:
                xplug.load_crossos_signed_plugins(cfg["config_dir"])
            self.assertEqual(err2.exception.code, "signature_missing")
            self.assertFalse(marker_file.exists())

    def test_strict_install_json_validation_and_kernel_acl_refusals(self) -> None:
        if os.name == "nt" and not _NATIVE_WIN32:
            self.skipTest("simulated windows lacks native Win32 kernel ACL backend")
        if not signing.backend_available():
            self.skipTest(f"signing backend unavailable: {signing.unavailable_reason()}")
        marker = self.root / "acl_ran.marker"
        src = f"open({str(marker)!r}, 'w').write('ran')\n" + _SIGNED_PLUGIN_SRC
        cfg = _write_signed_config(self.root / "cfg_strict", src=src)
        orig_install = cfg["install_path"].read_bytes()
        base_doc = json.loads(orig_install.decode("utf-8"))
        fake_probe = FakeGilProbe([False])

        # 1. Strict install.json parity: unknown field, missing plugin_id (no KeyError), bad perms, bad signer_key_id, dup id.
        bad_docs = [
            {**base_doc, "extra_field": 1},
            {"trusted_keys": base_doc["trusted_keys"], "grants": [{"artifact_sha256": "a" * 64, "permissions": ["read"]}]},
            {"trusted_keys": base_doc["trusted_keys"], "grants": [{**base_doc["grants"][0], "permissions": ["root_exec"]}]},
            {"trusted_keys": base_doc["trusted_keys"], "grants": [{**base_doc["grants"][0], "signer_key_id": "bad-kid"}]},
            {"trusted_keys": base_doc["trusted_keys"], "grants": [base_doc["grants"][0], base_doc["grants"][0]]},
            {**base_doc, "pins": "not-a-dict"},
            {**base_doc, "authority_anchor": 123},
        ]
        with mock.patch.object(xplug, "GilProbe", return_value=fake_probe):
            for bad in bad_docs:
                _write_protected_file(cfg["plugins_root"], "install.json", json.dumps(bad).encode("utf-8"))
                with self.assertRaises(SecurityRefused) as err:
                    xplug.load_crossos_signed_plugins(cfg["config_dir"])
                self.assertEqual(err.exception.code, "plugin_install_config_invalid")
                self.assertFalse(marker.exists())
        _write_protected_file(cfg["plugins_root"], "install.json", orig_install)

        # 2. Kernel ACL / mode refusal on plugin.py, install.json, pkg_dir, and plugins_root BEFORE execution.
        with mock.patch.object(xplug, "GilProbe", return_value=fake_probe):
            if _NATIVE_WIN32:
                from recursion_core.win32 import _api as wapi

                sid = wapi.Api().current_user_sid()
                _widen_win32_dacl(str(cfg["artifact_path"]), sid)
                with self.assertRaises(SecurityRefused) as err_art:
                    xplug.load_crossos_signed_plugins(cfg["config_dir"])
                self.assertEqual(err_art.exception.code, "plugin_file_untrusted")
                self.assertFalse(marker.exists())

                _widen_win32_dacl(str(cfg["install_path"]), sid)
                with self.assertRaises(SecurityRefused) as err_inst:
                    xplug.load_crossos_signed_plugins(cfg["config_dir"])
                self.assertEqual(err_inst.exception.code, "plugin_file_untrusted")
                self.assertFalse(marker.exists())

                _widen_win32_dacl(str(cfg["plugins_root"]), sid)
                with self.assertRaises(SecurityRefused) as err_root:
                    xplug.load_crossos_signed_plugins(cfg["config_dir"])
                self.assertEqual(err_root.exception.code, "plugin_directory_untrusted")
                self.assertFalse(marker.exists())

                # Oversized signature file refused plugin_file_too_large before reading/allocating large buffer.
                cfg_big = _write_signed_config(self.root / "cfg_oversize", src=src)
                _write_protected_file(cfg_big["pkg_dir"], "manifest.sig", b"a" * (xplug._MAX_SIGNATURE_BYTES + 128))
                with self.assertRaises(SecurityRefused) as err_big:
                    xplug.load_crossos_signed_plugins(cfg_big["config_dir"])
                self.assertEqual(err_big.exception.code, "plugin_file_too_large")
                self.assertFalse(marker.exists())
            elif os.name != "nt":
                os.chmod(cfg["artifact_path"], 0o666)
                with self.assertRaises(SecurityRefused) as err_art:
                    xplug.load_crossos_signed_plugins(cfg["config_dir"])
                self.assertEqual(err_art.exception.code, "plugin_file_untrusted")
                self.assertFalse(marker.exists())
                os.chmod(cfg["artifact_path"], 0o600)

                os.chmod(cfg["install_path"], 0o666)
                with self.assertRaises(SecurityRefused) as err_inst:
                    xplug.load_crossos_signed_plugins(cfg["config_dir"])
                self.assertEqual(err_inst.exception.code, "plugin_file_untrusted")
                self.assertFalse(marker.exists())
                os.chmod(cfg["install_path"], 0o600)

                os.chmod(cfg["plugins_root"], 0o777)
                with self.assertRaises(SecurityRefused) as err_root:
                    xplug.load_crossos_signed_plugins(cfg["config_dir"])
                self.assertEqual(err_root.exception.code, "plugin_directory_untrusted")
                self.assertFalse(marker.exists())
                os.chmod(cfg["plugins_root"], 0o700)


class TestReplyQueueAndServerPoolRex(unittest.TestCase):
    def test_reply_queue_encodes_each_message_once_only(self) -> None:
        buf = io.BytesIO()
        writer = FrameWriter(buf)
        encode_calls = 0
        orig_encode = framing.encode

        def counting_encode(msg: dict) -> bytes:
            nonlocal encode_calls
            encode_calls += 1
            return orig_encode(msg)

        with (
            mock.patch.object(framing, "encode", side_effect=counting_encode),
            mock.patch("recursion_core.control.mcp.replies.encode", side_effect=counting_encode),
        ):
            rq = ReplyQueue(writer)
            rq.start()
            for idx in range(5):
                self.assertTrue(rq.offer({"jsonrpc": "2.0", "id": idx, "result": {"tools": [{"name": f"t{idx}"}]}}))
            rq.close()
        self.assertEqual(encode_calls, 5, f"expected 5 single encodes, got {encode_calls}")
        lines = buf.getvalue().decode("ascii").splitlines()
        self.assertEqual([json.loads(line)["id"] for line in lines], [0, 1, 2, 3, 4])

    def test_legacy_session_worker_pool_reuses_thread_and_joins_on_close(self) -> None:
        seen_tids: list[int] = []
        replies: list[dict] = []
        reply_cond = threading.Condition()

        class _Api:
            def call(self, _method: str, _params=None) -> dict:
                seen_tids.append(threading.get_ident())
                return {"code": "ok", "runs": []}

        def write_fn(msg: dict) -> None:
            with reply_cond:
                replies.append(msg)
                reply_cond.notify_all()

        session = server.LegacySession(_Api(), write_fn, max_in_flight=2, reserved_stop=1)
        session.receive(Frame(message={
            "jsonrpc": "2.0", "id": "init", "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
        }))
        for idx in range(1, 11):
            session.receive(Frame(message={
                "jsonrpc": "2.0", "id": idx, "method": "tools/call",
                "params": {"name": "recursion_run_list", "arguments": {"limit": 1}},
            }))
            with reply_cond:
                self.assertTrue(reply_cond.wait_for(lambda n=idx + 1: len(replies) >= n, 5.0))
        self.assertEqual(len(seen_tids), 10)
        self.assertLessEqual(len(set(seen_tids)), 2, f"expected pooled thread reuse, saw {len(set(seen_tids))} threads")
        workers_before = list(session._workers)
        self.assertGreaterEqual(len(workers_before), 1)
        session.close()
        self.assertEqual(len(session._workers), 0)
        for w in workers_before:
            self.assertFalse(w.is_alive())


class TestExtPluginsSchemaIsolation(unittest.TestCase):
    def test_precomputed_descriptor_is_cloned_and_isolated_from_mutations(self) -> None:
        reg = PluginToolRegistry()
        caller_schema = {
            "type": "object",
            "properties": {"tag": {"type": "string", "minLength": 1}},
            "required": ["tag"],
            "additionalProperties": False,
        }
        seen_args: list[dict] = []

        def mutating_handler(args: dict) -> dict:
            args["tag"] = "mutated_in_handler"
            seen_args.append(args)
            return {"ok": True}

        entry = reg.register_tool(
            plugin_id="iso",
            tool_name="check",
            handler=mutating_handler,
            declaration=polyglot_abi.Declaration(needs=("plugin.read",)),
            grant=polyglot_abi.HostGrant(capabilities=("plugin.read",)),
            input_schema=caller_schema,
        )
        self.assertIsNotNone(entry._advertised_descriptor)

        # Mutate caller's schema after registration -> must not affect registered entry.
        caller_schema["properties"]["injected"] = {"type": "string"}
        caller_schema["required"].append("injected")

        # Mutate returned Tool.descriptor and export_descriptor_dicts -> must not affect registry.
        td1 = reg.tool_descriptors()[0]
        td1.descriptor["title"] = "POISONED"
        td1.descriptor["inputSchema"]["properties"]["evil"] = {"type": "string"}
        td1.descriptor["inputSchema"]["required"].append("evil")

        ed1 = reg.export_descriptor_dicts()[0]
        ed1["descriptor"]["inputSchema"]["properties"]["evil2"] = {"type": "string"}

        td2 = reg.tool_descriptors()[0]
        self.assertNotEqual(td2.descriptor["title"], "POISONED")
        self.assertNotIn("injected", td2.input_schema["properties"])
        self.assertNotIn("evil", td2.input_schema["properties"])
        self.assertNotIn("evil2", td2.input_schema["properties"])
        self.assertEqual(td2.input_schema["required"], ["tag"])
        self.assertIn("approval_id", td2.input_schema["properties"])

        # Handler mutating its arguments copy must not mutate caller's arguments dict.
        call_args = {"tag": "original"}
        ans = reg.call({"mcp_name": entry.mcp_name, "arguments": call_args})
        self.assertEqual(ans["code"], "ok")
        self.assertEqual(call_args, {"tag": "original"})
        self.assertEqual(seen_args, [{"tag": "mutated_in_handler"}])


class TestLoaderVerifyPackageRex(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gv13a-ldr-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_verify_package_nested_valid_unlisted_and_digest_mismatch(self) -> None:
        pkg = self.root / "pkg"
        (pkg / "sub" / "deep").mkdir(parents=True)
        files_content = {
            "plugin.py": b"VALUE = 1\n",
            "sub/a.py": b"A = 2\n",
            "sub/b.py": b"B = 3\n",
            "sub/deep/c.py": b"C = 4\n",
        }
        manifest_files = []
        for rel, body in sorted(files_content.items()):
            fp = pkg / rel
            fp.write_bytes(body)
            manifest_files.append((rel, hashlib.sha256(body).hexdigest()))
        (pkg / "manifest.json").write_bytes(b"{}")
        (pkg / "manifest.sig").write_bytes(b"sig")

        # Valid package passes cleanly (exercising verified_folders cache, os.read digest, scandir iter_entries).
        sec_loader._verify_package(pkg, tuple(manifest_files))

        # Unlisted file in nested folder is refused.
        unlisted = pkg / "sub" / "extra.py"
        unlisted.write_bytes(b"# sneak\n")
        with self.assertRaises(SecurityRefused) as err_unlisted:
            sec_loader._verify_package(pkg, tuple(manifest_files))
        self.assertEqual(err_unlisted.exception.code, "package_file_unlisted")
        self.assertIn("sub/extra.py", err_unlisted.exception.detail)
        unlisted.unlink()

        # Digest mismatch on listed file is refused.
        (pkg / "sub" / "b.py").write_bytes(b"B = 999\n")
        with self.assertRaises(SecurityRefused) as err_digest:
            sec_loader._verify_package(pkg, tuple(manifest_files))
        self.assertEqual(err_digest.exception.code, "package_file_digest_mismatch")
        self.assertIn("sub/b.py", err_digest.exception.detail)
        (pkg / "sub" / "b.py").write_bytes(files_content["sub/b.py"])

        # Missing listed file is refused.
        (pkg / "sub" / "deep" / "c.py").unlink()
        with self.assertRaises(SecurityRefused) as err_missing:
            sec_loader._verify_package(pkg, tuple(manifest_files))
        self.assertEqual(err_missing.exception.code, "package_file_missing")
        self.assertIn("sub/deep/c.py", err_missing.exception.detail)

        # On native Win32, an unlisted junction in the package dir is refused.
        if _NATIVE_WIN32:
            import _winapi

            (pkg / "sub" / "deep" / "c.py").write_bytes(files_content["sub/deep/c.py"])
            ext_target = self.root / "outside"
            ext_target.mkdir()
            junc = pkg / "sneak_junc"
            _winapi.CreateJunction(str(ext_target), str(junc))
            self.addCleanup(lambda: os.path.exists(junc) and os.rmdir(junc))
            with self.assertRaises(SecurityRefused) as err_junc:
                sec_loader._verify_package(pkg, tuple(manifest_files))
            self.assertEqual(err_junc.exception.code, "package_file_unlisted")
            shutil.rmtree(str(junc)) if not os.path.isdir(junc) else os.rmdir(junc)


class TestRecursionLoopAdapterKeepAliveRex(unittest.TestCase):
    def test_adapter_reuses_egress_keep_alive_connection_and_closes_cleanly(self) -> None:
        import socket
        from recursion_core.routes import contract as rc
        from recursion_core.routes.engines import recursion_loop as rl

        body = (
            'data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}\n\n'
            'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
            "data: [DONE]\n\n"
        ).encode("ascii")
        resp = (
            f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
            f"Content-Length: {len(body)}\r\nConnection: keep-alive\r\n\r\n"
        ).encode("ascii") + body

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(8)
        srv.settimeout(0.05)
        stop = threading.Event()
        accepts = [0]

        def _serve() -> None:
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                accepts[0] += 1
                conn.settimeout(2.0)
                try:
                    buf = bytearray()
                    while not stop.is_set():
                        while b"\r\n\r\n" not in buf:
                            chunk = conn.recv(8192)
                            if not chunk:
                                return
                            buf.extend(chunk)
                        sep = buf.find(b"\r\n\r\n")
                        hdrs = bytes(buf[:sep]).decode("latin-1").lower()
                        cl = 0
                        for ln in hdrs.split("\r\n"):
                            if ln.startswith("content-length:"):
                                cl = int(ln.split(":", 1)[1].strip())
                        end = sep + 4 + cl
                        while len(buf) < end:
                            chunk = conn.recv(8192)
                            if not chunk:
                                return
                            buf.extend(chunk)
                        del buf[:end]
                        conn.sendall(resp)
                except OSError:
                    pass
                finally:
                    conn.close()

        th = threading.Thread(target=_serve, daemon=True)
        th.start()
        self.addCleanup(lambda: (stop.set(), srv.close(), th.join(2.0)))

        endpoint = f"http://127.0.0.1:{port}/v1/chat/completions"
        adapter = rl.RecursionLoopAdapter(
            lambda *a, **k: None, time.monotonic, lambda _c, _k: "", {}, endpoint=endpoint, local_engine="vllm",
        )
        self.addCleanup(adapter.close)
        for idx in range(5):
            req = {
                "contract": rc.CONTRACT_VERSION, "request_id": f"ka-{idx}", "tenant": "t1", "prompt": f"p-{idx}",
                "deadline_s": 10.0,
                "route": {
                    "engine": rl.ENGINE, "model": "local-vllm",
                    "connection": {"kind": "subscription", "id": "local:ka"}, "endpoint": endpoint,
                },
            }
            res = adapter.run(req, time.monotonic() + 10.0)
            self.assertEqual((res["status"], res["text"]), ("ok", "ok"), res)
        self.assertEqual(accepts[0], 1, f"expected 1 pooled TCP accept across 5 adapter runs, saw {accepts[0]}")
        broker = adapter._shared_broker
        self.assertIsNotNone(broker)
        adapter.close()
        assert broker is not None
        self.assertEqual(broker.pool.idle_count(), 0)


if __name__ == "__main__":
    unittest.main()
