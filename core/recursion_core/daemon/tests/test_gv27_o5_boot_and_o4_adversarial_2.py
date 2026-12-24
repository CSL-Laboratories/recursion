"""GV-27 signed plugin admission, readiness, cold imports and runtime parity."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import subprocess
import sys
import sysconfig
import tempfile
import textwrap
import threading
import time
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.daemon.tests.test_gv26a_o4_gil_and_o5_boot_diet import _gil_on
from recursion_core.events import db as events_db
from recursion_core.events.tests import sqlite_wal_stub
from recursion_core.hostos.persistence import is_native_win32, persistence_for
from recursion_core.plugin_security import (
    CoreHealth, PluginLoader, Refused, ReservedEffects, TrustStore, create_revocation_store,
)
from recursion_core.plugin_security._signature_policy import REQUIRE_SIGNED
from recursion_core.plugin_security.runtime import GilProbe, should_run_pre_exec_gil_gate
from recursion_core.plugin_security.signing import key_id
from recursion_core.plugin_security.tests.support import FakeGilProbe, Key, needs_crypto
from recursion_core.plugin_security.tests.test_manifest_v1 import sha, v1

CORE = Path(__file__).resolve().parents[3]
LINUX = sys.platform.startswith("linux")
SIMULATED_WINDOWS = os.name == "nt" and not is_native_win32()
FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))


def _gil_flags(enabled):
    return ["-X", f"gil={int(enabled)}"] if FREE_THREADED else []


def _boot_env():
    # Keep user routes, credentials and proxy settings out of the daemon under test.
    keys = ("PATH", "HOME", "SYSTEMROOT", "LOCALAPPDATA", "USERPROFILE", "TEMP", "TMP", "TMPDIR")
    return {key: os.environ[key] for key in keys if key in os.environ}


def _isolated(code, forbidden=(), *args, env=None):
    cmd = [sys.executable, "-I", "-S", "-B", *_gil_flags(False)]
    body = "import sys\nsys.path.insert(0, sys.argv[1])\n" + textwrap.dedent(code)
    if forbidden:
        # Even finding a dotted module can import its parent. Freeze the evidence first.
        body += f"\nsnapshot = frozenset(sys.modules)\nforbidden = {forbidden!r}\n"
        body += textwrap.dedent("""
            loaded = sorted(snapshot.intersection(forbidden))
            assert not loaded, loaded
            import importlib.util
            for name in forbidden:
                if name == "_colorize" and sys.version_info < (3, 13):
                    continue
                assert importlib.util.find_spec(name) is not None, name
        """)
    proc = subprocess.run([*cmd, "-c", body, str(CORE), *args], env=env,
                          capture_output=True, text=True, timeout=60)
    if proc.returncode:
        raise AssertionError(f"child exited {proc.returncode}\n{proc.stdout}{proc.stderr}")


class ShardCheckTests(unittest.TestCase):
    def test_share_2(self):
        relative = Path(__file__).resolve().relative_to(CORE).as_posix()
        self.assertEqual(zlib.crc32(relative.encode("utf-8")) % 6, 2)


@needs_crypto
class O4AdversarialMatrixTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv27-")))
        self.marker = self.root / "ran"
        self.source = f"with open({ascii(str(self.marker))}, 'ab') as f:\n    f.write(b'ran')\n".encode()
        self.key = Key()
        self.plugin_id = "demo.gv27"
        self.raw = v1(self.key.public, plugin_id=self.plugin_id, source=self.source,
                      permissions=(), files={"plugin.py": sha(self.source)})
        self.signature = self.key.sign(self.raw)
        self.trust = TrustStore({"dev": self.key.public})
        self.addCleanup(self.trust.close)

    def _loader(self, probe=None, *, trust=None):
        if probe is None:
            probe = FakeGilProbe([False]) if GilProbe().gil_enabled() else GilProbe()
        health = CoreHealth()
        loader = PluginLoader(trust or self.trust, {}, ReservedEffects(), health,
                              gil_probe=probe, signature_policy=REQUIRE_SIGNED)
        return loader, health

    def test_only_exact_fake_probe_can_defer_the_gate(self):
        class DerivedGil(GilProbe):
            pre_exec_check = False

        class DerivedFake(FakeGilProbe):
            pass

        class Wrapper:
            def gil_enabled(self):
                return GilProbe().gil_enabled()

        class Duck:
            pre_exec_check = False

            def gil_enabled(self):
                return True

        class SpoofedFake(Duck):
            pass

        module = "recursion_core.plugin_security.tests.support"
        SpoofedFake.__module__ = module
        SpoofedFake.__qualname__ = "FakeGilProbe"
        Forged = type("FakeGilProbe", (Duck,), {"__module__": module, "__qualname__": "FakeGilProbe"})
        self.assertIs(should_run_pre_exec_gil_gate(FakeGilProbe([False])), False)
        for probe in (GilProbe(), DerivedGil(), DerivedFake([True]), Wrapper(), Duck(), SpoofedFake(), Forged()):
            with self.subTest(probe=type(probe).__name__), _gil_on():
                self.assertIs(should_run_pre_exec_gil_gate(probe), True)
                loader, health = self._loader(probe)
                with self.assertRaises(Refused) as caught:
                    loader.load(self.raw, self.signature, self.source)
                self.assertEqual(caught.exception.code, "core_poisoned_gil_enabled")
                self.assertEqual(health.poisoned, f"gil_enabled_after_load:{self.plugin_id}")
                self.assertIn("compiled", [row["code"] for row in loader.last_findings])
                self.assertFalse(self.marker.exists())
                self.assertEqual(loader.active_plugins(), ())

    def test_signed_artifact_executes_once(self):
        loader, health = self._loader()
        loaded = loader.load(self.raw, self.signature, self.source)
        self.assertEqual((loaded.plugin_id, loaded.trust), (self.plugin_id, "signed"))
        self.assertEqual(self.marker.read_bytes(), b"ran")
        self.assertEqual(loader.active_plugins(), (loaded,))
        self.assertIsNone(health.poisoned)

    def _assert_refused(self, loader, code, signature, artifact, *, package_dir=None):
        with self.assertRaises(Refused) as caught:
            loader.load(self.raw, signature, artifact, package_dir=package_dir)
        self.assertEqual(caught.exception.code, code)
        self.assertFalse(self.marker.exists())
        self.assertEqual(loader.active_plugins(), ())
        self.assertNotIn("compiled", [row["code"] for row in loader.last_findings])
        return caught.exception.detail

    def test_unsigned_or_modified_input_never_executes(self):
        signature = bytearray.fromhex(self.signature)
        signature[0] ^= 1
        # Replace just the final newline. The modified artifact would still write the marker.
        changed = self.source[:-1] + b" "
        for case, sig, artifact, code in (
            ("absent", None, self.source, "signature_missing"),
            ("empty", "", self.source, "signature_invalid"),
            ("artifact", self.signature, changed, "artifact_digest_mismatch"),
            ("signature", signature.hex(), self.source, "signature_invalid"),
        ):
            with self.subTest(case=case):
                loader, health = self._loader()
                self._assert_refused(loader, code, sig, artifact)
                self.assertIsNone(health.poisoned)

    def test_revocation_invalidates_cached_verification_and_survives_reopen(self):
        path = str(self.root / "revoked.sqlite3")
        create_revocation_store(path)
        kid = key_id(self.key.public)
        for first_open in (True, False):
            with closing(TrustStore({"dev": self.key.public}, revocation_store=path)) as trust:
                loader, _ = self._loader(trust=trust)
                if first_open:
                    verified = loader.verify_signed_manifest(self.raw, self.signature)
                    self.assertEqual(verified[1:3], ("signed", kid))
                    loader.revoke_key(kid)
                self.assertEqual(trust.generation(kid), 1)
                reason = self._assert_refused(loader, "signature_invalid", self.signature, self.source)
                self.assertEqual(reason, "signer_key_revoked")

    def test_signed_package_refuses_unlisted_file(self):
        package = self.root / "package"
        package.mkdir(mode=0o700)
        for name, data in (("plugin.py", self.source), ("manifest.json", self.raw),
                           ("manifest.sig", self.signature.encode()), ("sneaky.py", b"pass\n")):
            path = package / name
            path.write_bytes(data)
            if os.name != "nt":
                path.chmod(0o600)
        loader, _ = self._loader()
        detail = self._assert_refused(loader, "package_file_unlisted", self.signature,
                                      self.source, package_dir=package)
        self.assertIn("sneaky.py", detail)


@unittest.skipIf(SIMULATED_WINDOWS, "local-serve needs a native transport")
class P21ReadinessTelemetryTests(unittest.TestCase):
    def setUp(self):
        if events_db.sqlite_wal_affected(sqlite_wal_stub.FOUND):
            self.skipTest("SQLite WAL refusal")

    def _serve(self, *, once, enabled):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="gv27-")))
        cmd = [sys.executable, "-X", "utf8", "-B", *_gil_flags(enabled),
               "-m", "recursion_core._entrypoints", "local-serve"]
        if once:
            cmd.append("--once")
        cmd.extend(["--state-dir", str(root / "state"), "--runtime-dir", str(root / "rt"),
                    "--config-dir", str(root / "config")])
        env = dict(_boot_env(), PYTHONPATH=str(CORE))
        with ThreadPoolExecutor(max_workers=1) as reader, subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding="utf-8", cwd=root, env=env,
        ) as child:
            try:
                line = reader.submit(child.stdout.readline).result(timeout=30)
                extra_out, err = child.communicate(timeout=15)
                self.assertEqual(child.returncode, 0, line + extra_out + err)
                self.assertTrue(line, "no readiness line")
                ready = json.loads(line)
                self.assertEqual(ready["code"], "ok")
                self.assertIs(type(ready["gil_enabled"]), bool)
                self.assertIs(ready["gil_enabled"], enabled)
            finally:
                if child.poll() is None:
                    child.kill()

    def test_once_reports_child_gil_state(self):
        for enabled in ((False, True) if FREE_THREADED else (True,)):
            with self.subTest(gil_enabled=enabled):
                self._serve(once=True, enabled=enabled)

    def test_immediate_stdin_eof_after_readiness(self):
        self._serve(once=False, enabled=GilProbe().gil_enabled())


class Gv27ColdBootDietTests(unittest.TestCase):
    @unittest.skipUnless(LINUX, "Linux local-serve import budget")
    def test_vllm_local_serve_once(self):
        if events_db.sqlite_wal_affected(sqlite_wal_stub.FOUND):
            self.skipTest("SQLite WAL refusal")
        env = dict(_boot_env(), RECURSION_LOOP_LOCAL_ENGINE="vllm", RECURSION_LOOP_MODEL="local-vllm",
                   RECURSION_LOOP_ENDPOINT="http://127.0.0.1:1/v1/chat/completions")
        with tempfile.TemporaryDirectory(prefix="gv27-") as root:
            _isolated("""
                from recursion_core import _entrypoints
                root = sys.argv[2]
                rc = _entrypoints.main(["local-serve", "--once", "--state-dir", root + "/state",
                                        "--runtime-dir", root + "/rt", "--config-dir", root + "/config"])
                assert rc == 0, rc
            """, (
                "secrets", "random", "hmac", "ssl", "ipaddress", "decimal", "tempfile", "shutil",
                "tomllib", "urllib", "urllib.parse", "logging", "traceback", "_colorize",
                "recursion_core.child_env.policy", "recursion_core.child_env.egress_broker",
                "recursion_core.shown_address", "recursion_core.approvals.effects",
                "recursion_core.events.turnlog", "recursion_core.routes._mcp_fs",
                "recursion_core.routes._mcp_inject", "recursion_core.routes.compaction_guard",
                "recursion_core.routes.prompt_cache_plan", "recursion_core.plugin_security.approval",
                "recursion_core.workspace._flight_control", "recursion_core.workspace._flight_schema",
                "recursion_core.workspace.flight_recorder",
            ), root, env=env)

    def test_loopback_validation_stays_cold(self):
        _isolated("""
            from recursion_core.child_env.egress_broker import validate_egress
            target = validate_egress("http://127.0.0.1:8080/v1/chat/completions", env={})
            assert target.transport == "loopback_http"
            assert target.resolved_ips == ("127.0.0.1",)
            assert (target.port, target.path) == (8080, "/v1/chat/completions")
        """, ("ssl", "ipaddress", "tempfile", "shutil", "urllib",
              "recursion_core.child_env.policy", "recursion_core.shown_address"))

    def test_dir_advertises_exports_without_resolving_them(self):
        # Some of these modules are themselves lazy dependencies of others.
        cases = (
            ("events.hooks", "turnlog turn_codec TurnLog TurnConflict EffectTicket Resumed TurnLogRefusal",
             ("recursion_core.events.turnlog", "recursion_core.events.turn_codec")),
            ("approvals.model", "effects EffectRefused", ("recursion_core.approvals.effects",)),
            ("child_env.egress_broker", "ssl ipaddress _METADATA_V4 _policy _PROXY_CHECKS shown_address "
             "PeerCred get_peer_cred Path",
             ("ssl", "ipaddress", "recursion_core.child_env.policy", "recursion_core.shown_address",
              "recursion_core.control_transport.peercred", "pathlib")),
            ("routes._mcp_inject", "tempfile write_ephemeral_config cleanup_ephemeral_paths "
             "read_verified_ephemeral_json validate_ephemeral_grok_home",
             ("tempfile", "recursion_core.routes._mcp_fs")),
            ("routes.engines.recursion_loop", "cg pcp sp u DEFAULT_WATERMARKS CombinedCancel LocalUdsClient "
             "EgressPolicy DirectLoopMcpBridge datetime timezone",
             ("recursion_core.routes.compaction_guard", "recursion_core.routes.prompt_cache_plan",
              "recursion_core.routes.serving_profile", "recursion_core.routes.usage",
              "recursion_core.routes.engines._loop_helpers", "recursion_core.routes.engines.local_uds",
              "recursion_core.child_env.egress_broker", "recursion_core.routes._mcp_inject", "datetime")),
            ("workspace._flight_schema", "replay split_rubric",
             ("recursion_core.workspace.replay", "recursion_core.workspace.split_rubric")),
        )
        for module, names, backing in cases:
            with self.subTest(module=module):
                _isolated("""
                    from importlib import import_module
                    module = import_module("recursion_core." + sys.argv[2])
                    expected = set(sys.argv[3].split())
                    advertised = set(dir(module))
                    assert expected <= advertised, expected - advertised
                    bound = expected.intersection(vars(module))
                    assert not bound, bound
                """, backing, module, names)

    def test_postponed_type_hints_and_copied_constants(self):
        _isolated("""
            import typing
            from recursion_core.events import hooks
            from recursion_core.child_env import egress_broker as broker
            from recursion_core.routes.engines import local_uds, recursion_loop as loop

            # Resolve annotations before importing the types for comparison.
            def hints(fn):
                return typing.get_type_hints(fn)

            opened = hints(hooks.open_turnlog)
            appended = hints(hooks.append_flight_turn)
            peer = hints(broker.verify_uds_peer)
            client = hints(local_uds.LocalUdsClient.__init__)
            config = hints(loop.DirectLoopConfig.__init__)
            session = hints(loop.DirectLoopSession.__init__)

            import ssl
            from recursion_core.control_transport.peercred import PeerCred
            from recursion_core.events import turnlog
            from recursion_core.routes import compaction_guard, prompt_cache_plan, serving_profile
            from recursion_core.routes._mcp_inject import DirectLoopMcpBridge

            assert opened["return"] is hints(hooks.bind_turnlog)["return"] is turnlog.TurnLog
            assert hints(hooks.turnlog_of)["return"] == turnlog.TurnLog | None
            assert appended["log_handle"] is turnlog.TurnLog
            assert appended["ticket"] == turnlog.EffectTicket | None
            assert peer["return"] is PeerCred
            assert hints(broker._default_ssl_context)["return"] is ssl.SSLContext
            assert hints(broker._wrap_tls)["ctx"] is ssl.SSLContext
            assert client["ssl_context"] == ssl.SSLContext | None
            for fn in (local_uds._release_or_shut, broker.EgressBroker.open_socket,
                       broker.EgressBroker.release_socket, broker.EgressBroker._pool_key):
                assert hints(fn)["ssl_context"] == ssl.SSLContext | None, fn
            for resolved in (config, hints(loop.RecursionLoopAdapter.__init__)):
                assert resolved["serving_profile"] == serving_profile.Profile | str | None
                assert resolved["watermarks"] is compaction_guard.CompactionWatermarks
                assert resolved["plan_settings"] is prompt_cache_plan.PlanSettings
                assert resolved["egress_policy"] is broker.EgressPolicy
                assert resolved["stream_limits"] is local_uds.StreamLimits
            assert session["client"] == local_uds.LocalUdsClient | None
            assert session["mcp_bridge"] == DirectLoopMcpBridge | None
            assert hints(loop.run_direct_turn)["auth_provider"] == broker.AuthProvider | None

            from recursion_core.approvals import queue
            from recursion_core.child_env import policy
            from recursion_core.daemon import _crossos_store
            from recursion_core.plugin_security import approval
            assert queue.APPROVAL_DEADLINE_SECONDS == approval.APPROVAL_DEADLINE_SECONDS
            assert _crossos_store._STORE_FILE == hooks.STORE_FILE
            assert broker._PROXY_PROBE_KEYS == (*policy.VALUE_URLS, *policy.VALUE_ALL_PROXY, *policy.NO_PROXY_NAMES)
        """, ("recursion_core.routes._mcp_fs",))


class Gv27RuntimeParityAndConcurrencyTests(unittest.TestCase):
    def test_loopback_addresses_and_refusals(self):
        from recursion_core.child_env.egress_broker import EgressBroker, EgressRefused, validate_egress

        for host, ip in (("127.0.0.1", "127.0.0.1"), ("localhost", "127.0.0.1"), ("[::1]", "::1")):
            with self.subTest(host=host):
                target = validate_egress(f"http://{host}:8080/v1/chat/completions", env={})
                self.assertEqual(target.transport, "loopback_http")
                self.assertEqual((target.host, target.port), (host.strip("[]"), 8080))
                self.assertEqual(target.resolved_ips, (ip,))
                self.assertFalse(target.proxy_required)

        for url, cause in (
            ("http://169.254.169.254/", "plaintext_http_refused"),
            ("http://10.0.0.1/", "plaintext_http_refused"),
            ("https://169.254.169.254/", "ssrf_metadata_refused"),
            ("https://10.0.0.1/", "ssrf_private_ip_refused"),
            ("https://evil.example/", "https_host_not_allowlisted"),
        ):
            with self.subTest(url=url):
                with self.assertRaises(EgressRefused) as caught:
                    validate_egress(url, env={}, resolver=lambda *_: self.fail("unexpected DNS"))
                self.assertEqual(caught.exception.cause, cause)

        # Validation flags a well-formed proxy. The broker must refuse before dialing.
        env = {"HTTP_PROXY": "http://bad:8080"}
        url = "http://127.0.0.1:8080/"
        with EgressBroker() as broker:
            self.assertTrue(broker.validate(url, env=env).proxy_required)
            with self.assertRaises(EgressRefused) as caught:
                broker.open_socket(url, env=env)
            self.assertEqual(caught.exception.cause, "proxy_not_supported")

    def test_target_repr_redacts_origin(self):
        from recursion_core.child_env.egress_broker import EgressTarget

        origin = "https://sample:private-pass@example.org/private-path?private-query"
        shown = repr(EgressTarget("https", "https", "example.org", 443, "/private-path", origin))
        self.assertIn("example.org", shown)
        self.assertIn("<sign-in hidden>", shown)
        self.assertNotIn("private-", shown)
        self.assertNotIn("sample", shown)

    def _check_runs_db(self, registry):
        conn = registry._conn
        self.assertEqual(conn.execute("PRAGMA user_version").fetchone(), (1,))
        self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone(), ("wal",))
        self.assertEqual(conn.execute("PRAGMA synchronous").fetchone(), (2,))
        columns = [row[1] for row in conn.execute("PRAGMA table_info(crossos_run_meta)")]
        self.assertIn("member_pids_json", columns)

    @unittest.skipIf(SIMULATED_WINDOWS, "registry requires native file ownership checks")
    def test_legacy_run_registry_upgrade_and_warm_reopen(self):
        from recursion_core.daemon import _crossos_store as store
        from recursion_core.daemon._crossos_registry import DurableLocalRunRegistry

        if events_db.sqlite_wal_affected(sqlite_wal_stub.FOUND):
            self.skipTest("SQLite WAL refusal")
        tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="gv27-"))
        state = persistence_for(sys.platform).verify_state_root(tmp, create=True, repair=True).path
        path = Path(state) / "crossos_runs.sqlite3"
        if is_native_win32():
            # Give the legacy database the same protected DACL as an installed one.
            api, folder, sid, owners, sddl = store._win32_open_verified_folder(state)
            try:
                store._win32_harden_file_dacl(api, folder, path.name, sid, owners, sddl, create_if_missing=True)
            finally:
                api.release_handle(folder)
        else:
            path.touch(mode=0o600)
        with closing(sqlite3.connect(path)) as legacy:
            legacy.executescript("""
                CREATE TABLE crossos_runs (
                    run_id TEXT PRIMARY KEY NOT NULL, record_json TEXT NOT NULL, updated_at REAL NOT NULL);
                CREATE TABLE crossos_run_meta (
                    run_id TEXT PRIMARY KEY NOT NULL, pid INTEGER, process_create_time TEXT, pgid INTEGER,
                    cgroup TEXT, observed_json TEXT, result_json TEXT, exit_code INTEGER, updated_at REAL NOT NULL);
                PRAGMA user_version=0;
            """)
            self.assertEqual(legacy.execute("PRAGMA user_version").fetchone(), (0,))
            self.assertNotIn("member_pids_json", [r[1] for r in legacy.execute("PRAGMA table_info(crossos_run_meta)")])

        rid = "run-gv27db1"
        with closing(DurableLocalRunRegistry(state)) as registry:
            self.assertEqual(Path(registry.db_path), path)
            self._check_runs_db(registry)
            saved = registry.put({"run_id": rid, "tenant": "t1", "engine": "recursion_loop", "state": "running",
                                  "started_at": 1.0, "cgroup": None, "stop": None, "start_key": None})
            registry.save_member_pids(rid, [(42, "created")])
        with closing(DurableLocalRunRegistry(state)) as warm:
            self._check_runs_db(warm)
            self.assertEqual(warm.get(rid), saved)
            self.assertEqual(warm.get_meta(rid)["member_pids"], [(42, "created")])

    def _service(self, state_dir, **kwargs):
        from recursion_core.workspace.hooks import WorkspaceFlightService

        svc = WorkspaceFlightService(**kwargs)
        svc.start(SimpleNamespace(state_dir=state_dir))
        self.addCleanup(svc.stop)
        self.assertTrue(svc.ready)
        self.assertIsNone(svc._flight_ctrl)
        return svc

    def _buffer_start(self, svc):
        params = {"engine": "recursion_loop", "tenant": "t1", "prompt": "hi"}
        run = {"run_id": "run-gv27buf1", "tenant": "t1", "engine": "recursion_loop", "state": "running"}
        svc._on_run_event("run.start", params, {"code": "started", "run": run})
        self.assertIsNone(svc._flight_ctrl)
        self.assertEqual(len(svc._pending_flight_events), 1)
        # The observer must keep its own snapshot while the caller reuses the response.
        run["run_id"] = "run-changed"

    def _assert_recorded(self, svc):
        listed = svc.dispatch("flight.list", {})
        self.assertIsNotNone(svc._flight_ctrl)
        self.assertEqual(svc._pending_flight_events, [])
        self.assertEqual(svc._pending_flight_bytes, 0)
        self.assertEqual(listed["code"], "ok", listed)
        self.assertEqual([row["bundle_id"] for row in listed["bundles"]], ["run-gv27buf1"])
        self.assertEqual(listed["bundles"][0]["source"], "daemon_run")

    def test_first_flight_list_replays_buffered_start(self):
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        svc = self._service(state)
        self._buffer_start(svc)
        self._assert_recorded(svc)
        result = svc.dispatch("flight.record", {"mode": "query", "run_id": "run-gv27buf1"})
        self.assertTrue(result["active"])
        self.assertTrue(result["recorded"])

    def test_deferred_start_reaches_disk_without_a_result_or_query(self):
        from recursion_core.workspace import hooks

        self.assertEqual(hooks._FLIGHT_DEFER_FLUSH_S, 1.0)
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        svc = self._service(state)
        self._buffer_start(svc)
        path = state / "flight" / "bundles" / "run-gv27buf1.json"
        deadline = time.monotonic() + 10
        while not path.is_file() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(path.is_file(), "deferred flight write never reached disk")
        doc = json.loads(path.read_bytes())
        self.assertEqual(doc["bundle_id"], "run-gv27buf1")
        self.assertEqual(doc["bundle"]["run_id"], "run-gv27buf1")
        self._assert_recorded(svc)

    def test_stop_flushes_buffered_start_to_disk(self):
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        svc = self._service(state)
        self._buffer_start(svc)
        timer = svc._defer_thread
        self.assertTrue(timer.is_alive())
        svc.stop()
        self.assertFalse(timer.is_alive())
        self.assertTrue(svc._defer_thread is None or not svc._defer_thread.is_alive())
        self.assertNotIn("workspace-flight-defer", [t.name for t in threading.enumerate()])
        self.assertFalse(svc.ready)
        self.assertIsNotNone(svc._flight_ctrl)
        self.assertEqual(svc._pending_flight_events, [])
        self.assertEqual(svc._pending_flight_bytes, 0)
        self.assertTrue((state / "flight" / "bundles" / "run-gv27buf1.json").is_file())
        self._assert_recorded(self._service(state))

    def test_stop_waits_for_admitted_deferred_drain(self):
        from recursion_core.workspace import hooks
        from recursion_core.workspace._flight_handlers import PrelimBundleQueue

        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        svc = self._service(state)
        entered, release, stopping = threading.Event(), threading.Event(), threading.Event()
        original = PrelimBundleQueue.drain

        def drain(queue, *args, **kwargs):
            if threading.current_thread().name == "workspace-flight-defer":
                entered.set()
                release.wait(10)
            else:
                stopping.set()
            original(queue, *args, **kwargs)

        with (patch.object(hooks, "_FLIGHT_DEFER_FLUSH_S", 0), patch.object(PrelimBundleQueue, "drain", drain),
              ThreadPoolExecutor(max_workers=1) as pool):
            svc._on_run_event("run.start", {"engine": "recursion_loop"},
                              {"code": "started", "run": {"run_id": "run-gv27buf1"}})
            try:
                self.assertTrue(entered.wait(5))
                timer = svc._defer_thread
                stop = pool.submit(svc.stop)
                self.assertTrue(stopping.wait(5))
                self.assertFalse(stop.done())
            finally:
                release.set()
            stop.result(timeout=10)
        self.assertFalse(timer.is_alive())
        self.assertEqual(svc._inflight_ops, 0)
        self.assertTrue((state / "flight" / "bundles" / "run-gv27buf1.json").is_file())

    def test_large_prompt_forces_immediate_replay_and_keeps_both_starts(self):
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        svc = self._service(state, max_cache_ram_bytes=8192)
        self._buffer_start(svc)
        self.assertGreater(svc._pending_flight_bytes, 0)
        svc._on_run_event("run.start", {"engine": "recursion_loop", "prompt": "x" * 5000},
                          {"code": "started", "run": {"run_id": "run-gv27buf2"}})
        self.assertIsNotNone(svc._flight_ctrl)
        self.assertEqual(svc._pending_flight_events, [])
        self.assertEqual(svc._pending_flight_bytes, 0)
        listed = svc.dispatch("flight.list", {})
        self.assertCountEqual([row["bundle_id"] for row in listed["bundles"]], ["run-gv27buf1", "run-gv27buf2"])

    def test_interrupted_replay_keeps_unfinished_starts_ahead_of_new_arrivals(self):
        from recursion_core.workspace import hooks
        from recursion_core.workspace._flight_control import DaemonFlightController

        svc = self._service(Path(self.enterContext(tempfile.TemporaryDirectory())))
        original = DaemonFlightController.on_run_event
        seen = []

        def start(n):
            svc._on_run_event("run.start", {"engine": "recursion_loop"},
                              {"code": "started", "run": {"run_id": f"run-gv27buf{n}"}})

        def replay(ctrl, method, params, answer):
            seen.append(answer["run"]["run_id"])
            if len(seen) == 2:
                start(4)
                raise KeyboardInterrupt
            original(ctrl, method, params, answer)

        with (patch.object(hooks, "_FLIGHT_DEFER_FLUSH_S", 60),
              patch.object(DaemonFlightController, "on_run_event", replay)):
            for n in (1, 2, 3):
                start(n)
            with self.assertRaises(KeyboardInterrupt):
                svc._ensure_flight()
            self.assertFalse(svc._replaying_flight_events)
            pending = svc._pending_flight_events
            self.assertEqual([event[2]["run"]["run_id"] for event in pending],
                             ["run-gv27buf2", "run-gv27buf3", "run-gv27buf4"])
            self.assertEqual(svc._pending_flight_bytes, sum(
                hooks._approx_payload_bytes(event, limit=hooks._MAX_PENDING_FLIGHT_BYTES) for event in pending
            ))
            svc._ensure_flight()
        self.assertEqual(seen, ["run-gv27buf1", "run-gv27buf2", "run-gv27buf2", "run-gv27buf3", "run-gv27buf4"])
        self.assertEqual(svc._pending_flight_bytes, 0)
        self.assertEqual(svc.dispatch("flight.list", {})["total_count"], 4)

    def test_failed_build_during_stop_still_shuts_down_recorders_and_timer(self):
        svc = self._service(Path(self.enterContext(tempfile.TemporaryDirectory())))
        recorder = svc.recorder("gv27", turnlog_dir=None)
        self._buffer_start(svc)
        timer = svc._defer_thread
        with patch.object(svc, "_ensure_flight", side_effect=RuntimeError("build failed")):
            with self.assertRaisesRegex(RuntimeError, "build failed"):
                svc.stop()
        self.assertFalse(timer.is_alive())
        self.assertIsNone(svc._defer_cancel)
        self.assertFalse(svc._ready or svc._started)
        self.assertTrue(svc._stopping)
        self.assertIsNone(svc._start_context)
        self.assertEqual(svc._pending_flight_events, [])
        self.assertEqual(svc._pending_flight_bytes, 0)
        self.assertEqual(svc._recorders, {})
        self.assertTrue(recorder._stopped)

    def test_idle_stop_keeps_controller_cold(self):
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        svc = self._service(state)
        svc.stop()
        self.assertIsNone(svc._flight_ctrl)
        self.assertFalse((state / "flight").exists())

    def test_frozen_slotted_records(self):
        from recursion_core.child_env.egress_broker import EgressPolicy, EgressTarget
        from recursion_core.hostos.persistence import ServicePlan, StateRootCheck
        from recursion_core.routes.engines.recursion_loop import DirectLoopConfig
        from recursion_core.sessions.store import SessionRecord, SubagentRecord, ThreadMessage

        session = SessionRecord("s1", "t1", "recursion_loop", "recursion", "active", ({"text": "hi"},), 1., 2.)
        sub = SubagentRecord("a1", "r1", "t1", "t2", "codex", "openai", "reader", "hi", 1,
                             "completed", {"items": [1]}, None, 1., 2.)
        msg = ThreadMessage("m1", "t1", "a1", "a2", "openai", "recursion", "hi", 1, 2.)
        plan = ServicePlan("linux", "systemd", "install", "demo", (("start", "demo"),),
                           "unit", "text", "state", "lock", "ok")
        root = StateRootCheck("linux", "state", "posix", True, False, "owner")
        target = EgressTarget("loopback_http", "http", "localhost", 80, "/", "http://localhost")
        policy = EgressPolicy()
        config = DirectLoopConfig(endpoint="http://localhost")
        for record in (session, sub, msg, plan, root, target, policy, config):
            with self.subTest(record=type(record).__name__):
                self.assertFalse(hasattr(record, "__dict__"))
                twin = copy.copy(record)
                self.assertIsNot(twin, record)
                self.assertEqual(twin, record)
                field = record.__slots__[0]
                with self.assertRaises(AttributeError):
                    setattr(record, field, None)
                with self.assertRaises(AttributeError):
                    delattr(record, field)

        for record, field, value in ((session, "revision", 2), (sub, "status", "failed"), (msg, "seq", 2),
                                     (target, "port", 8080), (policy, "allow_https", False)):
            with self.subTest(field=field):
                changed = record._replace(**{field: value})
                self.assertIs(type(changed), type(record))
                self.assertNotEqual(changed, record)
                self.assertEqual(getattr(changed, field), value)
                self.assertEqual(changed._replace(**{field: getattr(record, field)}), record)

        turns = session.to_dict()["turns"]
        self.assertEqual(turns, [{"text": "hi"}])
        turns[0]["text"] = "other"
        self.assertEqual(session.turns[0]["text"], "hi")
        sub.to_dict()["result"]["items"].append(2)
        self.assertEqual(sub.result, {"items": [1]})
        self.assertEqual(msg.to_dict()["body"], "hi")
        self.assertEqual(plan.to_dict()["commands"], [["start", "demo"]])
        self.assertEqual(root.to_dict(), dict(platform="linux", path="state", acl_backend="posix",
                                              verified=True, repaired=False, owner="owner"))
        self.assertEqual(config, DirectLoopConfig(endpoint="http://localhost"))
        self.assertNotEqual(config, DirectLoopConfig(endpoint="http://other"))

    def test_tracked_run_factories_and_observation_dict(self):
        from recursion_core.daemon._crossos_killtree import TrackedRun
        from recursion_core.daemon._crossos_registry import CrossOSObservedRow

        run = TrackedRun("run-1", "cg")
        self.assertFalse(hasattr(run, "__dict__"))
        twin = TrackedRun("run-1", "cg", io_lock=run.io_lock)
        self.assertEqual(run, twin)
        self.assertIsNot(run.io_lock, TrackedRun("run-1", "cg").io_lock)
        run.adopted_win32_handles.append(9)
        self.assertEqual(twin.adopted_win32_handles, [])
        self.assertNotEqual(run, twin)
        run.exit_code = 0
        self.assertNotIn("io_lock", repr(run))
        row = CrossOSObservedRow("terminated", "done", run.cgroup, exit_code=run.exit_code)
        self.assertEqual(asdict(row), dict(state="terminated", detail="done", unit="cg",
                                           stop_requested=False, exit_code=0))

    def test_loop_runtime_observes_patches_before_and_after_lazy_resolution(self):
        _isolated("""
            from unittest.mock import patch
            from recursion_core.routes.engines import recursion_loop as loop

            assert "LocalUdsClient" not in vars(loop)
            with patch.object(loop, "LocalUdsClient", create=True) as client:
                assert loop._rt.LocalUdsClient is client
            from recursion_core.routes.engines.local_uds import LocalUdsClient
            assert loop._rt.LocalUdsClient is loop.LocalUdsClient is LocalUdsClient

            from recursion_core.routes.engines._loop_helpers import combine_cancel
            assert loop._rt.combine_cancel is loop.combine_cancel is combine_cancel
            with patch.object(loop, "combine_cancel") as combine:
                assert loop._rt.combine_cancel is combine
            assert loop._rt.combine_cancel is loop.combine_cancel is combine_cancel
        """)

    def test_eight_threads_publish_one_value_per_lazy_export(self):
        # A fresh interpreter guarantees cold exports even after other tests have resolved them.
        _isolated("""
            import threading
            from concurrent.futures import ThreadPoolExecutor
            from recursion_core.approvals import model
            from recursion_core.child_env import egress_broker as broker
            from recursion_core.events import hooks
            from recursion_core.routes.engines import recursion_loop as loop
            from recursion_core.workspace.hooks import WorkspaceFlightService

            service = WorkspaceFlightService()
            service.start(None)
            barrier = threading.Barrier(8, timeout=15)
            exports = ((broker, "_METADATA_V4"), (broker, "_PROXY_CHECKS"), (loop, "DEFAULT_WATERMARKS"),
                       (hooks, "TurnLog"), (model, "EffectRefused"))
            for module, name in exports:
                assert name not in vars(module), name
            assert service._flight_ctrl is None

            def resolve(_):
                values = []
                for module, name in exports:
                    barrier.wait()
                    values.append(getattr(module, name))
                barrier.wait()
                values.append(service._ensure_flight())
                return values

            try:
                with ThreadPoolExecutor(max_workers=8) as pool:
                    rows = list(pool.map(resolve, range(8)))
                from recursion_core.approvals import effects
                from recursion_core.events import turnlog
                from recursion_core.workspace._flight_control import DaemonFlightController
                assert hooks.TurnLog is turnlog.TurnLog
                assert model.EffectRefused is effects.EffectRefused
                assert loop.DirectLoopConfig().watermarks is loop.DEFAULT_WATERMARKS
                assert str(broker._METADATA_V4[0]) == "169.254.169.254/32"
                assert isinstance(service._flight_ctrl, DaemonFlightController)
                expected = [vars(module)[name] for module, name in exports] + [service._flight_ctrl]
                for row in rows:
                    for index, value in enumerate(expected):
                        assert row[index] is value, index
            finally:
                service.stop()
        """)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
