"""Regression coverage for launcher ownership, grant lifetime and session isolation."""
from __future__ import annotations

import io, json, os, sqlite3, stat, tempfile, threading, unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from unittest import mock

from recursion_core import daemon
from recursion_core.control.mcp import _ext_dispatch as ext, _ext_recovery as recovery
from recursion_core.daemon import _crossos_launcher as cross, _in_process_launcher as local
from recursion_core.daemon import _inproc_fastpath as fast, _mcp_grants as grants, _registry as registry
from recursion_core.daemon._run_context import RunContext, bound_run
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.routes import _mcp_fs, contract
from recursion_core.routes._mcp_inject import McpInjectionError
from recursion_core.sessions.store import SessionError, SessionStore
from recursion_core.sessions.subagents import CrossFamilyOrchestrator

class Grants(unittest.TestCase):
    folder = "recursion-mcp-" + "a" * 24
    def test_lineage_components(self):
        folder = self.folder
        valid = f"/tmp/{folder}/lineage.grant"
        check = grants.validate_ephemeral_lineage_path
        self.assertEqual(check(valid, expected_dir=f"/tmp/{folder}"), valid)
        for path in (rf"C:\tmp\{folder}\lineage.grant", rf"\\?\C:\tmp\{folder}\lineage.grant",
                     f"C:/tmp/{folder}/lineage.grant"):
            self.assertEqual(check(path), path)
        for path in ("//server/share" + valid, "/tmp/." + valid, "/tmp/.." + valid,
                     "/tmp/" + valid, "C:\\mixed" + valid, valid + "/", valid + "\0",
                     "\\\\server\\share" + valid.replace("/", "\\"), "C:/../dir" + valid):
            with self.subTest(path=path), self.assertRaises(McpInjectionError):
                check(path)
        for suffix in ("/", "\\", "/.", "/../" + folder):
            with self.subTest(suffix=suffix), self.assertRaises(McpInjectionError):
                check(valid, expected_dir=f"/tmp/{folder}" + suffix)

    def _check_posix_bundle(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "real").mkdir(mode=0o700)
        (root / "target").mkdir(mode=0o700)
        (root / "sym").symlink_to("real")
        (root / "real" / "link").symlink_to("../target")
        base = root / "sym" / "link" / "inner"
        base.mkdir(mode=0o700)
        check = grants.validate_ephemeral_lineage_path
        folder, _, path = _mcp_fs.write_ephemeral_bundle(
            str(base), "config.json", lambda p: check(p).encode(), lineage_grant="a" * 64)
        self.assertEqual(check(path, expected_dir=folder), path)
        for mode in (0o770, 0o777):
            (root / "real").chmod(mode)
            with self.subTest(mode=mode), self.assertRaisesRegex(McpInjectionError, "mcp_lineage_untrusted_path"):
                check(path)

    def test_link_trust_boundaries(self):
        if os.name != "nt":
            self._check_posix_bundle()
        link = Path(Path.cwd().anchor) / "sym" / "link"
        leaf = link / self.folder / "lineage.grant"
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=7)
        symlink = SimpleNamespace(st_mode=stat.S_IFLNK, st_uid=7)
        nodes = {link.parent: symlink, link: symlink, leaf: SimpleNamespace(st_mode=stat.S_IFREG)}
        platform = SimpleNamespace(name="posix", sep=os.sep, geteuid=lambda: 7)
        check = grants.validate_ephemeral_lineage_path
        with mock.patch.object(grants, "os", platform), mock.patch.object(Path, "stat", return_value=directory), \
                mock.patch.object(Path, "lstat", lambda p: nodes.get(p, directory)):
            self.assertEqual(check(str(leaf)), str(leaf))
            for part, info in ((link, SimpleNamespace(st_mode=stat.S_IFLNK, st_uid=8)),
                               (leaf.parent, symlink), (leaf, symlink)):
                with self.subTest(part=part), mock.patch.dict(nodes, {part: info}), \
                        self.assertRaisesRegex(McpInjectionError, "mcp_lineage_untrusted_path"):
                    check(str(leaf))
            platform.name = "nt"
            with self.assertRaisesRegex(McpInjectionError, "mcp_lineage_untrusted_path"):
                check(str(leaf))

    def test_simulated_windows_host_aliases(self):
        def entry(mode, uid=0, **attrs):
            return SimpleNamespace(st_mode=mode, st_uid=uid, **attrs)
        directory, link, regular = entry(stat.S_IFDIR | 0o755), entry(stat.S_IFLNK), entry(stat.S_IFREG)
        def check(base="/tmp", *, root=directory, alias=link, target=directory, bundle=directory, leaf=regular):
            path = f"{base}/{self.folder}/lineage.grant"
            nodes = {"/": root, "/" + base.split("/")[1]: alias, f"{base}/{self.folder}": bundle, path: leaf}
            class HostPath(PurePosixPath):
                def lstat(self):
                    return nodes.get(str(self), directory)
                def stat(self):
                    info = root if str(self) == "/" else target
                    if info is None:
                        raise FileNotFoundError
                    return info
            with mock.patch("pathlib.Path", HostPath):
                self.assertEqual(grants.validate_ephemeral_lineage_path(path), path)
        with mock.patch.multiple(grants, os=SimpleNamespace(name="nt", sep="/"), sys=SimpleNamespace(platform="win32")):
            check()
            check("/var/folders/x")
            for bad in (dict(alias=entry(stat.S_IFLNK, 7)), dict(alias=entry(stat.S_IFLNK, st_file_attributes=0)),
                        dict(root=entry(stat.S_IFDIR | 0o775)), dict(root=entry(stat.S_IFDIR | 0o755, 7)),
                        dict(target=None), dict(target=regular), dict(base="/other"), dict(alias=regular),
                        dict(bundle=link), dict(leaf=link), dict(alias=entry(stat.S_IFDIR, st_reparse_tag=1)),
                        dict(alias=entry(stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT))):
                with self.subTest(**bad), self.assertRaisesRegex(McpInjectionError, "mcp_lineage_untrusted_path"):
                    check(**bad)

    def test_exact_line_ending(self):
        path = str(Path.cwd() / self.folder / "lineage.grant")
        token = "a" * 64
        with mock.patch.object(_mcp_fs, "read_verified_ephemeral_file") as read:
            for suffix in (b"", b"\n", b"\r\n"):
                read.return_value = token.encode() + suffix
                self.assertEqual(grants.read_verified_lineage_grant(path), token)
            for suffix in (b"\r", b"\n\n", b"\r\r\n", b"\r\n\r\n", b"\0", b"\nmore", b"\xff"):
                read.return_value = token.encode() + suffix
                with self.subTest(suffix=suffix), self.assertRaises(McpInjectionError):
                    grants.read_verified_lineage_grant(path)

    def test_parallel_capacity_and_rotation(self):
        store = grants.RunCallerGrantStore()
        barrier = threading.Barrier(12, timeout=5)
        def issue(i):
            barrier.wait()
            try:
                return store.issue(str(i))
            except ValueError:
                return None
        with mock.patch.object(grants, "_MAX_ACTIVE_GRANTS", 4, create=True), ThreadPoolExecutor(12) as pool:
            live = [g for g in pool.map(issue, range(12)) if g]
            self.assertEqual(len(live), 4)
            rid = store.resolve(live[0])
            replacements = list(pool.map(store.issue, [rid] * 60))
            self.assertIsNone(store.resolve(live[0]))
            self.assertEqual(sum(store.resolve(g) == rid for g in replacements), 1)
            self.assertTrue(store.revoke(rid))
            self.assertEqual(store.resolve(store.issue("new")), "new")
            self.assertEqual(len(store._digest_to_run), 4)

    def test_duplicate_entropy_preserves_grants(self):
        store = grants.RunCallerGrantStore()
        with mock.patch.object(os, "urandom", return_value=b"x" * 32):
            original = store.issue("first")
            with self.assertRaises(ValueError):
                store.issue("second")
        self.assertEqual(store.resolve(original), "first")

class Extensions(unittest.TestCase):
    def setUp(self):
        self.runtime = ext.ExtensionRuntime()
        self.addCleanup(self.runtime.close)
    def test_invalid_objects_and_identifiers(self):
        for method in ("ext.tools.list", "ext.plugin.call", "ext.mcp.call", "ext.codemode.run"):
            for bad in ([1], {1: True}, {"action": ["bad"]}, {"tool_name": "x\0"}):
                with self.subTest(method=method, bad=bad):
                    self.assertEqual(self.runtime.dispatch(method, bad)["code"], "request_invalid")
        for method, fields in (
            ("ext.mcp.call", {"server_id": "x\n"}), ("ext.mcp.call", {"server_id": "x", "tool_name": "bad\x7f"}),
            ("ext.plugin.call", {"mcp_name": "x\x01"}), ("ext.computer_use", {"action": "status\0"}),
            ("ext.codemode.run", {"source": "1", "expected_reuse": 1001}),
            ("ext.codemode.run", {"source": "1", "max_steps": True}), ("ext.codemode.run", {"source": "1", "human": "a\0"}),
            ("ext.codemode.run", {"source": "1", "grants": "[" * 1500}), ("ext.host.persistence", {"uid": True})):
            with self.subTest(method=method, keys=list(fields)):
                self.assertEqual(self.runtime.dispatch(method, fields)["code"], "request_invalid")

    def test_preflight_before_transport_or_codec(self):
        cycle = []
        cycle.append(cycle)
        deep = {}
        for _ in range(80):
            deep = {"a": deep}
        bridge = self.runtime.mcp_client
        bridge.register_server(ext.AllowlistedMcpServer("srv", "pipe", mock.Mock()))
        with mock.patch.object(bridge, "_open_streams", side_effect=AssertionError("transport")), \
                mock.patch.object(json, "dumps", side_effect=AssertionError("codec")):
            for bad in (cycle, deep, "a" * 1_100_000, "\0" * 180000, float("inf"), float("nan"), 10**5000,
                        {3: "x"}, "\ud800", object(), ["x" * 1024] * 1025):
                with self.subTest(kind=type(bad)):
                    reply = bridge.call({"server_id": "srv", "tool_name": "read", "arguments": {"x": bad}})
                    self.assertEqual(reply["code"], "request_invalid")
                    reply = self.runtime.codemode.run({"source": "1", "inputs": {"x": bad}})
                    self.assertEqual(reply["code"], "request_invalid")

    def test_target_policy_and_typed_transport_failure(self):
        for opts in ({"max_deadline_s": True}, {"max_deadline_s": float("nan")}, {"max_deadline_s": "5"},
                     {"allowed_tools": frozenset(["bad\n"])}, {"env_overrides": {"A=B": "y"}},
                     {"env_overrides": {"X": 1}}, {"env_overrides": {"LD_PRELOAD": "x"}}):
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                ext.validate_server_target(ext.AllowlistedMcpServer("s", "pipe", mock.Mock(), **opts))
        with self.assertRaises(ValueError):
            ext.CodeModeExecutor(max_worker_deadline_s=float("inf"))
        with self.assertRaises(ValueError):
            self.runtime.codemode.register_host_tool("broken\0", lambda a: a)
        for exc in (KeyError(), ValueError(), TypeError()):
            bridge = ext.ExternalMcpBridge([ext.AllowlistedMcpServer("s", "pipe", mock.Mock(side_effect=exc))])
            self.assertEqual(bridge.call({"server_id": "s", "tool_name": "x"})["reason"], "transport_failed")

    def test_registered_environment_is_detached(self):
        env = {"TAG": "first"}
        bridge = ext.ExternalMcpBridge([ext.AllowlistedMcpServer("s", "pipe", mock.Mock(), env_overrides=env)])
        env["TAG"] = "changed"
        self.assertEqual(bridge._servers["s"].env_overrides, {"TAG": "first"})

    def test_binding_before_handler(self):
        for method, handler in (("ext.plugin.call", self.runtime.plugins), ("ext.computer_use", self.runtime.computer_use)):
            with mock.patch.object(handler, "call", return_value={"code": "ok"}) as call:
                data = {"run_id": "r", "connection": "c", "approval_id": "a", "arguments": {"x": [1]}}
                for bad in ({"run_id": "other"}, {"connection": "other"}, {"amount_minor": True},
                            {"payload": {"arguments_sha256": "\u00ff" * 64}}):
                    effect = {"run_id": "r", "connection": "c", **bad}
                    reply = self.runtime.dispatch(method, {**data, "effect": effect})
                    self.assertIn(reply["code"], ("scope_refused", "request_invalid"))
                call.assert_not_called()
                effect = {"run_id": "r", "connection": "c"}
                self.runtime.dispatch(method, {**data, "effect": effect})
                data["arguments"]["x"].append(2)
                self.assertEqual(call.call_args.args[0]["arguments"], {"x": [1]})

    def test_recovery_coverage(self):
        for reason in ("request_invalid", "method_unknown", "protocol_error", "address_refused",
                       "engine_error", "scope_refused", "call_timeout", "transport_failed",
                       "mcp_bad_answer", "mcp_server_gone", "mcp_call_timeout", "effect_context_mismatch",
                       "undeclared_capability", "connection_tripped", "host_persistence_error",
                       "core_poisoned_gil_enabled", "core_poisoned_restart_required", "platform_invalid",
                       "run_unknown", "run_not_owned", "run_connection_mismatch", "run_faulted",
                       "effect_currency", "control_char_refused", "disallowed_key", "state_dir_missing",
                       "invalid_screenshot_png", "approval_unknown", "host_only"):
            with self.subTest(reason=reason):
                self.assertIn(reason, recovery._ENTRIES)
                self.assertTrue(recovery.ext_errors(reason)[0]["recovery"])
                message, hint = recovery._ENTRIES[reason]
                expected = [{"message": message, "recovery": hint}]
                self.assertEqual(recovery.ext_errors(reason, "unknown_reason"), expected)
                self.assertEqual(recovery.ext_errors("plugin_refused", reason), expected)
        fallback = recovery.ext_errors("plugin_refused")
        self.assertEqual(recovery.ext_errors("unknown_kind", "unknown_reason"), fallback)
        self.assertEqual(recovery.ext_errors([], {}), fallback)

class Sessions(unittest.TestCase):
    def setUp(self):
        self.store = SessionStore()
        self.root = self.store.create_session(engine="codex", session_id="root", thread_id="thread",
                                              initial_prompt="hello")
        self.spawn = dict(parent_run_id="root", parent_thread_id="thread", target_engine="grok",
                          role="worker", prompt="work")
    def test_lineage_validation_and_limits(self):
        for field in ("session_id", "thread_id", "parent_session_id"):
            for bad in ([], True, "..", "a/../b", "a\\..\\b", "x\0", "a\n", "z" * 129):
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(SessionError) as caught:
                        self.store.create_session(engine="codex", **{field: bad})
                    self.assertEqual(caught.exception.code, "request_invalid")
        for parent in ("self", "missing"):
            with self.assertRaises(SessionError):
                self.store.create_session(engine="codex", session_id="self", parent_session_id=parent)
        parent = "root"
        for i in range(4):
            parent = self.store.create_session(engine="codex", parent_session_id=parent).session_id
        with self.assertRaises(SessionError):
            self.store.create_session(engine="codex", parent_session_id=parent)
        for opt in ("max_depth", "max_thread_subagents", "max_message_bytes", "max_session_turns", "max_inbox"):
            for bad in (True, float("nan"), float("inf"), -1):
                with self.subTest(opt=opt, bad=bad), self.assertRaises(ValueError):
                    SessionStore(**{opt: bad})

    def test_typed_status_handoff_and_timeout(self):
        sid = self.store.register_subagent(**self.spawn).subagent_id
        for bad in (True, float("inf"), float("nan"), -1, 10**400):
            with self.subTest(bad=bad):
                with self.assertRaises(SessionError):
                    self.store.update_subagent_launch(sid, handoff_ms=bad)
                with self.assertRaises(SessionError):
                    self.store.await_subagent("unknown", bad)
                with self.assertRaises(SessionError):
                    self.store.recv_messages(thread_id="no", agent_id="no", timeout_s=bad)
        for call in (lambda: self.store.get_subagent([]), lambda: self.store.complete_subagent(sid, status=[]),
                     lambda: self.store.list_sessions(status=[]), lambda: self.store.mark_session_status([], "idle"),
                     lambda: self.store.get_session({}), lambda: self.store.mark_subagent_stopping("bad\0"),
                     lambda: self.store.update_subagent_launch(sid, child_run_id=""),
                     lambda: self.store.register_subagent(**{**self.spawn, "role": "bad\x7f"})):
            with self.assertRaises(SessionError):
                call()

    def test_defensive_records(self):
        self.root.turns[0]["prompt"] = "overwritten"
        turn, _ = self.store.record_turn("root", "more", metadata={"a": []})
        turn.turns[-1]["metadata"]["a"].append(0)
        for snapshot in (self.store.list_sessions()[0][0], self.store.get_session_by_thread("thread"),
                         self.store.preview_turn("root", "next"), self.store.mark_session_status("root", "idle")):
            snapshot.turns[0].clear()
        self.assertEqual(self.store.get_session("root").turns[0]["prompt"], "hello")
        self.assertEqual(self.store.get_session("root").turns[-1]["metadata"], {"a": []})
        sub = self.store.register_subagent(**self.spawn)
        sid = sub.subagent_id
        result = self.store.complete_subagent(sid, result={"values": [1]})
        for snapshot in (result, self.store.await_subagent(sid, 0)[0], self.store.get_subagent(sid),
                         self.store.descendant_subagents("thread")[0], self.store.complete_subagent(sid),
                         self.store.update_subagent_launch(sid, handoff_ms=2)):
            snapshot.result["values"].append(2)
        self.assertEqual(self.store.get_subagent(sid).result, {"values": [1]})

    def test_active_snapshots_are_detached(self):
        sid = self.store.register_subagent(**self.spawn).subagent_id
        self.store.complete_subagent(sid, status="stopped", result={"values": []})
        self.store.mark_subagent_stopping(sid, allow_from_stopped=True)
        record, timed_out = self.store.await_subagent(sid, 0)
        self.assertTrue(timed_out)
        for snapshot in (record, self.store.descendant_subagents("thread", active_only=True)[0]):
            snapshot.result["values"].append(1)
            self.assertEqual(self.store.get_subagent(sid).result, {"values": []})

    def test_rejected_metadata_leaves_no_alias_or_launch(self):
        starter = mock.Mock()
        orch = CrossFamilyOrchestrator(self.store, turn_starter=starter)
        cycle = {}
        cycle["loop"] = cycle
        for bad in (cycle, {"n": float("nan")}, {"large": "x" * 65537}, {"x": object()}, {1: "non-text"}):
            with self.assertRaises(SessionError):
                self.store.record_turn("root", "hi", metadata=bad, run_id="alias")
            self.assertEqual(orch.session_turn({"session_id": "root", "prompt": "p", "metadata": bad})["code"],
                             "request_invalid")
        self.store.register_root_thread(root_run_id="alias")
        starter.assert_not_called()
        self.assertEqual(self.store.get_session("root").revision, 1)

    def test_no_child_alias_rebinding_or_cross_root_lineage(self):
        sub = self.store.register_subagent(**self.spawn)
        self.store.update_subagent_launch(sub.subagent_id, child_run_id="child")
        with self.assertRaises(SessionError):
            self.store.create_session(engine="codex", session_id="child")
        with self.assertRaises(SessionError):
            self.store.update_subagent_launch(sub.subagent_id, child_run_id="replacement")
        other = self.store.create_session(engine="codex", thread_id="other")
        self.assertEqual(self.store.ancestor_lineage("child", thread_id="other"), (other.session_id, ["other"]))
        self.store.register_subagent(**{**self.spawn, "role": "root"})
        self.assertEqual(self.store.ancestor_lineage("root", thread_id="thread"), ("root", ["thread"]))
        orch = CrossFamilyOrchestrator(self.store)
        self.assertEqual(orch.spawn_subagent({**self.spawn, "thread_id": "other"})["code"], "request_invalid")

    def test_rejected_starter_releases_quota(self):
        orch = CrossFamilyOrchestrator(self.store)
        for bad in ({"status": []}, {"run_id": "root"}, {"child_run_id": "x\0"}, KeyboardInterrupt()):
            orch.set_starter(mock.Mock(side_effect=[bad]))
            if isinstance(bad, KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    orch.spawn_subagent(self.spawn)
            else:
                self.assertIn(orch.spawn_subagent(self.spawn)["code"], ("request_invalid", "conflict", "start_failed"))
            self.assertEqual(self.store.descendant_subagents("thread", active_only=True), [])
        orch.set_starter(lambda _: {"status": "pending", "unconfirmed": True, "run_id": "pending-run"})
        self.assertEqual(orch.spawn_subagent(self.spawn)["code"], "start_unconfirmed")
        abort = mock.Mock()
        orch.set_turn_starter(lambda _: {"code": "ok", "run_id": [], "abort": abort})
        self.assertEqual(orch.session_turn({"session_id": "root", "prompt": "test"})["code"], "start_failed")
        abort.assert_called_once()

    def test_stop_excludes_turn_and_late_active_updates(self):
        self.store.mark_thread_stopping("thread")
        with self.assertRaises(SessionError):
            self.store.record_turn("root", "late")
        self.store.mark_session_status("root", "stopped")
        with ThreadPoolExecutor(8) as pool:
            statuses = list(pool.map(lambda _: self.store.mark_session_status("root", "active").status, range(64)))
        self.assertEqual(set(statuses), {"stopped"})

    def test_concurrent_child_alias_claims_do_not_leak_quota(self):
        gate = threading.Barrier(8, timeout=5)
        def launch(_):
            gate.wait()
            return {"run_id": "shared"}
        orch = CrossFamilyOrchestrator(self.store, starter=launch)
        with ThreadPoolExecutor(8) as pool:
            answers = list(pool.map(orch.spawn_subagent, [self.spawn] * 8))
        self.assertEqual(sum(a["code"] == "ok" for a in answers), 1)
        self.assertEqual(len(self.store.descendant_subagents("thread", active_only=True)), 1)

class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.store = object.__new__(registry.Registry)
        self.store.lock = threading.RLock()
        self.store.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.store.closed, self.store._dir_durable = False, True
        self.store.db = self.enterContext(closing(sqlite3.connect(":memory:", isolation_level=None)))
        self.store.db.execute(registry._CONTROL_TABLE)
        self.store._control_table_ready = True
    def test_ambiguous_and_oversized_records(self):
        for raw in ('{"cgroup":null,"cgroup":"bad"}', '{"x":NaN}', '{"x":1e1000}', '{"x":-Infinity}',
                    "{", "[" * 1500 + "]" * 1500, b"{}"):
            self.store.db.execute("INSERT OR REPLACE INTO control_runs VALUES ('a',?)", (raw,))
            for read in (self.store.control_all, lambda: self.store.control_identity("a"),
                         lambda: self.store.control_document("a")):
                with self.subTest(kind=type(raw), size=len(raw)), self.assertRaises(ValueError):
                    read()
        for group in ("a\n", "a\0", "/a/../b"):
            self.store.db.execute("UPDATE control_runs SET record=?", (json.dumps({"cgroup": group}),))
            with self.assertRaises(ValueError):
                self.store.control_identity("a")
        huge = '{"text":"' + "a" * (8 * 1024 * 1024) + '"}'
        self.store.db.execute("UPDATE control_runs SET record=?", (huge,))
        with mock.patch.object(json, "loads", side_effect=AssertionError("decoded oversized record")):
            with self.assertRaises(ValueError):
                self.store.control_document("a")
            with self.assertRaises(ValueError):
                self.store.control_all()
        with self.assertRaises(ValueError):
            self.store.control_put("a", huge)

    def test_temp_create_interrupted(self):
        def create(tmp):
            tmp.touch()
            Path(str(tmp) + "-journal").touch()
            raise KeyboardInterrupt
        with mock.patch.object(daemon, "_create_private_file", create), self.assertRaises(KeyboardInterrupt):
            self.store._open_temp()
        self.assertEqual(list(self.store.directory.iterdir()), [])

    def test_close_error_does_not_skip_discard(self):
        dest = mock.Mock()
        dest.close.side_effect = OSError("close")
        self.store._open_temp = lambda: ("tmp", dest)
        self.store._discard = mock.Mock()
        self.store.db = mock.Mock()
        self.store.db.backup.side_effect = KeyboardInterrupt
        with self.assertRaises(OSError):
            with self.store._write():
                self.fail("unreachable")
        self.store._discard.assert_called_once_with("tmp")

    def test_discard_attempts_all_sidecars(self):
        with mock.patch.object(os, "unlink", side_effect=[OSError(), None, None, None]) as unlink:
            with self.assertRaises(OSError):
                self.store._discard("temp")
        self.assertEqual(unlink.call_count, 4)

    def test_legacy_hardlinks_and_stale_temp(self):
        with mock.patch.object(os, "getuid", return_value=7, create=True):
            with self.assertRaises(registry.RegistryIntegrityError):
                self.store._check_file(SimpleNamespace(st_mode=stat.S_IFREG, st_uid=7, st_nlink=2))
        bad = self.store.directory / ".runs.sqlite3.tmp-0-2"
        bad.touch()
        with mock.patch.object(daemon, "_pid_is_gone", return_value=True) as probe:
            self.store._sweep_stale_temps()
        probe.assert_not_called()
        self.assertTrue(bad.exists())

    def test_reader_recovery_and_close_interrupt(self):
        self.store.db = mock.Mock()
        self.store.db.close.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.store._reopen()
        self.assertIsNone(self.store.db)
        self.store.path = self.store.directory / "runs.sqlite3"
        self.store._assert_sound = mock.Mock(side_effect=registry.RegistryIntegrityError("bad"))
        self.store._open_reader = mock.Mock()
        with self.assertRaises(registry.RegistryIntegrityError):
            self.store._ensure_open()
        self.store._open_reader.assert_not_called()

class Launchers(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.daemon = SimpleNamespace(closed=False, registry=mock.Mock())
        self.launcher = cross.CrossOSProcessLauncher("codex", self.daemon, self.root, kill_tree=mock.Mock(),
                                                     reconciler=mock.Mock(), starter=mock.Mock())
        self.local = local.InProcessLoopLauncher()
        self.addCleanup(self.local.close)
    def test_invalid_start_before_side_effects(self):
        with mock.patch.object(self.launcher, "_environment", side_effect=AssertionError("environment")):
            for launcher in (self.launcher, self.local):
                for argv, env in (([""], {}), (["x\0"], {}), (["x"], {"a": 1}), (["x"], {1: "v"}),
                                  (["x"], {"": "v"}), (["x"], {"x=y": "v"}), (["x"], {"a": "x\0"})):
                    with self.subTest(argv=argv, env=env), bound_run(RunContext("r")), \
                            self.assertRaises(contract.RouteError):
                        launcher(argv, env=env)
                for ctx in (RunContext("../bad"), RunContext("r", working_directory="bad\0"),
                            RunContext("r", working_directory=self.root / "absent")):
                    with bound_run(ctx), self.assertRaises(contract.RouteError):
                        launcher(["x"], env={})
        for rid in ([], "", "../bad", "bad\0"):
            with self.assertRaises(contract.RouteError):
                self.local(run_id=rid)
        self.local.close()
        with self.assertRaises(contract.RouteError):
            self.local(run_id="valid")

    def test_failed_fdopen(self):
        path = self.root / "test"
        opened = []
        def fail(fd, *args, **kwargs):
            opened.append(fd)
            raise KeyboardInterrupt
        try:
            with mock.patch.object(os, "fdopen", fail), self.assertRaises(KeyboardInterrupt):
                cross._output_file(path)
            with self.assertRaises(OSError):
                os.fstat(opened[0])
            self.assertFalse(path.exists())
        finally:
            for fd in opened:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def test_reader_start_failure_closes_dup(self):
        raw = self.enterContext(tempfile.TemporaryFile())
        dup = os.dup(raw.fileno())
        try:
            with mock.patch.object(os, "dup", return_value=dup), \
                    mock.patch.object(threading.Thread, "start", side_effect=KeyboardInterrupt), \
                    self.assertRaises(KeyboardInterrupt):
                cross.CrossOSEngineProcess(SimpleNamespace(stdin=raw), daemon=self.daemon, run_id="r", cgroup="g",
                                           stdout_file=io.BytesIO(), stderr_file=io.BytesIO())
            with self.assertRaises(OSError):
                os.fstat(dup)
        finally:
            try:
                os.close(dup)
            except OSError:
                pass

    def _prepare_cross(self):
        self.enterContext(mock.patch.object(self.launcher, "_environment", return_value={}))
        self.enterContext(mock.patch.object(self.launcher, "_executable", return_value="test"))
        self.enterContext(mock.patch.object(cross, "private_directory", return_value=self.root))
        self.enterContext(bound_run(RunContext("r")))

    def test_partial_log_setup(self):
        self._prepare_cross()
        existing = self.root / "stderr.log"
        existing.write_bytes(b"keep")
        with self.assertRaises(contract.RouteError):
            self.launcher(["test"], env={})
        self.assertEqual(existing.read_bytes(), b"keep")
        self.assertFalse((self.root / "stdout.jsonl").exists())

    def test_failed_registration_reaps_and_closes_claimed_pipes(self):
        self._prepare_cross()
        iso = mock.Mock()
        proc = iso.process
        proc.stdin, proc.stdout, proc.stderr = io.BytesIO(), io.BytesIO(), None
        iso.claim.return_value = (proc, None, 5)
        self.launcher._kill_tree.register.side_effect = ValueError()
        with mock.patch.object(cross, "spawn_isolated_process", return_value=iso), \
                mock.patch.object(cross, "_terminate_tree") as terminate, self.assertRaises(contract.RouteError):
            self.launcher(["test"], env={})
        terminate.assert_called_once()
        proc.wait.assert_called_once()
        self.assertTrue(proc.stdin.closed and proc.stdout.closed)
        self.launcher._starter.release_pid.assert_called_once_with(proc.pid)

    def test_failed_tracking_setup_preserves_isolation_ownership(self):
        self._prepare_cross()
        iso = mock.Mock()
        iso.claim.return_value = (iso.process, None, 5)
        with mock.patch.object(cross, "spawn_isolated_process", return_value=iso), \
                mock.patch.object(cross, "TrackedRun", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self.launcher(["test"], env={})
        iso.claim.assert_not_called()
        iso.terminate_and_close.assert_called_once()

    def test_exit_before_registration_returns_releases_pid_once(self):
        self._prepare_cross()
        iso = mock.Mock()
        iso.claim.return_value = (iso.process, None, 5)
        order = []
        self.launcher._starter.track_active_pid.side_effect = lambda _: order.append("track")
        self.launcher._starter.release_pid.side_effect = lambda _: order.append("release")
        self.launcher._kill_tree.register.side_effect = lambda entry: entry.on_exit()
        self.launcher._reconciler.record_launch.side_effect = OSError()
        with mock.patch.object(cross, "spawn_isolated_process", return_value=iso), \
                mock.patch.object(cross, "_terminate_tree"), self.assertRaises(contract.RouteError):
            self.launcher(["test"], env={})
        self.assertEqual(order, ["track", "release"])

    def test_context_single_winner(self):
        gate = threading.Barrier(8, timeout=5)
        ctx = RunContext("same")
        def reserve(_):
            gate.wait()
            try:
                local._prepare_in_process_context(ctx, "codex")
                return True
            except contract.RouteError:
                return False
        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(sum(pool.map(reserve, range(8))), 1)

    def test_registry_interrupt_and_writer_rollback(self):
        ln = local.InProcessLoopLauncher(daemon=self.daemon, state_dir=self.root)
        self.addCleanup(ln.close)
        self.daemon.registry.add.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            ln(run_id="a")
        self.assertEqual(ln.active_run_ids(), ())
        self.daemon.registry.add.side_effect = None
        with bound_run(RunContext("b")), mock.patch.object(ln, "_new_writer", side_effect=OSError()), \
                self.assertRaises(OSError):
            ln()
        self.assertEqual(self.daemon.registry.state.call_args.args[:2], ("b", "terminated"))
        self.assertEqual(ln.active_run_ids(), ())

    def test_registration_failure_retires_starting_row(self):
        ln = local.InProcessLoopLauncher(daemon=self.daemon)
        self.addCleanup(ln.close)
        self.daemon.registry.state.side_effect = [OSError(), None]
        with self.assertRaises(contract.RouteError):
            ln(run_id="starting")
        self.assertEqual(ln.active_run_ids(), ())
        self.assertEqual(self.daemon.registry.state.call_args.args, ("starting", "terminated", "start_abandoned"))

    def test_last_exit_drains_once_without_polling(self):
        for i in range(32):
            rid = f"run-{i}"
            h = self.local(run_id=rid)
            h.enter_loop()
            worker = threading.Thread()
            h.track_worker(worker)
            self.local.release(rid)
            self.assertFalse(h.stop(timeout_s=0))
            if i == 0:
                h.worker_done(worker)
                h.exit_loop()
            else:
                with ThreadPoolExecutor(3) as pool:
                    futures = [pool.submit(fn) for fn in (lambda: h.worker_done(worker), h.exit_loop,
                                                           lambda: self.local.release(rid))]
                    for f in futures:
                        f.result(timeout=5)
            self.assertNotIn(rid, self.local._active)
            self.assertTrue(h.closed)
            self.assertFalse(h.stop_pending)

    def test_closed_during_registration(self):
        launcher = local.InProcessLoopLauncher(daemon=self.daemon)
        self.daemon.registry.add.side_effect = lambda *args: launcher.close()
        with self.assertRaises(contract.RouteError):
            launcher(run_id="race")
        self.assertEqual(launcher.active_run_ids(), ())

    def test_prep_failure_cannot_strand_entered_loop(self):
        h = self.local(run_id="interrupted")
        h._output_writer = mock.Mock()
        h._output_writer.start_async_dir_prep.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            h.enter_loop()
        self.local.release(h.run_id)
        self.assertTrue(h.closed)
        self.assertEqual(self.local.active_run_ids(), ())
        cancelled = self.local(run_id="cancelled")
        self.assertTrue(cancelled.stop())
        with self.assertRaises(contract.RouteError):
            cancelled.enter_loop()
        self.local.release(cancelled.run_id)

    def test_windows_writer_setup_releases_reference(self):
        import ctypes
        writer = object.__new__(cross.CrossOSEngineProcess)
        writer._release_stdin_user = mock.Mock()
        writer._stdin_lock = threading.Lock()
        writer.run_id = "test"
        with mock.patch.object(ctypes, "WinDLL", create=True), \
                mock.patch.object(threading, "Thread", side_effect=RuntimeError("no thread")), \
                self.assertRaises(RuntimeError):
            writer._write_win32(1, b"hi", 0)
        writer._release_stdin_user.assert_called_once()

    def test_interrupted_win32_thread_start_no_late_write(self):
        import ctypes
        writer = object.__new__(cross.CrossOSEngineProcess)
        writer._release_stdin_user = mock.Mock()
        writer._stdin_lock = threading.Lock()
        writer._closed, writer._stdin_closed = threading.Event(), threading.Event()
        writer.run_id = "test"
        delayed = []
        def interrupt(thread):
            delayed.append(thread)
            raise KeyboardInterrupt
        with mock.patch.object(ctypes, "WinDLL", create=True), mock.patch.object(os, "write", return_value=2) as write:
            with mock.patch.object(threading.Thread, "start", interrupt), self.assertRaises(KeyboardInterrupt):
                writer._write_win32(1, b"hi", 0)
            delayed[0].run()
            write.assert_not_called()
        writer._release_stdin_user.assert_called_once()

    def test_self_stop_is_pending(self):
        handle = self.local(run_id="self")
        worker = threading.current_thread()
        handle.track_worker(worker)
        try:
            self.assertFalse(handle.stop())
        finally:
            handle.worker_done(worker)
            self.local.release("self")

    def test_no_progress_write_and_hardlink(self):
        writer = local._BoundedOutputWriter(self.root)
        self.addCleanup(writer.close)
        with mock.patch.object(os, "write", side_effect=[0, 1000]):
            self.assertFalse(writer.write_delta("message"))
        self.assertTrue(writer.capped)
        with mock.patch.object(os, "write", side_effect=[0, 1000]):
            self.assertFalse(fast._posix_write_stdout(str(self.root), b"x"))
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=2, st_size=0)
        with mock.patch.object(os, "fstat", return_value=info):
            writer = local._BoundedOutputWriter(self.root)
            self.addCleanup(writer.close)
            self.assertIsNone(writer._fd)

    def test_interrupted_batch_invalidates_unwritten_tails(self):
        cache = fast._OutputTailCache()
        flusher = fast._CoalescedStdoutFlusher(on_flushed=cache.on_flushed)
        self.addCleanup(flusher.close)
        with flusher._cond:
            for key in ("k1", "k2"):
                seq = flusher._queue_locked(key, b"hi", True)
                cache.put(key, 2, ["hi"], pin_seq=seq)
        with flusher._write_lock, mock.patch.object(fast, "_write_stdout_safe", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            flusher._flush_pending_locked()
        self.assertEqual(len(cache), 0)
        self.assertFalse(flusher.drain())
        self.assertTrue(flusher.drain())
        self.assertEqual(flusher.fail_count, 2)

    def test_thread_resource_failure_preserves_bytes(self):
        flusher = fast._CoalescedStdoutFlusher()
        self.addCleanup(flusher.close)
        with mock.patch.object(threading.Thread, "start", side_effect=OSError()), \
                mock.patch.object(fast, "_write_stdout_safe", return_value=True) as write:
            self.assertTrue(flusher.enqueue("k", b"data"))
            write.assert_called_once_with("k", b"data", None)
            self.assertTrue(flusher.drain())

    def test_large_chunk_keeps_only_tail_scratch_space(self):
        class MeasuredTail(bytearray):
            peak = 0
            def __iadd__(self, chunk):
                self.peak = max(self.peak, len(self) + len(chunk))
                return super().__iadd__(chunk)
        data = b"a" * (4 * 1024 * 1024) + b"\nlast\n"
        buf = fast._DeferredStdoutBuffer(max_bytes=len(data))
        buf._tail = MeasuredTail()
        self.assertTrue(buf.append(data))
        self.assertLessEqual(buf._tail.peak, buf._tail_cap)
        self.assertEqual(buf.finish(), (len(data), ("last",), data))

if __name__ == "__main__":
    unittest.main()
