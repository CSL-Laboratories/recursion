"""Session-bound MCP, ACP streams and the two admitted CLI bridges."""
import hashlib
import io
import json
import os
import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest import mock

from recursion_core.approvals import effect_card
from recursion_core.fleet import arbitration, blackboard, quota_broker as quota
from recursion_core.fleet import taint_airlock as air, wire_admission as wire
from recursion_core.fleet.tests.test_taint_airlock import public_key
from recursion_core.fleet.tests.test_wire_admission import EPOCH, IS_REAL_WINDOWS, SCHEMA, fake_cli
from recursion_core.plugin_security import signing
from recursion_core.routes import acp_adapter as acp, contract as c, local_serving_guard as guard
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.codex import CodexAdapter
from recursion_core.routes.service import RouteService
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, FakeProcess, request
from recursion_core.routes.tests.fakes import claude_error, claude_limit, claude_ok, codex_script

SLOT = wire.SpawnSlot("one", workdir="work")
TURN = wire.TurnInput("t", "summarize")
CLAUDE_DONE = {"type": "result", "subtype": "success"}
CODEX_DONE = {"method": "turn/completed", "params": {"turn": {"status": "completed"}}}
ROUTE_ARGS = (None, lambda: 0, None, {})

def reply(number, **result):
    return dict(jsonrpc="2.0", id=number, result=result)
def handshake(version=2):
    return [reply(1, protocolVersion=version, agentCapabilities=SCHEMA), reply(2, sessionId="s")]

class Frames(list):
    def __init__(self, *messages):
        super().__init__(messages)
        self.responses = []
    def respond(self, message):
        self.responses.append(message)

class ConstraintTests(unittest.TestCase):
    def setUp(self):
        self.headers = {"Mcp-Method": "tools/call", "Mcp-Name": "bb.read_since",
                        "Mcp-Session-Id": "s", "Mcp-Protocol-Version": "2026-07-28"}
        self.body = {"method": "tools/call", "params": {"name": "bb.read_since", "arguments": {}}}
    def test_json_schema_plus_mcp_tools_refused(self):
        adapter = acp.AcpAdapter(handshake())
        session = adapter.start(SLOT)
        schema = {"type": "json_schema", "json_schema": {"type": "object"}}
        tools = ({"name": "bb.read_since"},)
        request = dict(response_format=schema, tools=tools)
        turn = wire.TurnInput("t", "read", **request)
        for fn, args in ((adapter.send, (session, turn)), (acp.validate_turn_constraints, (request,)),
                         (adapter.validate_turn_constraints, (turn,))):
            with self.assertRaises(acp.AcpError) as caught:
                fn(*args)
            self.assertEqual(caught.exception.code, acp.E_ROUTE_DUAL_CONSTRAINT)
        self.assertFalse(session.prompted)
        self.assertEqual(len(session.outgoing), 2)
        acp.validate_turn_constraints(dict(response_format=schema, tools=[]))
        adapter.send(session, wire.TurnInput("t", "read", tools=tools))
        self.assertTrue(session.prompted)
    def test_stateless_mcp_causal_bus_refused(self):
        for changes in ({}, dict(session_id=None), dict(session_id=""), dict(session_id=" "), dict(session_id="other"),
                        dict(session_id="s", stateless=True), dict(session_id="s", body=dict(self.body, stateless=True)),
                        dict(session_id="s", transport_kind="tcp_public")):
            with self.subTest(changes=changes):
                options = dict(headers=self.headers, body=self.body) | changes
                with self.assertRaises(acp.AcpError) as caught:
                    acp.validate_mcp_causal_request(**options)
                error = caught.exception
                self.assertEqual(error.code, acp.E_ACP_STATELESS_CAUSAL)
                self.assertEqual(error.http_status, 400)
                self.assertEqual(error.rpc_error, dict(code=-32600, data={"reason": "stateless_refused"}))
    def test_session_argument_cannot_replace_missing_session_header(self):
        del self.headers["Mcp-Session-Id"]
        with self.assertRaises(acp.AcpError) as caught:
            acp.validate_mcp_causal_request(self.headers, self.body, session_id="s")
        error = caught.exception
        self.assertEqual((error.code, error.http_status), (acp.E_ACP_STATELESS_CAUSAL, 400))
        self.assertEqual(error.rpc_error, dict(code=-32600, data={"reason": "stateless_refused"}))
    def test_method_name_and_case_collision_refusals(self):
        for changes in ({"Mcp-Method": "tools/list"}, {"Mcp-Name": "bb.append"},
                        {"mcp-method": "tools/call"}, {"MCP-NAME": "other"}, {"Mcp-Name": ""}):
            with self.subTest(changes=changes):
                with self.assertRaises(acp.AcpError) as caught:
                    acp.validate_mcp_causal_request(self.headers | changes, self.body, session_id="s")
                error = caught.exception
                self.assertEqual(error.code, acp.E_ACP_HEADER_MISMATCH)
                self.assertEqual(error.http_status, 400)
                self.assertEqual(error.rpc_error, dict(code=-32020, data={"reason": "header_mismatch"}))
    def test_local_transports_accept_matching_case_insensitive_headers(self):
        claude = ClaudeCodeAdapter(*ROUTE_ARGS)
        for kind in ("loopback", "unix_socket"):
            for validate in (acp.validate_mcp_causal_request, claude.check_acp_bridge):
                headers = {key.lower(): value for key, value in self.headers.items()}
                self.assertEqual(validate(headers, self.body, session_id="s", transport_kind=kind), self.body)

class ApprovalCase(unittest.TestCase):
    def setUp(self):
        self.key = signing.signing_backend()[0].generate()
        build = partial(wire.build_permission_effect_card, signer=self.key)
        self.enterContext(mock.patch.object(wire, "build_permission_effect_card", side_effect=build))
        self.cards = []
    def approve(self, document):
        self.assertEqual(document["schema"], "csl.effect-card/v1")
        card = effect_card.verify(effect_card.jcs_bytes(document),
                                  trusted_proposers={"agent:wire": ("ed25519", public_key(self.key))})
        self.cards.append(card)
        return "approve"

class SessionTests(ApprovalCase):
    def test_v1_v2_full_lifecycle_and_permission_response(self):
        params = dict(sessionId="s", toolCall={"title": "read"}, options=[
            dict(kind="reject_once", optionId="no"), dict(kind="allow_once", optionId="yes")])
        permission = dict(jsonrpc="2.0", id=17, method="session/request_permission", params=params)
        update = dict(jsonrpc="2.0", method="session/update", params=dict(sessionId="s", update={"text": "ok"}))
        terminal = reply(3, stopReason="end_turn")
        for version in (1, 2):
            with self.subTest(version=version):
                messages = [*handshake(version), permission, update, terminal]
                reader = io.StringIO("".join(json.dumps(msg) + "\n" for msg in messages))
                writer = io.StringIO()
                adapter = acp.AcpAdapter(reader=reader, writer=writer, protocol_version=version,
                                         approval_handler=self.approve, pinned_schema_epoch=EPOCH)
                session = adapter.start(SLOT)
                self.assertEqual((session.protocol_version, session.session_id), (version, "s"))
                adapter.send(session, TURN)
                events = list(adapter.events(session))
                self.assertEqual(events, [wire.WireEvent("session/update", update["params"], EPOCH),
                                          wire.WireEvent("session/prompt", terminal["result"], EPOCH, True)])
                self.assertEqual(adapter.finish(session), wire.TerminalResult(True, 0, terminal, "end_turn"))
                self.assertEqual(session.incoming, messages)
                sent = [json.loads(line) for line in writer.getvalue().splitlines()]
                self.assertEqual([m["method"] for m in sent[:3]], ["initialize", "session/new", "session/prompt"])
                self.assertEqual(sent[0]["params"]["protocolVersion"], version)
                self.assertEqual(sent[1]["params"], {"cwd": "work", "mcpServers": []})
                self.assertEqual(sent[2]["params"], dict(sessionId="s", prompt=[dict(type="text", text=TURN.prompt)]))
                self.assertEqual(sent[3], reply(17, outcome=dict(outcome="selected", optionId="yes")))
                card = self.cards[-1]
                self.assertEqual(card.effect["params"], params)
                self.assertEqual(card.effect["target"]["ref"], "s")
        self.assertEqual(len(self.cards), 2)
    def test_denial_never_selects_an_allow_option(self):
        for options, expected in (([dict(kind="allow_once", optionId="yes")], dict(outcome="cancelled")),
                                  ([dict(kind="reject_once", optionId="no")], dict(outcome="selected", optionId="no"))):
            request = dict(jsonrpc="2.0", id=7, method="session/request_permission", params=dict(options=options))
            adapter = acp.AcpAdapter([*handshake(), request, reply(3, stopReason="cancelled")])
            session = adapter.start(SLOT)
            adapter.send(session, TURN)
            self.assertTrue(list(adapter.events(session))[-1].is_terminal)
            self.assertEqual(session.outgoing[-1], reply(7, outcome=expected))
    def test_version_and_handshake_refusals(self):
        for version in (3, True, "2"):
            with self.assertRaisesRegex(acp.AcpError, acp.E_ACP_PROTOCOL_VERSION):
                acp.AcpAdapter(protocol_version=version)
            with self.assertRaisesRegex(acp.AcpError, acp.E_ACP_PROTOCOL_VERSION):
                acp.AcpAdapter(handshake(version)).start(SLOT)
        for messages in ([], [reply(2, protocolVersion=2)], [handshake()[0], reply(2, sessionId=" ")]):
            with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_HANDSHAKE):
                acp.AcpAdapter(messages).start(SLOT)

    def test_acp_probe_and_launch_epoch_drift_cleanup(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        binary = fake_cli(root)
        pin = hashlib.sha256(binary.read_bytes()).hexdigest()
        child = mock.Mock()
        child.stdout = io.StringIO(json.dumps(reply(1, protocolVersion=2, schema={"revision": 3})))
        launcher = mock.Mock(return_value=child)
        adapter = acp.AcpAdapter(binary_path=binary, pinned_fingerprints={pin}, pinned_schema_epoch=EPOCH, launcher=launcher)
        report = adapter.probe()
        self.assertEqual((report.binary_sha256, report.schema_epoch, report.tokens_spent), (pin, EPOCH, 0))
        with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_SCHEMA_EPOCH):
            adapter.start(SLOT)
        spec, slot = launcher.call_args.args
        self.assertEqual(slot, SLOT)
        self.assertEqual(spec.target, spec.argv[0])
        if os.name == "posix" and Path("/proc/self/fd").is_dir():
            self.assertEqual(spec.target, f"/proc/self/fd/{spec.keep_fds[-1]}")
        else:
            self.assertEqual(spec.target, str(binary))
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with()

    def test_one_open_handle_spans_both_probes_and_launcher(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        binary = fake_cli(root)
        pin = hashlib.sha256(binary.read_bytes()).hexdigest()
        steps = []
        def check(path, fds):
            steps.append(path)
            if IS_REAL_WINDOWS:
                with self.assertRaises(PermissionError):
                    binary.rename(root / "changed")
            else:
                self.assertTrue(os.path.samefile(path, binary))
            if path.startswith("/proc/self/fd/"):
                self.assertEqual(fds, (int(path.rsplit("/", 1)[1]),))
                self.assertTrue(os.path.samestat(os.fstat(fds[0]), os.lstat(binary)))
            else:
                self.assertEqual(fds, ())
        def run(args, **kwargs):
            check(args[0], kwargs["pass_fds"])
            return mock.Mock(stdout="1" if "--version" in args else json.dumps(handshake()[0]))
        def launch(spec, slot):
            check(spec.target, spec.keep_fds[3:])
            return mock.Mock(stdout=iter(handshake()), stdin=io.StringIO())
        adapter = acp.AcpAdapter(binary_path=binary, pinned_fingerprints={pin}, pinned_schema_epoch=EPOCH, launcher=launch)
        with mock.patch("subprocess.run", side_effect=run), mock.patch.object(
                wire, "open_binary_anchored", wraps=wire.open_binary_anchored) as opened:
            session = adapter.start(SLOT)
        opened.assert_called_once_with(binary)
        self.assertEqual(steps, [steps[0]] * 3)
        self.assertEqual(session.session_id, "s")
        binary.rename(root / "released")

    def test_post_launch_identity_change_kills_child(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        binary = fake_cli(root)
        pin = hashlib.sha256(binary.read_bytes()).hexdigest()
        child = mock.Mock()
        other = root / "other"
        other.write_bytes(b"other")
        real_lstat = os.lstat
        launched = False
        def launch(spec, slot):
            nonlocal launched
            launched = True
            return child
        def inspect(path, *args, **kwargs):
            return real_lstat(other if launched and Path(path) == binary else path, *args, **kwargs)
        adapter = acp.AcpAdapter(binary_path=binary, pinned_fingerprints={pin}, pinned_schema_epoch=EPOCH,
                                 launcher=launch, runner=lambda _: "version", handshake_fn=lambda _: {"schema": SCHEMA})
        with mock.patch.object(os, "lstat", side_effect=inspect):
            with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_FINGERPRINT):
                adapter.start(SLOT)
        child.kill.assert_called_once_with()
        child.wait.assert_called_once_with()

    def test_one_prompt_and_matching_session_only(self):
        foreign = dict(jsonrpc="2.0", method="session/update", params=dict(sessionId="other"))
        adapter = acp.AcpAdapter([*handshake(), foreign])
        session = adapter.start(SLOT)
        with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_ADMISSION):
            list(adapter.events(session))
        adapter.send(session, TURN)
        with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_ADMISSION):
            adapter.send(session, TURN)
        with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_ADMISSION):
            list(adapter.events(session))
    def test_stdio_frame_limit_excludes_only_one_line_ending(self):
        frame = b'{"jsonrpc":"2.0"}'.ljust(1_048_576)
        for ending in (b"\n", b"\r\n", b""):
            for reader in (io.BytesIO, lambda raw: io.StringIO(raw.decode())):
                session = acp.AcpSession(reader=reader(frame + ending))
                self.assertEqual(session.read(), {"jsonrpc": "2.0"})
                self.assertIsNone(session.read())
                session = acp.AcpSession(reader=reader(frame + b" " + ending))
                with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_ADMISSION):
                    session.read()
                self.assertEqual(session.incoming, [])
    def test_stdio_frame_boundaries_and_duplicate_fields(self):
        for bad in (b"[]", b"\xff", b'{"jsonrpc":"2.0","id":1,"id":2}',
                    b'{"jsonrpc":"1.0"}', b" " * wire.MAX_FRAME_BYTES + b"{}"):
            with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_ADMISSION):
                acp.AcpAdapter([bad]).start(SLOT)

class TerminalTests(unittest.TestCase):
    @staticmethod
    def drive_acp(frames, *, exit_code):
        adapter = acp.AcpAdapter([*handshake(), *frames])
        session = adapter.start(SLOT)
        session.exit_code = exit_code
        adapter.send(session, TURN)
        list(adapter.events(session))
        return adapter.finish(session)
    def test_terminal_and_exit_matrix(self):
        controller = wire.FleetAdmissionController()
        claude = ClaudeCodeAdapter(*ROUTE_ARGS, admission=controller.admit_turn("claude_code"))
        codex = CodexAdapter(*ROUTE_ARGS, admission=controller.admit_turn("codex", cwnd_sum=2))
        for drive, terminal, nonterminal in (
            (self.drive_acp, reply(3, stopReason="end_turn"), reply(3, stopReason="")),
            (claude.drive_duplex, CLAUDE_DONE, {"type": "assistant"}),
            (codex.drive_fleet, CODEX_DONE, dict(method="turn/completed", params={"turn": {"status": "inProgress"}}))):
            with self.subTest(drive=drive.__name__):
                result = drive([terminal], exit_code=0)
                self.assertTrue(result.ok)
                self.assertEqual(result.terminal_frame, terminal)
                for frames in ([], [nonterminal]):
                    with self.assertRaises(wire.WireAdmissionError) as caught:
                        drive(frames, exit_code=0)
                    self.assertEqual(caught.exception.code, wire.E_WIRE_NO_TERMINAL_FRAME)
                with self.assertRaises(wire.WireAdmissionError) as caught:
                    drive([terminal], exit_code=9)
                self.assertEqual(caught.exception.code, wire.E_WIRE_EXIT_AFTER_TERMINAL)
                self.assertEqual(caught.exception.terminal_frame, terminal)
                failure = drive([], exit_code=9)
                self.assertFalse(failure.ok)
                self.assertEqual((failure.exit_code, failure.error_code), (9, wire.E_WIRE_NO_TERMINAL_FRAME))
    def test_removed_codex_surface(self):
        for kwargs in (dict(mode="mcp-server"), dict(binary="codex mcp-server")):
            with self.assertRaises(wire.WireAdmissionError) as caught:
                CodexAdapter(**kwargs)
            self.assertEqual(caught.exception.code, wire.E_WIRE_REMOVED_SURFACE)

class RouteIntegrationTests(ApprovalCase):
    def test_claude_permission_quota_and_airlock(self):
        lock = air.TaintAirlock()
        clock = FakeClock(10)
        broker = quota.QuotaBroker(clock=clock)
        broker.register_credential("local", quota.CredKind.CONSUMER_CLI)
        ticket = wire.FleetAdmissionController().admit_turn("claude_code")
        adapter = ClaudeCodeAdapter(None, clock, None, {}, wall_clock=clock, admission=ticket,
                                    airlock=lock, quota_broker=broker)
        params = dict(subtype="can_use_tool", tool_name="read", input={"path": "one"})
        request = dict(type="control_request", request_id="r", request=params)
        frames = Frames(request, CLAUDE_DONE)
        options = dict(agent_id="agent:a", quota_key="local", target_ref="workspace")
        self.assertTrue(adapter.drive_duplex(frames, permission_handler=self.approve, **options).ok)
        card, = self.cards
        self.assertEqual((card.effect["params"], card.effect["action"]), (params, "tool.request"))
        self.assertEqual(frames.responses, [dict(type="control_response", response=dict(
            subtype="success", request_id="r", response=dict(behavior="allow", updatedInput=params["input"])))])
        self.assertEqual(broker.state("local").cwnd, 2)
        with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_ADMISSION):
            adapter.drive_duplex(frames, **options)
        self.assertEqual(frames.responses[-1]["response"]["response"]["behavior"], "deny")
        self.assertEqual(broker.state("local").inflight, 0)
        _, throttle, error = claude_limit(clock() + 6)
        adapter.drive_duplex([throttle, CLAUDE_DONE], **options)
        self.assertEqual(broker.state("local").cwnd, 2.5)
        adapter.drive_duplex([throttle, error], **options)
        state = broker.state("local")
        self.assertEqual((state.cwnd, state.inflight, state.retry_after_until), (1.25, 0, 16))
        with self.assertRaisesRegex(quota.QuotaBrokerError, quota.E_QUOTA_BACKPRESSURE):
            adapter.drive_duplex(frames, **options)
        lock.ingest_untrusted("agent:a", air.TOOL_OUTPUT)
        with self.assertRaisesRegex(air.TaintAirlockError, air.E_AIRLOCK_TAINTED_EGRESS):
            adapter.drive_duplex(frames, permission_handler=self.approve, **options)
        self.assertEqual(len(self.cards), 1)

    def test_codex_exec_patch_approvals_append_and_oracle(self):
        board = self.enterContext(blackboard.Blackboard())
        lease = board.issue_lease("agent:runner")
        oracles = []
        report = wire.ProbeReport("codex", "fixture", "f" * 64, "1", True, EPOCH)
        ticket = wire.FleetAdmissionController().admit_turn("codex", probe_report=report)
        adapter = CodexAdapter(*ROUTE_ARGS, admission=ticket, blackboard=board, arbitration=oracles.append)
        for command, patch, answer in (
            ("execCommandApproval", "applyPatchApproval", "approved"),
            ("item/commandExecution/requestApproval", "item/fileChange/requestApproval", "accept")):
            frames = Frames(dict(id=1, method=command, params=dict(cwd="work", command="test")),
                            dict(id=2, method=patch, params=dict(cwd="work", file="a")), CODEX_DONE)
            result = adapter.drive_fleet(frames, approval_handler=self.approve, blackboard_lease=lease)
            self.assertTrue(result.ok)
            self.assertEqual(frames.responses, [dict(id=i, result=dict(decision=answer)) for i in (1, 2)])
            for i, (action, gate) in enumerate((("command.exec", "process"), ("file.patch", "filesystem"))):
                card = self.cards[-2 + i]
                self.assertEqual((card.effect["action"], card.gate["kind"]), (action, gate))
                self.assertEqual(card.effect["params"], frames[i]["params"])
                self.assertEqual(card.effect["target"]["ref"], "work")
        self.assertEqual(oracles, [arbitration.OracleResult("codex", "wire", True, False)] * 2)
        entries = board.read_since()
        self.assertEqual(len(entries), 2)
        for entry in entries:
            self.assertEqual((entry["type"], entry["author"]), ("result", lease.author))
            self.assertEqual(entry["body"], dict(schema_epoch=EPOCH, exit_code=0, ok=True))
        with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_ADMISSION):
            adapter.drive_fleet(frames, blackboard_lease=lease)
        self.assertEqual(frames.responses[-1]["result"], {"decision": "decline"})
        with self.assertRaisesRegex(blackboard.BlackboardError, blackboard.E_BB_LEASE):
            adapter.drive_fleet([CODEX_DONE])
        self.assertEqual(board.read_since(), entries)
        self.assertEqual(len(oracles), 2)

class LiveRouteTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.deadline = self.clock() + 60
        self.launcher = FakeLauncher(clock=self.clock)
        self.args = self.launcher, self.clock, None, {}
    def test_serving_guard_precedes_either_launch_and_direct_drive(self):
        for adapter in (ClaudeCodeAdapter(*self.args), CodexAdapter(*self.args)):
            for config, expected in ((guard.ServingConfig("vllm", bind_host="0.0.0.0"), guard.E_LOCAL_BIND_PUBLIC),
                                     (guard.ServingConfig("mlx_lm.server"), guard.E_LSG_MLX_SERVER)):
                req = dict(request(engine=adapter.engine), serving_config=config)
                with self.assertRaisesRegex(guard.LocalServingGuardError, expected):
                    adapter.run(req, self.deadline)
                with self.assertRaisesRegex(guard.LocalServingGuardError, expected):
                    adapter.drive(None, req, self.deadline, [])
        self.assertEqual(self.launcher.calls, [])

    def test_stateless_causal_bus_precedes_claude_launch(self):
        causal = dict(headers={"Mcp-Session-Id": "s", "Mcp-Method": "ping"}, session_id="s",
                      body=dict(method="ping", stateless=True))
        with self.assertRaisesRegex(acp.AcpError, acp.E_ACP_STATELESS_CAUSAL):
            ClaudeCodeAdapter(*self.args).run(dict(request(), acp_causal=causal), self.deadline)
        self.assertEqual(self.launcher.calls, [])

    def test_airlock_stops_claude_before_prompt(self):
        lock = air.TaintAirlock()
        lock.ingest_untrusted("agent:a", air.TOOL_OUTPUT)
        board = self.enterContext(blackboard.Blackboard())
        lease = board.issue_lease("host:system")
        entry = board.append("result", lease.author, {}, lease=lease)
        lock.quarantine_tainted_entry(board, entry, labels=air.TOOL_OUTPUT, system_lease=lease,
                                      agent_contexts={"agent:b": [entry]})
        adapter = ClaudeCodeAdapter(*self.args, airlock=lock)
        for agent, expected in (("agent:a", air.E_AIRLOCK_TAINTED_EGRESS), ("agent:b", air.E_AIRLOCK_FENCED)):
            self.launcher.scripts.append(claude_ok())
            with self.assertRaisesRegex(air.TaintAirlockError, expected):
                adapter.run(dict(request(), agent_id=agent), self.deadline)
            self.assertEqual(self.launcher.processes[-1].sent, [])

    def test_service_books_claude_success_and_typed_throttle(self):
        broker = quota.QuotaBroker(clock=self.clock)
        req = request()
        key = c.connection_key(req["route"])
        broker.register_credential(key, quota.CredKind.CONSUMER_CLI)
        adapter = ClaudeCodeAdapter(*self.args, wall_clock=self.clock, quota_broker=broker)
        service = RouteService({adapter.engine: adapter}, ConnectionBreaker(self.clock), self.clock)
        reset = self.clock() + 12
        self.launcher.scripts.extend([claude_ok(), claude_limit(reset)])
        with mock.patch.object(broker, "acquire_slot", wraps=broker.acquire_slot) as acquire:
            self.assertIsNone(service.handle(req)["code"])
            self.assertEqual((broker.state(key).cwnd, broker.state(key).inflight), (2, 0))
            self.assertEqual(service.handle(req)["code"], c.PLAN_LIMIT)
            self.assertEqual(acquire.call_args_list, [mock.call(key)] * 2)
        state = broker.state(key)
        self.assertEqual((state.cwnd, state.inflight, state.retry_after_until), (1, 0, reset))

    def test_claude_releases_on_send_and_read_errors_and_throttles_short_fault(self):
        broker = quota.QuotaBroker(clock=self.clock)
        broker.register_credential("key", quota.CredKind.CONSUMER_CLI)
        adapter = ClaudeCodeAdapter(*self.args)
        req = dict(request(), quota_broker=broker, quota_key="key")
        self.launcher.scripts.extend([claude_ok(), [], ["bad json"], claude_error(), claude_error("quota")])
        self.assertIsNone(adapter.run(req, self.deadline)["code"])
        with mock.patch.object(FakeProcess, "send", side_effect=BrokenPipeError):
            res = adapter.run(req, self.deadline)
            self.assertEqual((res["code"], res["events"]), (c.ENGINE_ERROR, []))
        for expected, window in ((c.PROTOCOL_ERROR, 2), (c.ENGINE_ERROR, 2), (c.SHORT_FAULT, 1)):
            self.assertEqual(adapter.run(req, self.deadline)["code"], expected)
            self.assertEqual((broker.state("key").inflight, broker.state("key").cwnd), (0, window))

    def test_codex_publishes_turn_and_rpc_outcomes(self):
        board = self.enterContext(blackboard.Blackboard())
        lease = board.issue_lease("agent:runner")
        oracles = []
        adapter = CodexAdapter(*self.args, blackboard=board, arbitration=oracles.append)
        self.launcher.scripts.extend([codex_script(), codex_script(turn=dict(status="failed")),
                                      [dict(id=1, error=dict(message="failed"))]])
        for i, expected in enumerate((None, c.ENGINE_ERROR, c.ENGINE_ERROR)):
            req = dict(request(rid=str(i), engine="codex"), blackboard_lease=lease, candidate_id="c1")
            res = adapter.run(req, self.deadline)
            self.assertEqual(res["code"], expected)
            passed = expected is None
            self.assertEqual(oracles[i], arbitration.OracleResult("codex", "wire", passed, False, candidate_id="c1"))
            entry = board.read_since()[i]
            self.assertEqual((entry["type"], entry["author"]), ("result", lease.author))
            self.assertEqual(entry["body"], dict(engine="codex", request_id=str(i), ok=passed, status=res["status"]))
        self.assertEqual((len(board.read_since()), len(oracles)), (3, 3))

    def test_codex_refuses_missing_invalid_or_revoked_lease_before_arbitration(self):
        board = self.enterContext(blackboard.Blackboard())
        lease = board.issue_lease("agent:runner")
        board.revoke_lease(lease)
        oracles = []
        req = dict(request(engine="codex"), blackboard=board, arbitration=oracles.append)
        for options in ({}, dict(blackboard_lease="invalid"), dict(blackboard_lease=lease)):
            self.launcher.scripts.append(codex_script())
            with self.assertRaisesRegex(blackboard.BlackboardError, blackboard.E_BB_LEASE):
                CodexAdapter(*self.args).run(req | options, self.deadline)
        self.assertEqual((board.read_since(), oracles), ([], []))

    def test_supplied_frames_drive_both_routes_without_sending_a_second_turn(self):
        for adapter, field, terminal in ((ClaudeCodeAdapter(*self.args), "duplex_frames", claude_ok()[-1]),
                                         (CodexAdapter(*self.args), "fleet_frames", CODEX_DONE)):
            ticket = wire.FleetAdmissionController().admit_turn(adapter.engine)
            req = dict(request(engine=adapter.engine), admission=ticket, require_admission=True)
            self.launcher.scripts.append([])
            res = adapter.run(req | {field: [terminal]}, self.deadline)
            self.assertIsNone(res["code"])
            self.assertEqual(res["text"], terminal.get("result", ""))
            self.assertEqual(self.launcher.processes[-1].sent, [])
            self.assertTrue(self.launcher.processes[-1].stdin_closed)
            res = adapter.drive(None, dict(req, exit_code=9) | {field: []}, self.deadline, [])
            self.assertEqual(res["code"], c.ENGINE_ERROR)

    def test_claude_duplex_checks_request_airlock(self):
        lock = air.TaintAirlock()
        lock.ingest_untrusted("agent:a", air.TOOL_OUTPUT)
        ticket = wire.FleetAdmissionController().admit_turn("claude_code")
        req = dict(request(), admission=ticket, duplex_frames=claude_ok(), airlock=lock, agent_id="agent:a")
        self.launcher.scripts.append([])
        with self.assertRaisesRegex(air.TaintAirlockError, air.E_AIRLOCK_TAINTED_EGRESS):
            ClaudeCodeAdapter(*self.args).run(req, self.deadline)

    def test_claude_duplex_books_request_broker_with_default_and_explicit_keys(self):
        adapter = ClaudeCodeAdapter(*self.args, admission=wire.FleetAdmissionController().admit_turn("claude_code"))
        req = dict(request(), duplex_frames=claude_ok())
        for key, options in ((c.connection_key(req["route"]), {}), ("key", dict(quota_key="key"))):
            with self.subTest(key=key):
                broker = quota.QuotaBroker(clock=self.clock)
                broker.register_credential(key, quota.CredKind.CONSUMER_CLI)
                self.assertEqual(broker.state(key).cwnd, 1)
                self.launcher.scripts.append([])
                with mock.patch.object(broker, "record_success", wraps=broker.record_success) as success:
                    self.assertIsNone(adapter.run(dict(req, quota_broker=broker, **options), self.deadline)["code"])
                success.assert_called_once_with(key)
                self.assertEqual((broker.state(key).cwnd, broker.state(key).inflight), (2, 0))

    def test_codex_fleet_checks_request_lease_before_arbitration(self):
        board = self.enterContext(blackboard.Blackboard())
        lease = board.issue_lease("agent:runner")
        board.revoke_lease(lease)
        oracles = []
        adapter = CodexAdapter(*self.args)
        req = dict(request(engine="codex"), admission=wire.FleetAdmissionController().admit_turn("codex"),
                   fleet_frames=[CODEX_DONE], blackboard=board, arbitration=oracles.append, candidate_id="c1")
        self.launcher.scripts.extend([[], []])
        with self.assertRaisesRegex(blackboard.BlackboardError, blackboard.E_BB_LEASE):
            adapter.run(dict(req, blackboard_lease=lease), self.deadline)
        self.assertEqual((board.read_since(), oracles), ([], []))
        valid = board.issue_lease("agent:runner")
        self.assertIsNone(adapter.run(dict(req, blackboard_lease=valid), self.deadline)["code"])
        self.assertEqual([entry["type"] for entry in board.read_since()], ["result"])
        self.assertEqual(oracles, [arbitration.OracleResult("codex", "wire", True, False, candidate_id="c1")])

    def test_claude_duplex_errors_use_result_classification(self):
        ticket = wire.FleetAdmissionController().admit_turn("claude_code")
        adapter = ClaudeCodeAdapter(*self.args, admission=ticket, wall_clock=self.clock)
        error = dict(type="result", is_error=True)
        for frames, expected in ((claude_error("boom"), c.ENGINE_ERROR),
                                 ([dict(error, error="authentication_failed")], c.AUTH_FAILED),
                                 ([dict(error, api_error_status=401)], c.AUTH_FAILED), (claude_error("quota"), c.SHORT_FAULT),
                                 ([dict(error, api_error_params=dict(rate_limit_info={}))], c.PLAN_LIMIT)):
            with self.subTest(frames=frames):
                self.launcher.scripts.append([])
                res = adapter.run(dict(request(), duplex_frames=frames), self.deadline)
                self.assertEqual(res["code"], expected)
        reset = self.clock() + 12
        self.launcher.scripts.append([])
        res = adapter.run(dict(request(), duplex_frames=iter(claude_limit(reset))), self.deadline)
        self.assertEqual(res["code"], c.PLAN_LIMIT)
        self.assertEqual(res["limit"], c.limit_signal("connection", "claude.rate_limit_event", reset_at=reset))

    def test_claude_duplex_rate_limit_throttles_broker(self):
        ticket = wire.FleetAdmissionController().admit_turn("claude_code")
        now = self.clock()
        error = dict(type="result", is_error=True)
        params = dict(rate_limit_info={"resetsAt": now + 40})
        _, rejected, failure = claude_limit(now + 12)
        for frames, code, window, until in (
            ([dict(error, api_error_params=params)], c.PLAN_LIMIT, 1, now + 40),
            (claude_error("quota"), c.SHORT_FAULT, 1, now), ([rejected, failure], c.PLAN_LIMIT, 1, now + 12),
            ([dict(type="result", is_error=False)], c.ENGINE_ERROR, 2, 0),
            ([rejected, dict(CLAUDE_DONE, is_error=False)], None, 2.5, 0),
            ([dict(error, error="rate_limit")], c.PLAN_LIMIT, 1, now),
            ([dict(error, error="rate_limit", retry_after_s=30)], c.PLAN_LIMIT, 1, now)):
            for live in (True, False):
                with self.subTest(frames=frames, live=live):
                    broker = quota.QuotaBroker(clock=self.clock)
                    broker.register_credential("key", quota.CredKind.CONSUMER_CLI)
                    broker.acquire_slot("key")
                    broker.record_success("key")  # Start at cwnd 2 so a throttle is observable.
                    adapter = ClaudeCodeAdapter(*self.args, admission=ticket, wall_clock=self.clock, quota_broker=broker)
                    self.launcher.scripts.append(frames if live else [])
                    req = dict(request(), quota_key="key", duplex_frames=None if live else frames)
                    with mock.patch.object(broker, "record_throttle", wraps=broker.record_throttle) as throttle:
                        res = adapter.run(req, self.deadline)
                    self.assertEqual(res["code"], code)
                    if code == c.PLAN_LIMIT:
                        self.assertIsNotNone(res["limit"])
                    if code in (c.PLAN_LIMIT, c.SHORT_FAULT):
                        throttle.assert_called_once_with("key", 429, until - now)
                    else:
                        throttle.assert_not_called()
                    state = broker.state("key")
                    self.assertEqual((state.cwnd, state.inflight, state.retry_after_until), (window, 0, until))

    def test_claude_duplex_releases_slot_on_terminal_failure(self):
        broker = quota.QuotaBroker(clock=self.clock)
        broker.register_credential("key", quota.CredKind.CONSUMER_CLI)
        ticket = wire.FleetAdmissionController().admit_turn("claude_code")
        adapter = ClaudeCodeAdapter(*self.args, admission=ticket, wall_clock=self.clock, quota_broker=broker)
        _, rejected, error = claude_limit(self.clock() + 12)
        initial = broker.state("key")
        with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_EXIT_AFTER_TERMINAL):
            adapter.drive_duplex([rejected, error], exit_code=9, quota_key="key")
        self.assertEqual(broker.state("key"), initial)
        self.assertFalse(adapter.drive_duplex([rejected], exit_code=9, quota_key="key").ok)
        self.assertEqual(broker.state("key"), initial)

    def test_codex_fleet_answer_and_outcome_match_live_rpc(self):
        def item(text, kind="agentMessage"):
            return dict(method="item/completed", params=dict(item=dict(type=kind, text=text)))
        notes = [item("first "), item("ignore", "commandExecution"), dict(item("request"), id=0), item(42)]
        adapter = CodexAdapter(*self.args, admission=wire.FleetAdmissionController().admit_turn("codex"))
        board, oracles, req = self.enterContext(blackboard.Blackboard()), [], request(engine="codex")
        fleet = dict(req, blackboard=board, blackboard_lease=board.issue_lease("agent:a"), arbitration=oracles.append)
        cases = (("completed", {}, None), ("failed", {}, c.ENGINE_ERROR), ("interrupted", {}, c.ENGINE_ERROR),
                 ("failed", dict(codexErrorInfo="usageLimitExceeded"), c.PLAN_LIMIT),
                 ("failed", dict(codexErrorInfo="unauthorized"), c.AUTH_FAILED),
                 ("failed", dict(message="quota"), c.SHORT_FAULT))
        for status, error, code in cases:
            with self.subTest(status=status, error=error):
                frames = codex_script(text="last", notes=notes, turn=dict(status=status, error=error)) + [item("late")]
                self.launcher.scripts.extend([frames, []])
                live, tr = adapter.run(req, self.deadline), adapter.drive_fleet(frames)
                res = adapter.run(dict(fleet, fleet_frames=frames), self.deadline)
                self.assertEqual((live["code"], res["code"]), (code, code))
                self.assertEqual((live["text"], tr.text, res["text"]), ("first last" if code is None else "",) * 3)
        res = adapter.drive(None, dict(fleet, fleet_frames=[item("partial")], exit_code=9), self.deadline, [])
        self.assertEqual((res["code"], res["text"]), (c.ENGINE_ERROR, ""))
        with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_EXIT_AFTER_TERMINAL):
            adapter.drive(None, dict(fleet, fleet_frames=[CODEX_DONE], exit_code=9, blackboard_lease=None), self.deadline, [])
        with self.assertRaisesRegex(wire.WireAdmissionError, wire.E_WIRE_NO_TERMINAL_FRAME):
            adapter.drive(None, dict(fleet, fleet_frames=[], exit_code=0, blackboard_lease=None), self.deadline, [])
        expected = [code is None for _, _, code in cases] + [False]
        for entry, oracle, passed in zip(board.read_since(), oracles, expected, strict=True):
            self.assertEqual(entry["type"], "result")
            self.assertIs(entry["body"]["ok"], passed)
            self.assertIs(oracle.passed, passed)

    def test_codex_fleet_rate_limits_match_live_rpc(self):
        def update(model, used=100):
            rates = dict(limitId=model, primary=dict(usedPercent=used, resetsAt=1_800_000_042))
            return dict(method="account/rateLimits/updated", params=dict(rateLimits=rates))
        account = update("codex")
        notes = [account, update("o3"), update("o3", 10), dict(account, id=0), dict(account, params=None)]
        ticket = wire.FleetAdmissionController().admit_turn("codex")
        req, other = request(engine="codex", model="o3"), request(engine="codex", model="gpt-5")
        limit = dict(scope="model", model="o3", reset_at=142, source="codex.account/rateLimits/updated")
        for error, code in ((dict(codexErrorInfo="usageLimitExceeded"), c.PLAN_LIMIT), ({}, c.PLAN_LIMIT),
                            (dict(codexErrorInfo="unauthorized"), c.AUTH_FAILED)):
            frames = codex_script(notes=notes, turn=dict(status="failed", error=error)) + [account]
            for live in (True, False):
                with self.subTest(error=error, live=live):
                    clock = FakeClock(100)
                    launcher = FakeLauncher([frames if live else [], codex_script(), codex_script()], clock)
                    adapter = CodexAdapter(launcher, clock, None, {}, admission=ticket, wall_clock=lambda: 1_800_000_000)
                    service = RouteService({"codex": adapter}, ConnectionBreaker(clock), clock)
                    res = service.handle(req if live else dict(req, fleet_frames=frames))
                    self.assertEqual((res["code"], res["limit"]), (code, limit if code == c.PLAN_LIMIT else None))
                    if not live:
                        self.assertEqual(adapter.drive_fleet(frames).limit, limit)
                    self.assertIsNone(service.handle(other)["code"])
                    if code == c.PLAN_LIMIT:
                        clock.advance(41)
                        denied = service.handle(req)
                        self.assertEqual((denied["code"], denied["retry_at"]), (c.BREAKER_OPEN, 142))
                        clock.advance(1)
                    self.assertIsNone(service.handle(req)["code"])

    def test_codex_fleet_failures_agree_with_arbitration(self):
        ticket = wire.FleetAdmissionController().admit_turn("codex")
        oracles = []
        adapter = CodexAdapter(*self.args, admission=ticket, arbitration=oracles.append)
        for turn, expected in ((dict(status="failed"), c.ENGINE_ERROR),
                               (dict(status="failed", error=dict(codexErrorInfo="usageLimitExceeded")), c.PLAN_LIMIT),
                               (dict(status="failed", error=dict(codexErrorInfo="unauthorized")), c.AUTH_FAILED),
                               (dict(status="failed", error=dict(message="quota")), c.SHORT_FAULT),
                               (dict(status="failed", error="invalid"), c.ENGINE_ERROR),
                               (dict(status="interrupted"), c.ENGINE_ERROR)):
            with self.subTest(turn=turn):
                self.launcher.scripts.append([])
                frame = dict(method="turn/completed", params=dict(turn=turn))
                res = adapter.run(dict(request(engine="codex"), fleet_frames=[frame]), self.deadline)
                self.assertEqual(res["code"], expected)
                self.assertEqual(oracles, [arbitration.OracleResult("codex", "wire", False, False)])
                oracles.clear()

from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
