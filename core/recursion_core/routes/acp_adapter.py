"""One ACP prompt per session, with JSON-lines stdio and session-bound MCP."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field, replace

from recursion_core.fleet import wire_admission as wire
from recursion_core.routes import claude_code, codex, contract as c
from recursion_core.routes.local_serving_guard import E_ROUTE_DUAL_CONSTRAINT, LocalServingGuardError, check_dual_constraint

ADMITTED_PROTOCOL_VERSIONS = frozenset({1, 2})
E_ACP_STATELESS_CAUSAL = "E_ACP_STATELESS_CAUSAL"
E_ACP_HEADER_MISMATCH = "E_ACP_HEADER_MISMATCH"
E_ACP_PROTOCOL_VERSION = "E_ACP_PROTOCOL_VERSION"
E_ACP_PERMISSION_DENIED = "E_ACP_PERMISSION_DENIED"


class AcpError(RuntimeError):
    def __init__(self, error_code: str, detail: str = "", *, http_status: int = 400, rpc_error: dict | None = None):
        self.code, self.detail = error_code, detail
        self.http_status, self.rpc_error = http_status, rpc_error
        super().__init__(error_code, detail)


def validate_turn_constraints(turn_or_request):
    get = turn_or_request.get if isinstance(turn_or_request, Mapping) else lambda k: getattr(turn_or_request, k, None)
    try:
        check_dual_constraint(get("response_format"), get("tools"))
    except LocalServingGuardError as exc:
        raise AcpError(E_ROUTE_DUAL_CONSTRAINT, exc.detail) from exc


def validate_mcp_causal_request(headers, body, *, transport_kind: str = "loopback", session_id: str | None = None,
                                stateless: bool = False) -> dict:
    fields = {k.lower(): v for k, v in headers.items() if isinstance(k, str)} if isinstance(headers, Mapping) else {}
    if (transport_kind not in ("loopback", "unix_socket") or not isinstance(session_id, str)
            or not session_id.strip() or fields.get("mcp-session-id") != session_id
            or stateless or isinstance(body, dict) and body.get("stateless")):
        raise AcpError(E_ACP_STATELESS_CAUSAL, "Local session required", http_status=400,
                       rpc_error=dict(code=-32600, data={"reason": "stateless_refused"}))
    method = body.get("method") if isinstance(body, dict) else None
    params = body.get("params", {}) if isinstance(body, dict) else {}
    if (not isinstance(method, str) or not method or fields.get("mcp-method") != method
            or len(fields) != len(headers) or not isinstance(params, dict)
            or ("name" in params or "mcp-name" in fields) and (
                not isinstance(params.get("name"), str) or not params["name"] or fields.get("mcp-name") != params["name"])):
        raise AcpError(E_ACP_HEADER_MISMATCH, "MCP headers disagree with request", http_status=400,
                       rpc_error=dict(code=-32020, data={"reason": "header_mismatch"}))
    return body


def _check_serving(adapter, request):
    if (config := request.get("serving_config")) is not None:
        guard = adapter.check_serving_config(config)
        if not guard.ok:
            raise LocalServingGuardError(guard.code, guard.detail)


def frame_result(process, rid, tr, events, adapter=None, model=""):
    if process is not None:
        process.close_stdin()
    frame = tr.terminal_frame or {}
    engine = getattr(adapter, "engine", None) if tr.ok else None
    if engine == "claude_code":
        return claude_code._classify_result(rid, frame, tr.limit, events, model, adapter.vendor_reset)
    if engine == "codex":
        turn = (frame.get("params") or {}).get("turn") or {}
        if turn.get("status") == "completed":
            return c.result(rid, None, text=tr.text, events=events)
        error = turn.get("error")
        return codex._classify_error(rid, error if isinstance(error, dict) else {}, tr.limit, events, model)
    text = frame.get("result", tr.stop_reason)
    return c.result(rid, None if tr.ok else c.ENGINE_ERROR, text=text if isinstance(text, str) else "", events=events)


def claude_launch_checks(adapter, request):
    _check_serving(adapter, request)
    if (causal := request.get("acp_causal")) is not None:
        adapter.check_acp_bridge(**causal)


def claude_live_preflight(adapter, request, conn):
    claude_launch_checks(adapter, request)
    return adapter._acquire_slot(request.get("airlock") or adapter._airlock, request.get("agent_id"),
                                 request.get("target_ref"), request.get("quota_broker") or adapter._quota_broker,
                                 request.get("quota_key", conn))


def claude_live_postflight(broker, quota_key, res=None, *, exc=False):
    if broker is None:
        return
    if exc or res is None:
        broker.release_slot(quota_key)
    elif res.get("code") in (c.PLAN_LIMIT, c.SHORT_FAULT):
        reset = (res.get("limit") or {}).get("reset_at") or res.get("retry_at")
        retry = max(0, reset - broker._clock()) if reset is not None else res.get("retry_after_s", 0)
        broker.record_throttle(quota_key, 429, retry)
    elif res.get("code") is None:
        broker.record_success(quota_key)
    else:
        broker.release_slot(quota_key)


def run_claude_duplex(adapter, frames, *, exit_code=0, admission=None, quota_key=None, agent_id=None,
                      target_ref="", permission_handler=None, airlock=None, quota_broker=None):
    wire.verify_admission(admission or adapter._admission, adapter.engine)
    broker, key = adapter._acquire_slot(airlock or adapter._airlock, agent_id, target_ref,
                                        quota_broker or adapter._quota_broker, quota_key)
    terminal = limit = classified = None
    try:
        for frame in wire.cli_frames(frames):
            kind = frame.get("type")
            if kind == "result":
                terminal = frame
                break
            if kind == "rate_limit_event":
                info = frame.get("rate_limit_info")
                limit = claude_code._rejected(info, "claude.rate_limit_event", adapter.vendor_reset) or limit
            if kind in ("permission_prompt", "permission_request", "control_request", "permission_prompt_tool"):
                adapter._duplex_permission(frames, frame, target_ref, permission_handler)
        result = wire.evaluate_terminal_invariant(terminal, terminal is not None, exit_code)
        if result.ok:
            classified = claude_code._classify_result("", terminal, limit, [], "", adapter.vendor_reset)
        return replace(result, limit=limit) if limit else result
    finally:
        claude_live_postflight(broker, key, classified, exc=classified is None)


def codex_live_preflight(adapter, request):
    _check_serving(adapter, request)


def codex_live_postflight(adapter, request, rid, res):
    board = request.get("blackboard") or adapter._blackboard
    judge = request.get("arbitration") or adapter._arbitration
    if board is not None or judge is not None:
        passed = res["code"] is None
        body = dict(engine=adapter.engine, request_id=rid, ok=passed, status=res["status"])
        adapter._publish_result(board, request.get("blackboard_lease"), body, judge, passed, request.get("candidate_id"))


def run_codex_fleet(adapter, frames, *, exit_code=0, admission=None, approval_handler=None, blackboard_lease=None,
                    blackboard=None, arbitration=None, candidate_id=None):
    decision = wire.verify_admission(admission or adapter._admission, adapter.engine)
    terminal, turn, limit, parts = None, None, None, []
    for frame in wire.cli_frames(frames):
        method, params = frame.get("method"), frame.get("params", {})
        if method == wire.CODEX_TERMINAL and "id" not in frame:
            terminal, turn = frame, params.get("turn") if isinstance(params, dict) else None
            break
        if "id" not in frame and method == "account/rateLimits/updated" and isinstance(params, dict):
            limit = codex._exhausted(params.get("rateLimits"), "codex.account/rateLimits/updated",
                                     [], adapter.vendor_reset) or limit
        elif "id" not in frame and method == "item/completed" and isinstance(params, dict):
            item = params.get("item")
            if isinstance(item, dict) and item.get("type") == "agentMessage" and isinstance(item.get("text"), str):
                parts.append(item["text"])
        elif isinstance(method, str) and method in wire.CODEX_APPROVALS and "id" in frame:
            adapter._fleet_approval(frames, frame, approval_handler)
    valid = isinstance(turn, dict) and turn.get("status") in ("completed", "failed", "interrupted")
    result = wire.evaluate_terminal_invariant(terminal, valid, exit_code)
    succeeded = result.ok and turn["status"] == "completed"
    body = dict(schema_epoch=decision.schema_epoch, exit_code=exit_code, ok=succeeded)
    adapter._publish_result(blackboard or adapter._blackboard, blackboard_lease, body,
                            arbitration or adapter._arbitration, succeeded, candidate_id)
    text = "".join(parts) if succeeded else ""
    return replace(result, text=text, limit=limit) if text or limit else result


def _initialize(version):
    return dict(jsonrpc="2.0", id=1, method="initialize", params=dict(protocolVersion=version, clientCapabilities={}))


def probe_capabilities(anchored, adapter_name, pinned_schema_epoch, runner, handshake_fn, timeout_s):
    stage = wire.E_WIRE_VERSION
    try:
        if runner:
            anchored.verify_unchanged()
            version = runner([anchored.exec_path, "--version"])
            anchored.verify_unchanged()
        else:
            version = probe_stdio(anchored, adapter_name, timeout_s, version=True)
        if getattr(version, "returncode", 0):
            raise wire.WireAdmissionError(stage)
        version = getattr(version, "stdout", version)
        if isinstance(version, bytes):
            version = version.decode()
        if not isinstance(version, str) or not version.strip():
            raise wire.WireAdmissionError(stage)
        stage = wire.E_WIRE_HANDSHAKE
        if handshake_fn:
            anchored.verify_unchanged()
            response = handshake_fn(anchored.exec_path)
            anchored.verify_unchanged()
        else:
            response = probe_stdio(anchored, adapter_name, timeout_s)
        if (not isinstance(response, dict) or not response or "error" in response
                or response.get("ok", True) is not True or response.get("handshake_ok", True) is not True):
            raise wire.WireAdmissionError(stage)
        result = response.get("result", response)
        schema = result.get("schema", result.get("agentCapabilities", result.get("capabilities", result)))
        if not isinstance(schema, dict):
            raise wire.WireAdmissionError(stage)
        stage = wire.E_WIRE_SCHEMA_EPOCH
        epoch = hashlib.sha256(wire._canonicalize_bytes(schema)).hexdigest()
        if epoch != pinned_schema_epoch:
            raise wire.WireAdmissionError(stage)
    except wire.WireAdmissionError:
        raise
    except Exception as exc:
        raise wire.WireAdmissionError(stage) from exc
    return wire.ProbeReport(adapter_name, str(anchored.path), anchored.digest, version.strip(), True, epoch)


def probe_stdio(path, adapter_name, timeout_s, *, version=False):
    """Use only identification and initialization commands, with no inherited credentials."""
    import subprocess
    import tempfile
    from pathlib import Path

    if not isinstance(path, wire.AnchoredBinary):
        with wire.open_binary_anchored(path) as anchored:
            return probe_stdio(anchored, adapter_name, timeout_s, version=version)
    anchored = path
    env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "WINDIR", "TEMP", "TMP") if k in os.environ}
    env.update(DISABLE_AUTOUPDATER="1", DISABLE_TELEMETRY="1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
    with tempfile.TemporaryDirectory() as scratch:
        env.update(HOME=scratch, USERPROFILE=scratch, CODEX_HOME=scratch, CLAUDE_CONFIG_DIR=scratch)

        def run(args, request=None):
            data = "" if request is None else json.dumps(request) + "\n"
            anchored.verify_unchanged()
            result = subprocess.run([anchored.exec_path, *args], pass_fds=anchored.pass_fds, input=data, check=True,
                                    capture_output=True, encoding="utf-8", env=env, cwd=scratch, timeout=timeout_s)
            anchored.verify_unchanged()
            return result.stdout

        if version:
            return run(["--version"])
        args, request = [], _initialize(2)
        if adapter_name == "codex":
            args = ["-c", "check_for_update_on_startup=false", "app-server"]
            request = dict(id=1, method="initialize", params=dict(clientInfo=dict(name="recursion", version="0")))
        elif adapter_name == "claude_code":
            args = ["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"]
            request = dict(type="control_request", request_id="1", request=dict(subtype="initialize"))
        for line in run(args, request).splitlines():
            msg = _read_message(line)
            if "error" in msg:
                break
            if adapter_name == "claude_code":
                if msg.get("type") == "system" and msg.get("subtype") == "init":
                    return msg
                reply = msg.get("response", {})
                if msg.get("type") == "control_response" and reply.get("subtype") == "success":
                    return reply["response"]
            elif type(msg.get("id")) is int and msg["id"] == 1 and isinstance(msg.get("result"), dict):
                if adapter_name != "codex":
                    _check_version(msg["result"].get("protocolVersion"))
                    return msg
                out = Path(scratch) / "schema"
                out.mkdir()
                run([*args, "generate-json-schema", "--out", str(out)])
                schemas = {f.relative_to(out).as_posix(): json.loads(f.read_bytes()) for f in out.rglob("*.json")}
                if schemas:
                    return {"schema": schemas}
                raise wire.WireAdmissionError(wire.E_WIRE_SCHEMA_EPOCH)
        raise wire.WireAdmissionError(wire.E_WIRE_HANDSHAKE)


def _check_version(version):
    if type(version) is not int or version not in ADMITTED_PROTOCOL_VERSIONS:
        raise AcpError(E_ACP_PROTOCOL_VERSION, "ACP requires version 1 or 2")
    return version


def _read_message(line):
    from recursion_core.approvals.effects import EffectRefused, read_json_strict
    try:
        raw = line.encode("utf-8") if isinstance(line, str) else line
        if len(raw) <= wire.MAX_FRAME_BYTES:
            value = read_json_strict(raw.decode("utf-8"))
            if isinstance(value, dict):
                return value
    except (EffectRefused, UnicodeError) as exc:
        raise ValueError("invalid stdio JSON") from exc
    raise ValueError("expected bounded stdio object")


@dataclass
class AcpSession:
    protocol_version: int = 0
    session_id: str = ""
    incoming: list[dict] = field(default_factory=list)
    outgoing: list[dict] = field(default_factory=list)
    terminal_frame: dict | None = None
    stop_reason: str = ""
    exit_code: int = 0
    reader: object = None
    writer: object = None
    process: object = None
    prompted: bool = False
    schema_epoch: str = ""

    def write(self, message):
        line = json.dumps(message, separators=(",", ":")) + "\n"
        if len(line) > wire.MAX_FRAME_BYTES:
            raise wire.WireAdmissionError(wire.E_WIRE_ADMISSION)
        self.outgoing.append(message)
        if self.writer is not None:
            self.writer.write(line)
            self.writer.flush()

    def read(self):
        if self.reader is None:
            return None
        if hasattr(self.reader, "readline"):
            line = self.reader.readline(wire.MAX_FRAME_BYTES + 2)
        else:
            line = next(self.reader, None)
        if line is None or line in ("", b""):
            return None
        if isinstance(line, (str, bytes)):
            try:
                raw = line.encode("utf-8") if isinstance(line, str) else line
                line = _read_message(raw[:-2] if raw.endswith(b"\r\n") else raw.removesuffix(b"\n"))
            except ValueError as exc:
                raise wire.WireAdmissionError(wire.E_WIRE_ADMISSION) from exc
        if not isinstance(line, dict) or line.get("jsonrpc") != "2.0":
            raise wire.WireAdmissionError(wire.E_WIRE_ADMISSION, "expected JSON-RPC 2.0")
        self.incoming.append(line)
        return line


class AcpAdapter:
    """Use injected text streams, an iterable of messages, or a host-provided stdio launcher."""

    name = "acp"
    validate_turn_constraints = staticmethod(validate_turn_constraints)

    def __init__(self, incoming=None, *, reader=None, writer=None, protocol_version=2, approval_handler=None,
                 binary_path=None, pinned_fingerprints=(), pinned_schema_epoch="", launcher=None, **probe_options):
        self.protocol_version = _check_version(protocol_version)
        self.approval_handler = approval_handler
        self.reader = reader if reader is not None else incoming
        self.writer, self.launcher = writer, launcher
        self.binary_path, self.pinned_schema_epoch = binary_path, pinned_schema_epoch
        self.pinned_fingerprints, self.probe_options = pinned_fingerprints, probe_options

    def probe(self) -> wire.ProbeReport:
        return wire.probe_cli_binary(self.binary_path, adapter_name=self.name, pinned_fingerprints=self.pinned_fingerprints,
                                     pinned_schema_epoch=self.pinned_schema_epoch, **self.probe_options)

    def _result(self, session, request_id):
        msg = session.read()
        if (not msg or type(msg.get("id")) is not int or msg["id"] != request_id or "method" in msg or "error" in msg
                or not isinstance(msg.get("result"), dict)):
            raise wire.WireAdmissionError(wire.E_WIRE_HANDSHAKE)
        return msg["result"]

    def initialize(self, session):
        session.write(_initialize(self.protocol_version))
        result = self._result(session, 1)
        session.protocol_version = _check_version(result.get("protocolVersion"))
        if self.pinned_schema_epoch:
            caps = result.get("schema", result.get("agentCapabilities", result.get("capabilities", result)))
            session.schema_epoch = hashlib.sha256(wire._canonicalize_bytes(caps)).hexdigest()
            if session.schema_epoch != self.pinned_schema_epoch:
                raise wire.WireAdmissionError(wire.E_WIRE_SCHEMA_EPOCH)
        return session.protocol_version

    def start(self, slot: wire.SpawnSlot) -> AcpSession:
        session = AcpSession(writer=self.writer)
        try:
            if self.launcher is not None:
                with wire.open_binary_anchored(self.binary_path) as anchored:
                    wire._probe_anchored(anchored, adapter_name=self.name, pinned_fingerprints=self.pinned_fingerprints,
                                         pinned_schema_epoch=self.pinned_schema_epoch, **self.probe_options)
                    spec = wire.prepare_wire_spawn([anchored.exec_path], slot=slot, pass_fds=anchored.pass_fds)
                    anchored.verify_unchanged()
                    session.process = self.launcher(spec, slot)
                session.reader, session.writer = session.process.stdout, session.process.stdin
            elif self.reader is not None:
                session.reader = self.reader if hasattr(self.reader, "readline") else iter(self.reader)
            self.initialize(session)
            session.write(dict(jsonrpc="2.0", id=2, method="session/new", params=dict(cwd=slot.workdir, mcpServers=[])))
            session_id = self._result(session, 2).get("sessionId")
            if not isinstance(session_id, str) or not session_id.strip():
                raise wire.WireAdmissionError(wire.E_WIRE_HANDSHAKE)
            session.session_id = session_id
            return session
        except BaseException:
            if session.process is not None:
                session.process.kill()
                session.process.wait()
            raise

    def send(self, s: AcpSession, turn: wire.TurnInput) -> None:
        validate_turn_constraints(turn)
        if not s.session_id or s.prompted:
            raise wire.WireAdmissionError(wire.E_WIRE_ADMISSION, "expected a new session")
        params = dict(sessionId=s.session_id, prompt=[dict(type="text", text=turn.prompt)])
        s.write(dict(jsonrpc="2.0", id=3, method="session/prompt", params=params))
        s.prompted = True

    def _permission(self, s, msg):
        params = msg["params"]
        card = wire.build_permission_effect_card(params, adapter_name=self.name, target_ref=s.session_id)
        decision = self.approval_handler(card) if self.approval_handler is not None else "deny"
        kind = "allow_once" if decision == "approve" else "reject_once"
        options = params.get("options", [])
        option = next((o.get("optionId") for o in options if isinstance(o, dict) and o.get("kind") == kind), None)
        outcome = dict(outcome="selected", optionId=option) if option else dict(outcome="cancelled")
        s.write(dict(jsonrpc="2.0", id=msg["id"], result=dict(outcome=outcome)))
        if decision not in ("approve", "deny"):
            raise AcpError(E_ACP_PERMISSION_DENIED, "Unknown permission decision")

    def events(self, s: AcpSession) -> Iterator[wire.WireEvent]:
        if not s.prompted:
            raise wire.WireAdmissionError(wire.E_WIRE_ADMISSION)
        while s.terminal_frame is None and (msg := s.read()) is not None:
            method, params = msg.get("method"), msg.get("params", {})
            if not isinstance(params, dict) or params.get("sessionId", s.session_id) != s.session_id:
                raise wire.WireAdmissionError(wire.E_WIRE_ADMISSION, "invalid session")
            if method == "session/request_permission" and "id" in msg and "params" in msg:
                self._permission(s, msg)
            elif method == "session/update" and "id" not in msg:
                yield wire.WireEvent(method, params, s.schema_epoch)
            elif "method" not in msg and type(msg.get("id")) is int and msg["id"] == 3:
                result = msg.get("result")
                reason = result.get("stopReason") if isinstance(result, dict) else None
                if "error" in msg or not isinstance(reason, str) or not reason.strip():
                    return
                s.terminal_frame, s.stop_reason = msg, reason
                yield wire.WireEvent("session/prompt", result, s.schema_epoch, True)
            elif "id" in msg:
                s.write(dict(jsonrpc="2.0", id=msg["id"], error=dict(code=-32601, message="Unsupported")))

    def finish(self, s: AcpSession) -> wire.TerminalResult:
        if s.process is not None:
            try:
                s.writer.close()
            except BrokenPipeError:
                pass
            s.exit_code = s.process.wait()
        frame = s.terminal_frame
        valid = (isinstance(frame, dict) and frame.get("jsonrpc") == "2.0" and frame.get("id") == 3
                 and "error" not in frame and "method" not in frame and isinstance(frame.get("result"), dict)
                 and bool(s.stop_reason) and frame["result"].get("stopReason") == s.stop_reason)
        result = wire.evaluate_terminal_invariant(frame, valid, s.exit_code)
        return replace(result, stop_reason=s.stop_reason if valid else "")
